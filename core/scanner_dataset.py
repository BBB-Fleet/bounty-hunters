"""Scanner dataset output (Blade Dec 26 2026, Fix31).

Scanner shown work = bounties_onchain_data.json shape (workflow
~/workspace/user/files/bounties_workflow.md): sources,
verification_method, platform_totals, programs[] with contracts[]
onchain_verification, summary with repo-or-verified-source tally.

Verified source: Sourcify v2 all 8 chains, Routescan ETH/AVAX
fallback, Blockscout 403 = unknown (never unverified). A program
with a public repo OR verified source is attemptable-eligible;
address-only programs are no longer labelled attemptable then
skipped for lacking a tree-verified repo.
"""
import json
import re
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timezone

from core.scanner_scope import CHAINS, USER_AGENT

ROUTESCAN_CHAINS = {1, 43114}  # ETH + AVAX per Dec 26 rerun
PLATFORM_LABEL = {"immunefi": "Immunefi", "cantina": "Cantina",
                  "sherlock": "Sherlock", "hackenproof": "HackenProof"}
REPO_RE = re.compile(
    r"https?://(?:www\.)?(?:github|gitlab)\.com/"
    r"([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:[/?#]|$)")


def _now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def http_get_status(url, timeout=20):
    """(status, text); status None on transport error. Injectable."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")[:2000]
    except Exception as e:
        return None, f"{type(e).__name__}: {e}"


def check_sourcify(chain_id, address, get=http_get_status):
    url = f"https://sourcify.dev/server/v2/contract/{chain_id}/{address}"
    status, text = get(url)
    if status == 200:
        try:
            data = json.loads(text)
        except Exception:
            return {"status": "unknown", "provider": "sourcify",
                    "url": url, "reason": "unparsable response"}
        match = data.get("match")
        if match in ("exact_match", "match"):
            return {"status": "verified", "provider": "sourcify",
                    "url": url, "match": match,
                    "creation_match": data.get("creationMatch"),
                    "runtime_match": data.get("runtimeMatch"),
                    "verified_at": data.get("verifiedAt")}
        return {"status": "unknown", "provider": "sourcify", "url": url,
                "reason": f"no match field ({match!r})"}
    if status == 404:
        return {"status": "not_verified", "provider": "sourcify",
                "url": url, "reason": "not in Sourcify"}
    return {"status": "unknown", "provider": "sourcify", "url": url,
            "reason": f"HTTP {status}"}


def check_routescan(chain_id, address, get=http_get_status):
    if chain_id not in ROUTESCAN_CHAINS:
        return {"status": "unknown", "provider": "routescan",
                "reason": "chain not covered (ETH/AVAX only)"}
    url = (f"https://api.routescan.io/v2/network/mainnet/evm/{chain_id}"
           f"/etherscan/api?module=contract&action=getsourcecode"
           f"&address={address}")
    status, text = get(url)
    if status != 200:
        return {"status": "unknown", "provider": "routescan",
                "url": url, "reason": f"HTTP {status}"}
    try:
        result = (json.loads(text).get("result") or [{}])[0]
    except Exception:
        return {"status": "unknown", "provider": "routescan",
                "url": url, "reason": "unparsable response"}
    if result.get("SourceCode"):
        return {"status": "verified", "provider": "routescan",
                "url": url, "contract_name": result.get("ContractName"),
                "compiler_version": result.get("CompilerVersion"),
                "proxy": result.get("Proxy"),
                "implementation": result.get("Implementation") or None}
    return {"status": "not_verified", "provider": "routescan", "url": url,
            "reason": "empty SourceCode"}


def check_blockscout(chain_id, address, get=http_get_status):
    """Blockscout 403 (Dec 26) = unknown, never unverified."""
    hosts = {1: "eth.blockscout.com", 10: "optimism.blockscout.com",
             56: "bsc.blockscout.com", 100: "gnosis.blockscout.com",
             137: "polygon.blockscout.com", 8453: "base.blockscout.com",
             42161: "arbitrum.blockscout.com",
             43114: "avalanche.blockscout.com"}
    host = hosts.get(chain_id)
    if not host:
        return {"status": "unknown", "provider": "blockscout",
                "reason": "chain not covered"}
    url = f"https://{host}/api/v2/smart-contracts/{address}"
    status, text = get(url)
    if status == 403:
        return {"status": "unknown", "provider": "blockscout",
                "url": url, "reason": "Cloudflare 403"}
    if status == 200:
        try:
            data = json.loads(text)
        except Exception:
            data = {}
        if data.get("is_verified"):
            return {"status": "verified", "provider": "blockscout",
                    "url": url, "contract_name": data.get("name")}
        return {"status": "not_verified", "provider": "blockscout",
                "url": url, "reason": "is_verified false"}
    return {"status": "unknown", "provider": "blockscout", "url": url,
            "reason": f"HTTP {status}"}


def verify_source(chain_id, address, get=http_get_status):
    """Sourcify -> Routescan (ETH/AVAX) -> Blockscout. First verified
    wins; unknown never downgrades to not_verified unless a provider
    definitively answered not-verified and none was unknown-blocked
    on a covered chain... Blockscout 403 keeps overall unknown when
    Sourcify/Routescan also miss, per Dec 26 rule."""
    checks = [check_sourcify(chain_id, address, get)]
    if checks[0]["status"] == "verified":
        return {**checks[0], "checks": checks, "checked_at_utc": _now()}
    if chain_id in ROUTESCAN_CHAINS:
        checks.append(check_routescan(chain_id, address, get))
        if checks[-1]["status"] == "verified":
            return {**checks[-1], "checks": checks,
                    "checked_at_utc": _now()}
    checks.append(check_blockscout(chain_id, address, get))
    if checks[-1]["status"] == "verified":
        return {**checks[-1], "checks": checks, "checked_at_utc": _now()}
    if any(c["status"] == "unknown" for c in checks):
        status = "unknown"
    else:
        status = "not_verified"
    return {"status": status, "provider": None, "checks": checks,
            "checked_at_utc": _now(),
            "reason": "; ".join(f"{c['provider']}: {c.get('reason') or c['status']}"
                                 for c in checks)}


def enrich_verified_source(bounties, get=http_get_status, cap=400):
    """Attach source_verification to scope_onchain contracts +
    structured_scope entries (own address, then EIP-1967 impl).
    Bounded, deduped by (chain,address). Returns count checked."""
    cache, checked = {}, 0
    for b in bounties or []:
        rec = b.get("scope_onchain") or {}
        for c in rec.get("contracts") or []:
            targets = [(c.get("chain_id"), c.get("address"), "own")]
            impl = ((c.get("onchain_verification") or {})
                    .get("eip1967_implementation") or {})
            if impl.get("address"):
                targets.append((c.get("chain_id"), impl["address"],
                                "implementation"))
            verdict = None
            for chain_id, addr, kind in targets:
                if not chain_id or not addr:
                    continue
                key = (chain_id, addr.lower())
                if key not in cache:
                    if checked >= cap:
                        cache[key] = {"status": "unknown",
                                      "provider": None,
                                      "reason": "per-scan cap reached",
                                      "checks": []}
                    else:
                        cache[key] = verify_source(chain_id, addr, get)
                        checked += 1
                v = cache[key]
                if v["status"] == "verified":
                    verdict = {**v, "verified_via": kind,
                               "verified_address": addr}
                    break
                verdict = verdict or {**v, "verified_via": None}
                if v["status"] == "unknown":
                    verdict = {**v, "verified_via": None}
            if verdict:
                c["source_verification"] = verdict
        # Mirror into structured_scope so eligibility/intake see it.
        by_key = {(c.get("chain_id"), str(c.get("address")).lower()):
                  c.get("source_verification")
                  for c in rec.get("contracts") or []}
        for e in b.get("structured_scope") or []:
            v = by_key.get((e.get("chain_id"),
                            str(e.get("address")).lower()))
            if v:
                e["source_verification"] = v
    return checked


def is_code_repo(url):
    """Strict: github/gitlab owner/repo, not org page/audit PDF."""
    u = str(url or "")
    if u.lower().endswith(".pdf"):
        return False
    m = REPO_RE.search(u)
    return bool(m and m.group(2).lower() not in
                ("orgs", "topics", "search", "marketplace"))


def has_public_repo(bounty):
    urls = [bounty.get("repo_url")] + list(
        (bounty.get("scope_onchain") or {}).get("repo_candidates") or [])
    return any(REPO_RE.search(str(u or "")) for u in urls)


def has_code_repo(bounty):
    urls = [bounty.get("repo_url")] + list(
        (bounty.get("scope_onchain") or {}).get("repo_candidates") or [])
    return any(is_code_repo(u) for u in urls)


def verified_source_contracts(bounty):
    rec = bounty.get("scope_onchain") or {}
    out = [c for c in rec.get("contracts") or []
           if (c.get("source_verification") or {}).get("status")
           == "verified"]
    if out:
        return out
    return [e for e in bounty.get("structured_scope") or []
            if (e.get("source_verification") or {}).get("status")
            == "verified"]


def platform_totals(bounties, source_health=None):
    """Active + public-repo-URL counts per workflow platform.
    HackenProof unreachable (403/no fetch) = unavailable, keep
    prior status note; slug-only listings are not active counts."""
    health = source_health or {}
    totals = {}
    for key, label in PLATFORM_LABEL.items():
        rows = [b for b in bounties or [] if b.get("platform") == key]
        h = health.get(key) or {}
        if key == "hackenproof" and (
                h.get("http_status") == 403 or not rows
                or h.get("status") in ("error", "skipped")):
            totals[label] = {
                "status": "unavailable",
                "reason": (f"HTTP {h.get('http_status')}" if
                           h.get("http_status") else
                           h.get("error") or "no fetch"),
                "active": None, "active_with_public_repo_url": None,
                "note": ("keep prior status/repo info; contracts "
                         "still verified on-chain when in dataset")}
            continue
        if key == "hackenproof":
            rows = [b for b in rows if b.get("scope_onchain")]
        totals[label] = {
            "status": "live", "active": len(rows),
            "active_with_public_repo_url":
                sum(1 for b in rows if has_public_repo(b))}
    live = [t for t in totals.values() if t["status"] == "live"]
    totals["total_reachable"] = {
        "active": sum(t["active"] for t in live),
        "active_with_public_repo_url":
            sum(t["active_with_public_repo_url"] for t in live)}
    return totals


def build_dataset(bounties, source_health=None, generated_at=None):
    """bounties_onchain_data.json shape from enriched bounties."""
    programs = []
    for b in bounties or []:
        rec = b.get("scope_onchain")
        if not rec or not rec.get("contracts"):
            continue
        contracts = []
        for c in rec["contracts"]:
            contracts.append({
                k: c.get(k) for k in (
                    "name", "chain", "chain_id", "address",
                    "address_as_listed", "explorer_url",
                    "scope_source_url", "scope_added_at",
                    "listed_in_official_scope", "onchain_verification",
                    "source_verification")})
        prog = {k: rec.get(k) for k in (
            "program_name", "platform", "program_slug", "program_url",
            "scope_url", "status", "paused_at", "invite_only",
            "max_bounty_usd", "reward_ranges", "rewards_token",
            "kyc_required", "kyc_level", "poc_required", "primacy",
            "launched_at", "updated_at", "assets_in_scope_count",
            "smart_contract_assets_in_scope_count",
            "assets_in_scope_summary", "scope_link_hosts",
            "defillama_tvl_usd")}
        for extra in ("max_bounty_display", "date_note",
                      "submission_fee_usd", "cantina_status_raw"):
            if rec.get(extra) is not None:
                prog[extra] = rec[extra]
        prog["repo_url"] = b.get("repo_url") or None
        prog["repo_candidates"] = rec.get("repo_candidates") or []
        prog["has_public_repo"] = has_public_repo(b)
        prog["has_code_repo"] = has_code_repo(b)
        prog["verified_source_contract_count"] = len(
            verified_source_contracts(b))
        prog["contracts"] = contracts
        prog["chains_verified"] = sorted(
            {f"{CHAINS[c['chain_id']][0]} ({c['chain_id']})"
             for c in contracts if c.get("chain_id") in CHAINS})
        programs.append(prog)

    def tally(strict):
        p_repo = p_both = p_src_only = p_neither = 0
        c_both = c_src_only = c_neither = c_verified = 0
        for b, prog in zip(
                [b for b in bounties if (b.get("scope_onchain") or {})
                 .get("contracts")], programs):
            repo = prog["has_code_repo"] if strict else \
                prog["has_public_repo"]
            src = prog["verified_source_contract_count"] > 0
            p_repo += bool(repo)
            p_both += bool(repo and src)
            p_src_only += bool(src and not repo)
            p_neither += bool(not repo and not src)
            for c in prog["contracts"]:
                vs = (c.get("source_verification") or {}).get(
                    "status") == "verified"
                c_verified += bool(vs)
                c_both += bool(repo and vs)
                c_src_only += bool(vs and not repo)
                c_neither += bool(not repo and not vs)
        return {
            "programs_with_repo": p_repo,
            "programs_repo_and_verified_source": p_both,
            "programs_verified_source_only": p_src_only,
            "programs_neither": p_neither,
            "programs_repo_or_verified_source":
                len(programs) - p_neither,
            "contracts_verified_source": c_verified,
            "contracts_repo_and_verified_source": c_both,
            "contracts_verified_source_only": c_src_only,
            "contracts_neither": c_neither,
            "contracts_repo_or_verified_source":
                sum(len(p["contracts"]) for p in programs) - c_neither}

    contract_count = sum(len(p["contracts"]) for p in programs)
    return {
        "dataset": ("Web3/DeFi bug bounty programs with verified "
                    "in-scope contract on-chain metadata"),
        "generated_at_utc": generated_at or _now(),
        "purpose": ("Public bounty scope and public on-chain metadata "
                    "for the bbb fleet. No exploit, PoC, or "
                    "vulnerability data."),
        "sources": {
            "immunefi_program_listing":
                "https://immunefi.com/bug-bounty/ (embedded Next.js "
                "flight data: \"bounties\":[...])",
            "immunefi_program_scope":
                "https://immunefi.com/bug-bounty/<slug>/scope/ "
                "(embedded JSON object {\"bounty\":{...,\"assets\":[...]}})",
            "hackenproof_program_index":
                "https://hackenproof.com/sitemap.xml (lists "
                "/programs/<slug>)",
            "hackenproof_program":
                "https://hackenproof.com/programs/<slug> (Nuxt payload "
                "<script id=\"__NUXT_DATA__\">, devalue-flattened; "
                "program object has state, activityStatus.name, scopes[])",
            "cantina_bounties_api":
                "https://cantina.xyz/api/v0/bounties (public JSON array; "
                "scope in assetGroups[].assets[].reference, "
                "assetGroups[].description HTML tables, and instructions "
                "markdown)",
            "sherlock_programs_api":
                "https://api-audit-engine.sherlock.xyz/v1/bug-bounty/"
                "programs and /v1/bug-bounty/programs/<number> "
                "(scope.contracts[], scope.urls[], scope.repos[])",
            "onchain": {str(cid): rpc for cid, (_n, rpc, _s)
                        in CHAINS.items()},
            "tvl": "https://api.llama.fi/tvl/<slug>",
            "verified_source": {
                "sourcify": ("https://sourcify.dev/server/v2/contract/"
                             "<chainId>/<address> (all 8 chains)"),
                "routescan": ("https://api.routescan.io/v2/network/"
                              "mainnet/evm/<chainId>/etherscan/api"
                              "?module=contract&action=getsourcecode"
                              " (Ethereum + Avalanche only)"),
                "blockscout": ("https://<chain>.blockscout.com/api/v2/"
                               "smart-contracts/<address> (403 = "
                               "unknown, not unverified)")}},
        "verification_method": {
            "bytecode": ("eth_getCode at the recorded block; "
                         "has_bytecode true when result != 0x"),
            "balance": ("eth_getBalance at the recorded block (native "
                        "token only; ERC-20 holdings not included)"),
            "proxy": ("eth_getStorageAt of EIP-1967 implementation slot "
                      "0x360894a13ba1a3210667c828492db98dca3e2076cc3735"
                      "a920a3ca505d382bbc; non-zero means proxy"),
            "checksum": "EIP-55",
            "chain_check": ("eth_chainId on each RPC must equal the "
                            "expected chain_id"),
            "implementation": ("second eth_getCode on the EIP-1967 "
                               "implementation address to confirm it "
                               "has bytecode"),
            "verified_source": ("Sourcify v2 match/exact_match (all "
                                "chains), Routescan getsourcecode "
                                "non-empty SourceCode (ETH/AVAX), "
                                "Blockscout is_verified; Blockscout "
                                "403 recorded unknown, not unverified")},
        "platform_totals": platform_totals(bounties, source_health),
        "programs": programs,
        "summary": {
            "program_count": len(programs),
            "platforms": dict(Counter(p["platform"] for p in programs)),
            "chains": sorted({c["chain_id"] for p in programs
                              for c in p["contracts"]
                              if c.get("chain_id")}),
            "contract_count": contract_count,
            "repo_or_verified_source": tally(strict=False),
            "repo_or_verified_source_strict_code_repo":
                tally(strict=True)},
    }
