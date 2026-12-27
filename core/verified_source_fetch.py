"""Fix34 (Blade Dec 27 2026): specialist verified-source fetch.

Scanner may mark a program attemptable from verified-source /
structured on-chain scope, but intake used to fetch source only
from a GitHub repo -- so attemptable programs died as
not_applicable_no_source. This module consumes the Scanner
verified-source records (address, chain_id, provider) and, for
structured in-scope contracts whose record is unknown/not yet
checked, asks the same providers directly. Source is accepted
ONLY when a provider verifies that exact in-scope address on
that exact chain; the retrieved files carry provider/address/
chain/source-hash so downstream can audit the match.

Source states (Blade Dec 27): no_source,
available_not_retrieved, retrieved_not_validated, validated_ready.
"""
import hashlib
import json

from core.scanner_dataset import http_get_status, ROUTESCAN_CHAINS

NO_SOURCE = "no_source"
AVAILABLE_NOT_RETRIEVED = "available_not_retrieved"
RETRIEVED_NOT_VALIDATED = "retrieved_not_validated"
VALIDATED_READY = "validated_ready"
SOURCE_STATES = (NO_SOURCE, AVAILABLE_NOT_RETRIEVED,
                 RETRIEVED_NOT_VALIDATED, VALIDATED_READY)

MAX_CONTRACTS = 8
MAX_FILES = 24
MAX_FILE_BYTES = 64 * 1024
MAX_TOTAL_BYTES = 768 * 1024

_BLOCKSCOUT_HOSTS = {1: "eth.blockscout.com", 10: "optimism.blockscout.com",
                     56: "bsc.blockscout.com", 100: "gnosis.blockscout.com",
                     137: "polygon.blockscout.com", 8453: "base.blockscout.com",
                     42161: "arbitrum.blockscout.com",
                     43114: "avalanche.blockscout.com"}


def _sha(text):
    return hashlib.sha256(str(text or "").encode("utf-8")).hexdigest()


def verified_source_records(obj):
    """Scanner verified-source records from bounty/target entries:
    [{address, chain_id, provider, status, source_hash}]."""
    from core.doability import structured_scope_of
    out, seen = [], set()
    for e in structured_scope_of(obj or {}):
        sv = e.get("source_verification") or {}
        if sv.get("status") != "verified":
            continue
        addr = str(sv.get("verified_address") or e.get("address") or "")
        # verified_via implementation: source is the impl's, but it
        # was verified FOR this in-scope proxy entry; keep both.
        key = (e.get("chain_id"), str(e.get("address")).lower(),
               addr.lower())
        if key in seen or not addr or not e.get("chain_id"):
            continue
        seen.add(key)
        out.append({
            "address": e.get("address"), "chain_id": e.get("chain_id"),
            "verified_address": addr,
            "verified_via": sv.get("verified_via") or "own",
            "provider": sv.get("provider"), "status": "verified",
            "match": sv.get("match"),
            "source_hash": sv.get("source_hash") or "",
            "name": e.get("name"),
        })
    return out


def source_state(*, source_files=None, verified_records=None,
                 structured_entries=None, fetch_status="",
                 retrieved_validated=None):
    """Four-state source classification. retrieved_validated:
    True/False when files were retrieved from a provider and
    checked against the in-scope deployment; None = repo fetch
    (tree-verified) or not applicable."""
    files = [f for f in (source_files or []) if isinstance(f, dict)
             and str(f.get("content") or "").strip()]
    if files:
        if retrieved_validated is False:
            return RETRIEVED_NOT_VALIDATED
        return VALIDATED_READY
    if verified_records:
        return AVAILABLE_NOT_RETRIEVED
    # Structured on-chain scope with no verified-source record yet:
    # source may be available from a provider, not yet retrieved.
    if structured_entries:
        return AVAILABLE_NOT_RETRIEVED
    return NO_SOURCE


def source_state_key(*, repo_url="", fetch_status="", state="",
                     verified_records=None, source_files=None,
                     structured_entries=None):
    """Stable key over everything that makes source state change:
    repo, fetch status, state, verified records (address/chain/
    provider/hash), structured in-scope addresses, fetched file
    path+content hashes. A changed key = genuinely changed
    source evidence; dedupe must not skip it as same-state."""
    payload = {
        "repo_url": repo_url or "", "fetch_status": fetch_status or "",
        "state": state or "",
        "verified": sorted(
            [str(r.get("chain_id")), str(r.get("address")).lower(),
             str(r.get("verified_address") or r.get("address")).lower(),
             str(r.get("provider") or ""),
             str(r.get("source_hash") or "")]
            for r in (verified_records or [])),
        "structured": sorted(
            [str(e.get("chain_id")), str(e.get("address")).lower()]
            for e in (structured_entries or [])
            if isinstance(e, dict) and e.get("address")),
        "files": sorted(
            [str(f.get("path") or ""),
             _sha(f.get("content") or "")]
            for f in (source_files or []) if isinstance(f, dict)),
    }
    return _sha(json.dumps(payload, sort_keys=True))


def _parse_sourcify(chain_id, address, get):
    url = (f"https://sourcify.dev/server/v2/contract/"
           f"{chain_id}/{address}?fields=sources")
    status, text = get(url)
    if status != 200:
        return None, f"sourcify HTTP {status}"
    try:
        data = json.loads(text)
    except Exception:
        return None, "sourcify unparsable response"
    if data.get("match") not in ("exact_match", "match"):
        return None, f"sourcify no match ({data.get('match')!r})"
    # Source must correspond to the authorized deployment.
    if str(data.get("address") or "").lower() != address.lower() \
            or str(data.get("chainId")) != str(chain_id):
        return None, "sourcify address/chain mismatch vs in-scope entry"
    sources = data.get("sources") or {}
    files = []
    if isinstance(sources, dict):
        for path, body in sources.items():
            content = body.get("content") if isinstance(body, dict) \
                else body
            if content:
                files.append((str(path), str(content)))
    if not files:
        return None, "sourcify verified but returned no sources"
    return files, ""


def _parse_routescan(chain_id, address, get):
    if chain_id not in ROUTESCAN_CHAINS:
        return None, "routescan chain not covered (ETH/AVAX only)"
    url = (f"https://api.routescan.io/v2/network/mainnet/evm/{chain_id}"
           f"/etherscan/api?module=contract&action=getsourcecode"
           f"&address={address}")
    status, text = get(url)
    if status != 200:
        return None, f"routescan HTTP {status}"
    try:
        result = (json.loads(text).get("result") or [{}])[0]
    except Exception:
        return None, "routescan unparsable response"
    code = str(result.get("SourceCode") or "").strip()
    if not code:
        return None, "routescan empty SourceCode (not verified)"
    # Etherscan-style standard JSON input is wrapped in {{...}}.
    inner = code[1:-1] if code.startswith("{{") and \
        code.endswith("}}") else code
    try:
        parsed = json.loads(inner)
    except Exception:
        parsed = None
    files = []
    if isinstance(parsed, dict) and isinstance(
            parsed.get("sources"), dict):
        for path, body in parsed["sources"].items():
            content = body.get("content") if isinstance(body, dict) \
                else body
            if content:
                files.append((str(path), str(content)))
    if not files:
        name = str(result.get("ContractName") or "Contract")
        files = [(f"{name}.sol", code)]
    return files, ""


def _parse_blockscout(chain_id, address, get):
    host = _BLOCKSCOUT_HOSTS.get(chain_id)
    if not host:
        return None, "blockscout chain not covered"
    url = f"https://{host}/api/v2/smart-contracts/{address}"
    status, text = get(url)
    if status != 200:
        return None, f"blockscout HTTP {status}"
    try:
        data = json.loads(text)
    except Exception:
        return None, "blockscout unparsable response"
    if not data.get("is_verified"):
        return None, "blockscout is_verified false"
    files = []
    if data.get("source_code"):
        name = str(data.get("name") or "Contract")
        files.append((f"{name}.sol", str(data["source_code"])))
    for extra in data.get("additional_sources") or []:
        if isinstance(extra, dict) and extra.get("source_code"):
            files.append((str(extra.get("file_path") or "extra.sol"),
                          str(extra["source_code"])))
    if not files:
        return None, "blockscout verified but returned no source"
    return files, ""


_FETCHERS = {"sourcify": _parse_sourcify, "routescan": _parse_routescan,
             "blockscout": _parse_blockscout}


def fetch_verified_source_files(structured_entries, get=http_get_status,
                                max_contracts=MAX_CONTRACTS):
    """Fetch provider-verified source for in-scope structured
    entries. Entries with a Scanner verified record are tried
    first (record provider first); other structured entries are
    asked of the providers directly (Scanner per-scan cap may
    have left them unknown). Only provider-verified source for
    the exact in-scope address+chain is accepted.

    Returns {source_files, records, state, reason} where records
    name address/chain/provider/source_hash per contract tried.
    """
    entries, seen = [], set()
    for e in structured_entries or []:
        if not isinstance(e, dict) or not e.get("address") \
                or not e.get("chain_id"):
            continue
        key = (e["chain_id"], str(e["address"]).lower())
        if key in seen:
            continue
        seen.add(key)
        entries.append(e)
    # Verified-record entries first: known-good source first.
    entries.sort(key=lambda e: 0 if (e.get("source_verification")
                                     or {}).get("status") == "verified"
                 else 1)
    files, records, total = [], [], 0
    for entry in entries[:max_contracts]:
        chain_id, address = entry["chain_id"], str(entry["address"])
        sv = entry.get("source_verification") or {}
        fetch_addr = str(sv.get("verified_address") or address) \
            if sv.get("status") == "verified" else address
        providers = []
        if sv.get("provider") in _FETCHERS:
            providers.append(sv["provider"])
        providers += [p for p in ("sourcify", "routescan", "blockscout")
                      if p not in providers]
        got, errors = None, []
        for provider in providers:
            got_files, err = _FETCHERS[provider](
                chain_id, fetch_addr, get)
            if got_files:
                got = (provider, got_files)
                break
            errors.append(err)
        if not got:
            records.append({
                "address": address, "chain_id": chain_id,
                "verified_address": fetch_addr,
                "scanner_provider": sv.get("provider"),
                "scanner_status": sv.get("status") or "unknown",
                "retrieved": False, "validated": False,
                "errors": errors})
            continue
        provider, got_files = got
        contract_files, contract_bytes = [], 0
        for path, content in got_files:
            if len(files) + len(contract_files) >= MAX_FILES:
                break
            encoded = content.encode("utf-8", "replace")
            if len(encoded) > MAX_FILE_BYTES:
                content = encoded[:MAX_FILE_BYTES].decode(
                    "utf-8", "replace")
                encoded = content.encode("utf-8", "replace")
            if total + contract_bytes + len(encoded) > MAX_TOTAL_BYTES:
                break
            clean = path.lstrip("/").replace("\\", "/")
            if not clean.lower().endswith((".sol", ".vy")):
                clean += ".sol"
            contract_files.append({
                "path": f"verified/{chain_id}/{address}/{clean}",
                "content": content,
                "source_provider": provider,
                "source_address": address,
                "verified_address": fetch_addr,
                "chain_id": chain_id,
                "source_hash": _sha(content),
            })
            contract_bytes += len(encoded)
        if not contract_files:
            records.append({
                "address": address, "chain_id": chain_id,
                "verified_address": fetch_addr, "provider": provider,
                "retrieved": True, "validated": False,
                "errors": ["verified source exceeded fetch caps"]})
            continue
        files.extend(contract_files)
        total += contract_bytes
        records.append({
            "address": address, "chain_id": chain_id,
            "verified_address": fetch_addr, "provider": provider,
            "scanner_provider": sv.get("provider"),
            "scanner_status": sv.get("status") or "unknown",
            "retrieved": True, "validated": True,
            "file_count": len(contract_files),
            "source_hash": _sha("".join(
                f["source_hash"] for f in contract_files)),
            "files": [{"path": f["path"],
                       "source_hash": f["source_hash"]}
                      for f in contract_files]})
        if len(files) >= MAX_FILES or total >= MAX_TOTAL_BYTES:
            break
    validated = [r for r in records if r.get("validated")]
    if files and validated:
        state = VALIDATED_READY
        reason = (f"verified source retrieved+validated for "
                  f"{len(validated)} in-scope contract(s) via "
                  + ", ".join(sorted({r['provider']
                                      for r in validated})))
    elif entries:
        state = AVAILABLE_NOT_RETRIEVED
        reason = ("no provider-verified source retrieved for "
                  f"{len(entries)} in-scope contract(s)")
    else:
        state = NO_SOURCE
        reason = "no structured in-scope contracts to fetch source for"
    return {"source_files": files, "records": records,
            "state": state, "reason": reason}
