"""
BBB Fleet 2: Bounty Hunters — Target Intake (fix #6)
=====================================================
Resolves REAL target data for one bounty before any specialist runs:

- contract addresses from the program's own published scope
  (Immunefi `assets` — smart_contract entries carry explorer URLs with
  real 0x addresses; Solana program IDs from solscan/explorer asset URLs)
- actually fetched source code from the program's GitHub repo
  (bounded: a few files, capped bytes, via the public GitHub API)
- the repo's default-branch HEAD commit SHA, so Evidence records a real
  target_commit instead of "HEAD"

Fail-closed: every fetch failure is recorded in `notes` and the partial
result is returned. `resolvable` is False when neither a contract
address/program ID nor any fetched source file exists — the runner
skips such bounties instead of letting specialists invent a target.

Fix #9: repo resolution now also derives the repo from github.com
in-scope asset URLs and from a small curated mapping (each entry
verified against the live GitHub API before adoption); the target
carries `repo_source`, `chain` / `executable_chain` (from the asset
explorer hosts), and `availability` (UNAVAILABLE when nothing could be
resolved from the program's own sources).

Only stdlib is used (urllib). No secrets are sent anywhere except the
optional GITHUB_TOKEN to api.github.com for rate limits.
"""

import ast
import hashlib
import json
import os
import re
import threading
import time
import urllib.request
import urllib.error
from typing import Dict, List, Optional

from core.bounty_shared_config import GITHUB_TOKEN
from core import chain_registry
from core.repo_scoring import SIDE_REPO_TOKENS, side_repo_verdict
from core.scanner_scope import (
    checksum_address, normalize_structured_scope,
    verify_contracts as _verify_onchain_contracts)
from core.verified_source_fetch import (
    fetch_verified_source_files, source_state, source_state_key,
    verified_source_records)

ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"
# Boundaries both sides: a 41+ hex/alnum token is not an address.
ADDRESS_RE = re.compile(r"(?<![0-9a-zA-Z])0x[a-fA-F0-9]{40}(?![0-9a-zA-Z])")
BASE58_RE = re.compile(r"[1-9A-HJ-NP-Za-km-z]{32,44}")

# Bounds: 24 files, 64 KiB each, 768 KiB total (Fix15 excerpt bodies).
MAX_SOURCE_FILES = 24
MAX_FILE_BYTES = 64 * 1024
MAX_TOTAL_BYTES = 768 * 1024
# Dec 16 2026 (RootstockLabs gap 2): node-software languages included —
# powpeg-node is Java; with no .java here its repo fetched zero files
# and the attempt silently degraded to a template.
SOURCE_EXTENSIONS = (".sol", ".rs", ".py", ".ts", ".js", ".move", ".cairo", ".vy",
                     ".java", ".go", ".cpp", ".cc", ".h", ".hpp", ".cs",
                     ".rb", ".php", ".kt", ".scala")
CONTRACT_EXTENSIONS = (".sol", ".vy")
NODE_EXTENSIONS = (".java", ".go", ".cpp", ".cc", ".cs", ".rb", ".php",
                   ".kt", ".scala")
HTTP_TIMEOUT = 15

IMMUNEFI_API_URL = "https://immunefi.com/public-api/bounties.json"

# In-process cache: the Immunefi list is fetched at most once per run.
_immunefi_cache: Optional[list] = None
_immunefi_fetched = False

# Curated program -> repo mapping (fix #9). Every entry was verified
# against the live GitHub API on 2026-12-07 (repo exists, default branch
# noted) AND is adopted at intake only after _github_repo_exists()
# confirms it again — a renamed, deleted, or mistyped repo can never be
# claimed. Add entries only for programs whose official public repo you
# have verified; never guess a repo from a program name. Programs with
# no public repo (most Bugcrowd / disclose.io web programs) are honestly
# UNAVAILABLE, not mapped.
# Verified 2026-12-07: gmx-io/gmx-contracts (master),
# stargate-protocol/stargate (main), 0xProject/0x-monorepo (development),
# sky-ecosystem/dss (master). Deliberately NOT mapped: Spark (the
# scanner's sparkdotfi/spark-dev-docs is 404 and no verified contracts
# repo was found), USDT0 (no verified repo found).
CURATED_PROGRAM_REPOS = {
    "immunefi:gmx": "https://github.com/gmx-io/gmx-contracts",
    "immunefi:stargate": "https://github.com/stargate-protocol/stargate",
    "immunefi:sky": "https://github.com/sky-ecosystem/dss",
    "disclose:0x": "https://github.com/0xProject/0x-monorepo",
}

# Asset-URL host -> chain, from the chain registry (Dec 16 2026):
# explorer hosts for every registered chain incl. Rootstock/RSK.
# Executable = any resolved chain; the sandbox RPC is per-chain now.
# Unknown chain is never executable and never defaults to Base.
CHAIN_HOSTS = {}
for _cname, _cinfo in chain_registry.CHAINS.items():
    for _host in _cinfo["explorer_hosts"]:
        CHAIN_HOSTS[_host] = _cname
EXECUTABLE_CHAINS = tuple(chain_registry.CHAINS.keys())


# Fix21: HTTP failures were swallowed whole — a GitHub rate-limit
# 403, a 404, and a DNS failure all became the same "could not read
# repo" (Blade Dec 19 log: spark-dev-docs, ensdomains-landing,
# debridge-contracts-v1). Record the last status per thread so
# callers can say WHY, and rate limits can be waited out.
_http_local = threading.local()


def last_http_status() -> Optional[int]:
    return getattr(_http_local, "status", None)


def _http_get_json(url: str, headers: Optional[dict] = None):
    """GET + parse JSON. Returns parsed object or None on ANY failure.
    The HTTP status (or None for transport failure) is recorded in
    last_http_status(); Retry-After in _http_local.retry_after."""
    req = urllib.request.Request(
        url,
        headers=headers or {"User-Agent": "BBB-Fleet2-TargetIntake/1.0"},
        method="GET",
    )
    _http_local.status = None
    _http_local.retry_after = None
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
            _http_local.status = resp.status
            if resp.status != 200:
                return None
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        _http_local.status = e.code
        try:
            retry = e.headers.get("Retry-After") if e.headers else None
            _http_local.retry_after = float(retry) if retry else None
        except (TypeError, ValueError):
            _http_local.retry_after = None
        return None
    except Exception:
        return None


def _http_get_text(url: str, headers: Optional[dict] = None):
    """GET + return body text, or None on ANY failure."""
    req = urllib.request.Request(
        url,
        headers=headers or {"User-Agent": "BBB-Fleet2-TargetIntake/1.0"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
            if resp.status != 200:
                return None
            return resp.read().decode("utf-8", errors="replace")
    except Exception:
        return None


def _github_headers() -> dict:
    headers = {
        "User-Agent": "BBB-Fleet2-TargetIntake/1.0",
        "Accept": "application/vnd.github+json",
    }
    if GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    return headers


def _parse_github_repo(repo_url: str):
    """'https://github.com/owner/repo' -> (owner, repo) or (None, None)."""
    if not repo_url:
        return None, None
    m = re.match(r"https?://github\.com/([^/\s]+)/([^/\s#?]+)", repo_url.strip())
    if not m:
        return None, None
    return m.group(1), re.sub(r"\.git$", "", m.group(2))


def _github_repo_exists(owner: str, repo: str) -> bool:
    """True only when the GitHub API can read the repo (fix #9).

    The curated mapping is adopted only through this check, so a
    renamed / deleted / mistyped repo is never claimed as a target.
    """
    if not owner or not repo:
        return False
    meta = _http_get_json(
        f"https://api.github.com/repos/{owner}/{repo}", _github_headers()
    )
    return isinstance(meta, dict) and bool(meta.get("full_name"))


def _repo_url_from_link(url: str) -> str:
    """Normalize any github.com link (repo, blob, tree, org page) to a
    repo root URL, or '' when it is not a repo link.

    Blob/tree links (e.g. .../sky-ecosystem/dss/blob/master/src/dai.sol)
    collapse to the repo root; org-only links (no second segment) are
    NOT repos and return ''. Mirrors the scanner's normalization.
    """
    if not url:
        return ""
    m = re.match(r"https?://github\.com/([^/\s]+)/([^/\s#?]+)", url.strip())
    if not m:
        return ""
    owner, repo = m.group(1), re.sub(r"\.git$", "", m.group(2))
    if owner.lower() in ("settings", "orgs", "marketplace", "features",
                         "pricing", "about", "security"):
        return ""
    return f"https://github.com/{owner}/{repo}"



# Generic words that carry no repo-identity signal when matching an
# org's repos against in-scope asset names. Dropping them is what
# stops "Origin Protocol" matching every repo with "protocol" in it.
_ORG_MATCH_STOPWORDS = {
    "protocol", "protocols", "network", "finance", "financial", "labs",
    "lab", "contract", "contracts", "smart", "token", "tokens", "view",
    "proxy", "implementation", "impl", "mainnet", "testnet", "the",
    "and", "for", "app", "apps", "platform", "system", "core",
    "vault", "pool", "market", "markets", "exchange", "bridge",
    "staking", "governance", "dao", "foundation", "official",
}


def _github_org_from_link(url: str) -> str:
    """'https://github.com/OriginProtocol' -> org URL, or ''.

    Org-only links are NOT repos (see _repo_url_from_link); they are
    kept separately so intake can list the org's repos and match one
    against the program's in-scope assets instead of giving up.
    """
    if not url:
        return ""
    m = re.match(r"https?://github\.com/([^/\s#?]+)/?\s*$", url.strip())
    if not m:
        return ""
    org = m.group(1)
    if org.lower() in ("settings", "orgs", "marketplace", "features",
                       "pricing", "about", "security", "sponsors",
                       "topics", "collections", "explore"):
        return ""
    return f"https://github.com/{org}"


# Fix21 (Blade Dec 19 log): org matching adopted website repos
# (OriginProtocol/origin-website score 150, Synthetixio/
# synthetix-website) over contract repos because "Origin Website"
# is a published in-scope asset and asset scores stacked, while
# Solidity language was worth only +5. A website/docs/audit repo
# is never the code a specialist can audit, however well its name
# matches a website asset. These name tokens make a repo
# ineligible for org adoption; code tokens/language break toward
# the contracts repo instead.
_NON_CODE_REPO_TOKENS = {
    "website", "landing", "homepage", "docs", "doc", "documentation",
    "audit", "audits", "reports", "report", "bugbounty", "bounty",
    "bounties", "security", "blog", "frontend", "marketing",
    "whitepaper", "brand", "design", "site", "advisories",
    "disclosure", "policy", "guides", "tutorials",
}
_CODE_REPO_TOKENS = {
    "contracts", "contract", "core", "protocol", "vault", "vaults",
    "pool", "pools", "token", "tokens", "bridge", "lending",
    "staking", "governance", "periphery", "v2", "v3", "v4",
}
# Assets naming a website/docs surface are scope, but they are not
# evidence for adopting a code repo and must not score.
_NON_CODE_ASSET_TOKENS = {
    "website", "landing", "homepage", "docs", "documentation",
    "blog", "frontend", "marketing", "whitepaper",
}
_CODE_LANGUAGES = {"solidity", "rust", "vyper", "move", "cairo"}
_WEB_LANGUAGES = {"html", "css", "scss"}


def _raw_name_tokens(text) -> set:
    """All name tokens, no stopword removal (code/non-code signal)."""
    text = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", str(text or ""))
    return {tok for tok in re.split(r"[^A-Za-z0-9]+", text.lower())
            if len(tok) >= 2}


def _name_tokens(text) -> set:
    """Significant identity tokens of a program/asset/repo name.

    Splits camelCase and separators, lowercases, drops stopwords and
    1-char tokens. 'OriginDollar' -> {'origin', 'dollar'};
    'origin-dollar-contracts' -> {'origin', 'dollar'}.
    """
    text = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", str(text or ""))
    tokens = set()
    for tok in re.split(r"[^A-Za-z0-9]+", text.lower()):
        if len(tok) >= 2 and tok not in _ORG_MATCH_STOPWORDS:
            tokens.add(tok)
    return tokens


def match_org_repo(repos, asset_names, program_name=""):
    """Match an org's repo list against in-scope asset names.

    Returns (repo_url, reason). Adoption bar is deliberately high —
    never fabricate a repo:
    - a repo matches an asset when every significant token of the
      asset name appears in the repo name (exact identity, modulo
      separators/stopwords), or the concatenated asset name equals
      the concatenated repo name;
    - program-name tokens alone never adopt a repo (every repo in
      the org shares the program brand); they only break toward a
      repo whose name is exactly the program name;
    - archived repos are excluded; forks are deprioritised;
    - the best match must be UNIQUE. A tie is ambiguous and adopts
      nothing (repo_resolution=org_unmatched), however tempting.
    """
    candidates = []
    for repo in repos or []:
        if not isinstance(repo, dict):
            continue
        full = str(repo.get("full_name") or "").strip()
        name = str(repo.get("name") or "").strip()
        if not name and "/" in full:
            name = full.split("/", 1)[1]
        if not name or repo.get("archived"):
            continue
        html = str(repo.get("html_url") or "").strip()
        if not html and full:
            html = f"https://github.com/{full}"
        if not _repo_url_from_link(html):
            continue
        raw_tokens = _raw_name_tokens(name)
        candidates.append({
            "name": name, "url": _repo_url_from_link(html),
            "tokens": _name_tokens(name),
            "raw_tokens": raw_tokens,
            # Fix21: website/docs/audit-named repos are ineligible
            # for org adoption — they are not auditable code,
            # however well they match a website asset.
            "non_code": bool(raw_tokens & _NON_CODE_REPO_TOKENS),
            "concat": re.sub(r"[^a-z0-9]", "", name.lower()),
            "fork": bool(repo.get("fork")),
            "language": str(repo.get("language") or "").lower(),
        })
    if not candidates:
        return "", "org_unmatched: org has no public non-archived repos listed"

    asset_token_sets = []
    for asset in asset_names or []:
        # Fix21: website/docs assets never score toward adopting a
        # code repo ("Origin Website" adopted origin-website).
        if _raw_name_tokens(asset) & _NON_CODE_ASSET_TOKENS:
            continue
        toks = _name_tokens(asset)
        if toks:
            asset_token_sets.append((str(asset), toks,
                                     re.sub(r"[^a-z0-9]", "",
                                            str(asset).lower())))
    program_tokens = _name_tokens(program_name)
    program_concat = re.sub(r"[^a-z0-9]", "", str(program_name or "").lower())

    scored = []
    non_code_matches = []
    side_repo_matches = []
    for cand in candidates:
        # Best asset score + small corroboration, never a stack:
        # brand-token assets ("Origin Governance" -> {origin})
        # matched every origin-* repo and inflated website repos
        # to 150. Additional matched assets add at most +20.
        asset_scores = []
        matched_assets = []
        for asset, toks, concat in asset_token_sets:
            if concat and concat == cand["concat"]:
                asset_scores.append(100)
                matched_assets.append(asset)
            elif toks and toks.issubset(cand["tokens"]):
                asset_scores.append(40 + 10 * len(toks))
                matched_assets.append(asset)
        score = 0
        if asset_scores:
            asset_scores.sort(reverse=True)
            score = asset_scores[0] + min(20, 10 * (len(asset_scores) - 1))
        if program_concat and program_concat == cand["concat"]:
            score += 60
        elif program_tokens and program_tokens == cand["tokens"]:
            score += 60
        if not score:
            continue
        if cand["non_code"]:
            non_code_matches.append(cand["name"])
            continue
        # Fix29: side repos (governance/adapters/metadata) are
        # ineligible unless exempted by an in-scope contract name
        # or core identity -- this overrides the governance +30
        # code-token bonus below. Scope-named URLs
        # (scope_repo_candidates) are NOT filtered: published scope
        # naming the repo is evidence, org-list matching is not.
        verdict = side_repo_verdict(cand["name"], asset_names,
                                    program_name)
        if not verdict["eligible"]:
            side_repo_matches.append(
                f"{cand['name']} ({verdict['reason']})")
            continue
        score += verdict["score_delta"]
        # Fix21: code evidence must outweigh name coincidence. A
        # side token itself (governance) earns no code bonus.
        code_tokens = cand["raw_tokens"] & _CODE_REPO_TOKENS
        if verdict["is_side_repo"]:
            code_tokens -= SIDE_REPO_TOKENS
        if code_tokens:
            score += 30
        if cand["language"] in _CODE_LANGUAGES:
            score += 25
        elif cand["language"] in _WEB_LANGUAGES:
            score -= 20
        if cand["fork"]:
            score -= 25
        scored.append((score, cand, matched_assets))
    if not scored:
        if side_repo_matches and not non_code_matches:
            return "", ("org_unmatched: only side repo(s) matched "
                        "in-scope assets ("
                        + "; ".join(side_repo_matches[:3])
                        + "); adopting none")
        if non_code_matches:
            return "", ("org_unmatched: only website/docs/audit-named "
                        "repo(s) matched in-scope assets ("
                        + ", ".join(non_code_matches[:3])
                        + "); not auditable code, adopting none")
        return "", ("org_unmatched: no org repo name matches any "
                    "in-scope asset name")
    scored.sort(key=lambda item: -item[0])
    best_score, best, matched = scored[0]
    if best_score < 50:
        return "", (f"org_unmatched: best org repo match "
                    f"{best['name']} scored {best_score} (< 50 bar)")
    tied = [c for s, c, _ in scored if s == best_score]
    if len(tied) > 1:
        return "", ("org_unmatched: ambiguous org repo match — "
                    + ", ".join(c["name"] for c in tied)
                    + f" tie at score {best_score}; adopting none")
    return best["url"], (
        f"org repo matched in-scope asset(s) "
        f"{', '.join(matched) or program_name} -> {best['url']} "
        f"(score {best_score})")


def resolve_github_org_repo(org_url, asset_names, program_name="",
                            fetch_json=None):
    """List an org/user's public repos via the GitHub API and match.

    Returns (repo_url, reason); repo_url is '' unless match_org_repo
    adopts a unique verified match. Any API failure is an honest
    org_unmatched, never a guessed repo.
    """
    org_link = _github_org_from_link(org_url)
    if not org_link:
        return "", f"org_unmatched: not a GitHub org link: {org_url!r}"
    org = org_link.rsplit("/", 1)[-1]
    fetch = fetch_json or (lambda url: _http_get_json(url, _github_headers()))
    repos = None
    for endpoint in (f"https://api.github.com/orgs/{org}/repos"
                     f"?per_page=100&type=public",
                     f"https://api.github.com/users/{org}/repos"
                     f"?per_page=100&type=public"):
        data = fetch(endpoint)
        if isinstance(data, list) and data:
            repos = data
            break
    if repos is None:
        return "", (f"org_unmatched: GitHub API could not list repos "
                    f"for {org} (org and user endpoints failed/empty)")
    return match_org_repo(repos, asset_names, program_name)


def _chain_from_url(url: str) -> str:
    """Chain implied by an asset URL's explorer host, or ''."""
    return chain_registry.chain_from_url(url)


def _extract_addresses(text: str) -> List[str]:
    """All distinct non-zero 0x addresses in `text`, in first-seen order."""
    seen, seen_lower = [], set()
    for addr in ADDRESS_RE.findall(text or ""):
        if addr.lower() == ZERO_ADDRESS.lower() \
                or addr.lower() in seen_lower:
            continue
        seen_lower.add(addr.lower())
        seen.append(checksum_address(addr))
    return seen


def _extract_solana_program_ids(text: str) -> List[str]:
    """Program IDs from solscan / Solana explorer asset URLs only.

    Free-text base58 matching is deliberately NOT used: 32–44 char
    base58 strings appear in hashes and IDs everywhere and would be
    false positives. Only explicit explorer account URLs count.
    """
    ids = []
    for m in re.finditer(
        r"(?:solscan\.io/account/|explorer\.solana\.com/address/)([1-9A-HJ-NP-Za-km-z]{32,44})",
        text or "",
    ):
        if m.group(1) not in ids:
            ids.append(m.group(1))
    return ids


def _get_immunefi_entry(slug: str) -> Optional[dict]:
    """The Immunefi bounties.json entry for `slug`, fetched once per run."""
    global _immunefi_cache, _immunefi_fetched
    if not _immunefi_fetched:
        _immunefi_fetched = True
        data = _http_get_json(IMMUNEFI_API_URL)
        _immunefi_cache = data if isinstance(data, list) else None
    if not _immunefi_cache:
        return None
    for item in _immunefi_cache:
        if isinstance(item, dict) and item.get("slug") == slug:
            return item
    return None


def _http_get_json_retry(url, headers=None, attempts=3):
    """GET JSON with retries — a transient GitHub failure must not
    silently become 'no source' (gap 2). Fix21: 403/429 rate limits
    wait out Retry-After (bounded 30s) instead of retrying instantly
    into the same limit; 404 is final and never retried."""
    for attempt in range(attempts):
        data = _http_get_json(url, headers)
        if data is not None:
            return data
        status = last_http_status()
        if status == 404:
            return None
        if attempt < attempts - 1:
            wait = 1.0
            if status in (403, 429):
                retry_after = getattr(_http_local, "retry_after", None)
                wait = min(30.0, retry_after) if retry_after else 5.0
            time.sleep(wait)
    return None


def _github_failure_reason(owner, repo, what="read repo"):
    """Why a GitHub API read failed, with status + token presence.
    Token value is never printed, only whether one was sent."""
    status = last_http_status()
    token_note = "token present" if GITHUB_TOKEN else "NO GITHUB_TOKEN"
    if status in (403, 429):
        return (f"GitHub API rate-limited ({status}, {token_note}) "
                f"could not {what} {owner}/{repo}; source unverified")
    if status == 404:
        return (f"GitHub API 404 ({token_note}): repo {owner}/{repo} "
                f"not found or private; source unverified")
    if status:
        return (f"GitHub API HTTP {status} ({token_note}) could not "
                f"{what} {owner}/{repo}; source unverified")
    return (f"GitHub API transport failure ({token_note}) could not "
            f"{what} {owner}/{repo}; source unverified")


def _fetch_file_content(owner, repo, branch, path, headers):
    """Raw file via raw.githubusercontent, falling back to the
    contents API (Accept: raw) — alternate fetch path (gap 2)."""
    raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}"
    content = _http_get_text(raw_url)
    if content is not None:
        return content
    alt_headers = dict(headers)
    alt_headers["Accept"] = "application/vnd.github.raw+json"
    return _http_get_text(
        f"https://api.github.com/repos/{owner}/{repo}/contents/{path}"
        f"?ref={branch}", alt_headers)


# ---------------------------------------------------------------------------
# Policy/docs-only repo gate (Grafana bugbounty, Dec 17 2026)
#
# grafana/bugbounty is 4 markdown files: the program's policy repo,
# not its code. It passed the scanner's repo-URL check, was assigned
# to the Minter, and staged a wasted non-PASS report (no_supported_
# source, 0 trials, no hashes). A repo URL is NOT source. Before any
# specialist is assigned or an attempt slot consumed, the repo tree
# must be checked for supported source; a policy/docs-only repo is
# resolved to a real code repo named in the program's own scope when
# possible, else the bounty is not picked — no non-PASS report.
# ---------------------------------------------------------------------------

# Repo names that are policy/docs by convention. A name is only a
# hint (it triggers scope-repo resolution when the tree cannot be
# read); the tree verdict below is authoritative — a repo named
# "docs" that contains real code passes, and a repo named
# "contracts" containing only markdown does not.
POLICY_DOCS_REPO_NAMES = {
    "bugbounty", "bug-bounty", "bug_bounty", "bounty", "bounties",
    "security", "security-policy", "responsible-disclosure",
    "disclosure", ".github", "docs", "doc", "documentation",
    "security-advisories", "advisories",
}

# Source under these top-level dirs is repo automation / examples,
# not the program's code: a .py helper in .github/scripts or a
# docs/ example must not make a policy repo look like a code repo.
_NON_CODE_TOP_DIRS = {".github", "docs", "doc", "documentation"}


def is_policy_docs_repo(repo_url: str) -> bool:
    """True when the repo NAME is a policy/docs convention name.
    Fix21: also website/landing/audit-reports style names
    (origin-website, usdt0-audit-reports) — same not-code signal,
    triggers scope-repo resolution when the tree cannot be read."""
    _owner, repo = _parse_github_repo(repo_url or "")
    if not repo:
        return False
    if repo.lower() in POLICY_DOCS_REPO_NAMES:
        return True
    return bool(_raw_name_tokens(repo) & _NON_CODE_REPO_TOKENS)


def classify_repo_tree(tree_entries) -> dict:
    """Classify a GitHub recursive-tree listing by supported source.

    Returns {has_supported_source, supported_paths,
    supported_file_count, tree_file_count, extensions, docs_only}.
    Supported = a non-empty blob with a SOURCE_EXTENSIONS suffix
    outside .github/docs automation dirs. docs_only = files exist
    but none is supported source (the Grafana 4×.md shape).
    """
    ext_counts: Dict[str, int] = {}
    supported: List[str] = []
    file_count = 0
    for e in tree_entries or []:
        if not isinstance(e, dict) or e.get("type") != "blob":
            continue
        path = e.get("path")
        if not isinstance(path, str) or not path:
            continue
        file_count += 1
        name = path.rsplit("/", 1)[-1]
        if "." in name:
            ext = "." + name.rsplit(".", 1)[-1].lower()
            ext_counts[ext] = ext_counts.get(ext, 0) + 1
        size = e.get("size")
        if size is not None and not (isinstance(size, (int, float))
                                     and size > 0):
            continue
        top = path.split("/", 1)[0].lower()
        if top in _NON_CODE_TOP_DIRS:
            continue
        if path.lower().endswith(SOURCE_EXTENSIONS):
            supported.append(path)
    return {
        "has_supported_source": bool(supported),
        "supported_paths": supported,
        "supported_file_count": len(supported),
        "tree_file_count": file_count,
        "extensions": dict(sorted(ext_counts.items(),
                                  key=lambda kv: -kv[1])[:12]),
        "docs_only": bool(file_count) and not supported,
    }


# --- Repo-tree file cache (Fix29) ---
# Between Actions runs the workspace is ephemeral, so the cache
# only persists when the workflow restores it (actions/cache on
# .cache/fleet2) AND FLEET2_CACHE_DIR points there. Opt-in by env
# so tests/local runs never read a stale tree by accident. Only
# successful tree listings are cached, with a TTL; failures and
# truncated-with-no-source verdicts are never served from cache
# as proof (truncated flag is stored and re-evaluated by callers).
_TREE_CACHE_TTL = float(os.environ.get("FLEET2_TREE_CACHE_TTL", "21600"))


def _tree_cache_dir():
    return os.environ.get("FLEET2_CACHE_DIR", "").strip()


def _tree_cache_path(owner, repo, branch):
    key = hashlib.sha256(
        f"{owner}/{repo}@{branch}".lower().encode()).hexdigest()
    return os.path.join(_tree_cache_dir(), f"tree-{key}.json")


def _github_tree(owner, repo, branch, fetch, use_cache):
    """Recursive tree dict via cache (when enabled) or fetch().
    Returns (tree_or_None, cache_hit)."""
    path = _tree_cache_path(owner, repo, branch) if use_cache else ""
    if path and _tree_cache_dir():
        try:
            with open(path) as fh:
                cached = json.load(fh)
            if time.time() - float(cached.get("fetched_at") or 0) \
                    <= _TREE_CACHE_TTL and isinstance(
                        cached.get("tree"), dict):
                return cached["tree"], True
        except Exception:
            pass  # unreadable/expired cache: refetch, never fail
    tree = fetch(f"https://api.github.com/repos/{owner}/{repo}"
                 f"/git/trees/{branch}?recursive=1")
    if path and _tree_cache_dir() and isinstance(tree, dict) \
            and isinstance(tree.get("tree"), list):
        try:
            os.makedirs(_tree_cache_dir(), exist_ok=True)
            tmp = path + ".tmp"
            with open(tmp, "w") as fh:
                json.dump({"owner": owner, "repo": repo,
                           "branch": branch, "fetched_at": time.time(),
                           "tree": tree}, fh)
            os.replace(tmp, path)
        except Exception:
            pass  # cache write failure never blocks intake
    return tree, False


def verify_repo_source(repo_url: str, fetch_json=None) -> dict:
    """Tree-check one repo for supported source (scanner/intake gate).

    Returns {status, repo_url, reason, supported_file_count,
    supported_files (sample), tree_file_count, extensions,
    docs_only, policy_docs_repo, default_branch} where status is:
      verified_source     tree contains supported source files
      no_supported_source tree read OK, no supported source
                          (policy/docs-only repo — not picked
                          unless scope names a real code repo)
      fetch_failed        tree could not be read / was truncated
                          with no supported source in the partial
                          listing (inconclusive, never claimed
                          docs-only)
      not_a_repo          not a github.com owner/repo URL
    `fetch_json(url) -> dict|None` is injectable for tests.
    """
    result = {
        "status": "fetch_failed", "repo_url": repo_url or "",
        "reason": "", "supported_file_count": 0, "supported_files": [],
        "tree_file_count": 0, "extensions": {}, "docs_only": False,
        "policy_docs_repo": is_policy_docs_repo(repo_url or ""),
        "default_branch": "",
    }
    owner, repo = _parse_github_repo(repo_url or "")
    if not owner:
        result["status"] = "not_a_repo"
        result["reason"] = f"not a github.com repo URL: {repo_url!r}"
        return result
    result["repo_url"] = f"https://github.com/{owner}/{repo}"
    fetch = fetch_json or (
        lambda url: _http_get_json_retry(url, _github_headers()))
    meta = fetch(f"https://api.github.com/repos/{owner}/{repo}")
    if not isinstance(meta, dict):
        result["reason"] = (
            _github_failure_reason(owner, repo) if fetch_json is None
            else f"GitHub API could not read repo {owner}/{repo}; "
                 f"source unverified")
        return result
    branch = meta.get("default_branch") or "main"
    result["default_branch"] = branch
    # Injectable fetch (tests) bypasses the file cache entirely.
    tree, cache_hit = _github_tree(owner, repo, branch, fetch,
                                   use_cache=fetch_json is None)
    result["tree_cache_hit"] = cache_hit
    if not isinstance(tree, dict) or not isinstance(tree.get("tree"), list):
        result["reason"] = (
            _github_failure_reason(owner, repo, "list repo tree for")
            if fetch_json is None
            else f"GitHub API could not list repo tree for "
                 f"{owner}/{repo}; source unverified")
        return result
    classified = classify_repo_tree(tree["tree"])
    result.update({
        "supported_file_count": classified["supported_file_count"],
        "supported_files": classified["supported_paths"][:8],
        "tree_file_count": classified["tree_file_count"],
        "extensions": classified["extensions"],
        "docs_only": classified["docs_only"],
    })
    if classified["has_supported_source"]:
        result["status"] = "verified_source"
        result["reason"] = (
            f"repo {owner}/{repo} tree contains "
            f"{classified['supported_file_count']} supported source "
            f"file(s), e.g. {classified['supported_paths'][0]}")
        return result
    if tree.get("truncated"):
        # A truncated partial tree with no source seen proves
        # nothing about the rest of the repo.
        result["reason"] = (
            f"repo {owner}/{repo} tree listing was truncated and "
            f"the partial listing shows no supported source; "
            f"inconclusive, not claimed docs-only")
        return result
    top = ", ".join(f"{k}×{v}" for k, v in
                    list(classified["extensions"].items())[:6]) or "none"
    result["status"] = "no_supported_source"
    result["reason"] = (
        f"repo {owner}/{repo} is policy/docs-only: tree has "
        f"{classified['tree_file_count']} file(s) ({top}) and no "
        f"supported source files")
    return result


def scope_repo_candidates(texts, exclude=()) -> List[str]:
    """Real-code repo candidates named in the program's own scope.

    Extracts github.com owner/repo URLs from scope/asset text,
    dropping the excluded repo(s), policy/docs-named repos, and
    reserved GitHub owners. Order preserved, deduped. These are the
    only repos a docs-only program may be resolved to — a code repo
    is never guessed from the program/org name.
    """
    excluded = {_repo_url_from_link(u).lower() for u in (exclude or []) if u}
    candidates: List[str] = []
    for text in texts or []:
        for m in re.finditer(
                r"github\.com/([A-Za-z0-9_.\-]+)/([A-Za-z0-9_.\-]+)",
                str(text or "")):
            owner, repo = m.group(1), re.sub(r"\.git$", "", m.group(2))
            repo = repo.rstrip(".,);\"'")
            if not repo or owner.lower() in (
                    "settings", "orgs", "marketplace", "features",
                    "pricing", "about", "security", "sponsors",
                    "topics", "collections", "explore", "github",
                    "actions", "apps", "login", "join", "search"):
                continue
            if repo.lower() in ("sponsors", "followers", "following",
                                "repositories", "issues", "pulls"):
                continue
            url = f"https://github.com/{owner}/{repo}"
            if url.lower() in excluded or is_policy_docs_repo(url):
                continue
            if url not in candidates:
                candidates.append(url)
    return candidates


_FETCH_DEPRIORITIZED = (
    ({"archive", "archived", "legacy", "deprecated", "old", "backup"}, -80),
    ({"script", "scripts", "deploy", "deployments", "migrations"}, -70),
    ({"test", "tests", "spec", "fixtures", "__tests__"}, -70),
    ({"mock", "mocks", "fake", "stub", "stubs"}, -70),
    ({"interface", "interfaces"}, -60),
    ({"node_modules", "vendor", "third_party"}, -70),
    ({"lib", "libs"}, -25),
    # Fix26: scaffolding trees (mirror of source_analysis ranking).
    ({"test-purposes", "test_purposes", "testhelpers", "test-helpers",
      "testutils", "test-utils"}, -70),
    ({"sepolia", "goerli", "holesky", "testnet", "testnets",
      "devnet", "localnet"}, -60),
    ({"tooling", "tools", "harness", "harnesses", "example",
      "examples", "demo", "demos", "sample", "samples", "tasks"}, -50),
    ({"upgrade", "upgrades", "governance-scripts", "votes",
      "omnibus"}, -35),
)
_FETCH_SCAFFOLD_STEMS = ("migrations", "harness", "deployer",
                         "voterscript", "votescript", "upgradetemplate",
                         "faucet")


def _scope_tokens_for_fetch(asset_names=None, scope=None):
    """Normalized in-scope name tokens for fetch ranking (Fix16)."""
    tokens = set()
    entries = list(asset_names or [])
    for item in scope or []:
        text = str(item or "")
        entries.extend(re.findall(r"[\w./-]+\.(?:sol|vy|rs|move)\b", text))
        entries.extend(re.findall(r"\b[A-Z][a-z]+(?:[A-Z][a-z0-9]+)+\b", text))
    for entry in entries:
        base = str(entry or "").replace("\\", "/").rsplit("/", 1)[-1]
        if "." in base:
            base = base.rsplit(".", 1)[0]
        whole = re.sub(r"[^a-z0-9]", "", base.lower())
        if len(whole) >= 3:
            tokens.add(whole)
        tokens.update(t for t in _name_tokens(base) if len(t) >= 4)
    return tokens


def rank_fetch_candidates(paths, asset_names=None, scope=None,
                          sizes=None):
    """Scope-ranked fetch order (Fix16, replaces alphabetical).

    In-scope asset-name match dominates; archive/script/test/mock/
    interface/vendor/old-version trees sink. Alphabetical within a
    tier meant 30 A*.sol files fetched and the in-scope ZVault.sol
    never was (e2e audit). Returns [(path, score, reasons)] best
    first, deterministic tie-break by path.
    """
    tokens = _scope_tokens_for_fetch(asset_names, scope)
    sizes = sizes or {}
    ranked = []
    for path in paths or []:
        components = [c for c in str(path).split("/") if c]
        low = [c.lower() for c in components]
        stem = components[-1].rsplit(".", 1)[0] if components else ""
        stem_norm = re.sub(r"[^a-z0-9]", "", stem.lower())
        score, reasons = 0, []
        if stem_norm and stem_norm in tokens:
            score += 100; reasons.append("in-scope asset name")
        elif stem_norm and any(len(t) >= 5 and t in stem_norm
                               for t in tokens):
            score += 60; reasons.append("in-scope name substring")
        if any(re.sub(r"[^a-z0-9]", "", c) in tokens for c in low[:-1]):
            score += 40; reasons.append("in-scope name in path")
        for names, penalty in _FETCH_DEPRIORITIZED:
            if any(c in names for c in low):
                score += penalty; reasons.append(sorted(names)[0] + " tree")
        if any(re.match(r"^v?\d+(?:\.\d+){1,3}$", c) for c in low[:-1]):
            score -= 70; reasons.append("old-version tree")
        if stem.lower().endswith((".t", "test", "tests")) and len(stem) > 4:
            score -= 70; reasons.append("test file")
        if re.match(r"^I[A-Z]", stem):
            score -= 50; reasons.append("interface-style name")
        if any(stem_norm == t or stem_norm.endswith(t)
               for t in _FETCH_SCAFFOLD_STEMS):
            score -= 60; reasons.append("scaffolding file name")
        if any(c in ("contracts", "src", "programs", "program")
               for c in low[:-1]):
            score += 10; reasons.append("source tree")
        size = sizes.get(path)
        if isinstance(size, (int, float)) and size > MAX_FILE_BYTES:
            score -= 10; reasons.append("oversize (truncated at fetch)")
        ranked.append((path, score, reasons))
    ranked.sort(key=lambda item: (-item[1], item[0]))
    return ranked


def _fetch_repo_source_files(repo_url: str, notes: List[str],
                             asset_names=None, scope=None):
    """
    Fetch a bounded set of source files from a public GitHub repo.
    Returns (source_files, head_commit_sha, fetch_info) where
    fetch_info = {"status", "reason", "extensions"}:
      status: fetched | fetch_failed | no_supported_source
      reason: explicit whenever source_files is empty (gap 2 — a
        resolvable repo with empty source must say why, never be
        silent template fodder)
      extensions: top file-extension counts from the repo tree
    """
    info = {"status": "fetch_failed", "reason": "", "extensions": {}}
    owner, repo = _parse_github_repo(repo_url)
    if not owner:
        info["reason"] = f"repo_url is not a github.com URL: {repo_url}"
        notes.append(info["reason"])
        return [], "", info

    headers = _github_headers()
    repo_meta = _http_get_json_retry(
        f"https://api.github.com/repos/{owner}/{repo}", headers)
    if not isinstance(repo_meta, dict):
        info["reason"] = _github_failure_reason(owner, repo) + " after retry"
        notes.append(info["reason"])
        return [], "", info
    default_branch = repo_meta.get("default_branch") or "main"

    head_sha = ""
    commit_meta = _http_get_json(
        f"https://api.github.com/repos/{owner}/{repo}/commits/{default_branch}",
        headers)
    if isinstance(commit_meta, dict) and commit_meta.get("sha"):
        head_sha = commit_meta["sha"]

    tree, cache_hit = _github_tree(
        owner, repo, default_branch,
        lambda url: _http_get_json_retry(url, headers),
        use_cache=True)
    info["tree_cache_hit"] = cache_hit
    if not isinstance(tree, dict) or not isinstance(tree.get("tree"), list):
        info["reason"] = (_github_failure_reason(
            owner, repo, "list repo tree for") + " after retry")
        notes.append(info["reason"])
        return [], head_sha, info

    # Tree check (Grafana gate): supported source outside
    # .github/docs automation dirs, or this repo is policy/docs-only
    # and must not consume a specialist/attempt.
    classified = classify_repo_tree(tree["tree"])
    info["extensions"] = classified["extensions"]
    info["supported_file_count"] = classified["supported_file_count"]
    info["tree_file_count"] = classified["tree_file_count"]
    info["docs_only"] = classified["docs_only"]
    info["policy_docs_repo"] = is_policy_docs_repo(repo_url)

    candidates = list(classified["supported_paths"])
    if not candidates:
        top = ", ".join(f"{k}×{v}" for k, v in
                        list(info["extensions"].items())[:6]) or "none"
        if tree.get("truncated"):
            info["status"] = "fetch_failed"
            info["reason"] = (
                f"repo {owner}/{repo} tree listing was truncated "
                f"and the partial listing shows no supported source "
                f"(extensions: {top}); inconclusive, not claimed "
                f"docs-only")
        else:
            info["status"] = "no_supported_source"
            info["reason"] = (
                f"repo {owner}/{repo} is policy/docs-only: tree has "
                f"{classified['tree_file_count']} file(s) ({top}) and "
                f"no supported source files "
                f"{SOURCE_EXTENSIONS} outside .github/docs")
        notes.append(info["reason"])
        return [], head_sha, info
    sizes = {e.get("path"): e.get("size") for e in tree["tree"]
             if isinstance(e, dict)}
    ranked = rank_fetch_candidates(candidates, asset_names, scope, sizes)
    info["fetch_ranking"] = [
        {"path": path, "score": score, "reasons": reasons}
        for path, score, reasons in ranked[:MAX_SOURCE_FILES]]
    candidates = [path for path, _score, _reasons
                  in ranked[:MAX_SOURCE_FILES]]

    source_files = []
    total = 0
    failures = []
    for path in candidates:
        content = _fetch_file_content(owner, repo, default_branch, path, headers)
        if content is None:
            failures.append(path)
            notes.append(f"could not fetch {path} (raw + contents API)")
            continue
        content = content[:MAX_FILE_BYTES]
        total += len(content)
        if total > MAX_TOTAL_BYTES:
            break
        source_files.append({"path": path, "content": content})

    if source_files:
        info["status"] = "fetched"
        info["reason"] = ""
    else:
        info["status"] = "fetch_failed"
        info["reason"] = (
            f"all {len(candidates)} candidate source files from "
            f"{owner}/{repo} failed to fetch via raw and contents API: "
            f"{', '.join(failures[:4])}")
        notes.append(info["reason"])
    return source_files, head_sha, info


# Function-inventory patterns for non-Python source (fix #12 Phase 3
# AST telemetry). Python files go through the real `ast` parser;
# Solidity and friends are regex-extracted from the fetched text.
# Every entry is a definition actually present in a fetched file —
# nothing is inferred or fabricated.
_FUNCTION_PATTERNS = {
    ".sol": re.compile(
        r"^\s*(?:function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(|"
        r"(constructor)\s*\(|modifier\s+([A-Za-z_][A-Za-z0-9_]*)\s*\()"
    ),
    ".vy": re.compile(r"^\s*def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    ".rs": re.compile(
        r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*[<(]"
    ),
    ".move": re.compile(
        r"^\s*(?:public(?:\([^)]*\))?\s+)?(?:entry\s+)?fun\s+([A-Za-z_][A-Za-z0-9_]*)\s*[<(]"
    ),
    ".cairo": re.compile(r"^\s*fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    ".ts": re.compile(
        r"^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\("
    ),
    ".js": re.compile(
        r"^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\("
    ),
    # Node-software methods (gap 2/3): definition lines only —
    # modifiers/return type + name + '(' + ... + '{' or end of line.
    ".java": re.compile(
        r"^\s*(?:public|private|protected)\s+(?:static\s+|final\s+|"
        r"synchronized\s+|abstract\s+)*[\w<>\[\],.?]+\s+"
        r"([A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*\)\s*(?:throws[^{]*)?\{?\s*$"
    ),
    ".kt": re.compile(r"^\s*(?:public\s+|private\s+|protected\s+|internal\s+)?fun\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    ".scala": re.compile(r"^\s*(?:public\s+|private\s+|protected\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*[\[(]"),
    ".go": re.compile(r"^func\s+(?:\([^)]*\)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    ".cpp": re.compile(r"^[\w:<>,*&\s]+?\b([A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*\)\s*(?:const\s*)?\{\s*$"),
    ".cc": re.compile(r"^[\w:<>,*&\s]+?\b([A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*\)\s*(?:const\s*)?\{\s*$"),
    ".cs": re.compile(
        r"^\s*(?:public|private|protected|internal)\s+(?:static\s+|virtual\s+|"
        r"override\s+|async\s+)*[\w<>\[\],.?]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("
    ),
    ".rb": re.compile(r"^\s*def\s+(?:self\.)?([A-Za-z_][A-Za-z0-9_]*[!?=]?)\b"),
    ".php": re.compile(
        r"^\s*(?:public|private|protected)\s+(?:static\s+)?function\s+"
        r"([A-Za-z_][A-Za-z0-9_]*)\s*\("
    ),
}
MAX_FUNCTION_INVENTORY = 500


def _function_inventory(source_files) -> List[dict]:
    """Real function inventory of the fetched source (fix #12 Phase 3).

    Returns [{file, name, line}] (1-based line of the definition) for
    every function definition actually present in the fetched files:
    Python via `ast`, Solidity/other fetched languages via definition
    regexes with comment lines skipped. Empty list when no source was
    fetched — telemetry is extracted, never fabricated. The specialist
    works from this inventory when source analysis fails, instead of
    the attempt dying at the analysis gate.
    """
    inventory: List[dict] = []
    for f in source_files or []:
        if not isinstance(f, dict):
            continue
        path = f.get("path", "") or ""
        content = f.get("content", "") or ""
        if not content:
            continue
        low = path.lower()
        if low.endswith(".py"):
            try:
                tree = ast.parse(content)
            except SyntaxError:
                tree = None
            if tree is not None:
                for node in ast.walk(tree):
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        inventory.append(
                            {"file": path, "name": node.name, "line": node.lineno}
                        )
                continue
            # Unparseable Python: fall through to the def regex below.
            pattern = _FUNCTION_PATTERNS[".vy"]
        else:
            pattern = None
            for ext, candidate in _FUNCTION_PATTERNS.items():
                if low.endswith(ext):
                    pattern = candidate
                    break
            if pattern is None:
                continue
        for lineno, line in enumerate(content.splitlines(), 1):
            stripped = line.lstrip()
            if stripped.startswith(("//", "/*", "*", "#")):
                continue
            m = pattern.match(line)
            if m:
                name = next((g for g in m.groups() if g), "")
                if name:
                    inventory.append({"file": path, "name": name, "line": lineno})
        if len(inventory) >= MAX_FUNCTION_INVENTORY:
            break
    return inventory[:MAX_FUNCTION_INVENTORY]


def _eth_get_code_present(rpc_url: str, address: str):
    """True/False: address has code on this RPC's chain.
    'unknown' on any RPC failure — never claimed either way."""
    if not rpc_url or not address:
        return "unknown"
    payload = json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": "eth_getCode",
        "params": [address, "latest"],
    }).encode()
    req = urllib.request.Request(
        rpc_url, data=payload, method="POST",
        headers={"Content-Type": "application/json",
                 "User-Agent": "BBB-Fleet2-TargetIntake/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception:
        return "unknown"
    result = data.get("result") if isinstance(data, dict) else None
    if not isinstance(result, str):
        return "unknown"
    return result not in ("0x", "0x0", "")


def resolve_target(bounty: dict) -> dict:
    """
    Resolve real target data for one normalized bounty dict.
    Returns a target dict; `resolvable` False means the runner must skip
    this bounty (no address, no program ID, no fetched source).

    Fix #9: repo resolution now has four scope-derived sources, tried in
    order — the scanner's repo_url, the Immunefi entry's githubUrl (a
    real repo only; org-only links are not repos), github.com links in
    the program's own in-scope asset URLs, and the curated mapping
    (verified against the live GitHub API before adoption). A program
    with no repo and no addresses is UNAVAILABLE, never faked.
    The target also carries its chain (from the asset explorer hosts)
    and the executable chain, so the source-analysis step knows whether
    an on-chain PoC can run in the Watchdog sandbox at all.
    """
    notes: List[str] = []
    platform = (bounty.get("platform") or bounty.get("bounty_platform") or "").lower()
    bounty_id = bounty.get("bounty_id") or ""
    repo_url = bounty.get("repo_url") or ""
    repo_source = bounty.get("repo_source") or ("scanner" if repo_url else "")
    # Org-only githubUrl (e.g. Immunefi https://github.com/OriginProtocol):
    # kept for GitHub-API repo matching against in-scope assets below,
    # never treated as a repo itself.
    github_org_url = bounty.get("github_org_url") or ""
    repo_resolution = bounty.get("repo_resolution") or ""
    asset_names = [str(a) for a in (bounty.get("asset_names") or []) if a]
    scope_items = [str(s) for s in (bounty.get("scope") or []) if s]
    if repo_url and not _parse_github_repo(repo_url)[0]:
        org_link = _github_org_from_link(repo_url)
        if org_link:
            github_org_url = github_org_url or org_link
            repo_url = ""
            repo_source = ""

    contract_addresses: List[str] = []
    program_ids: List[str] = []
    in_scope_addresses: List[str] = []
    program_rules = ""
    source_files: List[dict] = []
    repo_commit = ""
    addr_chain: Dict[str, str] = {}
    asset_types: List[str] = []
    fetch_info = {"status": "no_repo", "reason": "", "extensions": {}}

    # --- Immunefi: addresses + scope straight from the program entry ---
    if platform == "immunefi" and bounty_id.startswith("immunefi:"):
        slug = bounty_id.split(":", 1)[1]
        entry = _get_immunefi_entry(slug)
        if entry is None:
            notes.append(f"Immunefi entry not found for slug {slug}")
        else:
            if not repo_url and entry.get("githubUrl"):
                owner, repo = _parse_github_repo(entry["githubUrl"])
                if owner:
                    repo_url = f"https://github.com/{owner}/{repo}"
                    repo_source = "immunefi_githubUrl"
                else:
                    github_org_url = github_org_url or \
                        _github_org_from_link(entry["githubUrl"])
                    notes.append(
                        "Immunefi githubUrl is an org link, not a repo: "
                        f"{entry['githubUrl']!r}; will list org repos and "
                        "match against in-scope asset names"
                    )
            for asset in entry.get("assets") or []:
                if not isinstance(asset, dict):
                    continue
                url = asset.get("url") or ""
                atype = str(asset.get("type") or "").strip()
                if atype and atype not in asset_types:
                    asset_types.append(atype)
                description = str(asset.get("description") or "").strip()
                if description and description not in asset_names:
                    asset_names.append(description)
                scope_label = ": ".join(
                    x for x in (atype, description, url) if x)
                if scope_label and scope_label not in scope_items:
                    scope_items.append(scope_label)
                if asset.get("type") == "smart_contract":
                    # A github.com in-scope asset IS the program's repo
                    # (Sky's assets point at blob URLs in sky-ecosystem/dss).
                    # Only smart_contract assets count: a website asset
                    # could link at an unrelated GitHub page.
                    if not repo_url:
                        candidate = _repo_url_from_link(url)
                        if candidate:
                            repo_url = candidate
                            repo_source = "immunefi_asset"
                    chain = _chain_from_url(url)
                    for addr in _extract_addresses(url):
                        if addr not in contract_addresses:
                            contract_addresses.append(addr)
                        if addr not in in_scope_addresses:
                            in_scope_addresses.append(addr)
                        if chain and addr.lower() not in addr_chain:
                            addr_chain[addr.lower()] = chain
                program_ids.extend(
                    pid for pid in _extract_solana_program_ids(url)
                    if pid not in program_ids
                )
            rules_parts = []
            for key in ("impacts", "prioritizedVulnerabilities", "outOfScopeAndRules"):
                val = entry.get(key)
                if isinstance(val, str) and val.strip():
                    rules_parts.append(val.strip()[:4000])
                elif isinstance(val, list):
                    rules_parts.append(json.dumps(val)[:4000])
            program_rules = "\n\n".join(rules_parts)[:12000]
            if not contract_addresses and not program_ids:
                notes.append("Immunefi entry lists no in-scope contract addresses")

    # --- Curated mapping: verified program -> repo (fix #9) ---
    # Tried when no repo was resolved yet, or when the resolved repo
    # turned out unreadable (e.g. the scanner's repo is a dead docs
    # repo). Adoption requires the live GitHub API to confirm the repo.
    if bounty_id in CURATED_PROGRAM_REPOS:
        mapped = CURATED_PROGRAM_REPOS[bounty_id]
        if mapped != repo_url and not repo_url:
            owner, repo = _parse_github_repo(mapped)
            if _github_repo_exists(owner or "", repo or ""):
                repo_url = mapped
                repo_source = "curated_mapping"
                notes.append(f"repo resolved from curated mapping: {mapped}")
            else:
                notes.append(f"curated mapping repo no longer exists: {mapped}")

    # --- Org repo resolution: list the org's repos via the GitHub
    # API and adopt ONLY a unique match against in-scope asset names
    # (match_org_repo). No match / ambiguous / API failure is an
    # honest org_unmatched — a repo is never fabricated from the
    # program name.
    if not repo_url and github_org_url:
        matched_url, match_reason = resolve_github_org_repo(
            github_org_url, asset_names,
            bounty.get("bounty_title") or bounty.get("title") or "")
        notes.append(match_reason)
        if matched_url:
            repo_url = matched_url
            repo_source = "github_org_match"
            repo_resolution = "org_matched"
        else:
            repo_resolution = "org_unmatched"
    elif repo_url and repo_source == "github_org_match":
        repo_resolution = repo_resolution or "org_matched"

    # Scope-published addresses (non-Immunefi detail extraction): an
    # address the program itself lists in its scope is in-scope; an
    # address merely found in fetched source still is not (below).
    for item in scope_items:
        chain_hint = _chain_from_url(item)
        for addr in _extract_addresses(item):
            if addr not in contract_addresses:
                contract_addresses.append(addr)
            if addr not in in_scope_addresses:
                in_scope_addresses.append(addr)
            if chain_hint and addr.lower() not in addr_chain:
                addr_chain[addr.lower()] = chain_hint
        for pid in _extract_solana_program_ids(item):
            if pid not in program_ids:
                program_ids.append(pid)

    # --- Structured address-only scope (Fix29): {name,address,
    # chain_id,explorer_url} from the scanner (structured_scope /
    # scope_onchain.contracts). No repo required: these are the
    # program's published in-scope contracts, validated +
    # explorer-host-checked by normalize_structured_scope, and
    # fully verified on-chain below (scanner_scope.verify_contracts).
    _raw_structured = list(bounty.get("structured_scope") or []) \
        + list(bounty.get("scope_contracts") or [])
    _rec = bounty.get("scope_onchain") or {}
    if isinstance(_rec, dict):
        _raw_structured += list(_rec.get("contracts") or [])
    structured_scope = normalize_structured_scope(_raw_structured)
    _chain_name_by_id = {info["chain_id"]: name
                         for name, info in chain_registry.CHAINS.items()
                         if info["chain_id"] is not None}
    for entry in structured_scope:
        addr = entry["address"]
        if addr.lower() not in {a.lower() for a in contract_addresses}:
            contract_addresses.append(addr)
        if addr.lower() not in {a.lower() for a in in_scope_addresses}:
            in_scope_addresses.append(addr)
        cname = _chain_name_by_id.get(entry["chain_id"], "")
        if cname and addr.lower() not in addr_chain:
            addr_chain[addr.lower()] = cname
        if entry.get("name") and entry["name"] not in asset_names:
            asset_names.append(str(entry["name"]))
        label = f"{entry.get('name') or 'contract'}: {entry['explorer_url']}"
        if label not in scope_items:
            scope_items.append(label)
    if structured_scope:
        notes.append(
            f"structured scope: {len(structured_scope)} in-scope "
            f"contract(s) with chain/explorer, no repo required")

    # --- GitHub repo: actually fetched source code + HEAD commit ---
    # Policy/docs-only gate: the tree check inside
    # _fetch_repo_source_files proves whether the resolved repo
    # contains supported source BEFORE any specialist/attempt. A
    # docs-only repo (grafana/bugbounty shape) is resolved to a real
    # code repo named in the program's own scope — then the curated
    # mapping — and adopted only when that repo actually yields
    # source. No alternate source => not picked (below), never
    # a non-PASS attempt.
    rejected_repos: List[dict] = []
    if repo_url:
        source_files, repo_commit, fetch_info = _fetch_repo_source_files(repo_url, notes, asset_names, scope_items)
        docs_only = (not source_files
                     and fetch_info.get("status") == "no_supported_source")
        policy_unreadable = (not source_files
                             and fetch_info.get("status") == "fetch_failed"
                             and is_policy_docs_repo(repo_url))
        if docs_only or policy_unreadable:
            alternates = [
                (url, "program_scope_after_docs_only")
                for url in scope_repo_candidates(
                    list(scope_items) + list(asset_names),
                    exclude=[repo_url])[:4]
            ]
            if bounty_id in CURATED_PROGRAM_REPOS:
                mapped = CURATED_PROGRAM_REPOS[bounty_id]
                if mapped != repo_url and all(
                        mapped != url for url, _src in alternates):
                    alternates.append((mapped, "curated_mapping"))
            rejected_repos.append({
                "repo_url": repo_url,
                "status": fetch_info.get("status", ""),
                "reason": fetch_info.get("reason", ""),
            })
            for alt_url, alt_source in alternates:
                if alt_source == "curated_mapping":
                    owner, repo = _parse_github_repo(alt_url)
                    if not _github_repo_exists(owner or "", repo or ""):
                        rejected_repos.append({
                            "repo_url": alt_url,
                            "status": "curated_repo_missing",
                            "reason": "curated mapping repo no longer "
                                      "exists on GitHub",
                        })
                        continue
                alt_files, alt_commit, alt_info = \
                    _fetch_repo_source_files(alt_url, notes, asset_names, scope_items)
                if alt_files:
                    notes.append(
                        f"policy/docs-only repo {repo_url} yielded no "
                        f"supported source; resolved to real code repo "
                        f"{alt_url} from "
                        f"{'program scope' if alt_source != 'curated_mapping' else 'curated mapping'}"
                    )
                    repo_url = alt_url
                    repo_source = alt_source
                    source_files, repo_commit = alt_files, alt_commit
                    fetch_info = alt_info
                    break
                rejected_repos.append({
                    "repo_url": alt_url,
                    "status": alt_info.get("status", ""),
                    "reason": alt_info.get("reason", ""),
                })
            if not source_files and alternates:
                notes.append(
                    "no real code repo could be resolved from program "
                    "scope for docs-only repo "
                    f"{rejected_repos[0]['repo_url']}: checked "
                    + ", ".join(url for url, _src in alternates))
        elif not source_files and bounty_id in CURATED_PROGRAM_REPOS:
            mapped = CURATED_PROGRAM_REPOS[bounty_id]
            if mapped != repo_url:
                owner, repo = _parse_github_repo(mapped)
                if _github_repo_exists(owner or "", repo or ""):
                    alt_files, alt_commit, alt_info = _fetch_repo_source_files(mapped, notes, asset_names, scope_items)
                    if alt_files:
                        notes.append(
                            f"resolved repo {repo_url} yielded no source; "
                            f"fell back to curated mapping {mapped}"
                        )
                        repo_url = mapped
                        repo_source = "curated_mapping"
                        source_files, repo_commit = alt_files, alt_commit
                        fetch_info = alt_info
        in_scope_lower = {a.lower() for a in in_scope_addresses}
        _noted_out_of_scope = set()
        for f in source_files:
            # Fix #11, B-MED-2: an address found anywhere in fetched
            # source is NOT adopted as a target unless the program
            # itself publishes it in scope. A token address, WETH, a
            # test address, or an address in a comment must never
            # become `contract_addresses[0]` / `contract_address` and
            # have a PoC "verified" against an unrelated contract.
            # The bounty stays resolvable via its fetched source; it
            # simply has no adopted on-chain target.
            for addr in _extract_addresses(f.get("content", "")):
                if addr.lower() in in_scope_lower:
                    if addr not in contract_addresses:
                        contract_addresses.append(addr)
                elif addr.lower() not in _noted_out_of_scope:
                    _noted_out_of_scope.add(addr.lower())
                    notes.append(
                        f"address {addr} appears in fetched source "
                        f"but is not in the program's published "
                        f"in-scope addresses; not adopted as a target"
                    )
    else:
        fetch_info = {"status": "no_repo",
                      "reason": ("no repo resolved"
                                 + (f" ({repo_resolution})" if repo_resolution else "")
                                 + "; no source fetched"),
                      "extensions": {}}
        notes.append(fetch_info["reason"])

    # Fix34: specialist source-fetch consumes Scanner verified-
    # source records, not just GitHub. Repo fetch failed/absent
    # but structured in-scope contracts exist -> ask Sourcify/
    # Routescan/Blockscout for provider-verified source of the
    # exact in-scope address+chain (record provider first).
    verified_fetch = {"source_files": [], "records": [],
                      "state": "", "reason": ""}
    if not source_files and structured_scope:
        try:
            verified_fetch = fetch_verified_source_files(
                structured_scope)
        except Exception as e:  # fail visible, never crash intake
            verified_fetch = {
                "source_files": [], "records": [],
                "state": "available_not_retrieved",
                "reason": f"verified-source fetch error: "
                          f"{type(e).__name__}: {e}"}
        if verified_fetch["source_files"]:
            source_files = verified_fetch["source_files"]
            notes.append(
                "verified source fetched for specialist: "
                + verified_fetch["reason"]
                + f" ({len(source_files)} file(s))")
            fetch_info = {
                "status": "verified_source",
                "reason": verified_fetch["reason"],
                "extensions": fetch_info.get("extensions", {})}
        else:
            notes.append("verified-source fetch: "
                         + verified_fetch["reason"])

    # Discovery-only verdict: tree-proven policy/docs-only repo with
    # no real code repo resolvable from program scope. The runner
    # skips it with this reason — no specialist assigned, no non-PASS
    # report, no attempt slot — even if scope also lists contract
    # addresses (an address without source cannot ground a PoC).
    not_picked = bool(
        not source_files and not structured_scope
        and fetch_info.get("status") == "no_supported_source")
    not_picked_reason = ""
    if not_picked:
        not_picked_reason = (
            f"not picked: {fetch_info.get('reason') or 'repo has no supported source'}; "
            f"no real code repo named in program scope could be "
            f"resolved, so no specialist is assigned and no attempt "
            f"slot is consumed")
        notes.append(not_picked_reason)
    source_verified = bool(source_files)
    resolvable = bool(source_files or (
        (contract_addresses or program_ids) and not not_picked))

    # --- Chain (gap 1): asset explorer host first, then an
    # unambiguous chain keyword in the program slug/title, else
    # UNKNOWN. Never a default: unknown chain = no on-chain PoC,
    # explicit in chain_status, instead of a wrong-chain template.
    chain = ""
    chain_source = "unknown"
    if structured_scope:
        chain = _chain_name_by_id.get(
            structured_scope[0]["chain_id"], "")
        if chain:
            chain_source = "structured_scope"
    for addr in in_scope_addresses if not chain else []:
        c = addr_chain.get(addr.lower(), "")
        if c:
            chain, chain_source = c, "asset_host"
            break
    if not chain and program_ids:
        chain, chain_source = "solana", "asset_host"
    if not chain:
        named = chain_registry.chain_from_program_text(
            bounty_id, bounty.get("bounty_title") or bounty.get("title") or "")
        if named:
            chain, chain_source = named, "program_name"
            notes.append(f"chain resolved from program name: {chain}")
    if not chain and source_files:
        # Fix24 (Raydium): Solana/Anchor specialist was assigned
        # from fetched Rust source while structured intake still
        # said chain_status=unknown (no program ID in scope, no
        # chain word in slug/title) — Watchdog then refused on
        # chain/scope metadata the pipeline already knew. Strong
        # Anchor/Solana markers IN the fetched source resolve the
        # chain (source is program-published code, not a guess);
        # scope membership still requires a published in-scope
        # program ID — this fixes chain metadata only.
        _sol_markers = ("anchor_lang", "solana_program", "declare_id!",
                        "#[program]", "anchor-lang", "solana-program",
                        "spl_token", "spl-token")
        _hits = []
        for _f in source_files:
            _path = str(_f.get("path") or "")
            _content = str(_f.get("content") or "")
            if _path.rsplit("/", 1)[-1] == "Anchor.toml":
                _hits.append(_path)
            elif _path.lower().endswith((".rs", ".toml")) and any(
                    m in _content for m in _sol_markers):
                _hits.append(_path)
        if _hits:
            chain, chain_source = "solana", "fetched_source"
            notes.append(
                "chain resolved as solana from fetched Anchor/"
                f"Solana source markers in {_hits[0]} "
                f"({len(_hits)} file(s)); in-scope program ID "
                "still required for execution scope")
    chain_status = "resolved" if chain else "unknown"
    if not chain:
        notes.append("chain unknown: no asset explorer host and no "
                     "unambiguous chain name in program slug/title; "
                     "on-chain PoC refused rather than defaulting")
    executable_chain = chain if chain in EXECUTABLE_CHAINS else ""

    # --- Grounding (gap 1): does the in-scope address actually have
    # code on the NAMED chain? Bounded eth_getCode on the public RPC.
    code_on_chain: Dict[str, object] = {}
    onchain_verification_error = ""
    if structured_scope:
        # Full verification (Fix29): eth_chainId, pinned block,
        # bytecode size, balance, EIP-1967 impl -- scanner_scope,
        # not the thin eth_getCode probe below.
        try:
            structured_scope = _verify_onchain_contracts(
                [dict(e) for e in structured_scope])
        except Exception as e:
            onchain_verification_error = f"{type(e).__name__}: {e}"
            notes.append("on-chain verification failed: "
                         + onchain_verification_error)
        for entry in structured_scope:
            ver = entry.get("onchain_verification") or {}
            if "has_bytecode" in ver:
                code_on_chain[entry["address"]] = \
                    ver["has_bytecode"] if ver["has_bytecode"] is not None \
                    else "unknown"
            if ver.get("has_bytecode") is False:
                notes.append(
                    f"address {entry['address']} has NO bytecode on "
                    f"chain {entry['chain_id']} at block "
                    f"{ver.get('block_number')}; not an executable target")
        primary = contract_addresses[0] if contract_addresses else ""
        if primary and code_on_chain.get(primary) is False:
            executable_chain = ""
    elif chain in chain_registry.EVM_CHAINS and in_scope_addresses:
        rpc = chain_registry.public_rpc_url(chain)
        for addr in in_scope_addresses[:3]:
            code_on_chain[addr] = _eth_get_code_present(rpc, addr)
            if code_on_chain[addr] is False:
                notes.append(
                    f"address {addr} has NO code on {chain} "
                    f"(chain_id {chain_registry.chain_id(chain)}); "
                    f"not an executable target on the named chain")
        primary = contract_addresses[0] if contract_addresses else ""
        if primary and code_on_chain.get(primary) is False:
            executable_chain = ""

    # --- Asset class (gap 3): what is actually being attacked?
    fetched_exts = ["." + f.get("path", "").rsplit(".", 1)[-1].lower()
                    for f in source_files if "." in f.get("path", "")]
    has_contract_source = any(e in CONTRACT_EXTENSIONS for e in fetched_exts)
    tree_exts = fetch_info.get("extensions") or {}
    node_files = sum(tree_exts.get(e, 0) for e in NODE_EXTENSIONS)
    contract_files = sum(tree_exts.get(e, 0) for e in CONTRACT_EXTENSIONS)
    if program_ids or chain == "solana":
        asset_class = "solana_program"
    elif has_contract_source or contract_files > node_files:
        asset_class = "smart_contract"
    elif node_files > 0 and contract_files == 0:
        asset_class = "node_software"
    elif asset_types and all(t == "websites_and_applications"
                             for t in asset_types):
        asset_class = "website_app"
    elif "smart_contract" in asset_types or contract_addresses:
        asset_class = "smart_contract"
    elif "websites_and_applications" in asset_types:
        asset_class = "website_app"
    else:
        asset_class = "unknown"

    if resolvable:
        availability = "AVAILABLE"
        unavailable_reason = ""
    else:
        availability = "UNAVAILABLE"
        if not_picked:
            unavailable_reason = not_picked_reason
        else:
            unavailable_reason = (
                "no repo could be resolved from the program's own sources "
                "and no in-scope contract address or program ID was published; "
                "there is nothing to audit"
            )
            if fetch_info.get("reason"):
                unavailable_reason += f"; source fetch: {fetch_info['reason']}"
        notes.append(f"target UNAVAILABLE: {unavailable_reason}")

    return {
        "contract_address": contract_addresses[0] if contract_addresses else "",
        "contract_addresses": contract_addresses,
        "program_id": program_ids[0] if program_ids else "",
        "program_ids": program_ids,
        "repo_url": repo_url,
        "repo_source": repo_source,
        "github_org_url": github_org_url,
        "repo_resolution": repo_resolution,
        "asset_names": asset_names,
        "scope": scope_items,
        # Provenance of contract_address: it is the FIRST in-scope
        # asset in program order, with no hypothesis attached, until
        # source analysis chooses a target. Reports must label it so.
        "target_address_provenance": (
            "first in-scope asset (program order), no hypothesis attached"
            if contract_addresses else
            "solana program id from program scope" if program_ids else ""),
        "repo_commit": repo_commit,
        "source_files": source_files,
        "function_inventory": _function_inventory(source_files),
        "in_scope_addresses": in_scope_addresses,
        "structured_scope": structured_scope,
        "scope_contracts": structured_scope,
        "address_only": bool(structured_scope and not source_files),
        "onchain_verified_count": sum(
            1 for e in structured_scope
            if (e.get("onchain_verification") or {}).get("has_bytecode")
            is True),
        "onchain_verification_error": onchain_verification_error,
        "program_rules": program_rules,
        "chain": chain,
        "chain_id": chain_registry.chain_id(chain),
        # Public endpoint only — safe to store; Alchemy URLs embed
        # the key and are built at PoC runtime, never stored.
        "rpc_url": chain_registry.public_rpc_url(chain),
        "chain_source": chain_source,
        "chain_status": chain_status,
        "address_chains": dict(addr_chain),
        "code_on_chain": code_on_chain,
        "asset_types": asset_types,
        "asset_class": asset_class,
        "source_fetch_status": fetch_info.get("status", ""),
        "source_fetch_reason": fetch_info.get("reason", ""),
        # Fix34 source-state: four states + change key for dedupe.
        "source_state": source_state(
            source_files=source_files,
            verified_records=verified_source_records(
                {"structured_scope": structured_scope}),
            structured_entries=structured_scope,
            fetch_status=fetch_info.get("status", ""),
            retrieved_validated=(
                True if verified_fetch["source_files"] else None)),
        "verified_source_records": verified_source_records(
            {"structured_scope": structured_scope}),
        "verified_source_fetch": {
            "state": verified_fetch.get("state", ""),
            "reason": verified_fetch.get("reason", ""),
            "records": verified_fetch.get("records", [])},
        "source_state_key": source_state_key(
            repo_url=repo_url,
            fetch_status=fetch_info.get("status", ""),
            state=source_state(
                source_files=source_files,
                verified_records=verified_source_records(
                    {"structured_scope": structured_scope}),
                structured_entries=structured_scope,
                retrieved_validated=(
                    True if verified_fetch["source_files"] else None)),
            verified_records=verified_source_records(
                {"structured_scope": structured_scope}),
            source_files=source_files,
            structured_entries=structured_scope),
        "repo_extensions": fetch_info.get("extensions", {}),
        "source_fetch_ranking": fetch_info.get("fetch_ranking", []),
        # Tree-verification verdict (Grafana gate): source_verified
        # only when supported source was actually fetched;
        # not_picked when the tree proved policy/docs-only and
        # no scope code repo resolved. rejected_repos records every
        # repo checked and turned away, with its reason.
        "source_verified": source_verified,
        "repo_source_status": (
            "verified_source" if source_verified
            else fetch_info.get("status", "")),
        "not_picked": not_picked,
        "not_picked_reason": not_picked_reason,
        "rejected_repos": rejected_repos,
        "executable_chain": executable_chain,
        "resolvable": resolvable,
        "availability": availability,
        "unavailable_reason": unavailable_reason,
        "notes": notes,
    }
