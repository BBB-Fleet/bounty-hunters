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
import json
import re
import urllib.request
import urllib.error
from typing import Dict, List, Optional

from core.bounty_shared_config import GITHUB_TOKEN

ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"
ADDRESS_RE = re.compile(r"0x[a-fA-F0-9]{40}")
BASE58_RE = re.compile(r"[1-9A-HJ-NP-Za-km-z]{32,44}")

# Bounds keep one bounty cheap: at most 8 files, 12 KiB each, 96 KiB total.
MAX_SOURCE_FILES = 8
MAX_FILE_BYTES = 12 * 1024
MAX_TOTAL_BYTES = 96 * 1024
SOURCE_EXTENSIONS = (".sol", ".rs", ".py", ".ts", ".js", ".move", ".cairo", ".vy")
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

# Asset-URL host -> chain. The Watchdog sandbox can only reach the
# Alchemy endpoints for base and solana, so only those two chains are
# executable on-chain; everything else is source-analysis only.
CHAIN_HOSTS = {
    "basescan.org": "base",
    "arbiscan.io": "arbitrum",
    "etherscan.io": "ethereum",
    "polygonscan.com": "polygon",
    "bscscan.com": "bsc",
    "optimistic.etherscan.io": "optimism",
    "solscan.io": "solana",
    "explorer.solana.com": "solana",
}
EXECUTABLE_CHAINS = ("base", "solana")


def _http_get_json(url: str, headers: Optional[dict] = None):
    """GET + parse JSON. Returns parsed object or None on ANY failure."""
    req = urllib.request.Request(
        url,
        headers=headers or {"User-Agent": "BBB-Fleet2-TargetIntake/1.0"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
            if resp.status != 200:
                return None
            return json.loads(resp.read().decode("utf-8"))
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


def _chain_from_url(url: str) -> str:
    """Chain implied by an asset URL's explorer host, or ''."""
    if not url:
        return ""
    m = re.match(r"https?://([^/\s]+)", url.strip().lower())
    if not m:
        return ""
    host = m.group(1)
    if host.startswith("www."):
        host = host[4:]
    return CHAIN_HOSTS.get(host, "")


def _extract_addresses(text: str) -> List[str]:
    """All distinct non-zero 0x addresses in `text`, in first-seen order."""
    seen = []
    for addr in ADDRESS_RE.findall(text or ""):
        if addr.lower() == ZERO_ADDRESS.lower():
            continue
        if addr not in seen:
            seen.append(addr)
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


def _fetch_repo_source_files(repo_url: str, notes: List[str]):
    """
    Fetch a bounded set of source files from a public GitHub repo.
    Returns (source_files, head_commit_sha). source_files entries are
    {"path": ..., "content": ...} — the shape specialists already read
    at intel.repo_data.source_files.
    """
    owner, repo = _parse_github_repo(repo_url)
    if not owner:
        notes.append(f"repo_url is not a github.com URL: {repo_url}")
        return [], ""

    headers = _github_headers()
    repo_meta = _http_get_json(
        f"https://api.github.com/repos/{owner}/{repo}", headers
    )
    if not isinstance(repo_meta, dict):
        notes.append(f"GitHub API could not read repo {owner}/{repo}")
        return [], ""
    default_branch = repo_meta.get("default_branch") or "main"

    head_sha = ""
    commit_meta = _http_get_json(
        f"https://api.github.com/repos/{owner}/{repo}/commits/{default_branch}",
        headers,
    )
    if isinstance(commit_meta, dict) and commit_meta.get("sha"):
        head_sha = commit_meta["sha"]

    tree = _http_get_json(
        f"https://api.github.com/repos/{owner}/{repo}/git/trees/{default_branch}?recursive=1",
        headers,
    )
    if not isinstance(tree, dict) or not isinstance(tree.get("tree"), list):
        notes.append(f"GitHub API could not list repo tree for {owner}/{repo}")
        return [], head_sha

    def _priority(path: str) -> int:
        # contracts/ and src/ first; test/mocks/script last.
        low = path.lower()
        if "/test" in low or low.startswith("test"):
            return 3
        if "contracts/" in low or low.startswith("src/"):
            return 0
        if low.endswith(SOURCE_EXTENSIONS):
            return 1
        return 2

    candidates = [
        e["path"]
        for e in tree["tree"]
        if e.get("type") == "blob"
        and isinstance(e.get("path"), str)
        and e["path"].lower().endswith(SOURCE_EXTENSIONS)
        and e.get("size", 0) > 0
    ]
    candidates.sort(key=lambda p: (_priority(p), p))
    candidates = candidates[:MAX_SOURCE_FILES]

    source_files = []
    total = 0
    for path in candidates:
        raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{default_branch}/{path}"
        content = _http_get_text(raw_url)
        if content is None:
            notes.append(f"could not fetch raw file {path}")
            continue
        content = content[:MAX_FILE_BYTES]
        total += len(content)
        if total > MAX_TOTAL_BYTES:
            break
        source_files.append({"path": path, "content": content})

    if not source_files:
        notes.append(f"no source files fetched from {owner}/{repo}")
    return source_files, head_sha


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
    repo_source = "scanner" if repo_url else ""

    contract_addresses: List[str] = []
    program_ids: List[str] = []
    in_scope_addresses: List[str] = []
    program_rules = ""
    source_files: List[dict] = []
    repo_commit = ""
    addr_chain: Dict[str, str] = {}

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
                    notes.append(
                        "Immunefi githubUrl is not a repo URL "
                        f"(org link?): {entry['githubUrl']!r}"
                    )
            for asset in entry.get("assets") or []:
                if not isinstance(asset, dict):
                    continue
                url = asset.get("url") or ""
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

    # --- GitHub repo: actually fetched source code + HEAD commit ---
    if repo_url:
        source_files, repo_commit = _fetch_repo_source_files(repo_url, notes)
        if not source_files and bounty_id in CURATED_PROGRAM_REPOS:
            mapped = CURATED_PROGRAM_REPOS[bounty_id]
            if mapped != repo_url:
                owner, repo = _parse_github_repo(mapped)
                if _github_repo_exists(owner or "", repo or ""):
                    alt_files, alt_commit = _fetch_repo_source_files(mapped, notes)
                    if alt_files:
                        notes.append(
                            f"resolved repo {repo_url} yielded no source; "
                            f"fell back to curated mapping {mapped}"
                        )
                        repo_url = mapped
                        repo_source = "curated_mapping"
                        source_files, repo_commit = alt_files, alt_commit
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
        notes.append("bounty carries no repo_url; no source fetched")

    resolvable = bool(contract_addresses or program_ids or source_files)

    # --- Chain: from the in-scope asset hosts (deterministic) ---
    chain = ""
    executable_chain = ""
    for addr in in_scope_addresses:
        c = addr_chain.get(addr.lower(), "")
        if c and not chain:
            chain = c
        if c in EXECUTABLE_CHAINS and not executable_chain:
            executable_chain = c
    if program_ids and not chain:
        chain = "solana"
        if not executable_chain:
            executable_chain = "solana"

    if resolvable:
        availability = "AVAILABLE"
        unavailable_reason = ""
    else:
        availability = "UNAVAILABLE"
        unavailable_reason = (
            "no repo could be resolved from the program's own sources "
            "and no in-scope contract address or program ID was published; "
            "there is nothing to audit"
        )
        notes.append(f"target UNAVAILABLE: {unavailable_reason}")

    return {
        "contract_address": contract_addresses[0] if contract_addresses else "",
        "contract_addresses": contract_addresses,
        "program_id": program_ids[0] if program_ids else "",
        "program_ids": program_ids,
        "repo_url": repo_url,
        "repo_source": repo_source,
        "repo_commit": repo_commit,
        "source_files": source_files,
        "function_inventory": _function_inventory(source_files),
        "in_scope_addresses": in_scope_addresses,
        "program_rules": program_rules,
        "chain": chain,
        "executable_chain": executable_chain,
        "resolvable": resolvable,
        "availability": availability,
        "unavailable_reason": unavailable_reason,
        "notes": notes,
    }
