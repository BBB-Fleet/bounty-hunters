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

Only stdlib is used (urllib). No secrets are sent anywhere except the
optional GITHUB_TOKEN to api.github.com for rate limits.
"""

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


def resolve_target(bounty: dict) -> dict:
    """
    Resolve real target data for one normalized bounty dict.
    Returns a target dict; `resolvable` False means the runner must skip
    this bounty (no address, no program ID, no fetched source).
    """
    notes: List[str] = []
    platform = (bounty.get("platform") or bounty.get("bounty_platform") or "").lower()
    bounty_id = bounty.get("bounty_id") or ""
    repo_url = bounty.get("repo_url") or ""

    contract_addresses: List[str] = []
    program_ids: List[str] = []
    in_scope_addresses: List[str] = []
    program_rules = ""
    source_files: List[dict] = []
    repo_commit = ""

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
            for asset in entry.get("assets") or []:
                if not isinstance(asset, dict):
                    continue
                url = asset.get("url") or ""
                if asset.get("type") == "smart_contract":
                    for addr in _extract_addresses(url):
                        if addr not in contract_addresses:
                            contract_addresses.append(addr)
                        if addr not in in_scope_addresses:
                            in_scope_addresses.append(addr)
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

    # --- GitHub repo: actually fetched source code + HEAD commit ---
    if repo_url:
        source_files, repo_commit = _fetch_repo_source_files(repo_url, notes)
        for f in source_files:
            for addr in _extract_addresses(f.get("content", "")):
                if addr not in contract_addresses:
                    contract_addresses.append(addr)
    else:
        notes.append("bounty carries no repo_url; no source fetched")

    resolvable = bool(contract_addresses or program_ids or source_files)

    return {
        "contract_address": contract_addresses[0] if contract_addresses else "",
        "contract_addresses": contract_addresses,
        "program_id": program_ids[0] if program_ids else "",
        "program_ids": program_ids,
        "repo_url": repo_url,
        "repo_commit": repo_commit,
        "source_files": source_files,
        "in_scope_addresses": in_scope_addresses,
        "program_rules": program_rules,
        "resolvable": resolvable,
        "notes": notes,
    }
