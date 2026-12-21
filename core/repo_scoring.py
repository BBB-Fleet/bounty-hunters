"""Side-repo scoring for org repo resolution (Fix29, Blade Dec 20).

Problem: when an org's repos are scored against a program's
in-scope asset names (core.target_intake.match_org_repo), side
repos -- <brand>-governance, <brand>-adapters, <brand>-metadata --
score like the real code repo: the brand token matches an asset,
"governance" even earned the code-repo bonus, and Solidity
language adds more. A side repo can tie or beat the core/contracts
repo, and adopting it sends a specialist to audit governance /
adapter / metadata code that is not the in-scope contracts.

Rule (Fix29): a repo whose name carries a side token
(governance / adapter(s) / metadata) is INELIGIBLE for adoption
unless an exemption is proven from published scope:
  - it contains an in-scope contract name (an asset name with real
    identity beyond the program brand and the side word itself --
    "AnchorStateRegistry" exempts anchor-state-registry-adapter;
    "Origin Governance" does NOT exempt origin-governance, that is
    brand + side word and nothing else), or
  - it is the core repo (name carries core/contracts as its code
    identity, or is exactly the program name) -- acme-core and
    acme-contracts outrank acme-governance; a repo that is only
    brand + side word + core (acme-governance-core) is still a
    governance side repo, not the core repo.

This module is pure scoring/filtering: no network, no imports from
target_intake/scanner. Wiring (scanner/target_intake owners):
in match_org_repo, after the Fix21 non-code check, call
side_repo_verdict(cand name, asset_names, program_name); skip
ineligible candidates exactly like non_code matches (record the
reason, adopt none if only side repos matched), and add
verdict["score_delta"] for eligible ones. scope_repo_candidates
URLs explicitly named in program scope are published evidence and
are not filtered here.
"""
import re

SIDE_REPO_TOKENS = {"governance", "adapter", "adapters", "metadata"}
# Adjacent-token spellings of a side word: meta-data, meta_data.
_SIDE_TOKEN_PAIRS = {("meta", "data")}
_CORE_TOKENS = {"core", "contracts", "contract"}
# Words that carry no contract identity in an asset name.
_GENERIC_ASSET_TOKENS = {
    "protocol", "protocols", "network", "finance", "labs", "lab",
    "smart", "the", "and", "for", "app", "apps", "platform",
    "system", "mainnet", "testnet", "implementation", "impl",
    "proxy", "view",
}


def repo_name_tokens(name):
    """Repo/asset name -> ordered lowercase tokens.

    Splits camelCase and separators: AnchorStateRegistry ->
    [anchor, state, registry]; origin-governance -> [origin,
    governance]; MetadataRegistry -> [metadata, registry]."""
    text = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", str(name or ""))
    text = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", " ", text)
    return [tok for tok in re.split(r"[^A-Za-z0-9]+", text.lower())
            if tok]


def _concat(name):
    return re.sub(r"[^a-z0-9]", "", str(name or "").lower())


def _repo_name(repo):
    """Name from a repo dict ({name, full_name, html_url}) or str."""
    if isinstance(repo, dict):
        name = str(repo.get("name") or "").strip()
        if name:
            return name
        full = str(repo.get("full_name") or "").strip()
        if "/" in full:
            return full.split("/", 1)[1]
        repo = str(repo.get("html_url") or repo.get("url") or "")
    text = str(repo or "").strip().rstrip("/")
    text = re.sub(r"\.git$", "", text)
    if "/" in text:  # owner/repo or a github.com URL
        text = text.rsplit("/", 1)[-1]
    return text


def side_tokens_in(name):
    """Side tokens present in a repo name, in name order."""
    tokens = repo_name_tokens(_repo_name(name))
    found = []
    for i, tok in enumerate(tokens):
        if tok in SIDE_REPO_TOKENS and tok not in found:
            found.append(tok)
        if i + 1 < len(tokens) and \
                (tok, tokens[i + 1]) in _SIDE_TOKEN_PAIRS \
                and "metadata" not in found:
            found.append("metadata")
    return found


def _asset_identity(asset, program_name):
    """(tokens, concat) of an in-scope asset name with brand,
    generic and side words removed -- what is left is the contract
    identity that can exempt a side repo. Empty when the asset is
    only brand/side/generic words ("Origin Governance")."""
    base = str(asset or "").replace("\\", "/").rsplit("/", 1)[-1]
    base = re.sub(r"\.(sol|vy|rs)$", "", base, flags=re.I)
    # "smart_contract: Vault" style scope entries keep the name part.
    if ":" in base:
        base = base.rsplit(":", 1)[-1]
    program_tokens = set(repo_name_tokens(program_name))
    tokens = [t for t in repo_name_tokens(base)
              if t not in program_tokens
              and t not in _GENERIC_ASSET_TOKENS
              and t not in SIDE_REPO_TOKENS]
    return tokens, _concat(" ".join(tokens))


def contains_in_scope_contract(repo, asset_names, program_name=""):
    """In-scope contract name contained in the repo name, or ''.

    Contained = every identity token of the asset appears in the
    repo name tokens, or the concatenated identity appears in the
    concatenated repo name (anchorstateregistry-adapter)."""
    name = _repo_name(repo)
    repo_tokens = set(repo_name_tokens(name))
    repo_concat = _concat(name)
    for asset in asset_names or []:
        tokens, concat = _asset_identity(asset, program_name)
        if not tokens or len(concat) < 3:
            continue
        if set(tokens).issubset(repo_tokens) or concat in repo_concat:
            return str(asset)
    return ""


def is_core_repo(repo, program_name=""):
    """True when the repo name is the program's core code repo:
    exactly the program name, or brand/core/contracts identity
    that is not merely brand + side word + core."""
    name = _repo_name(repo)
    tokens = repo_name_tokens(name)
    if not tokens:
        return False
    if program_name and _concat(name) == _concat(program_name):
        return True
    if not (set(tokens) & _CORE_TOKENS):
        return False
    # acme-governance-core / acme-adapter-contracts: the side word
    # is the identity, core/contracts is decoration -- side repo.
    # acme-core-governance keeps core first: core repo that also
    # carries governance, exempt.
    side_at = [i for i, t in enumerate(tokens)
               if t in SIDE_REPO_TOKENS]
    core_at = [i for i, t in enumerate(tokens) if t in _CORE_TOKENS]
    return not side_at or min(core_at) < min(side_at)


def side_repo_verdict(repo, asset_names=(), program_name=""):
    """Scoring verdict for one repo candidate.

    Returns {name, is_side_repo, side_tokens, eligible,
    score_delta, exemption, reason}. Non-side repos are eligible
    with delta 0 (core repos +30, so core outranks an equal-name
    side repo even before filtering). Side repos are ineligible
    (delta -1000) unless exempted by an in-scope contract name
    (+10: real scope evidence, still below core) or by being the
    core repo (+30)."""
    name = _repo_name(repo)
    side = side_tokens_in(name)
    core = is_core_repo(name, program_name)
    if not side:
        return {"name": name, "is_side_repo": False, "side_tokens": [],
                "eligible": True,
                "score_delta": 30 if core else 0,
                "exemption": "core repo" if core else "",
                "reason": (f"{name} is the core repo (+30)" if core
                           else f"{name} is not a side repo")}
    asset = contains_in_scope_contract(name, asset_names, program_name)
    if asset:
        return {"name": name, "is_side_repo": True,
                "side_tokens": side, "eligible": True,
                "score_delta": 10,
                "exemption": f"in-scope contract {asset}",
                "reason": (f"{name} is a {'/'.join(side)} side repo "
                           f"but contains in-scope contract name "
                           f"{asset}; eligible (+10)")}
    if core:
        return {"name": name, "is_side_repo": True,
                "side_tokens": side, "eligible": True,
                "score_delta": 30, "exemption": "core repo",
                "reason": (f"{name} carries {'/'.join(side)} but is "
                           f"the core repo; eligible (+30)")}
    return {"name": name, "is_side_repo": True, "side_tokens": side,
            "eligible": False, "score_delta": -1000, "exemption": "",
            "reason": (f"{name} is a {'/'.join(side)} side repo and "
                       f"contains no in-scope contract name and is "
                       f"not the core repo; ineligible for adoption")}


def filter_side_repos(repos, asset_names=(), program_name=""):
    """(kept, rejected) preserving order. Rejected entries are
    (repo, verdict) so the caller can record exactly why each side
    repo was turned away. If every candidate is an unexempted side
    repo, kept is empty -- adopt none, never the side repo just
    because it is the only match."""
    kept, rejected = [], []
    for repo in repos or []:
        verdict = side_repo_verdict(repo, asset_names, program_name)
        if verdict["eligible"]:
            kept.append(repo)
        else:
            rejected.append((repo, verdict))
    return kept, rejected


def rank_repo_candidates(repos, asset_names=(), program_name=""):
    """Candidates best-first by side-repo scoring alone: core
    repos, then plain repos, then exempted side repos, then
    ineligible side repos last. Stable within a tier; combine
    with the caller's asset-match score via score_delta."""
    def key(item):
        index, repo = item
        verdict = side_repo_verdict(repo, asset_names, program_name)
        return (-verdict["score_delta"], index)
    return [repo for _i, repo in sorted(enumerate(repos or []),
                                         key=key)]
