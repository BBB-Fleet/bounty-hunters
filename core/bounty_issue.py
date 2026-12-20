"""Fix26 (Blade Dec 20): verify a GitHub-issue bounty listing points
at the code Fleet 2 is actually auditing.

Some programs (disclose.io listings especially) publish each bounty as
a GitHub issue, one issue per contract. The listing can name the wrong
sibling issue: Proof of Humanity's listing pointed at the UBI-token
bounty issue, while the PoH contract's bounty was a different issue in
the same repo. Fleet 2 then audited one contract under another
contract's bounty terms.

Rule: the bounty issue must link the audited repo (or a file in it).
If the listed issue does not, look through the same repo's open
bounty issues and adopt the one that does. If none does, the scope is
recorded as unverified — never guessed.

Pure functions here; the scanner does the fetching.
"""
import re

_ISSUE_URL_RE = re.compile(
    r"https?://github\.com/([\w.-]+)/([\w.-]+)/issues/(\d+)", re.I)
_GH_LINK_RE = re.compile(
    r"https?://github\.com/([\w.-]+)/([\w.-]+)(?:/(?:blob|tree)/[^/\s)]+/([^\s)#?]+))?",
    re.I)


def parse_issue_url(url):
    """(owner, repo, number) or None."""
    m = _ISSUE_URL_RE.search(str(url or ""))
    if not m:
        return None
    return m.group(1), m.group(2), int(m.group(3))


def _norm_repo(owner, repo):
    repo = re.sub(r"\.git$", "", str(repo or ""), flags=re.I)
    return f"{str(owner or '').lower()}/{repo.lower()}"


def repo_slug(repo_url):
    m = re.search(r"github\.com/([\w.-]+)/([\w.-]+)", str(repo_url or ""), re.I)
    return _norm_repo(m.group(1), m.group(2)) if m else ""


def issue_links(body):
    """[(owner/repo, file_path_or_'')] linked from an issue body."""
    out = []
    for m in _GH_LINK_RE.finditer(str(body or "")):
        owner, repo, path = m.group(1), m.group(2), m.group(3) or ""
        if repo.lower() in ("issues", "pulls"):
            continue
        out.append((_norm_repo(owner, repo), path))
    return out


def issue_targets_repo(issue, audited_slug):
    """True when the issue body links the audited repo (or a file in it)."""
    if not audited_slug:
        return False
    return any(slug == audited_slug
               for slug, _p in issue_links((issue or {}).get("body")))


def linked_files(issue, audited_slug):
    """Files in the audited repo the issue links (scope hints)."""
    return [p for slug, p in issue_links((issue or {}).get("body"))
            if slug == audited_slug and p]


def _looks_like_bounty(issue):
    text = f"{(issue or {}).get('title', '')}".lower()
    labels = " ".join(str((l or {}).get("name", "")).lower()
                      for l in (issue or {}).get("labels") or []
                      if isinstance(l, dict))
    return "bounty" in text or "bounty" in labels


def pick_bounty_issue(audited_repo_url, listed_issue, repo_issues):
    """Decide which bounty issue covers the audited repo.

    Returns {verified, issue_url, issue_number, issue_title,
    scope_files, reason, listed_issue_url}."""
    audited = repo_slug(audited_repo_url)
    listed_url = str((listed_issue or {}).get("html_url") or "")
    base = {"listed_issue_url": listed_url, "verified": False,
            "issue_url": listed_url,
            "issue_number": (listed_issue or {}).get("number"),
            "issue_title": (listed_issue or {}).get("title", ""),
            "scope_files": [], "reason": ""}
    if not audited:
        base["reason"] = "no audited repo to match the bounty issue against"
        return base
    if listed_issue and issue_targets_repo(listed_issue, audited):
        base.update(verified=True,
                    scope_files=linked_files(listed_issue, audited),
                    reason="listed bounty issue links the audited repo")
        return base
    matches = [i for i in (repo_issues or [])
               if isinstance(i, dict) and not i.get("pull_request")
               and _looks_like_bounty(i)
               and issue_targets_repo(i, audited)]
    if matches:
        # Prefer the issue that links a specific file in the repo.
        matches.sort(key=lambda i: (-len(linked_files(i, audited)),
                                    int(i.get("number") or 0)))
        best = matches[0]
        base.update(verified=True, issue_url=best.get("html_url", ""),
                    issue_number=best.get("number"),
                    issue_title=best.get("title", ""),
                    scope_files=linked_files(best, audited),
                    reason=(f"listed issue #{(listed_issue or {}).get('number')} "
                            f"does not link {audited}; adopted bounty issue "
                            f"#{best.get('number')} which does"))
        return base
    linked = sorted({s for s, _p in issue_links((listed_issue or {}).get("body"))})
    base["reason"] = (f"bounty issue does not link the audited repo {audited}"
                      + (f" (it links {', '.join(linked[:3])})" if linked else "")
                      + "; no sibling bounty issue links it either - scope unverified")
    return base
