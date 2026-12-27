"""
BBB Fleet 2: Bounty Hunters — Agent 1: Scanner (Bounty Intel Scraper)
=====================================================================
Fix25 (Blade Dec 20 2026): the Scanner checks ALL 12 bounty sites
(every source is visited and its status recorded — live fetch or
the exact skip reason), uses Fleet 1 real-world market data from
Neon (read-only, core/fleet1_market_data.py) to rank/pick real
bounties, and is helped by the Broadcaster (discovery enrichment)
and the Closer (scope verification hints). The Accountant then
hands the picked bounties out to agents 2-8.

Rewritten 2026-11-28. The previous scanner never touched the network:
it returned one hardcoded fabricated program per source. This version
fetches each source's real public endpoint, parses only what the source
actually returns, and FAILS CLOSED: any fetch/parse failure returns []
for that source and logs it. It never invents a bounty, never falls back
to hardcoded entries, and only includes bounties that are open/active.

Live sources (endpoints verified 2026-11-28):
  disclose.io    https://raw.githubusercontent.com/disclose/diodb/master/program-list.json
                 (2,433 programs; filter: policy alive + offers bounty)
  BountiesAlert  https://bountiesalert.com/programs (server-rendered HTML, paginated)
  Bugcrowd       https://bugcrowd.com/engagement_listings (public JSON, paginated)
  Immunefi       https://immunefi.com/public-api/bounties.json (145 open of 217)
  Code4rena      https://code4rena.com/audits (server-rendered; 0 live contests today)
  Sherlock       https://api-audit-engine.sherlock.xyz/v1/bug-bounty/programs
                 (bug-bounty programs API, NOT contests; paginated,
                 scope contracts in the program detail)
  Cantina        https://cantina.xyz/api/v0/bounties (public JSON;
                 live public_bounty only, structured contract scope)
  HackenProof    https://hackenproof.com/sitemap.xml (program slugs;
                 scope/active state from each program page)

Skipped (each logs its reason and returns []):
  Open Bug Bounty - Cloudflare bot challenge (HTTP 403) on homepage and
                    /api/; no keyless access.
  HuntBug         - directory data is a hardcoded 12-item demo array in the
                    site's JS with mismatched name/slug pairs; program links
                    route to signup. No verifiable public program pages.
  HackerOne       - directory is JS + GraphQL; unauthenticated GraphQL times
                    out and programs.json returns 406. Official API needs a
                    token.
  Tier 3 feeds (disclose.io X, HuntBug Discord, Open Bug Bounty Telegram)
                  - no API tokens configured.
"""

import asyncio
import hashlib
import os
import json
import math
import re
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import urljoin

import aiohttp

from core.bounty_shared_config import MASTER_BUG_BOUNTY_SOURCES
# Run #385 fix (Dec 8, 2026): _fetch_immunefi calls _extract_addresses,
# which lives in core/target_intake.py — without this import every
# Immunefi fetch raised NameError and returned [], starving the loop of
# its only repo+payout source.
from core.target_intake import (
    _extract_addresses, match_org_repo, scope_repo_candidates,
    verify_repo_source)
from core.doability import (
    match_specialist, route_by_source, verified_source_scope,
    verified_structured_scope)
from core.scanner_scope import (
    normalize_structured_scope, structured_scope as _structured_scope)
from core.bounty_issue import parse_issue_url, pick_bounty_issue

AGENT_ID = 1
AGENT_NAME = "B2 Scanner"

REQUEST_TIMEOUT = 25  # seconds, every request
MAX_PAGES_PER_SOURCE = 3
MAX_RAW_PER_SOURCE = 150
# Pool cap for one scan: how many ranked bounties a single scrape
# returns to the continuous loop. This is NOT a daily cap — the loop
# re-scrapes when the pool is exhausted and attempts as many bounties
# as it finds. (Fix #11: the old TOTAL_DAILY_RUNS = 17 batch cap is gone.)
MAX_SCAN_RESULTS = 100
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0 Safari/537.36"
)

# Discovery rules live in core.bounty_shared_config (TARGET_DISCOVERY_RULES);
# do not redefine them here — an earlier local copy drifted out of sync
# with the config (extra fields, never referenced).

# Tier display names, keyed by the config tier key. (Fix #11, B-LOW-7:
# the old per-tier "AI-friendliness" constants (0.6–0.9) were invented
# guesses that steered cycle selection with no measurement behind
# them. They are deleted; ranking now uses measured detail
# completeness instead — see compute_priority_score.)
_TIER_META = {
    "TIER_1_FULLY_OPEN": "Tier 1",
    "TIER_2_PUBLIC_LISTS": "Tier 2",
    "TIER_3_BROADCAST_FEEDS": "Tier 3",
    "TIER_4_WEB3_PLATFORMS": "Tier 4",
}

# Fix29 per-source health: last HTTP status per fetched URL and the
# last scan's per-platform health record. A source answering HTTP
# 200 with 0 programs normalized is a WARNING (adapter/schema
# drift), never silently "live".
_HTTP_HEALTH: dict = {}
SOURCE_HEALTH: dict = {}


def _log(msg: str) -> None:
    print(f"[{AGENT_NAME}] {msg}", flush=True)


# Fix25: last scan's all-12-sources check record + Fleet 1 market
# data summary, for the runner's hash chain / Neon payload.
LAST_SCAN_REPORT: dict = {}


def source_checks() -> list:
    """All 12 bounty sites and how each is checked: live keyless
    fetch, or skipped with the exact reason (token/browser/demo
    data). The Scanner visits every one on every scan."""
    checks = []
    for tier_key, entries in MASTER_BUG_BOUNTY_SOURCES.items():
        for entry in entries:
            checks.append({
                "key": entry["key"], "name": entry["name"],
                "url": entry["url"], "tier": tier_key,
                "status": "skipped" if entry.get("skip_reason") else "live",
                "skip_reason": entry.get("skip_reason") or "",
                "api_url": entry.get("api_url") or "",
            })
    return checks


def detail_completeness(has_repo: bool, has_scope: bool,
                        has_onchain_target: bool, has_payout: bool) -> float:
    """Measured detail completeness, 0.0–1.0 (fix #11, item 12).

    The four inputs are facts observed from the source's own listing:
    a repo is published, in-scope assets/scope are published, a real
    on-chain target (contract address / program ID) is published, a
    payout is published. Nothing here is guessed or invented.
    """
    signals = (bool(has_repo), bool(has_scope),
               bool(has_onchain_target), bool(has_payout))
    return sum(1 for s in signals if s) / 4.0



def normalize_str_list(value) -> list:
    """Scope/vuln-type fields as a list of strings.

    A bare string is ONE item (split on ';' only) — never iterated
    character by character (the practice Scope: F,l,a,s,h bug).
    """
    if value is None:
        return []
    if isinstance(value, str):
        return [s.strip() for s in value.split(";") if s.strip()]
    if isinstance(value, (list, tuple, set)):
        out = []
        for item in value:
            out.extend(normalize_str_list(item) if isinstance(item, str)
                       else [str(item)])
        return [s for s in out if s]
    return [str(value)]


def solvability_score(bounty: dict) -> float:
    """How solvable a listing is, 0-100, from measured facts only.

    A resolvable repo/source dominates (60): without source there is
    no real bug to ground and no real PoC to write, whatever the
    payout. Published scope (20), an on-chain target (10), a known
    payout (5) and a specialist-matched type (5) add up. An org link
    that might resolve to a repo earns 10 as a candidate signal but
    does NOT make the listing attemptable until a repo is adopted.
    A tree-proven policy/docs-only repo (no_supported_source) earns
    no repo points at all — it is not source (Grafana gate).
    """
    bounty = bounty or {}
    score = 0.0
    if _github_repo_url(bounty.get("repo_url") or "") and \
            bounty.get("repo_source_status") != "no_supported_source":
        score += 60.0
    elif verified_structured_scope(bounty):
        # Address-only with pinned-block bytecode proof: real
        # target surface, no repo required (below repo+source).
        score += 50.0
    elif bounty.get("github_org_url"):
        score += 10.0
    if bounty.get("has_scope") or bounty.get("scope"):
        score += 20.0
    if bounty.get("has_onchain_target"):
        score += 10.0
    if bounty.get("program_max_payout_usd") or bounty.get("reward_info"):
        score += 5.0
    if str(bounty.get("vulnerability_type") or "") in (
            "smart_contract_audit", "defi_vulnerability", "solana_rust",
            "cross_chain_bridge"):
        score += 5.0
    return min(100.0, score)


def attemptable_reason(bounty: dict) -> str:
    """Why a listing is/isn't attemptable (for skip logs + payloads)."""
    bounty = bounty or {}
    vsrc = verified_source_scope(bounty)
    if vsrc and (bounty.get("platform_url")
                 or bounty.get("program_url") or bounty.get("bounty_url")):
        match = bounty.get("specialist_match") or match_specialist(bounty)
        if match.get("agent_id"):
            providers = ", ".join(sorted({
                str((e.get("source_verification") or {}).get("provider"))
                for e in vsrc}))
            return (f"attemptable verified-source: {len(vsrc)} "
                    f"in-scope contract(s) with verified source "
                    f"({providers}; repo not required) + "
                    f"{match.get('reason') or 'specialist matched'}")
        return ("not attemptable: verified source present but no "
                "specialist can do this bounty — "
                + (match.get("reason") or "no match"))
    verified = verified_structured_scope(bounty)
    if verified and (bounty.get("platform_url")
                     or bounty.get("program_url")
                     or bounty.get("bounty_url")):
        match = bounty.get("specialist_match") or match_specialist(bounty)
        if match.get("agent_id"):
            repo_note = ""
            if _github_repo_url(bounty.get("repo_url") or "") and \
                    bounty.get("repo_source_status") == "fetch_failed":
                repo_note = ("; repo fetch failed ("
                             + (bounty.get("repo_source_reason")
                                or "unverified")
                             + ") but structured scope stands")
            return (f"attemptable address-only: {len(verified)} "
                    f"in-scope contract(s) verified on-chain "
                    f"(structured scope, no repo required; "
                    f"specialist fetches provider-verified source"
                    f"{repo_note}) + "
                    f"{match.get('reason') or 'specialist matched'}")
        return ("not attemptable: address-only structured scope "
                "verified on-chain but no specialist can do this "
                "bounty — " + (match.get("reason") or "no match"))
    if not _github_repo_url(bounty.get("repo_url") or ""):
        if bounty.get("github_org_url"):
            return ("not attemptable: only a GitHub org link "
                    f"({bounty['github_org_url']}), no repo resolved "
                    f"({bounty.get('repo_resolution') or 'org_unresolved'}); "
                    "address-only programs get no attempt slot")
        return ("not attemptable: no resolvable repo/source published; "
                "address-only or thin listings get no attempt slot")
    if not (bounty.get("platform_url") or bounty.get("program_url")
            or bounty.get("bounty_url")):
        return "not attemptable: repo resolved but no program URL"
    match = bounty.get("specialist_match") or match_specialist(bounty)
    # Fix20: tree verdict first — unknown-type programs derive type
    # from verified source language, so "no specialist" before
    # verification is premature; docs-only is "not picked" regardless.
    # Grafana gate: a repo URL is not source. Attemptable only after
    # the repo tree was checked and contains supported source; a
    # policy/docs-only repo is not picked with the tree reason,
    # and no specialist is assigned before verification.
    status = str(bounty.get("repo_source_status") or "unverified")
    if status == "no_supported_source":
        return ("not picked: "
                + (bounty.get("repo_source_reason")
                   or f"repo {bounty.get('repo_url')} is "
                      "policy/docs-only with no supported source")
                + "; no real code repo named in program scope "
                  "resolved, no specialist assigned, no attempt slot")
    if status == "fetch_failed":
        return ("not attemptable: repo source could not be "
                "tree-verified this scan ("
                + (bounty.get("repo_source_reason") or "GitHub API "
                   "fetch failed")
                + "); no specialist assigned until supported "
                  "source is verified")
    if status != "verified_source" or not bounty.get("repo_source_verified"):
        return ("not attemptable: repo source not yet tree-verified "
                f"({bounty.get('repo_url')}); no specialist assigned "
                "until the tree shows supported source")
    if not match.get("agent_id"):
        return ("not attemptable: no specialist can do this bounty — "
                + (match.get("reason") or "no capability match"))
    return (f"attemptable: tree-verified repo source + program URL + "
            f"{match.get('reason') or 'specialist matched'}")


def is_attemptable(bounty: dict) -> bool:
    """True only with tree-verified source + program URL + a specialist.

    Solvability-first (Blade, Dec 17): an on-chain address alone is
    NOT attemptable — with no source, analysis cannot ground a real
    bug and the only PoC possible was the retired observation
    template probing an arbitrary first asset. Payout is not
    required (some sources publish a repo/scope but no amount; the
    payout is then honestly unknown, ranked as a tiebreak).

    Grafana gate (Dec 17): a repo URL alone is NOT attemptable
    either — grafana/bugbounty (4 markdown files) was assigned to
    the Minter and staged a wasted non-PASS report. The repo tree
    must be verified to contain supported source
    (repo_source_verified, set by apply_source_verification after
    core.target_intake.verify_repo_source) before a specialist is
    assigned or an attempt slot consumed.
    """
    bounty = bounty or {}
    match = bounty.get("specialist_match") or match_specialist(bounty)
    if not ((bounty.get("platform_url") or bounty.get("program_url")
             or bounty.get("bounty_url")) and match.get("agent_id")):
        return False
    if _github_repo_url(bounty.get("repo_url") or "") and \
            bounty.get("repo_source_status") == "verified_source" and \
            bounty.get("repo_source_verified"):
        return True
    # Fix29 address-only: verified structured scope, no repo.
    # Fix31: verified source (Sourcify/Routescan/Blockscout) also
    # qualifies — repo OR verified source, no contradiction.
    return bool(verified_structured_scope(bounty)
                or verified_source_scope(bounty))


def reconcile_attemptable(bounty: dict) -> dict:
    """Fix34: flag and reason must agree. Recompute both from the
    same predicate; a contradictory pair (Kiln attemptable=True
    with a not-attemptable reason) is rejected and rewritten."""
    bounty["attemptable"] = is_attemptable(bounty)
    bounty["attemptable_reason"] = attemptable_reason(bounty)
    reason = bounty["attemptable_reason"]
    agrees = reason.startswith("attemptable") == bounty["attemptable"]
    bounty["attemptable_consistent"] = bool(agrees)
    if not agrees:  # fail closed: never label attemptable on a
        # not-attemptable reason, or vice versa
        bounty["attemptable"] = False
        bounty["attemptable_reason"] = (
            "not attemptable: contradictory classification rejected "
            f"(flag/reason disagreed: {reason})")
    bounty["picked"] = bounty["attemptable"]
    return bounty


def apply_source_verification(bounty: dict, verification: dict,
                              resolved_repo_url: str = "",
                              rejected_repos: list = None) -> dict:
    """Apply a repo-tree verification verdict to a normalized bounty.

    This is the ONLY place a specialist gets assigned: assignment,
    attemptable, and not_picked all derive from the verdict.
    verified_source -> assigned + attemptable (capability match
    permitting); anything else -> unassigned + not picked with
    the verification reason. When the docs-only repo was resolved
    to a scope code repo, resolved_repo_url swaps repo_url and
    rejected_repos records what was turned away and why.
    """
    verification = verification or {}
    if rejected_repos:
        bounty["rejected_repos"] = list(rejected_repos)
    if resolved_repo_url and \
            resolved_repo_url != bounty.get("repo_url"):
        bounty["repo_url"] = resolved_repo_url
        bounty["repo_source"] = "program_scope_after_docs_only"
        bounty["has_repo"] = True
    status = str(verification.get("status") or "fetch_failed")
    bounty["repo_source_status"] = status
    bounty["repo_source_verified"] = status == "verified_source"
    bounty["repo_source_reason"] = str(verification.get("reason") or "")
    bounty["repo_source_verification"] = {
        k: verification.get(k) for k in (
            "status", "repo_url", "reason", "supported_file_count",
            "supported_files", "tree_file_count", "extensions",
            "docs_only", "policy_docs_repo")
    }
    # Fix20: verified source language is real type evidence. A
    # program whose listing proved no type (unknown) but whose
    # tree-verified repo is Solidity/Vyper is a smart-contract
    # program; Rust/Anchor is Solana. Website-only scope is never
    # overridden by repo contents (out-of-scope code is not scope).
    if bounty["repo_source_verified"] and \
            str(bounty.get("vulnerability_type") or "unknown") == "unknown":
        exts = {str(e).lower() for e in
                (verification.get("extensions") or {})}
        files = " ".join(str(f).lower() for f in
                         (verification.get("supported_files") or []))
        if exts & {".sol", ".vy"} or ".sol" in files or ".vy" in files:
            bounty["vulnerability_type"] = "smart_contract_audit"
            bounty["bounty_type"] = "smart_contract_audit"
            bounty["vulnerability_type_basis"] = "tree-verified Solidity/Vyper source"
        elif ".rs" in exts or ".rs" in files:
            bounty["vulnerability_type"] = "solana_rust"
            bounty["bounty_type"] = "solana_rust"
            bounty["vulnerability_type_basis"] = "tree-verified Rust source"
        bounty["specialist_match"] = match_specialist(bounty)
    match = bounty.get("specialist_match") or match_specialist(bounty)
    if bounty["repo_source_verified"]:
        # Fix29: route by fetched source language on EVERY verified
        # repo, regardless of listing vulnerability_type (a Solidity
        # repo stamped solana_rust, or vice versa, reroutes here).
        match, route_note = route_by_source(bounty, verification, match)
        bounty["specialist_route_note"] = route_note
    bounty["specialist_match"] = match
    if bounty["repo_source_verified"] or \
            verified_structured_scope(bounty) or \
            verified_source_scope(bounty):
        bounty["assigned_specialist"] = match.get("specialist")
        bounty["assigned_agent_id"] = match.get("agent_id")
    else:
        # No specialist assigned to unverified/docs-only repos —
        # the Grafana/Minter wasted attempt must not recur.
        bounty["assigned_specialist"] = None
        bounty["assigned_agent_id"] = None
    bounty["solvability_score"] = solvability_score(bounty)
    bounty["priority_score"] = compute_priority_score(
        bounty.get("program_max_payout_usd") or 0,
        bounty.get("program_severity") or "MEDIUM",
        bounty.get("detail_completeness", 0.0),
        solvability=bounty["solvability_score"])
    reconcile_attemptable(bounty)
    return bounty



def compute_priority_score(reward_value: float, program_severity: str = "",
                           completeness: float = 0.0,
                           solvability: float = None) -> float:
    """Solvability-first ranking; payout is a tiebreak ONLY.

    Priority = solvability (0-100) x 100 + log10(payout+1) x 10, so
    the entire payout range ($0-$1M = 0-60 points) cannot outweigh
    even one solvability point (100). The old payout-derived tier
    term is deleted: payout was counted twice (log term + tier term)
    and a $1M address-only program outranked solvable repo programs.
    `program_severity` is accepted for call compatibility and ignored
    for ranking (it is derived from payout). Legacy callers passing
    only completeness get completeness x 100 as the solvability proxy.
    """
    if solvability is None:
        solvability = max(0.0, min(1.0, float(completeness or 0.0))) * 100.0
    payout_term = math.log10(max(float(reward_value or 0.0), 0.0) + 1) * 10.0
    return float(solvability) * 100.0 + payout_term


def _parse_money(text) -> float:
    """Parse '$200', '$50,000', '$200 - $3,000' (takes the max) -> float. 0.0 if unparsable."""
    if text is None:
        return 0.0
    if isinstance(text, (int, float)):
        return float(text)
    amounts = re.findall(r"[\d,]+(?:\.\d+)?", str(text).replace("$", ""))
    if not amounts:
        return 0.0
    try:
        return max(float(a.replace(",", "")) for a in amounts)
    except ValueError:
        return 0.0


def _severity_for_reward(reward: float) -> str:
    """Program-level tier derived ONLY from the published max payout.

    Fix #10 (F2-H1): this is a PROGRAM tier used to rank programs for
    discovery. It must never be presented as a finding's severity —
    no finding exists at scan time.
    """
    if reward is None or reward <= 0:
        return "MEDIUM"
    if reward >= 100_000:
        return "CRITICAL"
    if reward >= 10_000:
        return "HIGH"
    if reward >= 1_000:
        return "MEDIUM"
    return "LOW"


def _github_repo_url(url: str) -> str:
    """Normalize any github.com URL to its repo root, or '' if not a repo URL."""
    if not url:
        return ""
    m = re.match(r"https?://github\.com/([^/\s]+)/([^/\s#?]+)", url.strip())
    if not m:
        return ""
    repo = m.group(2)
    repo = re.sub(r"\.git$", "", repo)
    return f"https://github.com/{m.group(1)}/{repo}"


def _parse_iso_datetime(text):
    if not text:
        return None
    try:
        return datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", str(name).lower()).strip("-")
    return slug or "unknown"


def derive_vulnerability_type(scope=None, asset_names=None,
                              asset_types=None,
                              has_onchain_target=False,
                              repo_url="") -> str:
    """Fix20 (audit item 8): type from published scope/assets, never
    from the platform name. Every Immunefi program used to be stamped
    smart_contract_audit (website programs included), bypassing the
    uncovered-type rejection and defaulting to Minter. Now: contract
    asset/address/.sol scope -> smart_contract_audit; Solana/Anchor
    scope -> solana_rust; website-only assets -> website (no
    specialist covers it, honestly unassigned); contest repos under
    code-423n4/sherlock-audit are audit contests by construction;
    anything unproven -> unknown."""
    types = {str(t).lower() for t in (asset_types or []) if t}
    text = " ".join(str(s) for s in list(scope or [])
                    + list(asset_names or [])).lower()
    if "solana" in text or "anchor" in text or ".rs" in text:
        return "solana_rust"
    if ("smart_contract" in types or has_onchain_target
            or ".sol" in text or ".vy" in text
            or "smart_contract:" in text
            or _extract_addresses(text)):
        return "smart_contract_audit"
    repo = str(repo_url or "").lower()
    if "github.com/code-423n4/" in repo or "github.com/sherlock-audit/" in repo:
        return "smart_contract_audit"
    if types and types <= {"websites_and_applications", "website",
                           "web", "mobile", "api"}:
        return "website"
    if "websites_and_applications" in types and "smart_contract" not in types:
        return "website"
    return "unknown"


def _enrichment_key(raw: dict):
    """Fix20: solvability-first enrichment order (payout tiebreak
    only). Detail/org budgets were spent payout-first, contradicting
    solvability-first selection: a $1M thin listing ate the budget a
    scoped, on-chain, org-linked program needed."""
    raw = raw or {}
    score = 0.0
    if raw.get("github_org_url"):
        score += 40.0
    if raw.get("has_scope") or raw.get("scope"):
        score += 30.0
    if raw.get("has_onchain_target"):
        score += 20.0
    if raw.get("asset_names"):
        score += 10.0
    return score + math.log10(max(float(raw.get("reward_info") or 0.0), 0.0) + 1)



# ---------------------------------------------------------------------------
# Solvability-first selection + generic extraction (Blade, Dec 17 2026)
#
# Attempt slots are for programs with a resolvable repo/source. An
# address-only program (however large the payout) is not picked:
# there is no source to ground a real bug/PoC in, and template-probing
# its first asset address is retired. Payout is a tiebreak only and
# is never double-counted through a payout-derived tier term.
# ---------------------------------------------------------------------------

# Fix21: 24 detail pages/source left Bugcrowd 72 open -> 0 repo
# (only 24 briefs ever fetched) and disclose enrichment at 2/23.
# 48 fetched 8-wide is still bounded; org resolution likewise.
DETAIL_ENRICH_LIMIT = 48
ORG_RESOLUTION_LIMIT = 40

_RESERVED_GITHUB_OWNERS = {
    "settings", "orgs", "marketplace", "features", "pricing", "about",
    "security", "sponsors", "topics", "collections", "explore",
    "github", "actions", "apps", "login", "join", "search",
    # Platform-owned accounts: a footer/social link to the platform
    # itself is not the program's repo. Contest orgs that DO host
    # program repos (code-423n4, sherlock-audit) are not listed.
    "bugcrowd", "immunefi", "disclose", "bountiesalert", "hackerone",
}


def _github_org_url(url: str) -> str:
    """Org-only github.com URL -> normalized org URL, or ''."""
    if not url:
        return ""
    m = re.match(r"https?://github\.com/([^/\s#?]+)/?\s*$", str(url).strip())
    if not m or m.group(1).lower() in _RESERVED_GITHUB_OWNERS:
        return ""
    return f"https://github.com/{m.group(1)}"


def _unescape_url_text(text) -> str:
    """Fix21: brief/detail pages embed JSON with escaped slashes
    (github.com\\/owner\\/repo) and percent-encoding; the plain
    regex saw zero repos on Bugcrowd briefs. Normalize first."""
    text = str(text or "")
    return (text.replace("\\/", "/").replace("%2F", "/")
            .replace("%2f", "/").replace("&quot;", '"'))


def _extract_github_repos(text) -> list:
    """All distinct owner/repo URLs mentioned in text/HTML, in order."""
    repos = []
    for m in re.finditer(
            r"github\.com/([A-Za-z0-9_.\-]+)/([A-Za-z0-9_.\-]+)",
            _unescape_url_text(text)):
        owner, repo = m.group(1), re.sub(r"\.git$", "", m.group(2))
        repo = repo.rstrip(".,);\"'")
        if owner.lower() in _RESERVED_GITHUB_OWNERS or not repo:
            continue
        if repo.lower() in ("sponsors", "followers", "following",
                            "repositories", "issues", "pulls"):
            continue
        url = f"https://github.com/{owner}/{repo}"
        if url not in repos:
            repos.append(url)
    return repos


def _extract_github_orgs(text) -> list:
    """Org-only github.com links in text (hrefs with no repo segment)."""
    orgs = []
    for m in re.finditer(
            r"https?://github\.com/([A-Za-z0-9_.\-]+)(?=[\"'\s<>\\)]|$)",
            _unescape_url_text(text)):
        org = _github_org_url(f"https://github.com/{m.group(1)}")
        if org and org not in orgs:
            orgs.append(org)
    return orgs


def _pick_github_repo(candidates, program_name="", corroboration_text=""):
    """Pick the program's repo from candidates, or '' if none is safe.

    Fix20 (audit item 8): a single candidate is no longer adopted
    unconditionally — a lone footer/social link tree-verifies as *a*
    code repo, not *the program's*. The winner (single or several)
    must share a name token with the program name or the published
    scope/asset text (corroboration_text), uniquely. Generic tokens
    (protocol/labs/finance/...) never corroborate alone."""
    candidates = [c for c in (candidates or []) if _github_repo_url(c)]
    # Fix21: website/landing/audit-reports repos are never the
    # auditable code (origin-website, usdt0-audit-reports burned
    # verify budget). Policy repos (bugbounty/security) stay
    # adoptable — scope resolution starts from them.
    non_code = {"website", "landing", "homepage", "audit", "audits",
                "reports", "docs", "documentation", "blog",
                "frontend", "marketing", "whitepaper"}
    candidates = [
        c for c in candidates
        if not (set(re.split(r"[^a-z0-9]+",
                             _github_repo_url(c).rsplit("/", 1)[-1].lower()))
                & non_code)]
    if not candidates:
        return ""
    generic = {"protocol", "labs", "lab", "finance", "network",
               "foundation", "the", "app", "io", "xyz", "org"}
    program_tokens = (set(re.split(
        r"[^a-z0-9]+",
        (str(program_name or "") + " " + str(corroboration_text or "")).lower()))
        - {""} - generic)
    if len(candidates) == 1:
        url = _github_repo_url(candidates[0])
        tokens = set(re.split(
            r"[^a-z0-9]+", url.split("github.com/", 1)[1].lower())) - {""}
        # Substring corroboration for fused names (lidofinance ~ lido).
        if program_tokens and not any(
                t in tokens or any(t in tok or tok in t for tok in tokens
                                   if len(tok) >= 4 and len(t) >= 4)
                for t in program_tokens):
            return ""
        return url
    scored = []
    for url in candidates:
        owner_repo = url.split("github.com/", 1)[1]
        tokens = set(re.split(r"[^a-z0-9]+", owner_repo.lower())) - {""}
        scored.append((len(program_tokens & tokens), url))
    scored.sort(key=lambda item: -item[0])
    if scored[0][0] == 0:
        return ""
    if len(scored) > 1 and scored[1][0] == scored[0][0]:
        return ""
    return _github_repo_url(scored[0][1])


def _iter_string_values(obj, key="", depth=0):
    """Yield (key, string) for every string in a nested JSON value."""
    if depth > 6:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _iter_string_values(v, str(k), depth + 1)
    elif isinstance(obj, list):
        for v in obj[:100]:
            yield from _iter_string_values(v, key, depth + 1)
    elif isinstance(obj, str) and obj:
        yield key, obj


def _extract_repo_from_obj(obj, program_name=""):
    candidates = []
    for _key, value in _iter_string_values(obj):
        for repo in _extract_github_repos(value):
            if repo not in candidates:
                candidates.append(repo)
    return _pick_github_repo(candidates, program_name)


def _extract_org_from_obj(obj):
    for _key, value in _iter_string_values(obj):
        orgs = _extract_github_orgs(value)
        if orgs:
            return orgs[0]
    return ""


_PAYOUT_KEY_RE = re.compile(
    r"(reward|payout|prize|maxbounty|bountyamount|bounty_amount|"
    r"prizepool|prize_pool|rewardpool)", re.I)
_PAYOUT_SKIP_KEY_RE = re.compile(
    r"(count|date|percent|points|token|rank|participants)", re.I)


def _extract_payout_from_obj(obj) -> float:
    """Published max payout from listing fields, 0.0 when unpublished.

    Only keys that name a reward/payout/prize count; counts, dates
    and token amounts never become a dollar payout.
    """
    best = 0.0

    def walk(value, key=""):
        nonlocal best
        if isinstance(value, dict):
            for k, v in value.items():
                walk(v, str(k))
        elif isinstance(value, list):
            for v in value[:100]:
                walk(v, key)
        elif _PAYOUT_KEY_RE.search(key) and not _PAYOUT_SKIP_KEY_RE.search(key):
            amount = _parse_money(value)
            if 0 < amount <= 100_000_000:
                best = max(best, amount)

    walk(obj)
    return best


_SCOPE_KEY_RE = re.compile(
    r"(scope|assets?|targets?|in_?scope|eligible)", re.I)


def _scope_label(item) -> str:
    if isinstance(item, dict):
        parts = [str(item.get(k) or "").strip() for k in
                 ("type", "description", "name", "url", "target",
                  "asset", "scope")]
        label = ": ".join(p for p in parts if p)
        return label[:300]
    return str(item or "").strip()[:300]


def _extract_scope_from_obj(obj) -> list:
    """In-scope asset/scope labels published in the listing itself."""
    scope = []

    def walk(value, key=""):
        if isinstance(value, dict):
            for k, v in value.items():
                if _SCOPE_KEY_RE.search(str(k)) and isinstance(v, (list, str)):
                    items = v if isinstance(v, list) else [v]
                    for item in items[:50]:
                        label = _scope_label(item)
                        if label and label not in scope:
                            scope.append(label)
                else:
                    walk(v, str(k))
        elif isinstance(value, list):
            for v in value[:100]:
                walk(v, key)

    walk(obj)
    return scope[:50]


def _html_to_text(html: str) -> str:
    text = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", str(html or ""))
    text = re.sub(r"(?s)<[^>]+>", "\n", text)
    text = (text.replace("&amp;", "&").replace("&lt;", "<")
            .replace("&gt;", ">").replace("&quot;", '"')
            .replace("&#39;", "'").replace("&nbsp;", " "))
    lines = [re.sub(r"\s+", " ", line).strip() for line in text.splitlines()]
    return "\n".join(line for line in lines if line)


def _extract_scope_from_text(text: str) -> list:
    """Scope/target lines + published addresses from a detail page."""
    scope = []
    for line in str(text or "").splitlines():
        low = line.lower()
        if any(k in low for k in ("in scope", "in-scope", "scope:",
                                  "targets:", "eligible assets")) \
                and 8 <= len(line) <= 300 and line not in scope:
            scope.append(line)
        if len(scope) >= 20:
            break
    for addr in _extract_addresses(text or "")[:20]:
        label = f"smart_contract: {addr}"
        if label not in scope:
            scope.append(label)
    return scope


def _extract_payout_from_text(text: str) -> float:
    """Max $ amount stated near reward/bounty/prize/payout wording."""
    best = 0.0
    for m in re.finditer(
            r"(?i)(reward|bounty|prize|payout|maximum|max)[^$\n]{0,80}"
            r"\$\s*([\d,]+(?:\.\d+)?)", str(text or "")):
        amount = _parse_money(m.group(2))
        if 0 < amount <= 100_000_000:
            best = max(best, amount)
    for m in re.finditer(
            r"\$\s*([\d,]+(?:\.\d+)?)[^$\n]{0,40}"
            r"(reward|bounty|prize|payout)", str(text or ""),
            flags=re.IGNORECASE):
        amount = _parse_money(m.group(1))
        if 0 < amount <= 100_000_000:
            best = max(best, amount)
    return best


async def _enrich_from_detail(session, raw: dict) -> dict:
    """Fetch a program's own detail/policy page and extract
    repo/scope/payout from it (Bugcrowd brief, BountiesAlert program
    page, disclose policy page, Code4rena/Sherlock detail).

    Fail-closed: any fetch failure leaves the raw listing unchanged.
    Only facts on the program's own page are adopted.
    """
    url = raw.get("platform_url") or ""
    if not url.startswith(("http://", "https://")) or raw.get("repo_url"):
        return raw
    html = await _get_text(session, url)
    if not html:
        return raw
    text = _html_to_text(html)
    # Fix21: corroborate against the page's published scope lines
    # too — program name alone rejected repos named for the
    # product/asset rather than the program (Bugcrowd briefs).
    # Scope lines only, never whole-page text (a footer link's own
    # name would corroborate itself).
    repo = _pick_github_repo(
        _extract_github_repos(html), raw.get("program_name", ""),
        corroboration_text=" ".join(
            _extract_scope_from_text(text)
            + normalize_str_list(raw.get("scope"))))
    if repo:
        raw["repo_url"] = repo
        raw["repo_source"] = "detail_page"
    elif not raw.get("github_org_url"):
        orgs = _extract_github_orgs(html)
        if orgs:
            raw["github_org_url"] = orgs[0]
    scope = normalize_str_list(raw.get("scope"))
    for label in _extract_scope_from_text(text):
        if label not in scope:
            scope.append(label)
    raw["scope"] = scope[:50]
    raw["has_scope"] = bool(scope)
    if any(_extract_addresses(label) for label in scope):
        raw["has_onchain_target"] = True
    if not raw.get("reward_info"):
        payout = _extract_payout_from_text(text)
        if payout:
            raw["reward_info"] = payout
    return raw


async def _enrich_many(session, raws, limit=DETAIL_ENRICH_LIMIT):
    """Detail-enrich up to `limit` repo-less listings, bounded parallel."""
    pool = [r for r in raws if not r.get("repo_url")]
    pool.sort(key=_enrichment_key, reverse=True)
    candidates = pool[:limit]
    if len(pool) > limit:
        _log(f"detail enrichment budget {limit}: {len(pool) - limit} "
             f"repo-less listing(s) not enriched this scan "
             f"(solvability-first order, payout tiebreak)")
    if not candidates:
        return raws
    semaphore = asyncio.Semaphore(8)

    async def enrich(raw):
        async with semaphore:
            try:
                await _enrich_from_detail(session, raw)
            except Exception as e:
                _log(f"detail enrichment failed for "
                     f"{raw.get('bounty_id')}: {type(e).__name__}: {e}")

    await asyncio.gather(*(enrich(r) for r in candidates))
    found = sum(1 for r in candidates if r.get("repo_url"))
    _log(f"detail enrichment: {found}/{len(candidates)} listings "
         f"gained a repo from their program page")
    return raws


async def _resolve_org_repos(session, raws, limit=ORG_RESOLUTION_LIMIT):
    """Resolve org-only githubUrls via the GitHub API.

    Lists each org's public repos (cached per scan) and adopts only
    a unique match against the program's in-scope asset names
    (core.target_intake.match_org_repo). Unmatched/ambiguous/API
    failure stays repo-less with repo_resolution=org_unmatched —
    a repo is never fabricated from the program name.
    """
    candidates = [r for r in raws
                  if not r.get("repo_url") and r.get("github_org_url")]
    candidates.sort(key=_enrichment_key, reverse=True)
    if len(candidates) > limit:
        _log(f"org resolution budget {limit}: {len(candidates) - limit} "
             f"org-only listing(s) not resolved this scan "
             f"(solvability-first order, payout tiebreak)")
    cache = {}
    for raw in candidates[:limit]:
        org_url = raw["github_org_url"]
        org = org_url.rsplit("/", 1)[-1]
        if org not in cache:
            repos = None
            headers = {"Accept": "application/vnd.github+json"}
            token = os.environ.get("GITHUB_TOKEN", "").strip()
            if token:
                headers["Authorization"] = f"Bearer {token}"
            for endpoint in (
                    f"https://api.github.com/orgs/{org}/repos"
                    f"?per_page=100&type=public",
                    f"https://api.github.com/users/{org}/repos"
                    f"?per_page=100&type=public"):
                try:
                    async with session.get(
                            endpoint, headers=headers,
                            timeout=aiohttp.ClientTimeout(
                                total=REQUEST_TIMEOUT)) as resp:
                        if resp.status == 200:
                            data = await resp.json(content_type=None)
                            if isinstance(data, list) and data:
                                repos = data
                                break
                except Exception as e:
                    _log(f"github org list {org} failed "
                         f"({type(e).__name__}: {e})")
            cache[org] = repos
        repos = cache[org]
        if repos is None:
            raw["repo_resolution"] = "org_unmatched"
            continue
        repo_url, reason = match_org_repo(
            repos, raw.get("asset_names") or [],
            raw.get("program_name", ""))
        _log(f"org resolution {raw.get('bounty_id')}: {reason}")
        if repo_url:
            raw["repo_url"] = repo_url
            raw["repo_source"] = "github_org_match"
            raw["repo_resolution"] = "org_matched"
        else:
            raw["repo_resolution"] = "org_unmatched"
    return raws



async def _gh_api_json(session, url):
    """GitHub API GET with the fleet token when present; None on failure."""
    headers = {"Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        async with session.get(url, headers=headers,
                               timeout=aiohttp.ClientTimeout(
                                   total=REQUEST_TIMEOUT)) as resp:
            if resp.status != 200:
                _log(f"GET {url} -> HTTP {resp.status}")
                return None
            return await resp.json(content_type=None)
    except Exception as e:
        _log(f"GET {url} failed ({type(e).__name__}: {e})")
        return None


async def _verify_github_bounty_issues(session, raws):
    """Fix26: a listing whose program URL is a GitHub issue must point
    at the bounty issue that covers the audited repo. Wrong sibling
    issue -> adopt the right one from the same repo; none -> record
    scope as unverified (never guessed). Linked contract files become
    scope hints so the right files rank first."""
    repo_issue_cache = {}
    for raw in raws:
        parsed = parse_issue_url(raw.get("platform_url"))
        if not parsed or not raw.get("repo_url"):
            continue
        owner, repo, number = parsed
        listed = await _gh_api_json(
            session, f"https://api.github.com/repos/{owner}/{repo}/issues/{number}")
        key = f"{owner}/{repo}".lower()
        if key not in repo_issue_cache:
            repo_issue_cache[key] = await _gh_api_json(
                session, f"https://api.github.com/repos/{owner}/{repo}/issues"
                         f"?state=open&per_page=100") or []
        verdict = pick_bounty_issue(raw["repo_url"], listed,
                                    repo_issue_cache[key])
        raw["bounty_issue"] = verdict
        raw["bounty_issue_verified"] = verdict["verified"]
        if verdict["verified"] and verdict.get("issue_url"):
            raw["platform_url"] = verdict["issue_url"]
            scope = list(raw.get("scope") or [])
            for path in verdict.get("scope_files") or []:
                if path not in scope:
                    scope.append(path)
            raw["scope"] = scope
            raw["has_scope"] = bool(scope)
        _log(f"bounty issue {raw.get('bounty_id')}: {verdict['reason']}")
    return raws

async def _get_json(session: aiohttp.ClientSession, url: str):
    """GET + parse JSON. Returns parsed object or None on ANY failure (fail closed).
    Records HTTP status in _HTTP_HEALTH for per-source health."""
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=REQUEST_TIMEOUT)) as resp:
            _HTTP_HEALTH[url] = {"http_status": resp.status, "error": ""}
            if resp.status != 200:
                _log(f"GET {url} -> HTTP {resp.status}; skipping source")
                return None
            return await resp.json(content_type=None)
    except Exception as e:  # timeout, DNS, TLS, bad JSON, ...
        _HTTP_HEALTH[url] = {"http_status": None,
                             "error": f"{type(e).__name__}: {e}"}
        _log(f"GET {url} failed ({type(e).__name__}: {e}); skipping source")
        return None


async def _get_text(session: aiohttp.ClientSession, url: str):
    """GET + return body text, or None on ANY failure (fail closed).
    Records HTTP status in _HTTP_HEALTH for per-source health."""
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=REQUEST_TIMEOUT)) as resp:
            _HTTP_HEALTH[url] = {"http_status": resp.status, "error": ""}
            if resp.status != 200:
                _log(f"GET {url} -> HTTP {resp.status}; skipping source")
                return None
            return await resp.text()
    except Exception as e:  # timeout, DNS, TLS, ...
        _HTTP_HEALTH[url] = {"http_status": None,
                             "error": f"{type(e).__name__}: {e}"}
        _log(f"GET {url} failed ({type(e).__name__}: {e}); skipping source")
        return None


def _iter_sources():
    """Yield (platform_key, api_url, tier_name, skip_reason) from config."""
    for tier_key, entries in MASTER_BUG_BOUNTY_SOURCES.items():
        tier_name = _TIER_META.get(tier_key, "Tier 1")
        for entry in entries:
            yield (
                entry["key"],
                entry.get("api_url", ""),
                tier_name,
                entry.get("skip_reason", ""),
            )



def _raw(program_name, platform_url, reward, vulnerability_type, repo_url,
          tier_name, bounty_id, has_scope=False, has_onchain_target=False,
          scope=None, github_org_url="", asset_names=None,
          repo_source="", repo_resolution="", asset_types=None,
          program_slug="", scope_url="", scope_meta=None,
         structured_scope=None):
    """One raw program dict, in the shape normalize_bounty() expects.

    Carries every measured fact the source published: repo (or org
    link awaiting resolution), scope labels, asset names (for org
    matching), on-chain signal, payout. Nothing is guessed: absent
    facts stay empty/0 and normalize renders payout unknown as None.
    """
    return {
        "program_name": program_name,
        "platform_url": platform_url,
        "program_url": platform_url,
        "reward_info": float(reward or 0.0),
        "program_severity": _severity_for_reward(float(reward or 0.0)),
        "vulnerability_type": vulnerability_type,
        "repo_url": repo_url or "",
        "github_org_url": github_org_url or "",
        "repo_source": repo_source or ("listing" if repo_url else ""),
        "repo_resolution": repo_resolution or "",
        "scope": normalize_str_list(scope),
        "asset_names": list(asset_names or []),
        "asset_types": list(asset_types or []),
        "tier_name": tier_name,
        "has_scope": bool(has_scope or scope),
        "has_onchain_target": bool(has_onchain_target),
        "bounty_id": bounty_id,
        "program_slug": program_slug,
        "scope_url": scope_url,
        "scope_meta": scope_meta or {},
        "structured_scope": normalize_structured_scope(structured_scope),
        "scope_onchain": None,
    }


# ---------------------------------------------------------------------------
# Skipped sources — log the reason, return []. Never fabricate a program.
# ---------------------------------------------------------------------------

async def _skip_source(session, api_url, tier_name, reason, platform_key):
    _log(f"SKIPPED {platform_key}: {reason}")
    return []


# ---------------------------------------------------------------------------
# Tier 1 — disclose.io (public program list JSON)
# ---------------------------------------------------------------------------


async def _fetch_disclose(session, api_url, tier_name, reason, platform_key):
    """disclose.io: extract repo/org/scope/payout from each listing's
    own fields, then detail-enrich a rotating slice of policy pages.

    The list itself carries no amounts and usually no repo, so most
    disclose programs are not picked. Programs whose policy/
    contact URLs already name a GitHub repo are attemptable at once.
    The detail slice rotates by day-of-year over the eligible list
    (the list is alphabetical; a fixed head slice would only ever
    enrich A-names), bounded to DETAIL_ENRICH_LIMIT policy pages.
    """
    data = await _get_json(session, api_url)
    if not isinstance(data, list):
        _log("disclose.io: unexpected payload (not a list); returning []")
        return []
    eligible = []
    for item in data:
        if not isinstance(item, dict):
            continue
        if item.get("policy_url_status") != "alive":
            continue
        offers = str(item.get("offers_bounty", "")).lower()
        if offers not in ("yes", "partial"):
            continue
        name = item.get("program_name") or item.get("program") or ""
        if not name:
            continue
        repo_url = _extract_repo_from_obj(item, name)
        scope = _extract_scope_from_obj(item)
        eligible.append(_raw(
            program_name=name,
            platform_url=item.get("policy_url") or item.get("contact_url") or "",
            reward=_extract_payout_from_obj(item),
            vulnerability_type="unknown",
            repo_url=repo_url,
            tier_name=tier_name,
            bounty_id=f"disclose:{_slugify(name)}",
            has_scope=bool(scope),
            has_onchain_target=any(
                _extract_addresses(label) for label in scope),
            scope=scope,
            github_org_url="" if repo_url else _extract_org_from_obj(item),
        ))
    if not eligible:
        _log("disclose.io: 0 eligible programs")
        return []
    # Fix21: the rotating alphabetical slice spent the whole
    # enrichment budget on thin listings (2/23 gained a repo)
    # while listings already naming a GitHub org/scope waited.
    # Solvability signals first (org link, scope, on-chain), the
    # daily rotation only breaks ties / covers the long tail.
    day = datetime.now(timezone.utc).timetuple().tm_yday
    start = (day * DETAIL_ENRICH_LIMIT) % len(eligible)
    rotated = [eligible[(start + i) % len(eligible)]
               for i in range(len(eligible))]
    rotated.sort(key=_enrichment_key, reverse=True)
    slice_ = rotated[:DETAIL_ENRICH_LIMIT]
    await _enrich_many(session, slice_)
    await _resolve_org_repos(session, slice_)
    # Return repo-bearing programs (attemptable) plus the enriched
    # slice (discovery record of what was checked); the remaining
    # thin listings would only crowd the pool without a source.
    seen, programs = set(), []
    for raw in eligible:
        if raw.get("repo_url") and raw["bounty_id"] not in seen:
            seen.add(raw["bounty_id"])
            programs.append(raw)
    for raw in slice_:
        if raw["bounty_id"] not in seen:
            seen.add(raw["bounty_id"])
            programs.append(raw)
    await _verify_github_bounty_issues(session, programs)
    _log(f"disclose.io: {len(eligible)} eligible, "
         f"{sum(1 for r in programs if r.get('repo_url'))} with repo, "
         f"returning {len(programs)}")
    return programs


# ---------------------------------------------------------------------------
# Tier 1 — BountiesAlert (server-rendered HTML, paginated)
# ---------------------------------------------------------------------------

_BA_CARD_RE = re.compile(
    r'<a href="/program/(?P<slug>[^"]+)" class="program-card"[^>]*'
    r'data-name="(?P<dataname>[^"]*)"[^>]*>'
    r'.*?<span class="program-badge[^"]*">(?P<status>[^<]*)</span>'
    r'.*?<h3 class="program-card-name">(?P<name>[^<]+)</h3>'
    r'.*?<span class="program-reward">\$(?P<min>[\d,]+)&ndash;\$(?P<max>[\d,]+)</span>',
    re.S,
)



async def _fetch_bountiesalert(session, api_url, tier_name, reason, platform_key):
    programs = []
    for page in range(1, MAX_PAGES_PER_SOURCE + 1):
        html = await _get_text(session, f"{api_url}?page={page}")
        if html is None:
            break
        found = 0
        for card in re.split(r'(?=<a href="/program/)', html):
            m = _BA_CARD_RE.search(card)
            if not m:
                continue
            found += 1
            if m.group("status").strip().lower() != "active":
                continue
            name = m.group("name").strip()
            repo_url = _pick_github_repo(_extract_github_repos(card), name)
            scope = _extract_scope_from_text(_html_to_text(card))
            programs.append(_raw(
                program_name=name,
                platform_url=f"https://bountiesalert.com/program/{m.group('slug')}",
                reward=_parse_money(m.group("max")),
                vulnerability_type="unknown",
                repo_url=repo_url,
                tier_name=tier_name,
                bounty_id=f"bountiesalert:{m.group('slug')}",
                has_scope=bool(scope),
                has_onchain_target=any(
                    _extract_addresses(label) for label in scope),
                scope=scope,
                github_org_url="" if repo_url else (
                    (_extract_github_orgs(card) or [""])[0]),
            ))
        if not found:
            _log(f"bountiesalert: page {page} yielded no program cards; stopping")
            break
        if len(programs) >= MAX_RAW_PER_SOURCE:
            break
    # Fix20: solvability-first enrichment (inside _enrich_many).
    await _enrich_many(session, programs)
    await _resolve_org_repos(session, programs)
    _log(f"bountiesalert: {len(programs)} active programs, "
         f"{sum(1 for r in programs if r.get('repo_url'))} with repo")
    return programs


# ---------------------------------------------------------------------------
# Tier 2 — Bugcrowd (public JSON engagement listings, paginated)
# ---------------------------------------------------------------------------


async def _fetch_bugcrowd(session, api_url, tier_name, reason, platform_key):
    programs = []
    now = datetime.now(timezone.utc)
    for page in range(1, MAX_PAGES_PER_SOURCE + 1):
        data = await _get_json(session, f"{api_url}?page={page}")
        if not isinstance(data, dict):
            break
        engagements = data.get("engagements")
        if not isinstance(engagements, list) or not engagements:
            break
        for item in engagements:
            if not isinstance(item, dict):
                continue
            if str(item.get("accessStatus", "")).lower() != "open":
                continue
            ends_at = _parse_iso_datetime(item.get("endsAt"))
            if ends_at is not None and ends_at < now:
                continue
            brief = urljoin("https://bugcrowd.com", item.get("briefUrl") or "")
            slug = brief.rstrip("/").split("/")[-1] if brief else _slugify(item.get("name", ""))
            name = item.get("name") or slug
            reward = item.get("rewardSummary") or {}
            max_reward = _parse_money(reward.get("maxReward")) \
                or _extract_payout_from_obj(item)
            repo_url = _extract_repo_from_obj(item, name)
            scope = _extract_scope_from_obj(item)
            programs.append(_raw(
                program_name=name,
                platform_url=brief,
                reward=max_reward,
                vulnerability_type="unknown",
                repo_url=repo_url,
                tier_name=tier_name,
                bounty_id=f"bugcrowd:{slug}",
                has_scope=bool(scope),
                has_onchain_target=any(
                    _extract_addresses(label) for label in scope),
                scope=scope,
                github_org_url="" if repo_url else _extract_org_from_obj(item),
            ))
        if len(programs) >= MAX_RAW_PER_SOURCE:
            break
    # Fix20: solvability-first enrichment (inside _enrich_many).
    await _enrich_many(session, programs)
    await _resolve_org_repos(session, programs)
    _log(f"bugcrowd: {len(programs)} open engagements, "
         f"{sum(1 for r in programs if r.get('repo_url'))} with repo")
    return programs


# ---------------------------------------------------------------------------
# Tier 4 — Immunefi (public bounties API)
# ---------------------------------------------------------------------------


async def _fetch_immunefi(session, api_url, tier_name, reason, platform_key):
    # Fix28 workflow: listing flight payload, not public-api guesswork.
    from core.scanner_scope import parse_immunefi_listing, immunefi_active
    page = await _get_text(session, api_url)
    if not page:
        return []
    items = [i for i in parse_immunefi_listing(page) if immunefi_active(i)]
    programs = []
    for item in items:
        slug = item.get("slug") or _slugify(item.get("project", ""))
        name = item.get("project") or slug
        programs.append(_raw(
            program_name=name,
            platform_url=f"https://immunefi.com/bug-bounty/{slug}/",
            reward=_parse_money(item.get("maxBounty")),
            vulnerability_type="smart_contract_audit", repo_url="",
            tier_name=tier_name, bounty_id=f"immunefi:{slug}",
            has_scope=True, has_onchain_target=True,
            scope=[], asset_names=[], asset_types=["smart_contract"],
            program_slug=slug,
            scope_url=f"https://immunefi.com/bug-bounty/{slug}/scope/",
            scope_meta={"program_name": name,
                        "max_bounty_usd": _parse_money(item.get("maxBounty")) or None,
                        "poc_required": item.get("proofOfConceptType"),
                        "launched_at": item.get("launchDate"),
                        "updated_at": item.get("updatedDate")}))
    if len(programs) > MAX_RAW_PER_SOURCE:
        programs.sort(key=lambda r: r.get("reward_info") or 0, reverse=True)
        programs = programs[:MAX_RAW_PER_SOURCE]
    _log(f"immunefi: {len(programs)} active programs from listing flight data")
    return programs


# ---------------------------------------------------------------------------
# Tier 4 — Code4rena (server-rendered audit tiles; detail page for repo)
# ---------------------------------------------------------------------------

_C4_TILE_RE = re.compile(
    r'<a class="audit-tile__link" href="/audits/(?P<slug>[^"]+)">'
    r'.*?<div class="audit-tile__header__status"[^>]*>(?P<status>[^<]*)<!--'
    r'.*?<div class="audit-tile__project__name">(?P<name>[^<]+)<div'
    r'.*?<div class="audit-tile__footer__right">\$(?P<prize>[\d,]+) in USDC</div>',
    re.S,
)
_C4_REPO_RE = re.compile(r"https://github\.com/code-423n4/([A-Za-z0-9_.\-]+)")



async def _fetch_code4rena(session, api_url, tier_name, reason, platform_key):
    html = await _get_text(session, api_url)
    if html is None:
        return []
    programs = []
    for tile in re.split(r'(?=<a class="audit-tile__link")', html):
        m = _C4_TILE_RE.search(tile)
        if not m:
            continue
        status = m.group("status").strip().lower()
        if status != "live":
            continue
        slug = m.group("slug")
        name = m.group("name").strip()
        repo_url = ""
        scope = []
        payout = _parse_money(m.group("prize"))
        detail = await _get_text(session, f"https://code4rena.com/audits/{slug}")
        if detail:
            repo_m = _C4_REPO_RE.search(detail)
            if repo_m:
                repo_url = f"https://github.com/code-423n4/{repo_m.group(1)}"
            else:
                repo_url = _pick_github_repo(
                    _extract_github_repos(detail), name)
            text = _html_to_text(detail)
            scope = _extract_scope_from_text(text)
            if not payout:
                payout = _extract_payout_from_text(text)
        programs.append(_raw(
            program_name=name,
            platform_url=f"https://code4rena.com/audits/{slug}",
            reward=payout,
            vulnerability_type=derive_vulnerability_type(
                scope, [], [], False, repo_url),
            repo_url=repo_url,
            tier_name=tier_name,
            bounty_id=f"code4rena:{slug}",
            # Fix20: published scope only — repo presence is not scope.
            has_scope=bool(scope),
            scope=scope,
            repo_source="code4rena_detail" if repo_url else "",
        ))
    _log(f"code4rena: {len(programs)} live contests, "
         f"{sum(1 for r in programs if r.get('repo_url'))} with repo")
    return programs


# ---------------------------------------------------------------------------
# Tier 4 — Sherlock (public contest API, paginated; detail for repo)
# ---------------------------------------------------------------------------


async def _fetch_sherlock(session, api_url, tier_name, reason, platform_key):
    # Fix28/29: bug-bounty programs API (NOT contests), paginated
    # by total/per_page; scope contracts live in the detail and are
    # fetched in scope enrichment. List rows assert no on-chain
    # target until the detail proves it.
    from core.scanner_scope import sherlock_active
    programs, seen = [], set()
    page = 1
    while page <= 20:  # bounded pagination
        sep = "&" if "?" in api_url else "?"
        url = api_url if page == 1 else f"{api_url}{sep}page={page}"
        data = await _get_json(session, url)
        items = data.get("items") if isinstance(data, dict) else None
        if not isinstance(items, list) or not items:
            break
        for item in items:
            if not isinstance(item, dict) or not sherlock_active(item):
                continue
            num = item.get("number", item.get("id"))
            if num is None or num in seen:
                continue
            seen.add(num)
            name = item.get("title") or item.get("name") or str(num)
            cents = item.get("max_payout_cents")
            programs.append(_raw(
                program_name=name,
                platform_url=f"https://app.sherlock.xyz/bug-bounties/{num}",
                reward=(cents / 100 if cents else 0),
                vulnerability_type="smart_contract_audit", repo_url="",
                tier_name=tier_name, bounty_id=f"sherlock:{num}",
                has_scope=True, has_onchain_target=False, scope=[],
                asset_types=["smart_contract"], program_slug=str(num),
                scope_url=f"https://app.sherlock.xyz/bug-bounties/{num}",
                scope_meta={"program_name": name}))
        total = data.get("total") or 0
        per_page = data.get("per_page") or len(items)
        if not total or page * per_page >= total:
            break
        page += 1
    _log(f"sherlock: {len(programs)} active bug-bounty programs")
    return programs

async def _fetch_cantina(session, api_url, tier_name, reason, platform_key):
    from core.scanner_scope import cantina_active, cantina_contracts
    data = await _get_json(session, api_url)
    if not isinstance(data, list):
        return []
    programs = []
    for item in data:
        if not isinstance(item, dict) or not cantina_active(item):
            continue
        contracts, _h, _sc = cantina_contracts(item)
        if len(contracts) < 2:  # workflow filter
            continue
        text = json.dumps(item)[:200000]
        repo_url = _pick_github_repo(_extract_github_repos(text),
                                     item.get("name", ""))
        programs.append(_raw(
            program_name=item.get("name") or str(item.get("id")),
            platform_url=item.get("url") or f"https://cantina.xyz/bounties/{item.get('id')}",
            reward=_parse_money(item.get("totalRewardPot")),
            vulnerability_type="smart_contract_audit", repo_url=repo_url,
            tier_name=tier_name, bounty_id=f"cantina:{item.get('id')}",
            has_scope=True, has_onchain_target=bool(contracts),
            scope=[c["address"] for c in contracts],
            structured_scope=_structured_scope(contracts),
            asset_names=[c["name"] for c in contracts if c["name"]],
            asset_types=["smart_contract"], program_slug=str(item.get("id")),
            scope_url=item.get("url") or "",
            scope_meta={"cantina_item": item},
            repo_source="cantina_scope" if repo_url else ""))
    _log(f"cantina: {len(programs)} live public bounties with >=2 in-scope contracts")
    return programs


async def _fetch_hackenproof(session, api_url, tier_name, reason, platform_key):
    # Sitemap slugs; program pages fetched in scope enrichment for
    # picked programs only (334 pages/scan would burn the budget).
    from core.scanner_scope import hackenproof_slugs
    xml = await _get_text(session, api_url)
    if not xml:
        return []
    slugs = hackenproof_slugs(xml)
    programs = [_raw(
        program_name=slug.replace("-", " ").title(),
        platform_url=f"https://hackenproof.com/programs/{slug}",
        reward=0, vulnerability_type="smart_contract_audit", repo_url="",
        tier_name=tier_name, bounty_id=f"hackenproof:{slug}",
        # Slug only: scope/active/on-chain unknown until the
        # program page is fetched in scope enrichment.
        has_scope=False, has_onchain_target=False, scope=[],
        asset_types=["smart_contract"], program_slug=slug,
        scope_url=f"https://hackenproof.com/programs/{slug}")
        for slug in slugs[:MAX_RAW_PER_SOURCE]]
    _log(f"hackenproof: {len(slugs)} program slugs in sitemap, "
         f"{len(programs)} carried to scope enrichment")
    return programs


async def _enrich_verified_source_and_dataset(bounties):
    """Fix31: verified-source checks + dataset shown work."""
    from core.scanner_dataset import (build_dataset,
                                      enrich_verified_source)
    try:
        checked = await asyncio.to_thread(
            enrich_verified_source, bounties)
    except Exception as e:
        _log(f"verified-source enrichment failed ({type(e).__name__})")
        checked = 0
    for b in bounties:
        b["specialist_match"] = match_specialist(b)
        if b.get("repo_source_verified") or \
                verified_structured_scope(b) or \
                verified_source_scope(b):
            b["assigned_specialist"] = \
                b["specialist_match"].get("specialist")
            b["assigned_agent_id"] = \
                b["specialist_match"].get("agent_id")
        reconcile_attemptable(b)
    dataset = build_dataset(bounties, SOURCE_HEALTH)
    LAST_SCAN_REPORT["bounties_onchain_data"] = dataset
    LAST_SCAN_REPORT["platform_totals"] = dataset["platform_totals"]
    _log(f"verified-source: {checked} contract(s) checked; dataset "
         f"{dataset['summary']['program_count']} programs / "
         f"{dataset['summary']['contract_count']} contracts; "
         f"repo-or-verified-source programs "
         f"{dataset['summary']['repo_or_verified_source']['programs_repo_or_verified_source']}")
    return dataset


async def _enrich_scope_onchain(bounties):
    """Fix28: picked bounties get FULL scope+onchain handoff record.

    Only the 4 workflow platforms; other sources unchanged. Bounded
    6-wide (workflow rate-limit note). Failure leaves scope_onchain
    None with reason — never a guessed/sample scope."""
    from core.scanner_scope import fetch_program_scope
    targets = [b for b in bounties if b.get("platform") in
               ("immunefi", "hackenproof", "cantina", "sherlock")
               and b.get("program_slug")]
    targets.sort(key=lambda b: b.get("priority_score", 0), reverse=True)
    targets = targets[:40]  # full scope per program, bounded programs/scan
    sem = asyncio.Semaphore(6)
    async def one(b):
        async with sem:
            rec = await asyncio.to_thread(
                fetch_program_scope, b["platform"], b["program_slug"],
                meta=b.get("scope_meta") or {})
        if rec:
            b["scope_onchain"] = rec
            b["structured_scope"] = normalize_structured_scope(
                rec.get("structured_scope") or rec.get("contracts"))
            b["has_onchain_target"] = bool(rec["contracts"])
            b["has_scope"] = bool(rec["contracts"]) or b.get("has_scope")
            if rec["contracts"]:
                b["scope"] = [c["address"] for c in rec["contracts"]]
                b["asset_names"] = [c["name"] for c in rec["contracts"]
                                    if c["name"]]
                b["vulnerability_type"] = "smart_contract_audit"
                b["bounty_type"] = "smart_contract_audit"
            if not b.get("repo_url"):
                # Corroborated pick only; address-only programs do
                # not need a repo and must not adopt a stray link.
                repo = _pick_github_repo(
                    [str(c or "") for c in rec.get("repo_candidates") or []],
                    b.get("program_name") or "",
                    " ".join(b.get("asset_names") or []))
                if repo:
                    b["repo_url"] = repo
                    b["has_repo"] = True
                    b["repo_source"] = "program_scope"
                    if b.get("repo_source_status") == "no_repo":
                        b["repo_source_status"] = "unverified"
            # Recompute match/scores/attemptable now that structured
            # scope is known (address-only path included).
            b["specialist_match"] = match_specialist(b)
            if b.get("repo_source_verified") or \
                    verified_structured_scope(b) or \
                    verified_source_scope(b):
                b["assigned_specialist"] = \
                    b["specialist_match"].get("specialist")
                b["assigned_agent_id"] = \
                    b["specialist_match"].get("agent_id")
            b["solvability_score"] = solvability_score(b)
            b["priority_score"] = compute_priority_score(
                b.get("program_max_payout_usd") or 0,
                b.get("program_severity") or "MEDIUM",
                b.get("detail_completeness", 0.0),
                solvability=b["solvability_score"])
            reconcile_attemptable(b)
        else:
            b["scope_onchain"] = None
            b["scope_onchain_reason"] = "scope fetch/parse/filter failed"
    if targets:
        await asyncio.gather(*(one(b) for b in targets))
        _log(f"scope enrichment: {sum(1 for b in targets if b.get('scope_onchain'))}"
             f"/{len(targets)} full scope records, "
             f"{sum(len((b.get('scope_onchain') or {}).get('contracts') or []) for b in targets)} contracts verified")
    return bounties


# ---------------------------------------------------------------------------
# Fetcher dispatch (key -> fetch function)
# ---------------------------------------------------------------------------

_FETCHERS = {
    "disclose": _fetch_disclose,
    "openbugbounty": _skip_source,   # Cloudflare 403, no keyless access
    "huntbug": _skip_source,         # demo data only, unverifiable
    "bountiesalert": _fetch_bountiesalert,
    "bugcrowd": _fetch_bugcrowd,
    "hackerone": _skip_source,       # JS + GraphQL, needs a token
    "disclose_x": _skip_source,      # needs X API access
    "huntbug_discord": _skip_source,  # needs Discord access
    "openbugbounty_telegram": _skip_source,  # needs Telegram access
    "immunefi": _fetch_immunefi,
    "code4rena": _fetch_code4rena,
    "sherlock": _fetch_sherlock,
    "cantina": _fetch_cantina,
    "hackenproof": _fetch_hackenproof,
}


async def _fetch_one_source(session, platform_key, api_url, tier_name, skip_reason):
    """Fetch one source's raw programs; any failure returns [] (fail closed).

    Non-200 responses and timeouts are already handled inside
    _get_json/_get_text (log + None): a dead source — e.g.
    BountiesAlert returning 502 — is skipped, never fabricated, and
    never crashes the loop (fix #11).
    """
    # skip_reason is the single source of truth: a skipped source never
    # reaches its fetcher, even if _FETCHERS still lists it.
    if skip_reason:
        _log(f"SKIPPED {platform_key}: {skip_reason}")
        SOURCE_HEALTH[platform_key] = {
            "platform": platform_key, "api_url": api_url,
            "http_status": None, "fetched": 0, "status": "skipped",
            "warning": "", "error": skip_reason}
        return []
    fetcher = _FETCHERS.get(platform_key)
    if fetcher is None:
        _log(f"no fetcher for platform '{platform_key}'; skipping")
        SOURCE_HEALTH[platform_key] = {
            "platform": platform_key, "api_url": api_url,
            "http_status": None, "fetched": 0, "status": "no_fetcher",
            "warning": f"no fetcher for platform '{platform_key}'",
            "error": ""}
        return []
    try:
        result = await fetcher(session, api_url, tier_name,
                               skip_reason, platform_key)
    except Exception as e:
        _log(f"{platform_key}: fetcher crashed ({type(e).__name__}: {e}); returning []")
        result = []
        SOURCE_HEALTH[platform_key] = {
            "platform": platform_key, "api_url": api_url,
            "http_status": (_HTTP_HEALTH.get(api_url) or {}).get(
                "http_status"),
            "fetched": 0, "status": "error", "warning": "",
            "error": f"{type(e).__name__}: {e}"}
        return result
    health = _HTTP_HEALTH.get(api_url) or {}
    status = health.get("http_status")
    fetched = len(result) if isinstance(result, list) else 0
    warning = ""
    if status == 200 and fetched == 0:
        warning = (f"WARNING {platform_key}: HTTP 200 but 0 programs "
                   f"normalized from {api_url} -- adapter/schema "
                   f"drift suspected, not a healthy empty source")
        _log(warning)
    SOURCE_HEALTH[platform_key] = {
        "platform": platform_key, "api_url": api_url,
        "http_status": status, "fetched": fetched,
        "status": ("warning_200_zero" if warning else
                   "live_fetched" if fetched else "live_empty"),
        "warning": warning, "error": health.get("error", "")}
    return result



def normalize_bounty(raw, platform_key, url):
    """Convert one raw program dict into the normalized bounty.

    Solvability-first: carries repo/org/scope/asset names, a
    solvability score, and an explicit attemptable verdict + reason.
    An unpublished payout is None with a reason — never 0, which
    would read as a real $0 maximum.
    """
    program_name = raw.get("program_name") or raw.get("name") or "Unknown Program"
    platform_url = raw.get("platform_url") or raw.get("program_url") or url or ""
    reward_value = _parse_money(raw.get("reward_info"))
    program_severity = (
        raw.get("program_severity") or _severity_for_reward(reward_value)
    ).upper()
    tier_name = raw.get("tier_name", "Tier 1")
    bounty_id = raw.get("bounty_id") or f"{platform_key}:{_slugify(program_name)}"
    title = f"{program_name} Bug Bounty Program"
    now = datetime.now(timezone.utc)
    repo_url = _github_repo_url(raw.get("repo_url") or "")
    scope = normalize_str_list(raw.get("scope"))
    has_repo = bool(repo_url)
    has_scope = bool(raw.get("has_scope") or scope)
    has_onchain_target = bool(raw.get("has_onchain_target")
                              or raw.get("structured_scope"))
    has_payout = reward_value > 0
    completeness = detail_completeness(has_repo, has_scope,
                                       has_onchain_target, has_payout)
    # Fix20: derived type wins; a stamped smart_contract_audit with
    # no scope evidence becomes unknown (tree verification may later
    # derive it from verified source language).
    _derived = derive_vulnerability_type(
        scope, raw.get("asset_names"), raw.get("asset_types"),
        has_onchain_target, repo_url)
    vulnerability_type = _derived if _derived != "unknown" else (
        raw.get("vulnerability_type")
        if raw.get("vulnerability_type") not in
        ("smart_contract_audit", None, "") else "unknown")
    bounty = {
        "review_id": f"REV-{platform_key.upper()}-{now.strftime('%Y%m%d%H%M')}-{hashlib.sha256(f'{platform_key}|{program_name}|{platform_url}'.encode()).hexdigest()[:8]}",
        "bounty_id": bounty_id,
        "title": title,
        "bounty_title": title,
        "platform": platform_key,
        "bounty_platform": platform_key,
        "platform_url": platform_url,
        "program_url": platform_url,
        "bounty_url": platform_url,
        "source_tier": tier_name,
        "bounty_type": vulnerability_type,
        "vulnerability_type": vulnerability_type,
        "repo_url": repo_url,
        "github_org_url": raw.get("github_org_url") or "",
        "repo_source": raw.get("repo_source") or "",
        "repo_resolution": raw.get("repo_resolution") or "",
        "scope": scope,
        "asset_names": list(raw.get("asset_names") or []),
        "asset_types": list(raw.get("asset_types") or []),
        "commit_hash": "",
        # Program ceiling under its honest name; None + reason when
        # the source publishes no amount. estimated_payout (finding
        # level) is always None here — no finding exists yet.
        "program_max_payout_usd": reward_value if has_payout else None,
        "program_max_payout_unknown_reason": (
            "" if has_payout else
            "source listing/detail page publishes no payout amount"),
        "estimated_payout": None,
        "estimated_payout_reason": (
            "no finding established; no finding-level estimate exists"),
        "program_severity": program_severity,
        "severity": "UNKNOWN",
        "has_repo": has_repo,
        "has_scope": has_scope,
        "has_onchain_target": has_onchain_target,
        "has_payout": has_payout,
        "detail_completeness": completeness,
        "discovered_at": now.isoformat(),
        "program_slug": raw.get("program_slug") or "",
        "scope_url": raw.get("scope_url") or "",
        "scope_meta": raw.get("scope_meta") or {},
        "structured_scope": normalize_structured_scope(
            raw.get("structured_scope")),
        "scope_onchain": raw.get("scope_onchain"),
        "state": "DISCOVERED",
    }
    # Blade Dec 17: Scanner capability-matches bounties to a
    # specialist (agents 3-7) on scope/type/language, but ASSIGNS
    # nobody here. Assignment happens in apply_source_verification
    # only after the repo tree is verified to contain supported
    # source — a policy/docs-only repo (grafana/bugbounty) must
    # never reach a specialist or an attempt slot.
    bounty["specialist_match"] = match_specialist(bounty)
    bounty["assigned_specialist"] = None
    bounty["assigned_agent_id"] = None
    bounty["repo_source_status"] = (
        str(raw.get("repo_source_status") or "unverified")
        if repo_url else "no_repo")
    bounty["repo_source_verified"] = bool(
        raw.get("repo_source_verified")
        and bounty["repo_source_status"] == "verified_source")
    bounty["repo_source_reason"] = str(raw.get("repo_source_reason") or "")
    bounty["rejected_repos"] = list(raw.get("rejected_repos") or [])
    if bounty["repo_source_verified"] or \
            verified_structured_scope(bounty) or \
            verified_source_scope(bounty):
        bounty["assigned_specialist"] = \
            bounty["specialist_match"].get("specialist")
        bounty["assigned_agent_id"] = \
            bounty["specialist_match"].get("agent_id")
    bounty["solvability_score"] = solvability_score(bounty)
    bounty["priority_score"] = compute_priority_score(
        reward_value, program_severity, completeness,
        solvability=bounty["solvability_score"])
    reconcile_attemptable(bounty)
    return bounty


# Fix21 (Blade Dec 19 log): a flat 64-verification cap left 42
# candidates unverified/not picked while docs-only demotions and
# GitHub read failures burned the budget. Verification now runs in
# batches and BACKFILLS: it keeps checking (priority order,
# non-Immunefi first for diversity) until enough attemptable
# bounties exist for the 16-cycle run plus headroom, or candidates
# run out, or the hard cap is hit. It also stops early when the
# target is met instead of always spending the full budget.
SOURCE_VERIFY_LIMIT = 192          # hard cap per scan
SOURCE_VERIFY_BATCH = 16
SOURCE_VERIFY_ATTEMPTABLE_TARGET = 40
SOURCE_VERIFY_NON_IMMUNEFI_TARGET = 4


async def _verify_attemptable_repos(bounties, verify_fn=None,
                                    limit=SOURCE_VERIFY_LIMIT):
    """Tree-verify candidate repos BEFORE assignment/attempt.

    Candidates = repo + program URL + specialist capability match,
    priority-ordered, bounded by `limit`. Each repo is checked once
    per scan (cache). A policy/docs-only verdict triggers scope
    resolution: repos named in the program's own scope are
    tree-checked in turn and the first with supported source is
    adopted; if none resolves, the bounty stays not picked,
    unassigned, with the tree reason — no non-PASS report, no
    attempt slot. Candidates beyond the budget stay unverified
    (not picked this scan), never assigned on a URL alone.
    `verify_fn(repo_url) -> verification dict` is injectable;
    the default is core.target_intake.verify_repo_source run in a
    thread (urllib) under a small semaphore.
    """
    candidates = [
        b for b in bounties
        if _github_repo_url(b.get("repo_url") or "")
        and (b.get("platform_url") or b.get("program_url"))
        # Fix20: unknown-type repo programs get tree-verified too —
        # verified source language then derives the type. Website-only
        # scope stays discovery-only.
        and ((b.get("specialist_match") or {}).get("agent_id")
             or str(b.get("vulnerability_type") or "") == "unknown")
        and not b.get("repo_source_verified")
    ]
    candidates.sort(key=lambda b: b.get("priority_score", 0),
                    reverse=True)
    # Fix21: non-Immunefi candidates verify first (priority order
    # within each group). The pool was 55/55 Immunefi partly
    # because disclose/Bugcrowd repos sat behind the verify cap;
    # diversity slots are useless if non-Immunefi never verifies.
    candidates = ([b for b in candidates
                   if b.get("platform") != "immunefi"]
                  + [b for b in candidates
                     if b.get("platform") == "immunefi"])
    cache = {}
    # 4, not 8: parallel GitHub reads at 8-wide trip secondary
    # rate limits, which read as "could not read repo".
    semaphore = asyncio.Semaphore(4)

    async def verify(repo_url):
        if repo_url not in cache:
            async with semaphore:
                if verify_fn is not None:
                    cache[repo_url] = verify_fn(repo_url)
                else:
                    cache[repo_url] = await asyncio.to_thread(
                        verify_repo_source, repo_url)
        return cache[repo_url]

    async def verify_one(bounty):
        repo_url = _github_repo_url(bounty["repo_url"])
        verification = await verify(repo_url)
        if verification.get("status") == "verified_source":
            apply_source_verification(bounty, verification)
            return
        # Docs-only (or unreadable policy repo): resolve to a real
        # code repo from the program's own scope, tree-checked.
        rejected = [{
            "repo_url": repo_url,
            "status": verification.get("status", ""),
            "reason": verification.get("reason", ""),
        }]
        if verification.get("status") == "no_supported_source" or \
                verification.get("policy_docs_repo"):
            scope_urls = scope_repo_candidates(
                list(bounty.get("scope") or [])
                + list(bounty.get("asset_names") or []),
                exclude=[repo_url])[:3]
            for alt_url in scope_urls:
                alt = await verify(alt_url)
                if alt.get("status") == "verified_source":
                    _log(f"source verification {bounty.get('bounty_id')}: "
                         f"docs-only {repo_url} resolved to scope "
                         f"code repo {alt_url}")
                    apply_source_verification(
                        bounty, alt, resolved_repo_url=alt_url,
                        rejected_repos=rejected)
                    return
                rejected.append({
                    "repo_url": alt_url,
                    "status": alt.get("status", ""),
                    "reason": alt.get("reason", ""),
                })
        _log(f"source verification {bounty.get('bounty_id')}: "
             f"{verification.get('reason')} — not picked, "
             f"no specialist assigned")
        apply_source_verification(bounty, verification,
                                  rejected_repos=rejected)

    # Fix21 backfill loop: batch-verify until the attemptable
    # target (and non-Immunefi target, when such candidates exist)
    # is met, candidates are exhausted, or the hard cap is hit.
    # Docs-only demotions no longer starve the pool.
    non_immunefi_total = sum(1 for b in candidates
                             if b.get("platform") != "immunefi")
    checked = 0
    while checked < min(len(candidates), limit):
        batch = candidates[checked:checked + SOURCE_VERIFY_BATCH]
        await asyncio.gather(*(verify_one(b) for b in batch))
        checked += len(batch)
        attemptable = [b for b in bounties if b.get("attemptable")]
        non_immunefi = sum(1 for b in attemptable
                           if b.get("platform") != "immunefi")
        # Non-Immunefi candidates are ordered first, so once
        # checked passes their count every one had its chance —
        # zero yield there must not force verifying everything.
        non_immunefi_done = checked >= non_immunefi_total
        if len(attemptable) >= SOURCE_VERIFY_ATTEMPTABLE_TARGET and (
                non_immunefi >= SOURCE_VERIFY_NON_IMMUNEFI_TARGET
                or non_immunefi_done):
            break
    if checked < len(candidates):
        _log(f"source verification: stopped after {checked} of "
             f"{len(candidates)} candidate(s) (attemptable target "
             f"met or hard cap {limit}); "
             f"{len(candidates) - checked} stay unverified, "
             f"not picked this scan")
    verified = sum(1 for b in bounties if b.get("attemptable"))
    _log(f"source verification: {verified} attemptable after "
         f"tree check of {checked} candidate(s)")
    return bounties


def order_attemptable_pool(bounties, limit=MAX_SCAN_RESULTS):
    """Attemptable first, with bounded platform diversity.

    Among attemptable bounties (repo/source resolved), every 4th
    slot is reserved for the best remaining non-Immunefi attemptable
    bounty when one exists — up to ~25% of attempt order — so the
    pipeline is not Immunefi-only when other sources yield solvable
    programs. Unfilled reserved slots fall back to global ranking;
    when only Immunefi is attemptable, it fills every slot.
    Blade Dec 17 correction: scanner picks ONLY bounties specialists
    can actually do (tree-verified source + matched specialist).
    Non-qualifying listings never enter the pool at all — there is
    no downstream skip/discovery stage.
    """
    attemptable = sorted(
        (b for b in bounties if is_attemptable(b)),
        key=lambda b: b.get("priority_score", 0), reverse=True)
    ordered, remaining = [], list(attemptable)
    while remaining:
        slot = len(ordered) + 1
        pick = remaining[0]
        if slot % 4 == 0:
            non_immunefi = [b for b in remaining
                            if b.get("platform") != "immunefi"]
            if non_immunefi:
                pick = non_immunefi[0]
        ordered.append(pick)
        remaining.remove(pick)
    return ordered[:limit]


async def scrape_platform(platform_key, url):
    """Fetch one platform's raw program dicts. Fail closed: [] on any error.

    `url` overrides the config fetch URL when non-empty (lets a caller
    target a specific page); otherwise the config's api_url is used.
    Skipped sources always return [] regardless of url.
    """
    sources = {key: (api_url, tier, reason)
               for key, api_url, tier, reason in _iter_sources()}
    if platform_key not in sources:
        _log(f"scrape_platform: unknown platform '{platform_key}'")
        return []
    api_url, tier_name, skip_reason = sources[platform_key]
    fetch_url = url or api_url
    async with aiohttp.ClientSession(headers={"User-Agent": USER_AGENT},
                            trust_env=True) as session:  # trust_env: honor env proxy vars on proxied runtimes
        return await _fetch_one_source(session, platform_key, fetch_url,
                                       tier_name, skip_reason)


async def scrape_master_sources(market_summary=None):
    """Fetch every master source, normalize, dedupe, order
    solvability-first with bounded diversity among attemptable.

    Only picked bounties return: tree-verified source + matched
    specialist (see is_attemptable). Everything else never enters
    the pool. Among attemptable, every 4th slot is
    reserved for non-Immunefi when available (order_attemptable_pool)
    — diversity over solvable programs, not the old quota over thin
    listings that forced cycles onto programs with nothing to audit.
    """
    async with aiohttp.ClientSession(headers={"User-Agent": USER_AGENT},
                            trust_env=True) as session:  # trust_env: honor env proxy vars on proxied runtimes
        tasks = [
            _fetch_one_source(session, key, api_url, tier, reason)
            for key, api_url, tier, reason in _iter_sources()
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)

    raw_programs = []
    per_source = {}
    for (key, _api, _tier, _reason), result in zip(_iter_sources(), results):
        if isinstance(result, Exception):
            _log(f"{key}: fetcher raised {type(result).__name__}; treated as []")
            per_source[key] = {"fetched": 0, "error": type(result).__name__}
            continue
        if not isinstance(result, list):
            per_source[key] = {"fetched": 0}
            continue
        per_source[key] = {"fetched": len(result),
                           **{k: v for k, v in
                              SOURCE_HEALTH.get(key, {}).items()
                              if k in ("http_status", "warning",
                                       "error")}}
        raw_programs.extend((key, r) for r in result)
    # Fix25: record that all 12 sites were checked, with status.
    checks = source_checks()
    for check in checks:
        check.update(per_source.get(check["key"], {"fetched": 0}))
        health = SOURCE_HEALTH.get(check["key"], {})
        for k in ("http_status", "warning", "error"):
            if health.get(k) not in (None, ""):
                check[k] = health[k]
        if check.get("warning"):
            check["status"] = "warning_200_zero"
        elif check["status"] == "live" and check.get("fetched"):
            check["status"] = "live_fetched"
    LAST_SCAN_REPORT.clear()
    LAST_SCAN_REPORT.update({
        "sources_checked": len(checks),
        "source_checks": checks,
        "fleet1_market_data": {
            k: (market_summary or {}).get(k)
            for k in ("available", "table", "rows_read", "reason")},
    })

    seen = set()
    normalized = []
    for platform_key, raw in raw_programs:
        if not isinstance(raw, dict) or not raw.get("platform_url"):
            continue
        bounty = normalize_bounty(raw, platform_key, raw.get("platform_url", ""))
        dedupe_key = (bounty["platform"], bounty["bounty_id"])
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)
        normalized.append(bounty)

    await _enrich_scope_onchain(normalized)
    await _enrich_verified_source_and_dataset(normalized)
    # Tree-verify candidate repos before assignment/ordering: a
    # policy/docs-only repo never becomes attemptable (Grafana).
    await _verify_attemptable_repos(normalized)
    # Fix25: Fleet 1 real-world market data ranks real bounties;
    # Broadcaster enriches, Closer scope-hints (Scanner helpers).
    from core.fleet1_market_data import apply_market_ranking
    apply_market_ranking(normalized, market_summary or {})
    try:
        from agents.b2_9_broadcaster import discovery_enrichment
        from agents.b2_11_closer import scope_verification_hint
        for bounty in normalized:
            bounty["discovery_help"] = {
                "broadcaster": discovery_enrichment(bounty),
                "closer": scope_verification_hint(bounty),
            }
    except Exception as e:
        _log(f"discovery help failed ({type(e).__name__}: {e}) — continuing")
    top = order_attemptable_pool(normalized, MAX_SCAN_RESULTS)
    attemptable = [b for b in top if b.get("attemptable")]
    _log(
        f"scrape_master_sources: {len(normalized)} unique open bounties, "
        f"{len(attemptable)} attemptable (repo/source resolved) "
        f"{dict(Counter(b['platform'] for b in attemptable))}; "
        f"returning {len(top)} {dict(Counter(b['platform'] for b in top))}"
    )
    return top


async def run(comms=None, context=None):
    """Scan for real open bounties. Returns a list of normalized bounty dicts.

    If context names a single known platform (context["target_platform"],
    or the runner's TARGET_PLATFORM), only that platform is scanned;
    otherwise all 12 master sources are scanned.
    """
    target = ""
    if context:
        target = str(context.get("target_platform", "") or "").strip().lower()
    # Fix25: Fleet 1 real-world market data (read-only Neon).
    market_summary = None
    if comms is not None:
        try:
            from core.fleet1_market_data import fetch_fleet1_market_summary
            market_summary = await fetch_fleet1_market_summary(comms)
            _log(f"Fleet 1 market data: available="
                 f"{market_summary.get('available')} "
                 f"table={market_summary.get('table') or 'none'} "
                 f"rows={market_summary.get('rows_read')} "
                 f"{market_summary.get('reason') or ''}")
        except Exception as e:
            _log(f"Fleet 1 market data read failed ({type(e).__name__})")

    if target and target != "all":
        known = {key for key, *_ in _iter_sources()}
        if target in known:
            _log(f"single-platform scan: {target}")
            raw = await scrape_platform(target, "")
            bounties = [normalize_bounty(r, target, r.get("platform_url", ""))
                        for r in raw if isinstance(r, dict) and r.get("platform_url")]
            seen = set()
            deduped = []
            for b in bounties:
                if b["bounty_id"] in seen:
                    continue
                seen.add(b["bounty_id"])
                deduped.append(b)
            await _enrich_scope_onchain(deduped)
            await _enrich_verified_source_and_dataset(deduped)
            await _verify_attemptable_repos(deduped)
            bounties = order_attemptable_pool(deduped, MAX_SCAN_RESULTS)
        else:
            _log(f"unknown target_platform '{target}'; scanning all sources")
            bounties = await scrape_master_sources(market_summary)
    else:
        bounties = await scrape_master_sources(market_summary)

    _log(f"run: discovered {len(bounties)} open bounties")
    if comms is not None:
        try:
            # Run #385 fix (Dec 8, 2026): save_pipeline_log takes
            # (phase, message) — the old dict call raised TypeError,
            # swallowed by the except below, so no scan row ever
            # landed in Neon. The bounties ride in the message as JSON.
            await comms.save_pipeline_log(
                "scan",
                json.dumps({
                    "bounties_found": len(bounties),
                    "bounties": bounties,
                    "scan_report": LAST_SCAN_REPORT,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                }, default=str),
            )
        except Exception as e:
            _log(f"save_pipeline_log failed ({type(e).__name__}: {e}) — continuing")
    return bounties


async def main():
    from core.bounty_comms import BountyComms
    comms = BountyComms(AGENT_ID, AGENT_NAME)
    await comms.startup()
    try:
        bounties = await run(comms)
        for b in bounties[:4]:
            print(json.dumps(b, indent=2))
    finally:
        await comms.shutdown()


if __name__ == "__main__":
    asyncio.run(main())
