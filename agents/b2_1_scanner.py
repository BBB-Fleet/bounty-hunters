"""
BBB Fleet 2: Bounty Hunters — Agent 1: Scanner (Bounty Intel Scraper)
=====================================================================
Phase 1 agent: Core Intake & Real Bounty Discovery.
Scans the 12 master sources (Tier 1..4) for REAL, OPEN bug bounties.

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
  Sherlock       https://mainnet-contest.sherlock.xyz/contests (public JSON, paginated;
                 0 open contests today)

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
from core.target_intake import _extract_addresses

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

# Sherlock contest statuses that mean "open for findings". Anything else
# (FINISHED, JUDGING, CANCELLED, ...) is not actionable.
_SHERLOCK_OPEN_STATUSES = {"RUNNING", "CREATED", "LIVE", "OPEN", "ACTIVE"}


def _log(msg: str) -> None:
    print(f"[{AGENT_NAME}] {msg}", flush=True)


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


def is_attemptable(bounty: dict) -> bool:
    """True when a normalized bounty is detailed enough to attempt
    (fix #11, item 12). An attempt needs something real to audit — a
    published repo or a real on-chain target — and a published payout
    (a listing with no payout and no repo/target is a thin listing:
    it may be logged as skipped, never staged as a denial for a spent
    cycle). Scope alone, or payout alone, is not enough.
    """
    has_target = bool(bounty.get("repo_url")) or bool(bounty.get("has_onchain_target"))
    has_payout = bool(bounty.get("program_max_payout_usd"))
    return has_target and has_payout


def compute_priority_score(reward_value: float, program_severity: str,
                           completeness: float = 0.0) -> float:
    # `program_severity` ranks PROGRAMS for discovery only. It is the
    # program's published-max tier, never a finding's severity — no
    # finding exists at scan time (fix #10 / F2-H1).
    # Ranking (fix #11, item 12): measured detail completeness
    # dominates. A fully-detailed bounty outranks a thin high-payout
    # one: completeness spans 0–4,000 points while the log-scaled
    # payout term spans 0–~3,000 ($1M -> ~3,000) and the tier term
    # 500–1,500. Within equal completeness, payout tier still decides.
    # The old per-tier "AI-friendliness" term (B-LOW-7) is deleted.
    severity_weights = {"CRITICAL": 1.5, "HIGH": 1.2, "MEDIUM": 1.0, "LOW": 0.5}
    weight = severity_weights.get(program_severity.upper(), 1.0)
    # Log scale for reward: a linear term let one $1M Immunefi program
    # (~501,590) starve every other source out of the top-N. log10
    # compresses the range ($1M -> ~3,000; $10k -> ~2,000; $0 -> 0).
    return ((math.log10(max(float(reward_value or 0.0), 0.0) + 1) * 500)
            + (weight * 1000)
            + (max(0.0, min(1.0, float(completeness or 0.0))) * 4000))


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


async def _get_json(session: aiohttp.ClientSession, url: str):
    """GET + parse JSON. Returns parsed object or None on ANY failure (fail closed)."""
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=REQUEST_TIMEOUT)) as resp:
            if resp.status != 200:
                _log(f"GET {url} -> HTTP {resp.status}; skipping source")
                return None
            return await resp.json(content_type=None)
    except Exception as e:  # timeout, DNS, TLS, bad JSON, ...
        _log(f"GET {url} failed ({type(e).__name__}: {e}); skipping source")
        return None


async def _get_text(session: aiohttp.ClientSession, url: str):
    """GET + return body text, or None on ANY failure (fail closed)."""
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=REQUEST_TIMEOUT)) as resp:
            if resp.status != 200:
                _log(f"GET {url} -> HTTP {resp.status}; skipping source")
                return None
            return await resp.text()
    except Exception as e:  # timeout, DNS, TLS, ...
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
          tier_name, bounty_id, has_scope=False, has_onchain_target=False):
    """One raw program dict, in the shape normalize_bounty() expects.

    `has_scope` / `has_onchain_target` are measured facts from the
    listing itself (fix #11, item 12): the source published in-scope
    assets, / a real on-chain target address or program ID. Only the
    Immunefi fetcher sets them today; every other source leaves them
    False rather than guessing.
    """
    return {
        "program_name": program_name,
        "platform_url": platform_url,
        "reward_info": float(reward or 0.0),
        # Program tier only (fix #10): no finding exists yet, so there
        # is no finding-level severity to carry here.
        "program_severity": _severity_for_reward(float(reward or 0.0)),
        "vulnerability_type": vulnerability_type,
        "repo_url": repo_url or "",
        "tier_name": tier_name,
        "has_scope": bool(has_scope),
        "has_onchain_target": bool(has_onchain_target),
        "bounty_id": bounty_id,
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
    data = await _get_json(session, api_url)
    if not isinstance(data, list):
        _log("disclose.io: unexpected payload (not a list); returning []")
        return []
    programs = []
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
        programs.append(_raw(
            program_name=name,
            platform_url=item.get("policy_url") or "",
            reward=0.0,  # disclose.io list carries no reward amounts
            vulnerability_type="unknown",
            repo_url="",
            tier_name=tier_name,
            bounty_id=f"disclose:{_slugify(name)}",
        ))
        if len(programs) >= MAX_RAW_PER_SOURCE:
            break
    _log(f"disclose.io: {len(programs)} open programs (of {len(data)} listed)")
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
        # Split into one chunk per program card FIRST: the field regexes
        # use .*? across tags, so on the whole page a card missing a
        # reward span would bleed into the next card and pair Program A's
        # slug with Program B's payout. Inside one chunk they cannot.
        found = 0
        for card in re.split(r'(?=<a href="/program/)', html):
            m = _BA_CARD_RE.search(card)
            if not m:
                continue
            found += 1
            if m.group("status").strip().lower() != "active":
                continue
            programs.append(_raw(
                program_name=m.group("name").strip(),
                platform_url=f"https://bountiesalert.com/program/{m.group('slug')}",
                reward=_parse_money(m.group("max")),
                vulnerability_type="unknown",
                repo_url="",
                tier_name=tier_name,
                bounty_id=f"bountiesalert:{m.group('slug')}",
            ))
        if not found:
            _log(f"bountiesalert: page {page} yielded no program cards; stopping")
            break
        if len(programs) >= MAX_RAW_PER_SOURCE:
            break
    _log(f"bountiesalert: {len(programs)} active programs")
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
            if str(item.get("accessStatus", "")).lower() != "open":
                continue
            ends_at = _parse_iso_datetime(item.get("endsAt"))
            if ends_at is not None and ends_at < now:
                continue
            # briefUrl is often a relative path ("/engagements/foo");
            # urljoin makes it absolute (absolute URLs pass through).
            brief = urljoin("https://bugcrowd.com", item.get("briefUrl") or "")
            slug = brief.rstrip("/").split("/")[-1] if brief else _slugify(item.get("name", ""))
            reward = item.get("rewardSummary") or {}
            max_reward = _parse_money(reward.get("maxReward"))
            programs.append(_raw(
                program_name=item.get("name") or slug,
                platform_url=brief,
                reward=max_reward,
                vulnerability_type="unknown",
                repo_url="",
                tier_name=tier_name,
                bounty_id=f"bugcrowd:{slug}",
            ))
        if len(programs) >= MAX_RAW_PER_SOURCE:
            break
    _log(f"bugcrowd: {len(programs)} open engagements")
    return programs


# ---------------------------------------------------------------------------
# Tier 4 — Immunefi (public bounties API)
# ---------------------------------------------------------------------------

async def _fetch_immunefi(session, api_url, tier_name, reason, platform_key):
    data = await _get_json(session, api_url)
    if not isinstance(data, list):
        _log("immunefi: unexpected payload (not a list); returning []")
        return []
    now = datetime.now(timezone.utc)
    programs = []
    for item in data:
        if not isinstance(item, dict):
            continue
        if item.get("isPaused") or item.get("inviteOnly"):
            continue
        end = _parse_iso_datetime(item.get("endDate"))
        if end is not None and end < now:
            continue
        slug = item.get("slug") or _slugify(item.get("project", ""))
        has_onchain_target = False
        for asset in item.get("assets") or []:
            if isinstance(asset, dict) and (asset.get("type") == "smart_contract"
                                            or _extract_addresses(asset.get("url") or "")):
                has_onchain_target = True
                break
        repo_url = ""
        if item.get("githubUrl"):
            repo_url = _github_repo_url(item["githubUrl"])
        if not repo_url:
            for asset in item.get("assets") or []:
                if not isinstance(asset, dict):
                    continue
                candidate = asset.get("url") or ""
                if "github.com" in candidate:
                    repo_url = _github_repo_url(candidate)
                    if repo_url:
                        break
        programs.append(_raw(
            program_name=item.get("project") or slug,
            platform_url=f"https://immunefi.com/bug-bounty/{slug}/",
            reward=_parse_money(item.get("maxBounty")),
            vulnerability_type="smart_contract_audit",
            repo_url=repo_url,
            tier_name=tier_name,
            bounty_id=f"immunefi:{slug}",
            has_scope=bool(item.get("assets")),
            has_onchain_target=has_onchain_target,
        ))
        if len(programs) >= MAX_RAW_PER_SOURCE:
            break
    _log(f"immunefi: {len(programs)} open programs (of {len(data)} listed)")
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
    # Split into one chunk per audit tile FIRST (see bountiesalert): the
    # tile regex uses .*? across tags, so on the whole page a tile
    # missing a USDC prize would bleed into the next tile.
    for tile in re.split(r'(?=<a class="audit-tile__link")', html):
        m = _C4_TILE_RE.search(tile)
        if not m:
            continue
        # "live" only: upcoming contests usually have no public repo yet.
        status = m.group("status").strip().lower()
        if status != "live":
            continue
        slug = m.group("slug")
        repo_url = ""
        detail = await _get_text(session, f"https://code4rena.com/audits/{slug}")
        if detail:
            repo_m = _C4_REPO_RE.search(detail)
            if repo_m:
                repo_url = f"https://github.com/code-423n4/{repo_m.group(1)}"
        programs.append(_raw(
            program_name=m.group("name").strip(),
            platform_url=f"https://code4rena.com/audits/{slug}",
            reward=_parse_money(m.group("prize")),
            vulnerability_type="smart_contract_audit",
            repo_url=repo_url,
            tier_name=tier_name,
            bounty_id=f"code4rena:{slug}",
        ))
    _log(f"code4rena: {len(programs)} live contests")
    return programs


# ---------------------------------------------------------------------------
# Tier 4 — Sherlock (public contest API, paginated; detail for repo)
# ---------------------------------------------------------------------------

async def _fetch_sherlock(session, api_url, tier_name, reason, platform_key):
    programs = []
    now = datetime.now(timezone.utc)
    seen_statuses = {}
    for page in range(1, MAX_PAGES_PER_SOURCE + 3):
        data = await _get_json(session, f"{api_url}?page={page}")
        if not isinstance(data, dict):
            break
        items = data.get("items")
        if not isinstance(items, list) or not items:
            break
        for item in items:
            status = str(item.get("status", "")).upper()
            seen_statuses[status] = seen_statuses.get(status, 0) + 1
            if status not in _SHERLOCK_OPEN_STATUSES:
                continue
            ends_at = item.get("ends_at")
            if isinstance(ends_at, (int, float)):
                if datetime.fromtimestamp(ends_at, tz=timezone.utc) < now:
                    continue
            contest_id = item.get("id")
            slug = str(contest_id) if contest_id is not None else _slugify(item.get("title", ""))
            repo_url = ""
            if contest_id is not None:
                detail = await _get_json(session, f"{api_url}/{contest_id}")
                if isinstance(detail, dict):
                    repo_name = detail.get("template_repo_name")
                    if repo_name:
                        repo_url = f"https://github.com/{repo_name}"
            programs.append(_raw(
                program_name=item.get("title") or slug,
                platform_url=f"https://audits.sherlock.xyz/contests/{contest_id}",
                reward=_parse_money(item.get("rewards") or item.get("prize_pool")),
                vulnerability_type="smart_contract_audit",
                repo_url=repo_url,
                tier_name=tier_name,
                bounty_id=f"sherlock:{slug}",
            ))
        if not data.get("has_next"):
            break
    _log(f"sherlock: {len(programs)} open contests (statuses seen: {seen_statuses})")
    return programs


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
        return []
    fetcher = _FETCHERS.get(platform_key)
    if fetcher is None:
        _log(f"no fetcher for platform '{platform_key}'; skipping")
        return []
    try:
        return await fetcher(session, api_url, tier_name, skip_reason, platform_key)
    except Exception as e:
        _log(f"{platform_key}: fetcher crashed ({type(e).__name__}: {e}); returning []")
        return []


def normalize_bounty(raw, platform_key, url):
    """Convert one raw program dict into the normalized bounty the runner expects."""
    program_name = raw.get("program_name") or raw.get("name") or "Unknown Program"
    platform_url = raw.get("platform_url") or url or ""
    reward_value = _parse_money(raw.get("reward_info"))
    # Program tier only, from the published max (fix #10). `severity`
    # stays UNKNOWN: a finding-level severity is assessed later, from
    # grounded evidence + trial results (core/finding_severity.py).
    program_severity = (
        raw.get("program_severity") or _severity_for_reward(reward_value)
    ).upper()
    tier_name = raw.get("tier_name", "Tier 1")
    bounty_id = raw.get("bounty_id") or f"{platform_key}:{_slugify(program_name)}"
    title = f"{program_name} Bug Bounty Program"
    now = datetime.now(timezone.utc)
    # Measured detail completeness (fix #11, item 12): repo, scope,
    # real on-chain target, payout — each observed from the listing.
    has_repo = bool(raw.get("repo_url"))
    has_scope = bool(raw.get("has_scope"))
    has_onchain_target = bool(raw.get("has_onchain_target"))
    has_payout = reward_value > 0
    completeness = detail_completeness(has_repo, has_scope,
                                       has_onchain_target, has_payout)
    priority = compute_priority_score(reward_value, program_severity, completeness)
    return {
        # Short hash of the program identity, not a truncated slug:
        # same-prefix names (uniswap-v3 / uniswap-v4) collided in the
        # same minute under _slugify(name)[:8].
        "review_id": f"REV-{platform_key.upper()}-{now.strftime('%Y%m%d%H%M')}-{hashlib.sha256(f'{platform_key}|{program_name}|{platform_url}'.encode()).hexdigest()[:8]}",
        "bounty_id": bounty_id,
        "title": title,
        "bounty_title": title,
        "platform": platform_key,
        "bounty_platform": platform_key,
        "platform_url": platform_url,
        "bounty_url": platform_url,
        "source_tier": tier_name,
        # B-LOW-6 (fix #11): the type is "unknown" until intake /
        # source analysis sets it from the program — never hardcoded
        # by source. A web listing is not a smart-contract audit.
        "bounty_type": raw.get("vulnerability_type") or "unknown",
        "vulnerability_type": raw.get("vulnerability_type") or "unknown",
        "repo_url": raw.get("repo_url", "") or "",
        "commit_hash": "",
        # The program's published maximum bounty (fix #10). This is a
        # program ceiling, NOT a finding estimate: `estimated_payout`
        # is None until a finding-level estimate exists (none does —
        # no pipeline step quantifies what a finding is worth).
        # (Fix #11, B-LOW-8: the old `bounty_size_usd` compat alias
        # for this same value is deleted; readers use
        # `program_max_payout_usd` only.)
        "program_max_payout_usd": reward_value,
        "estimated_payout": None,
        "program_severity": program_severity,
        "severity": "UNKNOWN",
        # Measured detail signals (fix #11, item 12) — see
        # detail_completeness() / is_attemptable().
        "has_repo": has_repo,
        "has_scope": has_scope,
        "has_onchain_target": has_onchain_target,
        "has_payout": has_payout,
        "detail_completeness": completeness,
        "discovered_at": now.isoformat(),
        "state": "DISCOVERED",
        "priority_score": priority,
    }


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


async def scrape_master_sources():
    """Fetch every master source, normalize, dedupe, return the global
    top-MAX_SCAN_RESULTS by priority_score (fix #11, B-HIGH-1).

    The old per-platform round-robin quota is DELETED: it guaranteed
    ~3 slots to each live source regardless of merit, forcing cycles
    onto thin listings with no repo/scope/payout while fully-detailed
    programs sat below the cut. Selection is now the global top-N by
    the completeness ranking — all results may come from one platform.
    """
    async with aiohttp.ClientSession(headers={"User-Agent": USER_AGENT},
                            trust_env=True) as session:  # trust_env: honor env proxy vars on proxied runtimes
        tasks = [
            _fetch_one_source(session, key, api_url, tier, reason)
            for key, api_url, tier, reason in _iter_sources()
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)

    raw_programs = []
    for (key, _api, _tier, _reason), result in zip(_iter_sources(), results):
        if isinstance(result, Exception):
            _log(f"{key}: fetcher raised {type(result).__name__}; treated as []")
            continue
        if not isinstance(result, list):
            continue
        raw_programs.extend((key, r) for r in result)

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

    normalized.sort(key=lambda b: b["priority_score"], reverse=True)
    top = normalized[:MAX_SCAN_RESULTS]
    _log(
        f"scrape_master_sources: {len(normalized)} unique open bounties; "
        f"returning top {len(top)} {dict(Counter(b['platform'] for b in top))}"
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
            deduped.sort(key=lambda b: b["priority_score"], reverse=True)
            bounties = deduped[:MAX_SCAN_RESULTS]
        else:
            _log(f"unknown target_platform '{target}'; scanning all sources")
            bounties = await scrape_master_sources()
    else:
        bounties = await scrape_master_sources()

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
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                }),
            )
        except Exception as e:
            _log(f"save_pipeline_log failed ({type(e).__name__}: {e}) — continuing")
    return bounties


async def main():
    from core.bounty_comms import BountyComms
    comms = BountyComms()
    await comms.startup()
    try:
        bounties = await run(comms)
        for b in bounties[:4]:
            print(json.dumps(b, indent=2))
    finally:
        await comms.shutdown()


if __name__ == "__main__":
    asyncio.run(main())
