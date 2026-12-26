"""
BBB Fleet 2: Bounty Hunters — Agent 9: Broadcaster
==================================================================================
Fix32 (Blade Dec 26 2026): the Broadcaster helps verify
sources / find more sources for specialists 3-8, and what it
posts is Fleet 2 status/findings summaries to Neon / dashboard
ONLY — never external. It also formats the PASS package
markdown for Fleet 1 / Blade (who submits by hand).
Ensures report layout strictly matches official platform submission standards:
- Immunefi Standard Layout (Title, Target, Severity, Impact, Vulnerability Description, Steps to Reproduce, PoC, Remediation)
- Code4rena / Sherlock Contest Format (Griefing/Exploit Proof, Vulnerability Detail, Executable PoC, Mitigation)
- disclose.io / Open Bug Bounty Standard (Vulnerability Type, Scope, Reproduction, Agent Hash-Chain Seal)

Prepares sterile markdown so Fleet 1 can render structured, publication-grade PDFs.

Fail-closed (fix #6): nothing here is invented. The old code defaulted
a missing draft to "VULNERABILITY: Critical flaw identified", a missing
PoC to a placeholder comment, a missing evidence hash to the SHA-256 of
the EMPTY STRING, missing sandbox hashes to "BUILD-VERIFIED-PASS" /
"DESTROY-VERIFIED-CLEAN", and hardcoded "UNANIMOUS 100% PASS" into
every Immunefi report regardless of what the Boss actually decided.
Now every missing input raises, and the consensus line renders the
Boss's REAL trial counts and verdict.

Fix #10 (F2-H1): severity and payout describe the FINDING, not the
program. A missing severity renders UNKNOWN (never a CRITICAL
default); the program maximum is rendered only as the program maximum,
and the finding-level estimated payout renders as not established
unless a real finding-level estimate was supplied.
"""

import asyncio
import json
import re
from datetime import datetime, timezone

from core.report_text import strip_internal_comments

AGENT_ID = 9
AGENT_NAME = "B2 Broadcaster"


def _extract_draft_and_poc(payload: dict) -> tuple[str, str]:
    """
    Centralized extraction of vulnerability draft and PoC code.
    Raises ValueError when either is missing — a submission must never
    be formatted around a placeholder draft or placeholder PoC.
    """
    artifacts = payload.get("artifacts", {}) or {}

    draft = (
        payload.get("draft")
        or artifacts.get("draft")
    )
    if not draft or not str(draft).strip():
        raise ValueError("Broadcaster requires a real vulnerability draft; none was provided.")

    poc = (
        payload.get("poc_code")
        or payload.get("poc")
        or artifacts.get("poc_code")
        or artifacts.get("poc")
    )
    if not poc or not str(poc).strip():
        raise ValueError("Broadcaster requires the executed PoC code; none was provided.")

    return draft, poc


def _real_hash(value, label: str) -> str:
    """Fix20: hashes must be real 64-hex, rendered in full. Any
    truthy string / 16-char truncation is unverifiable in a report
    Blade submits by hand."""
    v = str(value or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", v):
        raise ValueError(f"Broadcaster requires a real 64-hex {label}; none was provided.")
    return v


def _poc_fence(poc: str) -> str:
    """Fix20: fence longer than any backtick run in the PoC, so PoC
    content cannot break out of the markdown code block."""
    longest = max((len(m.group(0)) for m in re.finditer(r"`+", poc)),
                  default=0)
    return "`" * max(4, longest + 1)


def _require_approved(payload: dict) -> None:
    """Fix20: submission_ready only for Boss APPROVED 3/3 (Fleet 2
    PASS). A non-PASS payload is never submission-ready."""
    boss = payload.get("boss") or {}
    if not isinstance(boss, dict) or boss.get("verdict") != "APPROVED" \
            or boss.get("trials_passed") != 3 \
            or boss.get("consensus_trials") != 3:
        raise ValueError(
            "Broadcaster requires Boss APPROVED with 3/3 trials; "
            "a non-PASS/unverified package is not submission-ready.")


def _consensus_line(payload: dict) -> str:
    """The Boss's REAL consensus, rendered as text. Raises if absent.

    Fix #11 (A-M6/A-L1/A-L2/A-L9): no "unanimous" language — three
    executions of one script are not agreement between parties — and
    no default trial count of 3: the Boss's real count is required.
    The verdict renders only when the Boss set a real one (run() sets
    "APPROVED" on pass); a missing verdict is omitted, never UNKNOWN.
    """
    boss = payload.get("boss", {}) or {}
    trials_passed = boss.get("trials_passed", payload.get("trials_passed"))
    consensus_trials = boss.get("consensus_trials", payload.get("consensus_trials"))
    if trials_passed is None or consensus_trials is None:
        raise ValueError("Broadcaster requires the Boss's real trial counts; none was provided.")
    deterministic = boss.get("deterministic", payload.get("deterministic"))
    verdict = boss.get("verdict", payload.get("verdict"))
    parts = [f"{trials_passed}/{consensus_trials} trials passed"]
    if deterministic is not None:
        parts.append(f"deterministic: {'yes' if deterministic else 'no'}")
    if verdict:
        parts.append(f"verdict: {verdict}")
    return ", ".join(parts)


def _is_simulation(payload: dict) -> bool:
    """True when this staging comes from the simulation path (fix #11
    A-H1): the runner passes `simulation_only` explicitly; a
    simulation PoC in the payload, or the source-analysis specialist
    as the author, also identifies it."""
    if payload.get("simulation_only") or payload.get("is_simulation"):
        return True
    if payload.get("simulation_poc"):
        return True
    specialist = payload.get("specialist") or {}
    if isinstance(specialist, dict) and specialist.get("agent") == "B2 Source Analysis":
        return True
    return False


def _remediation_text(payload: dict) -> str:
    """Real specialist remediation text, or "" (fix #11 A-M14).

    The old code printed "Refer to the specialist analysis for
    detailed remediation steps." in every submission whether or not
    any remediation existed. Now the section renders only from real
    remediation text supplied by the specialist; otherwise it is
    omitted entirely.
    """
    for key in ("remediation", "remediation_text", "mitigation"):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    specialist = payload.get("specialist") or {}
    if isinstance(specialist, dict):
        for key in ("remediation", "remediation_text", "mitigation"):
            value = specialist.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    return ""


def _finding_severity(payload: dict) -> str:
    """The FINDING's severity, never the program's tier (fix #10).

    Reads `finding_severity` first, then the runner-set `severity`
    (which the runner overwrites with the assessed finding severity
    before calling the Broadcaster). Legacy program-tier keys
    (`raw_severity`, `program_severity`) are NEVER a finding severity
    and are ignored here. Missing -> UNKNOWN, never CRITICAL.
    """
    severity = (
        payload.get("finding_severity")
        or payload.get("severity")
        or "UNKNOWN"
    )
    return str(severity).strip().upper() or "UNKNOWN"


def _program_max_payout(payload: dict):
    """The program's published maximum payout, or None if unpublished.

    Canonical key is `program_max_payout_usd`; the legacy
    `bounty_size_usd` is the same program-max value. This is a program
    ceiling and must only ever be rendered as such (fix #10).
    """
    value = payload.get("program_max_payout_usd", payload.get("bounty_size_usd"))
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _finding_payout_line(payload: dict) -> str:
    """One honest line for the finding's estimated payout (fix #10).

    A finding-level estimate exists only if a caller supplies a real
    numeric `estimated_payout`. The pipeline never does — no step
    quantifies what a finding is worth — so this normally renders as
    not established. The program maximum is never substituted here.
    """
    estimate = payload.get("estimated_payout")
    if isinstance(estimate, bool) or estimate is None:
        return "not established — no finding-level payout estimate exists"
    try:
        return f"${float(estimate):,.2f} (finding-level estimate)"
    except (TypeError, ValueError):
        return "not established — no finding-level payout estimate exists"


def _program_max_line(payload: dict) -> str:
    """One honest line for the program maximum (fix #10)."""
    program_max = _program_max_payout(payload)
    if program_max is None:
        return "not published"
    return f"${program_max:,.2f} (program maximum — not a finding estimate)"


def _header_block(payload: dict) -> str:
    """Program URL / date / target address / chain header (gap 4).

    Values come from the runner's single-source header keys
    (program_url / target_address / chain / date), falling back to
    the older payload fields. A field the payload carries is never
    rendered "N/A"; a field it does not carry is omitted rather
    than invented (date falls back to the formatting time, UTC).
    """
    target = payload.get("target") or {}
    if not isinstance(target, dict):
        target = {}
    program_url = (payload.get("program_url") or payload.get("platform_url")
                   or payload.get("bounty_url") or "")
    date = (payload.get("date") or payload.get("date_iso")
            or datetime.now(timezone.utc).isoformat())
    target_address = (payload.get("target_address")
                      or payload.get("contract_address")
                      or target.get("contract_address") or "")
    chain = payload.get("chain") or target.get("chain") or ""
    chain_id = payload.get("chain_id", target.get("chain_id"))
    if chain and chain_id not in (None, "", 0) \
            and f"chain {chain_id}" not in str(chain):
        chain = f"{chain} (chain {chain_id})"
    elif not chain and chain_id not in (None, "", 0):
        chain = f"chain {chain_id}"
    lines = []
    if program_url:
        lines.append(f"**Program URL:** {program_url}  ")
    lines.append(f"**Date:** {date}  ")
    if target_address:
        lines.append(f"**Target address:** `{target_address}`  ")
    if chain:
        lines.append(f"**Chain:** {chain}  ")
    asset_class = payload.get("asset_class") or target.get("asset_class")
    if asset_class:
        lines.append(f"**Asset class:** {asset_class}  ")
    fetch_status = (payload.get("source_fetch_status")
                    or target.get("source_fetch_status"))
    fetch_reason = (payload.get("source_fetch_reason")
                    or target.get("source_fetch_reason"))
    if fetch_status or fetch_reason:
        fetch = str(fetch_status or "unknown")
        if fetch_reason:
            fetch += f" — {fetch_reason}"
        lines.append(f"**Source fetch:** {fetch}  ")
    return "\n".join(lines) + "\n"


def format_platform_submission(payload: dict) -> str:
    """
    Formats the submission body matching official platform layouts for PDF generation.
    Raises ValueError when a required real input is missing.

    Fix #10 (F2-H1): severity and payout describe the FINDING, not the
    program. The severity shown is the assessed finding severity
    (UNKNOWN when none was established — never the program's tier, never
    a CRITICAL default). The payout shown is labelled as the program's
    published maximum, and the finding-level estimated payout is shown
    as not established unless a real finding-level estimate was supplied.
    """
    title = payload.get("bounty_title", payload.get("title", "Security Vulnerability Report"))
    # Fix #11 (A-L9): a missing bounty_id RAISES — no "UNKNOWN-ID"
    # fallback, and no "EV-BUNDLE-<id>" bundle fallback below.
    bounty_id = payload.get("bounty_id")
    if not bounty_id or not str(bounty_id).strip():
        raise ValueError("Broadcaster requires a real bounty_id; none was provided.")
    # Fix20: no immunefi default — platform decides the format.
    platform = str(payload.get("platform") or "").strip().lower()
    if not platform:
        raise ValueError("Broadcaster requires the real platform; none was provided.")
    _require_approved(payload)
    severity = _finding_severity(payload)
    severity_basis = payload.get("finding_severity_basis") or payload.get("severity_basis") or ""
    program_max_line = _program_max_line(payload)
    finding_payout_line = _finding_payout_line(payload)
    repo_url = payload.get("repo_url") or payload.get("platform_url") or ""
    if not repo_url:
        raise ValueError("Broadcaster requires a repo_url or platform_url; none was provided.")
    simulation_only = _is_simulation(payload)
    simulation_header = (
        "**SIMULATION-ONLY — NOT ON-CHAIN VERIFIED**\n\n"
        if simulation_only else ""
    )
    remediation = _remediation_text(payload)

    # Fix25: no Agent 12 evidence bundle. The package seal is made
    # by Accountant/Boss/Watchdog over the per-agent hash chain;
    # Boss stdout hash and seal hash are different proofs, both
    # required, both labeled.
    seal = payload.get("chain_seal") or payload.get("seal") or {}
    if not isinstance(seal, dict):
        seal = {}
    bundle_id = seal.get("seal_id") or payload.get("seal_id")
    if not bundle_id or not str(bundle_id).strip():
        raise ValueError("Broadcaster requires a real agent hash-chain seal_id; none was provided.")
    boss_hash = _real_hash(
        payload.get("verified_consensus_hash") or payload.get("verified_hash")
        or (payload.get("boss") or {}).get("verified_consensus_hash"),
        "Boss verified consensus hash")
    evidence_hash = _real_hash(
        seal.get("sha256_hash") or payload.get("agent_chain_head_hash"),
        "agent hash-chain seal hash")
    sandbox_build = _real_hash(payload.get("sandbox_build_hash"),
                               "Watchdog sandbox build hash")
    sandbox_destroy = _real_hash(payload.get("sandbox_destruction_hash"),
                                 "Watchdog sandbox destruction hash")

    draft, poc = _extract_draft_and_poc(payload)
    fence = _poc_fence(poc)
    # Gap 4: internal fix-number comments / agent-template UA residue
    # never reach the rendered submission, PoC block included.
    draft = strip_internal_comments(draft)
    poc = strip_internal_comments(poc)
    header_block = _header_block(payload)
    consensus_line = _consensus_line(payload)

    # 1. Immunefi Standard Submission Format
    if "immunefi" in platform:
        severity_basis_line = (
            f"\n**Finding Severity Basis:** `{severity_basis}`  "
            if severity_basis else ""
        )
        # Remediation renders ONLY from real specialist remediation
        # text (fix #11 A-M14); otherwise the section is omitted.
        remediation_section = (
            f"\n---\n\n## 4. Remediation\n{remediation}\n"
            if remediation else ""
        )
        rendered = f"""# Bug Bounty Report: {title}

{simulation_header}{header_block}**Target Protocol / Repository:** `{repo_url}`  
**Finding Severity:** `{severity}`  {severity_basis_line}
**Program Maximum Payout:** `{program_max_line}`  
**Estimated Payout (finding-level):** `{finding_payout_line}`  
**Submission ID:** `{bounty_id}`  

---

## 1. Executive Summary & Impact
{draft}

---

## 2. Agent Hash Chain & Verification Proofs
- **Hash-Chain Seal ID:** `{bundle_id}`
- **Hash-Chain Seal SHA-256:** `{evidence_hash}`
- **Boss Verified Consensus Hash (trial stdout):** `{boss_hash}`
- **Watchdog Sandbox Build Proof:** `{sandbox_build}`
- **Watchdog Sandbox Destruction Proof:** `{sandbox_destroy}`
- **Boss 3-Trial Consensus:** `{consensus_line}`

---

## 3. Proof of Concept (PoC)
The following PoC was executed in the Watchdog sandbox ({consensus_line}):

{fence}python
{poc}
{fence}
{remediation_section}"""
        return strip_internal_comments(rendered)

    # 2. Code4rena / Sherlock Format
    elif "code4rena" in platform or "sherlock" in platform:
        mitigation_section = (
            f"\n### Mitigation\n{remediation}\n"
            if remediation else ""
        )
        rendered = f"""## {title}

{simulation_header}{header_block}**Finding Severity:** {severity}  
**Program Maximum Payout:** {program_max_line}  
**Estimated Payout (finding-level):** {finding_payout_line}  
**Target:** {repo_url}

### Vulnerability Detail
{draft}

### Proof of Concept
{fence}python
{poc}
{fence}

### Verification
- Seal: {bundle_id}
- Hash-Chain Seal SHA-256: `{evidence_hash}`
- Boss Verified Consensus Hash (trial stdout): `{boss_hash}`

### Boss 3-Trial Consensus
{consensus_line}
{mitigation_section}"""
        return strip_internal_comments(rendered)

    # 3. disclose.io / default format
    else:
        rendered = f"""# {title}

{simulation_header}{header_block}**Platform:** {platform}  
**Finding Severity:** {severity}  
**Program Maximum Payout:** {program_max_line}  
**Estimated Payout (finding-level):** {finding_payout_line}  
**Bounty ID:** {bounty_id}  
**Repository:** {repo_url}

## Summary
{draft}

## Proof of Concept
{fence}python
{poc}
{fence}

## Verification
- Seal: {bundle_id}
- Hash-Chain Seal SHA-256: `{evidence_hash}`
- Boss Verified Consensus Hash (trial stdout): `{boss_hash}`
- Boss 3-Trial Consensus: {consensus_line}
"""
        return strip_internal_comments(rendered)


def discovery_enrichment(bounty: dict) -> dict:
    """Fix25: Broadcaster helps the Scanner — a Neon/dashboard-ready
    enrichment summary per discovered listing. Internal only; the
    Broadcaster never posts to external platforms."""
    bounty = bounty if isinstance(bounty, dict) else {}
    facts = []
    if bounty.get("repo_url"):
        facts.append("repo published")
    if bounty.get("scope") or bounty.get("asset_names"):
        facts.append("scope published")
    if bounty.get("program_max_payout_usd") is not None:
        facts.append("payout published")
    market = bounty.get("fleet1_market_data") or {}
    if market.get("matched_tokens"):
        facts.append("Fleet 1 market match: "
                     + ", ".join(market["matched_tokens"]))
    return {
        "summary": (f"{bounty.get('bounty_title') or bounty.get('bounty_id')}"
                    f" [{bounty.get('platform') or 'unknown platform'}]: "
                    + (", ".join(facts) if facts else "thin listing")),
        "facts": facts,
        "enriched_by_agent_id": AGENT_ID,
        "enriched_by": AGENT_NAME,
        "destination": "neon_dashboard_only",
    }


def verify_sources(bounties: list, dataset: dict = None) -> dict:
    """Broadcaster role: verify sources / find more sources."""
    from core.role_pipeline import broadcaster_verify_sources
    return broadcaster_verify_sources(bounties, dataset)


def status_summary(outcomes: list) -> dict:
    """Fleet 2 status/findings summary for Neon/dashboard only.
    Counts the four Fleet 2 outcomes; never an external post."""
    counts = {"PASS": 0, "POSSIBLE": 0, "UNSURE": 0,
              "MORE_RESEARCH_REQUIRED": 0}
    for o in outcomes or []:
        value = (o.get("fleet2_outcome") if isinstance(o, dict)
                 else str(o or "")).upper()
        if value in counts:
            counts[value] += 1
    return {"agent_id": AGENT_ID, "agent_name": AGENT_NAME,
            "destination": "neon_dashboard_only",
            "fleet2_outcome_counts": counts,
            "summary": "Fleet 2 outcomes: " + ", ".join(
                f"{k}={v}" for k, v in counts.items())
            + " (Fleet 1 approves/denies; nothing submitted externally)"}


async def run(comms=None, context: dict = None) -> dict:
    """
    Fleet 2 Standard Agent Entrypoint.
    Formats bounty submission for platform publication.
    Returns {"error": ...} instead of formatting when required real
    inputs are missing — the runner stages MORE_RESEARCH_REQUIRED
    (Fleet 2 never denies).
    """
    print(f"[{AGENT_NAME}] Phase 6: PLATFORM SUBMISSION FORMATTING started...")

    payload = context or {}
    if payload.get("phase") in ("verify_sources", "find_sources"):
        return verify_sources(payload.get("bounties") or [],
                              payload.get("dataset"))
    if payload.get("phase") == "discovery":
        return {"agent_id": AGENT_ID, "agent_name": AGENT_NAME,
                "enrichment": [discovery_enrichment(b)
                               for b in payload.get("bounties") or []]}
    if payload.get("phase") == "status":
        return status_summary(payload.get("outcomes") or [])
    bounty_title = payload.get("bounty_title", "Security Finding")
    platform = payload.get("platform", "immunefi")

    try:
        formatted_submission = format_platform_submission(payload)
    except (ValueError, TypeError, AttributeError) as e:
        print(f"[{AGENT_NAME}] ❌ Cannot format submission: {e}")
        return {"error": str(e), "submission_ready": False}

    result = {
        "agent_id": AGENT_ID,
        "agent_name": AGENT_NAME,
        "bounty_title": bounty_title,
        "platform": platform,
        "formatted_submission": formatted_submission,
        "submission_ready": True,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    if comms:
        await comms.save_pipeline_log(
            "phase_6_broadcaster",
            f"Formatted submission for {platform} platform"
        )

    print(f"[{AGENT_NAME}] Submission formatting complete.")
    return result

async def main():
    from core.bounty_comms import BountyComms
    comms = BountyComms(AGENT_ID, AGENT_NAME)
    await comms.startup()

    context = {
        # TEST ONLY demo payload (fix #11 A-L7): not a real finding.
        "bounty_title": "Test Vulnerability (TEST ONLY — not a real finding)",
        "bounty_id": "TEST-ONLY",
        "platform": "immunefi",
        "repo_url": "https://github.com/test/repo",
        # Finding-level severity + program ceiling (fix #10): no
        # program-tier severity, no program max as an estimate.
        "finding_severity": "HIGH",
        "finding_severity_basis": "Test payload only — not a real finding.",
        "program_max_payout_usd": 15000.0,
        "estimated_payout": None,
        "draft": "Critical vulnerability found (TEST ONLY — not a real finding)",
        "poc_code": "print('exploit')  # TEST ONLY — not a real finding",
    }
    result = await run(comms, context)
    print(f"  -> Submission formatted for {result.get('platform')}")
    await comms.shutdown()

if __name__ == "__main__":
    asyncio.run(main())
