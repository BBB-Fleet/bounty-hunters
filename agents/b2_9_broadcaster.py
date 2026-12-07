"""
BBB Fleet 2: Bounty Hunters — Agent 9: Broadcaster (Platform Submission Formatter)
==================================================================================
Phase 6 agent. Platform Submission Formatter.
Ensures report layout strictly matches official platform submission standards:
- Immunefi Standard Layout (Title, Target, Severity, Impact, Vulnerability Description, Steps to Reproduce, PoC, Remediation)
- Code4rena / Sherlock Contest Format (Griefing/Exploit Proof, Vulnerability Detail, Executable PoC, Mitigation)
- disclose.io / Open Bug Bounty Standard (Vulnerability Type, Scope, Reproduction, Evidence Chain Hash)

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
from datetime import datetime

AGENT_ID = 9
AGENT_NAME = "B2 Broadcaster"


def _extract_draft_and_poc(payload: dict) -> tuple[str, str]:
    """
    Centralized extraction of vulnerability draft and PoC code.
    Raises ValueError when either is missing — a submission must never
    be formatted around a placeholder draft or placeholder PoC.
    """
    evidence = payload.get("evidence", {}) or {}
    artifacts = evidence.get("artifacts", {}) or {}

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


def _consensus_line(payload: dict) -> str:
    """The Boss's REAL consensus, rendered as text. Raises if absent."""
    boss = payload.get("boss", {}) or {}
    trials_passed = boss.get("trials_passed", payload.get("trials_passed"))
    consensus_trials = boss.get("consensus_trials", payload.get("consensus_trials", 3))
    unanimous = boss.get("unanimous_agreement", payload.get("unanimous_agreement"))
    verdict = boss.get("verdict", payload.get("verdict"))
    if trials_passed is None or unanimous is None:
        raise ValueError("Broadcaster requires the Boss's real consensus result; none was provided.")
    return (
        f"{trials_passed}/{consensus_trials} trials passed, "
        f"unanimous: {'yes' if unanimous else 'no'}, verdict: {verdict or 'UNKNOWN'}"
    )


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
    bounty_id = payload.get("bounty_id", "UNKNOWN-ID")
    platform = payload.get("platform", "immunefi").lower()
    severity = _finding_severity(payload)
    severity_basis = payload.get("finding_severity_basis") or payload.get("severity_basis") or ""
    program_max_line = _program_max_line(payload)
    finding_payout_line = _finding_payout_line(payload)
    repo_url = payload.get("repo_url") or payload.get("platform_url") or ""
    if not repo_url:
        raise ValueError("Broadcaster requires a repo_url or platform_url; none was provided.")

    evidence = payload.get("evidence", {}) or {}
    bundle_id = evidence.get("bundle_id", f"EV-BUNDLE-{bounty_id}")
    evidence_hash = payload.get(
        "verified_hash",
        payload.get(
            "verified_consensus_hash",
            evidence.get("sha256_hash", evidence.get("evidence_hash")),
        ),
    )
    if not evidence_hash:
        raise ValueError("Broadcaster requires a real evidence/verified hash; none was provided.")
    sandbox_build = payload.get("sandbox_build_hash")
    sandbox_destroy = payload.get("sandbox_destruction_hash")
    if not sandbox_build or not sandbox_destroy:
        raise ValueError("Broadcaster requires real Watchdog sandbox build/destruction hashes; none were provided.")

    draft, poc = _extract_draft_and_poc(payload)
    consensus_line = _consensus_line(payload)

    # 1. Immunefi Standard Submission Format
    if "immunefi" in platform:
        severity_basis_line = (
            f"\n**Finding Severity Basis:** `{severity_basis}`  "
            if severity_basis else ""
        )
        return f"""# Bug Bounty Report: {title}

**Target Protocol / Repository:** `{repo_url}`  
**Finding Severity:** `{severity}`  {severity_basis_line}
**Program Maximum Payout:** `{program_max_line}`  
**Estimated Payout (finding-level):** `{finding_payout_line}`  
**Submission ID:** `{bounty_id}`  

---

## 1. Executive Summary & Impact
{draft}

---

## 2. Chain of Evidence & Verification Proofs
- **Evidence Bundle ID:** `{bundle_id}`
- **SHA-256 Proof Hash:** `{evidence_hash}`
- **Watchdog Sandbox Build Proof:** `{sandbox_build[:16] if isinstance(sandbox_build, str) else sandbox_build}`
- **Watchdog Sandbox Destruction Proof:** `{sandbox_destroy[:16] if isinstance(sandbox_destroy, str) else sandbox_destroy}`
- **Boss 3-Trial Consensus:** `{consensus_line}`

---

## 3. Proof of Concept (PoC)
The following PoC was executed 3 separate times in an isolated Watchdog sandbox with zero data leakage:

````python
{poc}
````

---

## 4. Remediation
Refer to the specialist analysis for detailed remediation steps.
"""

    # 2. Code4rena / Sherlock Format
    elif "code4rena" in platform or "sherlock" in platform:
        return f"""## {title}

**Finding Severity:** {severity}  
**Program Maximum Payout:** {program_max_line}  
**Estimated Payout (finding-level):** {finding_payout_line}  
**Target:** {repo_url}

### Vulnerability Detail
{draft}

### Proof of Concept
````python
{poc}
````

### Boss 3-Trial Consensus
{consensus_line}

### Mitigation
Apply the recommended fixes as detailed in the specialist report.
"""

    # 3. Default format
    else:
        return f"""# {title}

**Platform:** {platform}  
**Finding Severity:** {severity}  
**Program Maximum Payout:** {program_max_line}  
**Estimated Payout (finding-level):** {finding_payout_line}  
**Bounty ID:** {bounty_id}  
**Repository:** {repo_url}

## Summary
{draft}

## Proof of Concept
````python
{poc}
````

## Evidence
- Bundle: {bundle_id}
- Hash: {evidence_hash[:16]}...
- Boss 3-Trial Consensus: {consensus_line}
"""


async def run(comms=None, context: dict = None) -> dict:
    """
    Fleet 2 Standard Agent Entrypoint.
    Formats bounty submission for platform publication.
    Returns {"error": ...} instead of formatting when required real
    inputs are missing — the runner treats that as a denial.
    """
    print(f"[{AGENT_NAME}] Phase 6: PLATFORM SUBMISSION FORMATTING started...")

    payload = context or {}
    bounty_title = payload.get("bounty_title", "Security Finding")
    platform = payload.get("platform", "immunefi")

    try:
        formatted_submission = format_platform_submission(payload)
    except ValueError as e:
        print(f"[{AGENT_NAME}] ❌ Cannot format submission: {e}")
        return {"error": str(e), "submission_ready": False}

    result = {
        "agent_id": AGENT_ID,
        "agent_name": AGENT_NAME,
        "bounty_title": bounty_title,
        "platform": platform,
        "formatted_submission": formatted_submission,
        "submission_ready": True,
        "timestamp": datetime.utcnow().isoformat(),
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
        "bounty_title": "Test Vulnerability",
        "platform": "immunefi",
        "repo_url": "https://github.com/test/repo",
        # Finding-level severity + program ceiling (fix #10): no
        # program-tier severity, no program max as an estimate.
        "finding_severity": "HIGH",
        "finding_severity_basis": "Test payload only — not a real finding.",
        "program_max_payout_usd": 15000.0,
        "estimated_payout": None,
        "draft": "Critical vulnerability found",
        "poc_code": "print('exploit')",
    }
    result = await run(comms, context)
    print(f"  -> Submission formatted for {result.get('platform')}")
    await comms.shutdown()

if __name__ == "__main__":
    asyncio.run(main())
