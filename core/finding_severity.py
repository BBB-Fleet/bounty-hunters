"""
BBB Fleet 2: Bounty Hunters — Finding-level severity assessment (fix #10)
============================================================================
Fixes audit F2-H1 / Dec 2 pathology 6 (P0-4): severity and estimated
payout must describe the FINDING, not the program.

Before this fix the scanner derived CRITICAL from the program's published
max bounty (>= $100K -> CRITICAL) and set `estimated_payout` to the
program max, so every staged report claimed a CRITICAL finding worth the
program maximum (e.g. $6,000,000 for USDT0) when no finding-level
severity or value had ever been established.

Rules (deliberately conservative — this module never invents a severity):
- No grounded source analysis -> NO finding-level severity (None).
  The finding is reported as UNKNOWN, never as the program's tier.
- Trials not all passed, or EVM math not verified -> NO severity.
  A finding that did not verify has no severity to report.
- Grounded + executable on-chain + 3/3 trials + math verified -> a
  finding-level severity from the vulnerability class, CAPPED AT HIGH.
  CRITICAL is never assigned here: it would require a quantified
  impact (funds at risk), and no pipeline step measures one.
- Grounded + simulation-only (no reachable on-chain deployment) ->
  capped at MEDIUM and labelled simulation-only: the invariant break
  was demonstrated in reimplemented source logic, not on-chain.

Payout: there is NO finding-level payout estimate anywhere in this
pipeline — no step quantifies what a finding is worth. So
`finding_payout_estimate()` always returns None, and the program
maximum must travel under the honest name `program_max_payout_usd`
and must never be presented as the finding's estimated payout.
"""

# Coarse class -> severity mapping. Descriptive only, and capped: the
# class says what kind of bug it is, not how bad this instance is.
_CLASS_SEVERITY = {
    "reentrancy": "HIGH",
    "access_control": "HIGH",
    "oracle_manipulation": "HIGH",
    "flash_loan": "HIGH",
    "arithmetic": "MEDIUM",
    "unchecked_call": "MEDIUM",
    "dos": "MEDIUM",
    "logic_error": "MEDIUM",
    "other": "MEDIUM",
}

# Rank order, for capping (simulation-only may not exceed MEDIUM).
_SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
# Highest severity a finding may carry without quantified impact.
_FINDING_SEVERITY_CAP = "HIGH"
# Highest severity a simulation-only finding may carry.
_SIMULATION_SEVERITY_CAP = "MEDIUM"

# Sentinel rendered wherever a severity is shown but none was established.
UNKNOWN = "UNKNOWN"


def _cap(severity: str, cap: str) -> str:
    if _SEVERITY_RANK.get(severity, 0) > _SEVERITY_RANK[cap]:
        return cap
    return severity


def assess_finding_severity(analysis, *, trials_passed=0, trials_total=0,
                             math_verified=False, executable_onchain=False,
                             simulation_only=False) -> dict:
    """Assess a finding-level severity from the finding's own evidence.

    Returns {"severity": str | None, "basis": str,
             "finding_severity_known": bool}. `severity` is None when no
    finding-level severity was established; callers render that as
    UNKNOWN — never as the program's severity tier.

    Fix #11: trials_total defaults to 0 (fail-closed — no trial count
    is ever assumed; the old default of 3 plus `or 3` let a caller
    that passed 0, or omitted the count, be treated as if 3 trials
    had run). Callers must pass the Boss's real consensus_trials.
    """
    analysis = analysis or {}
    if not analysis.get("grounded"):
        return {
            "severity": None,
            "finding_severity_known": False,
            "basis": (
                "No grounded source analysis: no finding-level severity "
                "established (the program's published max bounty is not "
                "a severity)."
            ),
        }
    try:
        passed = int(trials_passed or 0)
        total = int(trials_total or 0)
    except (TypeError, ValueError):
        passed, total = 0, 0
    if total <= 0 or passed < total:
        return {
            "severity": None,
            "finding_severity_known": False,
            "basis": (
                f"Trials did not all pass ({passed}/{total}): no "
                "finding-level severity established."
            ),
        }
    if math_verified is not True:
        return {
            "severity": None,
            "finding_severity_known": False,
            "basis": (
                "EVM math was not verified on the trial logs: no "
                "finding-level severity established."
            ),
        }
    if not executable_onchain and not simulation_only:
        return {
            "severity": None,
            "finding_severity_known": False,
            "basis": (
                "Grounded finding but neither on-chain executable nor "
                "simulation-backed: no finding-level severity established."
            ),
        }

    vuln_class = str(analysis.get("vulnerability_class") or "other").strip().lower()
    severity = _CLASS_SEVERITY.get(vuln_class, "MEDIUM")
    if simulation_only:
        severity = _cap(severity, _SIMULATION_SEVERITY_CAP)
        return {
            "severity": severity,
            "finding_severity_known": True,
            "basis": (
                f"Simulation-only finding (class {vuln_class}, the LLM's "
                "vulnerability-class label, not independently verified): "
                "invariant break demonstrated by source simulation, not "
                "an on-chain call — capped at MEDIUM. No quantified "
                "impact exists."
            ),
        }
    severity = _cap(severity, _FINDING_SEVERITY_CAP)
    return {
        "severity": severity,
        "finding_severity_known": True,
        "basis": (
            f"Grounded in fetched source (class {vuln_class}, the LLM's "
            f"vulnerability-class label, not independently verified), "
            f"executable on-chain, {passed}/{total} trials passed, EVM "
            "math verified. Capped at HIGH: no quantified impact exists "
            "to support CRITICAL."
        ),
    }


def finding_payout_estimate() -> dict:
    """The pipeline has no finding-level payout estimate. Ever.

    Returns {"estimated_payout_usd": None, "reason": ...}. Callers must
    render the program maximum only as `program_max_payout_usd` (the
    program's published ceiling), never as this finding's payout.
    """
    return {
        "estimated_payout_usd": None,
        "reason": (
            "No finding-level payout estimate exists: no pipeline step "
            "quantifies what this finding is worth. The program's "
            "published maximum is a ceiling, not an estimate."
        ),
    }


def render_severity(severity) -> str:
    """Render a finding severity for reports: None/empty -> UNKNOWN."""
    if not severity:
        return UNKNOWN
    return str(severity).strip().upper() or UNKNOWN
