"""
BBB Fleet 2 — bug-or-nothing gate (gap 6).

Before any attempt may be staged PENDING_FLEET1_REVIEW it must be an
actual bug report, not a form with no bug in it (the RootstockLabs
non-PASS: no vulnerability named, no function, no impact, a read-only
PoC that exits 1 by design). This gate is explicit and fail-closed:
every missing piece is named, and the runner denies listing them.

Required, all of:
- grounded source analysis;
- a named vulnerability class (not "other"/empty) AND a hypothesis;
- target file and target function;
- a non-empty impact statement;
- a severity justification (real severity + basis, not UNKNOWN);
- a runnable PoC: non-empty, not a NO-POC / not-applicable artifact,
  containing an assert demonstrating the bug;
- at least one trial that actually passed.
"""

import re

# Markers of the honest failed-attempt / not-applicable artifacts.
# Such text is auditable, but it is never a runnable PoC.
_ARTIFACT_MARKERS = (
    "NO POC PRODUCED",
    "NO-POC",
    "NOT APPLICABLE",
    "FAILED ATTEMPT ARTIFACT",
    "NO REAL POC",
)

_ASSERT = re.compile(r"\bassert\w*\b")


def _text(value) -> str:
    return str(value or "").strip()


def _trial_passed(trial) -> bool:
    if not isinstance(trial, dict):
        return False
    if "passed" in trial and trial.get("passed") is not None:
        return trial.get("passed") is True
    return trial.get("exit_code") == 0


def validate_bug_or_nothing(analysis, poc_code, trial_results,
                            finding, foundry=None,
                            require_foundry=False) -> tuple:
    """Return ``(ok, missing)`` — ``missing`` names every absent piece
    in report order; ``ok`` is True only when nothing is missing."""
    analysis = analysis or {}
    finding = finding or {}
    missing = []

    if not analysis.get("grounded"):
        missing.append("grounded source analysis")

    vuln_class = _text(analysis.get("vulnerability_class")).lower()
    if not vuln_class or vuln_class in ("other", "unknown"):
        missing.append("named vulnerability class")
    if not _text(analysis.get("hypothesis")):
        missing.append("hypothesis naming the bug")

    if not _text(analysis.get("target_file")):
        missing.append("target file")
    if not _text(analysis.get("target_function")):
        missing.append("target function")

    impact = _text(analysis.get("impact")) or _text(finding.get("impact"))
    if not impact:
        missing.append("impact statement")

    severity = _text(
        finding.get("severity") or finding.get("finding_severity")).upper()
    basis = _text(
        finding.get("basis") or finding.get("finding_severity_basis"))
    if not severity or severity == "UNKNOWN" or not basis:
        missing.append("severity justification")

    poc = _text(poc_code)
    if not poc or any(marker in poc.upper() for marker in _ARTIFACT_MARKERS):
        missing.append("runnable PoC")
    elif not _ASSERT.search(poc):
        missing.append("PoC assert demonstrating the bug")

    trials = trial_results or []
    if not any(_trial_passed(t) for t in trials):
        missing.append("at least one passed trial")

    # Fix27: on EVM code a Python simulation is never proof by itself.
    # A Foundry test against the REAL source at the recorded commit
    # must have passed 3/3 identical runs.
    if require_foundry and not (foundry or {}).get("verified"):
        why = (foundry or {}).get("reason") or "not attempted"
        missing.append(f"real Solidity execution (Foundry test on real source): {why}")

    return (not missing, missing)
