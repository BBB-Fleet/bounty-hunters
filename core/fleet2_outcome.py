"""Fix25 (Blade Dec 20 2026): Fleet 2 NEVER denies.

Fleet 2 outcomes are exactly four:
- PASS: gates passed, staged PENDING_FLEET1_REVIEW for Fleet 1.
- POSSIBLE: real evidence (grounded PoC / passing trials) but a
  gate did not fully pass — Fleet 1 decides.
- UNSURE: a theory with no PoC, or evidence too weak to call.
  "if its got a theory but no poc its not denied its unsure"
- MORE_RESEARCH_REQUIRED: scope unverifiable, no source, cap kill,
  pipeline/infra failure — more work could change the answer.

Fleet 1 is the approval and denial side. The old denial_category
values travel on as `fleet1_review_category` — a SUGGESTION for
Fleet 1's review, never a Fleet 2 denial.
"""

PASS = "PASS"
POSSIBLE = "POSSIBLE"
UNSURE = "UNSURE"
MORE_RESEARCH_REQUIRED = "MORE_RESEARCH_REQUIRED"
FLEET2_OUTCOMES = (PASS, POSSIBLE, UNSURE, MORE_RESEARCH_REQUIRED)

STATUS_BY_OUTCOME = {
    PASS: "PENDING_FLEET1_REVIEW",
    POSSIBLE: "FLEET2_POSSIBLE",
    UNSURE: "FLEET2_UNSURE",
    MORE_RESEARCH_REQUIRED: "FLEET2_MORE_RESEARCH_REQUIRED",
}

_RESEARCH_KINDS = {
    "llm_cap_exhausted", "not_applicable_no_source",
    "specialist_not_doable", "not_applicable",
    "not_picked_no_supported_source",
}
_RESEARCH_MARKERS = (
    "llm_cap_exhausted", "rate limit", "scope violation",
    "no published in-scope", "not in-scope", "not in scope",
    "out of scope", "out-of-scope", "chain unknown",
    "could not resolve the chain", "wrong-chain",
    "guideline check", "closer refused", "no in-scope address",
    "no source", "not applicable", "not doable",
    "pipeline error", "broadcaster refused", "broadcaster failed",
    "seal failed", "signing", "watchdog failed",
    "no resolvable target", "manual guideline",
)


# Fix26 (Blade Dec 20): three separate fields so an execution gate is
# never read as a final rejection. A PDF that said "NOT DENIED" over a
# "Fleet 1 denial (DENIED_VALIDITY)" heading came from one field doing
# three jobs.
#   candidate_status: what Fleet 2 thinks of the candidate
#   execution_gate:   which gate stopped execution (PASSED if none)
#   fleet1_verdict:   Fleet 1's final call; Fleet 2 always writes
#                     NOT_YET_REVIEWED (only Fleet 1 changes it)
NO_FINDING = "NO_FINDING"   # candidate_status only; fleet2_outcome stays UNSURE
OUTCOME_FIELD_KEYS = ("candidate_status", "execution_gate",
                      "fleet1_verdict", "reviewed_no_finding",
                      # Fix36: finding / evidence / approval split
                      # travels flat on every outcome/report row.
                      "finding_status", "evidence_validation",
                      "approval", "correction_eligible")

_GATE_RULES = (
    (("llm_cap_exhausted", "rate limit"), "BLOCKED_LLM_CAP"),
    (("real solidity execution", "foundry"), "BLOCKED_SOLIDITY_UNVERIFIED"),
    (("bounty issue", "bounty_issue", "scope unverified"),
     "BLOCKED_SCOPE_UNVERIFIED"),
    (("not in-scope", "not in scope", "out of scope", "out-of-scope",
      "no published in-scope", "no in-scope address", "guideline check",
      "manual guideline", "scope violation", "closer refused"),
     "BLOCKED_SCOPE_UNVERIFIED"),
    (("chain unknown", "could not resolve the chain", "wrong-chain"),
     "BLOCKED_CHAIN_UNKNOWN"),
    (("no source", "not applicable", "no solidity", "no rust",
      "no supported source"), "BLOCKED_NO_SOURCE"),
    (("not doable", "specialist"), "BLOCKED_SPECIALIST_PREFLIGHT"),
    (("fidelity", "interface", "unit mix"), "BLOCKED_SIMULATION_FIDELITY"),
    (("consensus", "trial"), "BLOCKED_CONSENSUS"),
    (("no real poc", "ungrounded", "confidence too low"), "BLOCKED_NO_POC"),
    (("pipeline error", "watchdog failed", "broadcaster", "seal failed",
      "signing"), "BLOCKED_PIPELINE_ERROR"),
)


def execution_gate_for(text, outcome_kind=None):
    low = f"{text or ''} {outcome_kind or ''}".lower()
    for markers, gate in _GATE_RULES:
        if any(m in low for m in markers):
            return gate
    return "BLOCKED_OTHER"


def is_reviewed_no_finding(analysis, outcome_kind=None, text=""):
    """The LLM actually read the code and reported nothing: a response
    came back (provider set, no error), confidence ~0, not grounded.
    That is a clean "nothing here", not an infrastructure failure."""
    a = analysis if isinstance(analysis, dict) else {}
    if outcome_kind in ("llm_cap_exhausted",) or "rate limit" in str(text).lower():
        return False
    if a.get("grounded") or a.get("llm_error"):
        return False
    if not (a.get("llm_provider") or a.get("llm_model")):
        return False
    try:
        conf = float(a.get("confidence") or 0)
    except (TypeError, ValueError):
        conf = 0.0
    return conf <= 0.1


def _trials_passed(trial_results):
    return sum(1 for t in (trial_results or [])
               if isinstance(t, dict) and t.get("passed") is True)


def classify_fleet2_outcome(reason="", category=None, analysis=None,
                            trial_results=None, outcome_kind=None,
                            scope_check=None, evidence_failed=False,
                            platform_complete=None,
                            incomplete=False) -> dict:
    """Map any non-PASS attempt to POSSIBLE / UNSURE /
    MORE_RESEARCH_REQUIRED with the reason Fleet 1 needs."""
    analysis = analysis if isinstance(analysis, dict) else {}
    category = category if isinstance(category, dict) else {}
    text = " ".join(str(x or "") for x in (
        reason, outcome_kind,
        (scope_check or {}).get("reason") if isinstance(scope_check, dict)
        else "")).lower()
    grounded = bool(analysis.get("grounded"))
    has_poc = bool(str(analysis.get("simulation_poc") or "").strip())
    passed = _trials_passed(trial_results)
    review_category = (category.get("fleet1_review_category")
                       or category.get("denial_category") or "")

    if outcome_kind in _RESEARCH_KINDS or any(
            m in text for m in _RESEARCH_MARKERS):
        outcome, why = MORE_RESEARCH_REQUIRED, (
            "Fleet 2 could not verify scope/source or hit an "
            "infrastructure limit; the hypothesis is not disproven "
            "and more research could change the answer")
    elif passed >= 1 or (grounded and has_poc):
        # Real evidence exists but a gate (math/fidelity/consensus/
        # bug-or-nothing/admin-signer) did not fully pass.
        outcome, why = POSSIBLE, (
            "grounded evidence / passing trials exist but a Fleet 2 "
            "gate did not fully pass; Fleet 1 decides")
    else:
        # Theory but no PoC, ungrounded analysis, repeat, or a
        # hypothesis Fleet 2 could not establish either way.
        outcome, why = UNSURE, (
            "theory without a demonstrable PoC (or evidence too weak "
            "to call); Fleet 2 is unsure, never denied")
    no_finding = is_reviewed_no_finding(analysis, outcome_kind, text)
    if no_finding and outcome == UNSURE:
        why = ("the specialist's analysis read the fetched code and "
               "reported no actionable finding in the files it reviewed; "
               "those files are recorded so later tries read others")
    from core.correction_loop import (sanitize_review_category,
                                      wording_fields)
    _w = wording_fields(outcome, evidence_failed=evidence_failed,
                        platform_complete=platform_complete,
                        incomplete=incomplete)
    # Fix36 (whole system, any program/platform/chain): a failed
    # validation is never rendered as a denial. POSSIBLE /
    # MORE_RESEARCH_REQUIRED / incomplete outcomes render
    # RETURNED_FOR_CORRECTION; UNSURE renders UNSURE (unchanged,
    # not returned). Legacy DENIED_* inputs are sanitized here.
    _category = sanitize_review_category(review_category, outcome,
                                         evidence_failed=evidence_failed,
                                         platform_complete=platform_complete,
                                         incomplete=incomplete)
    return {
        **_w,
        "candidate_status": NO_FINDING if (no_finding and outcome == UNSURE)
                            else outcome,
        "execution_gate": execution_gate_for(text, outcome_kind),
        "fleet1_verdict": "NOT_YET_REVIEWED",
        "reviewed_no_finding": bool(no_finding and outcome == UNSURE),
        "fleet2_outcome": outcome,
        "fleet2_outcome_reason": why,
        "status": STATUS_BY_OUTCOME[outcome],
        # Legacy alias carries the same sanitized value.
        "fleet1_review_category": _category,
        "denial_category": _category,
        "validity_status": category.get("validity_status",
                                        "not_disproven"),
    }


def pass_outcome() -> dict:
    from core.correction_loop import wording_fields
    _w = wording_fields(PASS, gate_passed=True)
    return {
        **_w,
        "candidate_status": PASS,
        "execution_gate": "PASSED",
        "fleet1_verdict": "NOT_YET_REVIEWED",
        "reviewed_no_finding": False,
        "fleet2_outcome": PASS,
        "fleet2_outcome_reason": (
            "all Fleet 2 gates passed; awaiting Fleet 1 approval "
            "or denial (Fleet 1 is the approval/denial side)"),
        "status": STATUS_BY_OUTCOME[PASS],
        "fleet1_review_category": "READY_FOR_REVIEW",
        "denial_category": "READY_FOR_REVIEW",
        "validity_status": "unproven_pending_fleet1_review",
    }
