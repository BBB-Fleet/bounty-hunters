"""Fix35 (Blade Dec 27 2026): correction loop.

Blade: "fleet one should only be verifyig it passed and it has
everything needed for the platform if not it should send it back to
the neon console for bounty hunteers to correct and send back".

Fleet 1 verifies only: passed + platform-complete -> approve to
Blade; otherwise RETURNED_FOR_CORRECTION in Neon with the exact
failed/missing items. Fleet 1 never repairs Fleet 2's work, and
failed validation is NOT an invalid vulnerability: a POSSIBLE
returned for correction is never DENIED_EVIDENCE. Finding status,
evidence validation, and approval are three separate fields.
"""
RETURNED_FOR_CORRECTION = "RETURNED_FOR_CORRECTION"
CORRECTION_RESUBMITTED = "FLEET2_CORRECTION_RESUBMITTED"

def wording_fields(outcome, gate_passed=False):
    """Separate finding / evidence / approval fields."""
    outcome = str(outcome or "UNSURE").upper()
    if outcome == "PASS" and gate_passed:
        return {"finding_status": "PASS",
                "evidence_validation": "PASSED",
                "approval": "PENDING_FLEET1_REVIEW",
                "fleet1_review_category": "READY_FOR_REVIEW"}
    if outcome == "POSSIBLE":
        return {"finding_status": "POSSIBLE",
                "evidence_validation": "FAILED",
                "approval": "NOT_GRANTED",
                "fleet1_review_category": RETURNED_FOR_CORRECTION}
    return {"finding_status": outcome,
            "evidence_validation": "FAILED" if not gate_passed else "PASSED",
            "approval": "NOT_GRANTED",
            "fleet1_review_category": RETURNED_FOR_CORRECTION
            if outcome == "MORE_RESEARCH_REQUIRED" else outcome}

def correction_notes(items):
    items = [str(i).strip() for i in (items or []) if str(i).strip()]
    return ("RETURNED_FOR_CORRECTION: Fleet 1 verified only; "
            "not passed / not platform-complete. Exact failed or "
            "missing items for Fleet 2 to correct: "
            + ("; ".join(items) if items else "unspecified")
            + ". Finding remains POSSIBLE; failed validation is "
              "not a denial.")
