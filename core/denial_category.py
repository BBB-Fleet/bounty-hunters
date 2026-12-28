"""Fix24 review categories, Fix25 framing (Blade Dec 20 2026).

Fleet 2 NEVER denies — its outcomes are PASS / POSSIBLE / UNSURE /
MORE_RESEARCH_REQUIRED (core/fleet2_outcome.py). These categories
travel as `fleet1_review_category`: a suggestion for Fleet 1, which
IS the approval/denial side. `denial_category` is kept as a legacy
alias with the same value. An attempt that did not pass is not
automatically a disproven vulnerability; Fleet 1 / Blade need to
know WHICH kind of non-pass it was:

- RETURNED_FOR_CORRECTION (Fix36, whole system): target
  scope/chain could not be verified, or PoC/evidence is
  insufficient/incomplete (ungrounded, no trials, fidelity fail,
  cap kill, admin-only hypothesis with no unauthorized-actor
  evidence), or the package is not platform-complete. A failed
  validation is never a denial and the hypothesis is NOT
  disproven; Fleet 2 corrects and resubmits. The legacy
  DENIED_SCOPE / DENIED_EVIDENCE labels are never emitted by
  Fleet 2 outcome/report fields.
- DENIED_VALIDITY: the alleged vulnerability was actually tested
  and disproven (explicit disproof markers only — never inferred
  from a scope/evidence failure).
- READY_FOR_REVIEW: scope + evidence gates passed (pending rows).

Admin-signer rule: an authorized admin/owner changing a config
(e.g. Raydium update_amm_config param=4 behind crate::admin::ID)
is not by itself a vulnerability. Such a hypothesis needs
evidence an UNAUTHORIZED actor can trigger it. Without that it is
RETURNED_FOR_CORRECTION with validity_status=not_disproven —
not a finding, and not recorded as technically disproven either.
(An UNSURE / NO REAL POC outcome itself stays UNSURE in the
outcome fields; see core/correction_loop.sanitize_review_category.)
"""
import re

from core.correction_loop import RETURNED_FOR_CORRECTION

# Legacy labels, kept only so old rows/inputs can be recognized
# and sanitized (core.correction_loop). Fleet 2 never emits them.
DENIED_SCOPE = "DENIED_SCOPE"
DENIED_EVIDENCE = "DENIED_EVIDENCE"
DENIED_VALIDITY = "DENIED_VALIDITY"
READY_FOR_REVIEW = "READY_FOR_REVIEW"

_SCOPE_MARKERS = (
    "scope violation", "no published in-scope", "not in-scope",
    "not in scope", "out of scope", "out-of-scope",
    "chain unknown", "could not resolve the chain",
    "wrong-chain", "guideline check failed", "closer refused",
    "scope is unproven", "no in-scope address",
)
_VALIDITY_MARKERS = (
    "disproven", "tested and disproven", "hypothesis is false",
    "hypothesis false", "no vulnerability exists",
    "not a vulnerability:", "validity: disproven",
    "exploit proven impossible", "proven not exploitable",
)
_ADMIN_REQUIRED = (
    r"admin(?:istrator)?\s+(?:signer|key|authority)",
    r"crate::admin", r"only_?owner", r"only_?admin",
    r"owner[- ]only", r"admin[- ]only",
    r"signed by the (?:holder of|admin|owner)",
    r"requires? (?:the )?(?:admin|owner|governance)",
    r"signer constrained to", r"hardcoded .*admin",
)
_UNAUTHORIZED_EVIDENCE = (
    r"unauthorized (?:actor|caller|signer|user) (?:can|could|is able)",
    r"bypass(?:es|ed|ing)? (?:the )?(?:admin|owner|signer|access)",
    r"missing signer check", r"no signer check",
    r"anyone can (?:call|trigger|invoke|set|change)",
    r"permissionless(?:ly)? (?:call|trigger|invoke)",
    r"without (?:the )?(?:admin|owner) (?:key|signature|signer)",
    r"non-admin (?:can|could)", r"attacker can call .*without",
)


def admin_signer_assessment(analysis) -> dict:
    """Does the hypothesis rest on an authorized admin action?"""
    a = analysis if isinstance(analysis, dict) else {}
    text = " ".join(str(a.get(k) or "") for k in
                    ("hypothesis", "poc_plan", "impact")).lower()
    requires_admin = any(re.search(p, text) for p in _ADMIN_REQUIRED)
    unauthorized = any(re.search(p, text)
                       for p in _UNAUTHORIZED_EVIDENCE)
    if requires_admin and not unauthorized:
        return {
            "requires_authorized_admin": True,
            "unauthorized_evidence": False,
            "validity_status": "not_disproven",
            "note": ("hypothesis requires an authorized admin/owner "
                     "signer and shows no evidence an unauthorized "
                     "actor can trigger it; an authorized admin "
                     "change is not by itself a vulnerability — "
                     "insufficient evidence, not disproven"),
        }
    return {
        "requires_authorized_admin": bool(requires_admin),
        "unauthorized_evidence": bool(unauthorized),
        "validity_status": "unproven",
        "note": "",
    }


def classify_denial(reason="", root_cause=None, analysis=None,
                    scope_check=None) -> dict:
    """Fleet 1 review category for a non-PASS attempt. Scope beats evidence beats
    validity-by-explicit-marker; default is evidence (a failure to
    prove is never silently recorded as a disproof)."""
    parts = [str(reason or "")]
    parts += [str(s) for s in (root_cause or [])]
    if isinstance(scope_check, dict):
        parts.append(str(scope_check.get("reason") or ""))
        parts.append(str(scope_check.get("guideline_check") or ""))
    text = " ".join(parts).lower()
    admin = admin_signer_assessment(analysis)
    if any(m in text for m in _SCOPE_MARKERS):
        category, why = RETURNED_FOR_CORRECTION, (
            "target scope/chain could not be verified; the "
            "hypothesis was not tested and is not disproven")
    elif any(m in text for m in _VALIDITY_MARKERS):
        category, why = DENIED_VALIDITY, (
            "the alleged vulnerability was tested and disproven")
    else:
        category, why = RETURNED_FOR_CORRECTION, (
            "PoC/evidence insufficient or incomplete to establish "
            "a finding; returned for correction, the hypothesis "
            "is not disproven and this is not a denial")
    if admin["requires_authorized_admin"] \
            and not admin["unauthorized_evidence"] \
            and category == DENIED_VALIDITY:
        # Admin-only is insufficient evidence, never a disproof.
        category, why = RETURNED_FOR_CORRECTION, admin["note"]
    validity = ("disproven" if category == DENIED_VALIDITY
                else "not_disproven")
    return {
        "fleet1_review_category": category,
        "denial_category": category,
        "review_category": category,
        "outcome_category": category,
        "validity_status": validity,
        "category_reason": why,
        "admin_signer": admin,
    }


def ready_for_review() -> dict:
    return {
        "fleet1_review_category": READY_FOR_REVIEW,
        "denial_category": READY_FOR_REVIEW,
        "review_category": READY_FOR_REVIEW,
        "outcome_category": READY_FOR_REVIEW,
        "validity_status": "unproven_pending_fleet1_review",
        "category_reason": ("scope and evidence gates passed; "
                            "awaiting Fleet 1 / Blade review"),
        "admin_signer": admin_signer_assessment(None),
    }
