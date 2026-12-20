"""Fix24 denial categories (Raydium, Dec 20 2026, Blade).

A denied attempt is not automatically a disproven vulnerability.
Fleet 1 / Blade need to know WHICH kind of failure it was:

- DENIED_SCOPE: target scope/chain could not be verified
  (no published in-scope address/program, chain unknown,
  Watchdog/Closer scope refusal). Hypothesis NOT disproven.
- DENIED_EVIDENCE: PoC/evidence insufficient (ungrounded, no
  trials, fidelity fail, cap kill, admin-only hypothesis with no
  unauthorized-actor evidence). Hypothesis NOT disproven.
- DENIED_VALIDITY: the alleged vulnerability was actually tested
  and disproven (explicit disproof markers only — never inferred
  from a scope/evidence failure).
- READY_FOR_REVIEW: scope + evidence gates passed (pending rows).

Admin-signer rule: an authorized admin/owner changing a config
(e.g. Raydium update_amm_config param=4 behind crate::admin::ID)
is not by itself a vulnerability. Such a hypothesis needs
evidence an UNAUTHORIZED actor can trigger it. Without that it is
DENIED_EVIDENCE with validity_status=not_disproven — not a
finding, and not recorded as technically disproven either.
"""
import re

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
    """Category for a denied attempt. Scope beats evidence beats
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
        category, why = DENIED_SCOPE, (
            "target scope/chain could not be verified; the "
            "hypothesis was not tested and is not disproven")
    elif any(m in text for m in _VALIDITY_MARKERS):
        category, why = DENIED_VALIDITY, (
            "the alleged vulnerability was tested and disproven")
    else:
        category, why = DENIED_EVIDENCE, (
            "PoC/evidence insufficient to establish a finding; "
            "the hypothesis is not disproven")
    if admin["requires_authorized_admin"] \
            and not admin["unauthorized_evidence"] \
            and category == DENIED_VALIDITY:
        # Admin-only is insufficient evidence, never a disproof.
        category, why = DENIED_EVIDENCE, admin["note"]
    validity = ("disproven" if category == DENIED_VALIDITY
                else "not_disproven")
    return {
        "denial_category": category,
        "review_category": category,
        "outcome_category": category,
        "validity_status": validity,
        "category_reason": why,
        "admin_signer": admin,
    }


def ready_for_review() -> dict:
    return {
        "denial_category": READY_FOR_REVIEW,
        "review_category": READY_FOR_REVIEW,
        "outcome_category": READY_FOR_REVIEW,
        "validity_status": "unproven_pending_fleet1_review",
        "category_reason": ("scope and evidence gates passed; "
                            "awaiting Fleet 1 / Blade review"),
        "admin_signer": admin_signer_assessment(None),
    }
