"""Fix35/Fix36 (Blade Dec 27-28 2026): correction loop, whole system.

Blade: "fleet one should only be verifyig it passed and it has
everything needed for the platform if not it should send it back to
the neon console for bounty hunteers to correct and send back".
Fix36: that rule is for EVERY program/platform/chain, not one
program. Fleet 1 verifies only: passed + platform-complete ->
approve to Blade; otherwise RETURNED_FOR_CORRECTION in Neon with
the exact failed/missing items. Fleet 1 never repairs Fleet 2's
work, and failed validation is NOT an invalid vulnerability and
never a denial. Finding status, evidence validation, and approval
are three separate fields.

Eligibility (any program/platform/chain):
- POSSIBLE, MORE_RESEARCH_REQUIRED, and any incomplete /
  evidence-failed / platform-incomplete outcome
  -> RETURNED_FOR_CORRECTION.
- PASS with the gate passed and platform-complete -> ready.
- UNSURE and NO REAL POC are unchanged: not returned, not denied.
- Blade Dec 28: Fleet 1 returns ONLY missing/incomplete work.
  A package complete per platform rules/needs (see
  core.platform_completeness) does not need to be returned.

Neon returns contract (shared Fleet 1 / Fleet 2, Fix36): the
dedicated columns on bbb_bounty_master_ledger are
  return_status       NONE | RETURNED_FOR_CORRECTION |
                      FLEET2_CORRECTION_RESUBMITTED
  return_owner_agent  TEXT 'agent_id:name' (live Neon contract;
                      backfilled rows carry bare names like
                      'B2 Lender Specialist' — parse both) of the
                      submitting specialist who must pull the
                      return back and correct it
  return_reason       exact missing/incomplete items (Fleet 1)
  returned_at / resubmitted_at
Fleet 1 returns a row by setting return_status=
RETURNED_FOR_CORRECTION + return_reason + returned_at (status
RETURNED_FOR_CORRECTION is still honored for old rows). Fleet 2
pickup reads the column first and marks resubmitted in it. The
bounty hunter who submitted the files to Neon is responsible
for pulling them back: pickup routes to that same specialist
first, then the domain specialist, then any specialist.
"""
RETURNED_FOR_CORRECTION = "RETURNED_FOR_CORRECTION"
CORRECTION_RESUBMITTED = "FLEET2_CORRECTION_RESUBMITTED"
READY_FOR_REVIEW = "READY_FOR_REVIEW"
RETURN_NONE = "NONE"
# Author specialists who can own a correction rework.
AUTHOR_SPECIALIST_IDS = (3, 4, 5, 6, 7)

# Outcomes that are never returned for correction and never denied:
# a theory with no PoC is UNSURE, full stop (Blade Dec 20/27).
_NOT_RETURNED = {"UNSURE", "NO_REAL_POC", "NO_POC"}
# Legacy Fleet 1-side labels for a failed validation. Fleet 2 never
# renders these; they map onto the correction loop instead.
_LEGACY_FAILED_VALIDATION = {
    "DENIED_EVIDENCE": "POSSIBLE",
    "DENIED_SCOPE": "MORE_RESEARCH_REQUIRED",
}
_ELIGIBLE = {"POSSIBLE", "MORE_RESEARCH_REQUIRED"}

# Pickup cap rule (Fix36): at most 5 correction bounties per run,
# or one third of the run's bounty slots, whichever is smaller,
# at least 1. The remainder stay RETURNED_FOR_CORRECTION in Neon
# for the next run, so corrections can never starve new hunting.
MAX_CORRECTION_BOUNTIES_PER_RUN = 5


def normalize_outcome(outcome):
    text = str(outcome or "UNSURE").strip().upper()
    text = text.replace("-", "_").replace(" ", "_")
    while "__" in text:
        text = text.replace("__", "_")
    return text or "UNSURE"


def correction_eligible(outcome, gate_passed=False,
                        evidence_failed=False, platform_complete=None,
                        incomplete=False, complete=False):
    """True when this outcome goes back for correction, for any
    program/platform/chain. UNSURE / NO REAL POC never do; a PASS
    that passed its gate and is platform-complete is ready."""
    norm = normalize_outcome(outcome)
    if norm in _NOT_RETURNED:
        return False
    # Complete per platform rules/needs: not returnable (Blade
    # Dec 28), unless evidence/incompleteness is also flagged —
    # then it is by definition missing data.
    if (complete or platform_complete is True) \
            and not evidence_failed and not incomplete:
        return False
    if norm in _LEGACY_FAILED_VALIDATION:
        return True
    if norm in _ELIGIBLE:
        return True
    if evidence_failed or incomplete or platform_complete is False:
        return True
    if norm == "PASS":
        return not gate_passed
    return False


def wording_fields(outcome, gate_passed=False, evidence_failed=False,
                   platform_complete=None, incomplete=False,
                   complete=False):
    """Separate finding / evidence / approval fields."""
    norm = normalize_outcome(outcome)
    finding = _LEGACY_FAILED_VALIDATION.get(norm, norm)
    if norm in _NOT_RETURNED:
        # Unchanged: not returned, not denied.
        return {"finding_status": finding,
                "evidence_validation": "FAILED",
                "approval": "NOT_GRANTED",
                "fleet1_review_category": finding,
                "correction_eligible": False}
    eligible = correction_eligible(
        norm, gate_passed=gate_passed,
        evidence_failed=evidence_failed,
        platform_complete=platform_complete, incomplete=incomplete,
        complete=complete)
    if (complete or platform_complete is True) and not eligible \
            and finding in ("PASS", "POSSIBLE"):
        # All work there, answered/shown per platform: Fleet 1
        # reviews it; it does not need to be returned.
        return {"finding_status": finding,
                "evidence_validation": "PASSED",
                "approval": "PENDING_FLEET1_REVIEW",
                "fleet1_review_category": READY_FOR_REVIEW,
                "correction_eligible": False}
    if finding == "PASS" and gate_passed and not eligible:
        return {"finding_status": "PASS",
                "evidence_validation": "PASSED",
                "approval": "PENDING_FLEET1_REVIEW",
                "fleet1_review_category": READY_FOR_REVIEW,
                "correction_eligible": False}
    if eligible:
        # Platform-incomplete alone is not an evidence failure;
        # say which one it was instead of conflating them.
        evidence = ("FAILED" if (evidence_failed or not gate_passed
                                 or norm in _ELIGIBLE
                                 or norm in _LEGACY_FAILED_VALIDATION)
                    else "INCOMPLETE")
        if platform_complete is False and gate_passed \
                and not evidence_failed:
            evidence = "INCOMPLETE"
        return {"finding_status": finding,
                "evidence_validation": evidence,
                "approval": "NOT_GRANTED",
                "fleet1_review_category": RETURNED_FOR_CORRECTION,
                "correction_eligible": True}
    return {"finding_status": finding,
            "evidence_validation": "PASSED" if gate_passed else "FAILED",
            "approval": "NOT_GRANTED",
            "fleet1_review_category": finding,
            "correction_eligible": False}


def sanitize_review_category(category, outcome=None, **flags):
    """The category Fleet 2 may render for an outcome/report field.

    A failed validation is never rendered as a denial: eligible
    outcomes render RETURNED_FOR_CORRECTION, UNSURE / NO REAL POC
    render themselves, PASS+gate renders READY_FOR_REVIEW. An
    explicit-disproof DENIED_VALIDITY (Fleet 1's call, never a
    failed validation) is the only DENIED_* value passed through,
    and only when the outcome itself is not correction-eligible.
    """
    cat = normalize_outcome(category) if category else ""
    fields = wording_fields(outcome or cat or "UNSURE", **flags)
    if fields["correction_eligible"]:
        return RETURNED_FOR_CORRECTION
    if cat == "DENIED_VALIDITY" and \
            normalize_outcome(outcome) in _NOT_RETURNED:
        return cat
    if cat in _LEGACY_FAILED_VALIDATION:
        return fields["fleet1_review_category"]
    return fields["fleet1_review_category"]


def correction_notes(items, finding_status="POSSIBLE"):
    items = [str(i).strip() for i in (items or []) if str(i).strip()]
    finding = normalize_outcome(finding_status)
    return ("RETURNED_FOR_CORRECTION: Fleet 1 verified only; "
            "not passed / not platform-complete. Exact failed or "
            "missing items for Fleet 2 to correct: "
            + ("; ".join(items) if items else "unspecified")
            + f". Finding remains {finding}; failed validation is "
              "not a denial.")


def correction_cap(run_slots=None):
    """Per-run correction cap: max 5, or 1/3 of run slots,
    whichever is smaller, at least 1. Unbounded runs (run_slots
    None/<=0) still cap at 5 per pool pass."""
    try:
        slots = int(run_slots) if run_slots is not None else 0
    except (TypeError, ValueError):
        slots = 0
    if slots <= 0:
        return MAX_CORRECTION_BOUNTIES_PER_RUN
    return max(1, min(MAX_CORRECTION_BOUNTIES_PER_RUN, slots // 3))


def plan_correction_pickup(rows, run_slots=None, cap=None):
    """Plan one run's correction pickup from ALL returned rows.

    `rows` arrive oldest first (the Neon query orders that way);
    that order is preserved. Rows for the same bounty_id are
    deduped into one correction bounty keeping every review_id
    and every note (history preserved, nothing overwritten).
    At most `correction_cap(run_slots)` bounties are selected;
    the rest stay queued for the next run.
    """
    groups = []
    by_bounty = {}
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        bounty_id = row.get("bounty_id") or row.get("review_id")
        group = by_bounty.get(bounty_id)
        if group is None:
            group = dict(row)
            group["bounty_id"] = bounty_id
            group["review_ids"] = []
            group["correction_history"] = []
            group["_notes"] = []
            by_bounty[bounty_id] = group
            groups.append(group)
        review_id = row.get("review_id")
        if review_id and review_id not in group["review_ids"]:
            group["review_ids"].append(review_id)
        note = str(row.get("correction_notes")
                   or row.get("fleet1_review_notes") or "").strip()
        group["correction_history"].append(
            {"review_id": review_id, "correction_notes": note,
             "created_at": row.get("created_at")})
        if note and note not in group["_notes"]:
            group["_notes"].append(note)
        # Ownership: the submitting specialist pulls their own
        # return back. First recorded owner wins (oldest row);
        # TEXT column values ('agent_id:name' / bare names) are
        # normalized to the int id, raw text kept alongside.
        if not isinstance(group.get("return_owner_agent"), int):
            payload = row.get("payload") if isinstance(
                row.get("payload"), dict) else {}
            group["return_owner_agent_text"] = (
                row.get("return_owner_agent")
                or payload.get("return_owner_agent"))
            group["return_owner_agent"] = (
                parse_return_owner(row.get("return_owner_agent"))
                or _agent_id(row.get("submitting_agent_id"))
                or parse_return_owner(payload.get("return_owner_agent"))
                or _agent_id(payload.get("return_owner_agent_id"))
                or _agent_id(payload.get("submitting_agent_id"))
                or _agent_id(payload.get("poc_author_agent_id")))
            group["submitting_agent_id"] = (
                row.get("submitting_agent_id")
                or payload.get("submitting_agent_id")
                or group["return_owner_agent"])
        if not group.get("return_reason"):
            group["return_reason"] = row.get("return_reason") or ""
        # Finding status of the returned row, when recorded, so
        # the rework prompt does not assume POSSIBLE for every
        # program. First recorded value wins (oldest row).
        if not group.get("finding_status"):
            payload = row.get("payload") if isinstance(
                row.get("payload"), dict) else {}
            group["finding_status"] = (
                row.get("finding_status")
                or payload.get("finding_status")
                or payload.get("fleet2_outcome") or "")
    for group in groups:
        group["correction_notes"] = "\n---\n".join(group.pop("_notes"))
        group["review_id"] = (group["review_ids"][0]
                              if group["review_ids"] else None)
    limit = correction_cap(run_slots) if cap is None else max(0, int(cap))
    return {"selected": groups[:limit], "queued": groups[limit:],
            "cap": limit, "total_rows": sum(
                len(g["correction_history"]) for g in groups),
            "total_bounties": len(groups)}


def _agent_id(value):
    try:
        agent_id = int(value)
    except (TypeError, ValueError):
        return None
    return agent_id if 1 <= agent_id <= 11 else None


# Live Neon contract (Dec 28): return_owner_agent is TEXT.
# Fleet 2 writes 'agent_id:name' consistently; readers parse
# int ids, 'agent_id:name', bare ids, and backfilled bare names.
_AGENT_NAME_TO_ID = {
    "scanner": 1, "accountant": 2, "bridge": 3, "lender": 4,
    "gas": 5, "solana": 6, "minter": 7, "watchdog": 8,
    "broadcaster": 9, "boss": 10, "closer": 11,
}
_AGENT_ID_TO_NAME = {
    1: "B2 Scanner", 2: "B2 Accountant", 3: "B2 Bridge Specialist",
    4: "B2 Lender Specialist", 5: "B2 Gas Requester",
    6: "B2 Solana Ghost", 7: "B2 Minter Specialist",
    8: "B2 Watchdog", 9: "B2 Broadcaster", 10: "B2 Boss",
    11: "B2 Closer",
}


def format_return_owner(agent_id, agent_name=""):
    """TEXT value for the return_owner_agent column."""
    aid = _agent_id(agent_id)
    if aid is None:
        return None
    name = str(agent_name or "").strip() or _AGENT_ID_TO_NAME[aid]
    return f"{aid}:{name}"


def parse_return_owner(value):
    """Agent id from int, '4', '4:B2 Lender Specialist', or a
    backfilled bare name 'B2 Lender Specialist'; else None."""
    aid = _agent_id(value)
    if aid is not None:
        return aid
    text = str(value or "").strip()
    if not text:
        return None
    head = text.split(":", 1)[0].strip()
    aid = _agent_id(head)
    if aid is not None:
        return aid
    low = text.lower()
    for name, agent_id in _AGENT_NAME_TO_ID.items():
        if name in low:
            return agent_id
    return None


def route_correction_owner(group, bounty=None):
    """Who pulls this return back (Blade Dec 28): the submitting
    specialist first, then the domain specialist, then any.
    Returns (agent_id_or_None, routing, owner_agent_id)."""
    group = group if isinstance(group, dict) else {}
    payload = group.get("payload") if isinstance(
        group.get("payload"), dict) else {}
    owner = (parse_return_owner(group.get("return_owner_agent"))
             or _agent_id(group.get("submitting_agent_id"))
             or parse_return_owner(payload.get("return_owner_agent"))
             or _agent_id(payload.get("return_owner_agent_id"))
             or _agent_id(payload.get("submitting_agent_id"))
             or _agent_id(payload.get("poc_author_agent_id")))
    if owner in AUTHOR_SPECIALIST_IDS:
        return owner, "submitting_specialist", owner
    # Domain fallback: capability match on the bounty/group.
    probe = dict(bounty or {})
    for key in ("bounty_id", "bounty_title", "bounty_platform",
                "platform_url", "repo_url"):
        probe.setdefault(key, group.get(key))
    if probe.get("specialist_match"):
        domain = _agent_id(
            (probe.get("specialist_match") or {}).get("agent_id"))
    else:
        try:
            from core.doability import match_specialist
            domain = _agent_id(match_specialist(probe).get("agent_id"))
        except Exception:
            domain = None
    if domain in AUTHOR_SPECIALIST_IDS:
        return domain, ("domain_specialist" if owner is None else
                        "domain_specialist_owner_not_author"), owner
    return None, "any_specialist", owner
