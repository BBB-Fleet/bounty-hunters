"""
BBB Fleet 2: Bounty Hunters — Agent 11: Closer (Scanner helper, 3rd verifier, Neon submitter)
=====================================================================================
Fix32 (Blade Dec 26 2026): Closer + Watchdog verify completion
of the submittable bounty info and make sure it all gets to the
Neon console for Fleet 1. The Closer submits the final result
to Neon after the Fleet 2 decision, never to a platform. Fleet 2 never denies (PASS / POSSIBLE / UNSURE /
MORE_RESEARCH_REQUIRED); Fleet 1 approves/denies. There is no
Agent 12 and no Agent 99.
Validates scope and state machine sequence:
DISCOVERED -> TRIAGED -> SANDBOX_VALIDATED -> TRIPLE_RUN_VERIFIED -> FORMATTED -> READY_FOR_REVIEW -> PENDING_FLEET1_REVIEW

Fail-closed (fix #5): the Closer previously ALWAYS errored — the runner
never passed it a top-level `verified_hash`, so every package hit
"Missing verified consensus hash" — and the runner staged it anyway
via a default status. Now the runner passes the hash explicitly, the
Closer checks it (top-level, either key name, or nested under `boss`),
validates the state transition and the target scope, and the runner
only stages when the Closer approves.

Guideline check (fix #7, hardened fix #11 A-M8, Fix20 audit item 4):
scope must be proven on a real basis, and the basis is recorded:
  1. contract_address on the program's published in-scope list, or
  2. Solana program_id on the published program-id list / in scope
     text (exact, case-sensitive), or
  3. repo scope: the audited repo is named in the program's own
     scope/asset text, or came from the program's own listing/detail
     (repo_source provenance) AND its source was tree-verified/fetched.
A published address list still vetoes: a target address NOT on it
denies even if the repo basis passes. No basis at all = UNAVAILABLE =
MORE_RESEARCH_REQUIRED (never staged PENDING on an unchecked
guideline; Fleet 2 never denies). Fix20 also:
missing state denies (no READY_FOR_REVIEW default), the runner's real
state_history chain is validated, Boss APPROVED 3/3 + Broadcaster
submission_ready + non-empty PoC + real bounty_id + known finding
severity are all required — format alone never stages.
"""

import asyncio
import json
import re
from datetime import datetime, timezone
from core.bounty_shared_config import MASTER_BUG_BOUNTY_SOURCES

try:
    # The handoff gate's placeholder blocklist (fix #11 A-L13): the
    # Closer is the final gatekeeper, so it enforces the same list.
    from core.bounty_comms import _FAKE_HASHES
except Exception:  # pragma: no cover - fallback if the import moves
    _FAKE_HASHES = {
        "",
        "none",
        "no-hash",
        "unknown",
        "unknown-bounty",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    }

AGENT_ID = 11
AGENT_NAME = "B2 Closer"

VALID_STATE_TRANSITIONS = {
    "DISCOVERED": ["TRIAGED"],
    "TRIAGED": ["SANDBOX_VALIDATED"],
    "SANDBOX_VALIDATED": ["TRIPLE_RUN_VERIFIED"],
    "TRIPLE_RUN_VERIFIED": ["FORMATTED"],
    "FORMATTED": ["READY_FOR_REVIEW"],
    "READY_FOR_REVIEW": ["PENDING_FLEET1_REVIEW"],
    "PENDING_FLEET1_REVIEW": ["FLEET1_APPROVED", "FLEET1_REJECTED"]
}

def validate_state_transition(current_state: str, new_state: str) -> bool:
    """Ensures state transitions follow pipeline rules without skipping phases."""
    allowed_next = VALID_STATE_TRANSITIONS.get(current_state, [])
    return new_state in allowed_next

def _extract_verified_hash(payload: dict):
    """The Boss's verified consensus hash, wherever the runner put it.

    Canonical key is `verified_consensus_hash`; `verified_hash` is the
    alias the Boss also returns. The runner passes it top-level, but
    accept the nested `boss` dict too so a direct call still works.

    Fix #11 (A-L13): any truthy string no longer passes. The value
    must be exactly 64 hex chars and must not be a known placeholder
    (including the SHA-256 of the empty string); anything else returns
    None and the caller denies with "Missing verified consensus hash".
    """
    candidates = []
    for key in ("verified_consensus_hash", "verified_hash"):
        if payload.get(key):
            candidates.append(payload[key])
    boss = payload.get("boss") or {}
    if isinstance(boss, dict):
        for key in ("verified_consensus_hash", "verified_hash"):
            if boss.get(key):
                candidates.append(boss[key])
    for value in candidates:
        if not isinstance(value, str):
            continue
        v = value.strip().lower()
        if v in _FAKE_HASHES:
            continue
        if re.fullmatch(r"[0-9a-f]{64}", v):
            return value
    return None

def validate_target_scope(payload: dict) -> dict:
    """Scope/severity gate — finding-level severity only (fix #10).

    The severity checked here is the FINDING's severity, assessed from
    grounded evidence + trial results (the runner sets
    `finding_severity` before calling the Closer). Program-tier keys
    (`raw_severity`, `program_severity`) are NEVER a finding severity
    and are ignored: the old gate was vacuous because the scanner
    guaranteed MEDIUM+ for any program with max >= $1,000 (F2-M8).

    Fix20: UNKNOWN denies. A package that passed Boss 3/3 + math +
    grounded analysis has an assessed severity (simulation caps at
    MEDIUM); UNKNOWN here means that chain never established one, and
    staging it would hand Blade a report with no severity to submit.
    """
    bounty = payload.get("bounty", {})
    finding_severity = (
        bounty.get("finding_severity") or bounty.get("severity") or ""
    ).upper()
    platform_url = bounty.get("platform_url", "")
    repo_url = bounty.get("repo_url", "")

    if finding_severity in ("MEDIUM", "HIGH", "CRITICAL"):
        severity_valid = True
        severity_check = f"finding severity {finding_severity}"
    elif finding_severity in ("UNKNOWN", ""):
        severity_valid = False
        severity_check = (
            "UNKNOWN — no finding-level severity established; "
            "not stageable as a submittable report"
        )
    else:
        severity_valid = False
        severity_check = f"finding severity {finding_severity} below MEDIUM"
    has_valid_platform = bool(platform_url and platform_url.startswith("https://"))
    has_valid_repo = bool(repo_url and repo_url.startswith("https://github.com/"))

    is_approved = severity_valid and has_valid_platform and has_valid_repo

    return {
        "is_approved": is_approved,
        "target_state": ("PENDING_FLEET1_REVIEW" if is_approved
                         else "FLEET2_MORE_RESEARCH_REQUIRED"),
        "fleet2_outcome": "PASS" if is_approved else "MORE_RESEARCH_REQUIRED",
        "reason": "Passed validation gate" if is_approved else "Failed scope/severity checks",
        "severity_check": severity_check,
        "finding_severity": finding_severity or "UNKNOWN",
    }

_PROGRAM_REPO_SOURCES = {
    "immunefi_githubUrl", "immunefi_asset", "detail_page",
    "program_scope_after_docs_only", "github_org_match",
    "code4rena_detail", "sherlock_detail", "listing",
}


def check_program_guidelines(payload: dict) -> dict:
    """Fix20 multi-basis scope proof (see module docstring).

    Returns guideline_check PASSED (with scope_basis) / FAILED /
    UNAVAILABLE. UNAVAILABLE still denies in run() — what changed is
    that Solana program_id and program-named, tree-verified repo
    targets are now stageable on real evidence instead of being
    unstageable classes rejected after all LLM/trial spend."""
    target = payload.get("target") or {}
    if not isinstance(target, dict):
        target = {}
    bounty = payload.get("bounty") or {}
    if not isinstance(bounty, dict):
        bounty = {}
    # Fix26: a GitHub-issue bounty that does not cover the audited
    # repo is not scope proof, whatever other basis exists.
    _issue = bounty.get("bounty_issue") or target.get("bounty_issue")
    if isinstance(_issue, dict) and _issue.get("verified") is False:
        return {"guideline_check": "UNAVAILABLE", "in_scope": False,
                "scope_basis": "bounty_issue_unverified",
                "reason": ("Scope unverified: " + str(_issue.get("reason") or
                           "the program's bounty issue does not cover the audited repo")
                           + " - manual guideline check required by Blade / Fleet 1.")}
    contract_address = str(target.get("contract_address") or "").lower()
    in_scope = [str(a).lower() for a in (target.get("in_scope_addresses") or [])]
    # Published address list vetoes an off-list target address.
    if in_scope and contract_address and contract_address not in in_scope:
        return {"guideline_check": "FAILED", "in_scope": False,
                "scope_basis": "contract_address",
                "reason": "Target contract address is NOT on the program's published in-scope asset list."}
    if in_scope and contract_address:
        return {"guideline_check": "PASSED", "in_scope": True,
                "scope_basis": "contract_address",
                "reason": "Target contract address is on the program's published in-scope asset list."}
    # Solana: exact program_id against published ids / scope text.
    program_ids = [str(p) for p in (target.get("program_ids") or []) if p]
    program_id = str(target.get("program_id") or "")
    scope_text = " ".join(str(s) for s in
                          list(target.get("scope") or [])
                          + list(bounty.get("scope") or [])
                          + list(target.get("asset_names") or [])
                          + list(bounty.get("asset_names") or []))
    if program_id and (program_id in program_ids or program_id in scope_text):
        return {"guideline_check": "PASSED", "in_scope": True,
                "scope_basis": "solana_program_id",
                "reason": "Solana program_id is published in the program's scope."}
    # Repo scope: named in program scope text, or program-listing
    # provenance + verified/fetched source.
    repo_url = str(target.get("repo_url") or bounty.get("repo_url") or "")
    repo_norm = repo_url.rstrip("/").lower()
    owner_repo = repo_norm.split("github.com/", 1)[-1] if "github.com/" in repo_norm else ""
    if repo_norm and owner_repo and owner_repo in scope_text.lower():
        return {"guideline_check": "PASSED", "in_scope": True,
                "scope_basis": "repo_in_program_scope",
                "reason": f"Audited repo {repo_url} is named in the program's published scope."}
    repo_source = str(target.get("repo_source") or bounty.get("repo_source") or "")
    source_verified = bool(
        target.get("source_verified") or target.get("source_files")
        or bounty.get("repo_source_verified"))
    if repo_norm and repo_source in _PROGRAM_REPO_SOURCES and source_verified:
        return {"guideline_check": "PASSED", "in_scope": True,
                "scope_basis": "repo_program_listing_verified_source",
                "reason": (f"Audited repo {repo_url} came from the program's own "
                           f"listing/detail ({repo_source}) and its source was "
                           f"tree-verified/fetched; no published address list "
                           f"contradicts it.")}
    if in_scope and not contract_address:
        return {"guideline_check": "FAILED", "in_scope": False,
                "scope_basis": "contract_address",
                "reason": "Program publishes an in-scope asset list but no target address/program/repo basis proves this finding is on it."}
    return {"guideline_check": "UNAVAILABLE", "in_scope": None,
            "scope_basis": "",
            "reason": "No scope basis proven (no in-scope address, Solana program_id, or program-named verified repo); manual guideline check required by Blade / Fleet 1."}

def scope_verification_hint(bounty: dict) -> dict:
    """Fix25: Closer helps the Scanner during discovery — a cheap,
    deterministic scope-verification hint per listing (published
    scope present? repo named? program URL real?). A hint only:
    the binding scope proof still happens at the final gate."""
    bounty = bounty if isinstance(bounty, dict) else {}
    scope = bounty.get("scope") or []
    assets = bounty.get("asset_names") or []
    hints = []
    if scope or assets:
        hints.append("published scope/assets present")
    else:
        hints.append("no published scope in listing — scope "
                     "unverifiable until program page is checked")
    if str(bounty.get("repo_url") or "").startswith("https://github.com/"):
        hints.append("repo named in listing")
    if str(bounty.get("platform_url") or "").startswith("https://"):
        hints.append("program URL present")
    verifiable = bool((scope or assets)
                      and str(bounty.get("platform_url") or "")
                      .startswith("https://"))
    return {"scope_hint_verifiable": verifiable,
            "scope_hints": hints,
            "checked_by_agent_id": AGENT_ID,
            "checked_by": AGENT_NAME}


def verify_completion(**kwargs) -> dict:
    """Closer + Watchdog completion check (see role_pipeline)."""
    from core.role_pipeline import closer_watchdog_completion
    return closer_watchdog_completion(**kwargs)


async def run(comms, context: dict = None) -> dict:
    """Closer: completion + scope/state gate, Neon submitter."""
    payload = context or {}

    if payload.get("phase") == "discovery":
        target = payload.get("target", {})
        return validate_target_scope(target)

    # Fix20: missing state denies — no READY_FOR_REVIEW default, no
    # UNKNOWN-BOUNTY default. The runner records state_history at
    # each real milestone; the whole chain is validated below.
    current_state = payload.get("state")
    bounty = payload.get("bounty", {}) or {}
    if not isinstance(bounty, dict):
        bounty = {}
    bounty_id = bounty.get("bounty_id") or payload.get("bounty_id")
    if not bounty_id or str(bounty_id).upper() in ("UNKNOWN-BOUNTY", "UNKNOWN"):
        return {"error": "Closer requires a real bounty_id", "scope_valid": False}
    if not current_state:
        return {"error": "Closer requires the real pipeline state; none supplied",
                "scope_valid": False}
    history = payload.get("state_history")
    if not isinstance(history, list) or not history or history[-1] != current_state:
        return {"error": "Closer requires a state_history ending at the current state",
                "scope_valid": False}
    for prev, nxt in zip(history, history[1:]):
        if not validate_state_transition(str(prev), str(nxt)):
            return {"error": f"Illegal state history {prev} -> {nxt}",
                    "scope_valid": False}
    # Boss truth, not hash format: APPROVED + 3/3 required.
    boss = payload.get("boss") or {}
    if not isinstance(boss, dict) or boss.get("verdict") != "APPROVED" \
            or boss.get("trials_passed") != 3 \
            or boss.get("consensus_trials") != 3:
        return {"error": "Closer requires Boss APPROVED with 3/3 trials",
                "scope_valid": False}
    broadcaster = payload.get("broadcaster") or {}
    if not isinstance(broadcaster, dict) \
            or broadcaster.get("submission_ready") is not True \
            or not str(broadcaster.get("formatted_submission") or "").strip():
        return {"error": "Closer requires a submission_ready formatted package",
                "scope_valid": False}
    poc_code = payload.get("poc_code") or payload.get("poc") or ""
    if not str(poc_code).strip():
        return {"error": "Closer requires the executed PoC code",
                "scope_valid": False}

    print(f"[{AGENT_NAME}] Phase 8: FINAL GATEKEEPER REVIEW for {bounty_id}")
    print(f"[{AGENT_NAME}] Current State: {current_state}")

    # Gap 6 (bug-or-nothing): the runner's gate result travels in the
    # payload; a non-empty missing list refuses here too, so a package
    # with no named bug / impact / asserting PoC can never stage even
    # if it reaches the Closer by another path.
    bug_missing = payload.get("bug_or_nothing_missing")
    if bug_missing:
        missing_text = "; ".join(str(m) for m in bug_missing) \
            if isinstance(bug_missing, (list, tuple)) else str(bug_missing)
        print(f"[{AGENT_NAME}] ❌ FATAL: Bug-or-nothing gate failed — missing: {missing_text}")
        return {"error": f"Bug-or-nothing gate failed — missing: {missing_text}",
                "scope_valid": False,
                "bug_or_nothing_missing": list(bug_missing)
                if isinstance(bug_missing, (list, tuple)) else bug_missing}

    verified_hash = _extract_verified_hash(payload)
    if not verified_hash:
        print(f"[{AGENT_NAME}] ❌ FATAL: Missing Boss 3-Trial Verified Hash. Rejecting package.")
        return {"error": "Missing verified consensus hash", "scope_valid": False}

    if not validate_state_transition(current_state, "PENDING_FLEET1_REVIEW"):
        print(f"[{AGENT_NAME}] ❌ FATAL: Illegal state transition {current_state} -> PENDING_FLEET1_REVIEW.")
        return {"error": f"Illegal state transition {current_state} -> PENDING_FLEET1_REVIEW", "scope_valid": False}

    # Target must be real: a contract address, a Solana program ID, or
    # actually fetched source. No target data = MORE_RESEARCH_REQUIRED.
    # Fix #11 (A-M8): a bare repo URL is NOT a target — the old code
    # counted any repo URL string as having a target, unchecked against
    # the program.
    target = payload.get("target") or {}
    if not isinstance(target, dict):
        target = {}
    has_target = bool(
        target.get("contract_address")
        or target.get("program_id")
        or target.get("source_files")
    )
    if not has_target:
        print(f"[{AGENT_NAME}] ❌ FATAL: No resolvable target data. Rejecting package.")
        return {"error": "No resolvable target data", "scope_valid": False}

    guideline = check_program_guidelines(payload)
    # Fix #11 (A-M8): UNAVAILABLE denies — it never stages PENDING.
    # The common case (most programs publish no machine-readable asset
    # list) used to be approved with the manual check as a note inside
    # the payload. A package whose scope was never checked against the
    # program's own list stages MORE_RESEARCH_REQUIRED here; Blade /
    # Fleet 1 review it, but nothing stages PENDING on an unchecked
    # guideline.
    if guideline["guideline_check"] in ("FAILED", "UNAVAILABLE"):
        print(f"[{AGENT_NAME}] ❌ FATAL: Program guideline check {guideline['guideline_check']}: {guideline['reason']}")
        return {"error": guideline["reason"], "scope_valid": False, "guideline_check": guideline}

    # Finding-level severity/scope gate (fix #10): validate_target_scope
    # now checks the FINDING's severity, never the program's tier. A
    # finding-level severity below MEDIUM denies; UNKNOWN (no severity
    # established) is flagged for Fleet 1 but does not deny on its own.
    scope = validate_target_scope(payload)
    if not scope["is_approved"]:
        print(f"[{AGENT_NAME}] ❌ FATAL: Scope/severity gate failed: {scope['reason']} ({scope['severity_check']}).")
        return {"error": scope["reason"], "scope_valid": False,
                "guideline_check": guideline, "severity_check": scope["severity_check"],
                "finding_severity": scope["finding_severity"]}
    print(f"[{AGENT_NAME}] Scope/severity gate: {scope['severity_check']}.")

    payload["state"] = "PENDING_FLEET1_REVIEW"
    print(f"[{AGENT_NAME}] State transition to PENDING_FLEET1_REVIEW approved.")
    print(f"[{AGENT_NAME}] Guideline check: {guideline['guideline_check']} — {guideline['reason']}")

    result = {
        "agent": AGENT_NAME,
        "phase": "final_gatekeeper",
        "bounty_id": bounty_id,
        "final_state": payload["state"],
        "new_state": payload["state"],
        "status": payload["state"],
        "scope_valid": True,
        "guideline_check": guideline,
        # Finding-level severity (fix #10): what the report may claim.
        # UNKNOWN means no finding-level severity was established.
        "finding_severity": scope["finding_severity"],
        "severity_check": scope["severity_check"],
        "verified_hash": verified_hash,
        "verified_consensus_hash": verified_hash,
        "state_history": list(history) + ["PENDING_FLEET1_REVIEW"],
        "timestamp": datetime.now(timezone.utc).isoformat()
    }

    if comms:
        await comms.save_pipeline_log("phase_8_final", f"Closer stamped {bounty_id} as PENDING_FLEET1_REVIEW")

    return result


async def main():
    from core.bounty_comms import BountyComms
    comms = BountyComms(AGENT_ID, AGENT_NAME)
    await comms.startup()

    valid_payload = {
        # TEST ONLY demo payload (fix #11 A-L7): the hash below is a
        # clearly fake test value ("11" * 32), NOT a real hash — and
        # never the SHA-256 of the empty string, which _FAKE_HASHES
        # blocklists. This demo is not a real finding.
        "bounty_id": "IMMUNEFI-2001",
        "state": "READY_FOR_REVIEW",
        "verified_hash": "11" * 32,
    }

    res = await run(comms, valid_payload)
    print(res)
    await comms.shutdown("Closer completed", "", "")


if __name__ == "__main__":
    asyncio.run(main())
