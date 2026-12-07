"""
BBB Fleet 2: Bounty Hunters — Agent 11: Closer (Bounty Platform Scout & Gatekeeper)
=====================================================================================
Phase 8 agent. Bounty Platform Scout & Final Gatekeeper.
Validates scope and state machine sequence:
DISCOVERED -> TRIAGED -> SANDBOX_VALIDATED -> TRIPLE_RUN_VERIFIED -> FORMATTED -> READY_FOR_REVIEW -> PENDING_FLEET1_REVIEW

Fail-closed (fix #5): the Closer previously ALWAYS errored — the runner
never passed it a top-level `verified_hash`, so every package hit
"Missing verified consensus hash" — and the runner staged it anyway
via a default status. Now the runner passes the hash explicitly, the
Closer checks it (top-level, either key name, or nested under `boss`),
validates the state transition and the target scope, and the runner
only stages when the Closer approves.

Guideline check (fix #7): when the program publishes an in-scope asset
list (target intake provides it), the target address must be on it.
When the program publishes no asset list, the check is recorded as
UNAVAILABLE — never faked as a pass — and the row is flagged for
Blade / Fleet 1 to check the program guidelines manually.
"""

import asyncio
import json
from datetime import datetime
from core.bounty_shared_config import MASTER_BUG_BOUNTY_SOURCES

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
    """
    for key in ("verified_consensus_hash", "verified_hash"):
        if payload.get(key):
            return payload[key]
    boss = payload.get("boss") or {}
    if isinstance(boss, dict):
        for key in ("verified_consensus_hash", "verified_hash"):
            if boss.get(key):
                return boss[key]
    return None

def validate_target_scope(payload: dict) -> dict:
    """Scope/severity gate — finding-level severity only (fix #10).

    The severity checked here is the FINDING's severity, assessed from
    grounded evidence + trial results (the runner sets
    `finding_severity` before calling the Closer). Program-tier keys
    (`raw_severity`, `program_severity`) are NEVER a finding severity
    and are ignored: the old gate was vacuous because the scanner
    guaranteed MEDIUM+ for any program with max >= $1,000 (F2-M8).

    UNKNOWN means no finding-level severity was established (e.g. the
    ungrounded template path). That does not fail this gate on its own
    — the row is staged with severity UNKNOWN and flagged for Fleet 1,
    so the pipeline keeps staging while the report stays honest — but
    it is recorded explicitly, never passed off as a severity.
    A finding-level severity below MEDIUM (e.g. LOW) still fails.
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
        severity_valid = True
        severity_check = (
            "UNKNOWN — no finding-level severity established; "
            "flagged for Fleet 1 review"
        )
    else:
        severity_valid = False
        severity_check = f"finding severity {finding_severity} below MEDIUM"
    has_valid_platform = bool(platform_url and platform_url.startswith("http"))
    has_valid_repo = bool(repo_url and repo_url.startswith("http"))

    is_approved = severity_valid and has_valid_platform and has_valid_repo

    return {
        "is_approved": is_approved,
        "target_state": "PENDING_FLEET1_REVIEW" if is_approved else "DENIED",
        "reason": "Passed validation gate" if is_approved else "Failed scope/severity checks",
        "severity_check": severity_check,
        "finding_severity": finding_severity or "UNKNOWN",
    }

def check_program_guidelines(payload: dict) -> dict:
    """
    Fix #7: check the finding against the program's own published scope.

    - If target intake supplied an in-scope asset list, the target
      contract address must be on it, otherwise DENIED (out of scope).
    - If the program publishes no asset list, the check is UNAVAILABLE:
      recorded as such, never faked as a pass; the row is flagged for
      manual guideline review by Blade / Fleet 1.
    """
    target = payload.get("target") or {}
    if not isinstance(target, dict):
        target = {}
    contract_address = (target.get("contract_address") or "").lower()
    in_scope = [a.lower() for a in (target.get("in_scope_addresses") or [])]

    if not in_scope:
        return {
            "guideline_check": "UNAVAILABLE",
            "in_scope": None,
            "reason": "Program publishes no in-scope asset list; manual guideline check required by Blade / Fleet 1.",
        }
    if not contract_address:
        return {
            "guideline_check": "FAILED",
            "in_scope": False,
            "reason": "No target contract address to check against the program's in-scope asset list.",
        }
    if contract_address in in_scope:
        return {
            "guideline_check": "PASSED",
            "in_scope": True,
            "reason": "Target contract address is on the program's published in-scope asset list.",
        }
    return {
        "guideline_check": "FAILED",
        "in_scope": False,
        "reason": "Target contract address is NOT on the program's published in-scope asset list.",
    }

async def run(comms, context: dict = None) -> dict:
    """Closer ensures state transitions and cryptographic evidence hashes are verified."""
    payload = context or {}

    if payload.get("phase") == "discovery":
        target = payload.get("target", {})
        return validate_target_scope(target)

    current_state = payload.get("state", "READY_FOR_REVIEW")
    bounty = payload.get("bounty", {}) or {}
    bounty_id = bounty.get("bounty_id") or payload.get("bounty_id", "UNKNOWN-BOUNTY")

    print(f"[{AGENT_NAME}] Phase 8: FINAL GATEKEEPER REVIEW for {bounty_id}")
    print(f"[{AGENT_NAME}] Current State: {current_state}")

    verified_hash = _extract_verified_hash(payload)
    if not verified_hash:
        print(f"[{AGENT_NAME}] ❌ FATAL: Missing Boss 3-Trial Verified Hash. Rejecting package.")
        return {"error": "Missing verified consensus hash", "scope_valid": False}

    if not validate_state_transition(current_state, "PENDING_FLEET1_REVIEW"):
        print(f"[{AGENT_NAME}] ❌ FATAL: Illegal state transition {current_state} -> PENDING_FLEET1_REVIEW.")
        return {"error": f"Illegal state transition {current_state} -> PENDING_FLEET1_REVIEW", "scope_valid": False}

    # Target must be real: a contract address, a Solana program ID, or
    # actually fetched source. A package with no target data is denied.
    target = payload.get("target") or {}
    if not isinstance(target, dict):
        target = {}
    has_target = bool(
        target.get("contract_address")
        or target.get("program_id")
        or target.get("source_files")
        or bounty.get("repo_url")
    )
    if not has_target:
        print(f"[{AGENT_NAME}] ❌ FATAL: No resolvable target data. Rejecting package.")
        return {"error": "No resolvable target data", "scope_valid": False}

    guideline = check_program_guidelines(payload)
    if guideline["guideline_check"] == "FAILED":
        print(f"[{AGENT_NAME}] ❌ FATAL: Program guideline check failed: {guideline['reason']}")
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
        "timestamp": datetime.utcnow().isoformat()
    }

    if comms:
        await comms.save_pipeline_log("phase_8_final", f"Closer stamped {bounty_id} as PENDING_FLEET1_REVIEW")

    return result


async def main():
    from core.bounty_comms import BountyComms
    comms = BountyComms(AGENT_ID, AGENT_NAME)
    await comms.startup()

    valid_payload = {
        "bounty_id": "IMMUNEFI-2001",
        "state": "READY_FOR_REVIEW",
        "verified_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    }

    res = await run(comms, valid_payload)
    print(res)
    await comms.shutdown("Closer completed", "", "")


if __name__ == "__main__":
    asyncio.run(main())
