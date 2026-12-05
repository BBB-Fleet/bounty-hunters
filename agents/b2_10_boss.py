"""
BBB Fleet 2: Bounty Hunters — Agent 10: Boss (Orchestrator & Consensus Verifier)
===================================================================================
Phase 4/5 agent. Oversees deterministic consensus verification and PoC compliance.

Fail-closed (fix #5): the Boss NEVER invents trial results. If the
Watchdog did not run the PoC three times and hand over the results, the
bounty is DENIED. If the PoC has no asserts, is empty, or the EVM math
check failed, the bounty is DENIED. Consensus requires all three trials
to exit 0, all three to agree, AND all three stdouts to be identical
(determinism) — a "consensus" that never compares outputs is not one.

Canonical hash key is `verified_consensus_hash` (what the runner and
Neon expect). `verified_hash` is returned with the identical value as
an alias for older consumers; both always carry the same hash.
"""

import asyncio
import json
import hashlib
from datetime import datetime

AGENT_ID = 10
AGENT_NAME = "B2 Boss"

# Master Doctrine Reference
BUG_BOUNTY_DOCTRINE = {
    "definition": "A Bug Bounty is an authorized, incentivized security disclosure program for Web3 protocols.",
    "rule": "Every finding must provide reproducible proof; dummy placeholder scripts are rejected."
}

def inspect_poc_compliance(poc_code: str) -> tuple:
    if "assert " not in poc_code and "assertTrue(" not in poc_code:
        return False, "PoC contains no assert statements (doctrine violation)"

    lines = [line.strip() for line in poc_code.splitlines() if line.strip() and not line.strip().startswith("#")]
    print_lines = [line for line in lines if line.startswith("print(")]
    if len(print_lines) > 0 and len(lines) <= len(print_lines) + 2:
        return False, "PoC only prints output without state validation"

    return True, "Compliant"

def evaluate_consensus(payload: dict) -> dict:
    if "triple_run_results" not in payload:
        return {"consensus_passed": False, "error": "Missing triple_run_results from Watchdog"}

    triple_run_results = payload["triple_run_results"]
    if len(triple_run_results) != 3:
        return {"consensus_passed": False, "error": f"Expected 3 trials, got {len(triple_run_results)}"}

    all_passed = all(run.get("exit_code") == 0 and run.get("agreed", False) for run in triple_run_results)
    if not all_passed:
        return {"consensus_passed": False, "error": "PoC execution failed during triple-run consensus"}

    poc_code = payload.get("poc_code", "")
    is_compliant, compliance_reason = inspect_poc_compliance(poc_code)
    if not is_compliant:
        return {"consensus_passed": False, "error": compliance_reason}

    verified_hash = hashlib.sha256(json.dumps(triple_run_results, sort_keys=True).encode()).hexdigest()

    return {
        "consensus_passed": True,
        "trials": 3,
        "verified_consensus_hash": verified_hash,
        "verified_hash": verified_hash,
        "verdict": "APPROVED"
    }

def validate_triple_run_consensus(run_results: list) -> dict:
    """Evaluates 3 separate trial runs for strict consensus and determinism."""
    if len(run_results) != 3:
        return {"consensus_passed": False, "error": f"Expected 3 trials, received {len(run_results)}"}

    for idx, r in enumerate(run_results, 1):
        if r.get("exit_code") != 0:
            print(f"[{AGENT_NAME}] ❌ Trial {idx} FAILED with exit code {r.get('exit_code')}. Consensus broken.")
            return {"consensus_passed": False, "error": f"Trial {idx} failed execution check."}

        if not r.get("agreed", True):
            print(f"[{AGENT_NAME}] ❌ Trial {idx} DENIED by peer consensus. Moving on.")
            return {"consensus_passed": False, "error": f"Trial {idx} failed peer agreement."}

    stdouts = [str(r.get("stdout", "")) for r in run_results]
    hashes = [hashlib.sha256(out.encode()).hexdigest() for out in stdouts]
    if len(set(hashes)) != 1:
        print(f"[{AGENT_NAME}] ❌ Trials disagree: stdout differs across runs. Consensus broken.")
        return {"consensus_passed": False, "error": "Trial outputs are not deterministic across 3 runs."}

    consensus_hash = hashes[0]
    print(f"[{AGENT_NAME}] 🎯 Trial 1 PASSED: PoC Executed successfully.")
    print(f"[{AGENT_NAME}] 🎯 Trial 2 PASSED: Specialists & Watchdog agree on finding.")
    print(f"[{AGENT_NAME}] 🎯 Trial 3 PASSED: Unanimous 100% consensus confirmed across 3 trials.")
    print(f"[{AGENT_NAME}] 🔑 Verified Consensus Hash: {consensus_hash[:16]}...")

    return {
        "consensus_passed": True,
        "verified_consensus_hash": consensus_hash,
        "verified_hash": consensus_hash,
        "trials_executed": 3,
        "unanimous_agree": True
    }


async def run(comms, context: dict = None) -> dict:
    """Boss orchestrates PoC inspection and 3-trial consensus."""
    payload = context or {}
    print(f"[{AGENT_NAME}] Phase 4/5: TRIPLE-AGREEMENT CONSENSUS CHECK Started...")

    # 0. EVM math must have been verified on the real trial logs.
    # The runner sets math_verified from the Accountant's real check;
    # anything else (missing/False) is a denial, never a pass.
    if payload.get("math_verified") is not True:
        reason = payload.get("math_error") or "EVM math was not verified on the real trial logs"
        print(f"[{AGENT_NAME}] 🚫 BOUNTY DENIED: {reason}.")
        return {"error": reason, "consensus_passed": False}

    # 1. Inspect PoC for Doctrine compliance.
    # inspect_poc_compliance returns a (bool, reason) tuple: unpack it.
    # The old code did `if not inspect_poc_compliance(...)` — a non-empty
    # tuple is always truthy, so the check NEVER fired (fix #5).
    poc_code = payload.get("poc", payload.get("poc_code", ""))
    if not poc_code or not poc_code.strip():
        print(f"[{AGENT_NAME}] 🚫 BOUNTY DENIED: No PoC provided.")
        return {"error": "No PoC provided", "consensus_passed": False}
    is_compliant, compliance_reason = inspect_poc_compliance(poc_code)
    if not is_compliant:
        print(f"[{AGENT_NAME}] 🚫 BOUNTY DENIED: PoC failed Bug Bounty Doctrine standards: {compliance_reason}")
        return {"error": f"PoC failed doctrine compliance: {compliance_reason}", "consensus_passed": False}

    # 2. Evaluate 3-Trial deterministic consensus.
    # No fabricated fallback: missing triple_run_results means the
    # Watchdog never ran the PoC three times, and the bounty is DENIED.
    triple_run_results = payload.get("triple_run_results")
    if not isinstance(triple_run_results, list) or len(triple_run_results) != 3:
        print(f"[{AGENT_NAME}] 🚫 BOUNTY DENIED: Missing triple_run_results from Watchdog — PoC was not run 3 times.")
        return {"error": "Missing triple_run_results from Watchdog", "consensus_passed": False}

    consensus = validate_triple_run_consensus(triple_run_results)

    if not consensus["consensus_passed"]:
        print(f"[{AGENT_NAME}] 🚫 BOUNTY DENIED: Consensus requirement not met. Moving on to next target.")
        return {"error": consensus.get("error", "Consensus failed"), "consensus_passed": False}

    result = {
        "agent": AGENT_NAME,
        "phase": "triple_run_consensus",
        "consensus_passed": True,
        "consensus_trials": 3,
        "trials_passed": 3,
        "verified_consensus_hash": consensus["verified_consensus_hash"],
        "verified_hash": consensus["verified_hash"],
        "unanimous_agreement": True,
        "timestamp": datetime.utcnow().isoformat()
    }

    if comms:
        await comms.save_pipeline_log("phase_4_boss", f"Boss confirmed unanimous 3-trial consensus (Hash: {consensus['verified_consensus_hash'][:12]}...).")

    return result


async def main():
    from core.bounty_comms import BountyComms
    comms = BountyComms(AGENT_ID, AGENT_NAME)
    await comms.startup()

    res = await run(comms)
    print(res)
    await comms.shutdown("Boss consensus verification complete", "", "")


if __name__ == "__main__":
    asyncio.run(main())
