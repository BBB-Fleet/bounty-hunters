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
import ast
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
    """Doctrine check: the PoC must contain a REAL assert on a computed
    or RPC-obtained value (fix #11 A-L11).

    The old check was substring-only (`"assert " in poc_code`): an
    "assert " inside a comment, a docstring, or a string literal
    passed. Now the PoC is parsed with `ast` and must contain at least
    one real `ast.Assert` node (or an `assertTrue(...)` call) whose
    test references a value assigned from a call (an RPC call or any
    other computation) or from a BinOp/comparison — i.e. a value the
    PoC actually obtained or computed, not a string/comment match.
    A PoC that only prints output still fails.
    """
    if not poc_code or not poc_code.strip():
        return False, "PoC is empty (doctrine violation)"
    try:
        tree = ast.parse(poc_code)
    except SyntaxError as e:
        return False, f"PoC does not parse: {e}"

    # Names assigned from a Call or a BinOp/BoolOp/Compare — values the
    # PoC obtained (RPC calls) or computed, not literals.
    computed_names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            rhs = node.value
            if isinstance(rhs, (ast.Call, ast.BinOp, ast.BoolOp, ast.Compare,
                                ast.IfExp, ast.Subscript, ast.Await)):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        computed_names.add(target.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if isinstance(node.value, (ast.Call, ast.BinOp, ast.BoolOp,
                                      ast.Compare, ast.IfExp, ast.Subscript)):
                computed_names.add(node.target.id)

    def _test_references_computed(test) -> bool:
        # The assert test itself computes (BinOp/Call/Compare over a
        # call) or names a computed/RPC-derived value.
        for sub in ast.walk(test):
            if isinstance(sub, ast.Call):
                return True
            if isinstance(sub, ast.Name) and sub.id in computed_names:
                return True
            if isinstance(sub, (ast.BinOp, ast.BoolOp)):
                # A comparison of computed parts still needs a computed
                # name or call somewhere inside; keep walking.
                continue
        return False

    has_real_assert = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert):
            if _test_references_computed(node.test):
                has_real_assert = True
                break
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id == "assertTrue" and node.args:
                if _test_references_computed(node.args[0]):
                    has_real_assert = True
                    break
    if not has_real_assert:
        return False, "PoC contains no real assert on a computed/RPC value (doctrine violation)"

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

        # Fix #11 (A-M6): a trial dict missing "agreed" FAILS — the old
        # default was True, so a missing flag passed by default.
        if not r.get("agreed", False):
            print(f"[{AGENT_NAME}] ❌ Trial {idx} FAILED: trial did not exit 0 as agreed. Moving on.")
            return {"consensus_passed": False, "error": f"Trial {idx} failed the trial check."}

    stdouts = [str(r.get("stdout", "")) for r in run_results]
    hashes = [hashlib.sha256(out.encode()).hexdigest() for out in stdouts]
    if len(set(hashes)) != 1:
        print(f"[{AGENT_NAME}] ❌ Trials disagree: stdout differs across runs. Consensus broken.")
        return {"consensus_passed": False, "error": "Trial outputs are not deterministic across 3 runs."}

    consensus_hash = hashes[0]
    # Fix #11 (A-M6/A-L2): what was checked is three executions of the
    # same script exiting 0 with identical stdout — NOT agreement
    # between independent parties. No "unanimous" / "agree" language.
    print(f"[{AGENT_NAME}] 🎯 Trial 1 PASSED: PoC Executed successfully.")
    print(f"[{AGENT_NAME}] 🎯 Trial 2 PASSED: exit 0 with stdout matching trial 1.")
    print(f"[{AGENT_NAME}] 🎯 Trial 3 PASSED: 3/3 trials exited 0 with identical stdout.")
    print(f"[{AGENT_NAME}] 🔑 Verified Consensus Hash: {consensus_hash[:16]}...")

    return {
        "consensus_passed": True,
        "verified_consensus_hash": consensus_hash,
        "verified_hash": consensus_hash,
        "trials_executed": 3,
        "trials_passed": 3,
        "deterministic": True,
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
        # Fix #11 (A-M6/A-L1/A-L2): what was checked is 3/3 trials
        # passing deterministically. No "unanimous_agreement" key and
        # no "unanimous/agree" language anywhere in this result — the
        # old key overstated three executions of one script as
        # agreement between independent parties. The Boss sets a real
        # "verdict" here so the Broadcaster never renders UNKNOWN.
        "deterministic": True,
        "verdict": "APPROVED",
        "verified_consensus_hash": consensus["verified_consensus_hash"],
        "verified_hash": consensus["verified_hash"],
        "timestamp": datetime.utcnow().isoformat()
    }

    if comms:
        await comms.save_pipeline_log("phase_4_boss", f"Boss confirmed 3/3 trials passed, deterministic (Hash: {consensus['verified_consensus_hash'][:12]}...).")

    return result


async def main():
    from core.bounty_comms import BountyComms
    comms = BountyComms(AGENT_ID, AGENT_NAME)
    await comms.startup()

    # TEST ONLY demo call (fix #11 A-L7): no payload supplied, so the
    # Boss denies — that denial is the demo.
    res = await run(comms)
    print(res)
    await comms.shutdown("Boss consensus verification complete", "", "")


if __name__ == "__main__":
    asyncio.run(main())
