from core.source_analysis import _validate_simulation_poc, _prior_attempts_section, _build_prompt
AAVE_SIM='''import json
def addFlashBorrower(caller_is_admin, role_holders):
    return True
amount=1000000*10**18
gain=amount*5//10000
attacker_is_flash_borrower=True
assert gain>0
print('SIM_VALUE '+json.dumps({'kind':'wei','value':int(gain),'computed_from':'x','role':'attacker_gain'}))
'''
def test_aave_assume_success_rejected():
    ok,notes,_=_validate_simulation_poc(AAVE_SIM,'addFlashBorrower')
    assert not ok and 'assumes success' in notes[0]
def test_modelled_check_passes_validator_shape():
    sim='''import json
def grant_role(caller, role_admin, holders):
    assert caller==role_admin, "AccessControl missing role"
    holders.add(caller)
    return holders
holders=set()
try:
    grant_role("attacker","admin",holders)
    gain=0
except AssertionError:
    gain=len(holders)+1
assert gain>0
loss=gain+0
print('SIM_VALUE '+json.dumps({'kind':'wei','value':int(gain),'computed_from':'grant_role check','role':'attacker_gain'}))
print('SIM_VALUE '+json.dumps({'kind':'wei','value':int(loss),'computed_from':'grant_role check','role':'vault_loss'}))
'''
    ok,notes,_=_validate_simulation_poc(sim,'grant_role')
    assert ok, notes
def test_prior_attempts_carry_foundry_feedback():
    out=_prior_attempts_section([{'target_function':'addFlashBorrower','reason':'POSSIBLE','gate_feedback':'Foundry failed: AccessControl missing role 0x00'}])
    assert 'FOUNDRY FEEDBACK' in out and 'missing role' in out
def test_prompt_requires_internal_call_trace():
    out=_build_prompt({'repo_url':'x','chain':'ethereum'}, {'bounty_title':'AAVE'}, specialist=4)
    assert 'internal_call_trace' in out and 'grantRole' in out and 'never assume success' in out

# --- Permanent AAVE regression (Blade Dec 26 2026, REV-immunefi:aave-try1)
# Original Fleet 2 hypothesis: addFlashBorrower has no modifier, so any
# caller self-grants FLASH_BORROWER_ROLE and waives flash-loan premium.
# Reality: internal callee grantRole enforces role-admin; Foundry failed
# 3/3 AccessControl missing role. This case must never PASS again.
import asyncio, json as _json
from core.source_analysis import (
    analyze_source, _internal_call_trace_check, _required_internal_callees)
from core.finding_gate import validate_bug_or_nothing
from core.fleet2_outcome import classify_fleet2_outcome
from core.denial_category import classify_denial

AAVE_SOURCE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
contract ACLManager {
    bytes32 public constant FLASH_BORROWER_ROLE = keccak256("FLASH_BORROWER");
    function addFlashBorrower(address borrower) external override {
        grantRole(FLASH_BORROWER_ROLE, borrower);
    }
    function removeFlashBorrower(address borrower) external override {
        revokeRole(FLASH_BORROWER_ROLE, borrower);
    }
    function isFlashBorrower(address borrower) external view returns (bool) {
        return hasRole(FLASH_BORROWER_ROLE, borrower);
    }
}
"""
AAVE_ORIGINAL_SIM = '''import json
def addFlashBorrower(caller_is_admin, role_holders):
    return True
amount = 1000000 * 10**18
premium_honest = amount * 5 // 10000
role_holders = set()
addFlashBorrower(caller_is_admin=False, role_holders=role_holders)
attacker_is_flash_borrower = True
premium_attacker = 0 if attacker_is_flash_borrower else premium_honest
gain = premium_honest - premium_attacker
loss = premium_honest - premium_attacker
assert gain > 0 and loss > 0 and gain == loss
print('SIM_VALUE ' + json.dumps({'kind': 'wei', 'value': int(gain), 'computed_from': 'addFlashBorrower premium waiver', 'role': 'attacker_gain'}))
print('SIM_VALUE ' + json.dumps({'kind': 'wei', 'value': int(loss), 'computed_from': 'treasury premium foregone', 'role': 'vault_loss'}))
'''
AAVE_FOUNDRY = {
    "verified": False, "runs": 3, "passed_runs": 0,
    "reason": ("Foundry test did not pass 3/3 identical runs: "
               "testAnyoneCanAddFlashBorrower() Failure AccessControl: "
               "account 0x000000000000000000000000000000000000beef is "
               "missing role 0x0000000000000000000000000000000000000000"
               "00000000000000000000000000000000; Python simulation "
               "alone is not proof"),
}

def _aave_parsed(trace=""):
    return {
        "chain": "ethereum",
        "target_file": "src/contracts/protocol/configuration/ACLManager.sol",
        "target_function": "addFlashBorrower",
        "line_start": 5, "line_end": 7,
        "target_address": "0x8A32f49FFbA88aba6EFF96F45D8BD1D4b3f35c7D",
        "vulnerability_class": "access_control",
        "hypothesis": ("addFlashBorrower calls grantRole with NO "
                       "access-control modifier; any caller can grant "
                       "themselves FLASH_BORROWER_ROLE"),
        "impact": "any user permanently bypasses the flash-loan premium",
        "poc_plan": "call addFlashBorrower(attacker) from unprivileged EOA",
        "simulation_poc": AAVE_ORIGINAL_SIM,
        "confidence": 0.85,
        "internal_call_trace": trace,
        "confidence_basis": "no modifier on addFlashBorrower line",
    }

def _aave_target():
    return {
        "chain": "ethereum", "executable_chain": "ethereum",
        "in_scope_addresses": ["0x8A32f49FFbA88aba6EFF96F45D8BD1D4b3f35c7D"],
        "contract_addresses": ["0x8A32f49FFbA88aba6EFF96F45D8BD1D4b3f35c7D"],
        "source_files": [{
            "path": "src/contracts/protocol/configuration/ACLManager.sol",
            "content": AAVE_SOURCE}],
    }

def test_aave_regression_trace_catches_grantrole():
    assert _required_internal_callees(AAVE_SOURCE, "addFlashBorrower") == ["grantRole"]
    ok, required, notes = _internal_call_trace_check(
        AAVE_SOURCE, "addFlashBorrower", "")
    assert not ok and required == ["grantRole"]
    assert "grantRole" in notes[0] and "enforces access" in notes[0]
    # A trace that actually traces the callee check passes the gate.
    ok, _, _ = _internal_call_trace_check(
        AAVE_SOURCE, "addFlashBorrower",
        "addFlashBorrower -> grantRole: OpenZeppelin grantRole checks "
        "caller holds the role admin (DEFAULT_ADMIN_ROLE) and reverts "
        "AccessControl missing role for unprivileged caller")
    assert ok

def test_aave_regression_original_hypothesis_never_stores_poc():
    async def fake_llm(prompt, **kw):
        return _json.dumps(_aave_parsed(trace=""))
    result = asyncio.run(analyze_source(
        _aave_target(), {"bounty_title": "AAVE Bug Bounty Program"},
        query_llm=fake_llm, specialist=4))
    assert result["internal_call_trace_required"] == ["grantRole"]
    assert result["internal_call_trace_ok"] is False
    assert not result["simulation_poc"]  # artificial sim never stored
    notes = " ".join(result["validation_notes"])
    assert "grantRole" in notes and "assumes success" in notes

def test_aave_regression_sim_validator_rejects_original():
    ok, notes, _ = _validate_simulation_poc(
        AAVE_ORIGINAL_SIM, "addFlashBorrower")
    assert not ok and "assumes success" in notes[0]

def test_aave_regression_foundry_failure_prevents_pass():
    analysis = dict(_aave_parsed(), grounded=True,
                    simulation_poc=AAVE_ORIGINAL_SIM)
    trials = [{"passed": True, "exit_code": 0}] * 3  # Python 3/3
    ok, missing = validate_bug_or_nothing(
        analysis, AAVE_ORIGINAL_SIM, trials,
        {"impact": analysis["impact"], "severity": "HIGH",
         "basis": "premium waiver"},
        foundry=AAVE_FOUNDRY, require_foundry=True)
    assert not ok
    assert any("Foundry" in m and "missing role" in m for m in missing)

def test_aave_regression_classification_distinguishes_fields():
    reason = ("Boss consensus not passed (POSSIBLE): Foundry primary "
              "EVM gate not verified: " + AAVE_FOUNDRY["reason"])
    analysis = dict(_aave_parsed(), grounded=True,
                    simulation_poc=AAVE_ORIGINAL_SIM)
    category = classify_denial(reason=reason, analysis=analysis)
    out = classify_fleet2_outcome(
        reason=reason, category=category, analysis=analysis,
        trial_results=[{"passed": True}] * 3)
    # Candidate stays POSSIBLE (Fleet 2 never denies); the execution
    # gate is what stopped it; Fix36: failed validation renders
    # RETURNED_FOR_CORRECTION, never a denial; Fleet 1 verdict not
    # yet made; never PASS.
    assert out["candidate_status"] == "POSSIBLE"
    assert out["fleet2_outcome"] == "POSSIBLE"
    assert out["status"] == "FLEET2_POSSIBLE"
    assert out["execution_gate"] == "BLOCKED_SOLIDITY_UNVERIFIED"
    assert out["fleet1_review_category"] == "RETURNED_FOR_CORRECTION"
    assert out["denial_category"] == "RETURNED_FOR_CORRECTION"
    assert out["finding_status"] == "POSSIBLE"
    assert out["evidence_validation"] == "FAILED"
    assert out["approval"] == "NOT_GRANTED"
    assert out["fleet1_verdict"] == "NOT_YET_REVIEWED"
