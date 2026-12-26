"""Work-proof tests (Blade Dec 25): show work + outcome, verify it."""
import asyncio
import copy
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.work_proof import (  # noqa: E402
    make_work_proof, verify_work_proof, finalize_work_proofs)


def _specialist_entry(**over):
    out = {"grounded": True, "confidence": 0.0,
           "confidence_basis": {"score": 0.0, "why": "no bug visible",
                                "excerpts_checked": ["contracts/Vault.sol"]},
           "hypothesis": "withdraw drains vault",
           "target_file": "contracts/Vault.sol",
           "target_function": "withdraw"}
    out.update(over)
    return make_work_proof(
        7, "author_attempt",
        inputs={"excerpt_files": ["contracts/Vault.sol"]},
        work=["checked withdraw against checklist"], output=out)


CTX = {"source_inventory": [{"path": "contracts/Vault.sol",
                             "functions": ["withdraw", "deposit"]}]}


def test_create_verify_passes():
    entry = _specialist_entry()
    result = verify_work_proof(entry, CTX)
    assert result["status"] == "verified", result


def test_tampered_output_detected():
    entry = _specialist_entry()
    entry["output"]["confidence"] = 0.99  # alter after recording
    assert verify_work_proof(entry, CTX)["status"] == "mismatch"


def test_tampered_inputs_detected():
    entry = _specialist_entry()
    entry["inputs"]["excerpt_files"] = ["contracts/Other.sol"]
    assert verify_work_proof(entry, CTX)["status"] == "mismatch"


def test_bare_confidence_unverified():
    entry = _specialist_entry(confidence_basis={})
    result = verify_work_proof(entry, CTX)
    assert result["status"] == "unverified"
    assert any("confidence_basis" in r for r in result["reasons"])


def test_ungrounded_target_unverified():
    entry = _specialist_entry(target_file="contracts/Nope.sol")
    assert verify_work_proof(entry, CTX)["status"] == "unverified"


def test_poc_hash_mismatch():
    poc = "print('poc')"
    entry = _specialist_entry(poc_hash="0" * 64)
    ctx = {**CTX, "poc_code": poc,
           "poc_hash": hashlib.sha256(poc.encode()).hexdigest()}
    # entry claims a different poc_hash than the poc passed on
    entry2 = copy.deepcopy(entry)
    ctx["poc_hash"] = entry2["output"]["poc_hash"]
    assert verify_work_proof(entry2, ctx)["status"] == "mismatch"


def test_missing_agents_filled_not_run_and_roster_complete():
    block = finalize_work_proofs([_specialist_entry()], context=CTX,
                                 not_run_reason="early exit",
                                 routed_specialist_id=7)
    assert block["roster_complete"] is True
    assert block["missing_before_fill"] == [1, 2, 3, 4, 5, 6, 8, 9, 10, 11]
    agents = {e["agent_id"]: e for e in block["agents"]}
    assert set(agents) == set(range(1, 12))
    assert agents[3]["status"] == "not_run"
    assert "routed to specialist agent 7" in agents[3]["output"]["reason"]
    assert block["work_proof_hash"]
    assert block["verification_status"] == "verified", block


def test_missing_agent_completeness_visible():
    # An empty attempt still accounts for all 11, honestly not_run.
    block = finalize_work_proofs([], not_run_reason="nothing ran")
    assert block["roster_complete"] is True
    assert block["missing_before_fill"] == list(range(1, 12))
    assert all(e["status"] == "not_run" for e in block["agents"])


def test_confidence_basis_on_zero_path():
    from core.source_analysis import analyze_source
    target = {"source_files": [{"path": "contracts/Vault.sol",
                                "content": "contract Vault { function withdraw() public {} }"}],
              "repo_url": "https://github.com/example/vault",
              "in_scope_addresses": []}

    async def fake_llm(prompt, **kw):
        return ('{"vulnerability_class":"other","hypothesis":"",'
                '"target_file":"","target_function":"",'
                '"simulation_poc":"","confidence":0,'
                '"confidence_basis":"withdraw has no state change visible"}')

    result = asyncio.run(analyze_source(target, {}, query_llm=fake_llm))
    assert result["confidence"] == 0.0
    basis = result["confidence_basis"]
    assert basis["score"] == 0.0
    assert basis["why"]
    assert "excerpts_checked" in basis
    assert "withdraw" in basis["model_basis"]


def test_runner_stage_outcome_carries_work_proof():
    import run_bounty_16_cycles as runner

    class FakeComms:
        def __init__(self):
            self.saved = None

        def for_agent(self, agent_id, name):
            return self

        async def save_to_handoff(self, submission):
            self.saved = submission

    comms = FakeComms()
    bounty = {"bounty_id": "test:1", "bounty_title": "T",
              "bounty_platform": "cantina", "_work_proofs": []}
    runner._wp(bounty, 1, "scan_pick", inputs={"bounty_id": "test:1"},
               work=["picked"], output={"bounty_id": "test:1"})
    outcome = asyncio.run(runner._stage_outcome(
        comms, bounty, {"repo_url": "", "source_files": []},
        "NO REAL POC: test", attempt_count=1))
    payload = comms.saved["submission_payload"]
    assert payload["work_proof"]["roster_complete"] is True
    assert payload["work_proof_hash"] == outcome["work_proof_hash"]
    assert payload["verification_status"] in (
        "verified", "unverified", "mismatch")
    assert {e["agent_id"] for e in payload["work_proof"]["agents"]} == \
        set(range(1, 12))
    # triple verification records actual state, not canned strings
    assert "work-proof" in payload["triple_verification"][0]["check"]
