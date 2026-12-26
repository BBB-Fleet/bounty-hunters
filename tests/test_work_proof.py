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
        sources={"repo": "https://github.com/example/vault",
                 "repo_commit": "abc123"},
        verification_method={
            "grounding": "target file/function in fetched excerpts"},
        records={"excerpt_files": ["contracts/Vault.sol"],
                 "excerpt_functions": ["withdraw", "deposit"],
                 "excerpt_bytes": 1234},
        checks=[{"check": "withdraw checked against checklist",
                 "result": "hypothesis grounded"}],
        outcome=out)


CTX = {"source_inventory": [{"path": "contracts/Vault.sol",
                             "functions": ["withdraw", "deposit"]}]}


def test_create_verify_passes():
    entry = _specialist_entry()
    result = verify_work_proof(entry, CTX)
    assert result["status"] == "verified", result


def test_tampered_output_detected():
    entry = _specialist_entry()
    entry["outcome"]["confidence"] = 0.99  # alter after recording
    assert verify_work_proof(entry, CTX)["status"] == "mismatch"


def test_tampered_inputs_detected():
    entry = _specialist_entry()
    entry["records"]["excerpt_files"] = ["contracts/Other.sol"]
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
    ctx["poc_hash"] = entry2["outcome"]["poc_hash"]
    assert verify_work_proof(entry2, ctx)["status"] == "mismatch"


def test_missing_specialists_show_domain_work_no_filler():
    # Blade Dec 25: no run/not_run filler -- non-routed specialists
    # show their actual domain search over the fetched inventory.
    block = finalize_work_proofs(
        [_specialist_entry()], context=CTX,
        not_run_reason="early exit", routed_specialist_id=7)
    agents = {e["agent_id"]: e for e in block["agents"]}
    # specialists 3-6 show domain work; phase agents have no
    # staging data in CTX, so no fake entry -- named instead.
    assert {3, 4, 5, 6, 7} <= set(agents)
    for e in block["agents"]:
        assert "status" not in e
        assert e["sources"] and e["verification_method"]
        assert e["records"] and e["checks"] and e["outcome"]
    assert agents[4]["records"]["domain"] == "lender"
    assert "vault" in agents[4]["records"]["terms_searched"]
    assert agents[4]["records"]["matched_files"] == ["contracts/Vault.sol"]
    assert agents[4]["outcome"]["routed_author_agent_id"] == 7
    assert {a["agent_id"] for a in block["agents_without_work"]} == \
        {1, 2, 8, 9, 10, 11}
    assert block["roster_complete"] is False
    assert block["work_proof_hash"]


def test_staging_checks_show_real_values_for_phase_agents():
    ctx = {**CTX, "staging": {
        "bounty_id": "cantina:1", "program_name": "Agglayer",
        "platform": "cantina",
        "program_url": "https://cantina.xyz/bounties/1",
        "program_max_payout_usd": 250000,
        "estimated_payout": None,
        "in_scope_addresses": ["0xABC"],
        "target_address": "0xabc",
        "repo_url": "https://github.com/example/agglayer",
        "source_files_fetched": 42,
        "poc_code": "# NO REAL POC artifact",
        "trials": [],
        "formatted_submission": "# FLEET 2 UNSURE report",
        "fleet2_outcome": "UNSURE",
        "outcome_reason": "no real poc",
        "math_verified": None, "math_reason": "",
    }}
    block = finalize_work_proofs(
        [_specialist_entry()], context=ctx,
        not_run_reason="no real poc", routed_specialist_id=7)
    agents = {e["agent_id"]: e for e in block["agents"]}
    assert set(agents) == set(range(1, 12))
    assert block["roster_complete"] is True
    assert block["agents_without_work"] == []
    # actual values shown, not labels
    assert agents[2]["records"]["program_max_payout_usd"] == 250000
    assert agents[11]["records"]["target_in_scope"] is True
    assert agents[10]["records"]["trials_passed"] == 0
    assert "threshold NOT met" in agents[10]["checks"][0]["result"]
    assert agents[8]["records"]["poc_bytes"] > 0
    assert agents[9]["records"]["formatted_submission_bytes"] > 0
    assert all("status" not in e for e in block["agents"])


def test_empty_attempt_no_fake_entries():
    block = finalize_work_proofs([], not_run_reason="nothing ran")
    # specialists still search the (empty) inventory and show it;
    # phase agents get no entry without staging data.
    assert {a["agent_id"] for a in block["agents_without_work"]} == \
        {1, 2, 8, 9, 10, 11}
    assert all(e["records"] and e["checks"] for e in block["agents"])
    assert block["verification_status"] == "unverified"


def test_scanner_entry_mirrors_example_dataset():
    import run_bounty_16_cycles as runner
    bounty = {"bounty_id": "cantina:1", "bounty_title": "Agglayer",
              "bounty_platform": "cantina",
              "platform_url": "https://cantina.xyz/bounties/1",
              "scope_url": "https://cantina.xyz/bounties/1",
              "program_max_payout_usd": 250000,
              "_work_proofs": []}
    target = {
        "repo_url": "https://github.com/example/agglayer",
        "repo_commit": "deadbeef", "chain": "Ethereum",
        "chain_id": 1, "rpc_url": "https://ethereum-rpc.publicnode.com",
        "asset_class": "smart_contract",
        "source_files": [{"path": "contracts/Bridge.sol"}],
        "source_fetch_status": "ok",
        "in_scope_addresses": ["0xABC"],
        "structured_scope": [{
            "name": "Bridge", "chain": "Ethereum", "chain_id": 1,
            "address": "0xABC",
            "explorer_url": "https://etherscan.io/address/0xABC",
            "onchain_verification": {
                "rpc_endpoint": "https://ethereum-rpc.publicnode.com",
                "block_number": 123, "has_bytecode": True,
                "bytecode_size_bytes": 999,
                "native_balance_wei": "0",
                "is_eip1967_proxy": False,
                "eip1967_implementation": None}}],
        "onchain_verified_count": 1,
    }
    entry = runner._wp(bounty, 1, "scan_pick",
                       **runner._scanner_work(bounty, target))
    assert entry["sources"]["program_scope"]
    assert "bytecode" in entry["verification_method"]
    program = entry["records"]["programs"][0]
    assert program["program_name"] == "Agglayer"
    contract = program["contracts"][0]
    assert contract["address"] == "0xABC"
    assert contract["onchain_verification"]["block_number"] == 123
    assert contract["onchain_verification"]["has_bytecode"] is True
    assert entry["records"]["summary"]["contract_count"] == 1
    assert verify_work_proof(entry)["status"] == "verified"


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
    runner._wp(bounty, 1, "scan_pick",
               **runner._scanner_work(
                   bounty, {"repo_url": "", "source_files": []}))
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
    assert payload["work_proof"]["agents_without_work"] == []
    assert all("status" not in e
               for e in payload["work_proof"]["agents"])
    assert all(e["records"] and e["checks"]
               for e in payload["work_proof"]["agents"])
    # triple verification records actual state, not canned strings
    assert "work-proof" in payload["triple_verification"][0]["check"]
