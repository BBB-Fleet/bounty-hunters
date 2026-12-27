"""Fix34: verified-source specialist fetch, source-state dedupe,
attemptable consistency, Accountant 7th specialist pre-run math."""
import json

from agents.b2_1_scanner import (
    attemptable_reason, is_attemptable, reconcile_attemptable)
from agents.b2_2_accountant import accountant_pre_run_math_check
from core.role_pipeline import (
    DATASET_RECIPIENT_IDS, handoff_dataset_to_specialists,
    specialist_verify_and_pick)
from core.verified_source_fetch import (
    fetch_verified_source_files, source_state, source_state_key,
    verified_source_records)
import run_bounty_16_cycles as runner

ADDR = "0x00000000064Ecc11c97AC4a5551F279532Bf9E0D"


def _entry(provider="sourcify", status="verified"):
    return {"name": "Vault", "address": ADDR, "chain_id": 1,
            "explorer_url": f"https://etherscan.io/address/{ADDR}",
            "onchain_verification": {"has_bytecode": True},
            "source_verification": {"status": status,
                                    "provider": provider,
                                    "match": "exact_match"}}


def _sourcify_get(url):
    assert "fields=sources" in url
    return 200, json.dumps({
        "match": "exact_match", "chainId": "1", "address": ADDR,
        "sources": {"contracts/Vault.sol": {
            "content": "contract Vault { function withdraw() public {} }"}}})


def test_specialist_fetch_consumes_verified_source_record():
    out = fetch_verified_source_files([_entry()], get=_sourcify_get)
    assert out["state"] == "validated_ready"
    f = out["source_files"][0]
    assert f["source_provider"] == "sourcify"
    assert f["source_address"] == ADDR and f["chain_id"] == 1
    assert f["source_hash"] and "withdraw" in f["content"]
    rec = out["records"][0]
    assert rec["validated"] and rec["source_hash"]


def test_fetch_rejects_address_mismatch():
    def bad(url):
        return 200, json.dumps({
            "match": "exact_match", "chainId": "1",
            "address": "0x1111111111111111111111111111111111111111",
            "sources": {"A.sol": {"content": "contract A {}"}}})
    out = fetch_verified_source_files([_entry()], get=bad)
    assert out["source_files"] == []
    assert out["state"] == "available_not_retrieved"


def test_fetch_routescan_standard_json():
    entry = _entry(provider="routescan")
    def get(url):
        if "routescan" in url:
            return 200, json.dumps({"result": [{
                "ContractName": "Vault",
                "SourceCode": "{{" + json.dumps({"sources": {
                    "Vault.sol": {"content": "contract Vault {}"}}}) + "}}"}]})
        return 404, ""
    out = fetch_verified_source_files([entry], get=get)
    assert out["state"] == "validated_ready"
    assert out["records"][0]["provider"] == "routescan"


def test_four_source_states():
    assert source_state() == "no_source"
    assert source_state(verified_records=[{"address": ADDR}]) == \
        "available_not_retrieved"
    assert source_state(source_files=[{"content": "x"}],
                        retrieved_validated=False) == \
        "retrieved_not_validated"
    assert source_state(source_files=[{"content": "x"}],
                        retrieved_validated=True) == "validated_ready"


def test_dedupe_changed_source_state_not_skipped():
    prior = [{"does_not_count_toward_attempt_cap": True,
              "outcome_kind": "not_applicable_no_source",
              "attempt_count": 1, "repo_url": "",
              "source_fetch_status": "no_repo"}]
    # Legacy NA, now verified source available -> changed, no skip
    target = {"repo_url": "", "source_fetch_status": "no_repo",
              "source_state": "available_not_retrieved",
              "source_state_key": "newkey", "source_files": []}
    assert runner._prior_na_same_state(prior, target) is None
    # Identical key -> skip without burning try
    prior[0]["source_state_key"] = "samekey"
    target["source_state_key"] = "samekey"
    target["source_state"] = "no_source"
    assert runner._prior_na_same_state(prior, target) is prior[0]
    # Validated source now -> never same-state NA
    target["source_files"] = [{"path": "Vault.sol", "content": "x"}]
    assert runner._prior_na_same_state(prior, target) is None


def test_source_state_key_changes_with_verified_record():
    base = dict(repo_url="", fetch_status="no_repo", state="no_source")
    k1 = source_state_key(**base)
    k2 = source_state_key(
        **{**base, "state": "available_not_retrieved"},
        verified_records=verified_source_records(
            {"structured_scope": [_entry()]}))
    assert k1 != k2


def test_kiln_attemptable_flag_reason_agree():
    bounty = {
        "platform_url": "https://cantina.xyz/bounties/kiln",
        "repo_url": "https://github.com/kilnfi/staking-contracts",
        "repo_source_status": "fetch_failed",
        "repo_source_reason": "GitHub API 404: repo not found",
        "vulnerability_type": "smart_contract_audit",
        "structured_scope": [_entry(status="unknown")],
    }
    reconcile_attemptable(bounty)
    assert bounty["attemptable"] is True
    assert bounty["attemptable_reason"].startswith("attemptable")
    assert bounty["attemptable_consistent"] is True
    assert "repo fetch failed" in bounty["attemptable_reason"]


def test_attemptable_consistency_across_shapes():
    shapes = [
        {"platform_url": "https://x", "repo_url": "https://github.com/a/b",
         "repo_source_status": "fetch_failed",
         "vulnerability_type": "smart_contract_audit"},
        {"platform_url": "https://x",
         "vulnerability_type": "smart_contract_audit",
         "structured_scope": [_entry()]},
        {"platform_url": "https://x",
         "vulnerability_type": "smart_contract_audit"},
    ]
    for b in shapes:
        reconcile_attemptable(b)
        assert b["attemptable_reason"].startswith("attemptable") == \
            b["attemptable"]
        assert is_attemptable(b) == b["attemptable"]
        assert attemptable_reason(b) == b["attemptable_reason"]


def test_accountant_seventh_specialist_gets_dataset():
    assert DATASET_RECIPIENT_IDS == (2, 3, 4, 5, 6, 7, 8)
    bounty = {"bounty_id": "immunefi:vault", "bounty_title": "Vault",
              "platform_url": "https://immunefi.com/vault",
              "repo_url": "https://github.com/a/vault",
              "vulnerability_type": "smart_contract_audit",
              "structured_scope": [_entry()]}
    handoff = handoff_dataset_to_specialists([bounty])
    assert handoff["recipient_agent_ids"] == [2, 3, 4, 5, 6, 7, 8]
    assert handoff["accountant_recipient"] is True
    assert bounty["accountant_gets_dataset"] is True
    picked = specialist_verify_and_pick([bounty], handoff["dataset"])
    assert picked["recipient_agent_ids"] == [2, 3, 4, 5, 6, 7, 8]
    assert picked["accountant_recipient"] is True
    assert 2 in [p["agent_id"] for p in picked["per_specialist"]]
    verifs = picked["picks"][0]["specialist_verifications"]
    assert 2 in [v["agent_id"] for v in verifs]


def test_accountant_pre_run_math_check_fixes_before_run():
    poc = (
        "import json\n"
        "gain = 5\nloss = 10\n"
        "print('SIM_VALUE ' + json.dumps({'value': gain, "
        "'role': 'attacker_gain'}))\n"
        "print('SIM_VALUE ' + json.dumps({'kind': 'wei', "
        "'decimals': 6, 'value': loss, 'role': 'victim_loss', "
        "'computed_from': 'withdraw(amount)'}))\n")
    out = accountant_pre_run_math_check(
        poc, {"target_function": "withdraw"}, {})
    assert out["checked_before_run"] is True
    assert out["roles_present"] == ["gain", "loss"]
    assert out["poc_changed"] is True
    assert "'kind': 'wei'" in out["poc_code"]
    assert "'computed_from': 'withdraw(inputs)'" in out["poc_code"]
    assert "'decimals': 18" in out["poc_code"]
    assert out["math_precheck_passed"] is True


def test_accountant_pre_run_names_missing_pair_not_fabricated():
    poc = "print('SIM_VALUE {}')\n"
    out = accountant_pre_run_math_check(poc, {}, {})
    assert out["math_precheck_passed"] is False
    assert out["problems"]
