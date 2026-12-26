"""Fix31: Scanner dataset output + verified-source eligibility."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

from core.scanner_dataset import (build_dataset, check_blockscout,
                                  enrich_verified_source, verify_source)
from core.doability import verified_source_scope
from agents.b2_1_scanner import attemptable_reason, is_attemptable

ADDR = "0x" + "ab" * 20
ADDR2 = "0x" + "cd" * 20


def _bounty(platform="cantina", repo="", verified=False, unknown=False):
    sv = {"status": "verified" if verified else
          "unknown" if unknown else "not_verified",
          "provider": "sourcify" if verified else None}
    contract = {"name": "Vault", "chain": "Ethereum Mainnet",
                "chain_id": 1, "address": ADDR,
                "address_as_listed": ADDR,
                "explorer_url": f"https://etherscan.io/address/{ADDR}",
                "scope_source_url": None, "scope_added_at": None,
                "listed_in_official_scope": True,
                "onchain_verification": {"has_bytecode": True,
                                         "block_number": 123},
                "source_verification": sv}
    return {"platform": platform, "program_slug": "x",
            "platform_url": "https://cantina.xyz/bounties/x",
            "program_url": "https://cantina.xyz/bounties/x",
            "repo_url": repo, "vulnerability_type": "smart_contract_audit",
            "structured_scope": [{"name": "Vault", "address": ADDR,
                                  "chain_id": 1,
                                  "explorer_url": contract["explorer_url"],
                                  "onchain_verification":
                                      contract["onchain_verification"],
                                  "source_verification": sv}],
            "scope_onchain": {
                "program_name": "X", "platform": "Cantina",
                "program_slug": "x", "program_url": "u", "scope_url": "u",
                "status": "active", "contracts": [contract],
                "repo_candidates": [repo] if repo else []}}


def test_verified_source_attemptable_without_repo():
    b = _bounty(verified=True)
    assert verified_source_scope(b)
    assert is_attemptable(b)
    assert "verified-source" in attemptable_reason(b)


def test_unknown_source_not_attemptable_by_itself():
    b = _bounty(unknown=True)
    b["structured_scope"][0]["onchain_verification"] = {}
    b["scope_onchain"]["contracts"][0]["onchain_verification"] = {}
    assert not verified_source_scope(b)
    assert not is_attemptable(b)


def test_blockscout_403_is_unknown_not_unverified():
    out = check_blockscout(8453, ADDR, get=lambda url: (403, "cf"))
    assert out["status"] == "unknown"


def test_sourcify_verified_and_routescan_fallback():
    def get(url):
        if "sourcify" in url:
            return 200, json.dumps({"match": "exact_match",
                                    "creationMatch": "exact_match",
                                    "runtimeMatch": "exact_match"})
        raise AssertionError(url)
    assert verify_source(1, ADDR, get)["status"] == "verified"

    def get2(url):
        if "sourcify" in url:
            return 404, "{}"
        if "routescan" in url:
            return 200, json.dumps({"result": [{
                "SourceCode": "contract X{}", "ContractName": "X"}]})
        return 403, "cf"
    out = verify_source(43114, ADDR, get2)
    assert out["status"] == "verified" and out["provider"] == "routescan"


def test_dataset_schema_and_tally_and_hackenproof_unavailable():
    bounties = [_bounty(verified=True),
                _bounty(repo="https://github.com/acme/vault")]
    ds = build_dataset(bounties, {"hackenproof": {"http_status": 403}},
                       generated_at="2026-12-26T00:00:00Z")
    for key in ("dataset", "generated_at_utc", "purpose", "sources",
                "verification_method", "platform_totals", "programs",
                "summary"):
        assert key in ds, key
    prog = ds["programs"][0]
    for key in ("program_name", "platform", "contracts",
                "chains_verified", "has_public_repo",
                "verified_source_contract_count"):
        assert key in prog, key
    assert prog["chains_verified"] == ["Ethereum Mainnet (1)"]
    assert prog["contracts"][0]["onchain_verification"]["has_bytecode"]
    assert prog["contracts"][0]["source_verification"]["status"] == \
        "verified"
    tally = ds["summary"]["repo_or_verified_source"]
    assert tally["programs_repo_or_verified_source"] == 2
    assert tally["programs_verified_source_only"] == 1
    assert ds["platform_totals"]["HackenProof"]["status"] == "unavailable"
    assert ds["platform_totals"]["HackenProof"]["active"] is None
    assert ds["summary"]["program_count"] == 2
    assert ds["summary"]["contract_count"] == 2


def test_enrich_mirrors_into_structured_scope():
    b = _bounty()
    del b["scope_onchain"]["contracts"][0]["source_verification"]
    del b["structured_scope"][0]["source_verification"]
    n = enrich_verified_source(
        [b], get=lambda url: (200, json.dumps({"match": "match"}))
        if "sourcify" in url else (403, "cf"))
    assert n == 1
    assert b["structured_scope"][0]["source_verification"]["status"] \
        == "verified"
    assert is_attemptable(b)


def test_runner_normalize_carries_verified_source_gate():
    from run_bounty_16_cycles import normalize_scanner_output
    b = _bounty(verified=True)
    b.update({"bounty_id": "cantina:x", "bounty_title": "X",
              "attemptable": True,
              "specialist_match": {"agent_id": 7,
                                   "specialist": "minter",
                                   "reason": "evm"}})
    norm = normalize_scanner_output([b])[0]
    assert norm["structured_scope"][0]["source_verification"][
        "status"] == "verified"
    assert norm["scope_onchain"]["contracts"]
    assert is_attemptable(norm)
