"""Fix36: correction loop generalized to the whole system.

Blade Dec 28: correction loop is whole-system, not one program.
Fixtures span Immunefi/Ethereum, Cantina/Arbitrum, and
Sherlock/Solana+EVM. Nothing here submits to any platform.
"""
import asyncio
import os
import tempfile
from unittest import mock

from core.correction_loop import (
    RETURNED_FOR_CORRECTION, correction_cap, correction_eligible,
    correction_notes, plan_correction_pickup,
    format_return_owner, parse_return_owner,
    route_correction_owner, sanitize_review_category,
    wording_fields)
from core.platform_completeness import platform_completeness
from core.bounty_comms import AgentComms
import json
from core.denial_category import classify_denial
from core.fleet2_outcome import classify_fleet2_outcome, pass_outcome
from core import foundry_runner
from core.foundry_runner import (
    derive_verified_source_remappings, prepare_verified_source)
import run_bounty_16_cycles as runner

# (platform, chain, bounty_id) fixtures — eligibility must not
# depend on any of these.
PROGRAMS = [
    ("Immunefi", "ethereum", "immunefi:eth-vault"),
    ("Cantina", "arbitrum", "cantina:arb-perp"),
    ("Sherlock", "solana", "sherlock:sol-vault"),
    ("Sherlock", "ethereum", "sherlock:evm-lending"),
]


def _no_denial(fields):
    for value in fields.values():
        assert value != "DENIED_EVIDENCE", fields
        assert value != "DENIED_SCOPE", fields


def test_eligibility_any_program_platform_chain():
    for platform, chain, _bid in PROGRAMS:
        for outcome in ("POSSIBLE", "MORE_RESEARCH_REQUIRED"):
            w = wording_fields(outcome)
            assert w["finding_status"] == outcome, (platform, chain)
            assert w["evidence_validation"] == "FAILED"
            assert w["approval"] == "NOT_GRANTED"
            assert w["fleet1_review_category"] == RETURNED_FOR_CORRECTION
            assert w["correction_eligible"] is True
            _no_denial(w)
        # Incomplete / evidence-failed / platform-incomplete.
        assert correction_eligible("PASS", gate_passed=True,
                                   platform_complete=False)
        assert correction_eligible("PASS", evidence_failed=True)
        assert correction_eligible("SOME_INCOMPLETE_STATE",
                                   incomplete=True)
        w = wording_fields("PASS", gate_passed=True,
                           platform_complete=False)
        assert w["finding_status"] == "PASS"
        assert w["evidence_validation"] == "INCOMPLETE"
        assert w["fleet1_review_category"] == RETURNED_FOR_CORRECTION
        # PASS + gate + platform-complete is ready, not returned.
        w = wording_fields("PASS", gate_passed=True,
                           platform_complete=True)
        assert w["evidence_validation"] == "PASSED"
        assert w["approval"] == "PENDING_FLEET1_REVIEW"
        assert w["fleet1_review_category"] == "READY_FOR_REVIEW"
        assert w["correction_eligible"] is False
        # UNSURE / NO REAL POC unchanged: not returned, not denied,
        # even when flagged incomplete.
        for outcome in ("UNSURE", "NO REAL POC", "NO_REAL_POC"):
            w = wording_fields(outcome, incomplete=True,
                               evidence_failed=True)
            assert w["correction_eligible"] is False, outcome
            assert w["fleet1_review_category"] != RETURNED_FOR_CORRECTION
            _no_denial(w)
        assert wording_fields("UNSURE")["fleet1_review_category"] == "UNSURE"


def test_classify_outcomes_never_render_denial():
    cases = [
        # grounded evidence, gate failed -> POSSIBLE -> returned
        (dict(reason="foundry gate not verified",
              analysis={"grounded": True, "simulation_poc": "x"},
              trial_results=[{"passed": True}]), "POSSIBLE",
         RETURNED_FOR_CORRECTION),
        # scope/source unverifiable -> MRR -> returned
        (dict(reason="no source: scope violation, chain unknown",
              analysis={"grounded": False}), "MORE_RESEARCH_REQUIRED",
         RETURNED_FOR_CORRECTION),
        # theory, no PoC -> UNSURE, unchanged
        (dict(reason="theory only",
              analysis={"grounded": False, "confidence": 0.4}),
         "UNSURE", "UNSURE"),
    ]
    for platform, chain, _bid in PROGRAMS:
        for kwargs, outcome, category in cases:
            out = classify_fleet2_outcome(
                category={"denial_category": "DENIED_EVIDENCE"},
                **kwargs)
            assert out["fleet2_outcome"] == outcome, (platform, chain)
            assert out["fleet1_review_category"] == category
            assert out["denial_category"] == category
            assert out["finding_status"] == outcome
            assert out["approval"] == "NOT_GRANTED"
            _no_denial(out)
    out = pass_outcome()
    assert out["fleet1_review_category"] == "READY_FOR_REVIEW"
    _no_denial(out)
    # classify_denial itself no longer emits a denial for a
    # failed validation (scope or evidence), on any chain.
    for reason in ("scope violation: no in-scope address",
                   "no trials ran", "fidelity gate failed"):
        c = classify_denial(reason)
        assert c["denial_category"] == RETURNED_FOR_CORRECTION, reason
        assert c["validity_status"] == "not_disproven"
    # Legacy labels sanitize onto the loop.
    assert sanitize_review_category(
        "DENIED_EVIDENCE", "POSSIBLE") == RETURNED_FOR_CORRECTION
    assert sanitize_review_category(
        "DENIED_SCOPE", "MORE_RESEARCH_REQUIRED") == RETURNED_FOR_CORRECTION
    assert sanitize_review_category("DENIED_EVIDENCE", "UNSURE") == "UNSURE"
    n = correction_notes(["platform form field missing"],
                         finding_status="MORE_RESEARCH_REQUIRED")
    assert "MORE_RESEARCH_REQUIRED" in n and "not a denial" in n


def test_report_and_payload_wording_split():
    for platform, chain, bid in PROGRAMS:
        bounty = {"bounty_id": bid, "bounty_title": f"{platform} prog",
                  "bounty_platform": platform,
                  "platform_url": "https://example.invalid/prog",
                  "repo_url": ""}
        for outcome, category in (
                ("POSSIBLE", RETURNED_FOR_CORRECTION),
                ("MORE_RESEARCH_REQUIRED", RETURNED_FOR_CORRECTION),
                ("UNSURE", "UNSURE")):
            md = runner._outcome_formatted_submission(
                bounty, "gate not verified", "assert True", [],
                target={"chain": chain}, analysis={},
                fleet2_outcome=outcome)
            assert f"**Finding status:** {outcome}" in md
            assert "**Evidence validation:** FAILED" in md
            assert "**Approval:** NOT_GRANTED" in md
            assert category in md
            assert "DENIED_EVIDENCE" not in md
            assert "DENIED_SCOPE" not in md
            fields = runner._fleet1_payload_fields(
                analysis={}, verdict="FLEET2_" + outcome,
                verdict_reason="gate not verified",
                category={"denial_category": "DENIED_EVIDENCE",
                          "fleet1_review_category": "DENIED_EVIDENCE",
                          "review_category": "DENIED_EVIDENCE",
                          "outcome_category": "DENIED_EVIDENCE",
                          "validity_status": "not_disproven"},
                outcome=classify_fleet2_outcome(
                    reason=("foundry gate" if outcome == "POSSIBLE"
                            else "no source" if outcome != "UNSURE"
                            else "theory"),
                    analysis={"grounded": outcome == "POSSIBLE",
                              "simulation_poc": "x"},
                    trial_results=([{"passed": True}]
                                   if outcome == "POSSIBLE" else [])))
            assert fields["denial_category"] == category
            assert fields["fleet1_review_category"] == category
            assert fields["finding_status"] == outcome
            _no_denial(fields)


def _row(review_id, bid, note, platform="Immunefi"):
    return {"review_id": review_id, "bounty_id": bid,
            "bounty_title": bid, "bounty_platform": platform,
            "platform_url": "https://example.invalid/" + bid,
            "repo_url": "", "correction_notes": note,
            "payload": {"finding_status": "POSSIBLE"},
            "created_at": "2026-12-28T00:00:00"}


def test_pickup_cap_rule():
    assert correction_cap(16) == 5   # min(5, 16//3)
    assert correction_cap(15) == 5
    assert correction_cap(12) == 4
    assert correction_cap(6) == 2
    assert correction_cap(3) == 1
    assert correction_cap(2) == 1    # at least 1
    assert correction_cap(1) == 1
    assert correction_cap(None) == 5
    assert correction_cap(0) == 5


def test_pickup_all_rows_order_cap_dedupe():
    rows = [_row("REV-A1", PROGRAMS[0][2], "fix foundry proof"),
            _row("REV-A2", PROGRAMS[0][2], "add platform severity"),
            _row("REV-B1", PROGRAMS[1][2], "fix arb fork block",
                 platform="Cantina"),
            _row("REV-C1", PROGRAMS[2][2], "add solana poc",
                 platform="Sherlock"),
            _row("REV-D1", PROGRAMS[3][2], "complete sherlock form",
                 platform="Sherlock")]
    # 30 more returned rows must all be considered, not cut at 20.
    rows += [_row(f"REV-X{i}", f"immunefi:x{i}", f"note {i}")
             for i in range(30)]
    plan = plan_correction_pickup(rows, run_slots=16)
    assert plan["total_rows"] == 35
    assert plan["total_bounties"] == 34
    assert plan["cap"] == 5
    assert [g["bounty_id"] for g in plan["selected"]] == [
        PROGRAMS[0][2], PROGRAMS[1][2], PROGRAMS[2][2],
        PROGRAMS[3][2], "immunefi:x0"]  # oldest first, not reversed
    assert len(plan["queued"]) == 29     # remainder stay queued
    first = plan["selected"][0]
    assert first["review_ids"] == ["REV-A1", "REV-A2"]
    assert "fix foundry proof" in first["correction_notes"]
    assert "add platform severity" in first["correction_notes"]
    assert [h["review_id"] for h in first["correction_history"]] == [
        "REV-A1", "REV-A2"]
    # Smaller run -> smaller cap, new hunting keeps 2/3 of slots.
    plan = plan_correction_pickup(rows, run_slots=6)
    assert [g["bounty_id"] for g in plan["selected"]] == [
        PROGRAMS[0][2], PROGRAMS[1][2]]
    assert plan["queued"][0]["bounty_id"] == PROGRAMS[2][2]


def test_loop_pickup_cap_order_mark_all_no_starvation():
    returned = [
        {**_row("REV-A1", PROGRAMS[0][2], "fix foundry proof"),
         "return_owner_agent": 4, "submitting_agent_id": 4,
         "return_status": "RETURNED_FOR_CORRECTION"},
        _row("REV-A2", PROGRAMS[0][2], "add platform severity"),
        _row("REV-B1", PROGRAMS[1][2], "fix arb fork block",
             platform="Cantina"),
        _row("REV-C1", PROGRAMS[2][2], "add solana poc",
             platform="Sherlock"),
        _row("REV-D1", PROGRAMS[3][2], "complete sherlock form",
             platform="Sherlock"),
    ]
    marked, attempted, seen_prior, seen_routing = [], [], {}, {}

    class Comms:
        async def has_practice_row_today(self):
            return True

        async def get_returned_for_correction(self):
            return list(returned)

        async def mark_corrections_resubmitted(self, ids, new_id):
            marked.append((list(ids), new_id))

        async def save_pipeline_log(self, *a, **k):
            pass

        async def get_attempt_count(self, bounty_id):
            return 0

        async def get_prior_attempts(self, bounty_id):
            return []

    def new_bounty(bid):
        return {"bounty_id": bid, "bounty_title": bid,
                "platform": "Immunefi",
                "platform_url": "https://example.invalid/" + bid,
                "repo_url": "https://github.com/example/" + bid,
                "repo_source_status": "verified_source",
                "repo_source_verified": True,
                "specialist_match": {"agent_id": 3},
                "attemptable": True}

    # Queued corrections C/D are also in the scanner pool: they
    # must not be hunted fresh past the cap.
    pool = [new_bounty(PROGRAMS[2][2]), new_bounty(PROGRAMS[3][2])]
    pool += [new_bounty(f"immunefi:new{i}") for i in range(6)]

    async def scanner_fn(comms, cfg):
        return list(pool)

    async def process_fn(comms, bounty, n, attempt_count=None,
                         prior_attempts=None):
        attempted.append(bounty["bounty_id"])
        seen_routing[bounty["bounty_id"]] = (
            bounty.get("assigned_agent_id"),
            bounty.get("_correction_owner_agent_id"),
            bounty.get("_correction_routing"))
        seen_prior[bounty["bounty_id"]] = list(prior_attempts or [])
        return {"outcome": "pass", "fleet2_outcome": "PASS",
                "staged": True,
                "review_id": f"REV-NEW-{bounty['bounty_id']}"}

    async def no_sleep(_seconds):
        pass

    asyncio.run(runner.run_bounty_loop(
        comms=Comms(), scanner_fn=scanner_fn, process_fn=process_fn,
        sleep_fn=no_sleep, max_pools=1, max_bounties_per_run=6))
    # Cap = min(5, 6//3) = 2 corrections, oldest first, then new
    # hunting fills the remaining slots (no starvation).
    assert attempted == [PROGRAMS[0][2], PROGRAMS[1][2],
                         "immunefi:new0", "immunefi:new1",
                         "immunefi:new2", "immunefi:new3"], attempted
    # Every original row of the deduped bounty marked, after staging.
    assert marked == [(["REV-A1", "REV-A2"],
                       f"REV-NEW-{PROGRAMS[0][2]}"),
                      (["REV-B1"], f"REV-NEW-{PROGRAMS[1][2]}")], marked
    # Merged notes from both returned rows reach the rework.
    correction_prior = [p for p in seen_prior[PROGRAMS[0][2]]
                        if p.get("outcome") == RETURNED_FOR_CORRECTION]
    assert correction_prior
    assert "fix foundry proof" in correction_prior[0]["reason"]
    assert "add platform severity" in correction_prior[0]["reason"]
    assert correction_prior[0]["correction_review_ids"] == [
        "REV-A1", "REV-A2"]
    # Submitting specialist (agent 4) pulls their own return back.
    assert seen_routing[PROGRAMS[0][2]] == (
        4, 4, "submitting_specialist"), seen_routing


def test_generic_remappings_from_fetched_paths():
    files = [
        # Immunefi/Ethereum verified tree
        {"path": "verified/1/0xaaa/contracts/Vault.sol",
         "content": "contract Vault {}"},
        {"path": "verified/1/0xaaa/node_modules/@openzeppelin/"
                 "contracts/token/ERC20/ERC20.sol",
         "content": "contract ERC20 {}"},
        {"path": "lib/forge-std/src/Test.sol",
         "content": "contract Test {}"},
        # Cantina/Arbitrum verified tree, arbitrary scopes
        {"path": "verified/42161/0xbbb/@uniswap/v3-core/contracts/"
                 "UniswapV3Pool.sol", "content": "contract P {}"},
        {"path": "verified/42161/0xbbb/@acme/protocol-core/src/"
                 "Engine.sol", "content": "contract E {}"},
        {"path": "lib/solmate/src/tokens/ERC20.sol",
         "content": "contract S {}"},
        # Sherlock/EVM: scoped at root + plain lib layout
        {"path": "@chainlink/contracts/src/v0.8/Aggregator.sol",
         "content": "contract A {}"},
        {"path": "lib/openzeppelin-contracts/contracts/access/"
                 "Ownable.sol", "content": "contract O {}"},
        {"path": "lib/@solady/utils/LibString.sol",
         "content": "library L {}"},
    ]
    remaps = derive_verified_source_remappings(files)
    assert "@openzeppelin/contracts/=verified/1/0xaaa/node_modules/" \
           "@openzeppelin/contracts/" in remaps
    assert "@uniswap/v3-core/=verified/42161/0xbbb/@uniswap/v3-core/" \
        in remaps
    assert "@acme/protocol-core/=verified/42161/0xbbb/@acme/" \
           "protocol-core/" in remaps
    assert "@chainlink/contracts/=@chainlink/contracts/" in remaps
    assert "forge-std/=lib/forge-std/src/" in remaps
    assert "solmate/=lib/solmate/src/" in remaps
    assert "openzeppelin-contracts/=lib/openzeppelin-contracts/" in remaps
    assert "@solady/utils/=lib/@solady/utils/" in remaps
    # No program-specific marker is required for any of these.
    assert not any("layerzero" in r.lower() for r in remaps)


def test_verified_source_tree_any_no_repo_program():
    fixtures = [
        ("Immunefi", "ethereum", [
            {"path": "verified/1/0xaaa/contracts/Vault.sol",
             "content": "contract Vault {}"},
            {"path": "verified/1/0xaaa/@openzeppelin/contracts/"
                     "access/Ownable.sol",
             "content": "contract Ownable {}"}],
         "@openzeppelin/contracts/=verified/1/0xaaa/@openzeppelin/"
         "contracts/"),
        ("Cantina", "arbitrum", [
            {"path": "verified/42161/0xbbb/contracts/Perp.sol",
             "content": "contract Perp {}"},
            {"path": "lib/forge-std/src/Test.sol",
             "content": "contract Test {}"}],
         "forge-std/=lib/forge-std/src/"),
        ("Sherlock", "ethereum", [
            {"path": "contracts/Lending.sol",
             "content": "contract Lending {}"},
            {"path": "lib/solmate/src/utils/ReentrancyGuard.sol",
             "content": "contract G {}"}],
         "solmate/=lib/solmate/src/"),
    ]
    for platform, chain, files, expected in fixtures:
        work = tempfile.mkdtemp()
        with mock.patch.object(foundry_runner,
                               "_ensure_foundry_config",
                               return_value="test config"):
            proj, note = prepare_verified_source(files, work)
        assert proj, (platform, chain, note)
        toml = open(os.path.join(proj, "foundry.toml")).read()
        assert expected in toml, (platform, chain, toml)
        assert expected in note
    # Sherlock/Solana: no .sol verified source -> honest reason,
    # never assumed verified.
    proj, note = prepare_verified_source(
        [{"path": "programs/vault/src/lib.rs",
          "content": "pub fn f() {}"}], tempfile.mkdtemp())
    assert proj is None
    assert "gate unverified" in note and "none usable .sol" in note
    proj, note = prepare_verified_source([], tempfile.mkdtemp())
    assert proj is None and "gate unverified" in note


def test_ownership_routing_fallbacks():
    # Submitting specialist first.
    assert route_correction_owner(
        {"return_owner_agent": 6, "bounty_id": "sherlock:sol-vault"}
    ) == (6, "submitting_specialist", 6)
    # Owner recorded in payload (old rows).
    assert route_correction_owner(
        {"payload": {"poc_author_agent_id": 3}})[0] == 3
    # No owner -> domain specialist from capability match.
    agent_id, routing, owner = route_correction_owner(
        {"bounty_id": "immunefi:bridge-x",
         "bounty_title": "Cross-chain bridge vault",
         "bounty_platform": "Immunefi"})
    assert owner is None and routing in (
        "domain_specialist", "any_specialist")
    if routing == "domain_specialist":
        assert agent_id in (3, 4, 5, 6, 7)
    # Plan keeps owner through dedupe.
    plan = plan_correction_pickup([
        {**_row("REV-1", "immunefi:a", "n1"),
         "return_owner_agent": 5},
        _row("REV-2", "immunefi:a", "n2")], run_slots=16)
    assert plan["selected"][0]["return_owner_agent"] == 5
    assert plan["selected"][0]["review_ids"] == ["REV-1", "REV-2"]


def _fake_comms():
    comms = AgentComms(11, "B2 Closer")
    calls = []

    async def fake_execute(sql, *args):
        calls.append((sql, args))
        return "OK"

    comms._pg_execute = fake_execute
    return comms, calls


def test_neon_return_columns_migration_query_mark():
    comms, calls = _fake_comms()
    asyncio.run(comms.init_db())
    ddl = "\n".join(sql for sql, _ in calls)
    for col in ("submitting_agent_id", "return_status",
                "return_owner_agent", "return_reason",
                "returned_at", "resubmitted_at"):
        assert f"ADD COLUMN IF NOT EXISTS {col}" in ddl, col
    # Migration types match the live Neon contract exactly.
    assert "ADD COLUMN IF NOT EXISTS return_owner_agent TEXT" in ddl
    assert "ADD COLUMN IF NOT EXISTS returned_at TIMESTAMPTZ" in ddl
    assert "ADD COLUMN IF NOT EXISTS resubmitted_at TIMESTAMPTZ" in ddl
    # Pickup queries the dedicated column, old-row fallback kept.
    rows = [{"review_id": "REV-1", "bounty_id": "cantina:arb-perp",
             "bounty_title": "Arb", "bounty_platform": "Cantina",
             "platform_url": "https://example.invalid",
             "repo_url": "", "status": "FLEET2_POSSIBLE",
             "fleet1_review_notes": "", "payload": {},
             "attempt_count": 1, "submitting_agent_id": 4,
             "submitting_agent_name": "B2 Lender Specialist",
             "return_status": "RETURNED_FOR_CORRECTION",
             # Live Neon TEXT contract: backfilled bare name.
             "return_owner_agent": "B2 Lender Specialist",
             "return_reason": "missing: impact",
             "returned_at": None, "created_at": None}]
    seen = {}

    async def fake_fetch(sql, *args):
        seen["sql"] = sql
        return rows

    comms._pg_fetch = fake_fetch
    out = asyncio.run(comms.get_returned_for_correction())
    assert "return_status = 'RETURNED_FOR_CORRECTION'" in seen["sql"]
    assert "status = 'RETURNED_FOR_CORRECTION'" in seen["sql"]
    assert "FLEET2_CORRECTION_RESUBMITTED" in seen["sql"]
    assert out[0]["return_owner_agent"] == 4  # parsed from name
    assert out[0]["return_owner_agent_text"] == "B2 Lender Specialist"
    assert out[0]["correction_notes"] == "missing: impact"
    # Mark resubmitted writes the column + timestamp.
    calls.clear()
    assert asyncio.run(comms.mark_correction_resubmitted(
        "REV-1", "REV-2")) is True
    sql = calls[-1][0]
    assert "return_status = 'FLEET2_CORRECTION_RESUBMITTED'" in sql
    assert "resubmitted_at = NOW()" in sql
    assert "returned_at =" not in sql  # preserved, never restamped


def test_every_neon_row_records_submitting_specialist():
    comms, calls = _fake_comms()
    asyncio.run(comms.save_to_handoff({
        "review_id": "REV-X1", "bounty_platform": "Sherlock",
        "bounty_id": "sherlock:evm-lending",
        "bounty_title": "Lending", "status": "FLEET2_POSSIBLE",
        "poc_code": "contract PoC {}",
        "submission_payload": {"poc_author_agent_id": 7,
                               "fleet2_outcome": "POSSIBLE"}}))
    insert_sql, args = calls[-1]
    assert "submitting_agent_id" in insert_sql
    assert "return_status" in insert_sql
    assert "return_owner_agent" in insert_sql
    assert 7 in args  # submitting specialist recorded in columns
    # return_owner_agent column is TEXT 'agent_id:name' (live
    # Neon contract), never an int.
    assert "7:B2 Minter Specialist" in args
    payload = json.loads([a for a in args
                          if isinstance(a, str)
                          and "submitting_agent_id" in a][0])
    assert payload["submitting_agent_id"] == 7
    assert payload["return_owner_agent"] == "7:B2 Minter Specialist"
    assert payload["return_owner_agent_id"] == 7
    assert payload["return_status"] == "NONE"


def _complete_package(platform, bid):
    bounty = {"bounty_id": bid, "bounty_platform": platform,
              "platform_url": "https://example.invalid/prog",
              "scope_url": "https://example.invalid/scope",
              "repo_url": "https://github.com/example/prog",
              "structured_scope": ["0xabc in scope"]}
    analysis = {"hypothesis": "reentrancy drains vault",
                "impact": "attacker steals deposited funds",
                "recommendation": "add reentrancy guard",
                "target_file": "contracts/Vault.sol",
                "target_function": "withdraw",
                "severity": "HIGH", "grounded": True}
    return bounty, analysis


def test_platform_checklist_complete_vs_missing():
    for platform, chain, bid in PROGRAMS:
        bounty, analysis = _complete_package(platform, bid)
        check = platform_completeness(
            bounty, {"target_address": "0xabc"}, analysis,
            poc_code="contract PoC { function testX() public {} }",
            trial_results=[{"passed": True}])
        assert check["complete"] is True, (platform, check)
        assert check["returnable"] is False
        assert check["missing"] == []
        # Complete per platform -> not returnable / not returned.
        w = wording_fields("POSSIBLE", complete=check["complete"])
        assert w["correction_eligible"] is False
        assert w["fleet1_review_category"] == "READY_FOR_REVIEW"
        # Missing data -> exactly those items, returnable.
        broken = dict(analysis, impact="", severity="UNKNOWN")
        check = platform_completeness(
            bounty, {}, broken, poc_code="NO REAL POC",
            trial_results=[{"passed": False}])
        assert check["complete"] is False
        assert check["returnable"] is True
        assert "impact" in check["missing"]
        assert "poc_reproduction" in check["missing"]
        if platform in ("Immunefi", "Cantina", "Sherlock"):
            assert "severity_classification" in check["missing"]
        w = wording_fields("POSSIBLE", complete=check["complete"],
                           incomplete=True)
        assert w["fleet1_review_category"] == RETURNED_FOR_CORRECTION
    # Explicit program requirements from Scanner data are shown.
    bounty, analysis = _complete_package("Immunefi", PROGRAMS[0][2])
    bounty["requirements"] = ["PoC must use a fork at pinned block"]
    check = platform_completeness(
        bounty, {}, analysis, poc_code="contract PoC {}",
        trial_results=[{"passed": True}])
    keys = [i["key"] for i in check["items"]]
    assert "program_requirements_captured" in keys
    assert check["complete"] is True


def test_return_owner_text_contract_parse_both():
    # Fleet2 writes TEXT 'agent_id:name' consistently.
    assert format_return_owner(4) == "4:B2 Lender Specialist"
    assert format_return_owner(7, "B2 Minter Specialist") == \
        "7:B2 Minter Specialist"
    # Readers parse int, bare id, id:name, backfilled bare names.
    for value, expected in [
            (4, 4), ("4", 4), ("4:B2 Lender Specialist", 4),
            ("B2 Lender Specialist", 4),
            ("B2 Minter Specialist", 7), (None, None), ("", None)]:
        assert parse_return_owner(value) == expected, value
    # Routing works off a backfilled-name row.
    assert route_correction_owner(
        {"return_owner_agent": "B2 Minter Specialist"}) == (
        7, "submitting_specialist", 7)
    plan = plan_correction_pickup([
        {**_row("REV-1", "immunefi:a", "n1"),
         "return_owner_agent": "B2 Lender Specialist"}],
        run_slots=16)
    assert plan["selected"][0]["return_owner_agent"] == 4
    assert plan["selected"][0]["return_owner_agent_text"] == \
        "B2 Lender Specialist"
