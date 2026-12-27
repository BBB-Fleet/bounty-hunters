"""Fix25 (Blade Dec 20 2026): 11-agent redesign.

No Agent 12, no Agent 99. Watchdog = asset/wallet security.
Broadcaster posts status/findings to Neon/dashboard only and helps
Scanner with Closer. Scanner checks all 12 sites + Fleet 1 market
data. Accountant verifies math and hands out bounties to 3-8.
Each agent own chained SHA-256. Verified 3x Boss/Accountant/Closer;
Closer submits to Neon. Fleet 2 never denies: PASS / POSSIBLE /
UNSURE / MORE_RESEARCH_REQUIRED; Fleet 1 approves/denies.
"""
import asyncio
import json
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for _n in ("aiohttp", "asyncpg", "dotenv", "fpdf"):
    try:
        __import__(_n)
    except ImportError:
        sys.modules[_n] = types.ModuleType(_n)
if not hasattr(sys.modules["aiohttp"], "ClientTimeout"):
    sys.modules["aiohttp"].ClientTimeout = lambda total=None: None
    sys.modules["aiohttp"].ClientSession = object
if not hasattr(sys.modules["dotenv"], "load_dotenv"):
    sys.modules["dotenv"].load_dotenv = lambda *a, **k: None
if not hasattr(sys.modules["fpdf"], "FPDF"):
    sys.modules["fpdf"].FPDF = object
    _e = types.ModuleType("fpdf.enums"); _e.XPos = _e.YPos = object
    sys.modules["fpdf.enums"] = _e

from core.agent_chain import (AGENT_NAMES, AgentHashChain, seal_package,
                              triple_verify, verify_chain, verify_seal)
from core.bounty_comms import AgentComms
from core.bounty_shared_config import AGENTS, ATTEMPT_EPOCH
from core.fleet1_market_data import (apply_market_ranking,
                                     fetch_fleet1_market_summary,
                                     summarize_market_rows)
from core.fleet2_outcome import (FLEET2_OUTCOMES,
                                 classify_fleet2_outcome)
from agents import b2_1_scanner as scanner
from agents import b2_2_accountant as accountant
from agents import b2_8_watchdog as watchdog
from agents import b2_9_broadcaster as broadcaster
from agents import b2_11_closer as closer
import run_bounty_16_cycles as runner


class RosterTest(unittest.TestCase):
    def test_no_agent_12_or_99_anywhere(self):
        self.assertEqual(sorted(AGENTS), list(range(1, 12)))
        self.assertEqual(sorted(AGENT_NAMES), list(range(1, 12)))
        self.assertEqual(ATTEMPT_EPOCH, "fix27")
        for bad in (12, 99):
            with self.assertRaises(ValueError):
                AgentComms(bad, "ghost")
            with self.assertRaises(ValueError):
                AgentHashChain("x").record(bad, "move")
            with self.assertRaises(ValueError):
                AgentComms(11, "B2 Closer").for_agent(bad, "ghost")
        # Stub file exists (snapshot push cannot delete) but is inert.
        import agents.b2_12_evidence as stub
        self.assertTrue(stub.REMOVED)
        self.assertFalse(hasattr(stub, "run"))
        # Runner never imports/instantiates 12 or 99.
        src = open(runner.__file__).read()
        self.assertNotIn("b2_12", src)
        self.assertNotIn("agent_id=99", src)
        self.assertNotIn("run_b2_evidence", src)

    def test_comms_attributed_to_actual_agent(self):
        base = AgentComms(11, "B2 Closer")
        view = base.for_agent(1, "B2 Scanner")
        self.assertEqual((base.agent_id, view.agent_id), (11, 1))


class HashChainTest(unittest.TestCase):
    def test_each_agent_own_chained_hash(self):
        chain = AgentHashChain("immunefi:x")
        e1 = chain.record(1, "scan_pick", {"platform": "immunefi"})
        e2 = chain.record(2, "assign_bounty", {"author_agent_id": 7})
        e3 = chain.record(7, "draft_poc", {"poc_hash": "a" * 64})
        self.assertEqual(e2["prev_hash"], e1["sha256_hash"])
        self.assertEqual(e3["prev_hash"], e2["sha256_hash"])
        self.assertEqual(len({e["sha256_hash"] for e in (e1, e2, e3)}), 3)
        self.assertTrue(verify_chain(chain.entries)["verified"])
        tampered = json.loads(json.dumps(chain.entries))
        tampered[1]["detail"]["author_agent_id"] = 3
        self.assertFalse(verify_chain(tampered)["verified"])

    def test_triple_verification_three_distinct_agents(self):
        chain = AgentHashChain("x")
        chain.record(1, "scan_pick")
        records = triple_verify(chain, {"bounty_id": "x"},
                                checks={2: "acct", 10: "boss", 8: "watchdog"})
        # Fix32: Accountant+Boss+Watchdog math/work/sealed.
        self.assertEqual([r["agent_id"] for r in records], [2, 10, 8])
        self.assertEqual(len({r["sha256_hash"] for r in records}), 3)
        self.assertEqual(len({r["subject_hash"] for r in records}), 1)
        self.assertTrue(verify_chain(chain.entries)["verified"])

    def test_sealing_only_accountant_boss_watchdog(self):
        os.environ["EVIDENCE_SIGNING_KEY"] = "22" * 32
        try:
            for signer in (2, 8, 10):
                seal = seal_package({"bounty_id": "x"},
                                    AgentHashChain("x"),
                                    signer_agent_id=signer)
                self.assertTrue(verify_seal(seal)["verified"])
            for signer in (1, 3, 9, 11, 12, 99):
                with self.assertRaises(ValueError):
                    seal_package({"bounty_id": "x"}, AgentHashChain("x"),
                                 signer_agent_id=signer)
        finally:
            os.environ.pop("EVIDENCE_SIGNING_KEY", None)


class OutcomeTest(unittest.TestCase):
    def test_theory_no_poc_is_unsure_never_denied(self):
        out = classify_fleet2_outcome(
            "NO REAL POC: grounded hypothesis, no simulation",
            analysis={"grounded": True, "simulation_poc": ""})
        self.assertEqual(out["fleet2_outcome"], "UNSURE")
        self.assertEqual(out["status"], "FLEET2_UNSURE")

    def test_scope_and_cap_more_research(self):
        for reason, kind in (
                ("Scope violation: no published in-scope list", None),
                ("LLM_CAP_EXHAUSTED: rate limit", "llm_cap_exhausted"),
                ("no source fetched", "not_applicable_no_source")):
            out = classify_fleet2_outcome(reason, outcome_kind=kind)
            self.assertEqual(out["fleet2_outcome"],
                             "MORE_RESEARCH_REQUIRED", reason)

    def test_grounded_evidence_gate_fail_is_possible(self):
        out = classify_fleet2_outcome(
            "EVM math not verified",
            analysis={"grounded": True, "simulation_poc": "assert 1"},
            trial_results=[{"passed": True}, {"passed": False}])
        self.assertEqual(out["fleet2_outcome"], "POSSIBLE")

    def test_outcomes_are_exactly_four(self):
        self.assertEqual(FLEET2_OUTCOMES,
                         ("PASS", "POSSIBLE", "UNSURE",
                          "MORE_RESEARCH_REQUIRED"))


class ScannerTest(unittest.TestCase):
    def test_all_12_sites_checked_with_status(self):
        checks = scanner.source_checks()
        self.assertEqual(len(checks), 12)
        live = [c["key"] for c in checks if c["status"] == "live"]
        skipped = {c["key"]: c["skip_reason"]
                   for c in checks if c["status"] == "skipped"}
        self.assertEqual(sorted(live), ["bountiesalert", "bugcrowd",
                                        "code4rena", "disclose",
                                        "immunefi", "sherlock"])
        self.assertEqual(sorted(skipped),
                         ["disclose_x", "hackerone", "huntbug",
                          "huntbug_discord", "openbugbounty",
                          "openbugbounty_telegram"])
        self.assertTrue(all(skipped.values()))

    def test_fleet1_market_data_ranks_and_records(self):
        summary = summarize_market_rows(
            [{"symbol": "AAVE", "chain": "ethereum"},
             {"symbol": "SOL", "protocol": "raydium"}],
            table="bbb_market_data")
        bounties = [
            {"bounty_id": "immunefi:aave", "bounty_title": "Aave",
             "platform": "immunefi", "priority_score": 10.0,
             "scope": ["aave lending"], "asset_names": []},
            {"bounty_id": "immunefi:zzz", "bounty_title": "Zzz",
             "platform": "immunefi", "priority_score": 10.0,
             "scope": [], "asset_names": []},
        ]
        apply_market_ranking(bounties, summary)
        self.assertGreater(bounties[0]["priority_score"],
                           bounties[1]["priority_score"])
        self.assertEqual(bounties[0]["fleet1_market_data"]["table"],
                         "bbb_market_data")
        self.assertIn("aave",
                      bounties[0]["fleet1_market_data"]["matched_tokens"])

    def test_market_data_degrades_without_neon(self):
        summary = asyncio.run(fetch_fleet1_market_summary(None))
        self.assertFalse(summary["available"])
        self.assertIn("listing data alone", summary["reason"])

    def test_broadcaster_and_closer_help_scanner(self):
        bounty = {"bounty_id": "immunefi:x", "bounty_title": "X",
                  "platform": "immunefi",
                  "platform_url": "https://immunefi.com/x",
                  "repo_url": "https://github.com/acme/contracts",
                  "scope": ["Vault"], "asset_names": []}
        enrich = broadcaster.discovery_enrichment(bounty)
        self.assertEqual(enrich["destination"], "neon_dashboard_only")
        self.assertEqual(enrich["enriched_by_agent_id"], 9)
        hint = closer.scope_verification_hint(bounty)
        self.assertTrue(hint["scope_hint_verifiable"])
        self.assertEqual(hint["checked_by_agent_id"], 11)
        status = broadcaster.status_summary(
            [{"fleet2_outcome": "PASS"}, {"fleet2_outcome": "UNSURE"}])
        self.assertEqual(status["fleet2_outcome_counts"]["PASS"], 1)
        self.assertEqual(status["destination"], "neon_dashboard_only")


class AccountantWatchdogTest(unittest.TestCase):
    def test_accountant_seventh_specialist_gets_dataset_no_assign_others(self):
        # Fix34 (Blade Dec 27): 7 specialists 2-8 get whole dataset;
        # Accountant included, assigns nothing to others.
        bounties = [
            {"bounty_id": "immunefi:bridge", "bounty_title": "Bridge",
             "vulnerability_type": "cross_chain_bridge",
             "repo_url": "https://github.com/acme/bridge",
             "scope": ["cross-chain bridge relay"]},
            {"bounty_id": "immunefi:sol", "bounty_title": "Solana prog",
             "vulnerability_type": "solana_rust",
             "repo_url": "https://github.com/acme/sol",
             "scope": ["solana anchor program"]},
        ]
        with self.assertRaises(RuntimeError):
            accountant.assign_bounties(bounties)
        from core.role_pipeline import (
            handoff_dataset_to_specialists, specialist_verify_and_pick)
        handoff = handoff_dataset_to_specialists(bounties)
        self.assertEqual(handoff["recipient_agent_ids"],
                         [2, 3, 4, 5, 6, 7, 8])
        self.assertTrue(handoff["accountant_recipient"])
        picked = specialist_verify_and_pick(bounties, handoff["dataset"])
        self.assertEqual(picked["picked_count"], 2)
        self.assertEqual(bounties[1]["assigned_agent_id"], 6)
        for b in bounties:
            self.assertTrue(b["accountant_gets_dataset"])
            self.assertNotIn("accountant_assignment", b)

    def test_accountant_math_verification_phase(self):
        log = ('SIM_VALUE {"kind": "wei", "value": 500, '
               '"computed_from": "withdraw(1000)", '
               '"role": "attacker_gain"}\n'
               'SIM_VALUE {"kind": "wei", "value": 500, '
               '"computed_from": "withdraw(1000)", '
               '"role": "victim_loss"}\n')
        res = asyncio.run(accountant.run(None, {"execution_log": log}))
        self.assertTrue(res["math_verified"], res)

    def test_watchdog_asset_security_refuses_keys_network(self):
        bad = watchdog.security_validate_draft(
            "import socket\nprivate_key = 'x'\n")
        self.assertFalse(bad["security_validated"])
        self.assertEqual(bad["fleet2_outcome_if_refused"],
                         "MORE_RESEARCH_REQUIRED")
        good = watchdog.security_validate_draft(
            "gain = 1000 - 400\nassert gain > 0\n")
        self.assertTrue(good["security_validated"])
        self.assertFalse(good["asset_security"]["wallet_keys_in_sandbox"])


class StageOutcomeTest(unittest.TestCase):
    def test_payload_chain_triple_verify_no_12_99(self):
        saved = []

        class Comms:
            async def save_to_handoff(self, sub):
                saved.append(sub)

        bounty = {"bounty_id": "immunefi:acme", "bounty_title": "Acme",
                  "bounty_platform": "immunefi",
                  "platform_url": "https://immunefi.com/bug-bounty/acme/",
                  "repo_url": "https://github.com/acme/contracts"}
        target = {"repo_url": bounty["repo_url"], "chain": "ethereum",
                  "asset_class": "smart_contract",
                  "source_fetch_status": "fetched", "source_files": []}
        outcome = asyncio.run(runner._stage_outcome(
            Comms(), bounty, target,
            "NO REAL POC: theory, no PoC",
            poc_code="# NO REAL POC\n", attempt_count=1,
            analysis={"grounded": True, "simulation_poc": ""},
            source_analysis={"grounded": True, "simulation_poc": ""}))
        payload = saved[0]["submission_payload"]
        self.assertEqual(outcome["fleet2_outcome"], "UNSURE")
        self.assertEqual(saved[0]["status"], "FLEET2_UNSURE")
        self.assertEqual(payload["fleet2_outcome"], "UNSURE")
        self.assertIn("fleet1_review_category", payload)
        self.assertEqual(
            [v["agent_id"] for v in payload["triple_verification"]],
            [2, 10, 8])  # Fix32 trio
        self.assertTrue(payload["accountant_gets_dataset"])
        self.assertIn("closer_watchdog_completion", payload)
        self.assertIn("watchdog_leak_check", payload)
        self.assertEqual(payload["submitted_to_neon_by_agent_id"], 11)
        chain = payload["agent_hash_chain"]
        self.assertTrue(verify_chain(chain)["verified"])
        agent_ids = {e["agent_id"] for e in chain}
        self.assertNotIn(12, agent_ids)
        self.assertNotIn(99, agent_ids)
        self.assertNotIn("DENIED ATTEMPT",
                         saved[0]["formatted_submission"])
        self.assertIn("FLEET 2 UNSURE", saved[0]["formatted_submission"])
        json.dumps(payload)  # Neon jsonb shape


if __name__ == "__main__":
    unittest.main()
