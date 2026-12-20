"""Fix26: general intake/routing fixes (not tied to any one bounty)."""
import unittest

from core.doability import (preflight_with_fallback, route_by_source,
                            source_language_family)
from core.bounty_issue import pick_bounty_issue, parse_issue_url
from core.fleet2_outcome import (classify_fleet2_outcome, pass_outcome,
                                 FLEET2_OUTCOMES)
from core.source_analysis import (_file_scope_score, cleared_files_at_commit,
                                  _select_excerpts)
from core.target_intake import rank_fetch_candidates

SOL = """pragma solidity 0.8.0;
contract Pool {
    function refresh(uint256 x) external { total = x; }
    function setRate(uint256 r) external { rate = r; }
}"""
SOL_ORACLE = """pragma solidity 0.8.0;
contract Feed {
    function refresh() external { last = block.timestamp; }
    function setMaxRate(uint256 r) external { maxRate = r; }
}"""
RUST = """use anchor_lang::prelude::*;
declare_id!("x");
pub fn deposit(ctx: Context<D>, amt: u64) -> Result<()> { Ok(()) }"""


def tgt(*files):
    return {"source_files": [{"path": p, "content": c} for p, c in files]}


class RoutingBySource(unittest.TestCase):
    def test_solidity_repo_listed_with_solana_word_goes_to_evm(self):
        bounty = {"bounty_title": "X", "scope": ["Vault", "Solana programs"]}
        t = tgt(("src/Pool.sol", SOL))
        self.assertEqual(source_language_family(t), "evm")
        match, note = route_by_source(bounty, t)
        self.assertNotEqual(match["agent_id"], 6)
        self.assertIn("rerouted", note)
        pre = preflight_with_fallback(bounty, t)
        self.assertTrue(pre["doable"])
        self.assertNotEqual(pre["agent_id"], 6)

    def test_rust_repo_listed_as_evm_goes_to_solana(self):
        bounty = {"bounty_title": "X", "scope": ["smart contract"]}
        t = tgt(("programs/p/src/lib.rs", RUST))
        match, _ = route_by_source(bounty, t)
        self.assertEqual(match["agent_id"], 6)

    def test_specialist_with_no_domain_surface_falls_back(self):
        bounty = {"bounty_title": "X", "scope": ["bridge relay"]}
        t = tgt(("src/Feed.sol", SOL_ORACLE))
        pre = preflight_with_fallback(bounty, t)
        self.assertTrue(pre["doable"])
        self.assertGreater(len(pre["specialists_tried"]), 1)
        self.assertEqual(pre["specialists_tried"][0]["agent_id"], 3)
        self.assertFalse(pre["specialists_tried"][0]["doable"])

    def test_no_source_still_not_doable(self):
        pre = preflight_with_fallback({"scope": ["smart contract"]}, tgt())
        self.assertFalse(pre["doable"])


def issue(n, title, body, url_repo="org/bounties"):
    return {"number": n, "title": title, "body": body,
            "html_url": f"https://github.com/{url_repo}/issues/{n}"}


class BountyIssueMatching(unittest.TestCase):
    AUDITED = "https://github.com/Org/Core"

    def test_parse(self):
        self.assertEqual(parse_issue_url("https://github.com/a/b/issues/7"),
                         ("a", "b", 7))

    def test_listed_issue_for_other_repo_is_replaced(self):
        listed = issue(2, "[Bug Bounty] Token",
                       "bounty on https://github.com/Other/token/blob/abc/contracts/T.sol")
        right = issue(1, "[Bug Bounty] Core",
                      "bounty on https://github.com/Org/Core/blob/master/contracts/Core.sol")
        v = pick_bounty_issue(self.AUDITED, listed, [listed, right])
        self.assertTrue(v["verified"])
        self.assertEqual(v["issue_number"], 1)
        self.assertIn("contracts/Core.sol", v["scope_files"])

    def test_listed_issue_correct_kept(self):
        listed = issue(1, "Bounty", "see https://github.com/org/core")
        v = pick_bounty_issue(self.AUDITED, listed, [])
        self.assertTrue(v["verified"])
        self.assertEqual(v["issue_number"], 1)

    def test_no_matching_issue_is_unverified_not_guessed(self):
        listed = issue(2, "Bounty", "https://github.com/Other/token")
        v = pick_bounty_issue(self.AUDITED, listed, [listed])
        self.assertFalse(v["verified"])
        self.assertIn("scope unverified", v["reason"])


class FileRanking(unittest.TestCase):
    def test_scaffolding_ranks_below_core(self):
        core, _ = _file_scope_score("contracts/Staking.sol", SOL, set())
        for p in ("contracts/tooling/sepolia/Adapter.sol",
                  "contracts/upgrade/UpgradeTemplate.sol",
                  "contracts/test-purposes/Arbitrator.sol",
                  "contracts/Migrations.sol",
                  "contracts/tooling/AlertingHarness.sol"):
            low, _ = _file_scope_score(p, SOL, set())
            self.assertLess(low, core, p)

    def test_fetch_ranking_matches(self):
        ranked = [p for p, _s, _r in rank_fetch_candidates(
            ["contracts/upgrade/A.sol", "contracts/Staking.sol",
             "contracts/tooling/B.sol", "tasks/c.ts"])]
        self.assertEqual(ranked[0], "contracts/Staking.sol")


class OutcomeFields(unittest.TestCase):
    def test_four_outcomes_unchanged(self):
        self.assertEqual(len(FLEET2_OUTCOMES), 4)

    def test_gate_and_verdict_are_separate(self):
        out = classify_fleet2_outcome(
            "chain unknown: intake could not resolve the chain")
        self.assertEqual(out["fleet2_outcome"], "MORE_RESEARCH_REQUIRED")
        self.assertEqual(out["candidate_status"], "MORE_RESEARCH_REQUIRED")
        self.assertEqual(out["execution_gate"], "BLOCKED_CHAIN_UNKNOWN")
        self.assertEqual(out["fleet1_verdict"], "NOT_YET_REVIEWED")

    def test_clean_llm_review_is_no_finding(self):
        a = {"grounded": False, "confidence": 0.0, "llm_error": "",
             "llm_provider": "groq", "hypothesis": "works as designed"}
        out = classify_fleet2_outcome("LLM confidence too low (0.0)", analysis=a)
        self.assertEqual(out["fleet2_outcome"], "UNSURE")
        self.assertEqual(out["candidate_status"], "NO_FINDING")
        self.assertTrue(out["reviewed_no_finding"])

    def test_llm_failure_is_not_no_finding(self):
        a = {"grounded": False, "confidence": 0.0,
             "llm_error": "query_llm returned None", "llm_provider": ""}
        out = classify_fleet2_outcome("LLM_CAP_EXHAUSTED rate limit", analysis=a,
                                      outcome_kind="llm_cap_exhausted")
        self.assertNotEqual(out["candidate_status"], "NO_FINDING")
        self.assertEqual(out["execution_gate"], "BLOCKED_LLM_CAP")

    def test_weak_theory_stays_unsure(self):
        a = {"grounded": False, "confidence": 0.35, "llm_error": "",
             "llm_provider": "groq", "hypothesis": "maybe reentrancy"}
        out = classify_fleet2_outcome("LLM confidence too low (0.35)", analysis=a)
        self.assertEqual(out["candidate_status"], "UNSURE")

    def test_pass_fields(self):
        out = pass_outcome()
        self.assertEqual(out["execution_gate"], "PASSED")
        self.assertEqual(out["fleet1_verdict"], "NOT_YET_REVIEWED")


class ClearedFiles(unittest.TestCase):
    def test_cleared_only_at_same_commit(self):
        prior = [{"repo_commit": "aaa", "cleared_files": ["src/A.sol"]}]
        self.assertEqual(cleared_files_at_commit(prior, "aaa"), {"src/A.sol"})
        self.assertEqual(cleared_files_at_commit(prior, "bbb"), set())

    def test_cleared_file_sinks_in_selection(self):
        t = tgt(("src/A.sol", SOL), ("src/B.sol", SOL))
        t["repo_commit"] = "aaa"
        prior = [{"repo_commit": "aaa", "cleared_files": ["src/A.sol"]}]
        sel = _select_excerpts(t, {}, prior_attempts=prior)
        order = [r["path"] for r in sel["ranked_files"]]
        self.assertEqual(order[0], "src/B.sol")


if __name__ == "__main__":
    unittest.main()


class CloserBountyIssue(unittest.TestCase):
    def test_unverified_bounty_issue_blocks_scope(self):
        from agents.b2_11_closer import check_program_guidelines
        res = check_program_guidelines({
            "target": {"repo_url": "https://github.com/org/core",
                       "repo_source": "listing", "source_verified": True},
            "bounty": {"bounty_issue": {"verified": False,
                                        "reason": "issue links other repo"}}})
        self.assertFalse(res["in_scope"])
        self.assertEqual(res["scope_basis"], "bounty_issue_unverified")

    def test_verified_bounty_issue_does_not_block(self):
        from agents.b2_11_closer import check_program_guidelines
        res = check_program_guidelines({
            "target": {"repo_url": "https://github.com/org/core",
                       "repo_source": "listing", "source_verified": True},
            "bounty": {"bounty_issue": {"verified": True}}})
        self.assertTrue(res["in_scope"])
