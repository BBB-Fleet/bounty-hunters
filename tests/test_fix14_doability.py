"""Fix14: scanner capability-matching + specialist pre-flight.

Blade Dec 17: specialists (3-7) write PoCs; Scanner finds bounties
they can do; specialist decides doable BEFORE writing; not doable ->
next bounty, no try/cap burned. Cap only after doable=yes.
"""
import asyncio
import unittest
from unittest import mock

from core.doability import match_specialist, preflight_doability
from agents import b2_1_scanner as scanner
import run_bounty_16_cycles as runner

VAULT = """
contract Vault {
    function deposit(uint256 amt) external { }
    function withdraw(uint256 amt) public { }
    function balanceOf(address a) external view returns (uint256) { return 0; }
    function _internal() internal { }
}
"""
IFACE = "interface IVault { function deposit(uint256) external; }"


def bounty(**kw):
    b = {"bounty_id": "immunefi:x", "bounty_title": "X Bug Bounty Program",
         "bounty_platform": "immunefi",
         "platform_url": "https://immunefi.com/bug-bounty/x/",
         "repo_url": "https://github.com/acme/contracts",
         "vulnerability_type": "smart_contract_audit",
         "scope": ["smart_contract: Vault"], "asset_names": ["Vault"]}
    b.update(kw)
    return b


def target(files, asset="evm_contract"):
    return {"asset_class": asset, "repo_url": "https://github.com/acme/contracts",
            "source_files": [{"path": p, "content": c} for p, c in files],
            "source_fetch_status": "fetched", "in_scope_addresses": []}


class CapabilityMatch(unittest.TestCase):
    def test_bridge_scope_routes_agent3(self):
        m = match_specialist(bounty(scope=["cross-chain bridge relay"]))
        self.assertEqual(m["agent_id"], 3)

    def test_lending_scope_routes_agent4(self):
        m = match_specialist(bounty(scope=["lending market oracle"]))
        self.assertEqual(m["agent_id"], 4)

    def test_solana_scope_routes_agent6(self):
        m = match_specialist(bounty(scope=["solana anchor program"]))
        self.assertEqual(m["agent_id"], 6)

    def test_website_only_no_specialist(self):
        m = match_specialist(bounty(
            vulnerability_type="unknown", scope=["website: example.com"]))
        self.assertIsNone(m["agent_id"])

    def test_scanner_website_repo_not_attemptable(self):
        raw = scanner._raw(
            program_name="Web", platform_url="https://bugcrowd.com/x",
            reward=1000, vulnerability_type="unknown",
            repo_url="https://github.com/acme/site", tier_name="Tier 2",
            bounty_id="bugcrowd:web", has_scope=True,
            scope=["website: example.com"])
        b = scanner.normalize_bounty(raw, "bugcrowd", raw["platform_url"])
        self.assertFalse(b["attemptable"])
        self.assertIn("no specialist", b["attemptable_reason"])

    def test_scanner_matched_attemptable_with_assignment(self):
        raw = scanner._raw(
            program_name="BridgeCo",
            platform_url="https://immunefi.com/bug-bounty/bridgeco/",
            reward=1000, vulnerability_type="smart_contract_audit",
            repo_url="https://github.com/acme/bridge", tier_name="Tier 4",
            bounty_id="immunefi:bridgeco", has_scope=True,
            scope=["cross-chain bridge"])
        b = scanner.normalize_bounty(raw, "immunefi", raw["platform_url"])
        # Capability-matched but NOT assigned/attemptable until the
        # repo tree is verified to contain supported source.
        self.assertFalse(b["attemptable"])
        self.assertIsNone(b["assigned_agent_id"])
        scanner.apply_source_verification(b, {
            "status": "verified_source",
            "repo_url": "https://github.com/acme/bridge",
            "reason": "tree contains supported source",
            "supported_file_count": 1,
            "supported_files": ["contracts/Bridge.sol"],
            "tree_file_count": 2, "extensions": {".sol": 1},
            "docs_only": False, "policy_docs_repo": False})
        self.assertTrue(b["attemptable"])
        self.assertEqual(b["assigned_agent_id"], 3)


class Preflight(unittest.TestCase):
    def test_doable_names_specific_function(self):
        pf = preflight_doability(bounty(), target([("src/Vault.sol", VAULT)]))
        self.assertTrue(pf["doable"])
        self.assertEqual(pf["target_file"], "src/Vault.sol")
        self.assertIn(pf["target_function"], ("deposit", "withdraw"))

    def test_interface_only_not_doable(self):
        pf = preflight_doability(
            bounty(), target([("src/interfaces/IVault.sol", IFACE)]))
        self.assertFalse(pf["doable"])
        self.assertIn("no external", pf["reason"])

    def test_no_evm_source_not_doable(self):
        pf = preflight_doability(
            bounty(), target([("src/app.js", "function main(){}")],
                             asset="website_app"))
        self.assertFalse(pf["doable"])
        self.assertIn("no Solidity", pf["reason"])

    def test_bridge_specialist_rejects_non_bridge_surface(self):
        b = bounty(scope=["cross-chain bridge"])
        pf = preflight_doability(b, target([("src/Vault.sol", VAULT)]))
        # deposit/withdraw are bridge-domain surfaces: doable.
        self.assertTrue(pf["doable"])
        b2 = bounty(scope=["lending oracle"])
        pf2 = preflight_doability(
            b2, target([("src/T.sol",
                         "contract T { function poke() external {} }")]))
        self.assertFalse(pf2["doable"])
        self.assertIn("none in this specialist", pf2["reason"])


class RunnerGate(unittest.TestCase):
    def _run(self, tgt):
        staged = {}

        async def fake_stage(comms, bounty_, target_, reason, **kw):
            staged.update(reason=reason, **kw)
            return {"outcome": "more_research_required",
                    "fleet2_outcome": "MORE_RESEARCH_REQUIRED",
                    "reason": reason,
                    "bounty_id": bounty_["bounty_id"],
                    "attempt_count": kw.get("attempt_count", 1),
                    "outcome_kind": kw.get("outcome_kind"),
                    "does_not_count_toward_attempt_cap":
                        kw.get("does_not_count_toward_attempt_cap"),
                    "poc_code": kw.get("poc_code")}

        analyze = mock.AsyncMock(side_effect=AssertionError(
            "LLM analysis must not run before doable=yes"))
        with mock.patch.object(runner, "resolve_target", return_value=tgt), \
                mock.patch.object(runner, "_stage_outcome", fake_stage), \
                mock.patch("core.source_analysis.analyze_source", analyze):
            out = asyncio.run(runner.process_single_bounty(
                object(), bounty(), 1, attempt_count=1))
        return out, staged, analyze

    def test_not_doable_no_llm_no_try_burned(self):
        out, staged, analyze = self._run(
            target([("src/interfaces/IVault.sol", IFACE)]))
        analyze.assert_not_called()
        self.assertEqual(out["outcome_kind"], "specialist_not_doable")
        self.assertTrue(out["does_not_count_toward_attempt_cap"])
        self.assertIn("NO REAL POC", staged["poc_code"])
        self.assertIn("pre-flight", staged["reason"])


if __name__ == "__main__":
    unittest.main()
