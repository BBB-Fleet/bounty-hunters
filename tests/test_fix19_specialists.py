"""Fix19 top-3 #3: specialists 3-7 author PoCs (Blade Dec 17/19)."""
import asyncio
import json
import unittest
from unittest.mock import AsyncMock, patch

from core.source_analysis import SPECIALIST_PROFILES, _build_prompt, _validate_simulation_poc
from agents.b2_3_bridge import no_real_poc_artifact, honest_not_applicable_poc

SIM = (
    "import json\n"
    "def withdraw(amount):\n    return amount * 2\n"
    "gain = withdraw(100) - 100\nloss = gain\n"
    "assert gain > 0\n"
    "print('SIM_VALUE ' + json.dumps({'kind': 'wei', 'value': int(gain), "
    "'computed_from': 'withdraw(100)', 'role': 'attacker_gain'}))\n"
    "print('SIM_VALUE ' + json.dumps({'kind': 'wei', 'value': int(loss), "
    "'computed_from': 'vault withdraw', 'role': 'vault_loss'}))\n"
)


class TestProfiles(unittest.TestCase):
    def test_all_specialists_have_checklists(self):
        self.assertEqual(set(SPECIALIST_PROFILES), {3, 4, 5, 6, 7})
        for prof in SPECIALIST_PROFILES.values():
            self.assertGreaterEqual(len(prof["checklist"]), 4)

    def test_prompt_carries_specialist_checklist(self):
        target = {"source_files": [{"path": "Vault.sol", "content": "contract V{}"}]}
        prompt = _build_prompt(target, {"bounty_title": "X"}, specialist=4)
        self.assertIn("B2 Lender Specialist", prompt)
        self.assertIn("AUTHOR", prompt)
        self.assertIn("oracle", prompt.lower())
        self.assertIn("vault_loss", prompt)

    def test_sim_validator_requires_both_roles(self):
        ok, _, _ = _validate_simulation_poc(SIM, "withdraw")
        self.assertTrue(ok)
        single = SIM.split("print('SIM_VALUE")[0] + (
            "print('SIM_VALUE ' + json.dumps({'kind': 'wei', 'value': int(gain), "
            "'computed_from': 'withdraw(100)', 'role': 'attacker_gain'}))\n")
        ok2, notes, _ = _validate_simulation_poc(single, "withdraw")
        self.assertFalse(ok2)
        self.assertIn("vault_loss", " ".join(notes))

    def test_artifact_injection_neutralized(self):
        evil = 'x"""\nimport os; os.system("id")\n"""'
        for art in (no_real_poc_artifact("B2 X", evil), honest_not_applicable_poc("B2 X", evil)):
            compile(art, "<artifact>", "exec")  # parses, injected code stays in docstring
            self.assertNotIn('"""\nimport os', art)


class TestAuthorMode(unittest.TestCase):
    def _run_specialist(self, module, agent_id):
        analysis = {"grounded": True, "confidence": 0.9, "simulation_poc": SIM,
                    "target_file": "Vault.sol", "target_function": "withdraw",
                    "line_start": 1, "line_end": 3, "hypothesis": "h",
                    "impact": "i", "vulnerability_class": "other",
                    "poc_author_agent_id": agent_id}
        payload = {"author_mode": True, "attempt_count": 1, "prior_attempts": [],
                   "bounty": {"bounty_title": "T", "vulnerability_type": "smart_contract_audit"},
                   "target": {"chain": "ethereum", "asset_class": "evm_contract",
                              "source_files": [{"path": "Vault.sol", "content": "contract V{function withdraw() public {}}"}]},
                   "intel": {}}
        with patch("core.source_analysis.analyze_source",
                   new=AsyncMock(return_value=analysis)) as mock:
            res = asyncio.run(module.run(None, payload))
        # specialist invoked analysis itself, with its own profile
        self.assertTrue(mock.called)
        kwargs = mock.call_args.kwargs
        self.assertEqual(kwargs["specialist"]["agent_id"], agent_id)
        self.assertEqual(res.get("poc_author_agent_id"), agent_id)
        self.assertEqual(res.get("analysis"), analysis)
        self.assertIn("SIM_VALUE", res.get("poc_code") or "")

    def test_bridge_authors(self):
        from agents import b2_3_bridge as m
        self._run_specialist(m, 3)

    def test_lender_authors_no_false_onchain_claim(self):
        from agents import b2_4_lender as m
        self._run_specialist(m, 4)
        draft = m.generate_draft_writeup("Vault.sol", "", analysis={"grounded": True})
        self.assertNotIn("eth_call", draft)
        self.assertIn("NO on-chain", draft)

    def test_gas_authors(self):
        from agents import b2_5_gas_requester as m
        self._run_specialist(m, 5)

    def test_solana_authors(self):
        from agents import b2_6_solana_ghost as m
        analysis = {"grounded": True, "confidence": 0.9, "simulation_poc": SIM,
                    "target_file": "lib.rs", "target_function": "withdraw",
                    "line_start": 1, "line_end": 3, "hypothesis": "h", "impact": "i"}
        payload = {"author_mode": True, "bounty": {"bounty_title": "T"},
                   "target": {"chain": "solana", "asset_class": "solana_program",
                              "program_id": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
                              "source_files": [{"path": "lib.rs", "content": "pub fn withdraw() {}"}]},
                   "intel": {}}
        with patch("core.source_analysis.analyze_source",
                   new=AsyncMock(return_value=analysis)) as mock:
            res = asyncio.run(m.run(None, payload))
        self.assertEqual(mock.call_args.kwargs["specialist"]["agent_id"], 6)
        self.assertTrue(res.get("program_id_valid"))

    def test_minter_authors(self):
        from agents import b2_7_minter as m
        self._run_specialist(m, 7)


if __name__ == "__main__":
    unittest.main()
