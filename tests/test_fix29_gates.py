"""Fix29: gates/housekeeping.

- Watchdog repo scope: pinned commit + in-scope target path, no
  contract addresses required; repo URL alone still fails closed.
- Foundry primary EVM gate: verified Foundry passes the Boss with
  no Python simulation; required-but-unverified Foundry cannot be
  passed by Python trials alone (Fix27 had Foundry last/optional
  in effect until the bug-or-nothing gate).
- Dead helpers removed, utcnow gone, README hourly/NIM-Groq.
"""
import asyncio
import os
import unittest

from agents import b2_8_watchdog as wd
from agents import b2_10_boss as boss

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMMIT = "a" * 40
SIM_POC = (
    "import json\n"
    "gain = 1000 - 400\n"
    "assert gain > 0\n"
    "print('SIM_VALUE ' + json.dumps({'kind': 'wei', 'value': int(gain)}))\n"
)
FOUNDRY_OK = {
    "verified": True,
    "commit": COMMIT,
    "reason": "1 test(s) passed in 3/3 identical runs on real source",
    "test_code": (
        "contract BBBPoC { function test_x() public {"
        " assertEq(attacker.balance, 5 ether); } }"
    ),
    "runs": [{"ok": True, "rc": 0, "passed": 1, "failed": 0}] * 3,
}
PY_TRIALS = [{
    "exit_code": 0, "stdout": "SIM_VALUE ok\n", "stderr": "",
    "passed": True, "agreed": True,
}] * 3
PY_POC = (
    "import json\n"
    "def withdraw(balance, amount):\n"
    "    return balance - amount\n"
    "gain = withdraw(1000, 400) - 400\n"
    "assert gain > 0\n"
    "print('SIM_VALUE ' + json.dumps({'kind': 'wei', "
    "'value': int(gain)}))\n")


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


class WatchdogRepoScope(unittest.TestCase):
    def test_validate_repo_scope(self):
        paths = ["src/Vault.sol", "src/Other.sol"]
        self.assertTrue(wd.validate_repo_scope(
            {}, "https://github.com/acme/contracts", COMMIT,
            paths, "src/Vault.sol"))
        # Directory scope entry covers files under it.
        self.assertTrue(wd.validate_repo_scope(
            {}, "https://github.com/acme/contracts", COMMIT,
            ["src"], "src/Vault.sol"))
        # No pin / short SHA / branch is not repo scope.
        for bad_commit in ("", "abc1234", "main", "z" * 40):
            self.assertFalse(wd.validate_repo_scope(
                {}, "https://github.com/acme/contracts", bad_commit,
                paths, "src/Vault.sol"), bad_commit)
        # Target file outside in-scope paths.
        self.assertFalse(wd.validate_repo_scope(
            {}, "https://github.com/acme/contracts", COMMIT,
            paths, "src/Evil.sol"))
        # Traversal / absolute paths never validate.
        self.assertFalse(wd.validate_repo_scope(
            {}, "https://github.com/acme/contracts", COMMIT,
            paths, "../src/Vault.sol"))
        # Repo URL alone (no commit/paths/target) is not evidence.
        self.assertFalse(wd.validate_repo_scope(
            {}, "https://github.com/acme/contracts", "", [], ""))

    def test_repo_scope_executes_without_addresses(self):
        res = asyncio.run(wd.run(None, {
            "bounty": {"repo_url": "https://github.com/acme/contracts"},
            "target": {
                "repo_url": "https://github.com/acme/contracts",
                "repo_commit": COMMIT,
                "target_file": "src/Vault.sol",
                "source_files": [{"path": "src/Vault.sol",
                                  "content": "contract Vault {}"}],
                # deliberately no in_scope_addresses / contract_address
            },
            "poc": SIM_POC,
        }))
        self.assertIsNone(res["error"], res["scope_note"])
        self.assertTrue(res["scope_verified"])
        self.assertEqual(res["scope_basis"], "repo")
        self.assertEqual(res["executed_trials"], 3)
        self.assertEqual(res["trials_passed"], 3)

    def test_repo_url_alone_still_refuses(self):
        res = asyncio.run(wd.run(None, {
            "bounty": {"repo_url": "https://github.com/acme/contracts"},
            "target": {"repo_url": "https://github.com/acme/contracts"},
            "poc": SIM_POC,
        }))
        self.assertIn("Scope violation", res["error"])
        self.assertFalse(res["scope_verified"])
        self.assertEqual(res["executed_trials"], 0)

    def test_foundry_primary_mode_no_python_trials(self):
        res = asyncio.run(wd.run(None, {
            "bounty": {"repo_url": "https://github.com/acme/contracts"},
            "target": {
                "repo_url": "https://github.com/acme/contracts",
                "repo_commit": COMMIT,
                "target_file": "src/Vault.sol",
                "source_files": [{"path": "src/Vault.sol",
                                  "content": "contract Vault {}"}],
            },
            "poc": FOUNDRY_OK["test_code"],
            "execution_mode": "foundry_primary",
            "python_sim_optional": True,
        }))
        self.assertIsNone(res["error"], res["scope_note"])
        self.assertEqual(res["scope_basis"], "repo")
        self.assertEqual(res["executed_trials"], 0)
        self.assertEqual(res["triple_run_results"], [])
        self.assertTrue(res["sandbox_build_hash"])
        self.assertTrue(res["sandbox_destruction_hash"])


class BossFoundryPrimary(unittest.TestCase):
    def test_verified_foundry_passes_without_python_sim(self):
        res = boss.evaluate_consensus({
            "foundry": FOUNDRY_OK, "require_foundry": True,
            # no poc, no triple_run_results, math not verified
            "math_verified": False,
        })
        self.assertTrue(res["consensus_passed"], res)
        self.assertEqual(res["proof_basis"], "foundry_primary")
        self.assertTrue(res["python_sim_optional"])
        self.assertEqual(res["trials_passed"], 3)
        self.assertEqual(len(res["verified_consensus_hash"]), 64)

    def test_python_sim_alone_cannot_pass_when_foundry_required(self):
        res = boss.evaluate_consensus({
            "foundry": {"verified": False, "reason": "compile failed"},
            "require_foundry": True,
            "math_verified": True,
            "poc": PY_POC, "poc_code": PY_POC,
            "triple_run_results": PY_TRIALS,
        })
        self.assertFalse(res["consensus_passed"])
        self.assertIn("Foundry primary", res["error"])

    def test_claimed_verified_malformed_runs_refused(self):
        bad = dict(FOUNDRY_OK, runs=[{"ok": True, "rc": 0}] * 2)
        res = boss.evaluate_consensus(
            {"foundry": bad, "require_foundry": True})
        self.assertFalse(res["consensus_passed"])
        self.assertIn("3/3", res["error"])

    def test_python_path_still_passes_when_foundry_not_required(self):
        res = boss.evaluate_consensus({
            "math_verified": True,
            "poc": PY_POC, "poc_code": PY_POC,
            "triple_run_results": PY_TRIALS,
        })
        self.assertTrue(res["consensus_passed"], res)
        self.assertEqual(res["proof_basis"], "python_simulation")


class RunnerFoundryHelpers(unittest.TestCase):
    def test_helpers(self):
        import run_bounty_16_cycles as runner
        self.assertTrue(runner._foundry_verified(FOUNDRY_OK))
        self.assertTrue(runner._python_sim_optional(FOUNDRY_OK))
        self.assertFalse(runner._foundry_verified(
            {"verified": True, "test_code": "assertEq(1, 1);",
             "runs": [{"ok": True, "rc": 0}]}))
        self.assertFalse(runner._python_sim_optional(None))
        records = runner._foundry_trial_records(FOUNDRY_OK)
        self.assertEqual(len(records), 3)
        self.assertTrue(all(r["tool"] == "foundry" and r["passed"]
                            for r in records))


class Housekeeping(unittest.TestCase):
    def test_dead_helpers_removed(self):
        self.assertNotIn("def simulate_liquidation_math",
                         read("agents/b2_4_lender.py"))
        gas = read("agents/b2_5_gas_requester.py")
        self.assertNotIn("def estimate_real_gas", gas)
        self.assertNotIn("def calculate_simulated_gas_costs", gas)
        self.assertNotIn("def make_json_rpc_call", gas)

    def test_no_utcnow_in_specialists(self):
        for rel in ("agents/b2_3_bridge.py",
                    "agents/b2_6_solana_ghost.py",
                    "agents/b2_7_minter.py"):
            src = read(rel)
            self.assertNotIn("utcnow", src, rel)
            self.assertIn("datetime.now(timezone.utc)", src, rel)

    def test_readme_hourly_nim_groq_no_upstash(self):
        readme = read("README.md")
        self.assertIn("hourly", readme.lower())
        self.assertIn("NVIDIA NIM", readme)
        self.assertIn("Groq", readme)
        self.assertNotIn("Upstash", readme)
        self.assertNotIn("Ollama", readme)
        self.assertNotIn("06:00", readme)
        self.assertNotIn("One scheduled run per day", readme)


if __name__ == "__main__":
    unittest.main()
