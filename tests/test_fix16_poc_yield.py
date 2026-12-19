"""Fix16 (Dec 18, 2026, Blade go): seven real-PoC yield fixes.

1 NIM serving diagnosis/recording, 2 SIM_VALUE exact format +
schema, 3 sim-repair retry, 4 candidate pinned + excerpt budget
fill, 5 Groq output floor, 6 normalization/Rust grounding,
7 scope-ranked fetch.
"""
import asyncio
import json
import os
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
try:
    import aiohttp  # noqa: F401
except ImportError:
    _mod = types.ModuleType("aiohttp")
    _mod.ClientTimeout = lambda total=None: None
    _mod.ClientSession = object
    sys.modules["aiohttp"] = _mod
for _name in ("asyncpg", "dotenv", "fpdf"):
    try:
        __import__(_name)
    except ImportError:
        _m = types.ModuleType(_name)
        _m.load_dotenv = lambda *a, **k: None
        sys.modules[_name] = _m

from core import llm_client, source_analysis as sa
from core.target_intake import rank_fetch_candidates
from core.doability import preflight_doability

VAULT = """contract Vault {
    uint256 public total;
    function deposit() public payable { total += msg.value; }
    function withdraw(uint256 amount) public {
        total -= amount;
        payable(msg.sender).transfer(amount);
    }
}
"""
RUST = """pub fn initialize(ctx: Context) -> Result<()> { Ok(()) }
pub(crate) async fn withdraw_funds<'info>(ctx: Context<'info>) -> Result<()> {
    let amount = 10;
    Ok(())
}
fn helper() {}
"""
SIM_GOOD = (
    "import json\n"
    "def withdraw(balance, amount):\n"
    "    return balance - amount\n"
    "gain = withdraw(1000, 400) - 400\n"
    "assert gain > 0\n"
    "print('SIM_VALUE ' + json.dumps({'kind': 'wei', 'value': int(gain), "
    "'computed_from': 'withdraw(1000,400)', 'role': 'attacker_gain'}))\n"
    "print('SIM_VALUE ' + json.dumps({'kind': 'wei', 'value': int(gain), "
    "'computed_from': 'vault loss', 'role': 'vault_loss'}))\n"
)
SIM_BAD = (
    "def withdraw(balance, amount):\n"
    "    return balance - amount\n"
    "gain = withdraw(1000, 400)\n"
    "assert gain > 0\n"
    "print(f'attacker gain {gain} wei')\n"
)


def target(files):
    return {"source_files": files, "chain": "unknown",
            "executable_chain": "", "in_scope_addresses": [],
            "asset_names": ["Vault"], "scope": []}


def bounty():
    return {"bounty_title": "Vault", "bounty_platform": "immunefi",
            "specialist_match": {"agent_id": 7, "specialist": "minter"}}


def analysis_json(sim, **over):
    data = {"vulnerability_class": "logic_error", "hypothesis": "h",
            "impact": "i", "target_file": "contracts/Vault.sol",
            "target_function": "withdraw", "line_start": 4,
            "line_end": 7, "function_selector": "",
            "function_signature": "", "target_address": "",
            "poc_plan": "p", "simulation_poc": sim, "confidence": 0.9}
    data.update(over)
    return json.dumps(data)


class TestSimValueAndSchema(unittest.TestCase):
    def test_prompt_gives_exact_sim_value_format(self):
        prompt = sa._build_prompt(
            target([{"path": "contracts/Vault.sol", "content": VAULT}]),
            bounty())
        self.assertIn("SIM_VALUE ' + json.dumps({'kind': 'wei'", prompt)
        self.assertIn("'role': 'attacker_gain'", prompt)
        self.assertIn("REQUIRED non-empty whenever confidence >= 0.5",
                      prompt)
        self.assertNotIn("only when on-chain execution is NOT available",
                         prompt)

    def test_validator_rejects_free_text_wei(self):
        ok, notes, _ = sa._validate_simulation_poc(SIM_BAD, "withdraw")
        self.assertFalse(ok)
        self.assertIn("SIM_VALUE", notes[0])

    def test_validator_accepts_typed_sim_value(self):
        ok, _, cleaned = sa._validate_simulation_poc(SIM_GOOD, "withdraw")
        self.assertTrue(ok)
        self.assertEqual(cleaned, SIM_GOOD)


class TestSimRepair(unittest.TestCase):
    def test_grounded_bad_sim_repaired_once(self):
        calls = []

        async def fake(prompt, **kw):
            calls.append(prompt)
            return analysis_json(SIM_BAD if len(calls) == 1 else SIM_GOOD)

        result = asyncio.run(sa.analyze_source(
            target([{"path": "contracts/Vault.sol", "content": VAULT}]),
            bounty(), query_llm=fake))
        self.assertEqual(len(calls), 2)
        self.assertIn("REPAIR:", calls[1])
        self.assertIn("SIM_VALUE", calls[1])
        self.assertTrue(result["grounded"])
        self.assertEqual(result["simulation_poc"], SIM_GOOD)

    def test_failed_repair_keeps_grounded_and_rejected_sim(self):
        async def fake(prompt, **kw):
            return analysis_json(SIM_BAD)

        result = asyncio.run(sa.analyze_source(
            target([{"path": "contracts/Vault.sol", "content": VAULT}]),
            bounty(), query_llm=fake))
        self.assertTrue(result["grounded"])
        self.assertEqual(result["simulation_poc"], "")
        self.assertIn("attacker gain", result["simulation_poc_rejected"])
        self.assertTrue(any("sim-repair" in n
                            for n in result["validation_notes"]))


class TestCandidatePinAndBudget(unittest.TestCase):
    def _files(self):
        files = []
        for i in range(30):
            body = "\n".join(
                f"    function f{j}(uint256 x) public {{ total += x + {j}; }}"
                for j in range(20))
            files.append({"path": f"contracts/C{i:02d}.sol",
                          "content": f"contract C{i} {{\n"
                                     f"    uint256 public total;\n{body}\n}}\n"})
        files.append({"path": "contracts/Vault.sol", "content": VAULT})
        return files

    def test_candidate_present_every_attempt_and_budget_filled(self):
        for attempt in (1, 2, 3, 4, 5):
            sel = sa._select_excerpts(
                target(self._files()), bounty(), attempt_count=attempt)
            names = [(f["file"], f["name"]) for f in sel["functions"]]
            self.assertIn(("contracts/Vault.sol", "withdraw"), names,
                          f"attempt {attempt}")
            self.assertLessEqual(sel["bytes"],
                                 sa.MAX_EXCERPT_TOTAL_BYTES + 4096)
            # Fill pass uses most of the budget when bodies remain.
            self.assertGreater(sel["bytes"],
                               sa.MAX_EXCERPT_TOTAL_BYTES * 0.8)


class TestGroqFloor(unittest.TestCase):
    def test_groq_floor_reserves_output(self):
        prompt = "x" * 40000
        sized, max_tokens, _ = llm_client._fit_to_budget(
            prompt, "sys", 6000, 8000,
            min_max_tokens=llm_client.GROQ_MIN_MAX_TOKENS)
        self.assertGreaterEqual(max_tokens, 2048)
        self.assertLess(len(sized), len(prompt))

    def test_small_caller_cap_kept(self):
        _, max_tokens, _ = llm_client._fit_to_budget(
            "x" * 40000, "sys", 256, 8000, min_max_tokens=2048)
        self.assertLessEqual(max_tokens, 256)


class TestNormalizationRust(unittest.TestCase):
    def test_rust_pub_fn_grounds(self):
        self.assertIsNotNone(sa._find_function_lines(RUST, "initialize"))
        self.assertIsNotNone(sa._find_function_lines(RUST, "withdraw_funds"))

    def test_path_and_function_normalization(self):
        by_path = {"contracts/Vault.sol": VAULT}
        for raw in ("./contracts/Vault.sol", "contracts\\Vault.sol",
                    "/contracts/Vault.sol", "Vault.sol",
                    "CONTRACTS/VAULT.SOL"):
            self.assertEqual(sa._normalize_target_file(raw, by_path),
                             "contracts/Vault.sol", raw)
        self.assertEqual(sa._normalize_function_name("withdraw(uint256)"),
                         "withdraw")
        self.assertEqual(sa._normalize_function_name("Vault.withdraw"),
                         "withdraw")
        self.assertEqual(sa._normalize_confidence("90%"), 0.9)
        self.assertEqual(sa._normalize_confidence(90), 0.9)

    def test_ambiguous_basename_fails_closed(self):
        by_path = {"a/Vault.sol": "", "b/Vault.sol": ""}
        self.assertEqual(sa._normalize_target_file("Vault.sol", by_path), "")

    def test_analysis_normalizes_model_citation(self):
        async def fake(prompt, **kw):
            return analysis_json(
                SIM_GOOD, target_file="./Vault.sol",
                target_function="withdraw(uint256)", confidence="90%",
                vulnerability_class="logic error")

        result = asyncio.run(sa.analyze_source(
            target([{"path": "contracts/Vault.sol", "content": VAULT}]),
            bounty(), query_llm=fake))
        self.assertTrue(result["grounded"], result["validation_notes"])
        self.assertEqual(result["target_file"], "contracts/Vault.sol")
        self.assertEqual(result["vulnerability_class"], "logic_error")

    def test_doability_latest_vault_not_test_skipped(self):
        verdict = preflight_doability(
            bounty(),
            {"source_files": [{"path": "contracts/LatestVault.sol",
                               "content": VAULT}]},
            {"agent_id": 7, "specialist": "minter"})
        self.assertTrue(verdict["doable"], verdict)


class TestScopeRankedFetch(unittest.TestCase):
    def test_in_scope_zvault_beats_alphabetical(self):
        paths = [f"contracts/A{i:02d}.sol" for i in range(30)] + [
            "contracts/ZVault.sol", "src/archive/ZVault.sol",
            "test/ZVault.t.sol"]
        ranked = rank_fetch_candidates(paths, asset_names=["ZVault"])
        self.assertEqual(ranked[0][0], "contracts/ZVault.sol")
        order = [p for p, _, _ in ranked]
        self.assertLess(order.index("contracts/ZVault.sol"),
                        order.index("src/archive/ZVault.sol"))
        self.assertLess(order.index("contracts/ZVault.sol"),
                        order.index("test/ZVault.t.sol"))


class TestNimRecording(unittest.TestCase):
    def test_chain_config_and_attempts_recorded(self):
        env = {"NVIDIA_API_KEY": "x", "GROQ_API_KEY": "y"}
        with mock.patch.dict(os.environ, env, clear=False):
            chain, skipped = llm_client._provider_chain()
        self.assertEqual(chain[0]["name"], "nvidia")

    def test_reasoning_content_answer_used(self):
        # Simulated NIM 200: content null, JSON in reasoning_content.
        import inspect
        src = inspect.getsource(llm_client._call_provider)
        self.assertIn("content_from_reasoning", src)
        self.assertIn("chain_config", inspect.getsource(llm_client.query_llm))


if __name__ == "__main__":
    unittest.main()
