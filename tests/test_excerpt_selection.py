"""Excerpt fix (Dec 17, 2026 diagnosis recs 2-3,5).

Whole function bodies instead of 4 KiB file heads, scope-matched
file ranking (asset_names; archive/script/test/mock/interface/
old-version trees deprioritized), pre-flight candidate steering,
raised NIM excerpt budget, doability recorded in the payload.
"""
import asyncio
import json
import sys
import types
import unittest
from unittest import mock

try:
    import dotenv  # noqa: F401
except ImportError:
    _mod = types.ModuleType("dotenv")
    _mod.load_dotenv = lambda *a, **k: None
    sys.modules["dotenv"] = _mod

from core import source_analysis as sa


def run(coro):
    return asyncio.run(coro)


def vault(marker, state_vars=0):
    filler = "\n".join(f"    uint256 stateVar{i};"
                       for i in range(state_vars))
    return (
        "contract LendingVault {\n"
        + (filler + "\n" if filler else "")
        + "    mapping(address => uint256) public balances;\n"
        "    function withdraw(uint256 amount) external {\n"
        f"        balances[msg.sender] -= amount; // {marker}\n"
        "    }\n"
        "    function deposit() external payable {\n"
        "        balances[msg.sender] += msg.value;\n"
        "    }\n"
        "    function balanceOf(address a) external view "
        "returns (uint256) { return balances[a]; }\n"
        "}\n")


def target(files, **kw):
    t = {"source_files": [{"path": p, "content": c} for p, c in files],
         "repo_url": "https://github.com/acme/contracts",
         "chain": "ethereum", "executable_chain": "",
         "in_scope_addresses": [], "asset_class": "smart_contract",
         "asset_names": ["LendingVault"]}
    t.update(kw)
    return t


BOUNTY = {"bounty_id": "immunefi:acme", "bounty_title": "Acme lending",
          "bounty_platform": "immunefi",
          "vulnerability_type": "smart_contract_audit",
          "asset_names": ["LendingVault"]}


class FunctionBodyExcerpts(unittest.TestCase):
    def test_body_past_4kib_head_is_excerpted_whole(self):
        # 300 state vars put withdraw's body well past the old
        # 4 KiB head window; the old excerpt never showed it.
        content = vault("MARKER_BODY", state_vars=300)
        self.assertGreater(content.index("MARKER_BODY"), 4096)
        sel = sa._select_excerpts(
            target([("src/LendingVault.sol", content)]), BOUNTY)
        self.assertIn("MARKER_BODY", sel["text"])
        self.assertIn("--- function withdraw", sel["text"])
        fn = [f for f in sel["functions"] if f["name"] == "withdraw"][0]
        # Real line numbers, not renumbered from 1.
        self.assertGreater(fn["line_start"], 300)
        self.assertIn(f"{fn['line_start']}:", sel["text"])

    def test_interface_declarations_are_not_bodies(self):
        iface = ("interface ILendingVault {\n"
                 "    function withdraw(uint256) external;\n}\n")
        sel = sa._select_excerpts(
            target([("src/interfaces/ILendingVault.sol", iface),
                    ("src/LendingVault.sol", vault("REAL_BODY"))]),
            BOUNTY)
        self.assertEqual(sel["files"][0], "src/LendingVault.sol")
        self.assertNotIn("src/interfaces/ILendingVault.sol",
                         sel["files"])

    def test_no_bodies_falls_back_to_ranked_heads(self):
        iface = ("interface ILendingVault {\n"
                 "    function withdraw(uint256) external;\n}\n")
        sel = sa._select_excerpts(
            target([("src/interfaces/ILendingVault.sol", iface)]),
            BOUNTY)
        self.assertIn("interface ILendingVault", sel["text"])
        self.assertEqual(sel["functions"], [])


class ScopeRanking(unittest.TestCase):
    FILES = [
        ("src/archive/LendingVault.sol", vault("ARCHIVE")),
        ("contracts/script/DeployLendingVault.s.sol",
         vault("SCRIPT")),
        ("test/LendingVault.t.sol", vault("TEST")),
        ("src/mocks/MockLendingVault.sol", vault("MOCK")),
        ("contracts/0.4.24/LendingVault.sol", vault("OLDVER")),
        ("src/interfaces/ILendingVault.sol",
         "interface ILendingVault {\n"
         "    function withdraw(uint256) external;\n}\n"),
        ("src/LendingVault.sol", vault("INSCOPE")),
        ("src/Unrelated.sol",
         "contract Unrelated {\n"
         "    function poke() external { }\n}\n"),
    ]

    def test_in_scope_file_ranks_first_deprioritized_last(self):
        sel = sa._select_excerpts(target(self.FILES), BOUNTY)
        ranked = [r["path"] for r in sel["ranked_files"]]
        self.assertEqual(ranked[0], "src/LendingVault.sol")
        scores = {r["path"]: r["score"] for r in sel["ranked_files"]}
        for path in ("src/archive/LendingVault.sol",
                     "contracts/script/DeployLendingVault.s.sol",
                     "test/LendingVault.t.sol",
                     "src/mocks/MockLendingVault.sol",
                     "contracts/0.4.24/LendingVault.sol",
                     "src/interfaces/ILendingVault.sol"):
            self.assertLess(scores[path], scores["src/LendingVault.sol"],
                            path)
        # First excerpted body is the in-scope one, even though
        # doability's fetched-order candidate is the archive copy.
        self.assertEqual(sel["functions"][0]["file"],
                         "src/LendingVault.sol")
        self.assertTrue(sel["excerpt_candidate"]["steered"])
        self.assertEqual(sel["excerpt_candidate"]["preflight_file"],
                         "src/archive/LendingVault.sol")

    def test_tight_budget_excludes_deprioritized_trees(self):
        with mock.patch.object(sa, "MAX_EXCERPT_TOTAL_BYTES", 650):
            sel = sa._select_excerpts(target(self.FILES), BOUNTY)
        self.assertIn("INSCOPE", sel["text"])
        for marker in ("ARCHIVE", "SCRIPT", "TEST", "MOCK", "OLDVER"):
            self.assertNotIn(marker, sel["text"], marker)


class CandidateSteeringAndPayload(unittest.TestCase):
    def test_runner_preflight_candidate_excerpted_first(self):
        bounty = dict(BOUNTY, _preflight={
            "doable": True, "agent_id": 4, "specialist": "lender",
            "reason": "candidate named by runner",
            "target_file": "src/Other.sol",
            "target_function": "liquidate",
            "candidates": ["src/Other.sol:liquidate"]})
        other = ("contract Other {\n"
                 "    function liquidate(address u) external {\n"
                 "        balances[u] = 0; // LIQ_BODY\n"
                 "    }\n"
                 "    mapping(address => uint256) public balances;\n"
                 "}\n")
        t = target([("src/LendingVault.sol", vault("VAULT_BODY")),
                    ("src/Other.sol", other)])
        sel = sa._select_excerpts(t, bounty)
        self.assertEqual(sel["functions"][0]["name"], "liquidate")
        prompt = sa._build_prompt(t, bounty, selection=sel)
        self.assertIn("pre-flight candidate", prompt)
        self.assertIn("src/Other.sol:liquidate", prompt)

    def test_doability_recorded_in_analysis_payload(self):
        async def fake_llm(prompt, **kw):
            return json.dumps({"confidence": 0.0,
                               "hypothesis": "nothing visible"})
        result = run(sa.analyze_source(
            target([("src/LendingVault.sol", vault("B"))]),
            BOUNTY, query_llm=fake_llm))
        self.assertFalse(result["grounded"])
        # Computed here (runner did not supply it) and recorded.
        self.assertTrue(result["preflight"]["doable"])
        self.assertEqual(result["doability"], result["preflight"])
        self.assertIn(result["preflight"]["target_function"],
                      ("withdraw", "deposit"))
        self.assertTrue(result["excerpt_functions"])
        self.assertGreater(result["excerpt_bytes"], 0)
        self.assertEqual(result["excerpt_files"],
                         ["src/LendingVault.sol"])
        self.assertTrue(result["excerpt_ranked_files"])

    def test_runner_preflight_recorded_verbatim(self):
        preflight = {"doable": True, "agent_id": 7,
                     "specialist": "minter", "reason": "runner said so",
                     "target_file": "src/LendingVault.sol",
                     "target_function": "deposit",
                     "candidates": ["src/LendingVault.sol:deposit"]}

        async def fake_llm(prompt, **kw):
            return None  # cap exhausted: payload still records it
        result = run(sa.analyze_source(
            target([("src/LendingVault.sol", vault("B"))]),
            dict(BOUNTY, _preflight=preflight), query_llm=fake_llm))
        self.assertEqual(result["preflight"], preflight)
        self.assertEqual(result["excerpt_functions"][0]["name"],
                         "deposit")


class BudgetAndRotation(unittest.TestCase):
    def test_budget_raised_for_nim_and_capped(self):
        files = []
        for i in range(10):
            body = "\n".join(
                f"        x += {j}; // pad {i} {j}" for j in range(120))
            files.append((
                f"src/Vault{i}.sol",
                f"contract Vault{i} {{\n    uint256 x;\n"
                f"    function withdraw{i}() external {{\n{body}\n"
                "    }\n}\n"))
        sel = sa._select_excerpts(
            target(files, asset_names=[]), dict(BOUNTY, asset_names=[]))
        # Well past the old 16 KiB total / 6-file window...
        self.assertGreater(sel["bytes"], 16 * 1024)
        self.assertGreater(len(sel["files"]), 6)
        # ...and inside the new cap.
        self.assertLessEqual(sel["bytes"],
                             sa.MAX_EXCERPT_TOTAL_BYTES + 4096)

    def test_prior_attempt_function_deprioritized(self):
        t = target([("src/LendingVault.sol", vault("B"))])
        sel = sa._select_excerpts(
            t, BOUNTY,
            prior_attempts=[{"target_function": "withdraw",
                             "reason": "denied"}],
            attempt_count=2)
        self.assertNotEqual(sel["functions"][0]["name"], "withdraw")

    def test_attempt_rotation_changes_window(self):
        files = [(f"contracts/F{i}.sol",
                  f"contract F{i} {{ function f{i}() external {{}} }}")
                 for i in range(8)]
        t = target(files, asset_names=[])
        p1 = sa._build_prompt(t, {}, attempt_count=1)
        p2 = sa._build_prompt(t, {}, attempt_count=2)
        self.assertNotEqual(p1, p2)
        self.assertIn("--- contracts/F0.sol ---", p1)
        self.assertIn("--- contracts/F1.sol ---", p2)


if __name__ == "__main__":
    unittest.main()
