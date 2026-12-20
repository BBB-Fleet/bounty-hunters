"""Fix22 (Dec 19 2026, Blade fix packet): simulation-vs-contract
fidelity gate, built from the two false positives staged Dec 19.

1. Origin Protocol RewardsSource.sol mint(): cited lines inside the
   Mintable interface declaration; PoC's own unguarded Python mint()
   "proved" itself unguarded. Must DENY naming the interface.
2. Lista DAO V3ProviderLib.quoteDeposit: "profit" subtracted token
   amounts from share counts (mixed units). Must DENY naming units.
Plus: omitted access checks deny; faithful sims still pass; try
epoch bumped to fix22 so new code gets fresh tries.
"""
import asyncio
import json
import os
import sys
import types
import unittest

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

from core import source_analysis as sa

ORIGIN = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

interface Mintable {
    function mint(address account, uint256 amount) external;
}

contract RewardsSource {
    Mintable public token;
    address public governor;

    function collectRewards(uint256 amount) external {
        require(msg.sender == governor, "not governor");
        token.mint(msg.sender, amount);
    }
}
"""

LISTA = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

library V3ProviderLib {
    function quoteDeposit(uint256 tokenAmount, uint256 totalShares,
                          uint256 totalTokens)
        internal pure returns (uint256 shares)
    {
        // rounds in the protocol's favor: shares down
        shares = (tokenAmount * totalShares) / totalTokens;
    }
}
"""

VAULT_GUARDED = """contract Vault {
    address public owner;
    uint256 public total;
    function withdraw(uint256 amount) public onlyOwner {
        total -= amount;
        payable(msg.sender).transfer(amount);
    }
}
"""

SIM_ORIGIN = (
    "import json\n"
    "def mint(balance, amount):\n"
    "    return balance + amount\n"
    "gain = mint(0, 1000000)\n"
    "assert gain > 0\n"
    "print('SIM_VALUE ' + json.dumps({'kind': 'wei', 'value': int(gain), "
    "'computed_from': 'mint(0,1000000)', 'role': 'attacker_gain'}))\n"
    "print('SIM_VALUE ' + json.dumps({'kind': 'wei', 'value': int(gain), "
    "'computed_from': 'vault loss', 'role': 'vault_loss'}))\n"
)

SIM_LISTA = (
    "import json\n"
    "def quoteDeposit(token_amount, total_shares, total_tokens):\n"
    "    return (token_amount * total_shares) // total_tokens\n"
    "shares_received = quoteDeposit(1000, 2000, 1000)\n"
    "tokens_deposited = 1000\n"
    "gain = shares_received - tokens_deposited\n"
    "assert gain > 0\n"
    "print('SIM_VALUE ' + json.dumps({'kind': 'wei', 'value': int(gain), "
    "'computed_from': 'quoteDeposit(1000,2000,1000)', "
    "'role': 'attacker_gain'}))\n"
    "print('SIM_VALUE ' + json.dumps({'kind': 'wei', 'value': int(gain), "
    "'computed_from': 'vault loss', 'role': 'vault_loss'}))\n"
)

SIM_GUARD_OMITTED = (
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

SIM_GUARD_KEPT = (
    "import json\n"
    "def withdraw(balance, amount, caller, owner):\n"
    "    assert caller == owner, 'onlyOwner'\n"
    "    return balance - amount\n"
    "gain = withdraw(1000, 400, 'attacker', 'owner') - 400\n"
    "assert gain > 0\n"
    "print('SIM_VALUE ' + json.dumps({'kind': 'wei', 'value': int(gain), "
    "'computed_from': 'withdraw guard bypass', 'role': 'attacker_gain'}))\n"
    "print('SIM_VALUE ' + json.dumps({'kind': 'wei', 'value': int(gain), "
    "'computed_from': 'vault loss', 'role': 'vault_loss'}))\n"
)


def target(files):
    return {"source_files": files, "chain": "unknown",
            "executable_chain": "", "in_scope_addresses": [],
            "asset_names": [], "scope": []}


def bounty():
    return {"bounty_title": "T", "bounty_platform": "immunefi",
            "specialist_match": {"agent_id": 7, "specialist": "minter"}}


def analysis_json(sim, **over):
    data = {"vulnerability_class": "access_control", "hypothesis": "h",
            "impact": "i", "target_file": "contracts/RewardsSource.sol",
            "target_function": "mint", "line_start": 5, "line_end": 5,
            "function_selector": "", "function_signature": "",
            "target_address": "", "poc_plan": "p",
            "simulation_poc": sim, "confidence": 0.71}
    data.update(over)
    return json.dumps(data)


class TestFidelityGate(unittest.TestCase):
    def test_origin_interface_citation_denied(self):
        ok, notes = sa._simulation_fidelity_gate(
            ORIGIN, "contracts/RewardsSource.sol", "mint", SIM_ORIGIN,
            cited_start=5, cited_end=5)
        self.assertFalse(ok)
        self.assertIn("interface", notes[0])

    def test_lista_unit_mismatch_denied(self):
        ok, notes = sa._simulation_fidelity_gate(
            LISTA, "src/provider/libraries/V3ProviderLib.sol",
            "quoteDeposit", SIM_LISTA, cited_start=5, cited_end=11)
        self.assertFalse(ok)
        self.assertIn("mixes units", notes[0])

    def test_omitted_access_check_denied(self):
        ok, notes = sa._simulation_fidelity_gate(
            VAULT_GUARDED, "contracts/Vault.sol", "withdraw",
            SIM_GUARD_OMITTED, cited_start=4, cited_end=7)
        self.assertFalse(ok)
        self.assertIn("onlyOwner", notes[0])

    def test_guard_kept_passes(self):
        ok, notes = sa._simulation_fidelity_gate(
            VAULT_GUARDED, "contracts/Vault.sol", "withdraw",
            SIM_GUARD_KEPT, cited_start=4, cited_end=7)
        self.assertTrue(ok, notes)


class TestFidelityEndToEnd(unittest.TestCase):
    def _run(self, files, payload):
        async def fake(prompt, **kw):
            return payload
        return asyncio.run(sa.analyze_source(
            target(files), bounty(), query_llm=fake))

    def test_origin_finding_stores_no_poc(self):
        result = self._run(
            [{"path": "contracts/RewardsSource.sol", "content": ORIGIN}],
            analysis_json(SIM_ORIGIN))
        self.assertEqual(result["simulation_poc"], "")
        self.assertTrue(any("interface" in n for n in
                            result["validation_notes"]))

    def test_lista_finding_stores_no_poc(self):
        result = self._run(
            [{"path": "src/provider/libraries/V3ProviderLib.sol",
              "content": LISTA}],
            analysis_json(
                SIM_LISTA,
                target_file="src/provider/libraries/V3ProviderLib.sol",
                target_function="quoteDeposit",
                line_start=5, line_end=11, confidence=0.7))
        self.assertEqual(result["simulation_poc"], "")
        self.assertTrue(any("mixes units" in n for n in
                            result["validation_notes"]))


class TestEpoch(unittest.TestCase):
    def test_attempt_epoch_fix23(self):
        # Fix23 (NIM effort + Fleet1 payload) bumped the epoch
        # again per the config rule: fresh tries for fixed code.
        if os.getenv("FLEET2_ATTEMPT_EPOCH"):
            self.skipTest("epoch overridden by env")
        from core.bounty_shared_config import ATTEMPT_EPOCH
        self.assertEqual(ATTEMPT_EPOCH, "fix23")


if __name__ == "__main__":
    unittest.main()
