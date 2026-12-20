"""Fix27: real-source Foundry PoC runner (general, not bounty-specific)."""
import asyncio
import os
import shutil
import subprocess
import tempfile
import unittest

import core.foundry_runner as fr
from core.finding_gate import validate_bug_or_nothing
from core.fleet2_outcome import execution_gate_for

VAULT = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Vault {
    address public owner;
    constructor() payable { owner = msg.sender; }
    function sweep(address to) external {            // missing onlyOwner
        payable(to).transfer(address(this).balance);
    }
    function safeSweep(address to) external {
        require(msg.sender == owner, "not owner");
        payable(to).transfer(address(this).balance);
    }
}
"""

REAL_TEST = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "forge-std/Test.sol";
import "src/Vault.sol";
contract BBBPoC is Test {
    function test_anyone_can_sweep() public {
        Vault v = new Vault{value: 5 ether}();
        address attacker = address(0xBEEF);
        vm.prank(attacker);
        v.sweep(attacker);
        assertEq(attacker.balance, 5 ether);
    }
}
"""

# Claims more impact than the real contract allows: compiles, runs, fails.
FALSE_CLAIM = REAL_TEST.replace("assertEq(attacker.balance, 5 ether);",
                                "assertEq(attacker.balance, 50 ether);")

CIRCULAR = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "forge-std/Test.sol";
import "src/Vault.sol";
contract Fake { function sweep(address to) external {} }
contract BBBPoC is Test {
    function test_x() public { Fake f = new Fake(); f.sweep(address(1)); assertTrue(true); }
}
"""

ANALYSIS = {"grounded": True, "target_file": "src/Vault.sol", "target_function": "sweep",
            "hypothesis": "sweep lacks access control", "impact": "anyone drains the vault",
            "line_start": 6, "line_end": 8}


class StaticChecks(unittest.TestCase):
    def test_real_test_passes_static(self):
        ok, r = fr.static_check_test(REAL_TEST, "src/Vault.sol", "sweep", VAULT)
        self.assertTrue(ok, r)

    def test_circular_redeclare_rejected(self):
        ok, r = fr.static_check_test(CIRCULAR, "src/Vault.sol", "sweep", VAULT)
        self.assertFalse(ok)
        self.assertTrue(any("circular" in x for x in r))

    def test_forbidden_cheatcodes_rejected(self):
        for bad in ("vm.etch(address(v), hex\"00\");", "vm.store(address(v), 0, 0);",
                    "vm.createSelectFork(\"x\");", "vm.ffi(new string[](0));"):
            src = REAL_TEST.replace("vm.prank(attacker);", bad + " vm.prank(attacker);")
            ok, r = fr.static_check_test(src, "src/Vault.sol", "sweep", VAULT)
            self.assertFalse(ok, bad)

    def test_must_import_real_file_and_call_function(self):
        src = REAL_TEST.replace('import "src/Vault.sol";', 'import "src/Other.sol";')
        self.assertFalse(fr.static_check_test(src, "src/Vault.sol", "sweep", VAULT)[0])
        src = REAL_TEST.replace("v.sweep(attacker);", "")
        self.assertFalse(fr.static_check_test(src, "src/Vault.sol", "sweep", VAULT)[0])

    def test_parse_forge_json(self):
        raw = '{"t:P":{"test_results":{"test_a()":{"status":"Success"},"test_b()":{"status":"Failure","reason":"x"}}}}'
        p = fr.parse_forge_json(raw)
        self.assertFalse(p["ok"]); self.assertEqual(p["passed"], 1)
        self.assertFalse(fr.parse_forge_json("garbage")["ok"])


class Gate(unittest.TestCase):
    FIND = {"severity": "HIGH", "basis": "x"}
    GOOD = dict(ANALYSIS, vulnerability_class="access_control")

    def test_evm_requires_foundry(self):
        ok, missing = validate_bug_or_nothing(self.GOOD, "assert x", [{"passed": True}], self.FIND,
                                              foundry={"verified": False, "reason": "compile failed"},
                                              require_foundry=True)
        self.assertFalse(ok)
        self.assertTrue(any("Foundry" in m for m in missing))
        self.assertEqual(execution_gate_for("; ".join(missing)), "BLOCKED_SOLIDITY_UNVERIFIED")

    def test_verified_foundry_satisfies(self):
        ok, missing = validate_bug_or_nothing(self.GOOD, "assert x", [{"passed": True}], self.FIND,
                                              foundry={"verified": True}, require_foundry=True)
        self.assertTrue(ok, missing)

    def test_not_required_for_non_evm(self):
        ok, _ = validate_bug_or_nothing(self.GOOD, "assert x", [{"passed": True}], self.FIND)
        self.assertTrue(ok)


class NoToolchain(unittest.TestCase):
    def test_unavailable_is_not_verified(self):
        orig = fr.forge_path
        fr.forge_path = lambda: None
        try:
            res = asyncio.run(fr.verify_with_foundry(ANALYSIS, {}, {}))
        finally:
            fr.forge_path = orig
        self.assertFalse(res["verified"])
        self.assertIn("not installed", res["reason"])


@unittest.skipUnless(shutil.which("forge") and os.path.isdir(os.environ.get("FORGE_STD_DIR", "/nonexistent")),
                     "needs forge + FORGE_STD_DIR")
class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.dir, "src"))
        os.makedirs(os.path.join(self.dir, "lib"))
        shutil.copytree(os.environ["FORGE_STD_DIR"], os.path.join(self.dir, "lib", "forge-std"))
        open(os.path.join(self.dir, "src", "Vault.sol"), "w").write(VAULT)
        open(os.path.join(self.dir, "foundry.toml"), "w").write(
            '[profile.default]\nsrc="src"\nlibs=["lib"]\nremappings=["forge-std/=lib/forge-std/src/","src/=src/"]\n')

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def _run(self, test_src):
        async def llm(*a, **k):
            return "```solidity\n" + test_src + "\n```"
        target = {"source_files": [{"path": "src/Vault.sol", "content": VAULT}], "repo_commit": "abc"}
        return asyncio.run(fr.verify_with_foundry(ANALYSIS, target, {}, llm=llm, prepared_dir=self.dir))

    def test_real_bug_verified(self):
        res = self._run(REAL_TEST)
        self.assertTrue(res["verified"], res["reason"] + res.get("compile_errors", ""))
        self.assertEqual(len(res["runs"]), 3)

    def test_false_claim_not_verified_and_not_retried_into_pass(self):
        res = self._run(FALSE_CLAIM)
        self.assertFalse(res["verified"])
        self.assertEqual(res["stage"], "test")
        self.assertEqual(res["authoring_tries"], 1)

    def test_circular_never_runs(self):
        res = self._run(CIRCULAR)
        self.assertFalse(res["verified"])
        self.assertEqual(res["stage"], "static")


if __name__ == "__main__":
    unittest.main()
