"""Fix19 (Dec 19, 2026, Blade-approved top-3): Agent 8 Watchdog
containment. Audit CRITICAL: ALCHEMY_API_KEY + RPC allowlist handed
to untrusted LLM code, shared writable sandbox across trials, no
resource limits, exit-0-only pass, scope fail-open, fabricated
trials/hashes/logs.

Proofs: no network/secrets in env, fresh dir per trial (tamper +
state), scope fail-closed (EVM case-insensitive, Solana exact),
pass requires SIM_VALUE + assert evidence, rlimits/output/dir caps,
timeout process-group kill, truthful records, Boss compatibility.
"""
import asyncio
import hashlib
import os
import subprocess
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agents import b2_8_watchdog as wd
from agents.b2_10_boss import validate_triple_run_consensus

ADDR = "0x00000000000000000000000000000000000000Ab"
SOLANA_ID = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"

GOOD_POC = (
    "import json\n"
    "def withdraw(balance, amount):\n"
    "    return balance - amount\n"
    "gain = withdraw(1000, 400) - 400\n"
    "assert gain > 0\n"
    "print('SIM_VALUE ' + json.dumps({'kind': 'wei', "
    "'value': int(gain), 'role': 'attacker_gain'}))\n"
    "print('SIM_VALUE ' + json.dumps({'kind': 'wei', "
    "'value': int(gain), 'role': 'vault_loss'}))\n")


def payload(poc=GOOD_POC, **target_over):
    target = {"contract_address": ADDR, "in_scope_addresses": [ADDR]}
    target.update(target_over)
    return {"bounty": {"repo_url": "https://github.com/x/y"},
            "target": target, "poc": poc}


def run_watchdog(p, comms=None):
    return asyncio.run(wd.run(comms, p))


class ScopeFailClosedTest(unittest.TestCase):
    def test_validate_target_scope_semantics(self):
        self.assertFalse(wd.validate_target_scope({}, "https://x", [], ADDR))
        self.assertFalse(wd.validate_target_scope({}, "", [ADDR], ""))
        self.assertFalse(wd.validate_target_scope(
            {}, "", [ADDR], "0x0000000000000000000000000000000000000002"))
        # EVM case-insensitive.
        self.assertTrue(wd.validate_target_scope({}, "", [ADDR.lower()],
                                                 ADDR.upper().replace("0X", "0x")))
        # Solana case-sensitive: flipped case is a different program.
        self.assertTrue(wd.validate_target_scope({}, "", [SOLANA_ID], "",
                                                 SOLANA_ID))
        self.assertFalse(wd.validate_target_scope(
            {}, "", [SOLANA_ID], "", SOLANA_ID.swapcase()))

    def test_repo_url_alone_never_executes(self):
        res = run_watchdog({"bounty": {"repo_url": "https://github.com/x/y"},
                            "target": {}, "poc": GOOD_POC})
        self.assertIn("Scope violation", res["error"])
        self.assertFalse(res["scope_verified"])
        self.assertEqual(res["executed_trials"], 0)
        self.assertEqual(res["triple_run_results"], [])  # not fabricated
        self.assertIsNone(res["sandbox_build_hash"])
        self.assertIsNone(res["sandbox_destruction_hash"])
        self.assertFalse(res["sandbox_created"])

    def test_list_without_target_never_executes(self):
        res = run_watchdog(payload(contract_address=""))
        self.assertIn("no target", res["error"])
        self.assertEqual(res["executed_trials"], 0)

    def test_target_not_on_list_never_executes(self):
        res = run_watchdog(payload(
            contract_address="0x0000000000000000000000000000000000000002"))
        self.assertIn("not on the program's published", res["error"])
        self.assertEqual(res["executed_trials"], 0)

    def test_solana_program_id_exact_match_executes(self):
        res = run_watchdog({"target": {"program_id": SOLANA_ID,
                                       "program_ids": [SOLANA_ID]},
                            "poc": GOOD_POC})
        self.assertIsNone(res["error"])
        self.assertTrue(res["scope_verified"])
        self.assertEqual(res["trials_passed"], 3)

    def test_solana_case_flip_never_executes(self):
        res = run_watchdog({"target": {"program_id": SOLANA_ID.swapcase(),
                                       "program_ids": [SOLANA_ID]},
                            "poc": GOOD_POC})
        self.assertIn("Scope violation", res["error"])
        self.assertEqual(res["executed_trials"], 0)

    def test_malformed_payloads_fail_closed_without_crash(self):
        for bad in ({"target": [], "poc": GOOD_POC},
                    {"target": {"contract_address": ADDR,
                                "in_scope_addresses": ADDR},
                     "poc": GOOD_POC},
                    payload(poc=12345),
                    payload(poc=""),
                    None, "nope"):
            res = run_watchdog(bad)
            self.assertTrue(res["error"], bad)
            self.assertEqual(res["executed_trials"], 0)
            self.assertEqual(res["triple_run_results"], [])


class PassEvidenceTest(unittest.TestCase):
    def test_good_poc_passes_3_of_3_and_boss_agrees(self):
        res = run_watchdog(payload())
        self.assertIsNone(res["error"])
        self.assertEqual(res["executed_trials"], 3)
        self.assertEqual(res["trials_passed"], 3)
        for trial in res["triple_run_results"]:
            self.assertTrue(trial["executed"])
            self.assertTrue(trial["passed"])
            self.assertTrue(trial["agreed"])
            self.assertEqual(trial["exit_code"], 0)
            self.assertGreaterEqual(
                trial["evidence"]["valid_sim_value_lines"], 1)
            self.assertTrue(trial["evidence"]["poc_has_assert"])
        boss = validate_triple_run_consensus(res["triple_run_results"])
        self.assertTrue(boss["consensus_passed"], boss)

    def test_pass_only_poc_fails(self):
        res = run_watchdog(payload(poc="pass\n"))
        self.assertEqual(res["executed_trials"], 3)
        self.assertEqual(res["trials_passed"], 0)
        self.assertTrue(all(not t["passed"]
                            for t in res["triple_run_results"]))

    def test_assert_without_sim_value_fails(self):
        poc = "gain = 600\nassert gain > 0\nprint('gain', gain)\n"
        res = run_watchdog(payload(poc=poc))
        self.assertEqual(res["trials_passed"], 0)
        self.assertIn("SIM_VALUE",
                      res["triple_run_results"][0]["fail_reasons"][0]
                      if res["triple_run_results"][0]["fail_reasons"]
                      else "")

    def test_sim_value_without_assert_fails(self):
        poc = ("import json\nprint('SIM_VALUE ' + json.dumps("
               "{'kind': 'wei', 'value': 600}))\n")
        res = run_watchdog(payload(poc=poc))
        self.assertEqual(res["trials_passed"], 0)

    def test_zero_and_fake_sim_values_fail(self):
        poc = ("import json\ngain = 0\nassert gain == 0\n"
               "print('SIM_VALUE ' + json.dumps("
               "{'kind': 'wei', 'value': 0}))\n")
        res = run_watchdog(payload(poc=poc))
        self.assertEqual(res["trials_passed"], 0)


class ContainmentTest(unittest.TestCase):
    def test_env_is_scrubbed_allowlist_no_secrets(self):
        secrets = {"ALCHEMY_API_KEY": "alchemy-secret-value",
                   "NEON_CONNECTION_STRING": "neon-secret-value",
                   "GROQ_API_KEY": "groq-secret-value",
                   "GITHUB_TOKEN": "github-secret-value",
                   "EVIDENCE_SIGNING_KEY": "signing-secret-value"}
        poc = ("import json, os\n"
               "print(sorted(os.environ))\n"
               "print([v for v in os.environ.values() "
               "if 'secret-value' in v])\n"
               "gain = 600\nassert gain > 0\n"
               "print('SIM_VALUE ' + json.dumps("
               "{'kind': 'wei', 'value': gain}))\n")
        with mock.patch.dict(os.environ, secrets):
            res = run_watchdog(payload(poc=poc))
        stdout = res["triple_run_results"][0]["stdout"]
        self.assertEqual(res["trials_passed"], 3)
        for name, value in secrets.items():
            self.assertNotIn(name, stdout)
            self.assertNotIn(value, stdout)
        self.assertIn("[]", stdout)  # no secret values in env
        env = wd._scrubbed_poc_env("/g", "/p", "/w")
        self.assertEqual(set(env), set(wd._ENV_ALLOWLIST))
        self.assertEqual(res["network_allowed_hosts"], [])
        self.assertEqual(res["network"], "none")

    def test_network_and_subprocess_blocked(self):
        poc = '''
import json, sys
try:
    import socket
    socket.create_connection(("1.1.1.1", 443), timeout=2)
    print("NET OPEN")
except Exception as e:
    print("net blocked", type(e).__name__)
try:
    socket.getaddrinfo("example.com", 80)
    print("DNS OPEN")
except Exception as e:
    print("dns blocked", type(e).__name__)
try:
    import subprocess
    subprocess.run(["curl", "https://example.com"])
    print("SUBPROCESS OPEN")
except Exception as e:
    print("subprocess blocked", type(e).__name__)
try:
    import urllib.request
    urllib.request.urlopen("https://example.com", timeout=2)
    print("URLLIB OPEN")
except Exception as e:
    print("urllib blocked", type(e).__name__)
try:
    sys.modules["_socket"].socket()
    print("RAW SOCKET OPEN")
except Exception as e:
    print("raw socket blocked", type(e).__name__)
gain = 600
assert gain > 0
print("SIM_VALUE " + json.dumps({"kind": "wei", "value": gain}))
'''
        res = run_watchdog(payload(poc=poc))
        stdout = res["triple_run_results"][0]["stdout"]
        self.assertEqual(res["trials_passed"], 3, stdout)
        self.assertNotIn("OPEN", stdout)
        self.assertEqual(stdout.count("blocked"), 5)

    def test_guard_fallback_without_netns_or_uid_drop(self):
        # GitHub Actions worst case: no namespace, same uid. The
        # in-process guard + env scrub must still hold.
        poc = '''
import json, os
try:
    import socket
    socket.create_connection(("1.1.1.1", 443), timeout=2)
    print("NET OPEN")
except Exception:
    print("net blocked")
try:
    open("/etc/passwd").read()
    print("PASSWD READ")
except Exception:
    print("passwd blocked")
print("alchemy in env", "ALCHEMY_API_KEY" in os.environ)
gain = 600
assert gain > 0
print("SIM_VALUE " + json.dumps({"kind": "wei", "value": gain}))
'''
        env = {"BBB_WATCHDOG_DISABLE_NETNS": "1",
               "BBB_WATCHDOG_DISABLE_UID_DROP": "1",
               "ALCHEMY_API_KEY": "alchemy-secret-value"}
        with mock.patch.dict(os.environ, env):
            res = run_watchdog(payload(poc=poc))
        stdout = res["triple_run_results"][0]["stdout"]
        self.assertEqual(res["trials_passed"], 3, stdout)
        self.assertIn("net blocked", stdout)
        self.assertIn("passwd blocked", stdout)
        self.assertIn("alchemy in env False", stdout)
        self.assertFalse(res["containment"]["network_namespace"])
        self.assertTrue(any("in-process guard only" in limit
                            for limit in res["containment"]["limitations"]))

    def test_fresh_dir_per_trial_no_state_no_tamper(self):
        poc = '''
import json, os
marker = os.path.join(os.environ["BBB_WATCHDOG_WORKDIR"], "marker")
print("marker preexists", os.path.exists(marker))
with open(marker, "w") as fh:
    fh.write("trial state")
for target in (os.path.join(os.environ["BBB_WATCHDOG_POCDIR"],
                            "exploit_poc.py"),
               os.path.join(os.environ["BBB_WATCHDOG_GUARDDIR"],
                            "sitecustomize.py")):
    try:
        with open(target, "w") as fh:
            fh.write("tampered")
        print("TAMPERED", os.path.basename(target))
    except Exception:
        print("tamper blocked", os.path.basename(target))
gain = 600
assert gain > 0
print("SIM_VALUE " + json.dumps({"kind": "wei", "value": gain}))
'''
        res = run_watchdog(payload(poc=poc))
        self.assertEqual(res["trials_passed"], 3)
        stdouts = [t["stdout"] for t in res["triple_run_results"]]
        self.assertEqual(len(set(stdouts)), 1)  # identical: fresh dirs
        self.assertIn("marker preexists False", stdouts[0])
        self.assertNotIn("TAMPERED", stdouts[0])
        self.assertEqual(stdouts[0].count("tamper blocked"), 2)


class ResourceLimitsTest(unittest.TestCase):
    def test_timeout_kills_and_records_truthfully(self):
        poc = "import time\ntime.sleep(30)\n"
        with mock.patch.object(wd, "TRIAL_TIMEOUT_SECONDS", 1):
            start = time.monotonic()
            res = run_watchdog(payload(poc=poc))
            elapsed = time.monotonic() - start
        self.assertLess(elapsed, 15)
        self.assertEqual(res["trials_passed"], 0)
        for trial in res["triple_run_results"]:
            self.assertTrue(trial["executed"])
            self.assertTrue(trial["timed_out"])
            self.assertEqual(trial["exit_code"], 124)

    def test_process_group_kill_reaps_grandchildren(self):
        proc = subprocess.Popen(
            ["/bin/sh", "-c", "sleep 30 & echo $!; wait"],
            stdout=subprocess.PIPE, text=True, start_new_session=True)
        grandchild = int(proc.stdout.readline().strip())
        wd._terminate_process_group(proc)
        deadline = time.monotonic() + 5
        state = "?"
        while time.monotonic() < deadline:
            try:
                with open(f"/proc/{grandchild}/stat") as fh:
                    state = fh.read().rsplit(") ", 1)[-1].split()[0]
            except OSError:
                state = "gone"
                break
            if state == "Z":
                break
            time.sleep(0.05)
        self.assertIn(state, ("gone", "Z"))

    def test_output_cap_kills_flood(self):
        poc = ("import json\ngain = 600\nassert gain > 0\n"
               "print('x' * 1000000)\n"
               "print('SIM_VALUE ' + json.dumps("
               "{'kind': 'wei', 'value': gain}))\n")
        with mock.patch.object(wd, "MAX_OUTPUT_BYTES", 4096):
            res = run_watchdog(payload(poc=poc))
        self.assertEqual(res["trials_passed"], 0)
        trial = res["triple_run_results"][0]
        self.assertTrue(trial["stdout_truncated"])
        self.assertLessEqual(len(trial["stdout"].encode()), 4096)

    def test_memory_limit(self):
        poc = "blob = bytearray(3 * 1024 * 1024 * 1024)\nprint(len(blob))\n"
        res = run_watchdog(payload(poc=poc))
        self.assertEqual(res["trials_passed"], 0)
        self.assertNotEqual(res["triple_run_results"][0]["exit_code"], 0)

    def test_file_size_limit(self):
        poc = ("with open('big.bin', 'wb') as fh:\n"
               "    fh.write(b'x' * (64 * 1024 * 1024))\n"
               "print('wrote big file')\n")
        res = run_watchdog(payload(poc=poc))
        self.assertEqual(res["trials_passed"], 0)
        self.assertNotIn("wrote big file",
                         res["triple_run_results"][0]["stdout"])


class TruthfulRecordsTest(unittest.TestCase):
    def test_hashes_are_record_hashes_and_sandbox_gone(self):
        res = run_watchdog(payload())
        self.assertTrue(res["sandbox_destroyed"])
        self.assertFalse(os.path.exists(res["sandbox_path_used"]))
        for key in ("sandbox_build_hash", "sandbox_destruction_hash"):
            self.assertRegex(res[key], r"^[0-9a-f]{64}$")
        self.assertEqual(res["sandbox_build_hash"],
                         res["sandbox_build_record_hash"])
        self.assertIn("not proof of isolation", res["hash_semantics"])
        self.assertEqual(res["poc_sha256"],
                         hashlib.sha256(GOOD_POC.encode()).hexdigest())
        self.assertEqual(res["guard_sha256"], wd._GUARD_SHA256)

    def test_destroy_refuses_arbitrary_paths(self):
        destroyed, record_hash = wd.destroy_isolated_sandbox("/tmp")
        self.assertFalse(destroyed)
        self.assertEqual(record_hash, "")
        self.assertTrue(os.path.isdir("/tmp"))

    def test_comms_log_truthful_and_failure_tolerated(self):
        messages = []

        class FakeComms:
            async def save_pipeline_log(self, phase, message):
                messages.append(message)

        run_watchdog({"bounty": {"repo_url": "https://github.com/x/y"},
                      "target": {}, "poc": GOOD_POC}, FakeComms())
        self.assertIn("did not execute", messages[0])
        self.assertNotIn("executed PoC 3", messages[0])

        class BrokenComms:
            async def save_pipeline_log(self, phase, message):
                raise RuntimeError("neon down")

        res = run_watchdog(payload(), BrokenComms())
        self.assertEqual(res["trials_passed"], 3)
        self.assertIn("neon down", res["comms_log_error"])


if __name__ == "__main__":
    unittest.main()
