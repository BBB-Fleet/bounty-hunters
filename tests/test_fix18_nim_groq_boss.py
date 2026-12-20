"""Fix18 (Dec 19, 2026, Blade go): NIM timeout root cause, Groq
fallback model, Agent 10 Boss shared gate.

NIM: Neon rows 614-643 showed 25/27 NIM attempts with no status and
blank error — str(asyncio.TimeoutError()) is "". The 120s total
timeout on a non-streaming ~57KB-excerpt + 6000-token request was
the cause, not the key/model/endpoint (zero 4xx; 1 served ~95s).
Fix: 360s NIM timeout, no retry on timeout, error_type/elapsed_ms
recorded.

Groq: fallback is gpt-oss-120b both tiers + qwen3.8-27b overflow
bucket; llama-prompt-guard-2 (15K/500K) is a classifier, not chat.
Budget 7000 under the 8K TPM cap.

Boss: evaluate_consensus == run() gate; assert bypasses denied;
trial pass derived (exit_code=False denies).
"""
import asyncio
import hashlib
import os
import sys
import unittest
from datetime import datetime
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agents.b2_10_boss import (
    evaluate_consensus, inspect_poc_compliance, run,
    validate_triple_run_consensus)
from core import llm_client
from core.bounty_shared_config import (
    GROQ_MODEL_FAST, GROQ_MODEL_OVERFLOW, GROQ_MODEL_QUALITY)

GOOD_POC = (
    "import json\n"
    "def withdraw(balance, amount):\n"
    "    return balance - amount\n"
    "gain = withdraw(1000, 400) - 400\n"
    "assert gain > 0\n"
    "print('SIM_VALUE ' + json.dumps({'kind': 'wei', "
    "'value': int(gain)}))\n")


def trial(**over):
    base = {"exit_code": 0, "stdout": "SIM_VALUE ok\n", "stderr": "",
            "passed": True, "agreed": True}
    base.update(over)
    return base


def payload(**over):
    base = {"poc": GOOD_POC, "poc_code": GOOD_POC,
            "math_verified": True,
            "triple_run_results": [trial(), trial(), trial()]}
    base.update(over)
    return base


class GroqModelTest(unittest.TestCase):
    def test_fallback_is_120b_both_tiers_qwen_overflow(self):
        self.assertEqual(GROQ_MODEL_FAST, "openai/gpt-oss-120b")
        self.assertEqual(GROQ_MODEL_QUALITY, "openai/gpt-oss-120b")
        self.assertEqual(GROQ_MODEL_OVERFLOW, "qwen/qwen3.8-27b")

    def test_budget_under_tpm_cap_with_margin(self):
        self.assertLess(llm_client.DEFAULT_GROQ_REQUEST_TOKEN_BUDGET, 8000)
        self.assertEqual(llm_client.DEFAULT_GROQ_REQUEST_TOKEN_BUDGET, 7000)

    def test_chain_order_and_models(self):
        env = {"NVIDIA_API_KEY": "x", "GROQ_API_KEY": "x"}
        with mock.patch.dict(os.environ, env, clear=False):
            for k in ("GEMINI_API_KEY", "FLEET_LLM_PRIMARY",
                      "FLEET_LLM_ENABLE_GEMINI", "GROQ_MODEL_FAST",
                      "GROQ_MODEL_QUALITY", "GROQ_MODEL_OVERFLOW",
                      "NVIDIA_TIMEOUT_SECONDS"):
                os.environ.pop(k, None)
            chain, _ = llm_client._provider_chain()
        self.assertEqual([p["name"] for p in chain],
                         ["nvidia", "groq", "groq-qwen"])
        self.assertEqual(chain[0]["timeout"], 360)
        self.assertEqual(chain[1]["model_fast"], "openai/gpt-oss-120b")
        self.assertEqual(chain[1]["model_quality"], "openai/gpt-oss-120b")
        self.assertEqual(chain[2]["model_quality"], "qwen/qwen3.8-27b")


class _TimeoutSession:
    calls = 0

    def __init__(self, *a, **kw):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    def post(self, *a, **kw):
        _TimeoutSession.calls += 1
        raise asyncio.TimeoutError()


class NimTimeoutTest(unittest.TestCase):
    def test_timeout_named_not_retried(self):
        _TimeoutSession.calls = 0
        provider = {"name": "nvidia", "base_url": "https://x/v1",
                    "key": "k", "model_fast": "m", "model_quality": "m",
                    "budget": 32000, "timeout": 360}
        async def _nopace():
            return None
        with mock.patch.object(llm_client.aiohttp, "ClientSession",
                               _TimeoutSession), \
                mock.patch.object(llm_client, "_pace", _nopace):
            content, attempt = asyncio.run(llm_client._call_provider(
                provider, "p", "s", 0.2, 6000, True))
        self.assertIsNone(content)
        self.assertEqual(_TimeoutSession.calls, 1)  # no second timeout burn
        self.assertEqual(attempt["error_type"], "TimeoutError")
        self.assertIn("TimeoutError", attempt["error"])
        self.assertTrue(attempt["timeout"])
        self.assertIsNotNone(attempt["elapsed_ms"])


class BossGateTest(unittest.TestCase):
    def test_approve_and_hash(self):
        res = evaluate_consensus(payload())
        self.assertEqual(res["verdict"], "APPROVED")
        self.assertEqual(
            res["verified_consensus_hash"],
            hashlib.sha256(b"SIM_VALUE ok\n").hexdigest())
        self.assertEqual(res["trials"], res["consensus_trials"])

    def test_evaluate_consensus_no_math_or_peer_bypass(self):
        # Fix25: Fleet 2 never denies. Trials passed but a gate
        # failed = POSSIBLE (Fleet 1 decides), never DENIED.
        for over in ({"math_verified": False},
                     {"peer_votes": [False]}, {"peer_votes": "yes"}):
            res = evaluate_consensus(payload(**over))
            self.assertEqual(res["verdict"], "POSSIBLE")
            self.assertEqual(res["fleet2_outcome"], "POSSIBLE")
            self.assertFalse(res["consensus_passed"])

    def test_gate_parity_with_run(self):
        for over in ({}, {"math_verified": False},
                     {"peer_votes": [False]}, {"poc": "x",
                     "poc_code": "y"}, {"triple_run_results": []}):
            p = payload(**over)
            via_eval = evaluate_consensus(p)
            via_run = asyncio.run(run(None, p))
            for k in ("agent", "phase", "timestamp"):
                via_run.pop(k, None)
            self.assertEqual(via_eval, via_run)

    def test_non_dict_and_non_string_unsure_not_crash(self):
        # Fix25: malformed payload = UNSURE, never DENIED.
        for bad in (None, "x", 123, []):
            self.assertEqual(evaluate_consensus(bad)["verdict"], "UNSURE")
        self.assertIn(evaluate_consensus(
            payload(poc=123, poc_code=123))["verdict"],
            ("UNSURE", "POSSIBLE"))

    def test_timestamp_timezone_aware(self):
        ts = asyncio.run(run(None, payload()))["timestamp"]
        self.assertIsNotNone(datetime.fromisoformat(ts).tzinfo)


class BossTrialTest(unittest.TestCase):
    def test_bool_exit_code_denies(self):
        res = validate_triple_run_consensus(
            [trial(exit_code=False)] * 3)
        self.assertFalse(res["consensus_passed"])

    def test_traceback_stderr_denies_warning_passes(self):
        bad = trial(stderr="Traceback (most recent call last):\n boom")
        self.assertFalse(validate_triple_run_consensus(
            [bad, trial(), trial()])["consensus_passed"])
        ok = trial(stderr="DeprecationWarning: x")
        self.assertTrue(validate_triple_run_consensus(
            [ok, trial(), trial()])["consensus_passed"])

    def test_flags_are_veto_not_evidence(self):
        self.assertFalse(validate_triple_run_consensus(
            [trial(passed=False), trial(), trial()])["consensus_passed"])
        missing = trial()
        del missing["passed"]
        self.assertFalse(validate_triple_run_consensus(
            [missing, trial(), trial()])["consensus_passed"])
        self.assertFalse(validate_triple_run_consensus(
            [trial(exit_code=1), trial(), trial()])["consensus_passed"])


class BossAssertTest(unittest.TestCase):
    def test_good_poc_compliant(self):
        self.assertTrue(inspect_poc_compliance(GOOD_POC)[0])

    def test_bypasses_denied(self):
        cases = {
            "bool": "assert bool(1)\na=1\nb=2\nc=3\n",
            "len_const": "assert len('ab') == 2\na=1\nb=2\nc=3\n",
            "reassign": "x = compute()\nx = 1\nassert x == 1\na=1\nb=2\n",
            "dead": "if False:\n    assert compute() > 0\na=1\nb=2\nc=3\n",
            "swallowed": "try:\n    assert compute() > 0\n"
                         "except AssertionError:\n    pass\na=1\nb=2\n",
            "never_called": "def f():\n    assert compute() > 0\n"
                            "a=1\nb=2\nc=3\n",
            "cross_scope": "def f():\n    x = compute()\n"
                           "assert x > 0\na=1\nb=2\n",
            "literal_func": "def f():\n    return 1\n"
                            "assert f() == 1\na=1\nb=2\n",
        }
        for name, code in cases.items():
            with self.subTest(name=name):
                self.assertFalse(inspect_poc_compliance(code)[0])

    def test_real_asserts_pass(self):
        cases = {
            "rpc": "bal = w3.eth.get_balance(addr)\nassert bal > 0\n"
                   "a=1\nb=2\nc=3\n",
            "main_guard": "def main():\n    assert compute() > 0\n"
                          "if __name__ == '__main__':\n    main()\n"
                          "a=1\nb=2\n",
            "assert_true": "assertTrue(compute() > 0)\na=1\nb=2\nc=3\n",
        }
        for name, code in cases.items():
            with self.subTest(name=name):
                self.assertTrue(inspect_poc_compliance(code)[0])

    def test_non_string_denies_not_crashes(self):
        for bad in (None, 123, [], b"assert x"):
            self.assertFalse(inspect_poc_compliance(bad)[0])


if __name__ == "__main__":
    unittest.main()
