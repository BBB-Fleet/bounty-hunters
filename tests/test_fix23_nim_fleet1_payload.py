"""Fix23 (Dec 20, 2026, Blade): NIM effort fix + Fleet1 payload.

1. NIM GLM always thought at max effort: `enable_thinking` is
   unsupported by its chat template. Payload now sends
   chat_template_kwargs reasoning_effort=low + clear_thinking=true,
   no enable_thinking. A slow 504 is never retried. An empty-200
   retry lowers effort (low -> minimal) at the SAME max_tokens
   instead of doubling the cap. Provider label = who served
   (Groq-served rows were labelled nvidia; failed chains labelled
   with the last provider tried).
2. Fleet 2 Neon payload completeness for Fleet 1: provider
   attempts, fidelity gate result, PoC author, scope basis,
   verdict reason, simulation_poc, trials travel flat on denied
   and pending rows (audit vs fleet1_review_bridge renderer
   fields). Row -> render shape is simulated from the saved row.
   Nothing submits externally.
"""
import asyncio
import json
import os
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for _name in ("aiohttp", "asyncpg", "dotenv", "fpdf"):
    try:
        __import__(_name)
    except ImportError:
        _m = types.ModuleType(_name)
        _m.load_dotenv = lambda *a, **k: None
        _m.ClientSession = object
        _m.ClientTimeout = lambda total=None: None
        sys.modules[_name] = _m

from core import llm_client
from core import source_analysis as sa
import run_bounty_16_cycles as runner


class _Resp:
    def __init__(self, status, data=None, text=""):
        self.status = status
        self._data = data or {}
        self._text = text

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    def raise_for_status(self):
        pass

    async def json(self):
        return self._data

    async def text(self):
        return self._text


class _Session:
    queue = []
    payloads = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    def post(self, url, headers=None, json=None, timeout=None):
        _Session.payloads.append((url, json))
        return _Session.queue.pop(0)


def _good(content):
    return _Resp(200, {"choices": [{"finish_reason": "stop",
                                    "message": {"content": content}}],
                       "usage": {}})


def _empty():
    return _Resp(200, {"choices": [{"finish_reason": "length", "message": {
        "content": None, "reasoning_content": "thinking..."}}],
        "usage": {}})


class NimFixTest(unittest.TestCase):
    def _run(self, queue, max_tokens=3000):
        _Session.queue = list(queue)
        _Session.payloads = []
        llm_client.clear_usage_log()
        env = {"NVIDIA_API_KEY": "x", "GROQ_API_KEY": "x"}
        real_sleep = asyncio.sleep

        async def fast_sleep(*_a):
            await real_sleep(0)

        with mock.patch.dict(os.environ, env, clear=False), \
                mock.patch.object(llm_client.aiohttp, "ClientSession",
                                  _Session), \
                mock.patch.object(llm_client, "_pace",
                                  new=lambda: real_sleep(0)), \
                mock.patch.object(llm_client.asyncio, "sleep",
                                  new=fast_sleep):
            return asyncio.run(llm_client.query_llm(
                "analyze", system_prompt="s", max_tokens=max_tokens))

    def test_payload_effort_low_no_enable_thinking_env_ignored(self):
        with mock.patch.dict(os.environ,
                             {"NVIDIA_ENABLE_THINKING": "1"}, clear=False):
            payload = llm_client._build_payload(
                {"name": "nvidia"}, "z-ai/glm-5.3-flash", "p", "s",
                0.2, 6000)
        self.assertEqual(payload["chat_template_kwargs"],
                         {"reasoning_effort": "low",
                          "clear_thinking": True})

    def test_504_never_retried_groq_serves_and_is_labelled(self):
        out = self._run([_Resp(504, text="gateway timeout"),
                         _good("groq answer")])
        self.assertEqual(out, "groq answer")
        urls = [u for u, _ in _Session.payloads]
        self.assertEqual(len(urls), 2)  # 1 NIM (no 504 retry) + 1 Groq
        self.assertIn("nvidia", urls[0])
        self.assertIn("groq", urls[1])
        usage = llm_client.LAST_USAGE
        self.assertEqual(usage["provider"], "groq")
        self.assertEqual(usage["served_by"], "groq")
        nim = [a for a in usage["attempts"]
               if a.get("provider") == "nvidia"][0]
        self.assertEqual(nim["status"], 504)
        self.assertEqual(nim["reasoning_effort"], "low")
        self.assertIn("elapsed_ms", nim)

    def test_empty_200_retry_lowers_effort_same_tokens(self):
        out = self._run([_empty(), _empty(), _good("groq answer")])
        self.assertEqual(out, "groq answer")
        nim_payloads = [p for u, p in _Session.payloads if "nvidia" in u]
        self.assertEqual(len(nim_payloads), 2)
        self.assertEqual([p["max_tokens"] for p in nim_payloads],
                         [3000, 3000])  # never doubled
        self.assertEqual(
            [p["chat_template_kwargs"]["reasoning_effort"]
             for p in nim_payloads], ["low", "minimal"])
        self.assertEqual(llm_client.LAST_USAGE["provider"], "groq")
        nim = [a for a in llm_client.LAST_USAGE["attempts"]
               if a.get("provider") == "nvidia"][0]
        self.assertEqual(nim["empty_retry_reasoning_effort"], "minimal")

    def test_failed_chain_labels_nobody_as_serving(self):
        out = self._run([_Resp(504, text="slow"),
                         _Resp(429, text="cap"), _Resp(429, text="cap"),
                         _Resp(429, text="cap"), _Resp(429, text="cap")])
        self.assertIsNone(out)  # cap exhausted
        usage = llm_client.LAST_USAGE
        self.assertIsNone(usage["provider"])
        self.assertIsNone(usage["served_by"])
        self.assertEqual(usage["last_provider_attempted"], "groq-qwen")


VAULT = """contract Vault {
    address public owner;
    uint256 public total;
    function withdraw(uint256 amount) public onlyOwner {
        total -= amount;
        payable(msg.sender).transfer(amount);
    }
}
"""
SIM_KEPT = (
    "import json\n"
    "def withdraw(balance, amount, caller, owner):\n"
    "    assert caller == owner, 'onlyOwner'\n"
    "    return balance - amount\n"
    "gain = withdraw(1000, 400, 'attacker', 'owner') - 400\n"
    "assert gain > 0\n"
    "print('SIM_VALUE ' + json.dumps({'kind': 'wei', 'value': int(gain), "
    "'computed_from': 'x', 'role': 'attacker_gain'}))\n"
    "print('SIM_VALUE ' + json.dumps({'kind': 'wei', 'value': int(gain), "
    "'computed_from': 'y', 'role': 'vault_loss'}))\n")


def _analysis_json(sim, confidence=0.9):
    return json.dumps({
        "vulnerability_class": "access_control", "hypothesis": "h",
        "impact": "i", "target_file": "contracts/Vault.sol",
        "target_function": "withdraw", "line_start": 4, "line_end": 7,
        "function_selector": "", "function_signature": "",
        "target_address": "", "poc_plan": "p",
        "simulation_poc": sim, "confidence": confidence})


def _target():
    return {"source_files": [{"path": "contracts/Vault.sol",
                              "content": VAULT}],
            "chain": "unknown", "executable_chain": "",
            "in_scope_addresses": [], "asset_names": [], "scope": []}


class FidelityAndLabelTest(unittest.TestCase):
    def _analyze(self, fake):
        return asyncio.run(sa.analyze_source(
            _target(), {"bounty_title": "T"}, query_llm=fake))

    def test_fidelity_pass_recorded_structured(self):
        async def fake(prompt, **kw):
            return _analysis_json(SIM_KEPT)
        result = self._analyze(fake)
        self.assertEqual(result["simulation_fidelity"]["passed"], True)
        self.assertEqual(result["simulation_fidelity"]["status"], "passed")
        self.assertTrue(result["simulation_poc"])

    def test_fidelity_not_run_recorded_with_reason(self):
        async def fake(prompt, **kw):
            return _analysis_json(SIM_KEPT, confidence=0.1)
        result = self._analyze(fake)
        self.assertIsNone(result["simulation_fidelity"]["passed"])
        self.assertEqual(result["simulation_fidelity"]["status"], "not_run")
        self.assertIn("confidence", result["simulation_fidelity"]["notes"][0])

    def test_stale_usage_never_labels_this_call(self):
        llm_client.LAST_USAGE = {"provider": "nvidia",
                                 "model": "z-ai/glm-5.3-flash"}

        async def fake(prompt, **kw):
            return _analysis_json(SIM_KEPT)  # does not touch LAST_USAGE
        result = self._analyze(fake)
        self.assertEqual(result["llm_provider"], "")

    def test_kept_original_keeps_its_provider_label(self):
        calls = []

        async def fake(prompt, **kw):
            calls.append(1)
            if len(calls) == 1:
                llm_client.LAST_USAGE = {
                    "provider": "groq", "model": "openai/gpt-oss-120b",
                    "attempts": [{"provider": "nvidia", "status": 504},
                                 {"provider": "groq", "status": 200}],
                    "chain_config": {"chain": ["nvidia", "groq"]}}
                # grounded, no valid sim -> sim-repair retry
                return _analysis_json("")
            llm_client.LAST_USAGE = {
                "provider": "nvidia", "model": "z-ai/glm-5.3-flash",
                "attempts": [{"provider": "nvidia", "status": 200}],
                "chain_config": {"chain": ["nvidia", "groq"]}}
            return _analysis_json("", confidence=0.0)

        result = self._analyze(fake)
        self.assertEqual(len(calls), 2)
        self.assertTrue(result["grounded"])  # original kept
        self.assertEqual(result["llm_provider"], "groq")
        providers = [a["provider"]
                     for a in result["llm_provider_attempts"]]
        self.assertIn("nvidia", providers)  # attempts stay honest


class _Comms:
    def __init__(self):
        self.saved = []

    async def save_to_handoff(self, submission):
        self.saved.append(submission)


class Fleet1PayloadTest(unittest.TestCase):
    def test_possible_payload_flat_fields_and_row_render_shape(self):
        # Fix25: grounded + 2/3 trials, fidelity failed = POSSIBLE.
        comms = _Comms()
        bounty = {"bounty_id": "immunefi:acme", "bounty_title": "Acme",
                  "bounty_platform": "immunefi",
                  "platform_url": "https://immunefi.com/bug-bounty/acme/",
                  "repo_url": "https://github.com/acme/contracts",
                  "program_max_payout_usd": 100000}
        target = {"repo_url": bounty["repo_url"], "chain": "ethereum",
                  "chain_id": 1, "asset_class": "smart_contract",
                  "source_fetch_status": "fetched",
                  "source_files": [{"path": "contracts/Vault.sol",
                                    "content": VAULT}]}
        analysis = {
            "grounded": True, "confidence": 0.9,
            "target_file": "contracts/Vault.sol",
            "target_function": "withdraw",
            "simulation_poc": "",
            "simulation_poc_rejected": SIM_KEPT,
            "simulation_fidelity": {
                "passed": False, "status": "failed",
                "notes": ["simulation fidelity: omitted onlyOwner"]},
            "llm_provider": "groq", "llm_model": "openai/gpt-oss-120b",
            "llm_provider_attempts": [
                {"provider": "nvidia", "status": 504,
                 "reasoning_effort": "low", "elapsed_ms": 300000},
                {"provider": "groq", "status": 200}],
            "llm_chain_config": {"chain": ["nvidia", "groq"],
                                 "nvidia_key_present": True},
            "poc_author_agent_id": 7, "poc_author": "Minter",
            "validation_notes": ["fidelity failed"],
        }
        trials = [{"trial": 1, "exit_code": 0, "passed": True},
                  {"trial": 2, "exit_code": 1, "passed": False},
                  {"trial": 3, "exit_code": 0, "passed": True}]
        asyncio.run(runner._stage_outcome(
            comms, bounty, target, "Boss consensus not passed",
            poc_code=SIM_KEPT, attempt_count=2, analysis=analysis,
            source_analysis=analysis,
            specialist={"agent_id": 7, "agent_name": "B2 Minter",
                        "poc_author_agent_id": 7, "poc_author": "Minter",
                        "target_function": "withdraw"},
            attempt_started_at="2026-12-20T06:00:00+00:00",
            outcome_kind="boss_consensus", trial_results=trials))
        saved = comms.saved[0]
        # Neon payload survives JSON round-trip (jsonb shape).
        payload = json.loads(json.dumps(saved["submission_payload"]))
        self.assertEqual(payload["llm_provider"], "groq")
        self.assertEqual(payload["llm_provider_attempts"][0]["status"], 504)
        self.assertEqual(payload["fidelity_gate_result"]["passed"], False)
        self.assertEqual(payload["simulation_fidelity"]["status"], "failed")
        self.assertEqual(payload["poc_author_agent_id"], 7)
        self.assertEqual(payload["author_agent_id"], 7)
        self.assertEqual(payload["specialist"]["poc_author_agent_id"], 7)
        self.assertEqual(payload["scope_basis"], "")
        self.assertEqual(payload["scope_check"]["guideline_check"], "not_run")
        self.assertEqual(payload["fleet2_outcome"], "POSSIBLE")
        self.assertEqual(payload["verdict"], "FLEET2_POSSIBLE")
        self.assertIn("Boss consensus not passed", payload["verdict_reason"])
        self.assertEqual(payload["simulation_poc"], "")
        self.assertEqual(payload["simulation_poc_rejected"], SIM_KEPT)
        self.assertEqual(payload["trials_run"], 3)
        self.assertEqual(payload["trials_passed"], 2)
        self.assertEqual(payload["consensus_trials"], 3)
        self.assertEqual(payload["target_function"], "withdraw")
        formatted = saved["formatted_submission"]
        for text in ("PoC author agent:** 7", "groq / openai/gpt-oss-120b",
                     "Simulation fidelity gate:** failed"):
            self.assertIn(text, formatted)

        # Row -> Fleet1 renderer shape (extract_fleet2_info fields):
        row = {"review_id": saved["review_id"],
               "bounty_title": "Acme", "bounty_platform": "immunefi",
               "platform_url": bounty["platform_url"],
               "repo_url": bounty["repo_url"],
               "consensus_trials": saved["consensus_trials"],
               "attempt_count": saved["attempt_count"],
               "poc_code": saved["poc_code"],
               "trial_results": json.dumps(saved["trial_results"]),
               "status": saved["status"],
               "created_at": payload["denied_at"]}
        rendered_trials = json.loads(row["trial_results"])
        self.assertEqual(len(rendered_trials), 3)
        self.assertEqual(
            sum(1 for t in rendered_trials if t["passed"]), 2)
        self.assertEqual(payload["agent_name"], "B2 Minter")
        self.assertEqual(payload["agent_id"], 7)
        self.assertEqual(payload["attempt_count"], row["attempt_count"])
        self.assertEqual(payload["poc_code"], row["poc_code"])
        self.assertEqual(payload["program_url"], row["platform_url"])
        self.assertTrue(payload["denied_at"])

    def test_pending_helper_scope_and_verdict(self):
        fields = runner._fleet1_payload_fields(
            analysis={"llm_provider": "nvidia",
                      "llm_model": "z-ai/glm-5.3-flash",
                      "llm_provider_attempts": [
                          {"provider": "nvidia", "status": 200}],
                      "simulation_fidelity": {"passed": True,
                                              "status": "passed",
                                              "notes": []},
                      "poc_author_agent_id": 5, "poc_author": "Lender",
                      "target_file": "contracts/Vault.sol",
                      "target_function": "withdraw"},
            specialist_summary={"agent_name": "B2 Lender"},
            verdict="PENDING_FLEET1_REVIEW",
            verdict_reason="Boss APPROVED 3/3; scope proven",
            trial_results=[{"passed": True}] * 3,
            scope_check={"guideline_check": "PASSED",
                         "scope_basis": "contract_address",
                         "in_scope": True, "reason": "on list"},
            simulation_poc=SIM_KEPT)
        self.assertEqual(fields["scope_basis"], "contract_address")
        self.assertEqual(fields["scope_check"]["in_scope"], True)
        self.assertEqual(fields["verdict"], "PENDING_FLEET1_REVIEW")
        self.assertEqual(fields["simulation_poc"], SIM_KEPT)
        self.assertEqual(fields["trials_passed"], 3)
        self.assertEqual(fields["llm_provider"], "nvidia")


if __name__ == "__main__":
    unittest.main()
