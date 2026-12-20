"""Dec 17, 2026: NIM GLM primary must actually fire.

Neon evidence (ledger 574): chain-failure summaries read
"nvidia: 200; groq: 413 ..." — NIM answered HTTP 200 with empty
content (reasoning budget spent, no answer) and the chain silently
fell through to Groq gpt-oss-20b. These tests pin the swap fix:
NIM first with thinking off, Gemini out unless re-enabled, Groq
fallback only, empty-200 retried on the same provider with a
lowered reasoning effort (Fix23) and recorded by name.
"""
import asyncio
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core import llm_client


class ProviderChainTest(unittest.TestCase):
    def _chain(self, env):
        with mock.patch.dict(os.environ, env, clear=False):
            for k in ("NVIDIA_API_KEY", "GEMINI_API_KEY", "GROQ_API_KEY",
                      "FLEET_LLM_PRIMARY", "FLEET_LLM_ENABLE_GEMINI"):
                if k not in env:
                    os.environ.pop(k, None)
            return llm_client._provider_chain()

    def test_nim_first_groq_fallback_gemini_skipped(self):
        chain, skipped = self._chain({
            "NVIDIA_API_KEY": "x", "GEMINI_API_KEY": "x",
            "GROQ_API_KEY": "x"})
        self.assertEqual([p["name"] for p in chain],
                         ["nvidia", "groq", "groq-qwen"])  # Fix18 overflow
        self.assertTrue(any(s["provider"] == "gemini" for s in skipped))

    def test_gemini_only_when_explicitly_enabled(self):
        chain, _ = self._chain({
            "NVIDIA_API_KEY": "x", "GEMINI_API_KEY": "x",
            "GROQ_API_KEY": "x", "FLEET_LLM_ENABLE_GEMINI": "1"})
        self.assertEqual([p["name"] for p in chain],
                         ["nvidia", "gemini", "groq", "groq-qwen"])

    def test_missing_nim_key_falls_to_groq_and_says_why(self):
        chain, skipped = self._chain({"GROQ_API_KEY": "x"})
        self.assertEqual([p["name"] for p in chain], ["groq", "groq-qwen"])
        self.assertTrue(any(
            s["provider"] == "nvidia" and "not set" in s["skipped"]
            for s in skipped))

    def test_nim_payload_low_reasoning_effort(self):
        # Fix23: enable_thinking is unsupported by the GLM NIM
        # template (GLM thought at max effort regardless); the
        # supported knob is reasoning_effort low + clear_thinking.
        payload = llm_client._build_payload(
            {"name": "nvidia"}, "z-ai/glm-5.3-flash", "p", "s", 0.2, 6000)
        self.assertEqual(payload["chat_template_kwargs"],
                         {"reasoning_effort": "low",
                          "clear_thinking": True})
        self.assertNotIn("enable_thinking",
                         payload["chat_template_kwargs"])
        self.assertEqual(payload["max_tokens"], 6000)

    def test_groq_payload_low_reasoning(self):
        payload = llm_client._build_payload(
            {"name": "groq"}, "openai/gpt-oss-20b", "p", "s", 0.2, 2000)
        self.assertEqual(payload["reasoning_effort"], "low")


class _FakeResp:
    def __init__(self, data):
        self.status = 200
        self._data = data

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    def raise_for_status(self):
        pass

    async def json(self):
        return self._data


class _FakeSession:
    responses = []
    payloads = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    def post(self, url, headers=None, json=None, timeout=None):
        _FakeSession.payloads.append((url, json))
        return _FakeResp(_FakeSession.responses.pop(0))


class EmptyContentRetryTest(unittest.TestCase):
    def _run(self, responses):
        _FakeSession.responses = list(responses)
        _FakeSession.payloads = []
        env = {"NVIDIA_API_KEY": "x", "GROQ_API_KEY": "x"}
        with mock.patch.dict(os.environ, env, clear=False), \
                mock.patch.object(llm_client.aiohttp, "ClientSession",
                                  _FakeSession), \
                mock.patch.object(llm_client, "_pace",
                                  new=lambda: asyncio.sleep(0)):
            return asyncio.run(llm_client.query_llm(
                "analyze", system_prompt="s", max_tokens=3000))

    def test_empty_200_retries_nim_lower_effort_same_cap_not_groq(self):
        empty = {"choices": [{"finish_reason": "length", "message": {
            "content": None, "reasoning_content": "thinking..."}}],
            "usage": {}}
        good = {"choices": [{"finish_reason": "stop", "message": {
            "content": '{"confidence": 0}'}}], "usage": {}}
        out = self._run([empty, good])
        self.assertEqual(out, '{"confidence": 0}')
        urls = [u for u, _ in _FakeSession.payloads]
        self.assertEqual(len(urls), 2)
        self.assertTrue(all("nvidia" in u for u in urls))
        # Fix23: same max_tokens, effort lowered low -> minimal.
        self.assertEqual(_FakeSession.payloads[0][1]["max_tokens"], 3000)
        self.assertEqual(_FakeSession.payloads[1][1]["max_tokens"], 3000)
        self.assertEqual(_FakeSession.payloads[0][1]
                         ["chat_template_kwargs"]["reasoning_effort"], "low")
        self.assertEqual(_FakeSession.payloads[1][1]
                         ["chat_template_kwargs"]["reasoning_effort"],
                         "minimal")
        self.assertEqual(llm_client.LAST_USAGE["provider"], "nvidia")

    def test_persistent_empty_falls_through_with_named_error(self):
        empty = {"choices": [{"finish_reason": "length", "message": {
            "content": "", "reasoning_content": "x" * 10}}], "usage": {}}
        good = {"choices": [{"finish_reason": "stop", "message": {
            "content": "groq answer"}}], "usage": {}}
        out = self._run([empty, empty, good])
        self.assertEqual(out, "groq answer")
        attempts = llm_client.LAST_USAGE["attempts"]
        nim = [a for a in attempts if a.get("provider") == "nvidia"][0]
        self.assertIn("empty content on HTTP 200", nim["error"])


if __name__ == "__main__":
    unittest.main()
