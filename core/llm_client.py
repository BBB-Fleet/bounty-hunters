import os
import json
import time
import asyncio
import aiohttp
from core.bounty_shared_config import (
    GEMINI_BASE_URL,
    GEMINI_MODEL_FAST,
    GEMINI_MODEL_QUALITY,
    GROQ_BASE_URL,
    GROQ_MODEL_FAST,
    GROQ_MODEL_OVERFLOW,
    GROQ_MODEL_QUALITY,
    NVIDIA_BASE_URL,
    NVIDIA_MODEL_FAST,
    NVIDIA_MODEL_QUALITY,
    OLLAMA_BASE_URL,
    OLLAMA_MODEL,
)

last_request_time = 0

# Fix #12 (§5, §7): token accounting + pre-flight sizing. Run #388 got
# HTTP 413s because requests were sent known-oversize (4000 output
# tokens on top of large excerpts) and no usage was ever recorded, so
# the pipeline could not see its budget.
#
# LLM switch (Dec 15, 2026, Blade's pick): provider chain
#   NVIDIA NIM GLM-5.3-Flash (free, big) -> Gemini Flash-Lite (free)
#   -> Groq (existing) -> local Ollama only when NO cloud key is set.
# Groq free's 200K tokens/day cannot feed one 16-bounty run
# (200-300K tokens); NIM/Gemini contexts are far larger, so their
# per-request budget is 32K. Groq keeps its 8K free-tier budget.
# A provider whose key env is missing is skipped (logged in the
# usage record's attempts), never an error. Fall through on
# 429/402/401/403/404/5xx/timeout. Only when the WHOLE chain is
# exhausted on cap-type failures does query_llm return None, which
# the runner surfaces as LLM_CAP_EXHAUSTED with an honest NO-POC
# artifact — fail closed, no evasion, no fabricated PoC.
# Fix18: 8000 equalled the whole 8K TPM free cap with zero
# margin and the ~4-chars/token estimator undercounts code/JSON
# (Dec 19 413: single request counted 8,107). 7000 leaves margin
# and stretches the 200K TPD bucket further per call.
DEFAULT_GROQ_REQUEST_TOKEN_BUDGET = 7000
DEFAULT_CLOUD_REQUEST_TOKEN_BUDGET = 32000
MIN_MAX_TOKENS = 512
# Fix16 (Dec 18): Groq is the fallback brain for analysis JSON that
# must contain hypothesis + a full simulation_poc script. The old
# 512-token floor (split-the-excess sizing) starved it: reasoning +
# JSON + script cannot fit in 512 output tokens, so every Groq-served
# analysis truncated/emptied. Groq requests now reserve at least
# this many output tokens and truncate the prompt middle instead.
GROQ_MIN_MAX_TOKENS = 2048

# Statuses that mean "this provider cannot serve now, try the next".
# 429/402 are cap-type (rate limit / quota / billing); 401/403/404
# are key/model problems — falling through is still correct, but
# they are not cap exhaustion by themselves.
_CAP_STATUSES = {402, 429}
_FALLTHROUGH_STATUSES = {401, 402, 403, 404, 429}

# Usage accounting: one record per query_llm call (not per retry).
# LAST_USAGE is the most recent record; _usage_log accumulates.
# Each record names the serving provider+model and carries an
# `attempts` list (one entry per provider tried) so per-provider
# token accounting is visible in run logs / Neon payloads.
LAST_USAGE = None
_usage_log = []


def get_usage_log():
    """Copy of the per-call usage records accumulated this process."""
    return [dict(record) for record in _usage_log]


def clear_usage_log():
    """Reset usage accounting (per-run / per-attempt boundaries)."""
    global LAST_USAGE
    _usage_log.clear()
    LAST_USAGE = None


# Short alias for callers that clear between attempts.
clear = clear_usage_log


def _record_usage(record):
    global LAST_USAGE
    LAST_USAGE = record
    _usage_log.append(record)
    return record


def _budget_from_env(name, default):
    try:
        budget = int(os.environ.get(name, ""))
    except (TypeError, ValueError):
        return default
    return budget if budget > 0 else default


def _request_token_budget():
    """Groq budget (kept for compatibility with fix #12 callers)."""
    return _budget_from_env(
        "GROQ_REQUEST_TOKEN_BUDGET", DEFAULT_GROQ_REQUEST_TOKEN_BUDGET)


def estimate_tokens(text):
    """Rough input-token estimate: ~4 chars per token, rounded up."""
    return (len(text or "") + 3) // 4


_TRUNCATION_MARKER = "\n...[prompt middle truncated to fit LLM request budget]...\n"


def _truncate_middle(text, max_chars):
    """Keep the head and tail of `text` within `max_chars` total.

    The head carries the program/target framing and the tail carries
    the schema/instructions, so the middle (source excerpts) is what
    gives way.
    """
    if len(text) <= max_chars:
        return text
    if max_chars <= len(_TRUNCATION_MARKER):
        return text[:max(0, max_chars)]
    room = max_chars - len(_TRUNCATION_MARKER)
    head = (room * 3) // 5
    tail = room - head
    return text[:head] + _TRUNCATION_MARKER + (text[-tail:] if tail else "")


def _fit_to_budget(prompt, system_prompt, max_tokens, budget,
                   min_max_tokens=None):
    """Size one request to `budget` estimated total tokens.

    Returns (prompt, max_tokens, sized_to_fit). When the estimated
    input tokens + max_tokens exceed the budget, the excess is split:
    max_tokens is reduced (floor MIN_MAX_TOKENS) and the prompt middle
    is truncated for the rest. Raises ValueError when the request
    cannot be made to fit at all — the caller then tries the next
    provider (bigger budget) and only gives up when none can fit;
    an oversize request is never sent.
    """
    max_tokens = int(max_tokens)
    # The floor bounds reductions; a caller that asked for less
    # than the floor keeps its smaller cap. Groq passes a higher
    # floor (GROQ_MIN_MAX_TOKENS) so fallback analysis JSON+sim
    # is never squeezed to 512 tokens (Fix16).
    floor = min(min_max_tokens or MIN_MAX_TOKENS, max_tokens)
    input_tokens = estimate_tokens(system_prompt) + estimate_tokens(prompt)
    if input_tokens + max_tokens <= budget:
        return prompt, max_tokens, False

    excess = input_tokens + max_tokens - budget
    # Reserve the output floor first: when the floor is a large
    # share of the budget (Groq fallback), the prompt middle gives
    # way, not the output the PoC JSON needs.
    new_max = max(floor, max_tokens - excess // 2)
    allowed_input = budget - new_max
    if allowed_input < 128:
        # Splitting would gut the prompt; if reducing the output cap
        # alone can fit it, do that instead.
        if input_tokens <= budget - floor:
            return prompt, budget - input_tokens, True
        new_max = floor
        allowed_input = budget - new_max

    allowed_prompt_chars = allowed_input * 4 - len(system_prompt or "")
    if allowed_prompt_chars < 200 and new_max > floor:
        # System prompt alone nearly fills the allowance: drop the
        # output cap to the floor before giving up on the prompt.
        new_max = floor
        allowed_input = budget - new_max
        allowed_prompt_chars = allowed_input * 4 - len(system_prompt or "")
    if allowed_prompt_chars < 200:
        raise ValueError(
            "LLM request cannot be sized to fit the "
            f"{budget}-token request budget "
            f"(estimated input {input_tokens} tokens, system prompt "
            f"{len(system_prompt or '')} chars); not sent"
        )
    sized_prompt = _truncate_middle(prompt, allowed_prompt_chars)
    # Re-check with the same estimator; trim the tail if rounding or
    # the marker pushed it back over.
    while (
        estimate_tokens(system_prompt) + estimate_tokens(sized_prompt) + new_max
        > budget
        and len(sized_prompt) > 200
    ):
        sized_prompt = sized_prompt[: len(sized_prompt) - 64]
    if estimate_tokens(system_prompt) + estimate_tokens(sized_prompt) + new_max > budget:
        raise ValueError(
            "LLM request cannot be sized to fit the "
            f"{budget}-token request budget; not sent"
        )
    return sized_prompt, new_max, True


def _provider_chain():
    """Ordered cloud providers with a key present.

    Keys are read from the environment at call time (not import
    time) so tests and secret rotation behave. FLEET_LLM_PRIMARY
    (nvidia|gemini|groq) moves that provider to the front; the
    rest keep their default order. Providers without a key are
    returned separately as skipped so the usage record shows why
    the chain was shorter than configured.
    """
    specs = [
        {
            "name": "nvidia",
            "base_url": os.environ.get("NVIDIA_BASE_URL", NVIDIA_BASE_URL),
            "key": os.environ.get("NVIDIA_API_KEY"),
            "key_env": "NVIDIA_API_KEY",
            "model_fast": os.environ.get("NVIDIA_MODEL_FAST", NVIDIA_MODEL_FAST),
            "model_quality": os.environ.get(
                "NVIDIA_MODEL_QUALITY", NVIDIA_MODEL_QUALITY),
            "budget": _budget_from_env(
                "NVIDIA_REQUEST_TOKEN_BUDGET",
                DEFAULT_CLOUD_REQUEST_TOKEN_BUDGET),
            # Fix18 root cause: 120s total timeout on a non-streaming
            # ~57KB-excerpt + 6000-max-token request. Neon rows
            # 614-643: 25/27 NIM attempts timed out (blank error =
            # str(TimeoutError)), 1 served at ~95s, zero 4xx. GLM on
            # free NIM usually needs >120s for this payload; one
            # 360s try beats two 120s timeouts (242s burned, then
            # Groq quota). Env-tunable.
            "timeout": _budget_from_env("NVIDIA_TIMEOUT_SECONDS", 360),
        },
        {
            "name": "gemini",
            "base_url": os.environ.get("GEMINI_BASE_URL", GEMINI_BASE_URL),
            "key": os.environ.get("GEMINI_API_KEY"),
            "key_env": "GEMINI_API_KEY",
            "model_fast": os.environ.get("GEMINI_MODEL_FAST", GEMINI_MODEL_FAST),
            "model_quality": os.environ.get(
                "GEMINI_MODEL_QUALITY", GEMINI_MODEL_QUALITY),
            "budget": _budget_from_env(
                "GEMINI_REQUEST_TOKEN_BUDGET",
                DEFAULT_CLOUD_REQUEST_TOKEN_BUDGET),
            "timeout": 120,
        },
        {
            "name": "groq",
            "base_url": os.environ.get("GROQ_BASE_URL", GROQ_BASE_URL),
            "key": os.environ.get("GROQ_API_KEY"),
            "key_env": "GROQ_API_KEY",
            "model_fast": os.environ.get("GROQ_MODEL_FAST", GROQ_MODEL_FAST),
            "model_quality": os.environ.get(
                "GROQ_MODEL_QUALITY", GROQ_MODEL_QUALITY),
            "budget": _request_token_budget(),
            "min_max_tokens": GROQ_MIN_MAX_TOKENS,
            "timeout": 60,
        },
        {
            # Fix18 overflow bucket: qwen3.8-27b has its own
            # per-model 8K TPM / 200K TPD free bucket on the same
            # Groq key. Tried only after gpt-oss-120b cannot serve
            # (e.g. its daily bucket is spent). The 15K/500K
            # llama-prompt-guard models are classifiers, not chat.
            "name": "groq-qwen",
            "base_url": os.environ.get("GROQ_BASE_URL", GROQ_BASE_URL),
            "key": os.environ.get("GROQ_API_KEY"),
            "key_env": "GROQ_API_KEY",
            "model_fast": os.environ.get(
                "GROQ_MODEL_OVERFLOW", GROQ_MODEL_OVERFLOW),
            "model_quality": os.environ.get(
                "GROQ_MODEL_OVERFLOW", GROQ_MODEL_OVERFLOW),
            "budget": _request_token_budget(),
            "min_max_tokens": GROQ_MIN_MAX_TOKENS,
            "timeout": 60,
        },
    ]
    primary = (os.environ.get("FLEET_LLM_PRIMARY") or "nvidia").strip().lower()
    names = [s["name"] for s in specs]
    if primary in names:
        specs.sort(key=lambda s: 0 if s["name"] == primary else 1)
    # Blade (Dec 16-17, 2026): skip Gemini ("a whole list of other
    # problems"). It stays OUT of the chain even when GEMINI_API_KEY
    # is present in the workflow env, unless explicitly re-enabled
    # with FLEET_LLM_ENABLE_GEMINI=1. Chain is NIM -> Groq.
    gemini_enabled = os.environ.get(
        "FLEET_LLM_ENABLE_GEMINI", "").strip().lower() in ("1", "true", "yes")
    chain = []
    skipped = []
    for s in specs:
        if s["name"] == "gemini" and not gemini_enabled:
            skipped.append({"provider": "gemini",
                            "skipped": "disabled (Blade: skip Gemini; "
                                       "FLEET_LLM_ENABLE_GEMINI=1 to enable)"})
        elif s["key"]:
            chain.append(s)
        else:
            skipped.append({"provider": s["name"],
                            "skipped": f"{s['key_env']} not set"})
    return chain, skipped


# Reasoning-effort ladders, lowest first. Fix23 (Dec 20, 2026):
# GLM on NIM always thinks at max effort unless told otherwise —
# `enable_thinking` is NOT a supported chat_template_kwarg for this
# template (sending it changed nothing; NIM still burned the whole
# budget thinking, then timed out / 504'd / returned empty 200s).
# The supported knob is chat_template_kwargs.reasoning_effort.
# Groq gpt-oss accepts low/medium/high only (no minimal).
_EFFORT_LADDERS = {
    "nvidia": ("minimal", "low", "medium", "high"),
    "groq": ("low", "medium", "high"),
    "groq-qwen": ("low", "medium", "high"),
}


def _default_effort(provider_name):
    env = ("NVIDIA_REASONING_EFFORT" if provider_name == "nvidia"
           else "GROQ_REASONING_EFFORT")
    effort = (os.environ.get(env) or "low").strip().lower()
    ladder = _EFFORT_LADDERS.get(provider_name, ("low",))
    return effort if effort in ladder else "low"


def _lower_effort(provider_name, effort):
    """One step down the provider's effort ladder (floor = lowest)."""
    ladder = _EFFORT_LADDERS.get(provider_name, ("low",))
    if effort in ladder:
        return ladder[max(0, ladder.index(effort) - 1)]
    return ladder[0]


def _build_payload(provider, model, prompt, system_prompt, temperature,
                   max_tokens, reasoning_effort=None):
    """Provider-shaped chat payload.

    Dec 17, 2026 diagnosis (Neon ledger 574): NIM GLM answered
    HTTP 200 with empty/null `content` — a reasoning model spending
    the whole max_tokens budget on reasoning_content. Fix23 root
    cause: `enable_thinking: false` is unsupported by the GLM NIM
    chat template, so GLM kept thinking at max effort. The fix is
    chat_template_kwargs {"reasoning_effort": "low",
    "clear_thinking": true} and NO enable_thinking key at all
    (NVIDIA_REASONING_EFFORT overrides the level; the old
    NVIDIA_ENABLE_THINKING env is dead and ignored). Groq gpt-oss
    is likewise a reasoning model — top-level reasoning_effort low.
    """
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": prompt},
        ],
        "temperature": temperature,
        "max_tokens": max_tokens,
    }
    if provider["name"] == "nvidia":
        payload["chat_template_kwargs"] = {
            "reasoning_effort": reasoning_effort or _default_effort("nvidia"),
            "clear_thinking": True,
        }
    elif provider["name"] in ("groq", "groq-qwen"):
        payload["reasoning_effort"] = (
            reasoning_effort or _default_effort(provider["name"]))
    return payload


# Fix26: pacing is configurable and defaults higher so the free-tier
# per-minute limits last a whole run instead of one bounty burning the
# cap (Proof of Humanity try 2 died on LLM_CAP_EXHAUSTED).
try:
    _MIN_INTERVAL_S = max(0.0, float(os.getenv("FLEET2_LLM_MIN_INTERVAL_S", "4")))
except ValueError:
    _MIN_INTERVAL_S = 4.0


async def _pace():
    """Keep >= FLEET2_LLM_MIN_INTERVAL_S (default 4s) between LLM requests."""
    global last_request_time
    current_time = time.time()
    time_since_last = current_time - last_request_time
    if time_since_last < _MIN_INTERVAL_S:
        await asyncio.sleep(_MIN_INTERVAL_S - time_since_last)
    last_request_time = time.time()


async def _call_provider(provider, prompt, system_prompt, temperature,
                         max_tokens, quality):
    """One provider, with small retries. Returns (content, attempt).

    content is None when this provider cannot serve; attempt records
    provider/model/status/error and whether the failure was cap-type.
    Raises nothing — chain logic lives in query_llm.
    """
    model = provider["model_quality"] if quality else provider["model_fast"]
    attempt = {
        "provider": provider["name"],
        "model": model,
        "budget": provider["budget"],
        "status": None,
        "error": None,
        "cap": False,
        "sized_to_fit": False,
        "prompt_tokens": None,
        "completion_tokens": None,
        "total_tokens": None,
    }
    try:
        sized_prompt, sized_max, sized_to_fit = _fit_to_budget(
            prompt, system_prompt, max_tokens, provider["budget"],
            min_max_tokens=provider.get("min_max_tokens"))
    except ValueError as e:
        attempt["error"] = str(e)[:200]
        attempt["fit_error"] = True
        return None, attempt
    attempt["sized_to_fit"] = sized_to_fit
    attempt["max_tokens"] = sized_max
    attempt["estimated_input_tokens"] = (
        estimate_tokens(system_prompt) + estimate_tokens(sized_prompt))

    url = provider["base_url"].rstrip("/") + "/chat/completions"
    headers = {
        "Authorization": f"Bearer {provider['key']}",
        "Content-Type": "application/json",
    }
    effort = _default_effort(provider["name"]) \
        if provider["name"] in _EFFORT_LADDERS else None
    payload = _build_payload(provider, model, sized_prompt, system_prompt,
                             temperature, sized_max,
                             reasoning_effort=effort)
    attempt["reasoning_effort"] = effort
    attempt["request_bytes"] = len(json.dumps(payload).encode("utf-8"))

    # Two tries per provider: a 429/5xx gets one short backoff,
    # then the chain moves on — sleeping a full minute per provider
    # (old Groq-only behavior) would stall every attempt when a
    # daily cap is simply gone. Exceptions: a client timeout is
    # never retried (Fix18), and neither is a 504 (Fix23) — a NIM
    # 504 means GLM already thought for minutes server-side;
    # retrying just burns another full slow wait before Groq. An
    # HTTP 200 with EMPTY content (reasoning model spent its budget
    # thinking) gets one retry at LOWER reasoning effort with the
    # SAME max_tokens (Fix23: doubling tokens fed the thinking,
    # it did not produce an answer), recorded by name, never "200".
    for try_index in range(2):
        attempt["status"] = None  # no stale 200 surviving a retry
        _try_started = time.monotonic()
        try:
            await _pace()
            async with aiohttp.ClientSession() as session:
                async with session.post(
                        url, headers=headers, json=payload,
                        timeout=provider["timeout"]) as resp:
                    attempt["status"] = resp.status
                    if resp.status in _FALLTHROUGH_STATUSES or resp.status >= 500 or resp.status == 400:
                        attempt["cap"] = resp.status in _CAP_STATUSES
                        # Record the provider's own error text (bounded):
                        # a bare "HTTP 404/400" hid WHY NIM never served
                        # (bad model id vs rejected chat_template_kwargs
                        # vs missing key) for days (Fix16).
                        try:
                            err_text = (await resp.text())[:300]
                        except Exception:
                            err_text = ""
                        attempt["error"] = (
                            f"HTTP {resp.status}"
                            + (f": {err_text}" if err_text else ""))
                        attempt["elapsed_ms"] = int(
                            (time.monotonic() - _try_started) * 1000)
                        if try_index == 0 and resp.status not in (
                                400, 401, 403, 404, 504):
                            await asyncio.sleep(2.0)
                            continue
                        return None, attempt
                    resp.raise_for_status()
                    data = await resp.json()
                    usage = data.get("usage") or {}
                    attempt["prompt_tokens"] = usage.get("prompt_tokens")
                    attempt["completion_tokens"] = usage.get("completion_tokens")
                    attempt["total_tokens"] = usage.get("total_tokens")
                    choice = (data.get("choices") or [{}])[0]
                    message = choice.get("message") or {}
                    content = message.get("content")
                    if not (isinstance(content, str) and content.strip()):
                        reasoning = (message.get("reasoning_content")
                                     or message.get("reasoning") or "")
                        # Fix16: some NIM/GLM responses put the whole
                        # answer in reasoning_content with content null
                        # even with thinking disabled. If it finished
                        # normally and reasoning carries a JSON object,
                        # that IS the answer — use it instead of
                        # discarding it and falling to Groq.
                        if (isinstance(reasoning, str)
                                and "{" in reasoning
                                and choice.get("finish_reason") != "length"):
                            attempt["error"] = None
                            attempt["content_from_reasoning"] = True
                            attempt["elapsed_ms"] = int(
                                (time.monotonic() - _try_started) * 1000)
                            return reasoning, attempt
                        attempt["error"] = (
                            "empty content on HTTP 200 "
                            f"(finish_reason={choice.get('finish_reason')}, "
                            f"reasoning_chars={len(reasoning or '')}, "
                            f"max_tokens={payload['max_tokens']})")
                        attempt["empty_content"] = True
                        if try_index == 0:
                            # Fix23: lower the thinking effort, keep
                            # max_tokens exactly as sized. Doubling
                            # the cap (old behavior) gave max-effort
                            # GLM twice as much room to think and
                            # still return nothing, slower.
                            effort = _lower_effort(provider["name"], effort)
                            attempt["empty_retry_reasoning_effort"] = effort
                            attempt["reasoning_effort"] = effort
                            payload = _build_payload(
                                provider, model, sized_prompt,
                                system_prompt, temperature, sized_max,
                                reasoning_effort=effort)
                            attempt["request_bytes"] = len(
                                json.dumps(payload).encode("utf-8"))
                            await asyncio.sleep(2.0)
                            continue
                        return None, attempt
                    attempt["error"] = None
                    attempt["elapsed_ms"] = int(
                        (time.monotonic() - _try_started) * 1000)
                    return content, attempt
        except Exception as e:
            # Fix18: str(asyncio.TimeoutError()) is "" — that blank
            # hid the NIM timeout root cause for days. Always record
            # the exception class + elapsed time. A timeout is NOT
            # retried: the old loop burned a second full timeout
            # (2x120s) before falling through to Groq.
            attempt["error_type"] = type(e).__name__
            attempt["elapsed_ms"] = int(
                (time.monotonic() - _try_started) * 1000)
            attempt["error"] = f"{type(e).__name__}: {e}"[:200]
            if isinstance(e, (asyncio.TimeoutError, TimeoutError)):
                attempt["timeout"] = True
                return None, attempt
            if try_index == 0:
                await asyncio.sleep(2.0)
                continue
            return None, attempt
    return None, attempt


async def _query_ollama(prompt, system_prompt, temperature, max_tokens,
                        attempts):
    """Local Ollama — only when no cloud key is configured at all
    (Fleet 1 / local dev). Never a silent substitute in Actions:
    there, at least GROQ_API_KEY is set, so the chain runs."""
    url = f"{OLLAMA_BASE_URL}/api/generate"
    payload = {
        "model": OLLAMA_MODEL,
        "system": system_prompt,
        "prompt": prompt,
        "stream": False,
        "options": {"temperature": temperature, "num_predict": max_tokens},
    }
    usage_record = {
        "model": OLLAMA_MODEL,
        "provider": "ollama",
        "served_by": "ollama",
        "serving_model": OLLAMA_MODEL,
        "prompt_tokens": None,
        "completion_tokens": None,
        "total_tokens": None,
        "request_bytes": len(json.dumps(payload).encode("utf-8")),
        "sized_to_fit": False,
        "estimated_input_tokens": (
            estimate_tokens(system_prompt) + estimate_tokens(prompt)),
        "max_tokens": max_tokens,
        "budget": None,
        "attempts": attempts,
    }
    last_error = None
    for try_index in range(3):
        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(
                        url, headers={"Content-Type": "application/json"},
                        json=payload, timeout=60) as resp:
                    resp.raise_for_status()
                    data = await resp.json()
                    usage_record["prompt_tokens"] = data.get("prompt_eval_count")
                    usage_record["completion_tokens"] = data.get("eval_count")
                    if (usage_record["prompt_tokens"] is not None
                            and usage_record["completion_tokens"] is not None):
                        usage_record["total_tokens"] = (
                            usage_record["prompt_tokens"]
                            + usage_record["completion_tokens"])
                    _record_usage(usage_record)
                    return data["response"]
        except Exception as e:
            last_error = e
            if try_index < 2:
                await asyncio.sleep(2 ** try_index)
    usage_record["error"] = str(last_error)[:200]
    _record_usage(usage_record)
    raise last_error


async def query_llm(prompt: str, system_prompt: str = '', temperature: float = 0.7, max_tokens: int = 1024, model: str = None) -> str:
    """
    Query the fleet LLM through the provider chain (Dec 15, 2026):
    NVIDIA NIM GLM-5.3-Flash -> Gemini Flash-Lite -> Groq, skipping
    providers whose key env is missing; local Ollama only when no
    cloud key is set at all.

    `model` keeps its old meaning for callers: pass
    GROQ_MODEL_QUALITY ("openai/gpt-oss-120b") for the quality tier,
    anything else (incl. GROQ_MODEL_FAST / None) is the fast tier.
    Each provider maps the tier to its own model ID.

    Return type is unchanged: the content string, or None when the
    whole chain is cap-exhausted (429/402 everywhere it could be
    tried) — the runner surfaces that as LLM_CAP_EXHAUSTED and
    stages the honest NO-POC artifact. Non-cap failures across the
    whole chain raise, fail-closed, as before. Token usage for
    every call is recorded in LAST_USAGE / get_usage_log(), naming
    the serving provider and every provider attempt.
    """
    quality = model == GROQ_MODEL_QUALITY
    chain, skipped = _provider_chain()
    attempts = list(skipped)
    # Fix16 NIM diagnosis: record which provider keys were PRESENT
    # (booleans only) on every usage record, so a missing/empty
    # NVIDIA_API_KEY secret in Actions is visible in the ledger
    # instead of inferred from provider=groq rows.
    chain_config = {
        "nvidia_key_present": bool(os.environ.get("NVIDIA_API_KEY")),
        "groq_key_present": bool(os.environ.get("GROQ_API_KEY")),
        "gemini_key_present": bool(os.environ.get("GEMINI_API_KEY")),
        "chain": [p["name"] for p in chain],
    }

    if not chain:
        return await _query_ollama(
            prompt, system_prompt, temperature, max_tokens, attempts)

    last_attempt = None
    for provider in chain:
        content, attempt = await _call_provider(
            provider, prompt, system_prompt, temperature, max_tokens,
            quality)
        attempts.append(attempt)
        last_attempt = attempt
        if content is not None:
            _record_usage({
                "model": attempt["model"],
                # Fix23 provider label: the provider that SERVED
                # this call, never the chain head. (Rows labelled
                # nvidia while Groq served hid NIM's failure.)
                "provider": attempt["provider"],
                "served_by": attempt["provider"],
                "serving_model": attempt["model"],
                "prompt_tokens": attempt["prompt_tokens"],
                "completion_tokens": attempt["completion_tokens"],
                "total_tokens": attempt["total_tokens"],
                "request_bytes": attempt.get("request_bytes"),
                "sized_to_fit": attempt["sized_to_fit"],
                "estimated_input_tokens": attempt.get(
                    "estimated_input_tokens"),
                "max_tokens": attempt.get("max_tokens", max_tokens),
                "budget": attempt["budget"],
                "attempts": attempts,
                "chain_config": chain_config,
            })
            return content

    # Whole chain failed. Cap exhaustion (at least one cap-type
    # failure and no provider served) returns None so the runner
    # stages LLM_CAP_EXHAUSTED + honest artifact and stops the run.
    # Pure transport/key/model failures raise — an ordinary failure
    # stages UNSURE and is retried, never dressed up as the cap.
    tried = [a for a in attempts if "skipped" not in a]
    cap_hit = any(a.get("cap") for a in tried)
    fit_only = tried and all(a.get("fit_error") for a in tried)
    error_summary = "; ".join(
        f"{a['provider']}: {a.get('error') or 'status=' + str(a.get('status'))}"
        for a in tried) or "no provider available"
    _record_usage({
        # Fix23: nobody served — provider/model are None, not the
        # last provider tried. Labelling a failed chain with a
        # provider name reads as "that provider answered".
        "model": None,
        "provider": None,
        "served_by": None,
        "serving_model": None,
        "last_provider_attempted": (
            last_attempt["provider"] if last_attempt else None),
        "last_model_attempted": (
            last_attempt["model"] if last_attempt else None),
        "prompt_tokens": None,
        "completion_tokens": None,
        "total_tokens": None,
        "request_bytes": last_attempt.get("request_bytes")
        if last_attempt else None,
        "sized_to_fit": False,
        "estimated_input_tokens": (
            estimate_tokens(system_prompt) + estimate_tokens(prompt)),
        "max_tokens": max_tokens,
        "budget": last_attempt["budget"] if last_attempt else None,
        "attempts": attempts,
        "chain_config": chain_config,
        "error": ("rate limit exhausted (429) across provider chain: "
                  + error_summary) if cap_hit else error_summary,
    })
    if cap_hit:
        return None
    if fit_only:
        raise ValueError(error_summary)
    raise RuntimeError(f"LLM provider chain failed: {error_summary}")
