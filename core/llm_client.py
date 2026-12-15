import os
import json
import time
import asyncio
import aiohttp
from core.bounty_shared_config import (
    GROQ_API_KEY,
    GROQ_MODEL_FAST,
    OLLAMA_BASE_URL,
    OLLAMA_MODEL,
)

last_request_time = 0

# Fix #12 (§5, §7): token accounting + pre-flight sizing. Run #388 got
# HTTP 413s because requests were sent known-oversize (4000 output
# tokens on top of large excerpts) and no usage was ever recorded, so
# the pipeline could not see its budget. The budget defaults to 8000
# tokens per request — the free-tier 8K TPM evidence in
# core/source_analysis.py — and is NOT raised here on a guess; set
# GROQ_REQUEST_TOKEN_BUDGET only from a verified plan limit.
DEFAULT_GROQ_REQUEST_TOKEN_BUDGET = 8000
MIN_MAX_TOKENS = 512

# Usage accounting: one record per query_llm call (not per retry).
# LAST_USAGE is the most recent record; _usage_log accumulates.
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


def _request_token_budget():
    try:
        budget = int(os.environ.get("GROQ_REQUEST_TOKEN_BUDGET", ""))
    except (TypeError, ValueError):
        return DEFAULT_GROQ_REQUEST_TOKEN_BUDGET
    return budget if budget > 0 else DEFAULT_GROQ_REQUEST_TOKEN_BUDGET


def estimate_tokens(text):
    """Rough input-token estimate: ~4 chars per token, rounded up."""
    return (len(text or "") + 3) // 4


_TRUNCATION_MARKER = "\n...[prompt middle truncated to fit Groq request budget]...\n"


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


def _fit_to_budget(prompt, system_prompt, max_tokens, budget):
    """Size one Groq request to `budget` estimated total tokens.

    Returns (prompt, max_tokens, sized_to_fit). When the estimated
    input tokens + max_tokens exceed the budget, the excess is split:
    max_tokens is reduced (floor MIN_MAX_TOKENS) and the prompt middle
    is truncated for the rest. Raises ValueError when the request
    cannot be made to fit at all — the caller records a failed-to-size
    analysis and proceeds structurally; an oversize request is never
    sent (spec §7).
    """
    max_tokens = int(max_tokens)
    # The 512 floor bounds reductions; a caller that asked for less
    # than the floor keeps its smaller cap.
    floor = min(MIN_MAX_TOKENS, max_tokens)
    input_tokens = estimate_tokens(system_prompt) + estimate_tokens(prompt)
    if input_tokens + max_tokens <= budget:
        return prompt, max_tokens, False

    excess = input_tokens + max_tokens - budget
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
            f"{budget}-token Groq request budget "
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
            f"{budget}-token Groq request budget; not sent"
        )
    return sized_prompt, new_max, True


async def query_llm(prompt: str, system_prompt: str = '', temperature: float = 0.7, max_tokens: int = 1024, model: str = None) -> str:
    """
    Query the fleet LLM. Groq when GROQ_API_KEY is set, else local Ollama.

    `model` selects the Groq model; default is GROQ_MODEL_FAST
    ("openai/gpt-oss-20b"). Pass GROQ_MODEL_QUALITY ("openai/gpt-oss-120b")
    for the heavier reasoning calls. Both IDs were verified 2026-12-04
    against Groq's Supported Models / deprecation pages (fix #4): the old
    llama3-70b-8192 and llama-3.1-8b-instant IDs were shut down
    2025-08-30 and 2026-08-16 for free/developer-tier usage.

    Return type is unchanged (the content string; None when Groq 429s
    are exhausted). Token usage for every call is recorded in
    LAST_USAGE / get_usage_log() instead of being discarded.
    """
    global last_request_time

    use_groq = bool(GROQ_API_KEY)
    sized_to_fit = False
    budget = _request_token_budget() if use_groq else None
    effective_model = (model or GROQ_MODEL_FAST) if use_groq else OLLAMA_MODEL

    if use_groq:
        # Pre-flight sizing BEFORE sending (spec §7): never send a
        # request known to exceed the per-request budget.
        try:
            prompt, max_tokens, sized_to_fit = _fit_to_budget(
                prompt, system_prompt, max_tokens, budget
            )
        except ValueError as e:
            _record_usage({
                "model": effective_model,
                "provider": "groq",
                "prompt_tokens": None,
                "completion_tokens": None,
                "total_tokens": None,
                "request_bytes": None,
                "sized_to_fit": False,
                "estimated_input_tokens": (
                    estimate_tokens(system_prompt) + estimate_tokens(prompt)
                ),
                "max_tokens": max_tokens,
                "budget": budget,
                "error": str(e),
            })
            raise

        current_time = time.time()
        time_since_last = current_time - last_request_time
        if time_since_last < 2.0:
            await asyncio.sleep(2.0 - time_since_last)
        last_request_time = time.time()

        url = "https://api.groq.com/openai/v1/chat/completions"
        headers = {
            "Authorization": f"Bearer {GROQ_API_KEY}",
            "Content-Type": "application/json"
        }
        payload = {
            "model": effective_model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": prompt}
            ],
            "temperature": temperature,
            "max_tokens": max_tokens
        }
    else:
        url = f"{OLLAMA_BASE_URL}/api/generate"
        headers = {"Content-Type": "application/json"}
        payload = {
            "model": OLLAMA_MODEL,
            "system": system_prompt,
            "prompt": prompt,
            "stream": False,
            "options": {
                "temperature": temperature,
                "num_predict": max_tokens
            }
        }

    usage_record = {
        "model": effective_model,
        "provider": "groq" if use_groq else "ollama",
        "prompt_tokens": None,
        "completion_tokens": None,
        "total_tokens": None,
        "request_bytes": len(json.dumps(payload).encode("utf-8")),
        "sized_to_fit": sized_to_fit,
        "estimated_input_tokens": (
            estimate_tokens(system_prompt) + estimate_tokens(prompt)
        ),
        "max_tokens": max_tokens,
        "budget": budget,
    }

    retries = 3
    for attempt in range(retries):
        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(url, headers=headers, json=payload, timeout=60) as resp:
                    if resp.status == 429:
                        # Groq's per-minute token budget is the usual
                        # trip (Dec 9: a practice cycle plus three Sky
                        # analyses in ~20s exhausted it). A 1-4s backoff
                        # cannot clear a per-minute window, so sleep a
                        # full minute on the first 429; later 429s keep
                        # the short backoff — if the budget is daily,
                        # no wait helps and the caller fails closed.
                        wait = 60.0 if attempt == 0 else 2 ** attempt
                        await asyncio.sleep(wait)
                        continue
                    resp.raise_for_status()
                    data = await resp.json()

                    if use_groq:
                        usage = data.get("usage") or {}
                        usage_record["prompt_tokens"] = usage.get("prompt_tokens")
                        usage_record["completion_tokens"] = usage.get("completion_tokens")
                        usage_record["total_tokens"] = usage.get("total_tokens")
                        content = data['choices'][0]['message']['content']
                    else:
                        usage_record["prompt_tokens"] = data.get("prompt_eval_count")
                        usage_record["completion_tokens"] = data.get("eval_count")
                        if (
                            usage_record["prompt_tokens"] is not None
                            and usage_record["completion_tokens"] is not None
                        ):
                            usage_record["total_tokens"] = (
                                usage_record["prompt_tokens"]
                                + usage_record["completion_tokens"]
                            )
                        content = data['response']
                    _record_usage(usage_record)
                    return content
        except Exception as e:
            if attempt == retries - 1:
                usage_record["error"] = str(e)[:200]
                _record_usage(usage_record)
                raise e
            await asyncio.sleep(2 ** attempt)

    # Retries exhausted on 429: fail closed (None), as before, but the
    # call is still accounted.
    usage_record["error"] = "rate limit exhausted (429)"
    _record_usage(usage_record)
    return None
