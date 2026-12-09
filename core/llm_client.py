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

async def query_llm(prompt: str, system_prompt: str = '', temperature: float = 0.7, max_tokens: int = 1024, model: str = None) -> str:
    """
    Query the fleet LLM. Groq when GROQ_API_KEY is set, else local Ollama.

    `model` selects the Groq model; default is GROQ_MODEL_FAST
    ("openai/gpt-oss-20b"). Pass GROQ_MODEL_QUALITY ("openai/gpt-oss-120b")
    for the heavier reasoning calls. Both IDs were verified 2026-12-04
    against Groq's Supported Models / deprecation pages (fix #4): the old
    llama3-70b-8192 and llama-3.1-8b-instant IDs were shut down
    2025-08-30 and 2026-08-16 for free/developer-tier usage.
    """
    global last_request_time

    use_groq = bool(GROQ_API_KEY)

    if use_groq:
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
            "model": model or GROQ_MODEL_FAST,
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
                        return data['choices'][0]['message']['content']
                    else:
                        return data['response']
        except Exception as e:
            if attempt == retries - 1:
                raise e
            await asyncio.sleep(2 ** attempt)
