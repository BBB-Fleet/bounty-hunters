"""
BBB Fleet 2: Bounty Hunters — LLM Source Analysis (fix #9)
===========================================================
One focused LLM call per cycle that reads the source target_intake
actually fetched and grounds the PoC in a real code path:

- picks a real file / function / line range out of the fetched source,
- states a specific vulnerability hypothesis for that code path,
- resolves the on-chain target address (in-scope list or source only),
- and, when the target has no reachable on-chain deployment, writes a
  pure-Python simulation PoC that reimplements the vulnerable function
  from the fetched source and demonstrates the invariant break.

Fail-closed throughout:
- No fetched source -> no analysis (the runner falls back to the
  existing template path for address-only targets).
- The LLM returning None (Groq 429 exhausted), raising, or returning
  unparseable JSON -> ungrounded, never a guess.
- Every cited fact is checked deterministically against the fetched
  source: the file must be one of the fetched files, the function must
  occur in that file (its real line range is repaired from the source
  when the LLM's lines are off), an address must come from the program's
  in-scope list, the contract-address list, or the fetched source.
  Anything invented is dropped or voids the analysis.
- A simulation PoC is statically vetted (compiles, allowlisted imports
  only, has real asserts, logs integer wei amounts, no timestamps or
  randomness) before the runner may use it. The Watchdog sandbox and
  the Boss/math gates are the runtime backstop; this module never
  executes LLM-written code.
- The analysis never invents a repo URL, an address, or a chain. The
  chain comes from target_intake's deterministic asset-host mapping.

Token-frugal by design (Groq free-plan caps: 200K tokens/day/model,
8K TPM): small source excerpts (~8 KiB), one call per cycle, FAST
model, short JSON response. Only cycles with fetched source spend a
call at all — unresolvable / no-repo / no-address bounties are denied
at intake before any LLM call.
"""

import ast
import json
import re
from typing import Callable, Dict, List, Optional

from core.bounty_shared_config import GROQ_MODEL_FAST

# Bounds keep one analysis cheap: ~8 KiB of source in the prompt.
MAX_EXCERPT_FILES = 4
MAX_EXCERPT_BYTES_PER_FILE = 2048
MAX_EXCERPT_TOTAL_BYTES = 8 * 1024
MAX_RULES_CHARS = 2000
ANALYSIS_MAX_TOKENS = 1200
ANALYSIS_TEMPERATURE = 0.2

# Chains the Watchdog sandbox can actually reach (its Alchemy allowlist).
EXECUTABLE_CHAINS = ("base", "solana")

# Descriptive classes the LLM may claim. Anything else is normalized
# to "other" — the class is descriptive, never load-bearing.
VULNERABILITY_CLASSES = {
    "reentrancy",
    "access_control",
    "oracle_manipulation",
    "arithmetic",
    "flash_loan",
    "unchecked_call",
    "dos",
    "logic_error",
    "other",
}

# A simulation PoC may import only these (stdlib, deterministic).
SIM_ALLOWED_IMPORTS = {"math", "json", "decimal", "hashlib", "typing"}
# Substrings that make a simulation PoC non-deterministic or unsafe.
SIM_BANNED_SUBSTRINGS = (
    "urllib",
    "requests",
    "socket",
    "subprocess",
    "os.",
    "sys.",
    "eval(",
    "exec(",
    "open(",
    "__import__",
    "datetime",
    "time.time",
    "random",
    "uuid",
)

ADDRESS_RE = re.compile(r"^0x[a-fA-F0-9]{40}$")
SELECTOR_RE = re.compile(r"^0x[a-fA-F0-9]{8}$")
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

SYSTEM_PROMPT = (
    "You are a smart-contract security analyst for an autonomous bug-bounty "
    "pipeline. You are given source code that was actually fetched from the "
    "program's public repository, plus the program's in-scope contract "
    "addresses. Return STRICT JSON only — no markdown fences, no commentary. "
    "NEVER invent a file, function, line number, contract address, or chain: "
    "cite only what appears in the excerpts below, and use an empty string "
    "for anything you cannot identify. If no real vulnerability is visible "
    "in the excerpts, say so with confidence 0 and empty target fields."
)

_ANALYSIS_SCHEMA = """{
  "vulnerability_class": "reentrancy|access_control|oracle_manipulation|arithmetic|flash_loan|unchecked_call|dos|logic_error|other",
  "hypothesis": "one paragraph, specific to the target function below",
  "target_file": "exact path from the source list, or empty",
  "target_function": "function name only, or empty",
  "line_start": 0,
  "line_end": 0,
  "function_selector": "0x + 8 hex chars for the target function, or empty",
  "function_signature": "canonical signature like price(uint256,uint256), or empty",
  "target_address": "0x address from the in-scope list or the source, or empty",
  "poc_plan": "concrete steps to demonstrate the bug, or empty",
  "simulation_poc": "pure-Python stdlib-only deterministic script reimplementing the vulnerable function and showing the invariant break, or empty (only when on-chain execution is NOT available)",
  "confidence": 0.0
}"""


def _numbered_excerpt(content: str, max_bytes: int) -> str:
    """Truncate to max_bytes on a line boundary, prefixing 1-based lines."""
    text = content[:max_bytes]
    if "\n" in content[max_bytes:]:
        text = text[: text.rfind("\n")] if "\n" in text else text
    lines = []
    for i, line in enumerate(text.splitlines(), 1):
        lines.append(f"{i}: {line}")
    return "\n".join(lines)


def _build_prompt(target: dict, bounty: dict) -> str:
    """Token-frugal prompt: rules + inventory + small numbered excerpts."""
    source_files = target.get("source_files") or []
    rules = (target.get("program_rules") or "")[:MAX_RULES_CHARS]
    in_scope = target.get("in_scope_addresses") or []
    chain = target.get("chain") or "unknown"
    executable = target.get("executable_chain") or ""

    parts = [
        f"Program: {bounty.get('bounty_title') or bounty.get('bounty_id') or 'unknown'} "
        f"({bounty.get('bounty_platform') or 'unknown'}, "
        f"{bounty.get('vulnerability_type') or 'smart_contract_audit'})",
        f"Repository: {target.get('repo_url') or 'none'} "
        f"@ {target.get('repo_commit') or 'unknown commit'}",
        f"Target chain (from the program's own asset hosts): {chain}. "
        f"On-chain execution is available: "
        f"{'YES on ' + executable if executable else 'NO — no reachable deployment in the sandbox'}.",
        f"In-scope contract addresses: {', '.join(in_scope) if in_scope else 'none published'}",
    ]
    if rules:
        parts.append(f"Program rules (excerpt):\n{rules}")
    inventory = [f.get("path", "") for f in source_files if isinstance(f, dict)]
    parts.append(f"Fetched source files ({len(inventory)}): {', '.join(inventory)}")

    total = 0
    excerpts = []
    for f in source_files[:MAX_EXCERPT_FILES]:
        if total >= MAX_EXCERPT_TOTAL_BYTES:
            break
        content = f.get("content", "") or ""
        if not content:
            continue
        room = MAX_EXCERPT_TOTAL_BYTES - total
        excerpt = _numbered_excerpt(content, min(MAX_EXCERPT_BYTES_PER_FILE, room))
        total += len(excerpt)
        excerpts.append(f"--- {f.get('path', '')} ---\n{excerpt}")
    if excerpts:
        parts.append("Source excerpts (line-numbered, truncated):\n\n" + "\n\n".join(excerpts))
    parts.append(
        "Analyze the excerpts. Find ONE real vulnerability in a real "
        "function and return this exact JSON shape:\n" + _ANALYSIS_SCHEMA
        + "\nRules: target_file must be one of the fetched files; "
        "target_function must be a function defined in that file; "
        "line_start/line_end must be that function's real lines; "
        "target_address must be from the in-scope list or the source; "
        "function_selector must be the 4-byte selector of the target "
        "function (empty if unsure). "
        "If on-chain execution is NOT available, also write simulation_poc: "
        "a pure-Python script (stdlib only, no network, no files, no "
        "timestamps, no randomness) that reimplements the target function "
        "with the source's real constants and demonstrates the invariant "
        "break with integer wei amounts logged and asserted. "
        "If on-chain execution IS available, leave simulation_poc empty — "
        "the on-chain PoC is built from your target instead."
    )
    return "\n\n".join(parts)


def _parse_analysis_json(text: str) -> Optional[dict]:
    """Parse the LLM's JSON, tolerating a markdown fence around it."""
    if not isinstance(text, str) or not text.strip():
        return None
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```[a-zA-Z]*\n?", "", cleaned)
        cleaned = re.sub(r"\n?```$", "", cleaned).strip()
    try:
        parsed = json.loads(cleaned)
    except (json.JSONDecodeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _find_function_lines(content: str, function_name: str) -> Optional[tuple]:
    """Real (start, end) 1-based line range of a function definition.

    Matches `function <name>(`, `def <name>(`, or a Solidity-style
    `function <name>` anywhere in the file. The end is the line where
    the brace depth opened by the definition returns to zero (the
    function's own closing brace), so a function's range never bleeds
    into the contract's closing brace or the next function.
    """
    lines = content.splitlines()
    pattern = re.compile(
        r"(?:^|\b)(?:function|def)\s+" + re.escape(function_name) + r"\s*\("
    )
    start = None
    for i, line in enumerate(lines, 1):
        if pattern.search(line):
            start = i
            break
    if start is None:
        # Fallback: any word-boundary occurrence (a call site, not a def).
        if not re.search(r"\b" + re.escape(function_name) + r"\b", content):
            return None
        for i, line in enumerate(lines, 1):
            if re.search(r"\b" + re.escape(function_name) + r"\b", line):
                start = i
                break
    if start is None:
        return None
    # Brace-count from the definition: the function ends on the line
    # where the depth opened by its signature returns to zero. `//`
    # comments are stripped first so a brace in a comment cannot skew it.
    depth = 0
    opened = False
    for j in range(start - 1, len(lines)):
        code = lines[j].split("//", 1)[0]
        depth += code.count("{") - code.count("}")
        if depth > 0:
            opened = True
        elif opened and depth <= 0:
            return (start, j + 1)
    # No brace balance found (e.g. a one-line def without braces, or a
    # language the counter cannot track): fall back to the next function
    # definition at the same-or-less indent, else EOF.
    end = len(lines)
    base_indent = len(lines[start - 1]) - len(lines[start - 1].lstrip())
    for j in range(start, len(lines)):
        line = lines[j]
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        if indent <= base_indent and re.match(
            r"\s*(?:function|def)\s+\w+\s*\(", line
        ):
            end = j
            break
    return (start, end)


def _validate_simulation_poc(poc: str) -> tuple:
    """Static vetting of an LLM-written simulation PoC.

    Returns (ok, notes, cleaned_poc). The Watchdog sandbox and the
    Boss/math gates are the runtime backstop; this only rejects what is
    statically provably wrong or unsafe. The PoC is never executed here.
    """
    notes: List[str] = []
    if not isinstance(poc, str) or not poc.strip():
        return False, ["no simulation PoC provided"], ""
    if len(poc) > 12 * 1024:
        return False, ["simulation PoC exceeds 12 KiB"], ""
    try:
        tree = ast.parse(poc)
    except SyntaxError as e:
        return False, [f"simulation PoC does not compile: {e}"], ""
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] not in SIM_ALLOWED_IMPORTS:
                    return False, [
                        f"simulation PoC imports disallowed module: {alias.name}"
                    ], ""
        elif isinstance(node, ast.ImportFrom):
            if (node.module or "").split(".")[0] not in SIM_ALLOWED_IMPORTS:
                return False, [
                    f"simulation PoC imports disallowed module: {node.module}"
                ], ""
        elif isinstance(node, ast.Name) and node.id in (
            "eval",
            "exec",
            "open",
            "__import__",
            "compile",
        ):
            return False, [f"simulation PoC uses banned builtin: {node.id}"], ""
        elif isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name) and node.value.id in (
                "os",
                "sys",
                "subprocess",
                "socket",
            ):
                return False, [
                    f"simulation PoC touches banned module: {node.value.id}"
                ], ""
    if "assert " not in poc and "assertTrue(" not in poc:
        return False, ["simulation PoC has no assert statements"], ""
    if "wei" not in poc:
        return False, ["simulation PoC logs no wei amounts"], ""
    lowered = poc.lower()
    for bad in SIM_BANNED_SUBSTRINGS:
        if bad in lowered:
            return False, [f"simulation PoC contains banned content: {bad}"], ""
    return True, notes, poc


def _not_grounded(reason: str, notes: Optional[List[str]] = None) -> dict:
    return {
        "grounded": False,
        "executable": False,
        "chain": "unknown",
        "target_file": "",
        "target_function": "",
        "line_start": 0,
        "line_end": 0,
        "function_selector": "",
        "target_address": "",
        "vulnerability_class": "other",
        "hypothesis": "",
        "poc_plan": "",
        "simulation_poc": "",
        "confidence": 0.0,
        "validation_notes": [reason] + (notes or []),
        "llm_error": "",
    }


async def analyze_source(
    target: dict,
    bounty: dict,
    query_llm: Optional[Callable] = None,
) -> dict:
    """Analyze the fetched source for one bounty. Never raises.

    Returns an analysis dict; `grounded` False means the runner must
    deny the cycle fail-closed (or, when no source was fetched at all,
    fall back to the existing template path for address-only targets).
    """
    target = target or {}
    bounty = bounty or {}
    source_files = target.get("source_files") or []
    if not source_files:
        return _not_grounded("no source files fetched to analyze")

    if query_llm is None:
        from core.llm_client import query_llm as _default_query_llm

        query_llm = _default_query_llm

    prompt = _build_prompt(target, bounty)
    try:
        raw = await query_llm(
            prompt,
            system_prompt=SYSTEM_PROMPT,
            temperature=ANALYSIS_TEMPERATURE,
            max_tokens=ANALYSIS_MAX_TOKENS,
            model=GROQ_MODEL_FAST,
        )
    except Exception as e:  # LLM unavailable / transport error: fail closed.
        result = _not_grounded("LLM call failed")
        result["llm_error"] = str(e)[:200]
        return result
    if raw is None:
        # query_llm returns None when Groq 429s are exhausted: fail closed.
        result = _not_grounded("LLM returned no response (rate limit exhausted)")
        result["llm_error"] = "query_llm returned None"
        return result

    parsed = _parse_analysis_json(raw)
    if parsed is None:
        return _not_grounded("LLM response was not parseable JSON")

    notes: List[str] = []
    result = _not_grounded("unvalidated")
    result["validation_notes"] = notes

    # --- confidence gate ---
    try:
        confidence = float(parsed.get("confidence", 0) or 0)
    except (TypeError, ValueError):
        confidence = 0.0
    if confidence < 0.5:
        return _not_grounded(
            f"LLM confidence too low ({confidence}) — no actionable finding"
        )
    result["confidence"] = confidence

    # --- vulnerability class (descriptive only) ---
    vuln_class = str(parsed.get("vulnerability_class") or "other").strip().lower()
    result["vulnerability_class"] = (
        vuln_class if vuln_class in VULNERABILITY_CLASSES else "other"
    )
    result["hypothesis"] = str(parsed.get("hypothesis") or "").strip()[:2000]
    result["poc_plan"] = str(parsed.get("poc_plan") or "").strip()[:2000]
    if not result["hypothesis"]:
        return _not_grounded("LLM gave no hypothesis")

    # --- target file must be one of the fetched files ---
    by_path = {
        f.get("path", ""): f.get("content", "")
        for f in source_files
        if isinstance(f, dict)
    }
    target_file = str(parsed.get("target_file") or "").strip()
    if target_file not in by_path:
        return _not_grounded(
            f"target file not in fetched source: {target_file!r}"
        )
    result["target_file"] = target_file
    content = by_path[target_file]
    n_lines = max(1, len(content.splitlines()))

    # --- target function must occur in that file; repair its lines ---
    function_name = str(parsed.get("target_function") or "").strip()
    if not function_name or not IDENT_RE.match(function_name):
        return _not_grounded(f"invalid target function name: {function_name!r}")
    found = _find_function_lines(content, function_name)
    if found is None:
        return _not_grounded(
            f"target function {function_name!r} not found in {target_file}"
        )
    real_start, real_end = found
    try:
        line_start = int(parsed.get("line_start") or 0)
        line_end = int(parsed.get("line_end") or 0)
    except (TypeError, ValueError):
        line_start, line_end = 0, 0
    # Accept the LLM's lines only if they are in range and near the real
    # definition; otherwise repair them from the source itself.
    if (
        1 <= line_start <= line_end <= n_lines
        and abs(line_start - real_start) <= 15
    ):
        result["line_start"], result["line_end"] = line_start, line_end
    else:
        notes.append(
            f"LLM line range {line_start}-{line_end} repaired to "
            f"real function lines {real_start}-{real_end}"
        )
        result["line_start"], result["line_end"] = real_start, real_end
    result["target_function"] = function_name

    # --- function selector: format only (Keccak is not verifiable in
    # stdlib); a wrong selector fails closed at runtime (empty eth_call).
    selector = str(parsed.get("function_selector") or "").strip()
    result["function_selector"] = selector if SELECTOR_RE.match(selector) else ""
    if selector and not result["function_selector"]:
        notes.append("dropped malformed function selector")

    # --- target address: in-scope list, contract list, or source only ---
    in_scope = [a.lower() for a in (target.get("in_scope_addresses") or [])]
    known_addresses = [a.lower() for a in (target.get("contract_addresses") or [])]
    claimed = str(parsed.get("target_address") or "").strip()
    address = ""
    if claimed:
        if not ADDRESS_RE.match(claimed):
            notes.append("dropped malformed target address")
        elif claimed.lower() in in_scope or claimed.lower() in known_addresses:
            address = claimed
        elif claimed.lower() in content.lower():
            address = claimed
        else:
            notes.append("dropped target address not found in scope or source")
    result["target_address"] = address

    # --- chain + executability (deterministic, from intake) ---
    chain = (target.get("chain") or "unknown").lower()
    result["chain"] = chain
    executable_chain = (target.get("executable_chain") or "").lower()
    result["executable"] = bool(
        executable_chain in EXECUTABLE_CHAINS
        and executable_chain == chain
        and address
        and address.lower() in in_scope
    )
    if not result["executable"]:
        if not address:
            notes.append("no in-scope target address for on-chain execution")
        elif chain not in EXECUTABLE_CHAINS:
            notes.append(f"chain {chain} has no reachable sandbox RPC endpoint")

    # --- simulation PoC (only meaningful off-chain) ---
    sim_ok = False
    if not result["executable"]:
        ok, sim_notes, cleaned = _validate_simulation_poc(
            parsed.get("simulation_poc") or ""
        )
        notes.extend(sim_notes)
        if ok:
            result["simulation_poc"] = cleaned
            sim_ok = True

    result["grounded"] = True
    result["validation_notes"] = notes
    if not result["executable"] and not sim_ok:
        notes.append(
            "grounded finding but no executable PoC "
            "(no on-chain target and no valid simulation)"
        )
    return result
