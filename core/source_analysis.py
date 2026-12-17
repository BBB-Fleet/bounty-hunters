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
8K TPM): small source excerpts (~4 KiB), one call per cycle, FAST
model, short JSON response. Only cycles with fetched source spend a
call at all — unresolvable / no-repo / no-address bounties are denied
at intake before any LLM call.
"""

import ast
import json
import re
from typing import Callable, Dict, List, Optional

from core.bounty_shared_config import GROQ_MODEL_FAST

# Bounds keep one analysis cheap AND inside Groq's per-request
# budget (fix #12 §7): ~4 KiB of source in the prompt.
MAX_EXCERPT_FILES = 6
MAX_EXCERPT_BYTES_PER_FILE = 4096
MAX_EXCERPT_TOTAL_BYTES = 16 * 1024
MAX_RULES_CHARS = 1200
# Dec 9 2026: 1200 -> 4000, because the model must also write a full
# simulation_poc script inside the JSON when on-chain execution is
# unavailable and 1200 truncated it mid-script (run #387). But 4000
# output tokens on top of ~8 KiB of excerpts then drew HTTP 413
# Payload Too Large from Groq (run #388: 5x). Fix #12 splits the
# difference: 2000 output tokens (the prompt asks for a compact
# simulation_poc) with the excerpt budget above, so estimated input
# (~1.9K tokens) + max_tokens fits the 8000-token request budget
# core/llm_client.py enforces pre-flight. llm_client still sizes the
# request down before sending if a prompt ever exceeds it — an
# oversize request is never sent.
# Dec 17, 2026: 3000 -> 6000. The serving model is now NVIDIA NIM
# GLM-5.3-Flash (32K request budget), not Groq free; 3000 truncated
# hypothesis+simulation_poc JSON. On the Groq fallback llm_client
# still sizes the request down to its 8K budget before sending.
ANALYSIS_MAX_TOKENS = 6000
ANALYSIS_TEMPERATURE = 0.2

# Chains the Watchdog sandbox can reach: every registered chain —
# RPC is per-chain now (public endpoint or Alchemy where served).
# Unknown chain is never executable and never defaults (gap 1).
from core import chain_registry as _chain_registry
EXECUTABLE_CHAINS = tuple(_chain_registry.CHAINS.keys())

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
  "impact": "concrete impact if exploited (funds/state/access), or empty",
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


def _prior_attempts_section(prior_attempts) -> str:
    """Bounded summary of previous tries for the prompt (fix #12 §4).

    The 5 tries are 5 fresh attempts, not identical re-runs: each try
    sees the previous denial reasons and PoC hashes and is told to try
    a different function, vulnerability class, or angle. Accepts a list
    of dicts (denial_reason/reason, poc_hash/poc_sha256, target_function,
    vulnerability_class) or plain strings. Returns "" when there is
    nothing usable — nothing is invented to fill the section.
    """
    if not prior_attempts:
        return ""
    lines = []
    for entry in list(prior_attempts)[-5:]:
        if isinstance(entry, str):
            text = entry.strip()[:300]
            if text:
                lines.append(f"- denied: {text}")
            continue
        if not isinstance(entry, dict):
            continue
        reason = str(
            entry.get("denial_reason")
            or entry.get("reason")
            or entry.get("llm_error")
            or ""
        ).strip()[:300]
        notes = entry.get("validation_notes")
        if not reason and isinstance(notes, list) and notes:
            reason = "; ".join(str(n) for n in notes[:3])[:300]
        poc_hash = str(
            entry.get("poc_hash") or entry.get("poc_sha256") or entry.get("hash") or ""
        ).strip()[:80]
        tried = []
        if entry.get("target_function"):
            tried.append(f"function {entry['target_function']}")
        if entry.get("vulnerability_class"):
            tried.append(f"class {entry['vulnerability_class']}")
        bits = []
        if tried:
            bits.append("tried " + ", ".join(tried))
        if reason:
            bits.append(f"denied: {reason}")
        if poc_hash:
            bits.append(f"poc_sha256 {poc_hash}")
        if bits:
            lines.append("- " + "; ".join(bits))
    if not lines:
        return ""
    return (
        "Previous attempts on this bounty (all denied):\n"
        + "\n".join(lines)
        + "\nDo NOT repeat a previous attempt. Try a different target "
        "function, a different vulnerability class, or a different "
        "angle than every attempt above; a PoC identical to a previous "
        "one (same hash) is a failed repeat, not a new attempt."
    )


def _build_prompt(target: dict, bounty: dict, prior_attempts=None,
                  attempt_count: int = 1, repair_of: str = "") -> str:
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
        f"Asset class: {target.get('asset_class') or 'unknown'}. "
        f"Target chain: {chain}. "
        f"On-chain execution is available: "
        f"{'YES on ' + executable if executable else 'NO — chain unknown or no reachable deployment; never assume a chain'}.",
        f"In-scope contract addresses: {', '.join(in_scope) if in_scope else 'none published'}",
    ]
    if rules:
        parts.append(f"Program rules (excerpt):\n{rules}")
    inventory = [f.get("path", "") for f in source_files if isinstance(f, dict)]
    parts.append(f"Fetched source files ({len(inventory)}): {', '.join(inventory)}")
    scope = target.get("scope") or bounty.get("scope") or []
    if scope:
        parts.append("Program scope (published):\n"
                     + "\n".join(f"- {s}" for s in list(scope)[:20]))
    # Excerpt window rotates per attempt: try N sees a different
    # slice of the fetched files than try N-1, instead of re-running
    # identical analysis on the same first files five times.
    rotate = (max(1, int(attempt_count or 1)) - 1) % max(1, len(source_files))
    window_files = list(source_files[rotate:]) + list(source_files[:rotate])
    # AST/function inventory from intake (fix #12 Phase 3 telemetry):
    # real extracted function names/lines, so the model picks a target
    # that exists instead of inventing one. Bounded like everything else.
    fn_inventory = target.get("function_inventory") or []
    if fn_inventory:
        fn_start = ((max(1, int(attempt_count or 1)) - 1) * 60) % max(1, len(fn_inventory))
        fn_window = list(fn_inventory[fn_start:]) + list(fn_inventory[:fn_start])
        fn_lines = [
            f"{entry.get('file', '')}:{entry.get('line', 0)} {entry.get('name', '')}"
            for entry in fn_window[:60]
            if isinstance(entry, dict) and entry.get("name")
        ]
        if fn_lines:
            parts.append(
                "Function inventory (extracted from the fetched source):\n"
                + "\n".join(fn_lines)
            )

    total = 0
    excerpts = []
    for f in window_files[:MAX_EXCERPT_FILES]:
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
    prior_section = _prior_attempts_section(prior_attempts)
    if prior_section:
        parts.append(prior_section)
    parts.append(
        "Analyze the excerpts. Find ONE real vulnerability in a real "
        "function and return this exact JSON shape:\n" + _ANALYSIS_SCHEMA
        + "\nRules: target_file must be one of the fetched files; "
        "target_function must be a function defined in that file; "
        "line_start/line_end must be that function's real lines; "
        "target_address must be from the in-scope list or the source; "
        "function_selector must be the 4-byte selector of the target "
        "function (empty if unsure). "
        "ALWAYS write simulation_poc when you claim a bug: a pure-Python "
        "script (stdlib only, no network, no files, no timestamps, no "
        "randomness) that reimplements the target function with the "
        "source's real constants and demonstrates the invariant break "
        "with integer wei amounts logged (SIM_VALUE typed lines) and "
        "asserted on computed values. This simulation is the PoC; a "
        "read-only on-chain observation probe is not a PoC and is never "
        "substituted. Keep simulation_poc compact (short script, no "
        "commentary) so the whole JSON fits the output budget. If no "
        "real bug is visible, confidence 0 and empty simulation_poc."
    )
    if repair_of:
        parts.append(
            f"REPAIR: your previous response was {repair_of}. Return ONLY "
            "one strict JSON object matching the schema above — no "
            "markdown fences, no commentary before or after it.")
    return "\n\n".join(parts)


def _extract_json_object(text: str) -> Optional[str]:
    """Return the first balanced {...} object in `text`, or None.

    The model is told to return STRICT JSON, but it sometimes wraps
    the object in prose or a fence. Scanning for the first '{' and
    matching braces — string-aware, so braces inside string values
    don't count — recovers the object without accepting trailing
    garbage as JSON. A response cut off mid-object (unbalanced) still
    returns None and fails closed, as before.
    """
    start = text.find("{")
    if start < 0:
        return None
    depth = 0
    in_string = False
    escaped = False
    for i in range(start, len(text)):
        ch = text[i]
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
    return None


def _parse_analysis_json(text: str) -> Optional[dict]:
    """Parse the LLM's JSON, tolerating prose or a markdown fence
    around it. Returns None when no balanced object parses."""
    if not isinstance(text, str) or not text.strip():
        return None
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```[a-zA-Z]*\n?", "", cleaned)
        cleaned = re.sub(r"\n?```$", "", cleaned).strip()
    candidate = _extract_json_object(cleaned)
    if candidate is None:
        return None
    # strict=False tolerates literal newlines/tabs inside string
    # values (common when the model embeds a simulation_poc script);
    # a trailing-comma repair is tried only after a plain parse fails.
    # A response cut off mid-object still has no balanced candidate
    # and fails closed above.
    for attempt in (candidate, re.sub(r",\s*([}\]])", r"\1", candidate)):
        try:
            parsed = json.loads(attempt, strict=False)
        except (json.JSONDecodeError, ValueError):
            continue
        return parsed if isinstance(parsed, dict) else None
    return None


def _find_function_lines(content: str, function_name: str) -> Optional[tuple]:
    """Real (start, end) 1-based line range of a function definition.

    Matches `function <name>(`, `def <name>(`, or a Solidity-style
    `function <name>` anywhere in the file. The end is the line where
    the brace depth opened by the definition returns to zero (the
    function's own closing brace), so a function's range never bleeds
    into the contract's closing brace or the next function.
    """
    lines = content.splitlines()
    # Java/C#/C++/Go method definitions: modifiers/return type or
    # func receiver, then name(...) — anchored at line start with
    # a type/modifier prefix so call sites do not match.
    pattern = re.compile(
        r"(?:^|\b)(?:function|def|fun)\s+" + re.escape(function_name) + r"\s*\("
        r"|^\s*(?:public|private|protected|internal|static|final|"
        r"synchronized|abstract|virtual|override|async|\w[\w<>\[\],.?*&]*)"
        r"(?:\s+\w[\w<>\[\],.?*&]*)*\s+" + re.escape(function_name)
        + r"\s*\([^;]*\)\s*(?:throws[^{]*)?\{?\s*$"
        r"|^func\s+(?:\([^)]*\)\s+)?" + re.escape(function_name) + r"\s*\("
    )
    start = None
    for i, line in enumerate(lines, 1):
        if pattern.search(line):
            start = i
            break
    if start is None:
        # Fix #11 (A-L8): NO word-occurrence fallback. A call site or a
        # comment mentioning the name is not the function's definition,
        # and grounding a finding on a non-definition line range is
        # exactly how a "grounded" label was faked. No definition in
        # this file -> not found.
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


def _validate_simulation_poc(poc: str, target_function: str = "") -> tuple:
    """Static vetting of an LLM-written simulation PoC.

    Returns (ok, notes, cleaned_poc). The Watchdog sandbox and the
    Boss/math gates are the runtime backstop; this only rejects what is
    statically provably wrong or unsafe. The PoC is never executed here.

    Fix #11 (A-H1/A-L8): the old vetting was substring-only — `"assert "
    in poc` and `"wei" in poc` — so a tautology such as
    `assert attacker_gain == vault_balance` plus
    `print("attacker gained 1000000000000000000 wei")` passed: nothing
    checked the asserted invariant had anything to do with the real
    contract. Now the PoC is parsed with `ast` and must:
    - contain a real `Assert` node whose test references a value the
      PoC COMPUTED (assigned from a BinOp/Call/etc.) or computed inline
      — a bare literal comparison is not an invariant check;
    - print a computed integer wei value (a `print` call whose args
      reference a computed variable and whose text mentions "wei") —
      a string literal containing "wei" is not a logged amount;
    - when a target function is known, define it or call it (the PoC
      must reimplement the grounded function, not an unrelated script).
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
    lowered = poc.lower()
    for bad in SIM_BANNED_SUBSTRINGS:
        if bad in lowered:
            return False, [f"simulation PoC contains banned content: {bad}"], ""

    # Values the PoC computed (assigned from a BinOp/Call/etc.), as
    # opposed to bare literals pasted in by the LLM.
    computed_names = set()
    defined_functions = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            defined_functions.add(node.name)
        elif isinstance(node, ast.Assign):
            if isinstance(node.value, (ast.BinOp, ast.Call, ast.BoolOp,
                                      ast.Compare, ast.IfExp, ast.Subscript)):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        computed_names.add(target.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if isinstance(node.value, (ast.BinOp, ast.Call, ast.BoolOp,
                                      ast.Compare, ast.IfExp, ast.Subscript)):
                computed_names.add(node.target.id)

    def _references_computed(test) -> bool:
        for sub in ast.walk(test):
            if isinstance(sub, ast.Call):
                return True
            if isinstance(sub, ast.Name) and sub.id in computed_names:
                return True
        return False

    has_real_assert = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert) and _references_computed(node.test):
            has_real_assert = True
            break
    if not has_real_assert:
        return False, [
            "simulation PoC has no assert on a computed value "
            "(an assert on bare literals, or no assert at all, proves nothing)"
        ], ""

    # A print that logs a COMPUTED integer wei value: the printed text
    # must mention "wei" and reference a computed variable.
    has_computed_wei_print = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                and node.func.id == "print":
            try:
                segment = ast.get_source_segment(poc, node) or ""
            except Exception:
                segment = ""
            if "wei" in segment and any(
                name in computed_names for name in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", segment)
            ):
                has_computed_wei_print = True
                break
    if not has_computed_wei_print:
        return False, [
            "simulation PoC logs no computed wei amount "
            "(a string literal containing 'wei' is not a logged amount)"
        ], ""

    # The PoC must reimplement the grounded target function (when one
    # is known): define it, or call it.
    if target_function:
        calls_target = any(
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == target_function
            for node in ast.walk(tree)
        )
        if target_function not in defined_functions and not calls_target:
            return False, [
                f"simulation PoC neither defines nor calls the target "
                f"function {target_function!r}"
            ], ""

    return True, notes, poc


def _strip_comments(content: str) -> str:
    """Source with comments removed (fix #11 A-L8).

    A claimed address (or function) that appears only in a comment is
    not in the code. Strips // line comments and /* */ block comments
    outside string literals (a small state machine, so a "//" inside
    a URL string literal is not mistaken for a comment).
    """
    out = []
    i = 0
    n = len(content)
    in_str = None
    while i < n:
        ch = content[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(content[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ("'", '"'):
            in_str = ch
            out.append(ch)
            i += 1
            continue
        if content.startswith("//", i):
            while i < n and content[i] != "\n":
                i += 1
            continue
        if content.startswith("/*", i):
            end = content.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _expected_selector(signature: str) -> Optional[str]:
    """The real 4-byte selector of a canonical function signature,
    via Keccak-256 (fix #11 A-L8).

    The old code accepted any well-formed selector. A wrong selector
    used to "fail closed at runtime (empty eth_call)" — in practice
    the PoCs logged a non-uint256 result as "no signal", so a wrong
    selector silently degraded to a no-signal log line. Now the
    selector is verified against the signature with a real Keccak
    (agents.b2_3_bridge.pure_keccak256, verified against the empty
    vector and the 4byte.directory selectors); when it cannot be
    verified it is dropped. Returns "0x........" or None.
    """
    if not signature:
        return None
    try:
        from agents.b2_3_bridge import pure_keccak256
    except Exception:
        return None
    try:
        return "0x" + pure_keccak256(signature.encode()).hex()[:8]
    except Exception:
        return None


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
        "impact": "",
        "poc_plan": "",
        "simulation_poc": "",
        "confidence": 0.0,
        "validation_notes": [reason] + (notes or []),
        "llm_error": "",
        "llm_raw_snippet": "",
        "llm_provider": "",
        "llm_model": "",
        "llm_attempts": [],
        "excerpt_files": [],
        "excerpt_attempt": 1,
    }


async def _analyze_source_once(
    target: dict,
    bounty: dict,
    query_llm: Optional[Callable] = None,
    prior_attempts=None,
    attempt_count: int = 1,
    repair_of: str = "",
    meta_out: Optional[list] = None,
) -> dict:
    target = target or {}
    bounty = bounty or {}
    source_files = target.get("source_files") or []
    if not source_files:
        return _not_grounded("no source files fetched to analyze")

    if query_llm is None:
        from core.llm_client import query_llm as _default_query_llm

        query_llm = _default_query_llm

    prompt = _build_prompt(target, bounty, prior_attempts=prior_attempts,
                           attempt_count=attempt_count,
                           repair_of=repair_of)
    try:
        raw = await query_llm(
            prompt,
            system_prompt=SYSTEM_PROMPT,
            temperature=ANALYSIS_TEMPERATURE,
            max_tokens=ANALYSIS_MAX_TOKENS,
            model=GROQ_MODEL_FAST,
        )
    except Exception as e:  # LLM unavailable / transport error: fail closed.
        if meta_out is not None:
            meta_out.append({"outcome": "exception", "error": str(e)[:200],
                             "repair_of": repair_of})
        result = _not_grounded("LLM call failed")
        result["llm_error"] = str(e)[:200]
        return result
    if meta_out is not None:
        provider = model = ""
        try:
            from core import llm_client as _llm_client
            usage = getattr(_llm_client, "LAST_USAGE", None) or {}
            if isinstance(usage, dict):
                provider = str(usage.get("provider") or "")
                model = str(usage.get("model") or "")
        except Exception:
            pass
        meta_out.append({
            "provider": provider, "model": model,
            "repair_of": repair_of,
            "outcome": ("none" if raw is None else
                        "empty" if not (isinstance(raw, str) and raw.strip())
                        else "response"),
        })
    if raw is None:
        # query_llm returns None when the provider chain is cap-
        # exhausted: fail closed, never retry into the cap.
        result = _not_grounded("LLM returned no response (rate limit exhausted)")
        result["llm_error"] = "query_llm returned None"
        return result

    if not isinstance(raw, str) or not raw.strip():
        # Empty response recorded honestly as empty — not dressed up
        # as a parse failure or a finding (fix #12).
        result = _not_grounded("LLM returned an empty response")
        result["llm_error"] = "empty response"
        result["llm_raw_snippet"] = str(raw or "")[:500]
        return result

    parsed = _parse_analysis_json(raw)
    if parsed is None and meta_out:
        meta_out[-1]["outcome"] = "unparseable"
    if parsed is None:
        # Keep a truncated copy of what the model actually returned:
        # run #387's try1/try2 failures were diagnosable only from the
        # denial string because the raw response was stored nowhere.
        result = _not_grounded("LLM response was not parseable JSON")
        result["llm_raw_snippet"] = str(raw)[:500]
        return result

    notes: List[str] = []
    result = _not_grounded("unvalidated")
    result["validation_notes"] = notes

    # --- confidence gate ---
    try:
        confidence = float(parsed.get("confidence", 0) or 0)
    except (TypeError, ValueError):
        confidence = 0.0
    if confidence < 0.5:
        # Record the model's actual confidence/hypothesis on the
        # denial instead of flattening it to 0.0 with no trace
        # (run #388's confidence-0.0 denials carried no signal).
        result = _not_grounded(
            f"LLM confidence too low ({confidence}) — no actionable finding"
        )
        result["confidence"] = confidence
        result["hypothesis"] = str(parsed.get("hypothesis") or "").strip()[:2000]
        result["impact"] = str(parsed.get("impact") or "").strip()[:2000]
        vuln_class = str(parsed.get("vulnerability_class") or "other").strip().lower()
        result["vulnerability_class"] = (
            vuln_class if vuln_class in VULNERABILITY_CLASSES else "other"
        )
        return result
    result["confidence"] = confidence

    # --- vulnerability class (descriptive only) ---
    vuln_class = str(parsed.get("vulnerability_class") or "other").strip().lower()
    result["vulnerability_class"] = (
        vuln_class if vuln_class in VULNERABILITY_CLASSES else "other"
    )
    result["hypothesis"] = str(parsed.get("hypothesis") or "").strip()[:2000]
    result["impact"] = str(parsed.get("impact") or "").strip()[:2000]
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

    # --- function selector: verified against the signature with a
    # real Keccak-256 (fix #11 A-L8). The old code accepted any
    # well-formed selector; a wrong selector used to "fail closed at
    # runtime (empty eth_call)" — in practice the PoCs logged a
    # non-uint256 result as "no signal", so a wrong selector silently
    # degraded to a no-signal log line. Now the selector must match
    # keccak256(canonical signature) or it is dropped, and dropped
    # when there is no signature to verify against.
    signature_raw = str(parsed.get("function_signature") or "").strip()
    signature = re.sub(r"\s+", "", signature_raw)
    selector = str(parsed.get("function_selector") or "").strip()
    result["function_selector"] = ""
    if selector:
        if not SELECTOR_RE.match(selector):
            notes.append("dropped malformed function selector")
        elif not signature:
            notes.append(
                "dropped function selector: no signature to verify it against"
            )
        else:
            sig_match = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\((.*)\)$", signature)
            if not sig_match or sig_match.group(1) != function_name:
                notes.append(
                    "dropped function selector: signature does not match "
                    f"the target function {function_name!r}"
                )
            else:
                expected = _expected_selector(signature)
                if expected is None:
                    notes.append(
                        "dropped function selector: keccak unavailable, "
                        "cannot verify it"
                    )
                elif expected.lower() != selector.lower():
                    notes.append(
                        f"dropped function selector: {selector} does not "
                        f"match signature {signature} (real selector "
                        f"{expected})"
                    )
                else:
                    result["function_selector"] = selector

    # --- target address: in-scope list, contract list, or source only ---
    # Fix #11 (A-L8): the claimed address must appear in the
    # COMMENT-STRIPPED code (or the in-scope / known lists). The old
    # check searched the raw content, so an address mentioned only in
    # a comment ("// target is 0x...") grounded a finding.
    code_only = _strip_comments(content)
    in_scope = [a.lower() for a in (target.get("in_scope_addresses") or [])]
    known_addresses = [a.lower() for a in (target.get("contract_addresses") or [])]
    claimed = str(parsed.get("target_address") or "").strip()
    address = ""
    if claimed:
        if not ADDRESS_RE.match(claimed):
            notes.append("dropped malformed target address")
        elif claimed.lower() in in_scope or claimed.lower() in known_addresses:
            address = claimed
        elif claimed.lower() in code_only.lower():
            address = claimed
        else:
            notes.append("dropped target address not found in scope or source")
    result["target_address"] = address

    # --- chain + executability (deterministic, from intake) ---
    chain = (target.get("chain") or "unknown").lower()
    result["chain"] = chain
    executable_chain = (target.get("executable_chain") or "").lower()
    code_map = target.get("code_on_chain") or {}
    code_present = code_map.get(address, code_map.get(address.lower(), "unknown")) \
        if address else "unknown"
    result["executable"] = bool(
        executable_chain in EXECUTABLE_CHAINS
        and executable_chain == chain
        and chain != "unknown"
        and address
        and address.lower() in in_scope
        and code_present is not False
    )
    if code_present is False:
        notes.append(f"target address has no code on {chain}; not executable")
    if not result["executable"]:
        if not address:
            notes.append("no in-scope target address for on-chain execution")
        elif chain not in EXECUTABLE_CHAINS:
            notes.append(f"chain {chain} has no reachable sandbox RPC endpoint")

    # --- simulation PoC: ALWAYS required for a claimed bug. It is
    # the demonstrable PoC (reimplements the vulnerable function and
    # asserts the invariant break); a read-only on-chain probe is
    # not a PoC. Executable on-chain target info still travels in
    # the report for Blade's manual submission.
    sim_ok = False
    ok, sim_notes, cleaned = _validate_simulation_poc(
        parsed.get("simulation_poc") or "", function_name
    )
    notes.extend(sim_notes)
    if ok:
        result["simulation_poc"] = cleaned
        sim_ok = True

    result["grounded"] = True
    result["validation_notes"] = notes
    if not sim_ok:
        notes.append(
            "grounded hypothesis but no valid simulation PoC "
            "demonstrating it — no real PoC can be stored"
        )
    return result


async def _analyze_source_impl(
    target: dict,
    bounty: dict,
    query_llm: Optional[Callable] = None,
    prior_attempts=None,
    attempt_count: int = 1,
) -> dict:
    """One analysis, plus ONE repair retry on empty/unparseable.

    Empty and unparseable responses were 10 of 19 fetched-source
    failures in the Dec 17 batch; a single strict-JSON repair retry
    is cheap yield. Cap exhaustion (raw None) and exceptions never
    retry. Provider/model per call are recorded into the result so
    denied payloads show which brain actually answered.
    """
    meta: list = []
    result = await _analyze_source_once(
        target, bounty, query_llm=query_llm,
        prior_attempts=prior_attempts, attempt_count=attempt_count,
        meta_out=meta)
    notes_text = " ".join(result.get("validation_notes") or [])
    repair_of = ""
    if result.get("llm_error") == "empty response":
        repair_of = "empty"
    elif "not parseable JSON" in notes_text:
        repair_of = "not parseable JSON"
    if repair_of:
        retry = await _analyze_source_once(
            target, bounty, query_llm=query_llm,
            prior_attempts=prior_attempts, attempt_count=attempt_count,
            repair_of=repair_of, meta_out=meta)
        retry_notes = list(retry.get("validation_notes") or [])
        retry_notes.append(
            f"repair retry after {repair_of} first response: "
            + ("grounded" if retry.get("grounded") else "still ungrounded"))
        retry["validation_notes"] = retry_notes
        result = retry
    source_files = (target or {}).get("source_files") or []
    rotate = (max(1, int(attempt_count or 1)) - 1) % max(1, len(source_files))
    window = list(source_files[rotate:]) + list(source_files[:rotate])
    result["excerpt_files"] = [
        f.get("path", "") for f in window[:MAX_EXCERPT_FILES]
        if isinstance(f, dict)]
    result["excerpt_attempt"] = int(attempt_count or 1)
    result["llm_attempts"] = meta
    for entry in reversed(meta):
        if entry.get("provider") or entry.get("model"):
            result["llm_provider"] = entry.get("provider", "")
            result["llm_model"] = entry.get("model", "")
            break
    return result


async def analyze_source(
    target: dict,
    bounty: dict,
    query_llm: Optional[Callable] = None,
    prior_attempts=None,
    attempt_count: int = 1,
) -> dict:
    """Analyze the fetched source for one bounty. Never raises.

    Always returns an analysis dict carrying grounded / confidence /
    llm_error / validation_notes / simulation_poc. `grounded` False
    records why (no source, LLM failure, empty or unparseable
    response, low confidence, unvalidated citation); per fix #12
    Phase 3 the analysis is INPUT to the attempt, not a kill-gate —
    the runner records a failed analysis and proceeds structurally
    from the fetched source + function inventory.

    `prior_attempts` (optional) is the previous tries' records —
    denial reasons and PoC hashes — included in the prompt with an
    instruction to try a different function/class/angle (fix #12 §4:
    5 fresh attempts, never identical re-runs).
    """
    try:
        result = await _analyze_source_impl(
            target, bounty, query_llm=query_llm,
            prior_attempts=prior_attempts, attempt_count=attempt_count
        )
    except Exception as e:  # never raise: record and return ungrounded
        result = _not_grounded("source analysis failed unexpectedly")
        result["llm_error"] = str(e)[:200]
        return result
    if not isinstance(result, dict):
        result = _not_grounded("source analysis returned no result")
        result["llm_error"] = "analysis returned a non-dict"
        return result
    # Stable schema on every path, whatever the impl returned.
    for key, default in (
        ("grounded", False),
        ("confidence", 0.0),
        ("llm_error", ""),
        ("validation_notes", []),
        ("simulation_poc", ""),
        ("llm_raw_snippet", ""),
        ("llm_provider", ""),
        ("llm_model", ""),
        ("llm_attempts", []),
        ("excerpt_files", []),
        ("excerpt_attempt", 1),
    ):
        result.setdefault(key, default)
    return result
