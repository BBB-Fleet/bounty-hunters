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

Excerpts are whole function bodies, not file heads (Dec 17, 2026
diagnosis recs 2-3,5): head-of-file in Solidity is license, imports
and state variables, so 4 KiB heads rarely contained an auditable
bug and the honest model answer was confidence 0. Files are ranked
by in-scope asset-name match (archive/script/test/mock/interface/
old-version trees deprioritized), functions are ranked by the
specialist pre-flight candidate and domain keywords, and whole
bodies (real line numbers) are excerpted up to a budget sized for
the NIM 32K request budget. One call per cycle; only cycles with
fetched source spend a call at all — unresolvable / no-repo /
no-address bounties stage MORE_RESEARCH_REQUIRED at intake.
"""

import ast
import json
import re
from typing import Callable, Dict, List, Optional

from core.bounty_shared_config import GROQ_MODEL_QUALITY

# Excerpt bounds (Dec 17, 2026, diagnosis rec 2): whole function
# bodies from scope-ranked files, ~56 KiB total. The serving model
# is NVIDIA NIM GLM-5.3-Flash with a 32K request budget: 56 KiB of
# bodies is ~14K estimated tokens, + 6000 output + rules/inventory
# fits inside 32K. On the Groq fallback llm_client still sizes the
# request down to its 8K budget before sending (middle truncation;
# the pre-flight candidate body is excerpted first so it sits in
# the preserved head). Per-file and per-function caps spread the
# budget across files instead of one giant contract eating it all;
# a body over the per-function cap is truncated with an explicit
# marker, never silently.
MAX_EXCERPT_FILES = 12
MAX_EXCERPT_BYTES_PER_FILE = 24 * 1024
MAX_EXCERPT_TOTAL_BYTES = 56 * 1024
MAX_FUNCTION_EXCERPT_BYTES = 12 * 1024
MAX_EXCERPT_FUNCTIONS = 28
# Contract-declaration/state-variable context shown once per file
# that contributes bodies (storage layout matters to the audit).
MAX_FILE_CONTEXT_BYTES = 1600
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
  "simulation_poc": "REQUIRED non-empty whenever confidence >= 0.5 (you claim a bug), whether or not on-chain execution is available; empty ONLY when confidence is 0 / no bug claimed. Pure-Python stdlib-only deterministic script reimplementing the vulnerable function and showing the invariant break",
  "confidence": 0.0,
  "internal_call_trace": "for EVERY internal/inherited call the target makes (grantRole, _grantRole, onlyRole, _checkRole, super., library calls): name the callee, its own access checks/modifiers from the excerpts, and whether an unprivileged caller passes them. Empty ONLY if target makes no internal calls. A missing modifier on the target line is NOT a bug if a callee enforces access (e.g. OpenZeppelin grantRole checks role admin internally) — then confidence 0",
  "confidence_basis": "evidence seen in excerpts, what was checked, and WHY this confidence (required even at confidence 0)"
}"""



# Fix19 (Blade Dec 17/19): specialists 3-7 are PoC AUTHORS. The routed
# specialist invokes analysis with its own domain profile; the prompt
# carries its checklist and it must vet/write in-domain or honestly
# return confidence 0. Generic unstamped analysis is retired in runner.
SPECIALIST_PROFILES = {
    3: {"agent_id": 3, "name": "B2 Bridge Specialist", "domain": "cross-chain bridge",
        "checklist": ["message/relay authentication and replay (nonce, chain-id, source chain binding)",
                      "lock/mint and burn/unlock accounting conservation across chains",
                      "validator/relayer signature threshold and signer-set rotation",
                      "deposit/withdraw finality, reorg and failed-message retry/double-claim",
                      "token mapping/decimals mismatch between chains"]},
    4: {"agent_id": 4, "name": "B2 Lender Specialist", "domain": "lending / oracle",
        "checklist": ["oracle price source, staleness, decimals and manipulation window",
                      "collateral factor / health factor / liquidation threshold arithmetic",
                      "borrow/supply/repay/redeem share accounting and rounding direction",
                      "interest accrual, reserve factor and bad-debt socialization",
                      "flash-loan / same-block price or balance manipulation"]},
    5: {"agent_id": 5, "name": "B2 Gas Requester", "domain": "gas / DoS",
        "checklist": ["unbounded loops over user-growable arrays/mappings",
                      "batch/claim/distribute paths whose cost scales past block gas limit",
                      "external calls inside loops and griefing via reverting recipients",
                      "storage growth / dust entries an attacker can force others to iterate",
                      "input-size sweep: name the size at which the function bricks"]},
    6: {"agent_id": 6, "name": "B2 Solana Ghost", "domain": "Solana / Anchor",
        "checklist": ["missing signer checks and writable-account enforcement",
                      "PDA seed/bump canonicalization and account substitution",
                      "owner/program checks on every account read or written",
                      "CPI target validation and privilege escalation via invoked program",
                      "lamport/token balance conservation and rent-exemption handling"]},
    7: {"agent_id": 7, "name": "B2 Minter Specialist", "domain": "EVM token / mint / vault",
        "checklist": ["mint/burn authorization, caps and supply accounting",
                      "deposit/withdraw/redeem share-price and rounding (inflation/donation) attacks",
                      "allowance/approve/transferFrom and permit signature replay",
                      "reentrancy and callback ordering around balance updates",
                      "access control on privileged setters and initializer front-running"]},
}

def specialist_profile(specialist):
    """Normalize int id / name / dict specialist arg to a profile or None."""
    if isinstance(specialist, dict):
        sid = specialist.get("agent_id") or specialist.get("id")
        if sid in SPECIALIST_PROFILES:
            return SPECIALIST_PROFILES[sid]
        return specialist if specialist.get("checklist") else None
    if isinstance(specialist, int):
        return SPECIALIST_PROFILES.get(specialist)
    return None

def _numbered_excerpt(content: str, max_bytes: int) -> str:
    """Truncate to max_bytes on a line boundary, prefixing 1-based lines."""
    text = content[:max_bytes]
    if "\n" in content[max_bytes:]:
        text = text[: text.rfind("\n")] if "\n" in text else text
    lines = []
    for i, line in enumerate(text.splitlines(), 1):
        lines.append(f"{i}: {line}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Scope-ranked, function-body excerpt selection (Dec 17, 2026,
# diagnosis recs 2-3,5). Selection runs over whatever target_intake
# fetched; it never fetches, never invents a file/function, and every
# excerpted body is a real definition range from the fetched text.
# ---------------------------------------------------------------------------

# Path components that mark code a bounty almost never pays for:
# archived/legacy trees, deploy scripts, tests, mocks, interfaces,
# vendored deps. Deprioritized in ranking, never hard-excluded — if
# that is all that was fetched, it is still excerpted (honestly).
_DEPRIORITIZED_COMPONENTS = (
    ({"archive", "archived", "archives", "legacy", "deprecated",
      "old", "backup", "backups"}, -80, "archive/legacy tree"),
    ({"script", "scripts", "deploy", "deployment", "deployments",
      "migration", "migrations"}, -70, "script/deploy tree"),
    ({"test", "tests", "testing", "spec", "specs", "__tests__",
      "fixture", "fixtures"}, -70, "test tree"),
    ({"mock", "mocks", "fake", "fakes", "stub", "stubs"}, -70,
     "mock tree"),
    ({"interface", "interfaces"}, -60, "interface tree"),
    ({"node_modules", "vendor", "third_party", "third-party"},
     -70, "vendored tree"),
    ({"lib", "libs"}, -25, "lib tree (usually dependencies)"),
    # Fix26: scaffolding that bounties rarely pay for. Lido's
    # excerpts came from tooling/sepolia/ and upgrade/ trees instead
    # of the core contracts; PoH's included test-purposes/.
    ({"test-purposes", "test_purposes", "testhelpers", "test-helpers",
      "testutils", "test-utils"}, -70, "test-helper tree"),
    ({"sepolia", "goerli", "holesky", "testnet", "testnets",
      "devnet", "localnet"}, -60, "testnet tooling tree"),
    ({"tooling", "tools", "harness", "harnesses", "example",
      "examples", "demo", "demos", "sample", "samples"}, -50,
     "tooling/example tree"),
    ({"upgrade", "upgrades", "governance-scripts", "votes",
      "omnibus"}, -35, "upgrade/vote scaffolding tree"),
)
# Fix26: file stems that are scaffolding wherever they live.
_SCAFFOLD_STEMS = ("migrations", "harness", "deployer", "voterscript",
                   "votescript", "upgradetemplate", "faucet")
_VERSION_COMPONENT_RE = re.compile(r"^v?\d+(?:\.\d+){1,3}$")
_EMBEDDED_VERSION_RE = re.compile(r"\d+\.\d+\.\d+")
_DECLARED_TYPE_RE = re.compile(
    r"(?m)^[ \t]*(?:abstract\s+)?(contract|interface|library)\s+"
    r"([A-Za-z_][A-Za-z0-9_]*)")
_SCOPE_STOPWORDS = {
    "contract", "contracts", "ethereum", "mainnet", "smart", "audit",
    "program", "scope", "github", "https", "http", "www", "com",
    "token", "the", "and", "for", "with", "sol", "vy", "rs",
}
# Value-moving / admin surface names that are worth excerpting for
# any specialist, on top of the matched specialist's domain keywords.
_GENERIC_DOMAIN_KEYWORDS = (
    "withdraw", "deposit", "mint", "burn", "transfer", "swap",
    "liquidat", "borrow", "repay", "claim", "redeem", "stake",
    "unstake", "bridge", "lock", "unlock", "execute", "initialize",
    "upgrade", "setowner", "transferownership", "pause", "unpause",
)


def _norm_name(text) -> str:
    return re.sub(r"[^a-z0-9]", "", str(text or "").lower())


def _scope_name_tokens(target: dict, bounty: dict) -> set:
    """Normalized in-scope contract-name tokens from asset_names.

    asset_names entries may be bare names ("LendingVault"), paths
    ("contracts/LendingVault.sol") or descriptions; the whole
    basename and its camel-case subtokens both become match tokens.
    Scope strings contribute only source-file basenames and
    CamelCase identifiers, so URLs/addresses in scope cannot match
    path components spuriously.
    """
    tokens = set()

    def _add_entry(entry):
        text = str(entry or "").strip()
        if not text:
            return
        base = text.replace("\\", "/").rsplit("/", 1)[-1]
        if "." in base and len(base.rsplit(".", 1)[-1]) <= 5:
            base = base.rsplit(".", 1)[0]
        whole = _norm_name(base)
        if len(whole) >= 3:
            tokens.add(whole)
        for word in re.split(r"[^A-Za-z0-9]+", base):
            for sub in re.findall(
                    r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+",
                    word):
                norm = _norm_name(sub)
                if len(norm) >= 4 and norm not in _SCOPE_STOPWORDS:
                    tokens.add(norm)

    for source in (target or {}, bounty or {}):
        names = source.get("asset_names") or []
        if isinstance(names, str):
            names = [names]
        for entry in names:
            _add_entry(entry)
        scope = source.get("scope") or []
        if isinstance(scope, str):
            scope = [scope]
        for entry in scope:
            text = str(entry or "")
            for path in re.findall(r"[\w./-]+\.(?:sol|vy|rs|move)\b",
                                   text):
                _add_entry(path)
            for camel in re.findall(
                    r"\b[A-Z][a-z]+(?:[A-Z][a-z0-9]+)+\b", text):
                _add_entry(camel)
    return tokens


def _file_scope_score(path: str, content: str, scope_tokens: set,
                      candidate_file: str = "") -> tuple:
    """(score, reasons) ranking one fetched file for excerpting.

    In-scope asset-name match dominates; archive/script/test/mock/
    interface/old-version trees are deprioritized (diagnosis rec 3:
    Ether.fi excerpts came from src/archive/, mETH from the old
    contracts/0.4.24/ tree). Reasons travel into the payload so the
    ranking is measurable, not magic.
    """
    components = [c for c in re.split(r"[/\\]", str(path or "")) if c]
    low_components = [c.lower() for c in components]
    basename = components[-1] if components else ""
    stem = basename.rsplit(".", 1)[0] if "." in basename else basename
    stem_norm = _norm_name(stem)
    score = 0
    reasons = []
    if stem_norm and stem_norm in scope_tokens:
        score += 100
        reasons.append("in-scope asset name match")
    elif stem_norm and any(
            len(tok) >= 5 and (tok in stem_norm
                               or (len(stem_norm) >= 5
                                   and stem_norm in tok))
            for tok in scope_tokens):
        score += 60
        reasons.append("in-scope asset name substring match")
    if any(_norm_name(c) in scope_tokens for c in low_components[:-1]):
        score += 40
        reasons.append("in-scope name in path")
    declared = _DECLARED_TYPE_RE.findall(content or "")
    if any(_norm_name(name) in scope_tokens for _kind, name in declared):
        score += 80
        reasons.append("declared contract matches in-scope asset")
    if declared and all(kind == "interface" for kind, _n in declared):
        score -= 40
        reasons.append("interface-only file")
    if candidate_file and path == candidate_file:
        score += 50
        reasons.append("pre-flight candidate file")
    for names, penalty, label in _DEPRIORITIZED_COMPONENTS:
        if any(c in names for c in low_components):
            score += penalty
            reasons.append(label)
    if any(_VERSION_COMPONENT_RE.match(c)
           or _EMBEDDED_VERSION_RE.search(c)
           for c in low_components[:-1]):
        score -= 70
        reasons.append("old-version tree")
    low_base = basename.lower()
    if low_base.endswith(".t.sol") or stem_norm.endswith(
            ("test", "tests")) and len(stem_norm) > 4:
        score -= 70
        reasons.append("test file")
    if stem_norm.startswith("mock") and len(stem_norm) > 4:
        score -= 70
        reasons.append("mock file")
    if re.match(r"^I[A-Z]", stem):
        score -= 50
        reasons.append("interface-style name")
    if any(stem_norm == t or stem_norm.endswith(t)
           for t in _SCAFFOLD_STEMS):
        score -= 60
        reasons.append("scaffolding file name")
    if any(c in ("contracts", "src", "programs", "program")
           for c in low_components[:-1]):
        score += 10
        reasons.append("source tree")
    return score, reasons


def _clean_for_braces(content: str,
                      single_quote_strings: bool = True) -> str:
    """Content with comments/strings blanked, length preserved.

    Brace counting over this cannot be skewed by a brace inside a
    comment or string literal; offsets still map to the original.
    Rust passes single_quote_strings=False: lifetimes ('a) are not
    strings and blanking between two of them would eat real code.
    """
    out = list(content)
    i, n = 0, len(content)
    while i < n:
        ch = content[i]
        if ch == '"' or (ch == "'" and single_quote_strings):
            quote = ch
            out[i] = " "
            i += 1
            while i < n and content[i] != quote:
                if content[i] == "\\" and i + 1 < n:
                    out[i] = " "
                    if content[i + 1] != "\n":
                        out[i + 1] = " "
                    i += 2
                    continue
                if content[i] != "\n":
                    out[i] = " "
                i += 1
            if i < n:
                out[i] = " "
                i += 1
            continue
        if content.startswith("//", i) or ch == "#":
            while i < n and content[i] != "\n":
                out[i] = " "
                i += 1
            continue
        if content.startswith("/*", i):
            end = content.find("*/", i + 2)
            end = n if end == -1 else end + 2
            for j in range(i, end):
                if content[j] != "\n":
                    out[j] = " "
            i = end
            continue
        i += 1
    return "".join(out)


def _line_of(content: str, index: int) -> int:
    return content.count("\n", 0, index) + 1


def _brace_body_end_line(content: str, cleaned: str,
                         open_index: int) -> Optional[int]:
    """Line where the brace opened at open_index closes, or None."""
    depth = 0
    for i in range(open_index, len(cleaned)):
        ch = cleaned[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return _line_of(content, i)
    return None


def _signature_scan(cleaned: str, start: int) -> tuple:
    """(index, char) of the '{' opening a body or ';' ending a
    declaration, scanning from the parameter list's '(' (or just
    after the name for parameterless definitions)."""
    depth = 0
    limit = min(len(cleaned), start + 4000)
    for i in range(start, limit):
        ch = cleaned[i]
        if ch in "([{":
            if ch == "{" and depth == 0:
                return i, "{"
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch == ";" and depth == 0:
            return i, ";"
    return -1, ""


# Definition patterns per language family. Each captures the name;
# the match ends at (or just before) the parameter list so
# _signature_scan can find the body brace or declaration ';'.
_SOL_FUNC_RE = re.compile(
    r"(?m)(?:^[ \t]*|[;{}][ \t]*)"
    r"(?:function\s+([A-Za-z_][A-Za-z0-9_]*)"
    r"|(constructor|fallback|receive))\s*\(")
_SOL_MODIFIER_RE = re.compile(
    r"(?m)(?:^[ \t]*|[;{}][ \t]*)modifier\s+"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:\([^)]*\))?")
_RUST_FN_RE = re.compile(
    r"(?m)^[ \t]*(pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>{}]*>)?\s*\(")
_MOVE_FUN_RE = re.compile(
    r"(?m)^[ \t]*((?:public(?:\([^)]*\))?\s+)?(?:entry\s+)?)fun\s+"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>{}]*>)?\s*\(")
_CAIRO_FN_RE = re.compile(
    r"(?m)^[ \t]*(?:pub\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_GO_FUNC_RE = re.compile(
    r"(?m)^func\s+(?:\([^)]*\)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_JS_FUNC_RE = re.compile(
    r"(?m)^[ \t]*(export\s+)?(?:async\s+)?function\s+"
    r"([A-Za-z_$][A-Za-z0-9_$]*)\s*\(")
_PY_DEF_RE = re.compile(
    r"(?m)^([ \t]*)(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")


def _discover_functions(path: str, content: str) -> List[dict]:
    """Real function definitions with whole-body line ranges.

    Returns [{file, name, line_start, line_end, visibility,
    mutability, kind}] for definitions that have a body in the
    fetched text. Interface declarations (ending in ';') are not
    bodies and are skipped. A body cut off by the fetch truncation
    has no closing brace in the fetched text; its range runs to
    EOF and is flagged truncated so the excerpt says so honestly.
    """
    if not content:
        return []
    low = str(path or "").lower()
    cleaned = _clean_for_braces(
        content, single_quote_strings=not low.endswith(".rs"))
    lines = content.splitlines()
    found: List[dict] = []
    seen = set()

    def _add(name, start_index, visibility="", mutability="",
             kind="function"):
        start_line = _line_of(content, start_index)
        # Include contiguous attribute/decorator lines above the
        # definition (Rust #[...], Python @...): they carry access
        # control semantics the audit needs.
        while start_line > 1 and re.match(
                r"\s*(#\[|@\w)", lines[start_line - 2]):
            start_line -= 1
        key = (name, start_line)
        if key in seen:
            return None
        seen.add(key)
        entry = {"file": path, "name": name, "line_start": start_line,
                 "line_end": start_line, "visibility": visibility,
                 "mutability": mutability, "kind": kind,
                 "truncated": False}
        found.append(entry)
        return entry

    def _brace_entry(name, match, visibility="", kind="function",
                     attrs_from=None):
        scan_from = content.rfind("(", match.start(), match.end())
        if scan_from < 0:
            scan_from = match.end()
        idx, char = _signature_scan(cleaned, scan_from)
        if char != "{":
            return  # declaration only (interface) or unparseable
        mutability = ""
        if attrs_from is not None:
            attrs = content[attrs_from:idx].lower()
            for word in ("external", "public", "internal", "private"):
                if re.search(r"\b" + word + r"\b", attrs):
                    visibility = word
                    break
            for word in ("view", "pure", "payable"):
                if re.search(r"\b" + word + r"\b", attrs):
                    mutability = word
                    break
        entry = _add(name, match.start(), visibility, mutability, kind)
        if entry is None:
            return
        end = _brace_body_end_line(content, cleaned, idx)
        if end is None:
            entry["line_end"] = len(lines)
            entry["truncated"] = True
        else:
            entry["line_end"] = end

    if low.endswith(".sol"):
        for m in _SOL_FUNC_RE.finditer(cleaned):
            _brace_entry(m.group(1) or m.group(2), m,
                         kind=("function" if m.group(1)
                               else m.group(2)),
                         attrs_from=m.end())
        for m in _SOL_MODIFIER_RE.finditer(cleaned):
            _brace_entry(m.group(1), m, kind="modifier")
    elif low.endswith(".rs"):
        for m in _RUST_FN_RE.finditer(cleaned):
            _brace_entry(m.group(2), m,
                         visibility="public" if m.group(1) else "")
    elif low.endswith(".move"):
        for m in _MOVE_FUN_RE.finditer(cleaned):
            _brace_entry(m.group(2), m,
                         visibility=("public" if "public" in
                                     (m.group(1) or "") else ""))
    elif low.endswith(".cairo"):
        for m in _CAIRO_FN_RE.finditer(cleaned):
            _brace_entry(m.group(1), m)
    elif low.endswith(".go"):
        for m in _GO_FUNC_RE.finditer(cleaned):
            _brace_entry(m.group(1), m,
                         visibility=("public" if m.group(1)[:1]
                                     .isupper() else "private"))
    elif low.endswith((".js", ".ts", ".jsx", ".tsx")):
        for m in _JS_FUNC_RE.finditer(cleaned):
            _brace_entry(m.group(2), m,
                         visibility="public" if m.group(1) else "")
    elif low.endswith((".py", ".vy")):
        for m in _PY_DEF_RE.finditer(cleaned):
            indent = len(m.group(1).expandtabs())
            start_line = _line_of(content, m.start())
            end_line = len(lines)
            for j in range(start_line, len(lines)):
                line = lines[j]
                if not line.strip():
                    continue
                line_indent = len(line) - len(line.lstrip())
                if line_indent <= indent:
                    end_line = j
                    break
            entry = _add(m.group(2), m.start())
            if entry is not None:
                entry["line_end"] = max(start_line, end_line)
    else:
        # Unknown extension: try the common definition shapes; the
        # function inventory merge below covers the rest.
        for m in _SOL_FUNC_RE.finditer(cleaned):
            _brace_entry(m.group(1) or m.group(2), m, attrs_from=m.end())
        for m in _RUST_FN_RE.finditer(cleaned):
            _brace_entry(m.group(2), m,
                         visibility="public" if m.group(1) else "")
    return found


def _resolve_preflight(target: dict, bounty: dict) -> Optional[dict]:
    """The specialist pre-flight verdict for this attempt, or None.

    The runner records it on bounty["_preflight"] before analysis
    (Fix14); when absent (practice path, direct callers) it is
    computed here — cheap, deterministic, no LLM — so the verdict
    and candidate are always recorded in the analysis payload and
    can steer excerpt selection (diagnosis rec 5). It never gates
    analysis here; gating is the runner's decision.
    """
    for source in (bounty or {}, target or {}):
        for key in ("_preflight", "preflight", "doability"):
            value = source.get(key)
            if isinstance(value, dict) and value:
                return value
    try:
        from core.doability import preflight_doability
        match = (bounty or {}).get("specialist_match")
        return preflight_doability(bounty or {}, target or {}, match)
    except Exception:
        return None


def _domain_keywords(preflight: Optional[dict]) -> tuple:
    keywords = list(_GENERIC_DOMAIN_KEYWORDS)
    try:
        from core.doability import SPECIALIST_CAPABILITIES
        agent_id = (preflight or {}).get("agent_id")
        cap = SPECIALIST_CAPABILITIES.get(agent_id) or {}
        keywords.extend(cap.get("keywords") or ())
    except Exception:
        pass
    return tuple(dict.fromkeys(_norm_name(k) for k in keywords
                               if len(_norm_name(k)) >= 4))


def _numbered_lines(content: str, start: int, end: int) -> str:
    lines = content.splitlines()
    start = max(1, start)
    end = min(len(lines), end)
    return "\n".join(f"{i}: {lines[i - 1]}"
                     for i in range(start, end + 1))


def _render_function_excerpt(content: str, fn: dict) -> str:
    """One whole function body, real line numbers, bounded."""
    body = _numbered_lines(content, fn["line_start"], fn["line_end"])
    header = (f"--- function {fn['name']} "
              f"(lines {fn['line_start']}-{fn['line_end']}) ---")
    if len(body) > MAX_FUNCTION_EXCERPT_BYTES:
        cut = body[:MAX_FUNCTION_EXCERPT_BYTES]
        cut = cut[:cut.rfind("\n")] if "\n" in cut else cut
        body = (cut + f"\n... [function body truncated at "
                f"{MAX_FUNCTION_EXCERPT_BYTES} bytes; real range "
                f"lines {fn['line_start']}-{fn['line_end']}]")
    elif fn.get("truncated"):
        body += ("\n... [fetched source ends inside this function; "
                 "body is truncated at fetch]")
    return header + "\n" + body


def _file_context_excerpt(content: str, first_fn_line: int) -> str:
    """Declaration + state-variable context before the first
    function definition in the file, bounded. Empty when the first
    function starts at the top or there is nothing but imports."""
    lines = content.splitlines()
    decl_line = 1
    for i, line in enumerate(lines, 1):
        if _DECLARED_TYPE_RE.match(line) or re.match(
                r"\s*(pub\s+)?(struct|enum|trait|impl)\b", line):
            decl_line = i
            break
    end = min(first_fn_line - 1, decl_line + 60)
    if end < decl_line:
        return ""
    text = _numbered_lines(content, decl_line, end)
    if len(text) > MAX_FILE_CONTEXT_BYTES:
        cut = text[:MAX_FILE_CONTEXT_BYTES]
        cut = cut[:cut.rfind("\n")] if "\n" in cut else cut
        text = cut + "\n... [file context truncated]"
    if not text.strip():
        return ""
    return "--- file context (declaration/state) ---\n" + text


def cleared_files_at_commit(prior_attempts, repo_commit) -> set:
    """Fix26: files prior clean NO_FINDING reviews cleared at this
    exact commit. A new commit clears nothing (code changed)."""
    if not repo_commit:
        return set()
    out = set()
    for p in prior_attempts or []:
        if isinstance(p, dict) and p.get("repo_commit") == repo_commit:
            out.update(str(f) for f in (p.get("cleared_files") or []) if f)
    return out


def _select_excerpts(target: dict, bounty: dict, prior_attempts=None,
                     attempt_count: int = 1) -> dict:
    """Scope-ranked whole-function-body excerpts for the prompt.

    Returns {text, files, functions, bytes, ranked_files, preflight}.
    Ranking: file scope score (asset-name match, deprioritized
    trees) + function score (pre-flight candidate first on attempt
    1, specialist-domain keywords, external state-changing surface).
    Later attempts rotate through the ranked functions and
    deprioritize functions prior attempts already tried, so the 5
    tries see different bodies, not the same window five times.
    Falls back to ranked file heads only when no function body was
    discovered in any fetched file.
    """
    target = target or {}
    bounty = bounty or {}
    source_files = [f for f in (target.get("source_files") or [])
                    if isinstance(f, dict) and f.get("path")]
    preflight = _resolve_preflight(target, bounty)
    selection = {"text": "", "files": [], "functions": [], "bytes": 0,
                 "ranked_files": [], "preflight": preflight,
                 "excerpt_candidate": None}
    if not source_files:
        return selection
    candidate_file = str((preflight or {}).get("target_file") or "")
    candidate_fn = str((preflight or {}).get("target_function") or "")
    scope_tokens = _scope_name_tokens(target, bounty)
    cleared = cleared_files_at_commit(prior_attempts,
                                      str(target.get("repo_commit") or ""))
    by_path = {}
    ranked = []
    for f in source_files:
        path = str(f.get("path") or "")
        content = str(f.get("content") or "")
        by_path[path] = content
        score, reasons = _file_scope_score(path, content, scope_tokens)
        if path in cleared:
            score -= 90
            reasons.append("cleared by a prior no-finding review at this commit")
        ranked.append({"path": path, "score": score,
                       "reasons": reasons, "content": content})
    # Steering candidate: doability picks its candidate in fetched
    # order, which can name an archive/script copy of the contract.
    # Among the pre-flight candidates, excerpt-steer to the one in
    # the best scope-ranked file; the recorded preflight verdict
    # itself stays exactly as doability returned it.
    steer_options = []
    for entry in (preflight or {}).get("candidates") or []:
        text = str(entry or "")
        if ":" in text:
            path, name = text.rsplit(":", 1)
            if path in by_path and name:
                steer_options.append((path, name))
    if candidate_file and candidate_fn and \
            (candidate_file, candidate_fn) not in steer_options:
        steer_options.insert(0, (candidate_file, candidate_fn))
    if steer_options:
        base_score = {r["path"]: r["score"] for r in ranked}
        steer_file, steer_fn = max(
            steer_options, key=lambda pn: base_score.get(pn[0], 0))
        selection["excerpt_candidate"] = {
            "file": steer_file, "function": steer_fn,
            "preflight_file": candidate_file,
            "preflight_function": candidate_fn,
            "steered": (steer_file, steer_fn)
                       != (candidate_file, candidate_fn)}
        candidate_file, candidate_fn = steer_file, steer_fn
        for r in ranked:
            if r["path"] == candidate_file:
                r["score"] += 50
                r["reasons"].append("pre-flight candidate file")
    ranked.sort(key=lambda r: (-r["score"], r["path"]))
    selection["ranked_files"] = [
        {"path": r["path"], "score": r["score"],
         "reasons": r["reasons"]} for r in ranked]
    file_score = {r["path"]: r["score"] for r in ranked}

    # Discover bodies; merge the intake function inventory for
    # definitions discovery missed (other languages, overloads).
    functions: List[dict] = []
    for r in ranked:
        functions.extend(_discover_functions(r["path"], r["content"]))
    known = {(fn["file"], fn["name"], fn["line_start"])
             for fn in functions}
    for entry in target.get("function_inventory") or []:
        if not isinstance(entry, dict):
            continue
        path = str(entry.get("file") or "")
        name = str(entry.get("name") or "")
        content = by_path.get(path)
        if not name or content is None:
            continue
        try:
            line = int(entry.get("line") or 0)
        except (TypeError, ValueError):
            line = 0
        if (path, name, line) in known or any(
                fn["file"] == path and fn["name"] == name
                and fn["line_start"] <= line <= fn["line_end"]
                for fn in functions):
            continue
        found = _find_function_lines(content, name)
        if found is None:
            continue
        fn = {"file": path, "name": name, "line_start": found[0],
              "line_end": found[1], "visibility": "",
              "mutability": "", "kind": "function",
              "truncated": False}
        functions.append(fn)
        known.add((path, name, found[0]))
    # The pre-flight candidate must be excerptable even if both
    # discovery and inventory missed it.
    if candidate_file and candidate_fn and not any(
            fn["file"] == candidate_file and fn["name"] == candidate_fn
            for fn in functions):
        content = by_path.get(candidate_file)
        found = (_find_function_lines(content, candidate_fn)
                 if content else None)
        if found is not None:
            functions.append(
                {"file": candidate_file, "name": candidate_fn,
                 "line_start": found[0], "line_end": found[1],
                 "visibility": "", "mutability": "",
                 "kind": "function", "truncated": False})

    tried = set()
    for entry in prior_attempts or []:
        if isinstance(entry, dict) and entry.get("target_function"):
            tried.add(str(entry["target_function"]).lower())
    keywords = _domain_keywords(preflight)
    attempt = max(1, int(attempt_count or 1))

    def _fn_score(fn):
        score = file_score.get(fn["file"], 0)
        name_norm = _norm_name(fn["name"])
        if (fn["file"] == candidate_file
                and fn["name"] == candidate_fn):
            # Steer attempt 1 to the candidate the specialist
            # picked; later tries rotate away from it.
            score += 1000 if attempt == 1 else 100
        hits = sum(1 for kw in keywords if kw in name_norm)
        score += min(100, 50 * hits)
        if fn.get("visibility") in ("external", "public"):
            score += 40
        elif fn.get("visibility") in ("internal", "private"):
            score -= 15
        if fn.get("mutability") in ("view", "pure"):
            score -= 15
        elif fn["file"].lower().endswith(".sol"):
            score += 25  # state-changing surface
        body_lines = fn["line_end"] - fn["line_start"] + 1
        if body_lines >= 5:
            score += 10
        elif body_lines <= 2:
            score -= 5
        if fn.get("kind") in ("constructor", "modifier", "fallback",
                              "receive"):
            score -= 10
        if fn["name"].lower().startswith("test"):
            score -= 200
        if fn["name"].lower() in tried:
            score -= 300
        return score

    functions.sort(key=lambda fn: (-_fn_score(fn), fn["file"],
                                   fn["line_start"]))
    # Fix16: the pre-flight candidate is PINNED first on every
    # attempt. Rotation (below) previously rotated it out of the
    # excerpt on attempts 2-3 (ledger IDs 582-583: candidate file
    # absent, model grounded on code it was never shown).
    pinned = [fn for fn in functions
              if fn["file"] == candidate_file
              and fn["name"] == candidate_fn]
    rest = [fn for fn in functions if fn not in pinned]
    if attempt > 1 and len(rest) > 1:
        offset = ((attempt - 1) * max(1, len(rest) // 5)) % len(rest)
        rest = rest[offset:] + rest[:offset]
    if pinned and candidate_fn.lower() in tried:
        # Already tried: still always excerpted (never dropped),
        # but fresh bodies lead so the try is not a repeat.
        pos = min(3, len(rest))
        functions = rest[:pos] + pinned + rest[pos:]
    else:
        functions = pinned + rest

    first_fn_line = {}
    for fn in functions:
        first_fn_line[fn["file"]] = min(
            first_fn_line.get(fn["file"], fn["line_start"]),
            fn["line_start"])
    picked: List[dict] = []
    per_file_bytes: Dict[str, int] = {}
    total = 0

    def _try_pick(fn, enforce_caps):
        nonlocal total
        if fn in picked:
            return False
        if enforce_caps and len(picked) >= MAX_EXCERPT_FUNCTIONS:
            return False
        if (enforce_caps and fn["file"] not in per_file_bytes
                and len(per_file_bytes) >= MAX_EXCERPT_FILES):
            return False
        rendered = _render_function_excerpt(by_path[fn["file"]], fn)
        extra = len(rendered)
        context = ""
        if fn["file"] not in per_file_bytes:
            context = _file_context_excerpt(
                by_path[fn["file"]],
                first_fn_line.get(fn["file"], fn["line_start"]))
            extra += len(context) + len(fn["file"]) + 16
        is_candidate = (fn["file"] == candidate_file
                        and fn["name"] == candidate_fn)
        if total + extra > MAX_EXCERPT_TOTAL_BYTES and picked:
            return False  # a smaller body later may still fit
        if (enforce_caps
                and per_file_bytes.get(fn["file"], 0) + extra
                > MAX_EXCERPT_BYTES_PER_FILE
                and not is_candidate and fn["file"] in per_file_bytes):
            return False
        if context:
            fn["_context"] = context
        fn["_rendered"] = rendered
        fn["_bytes"] = extra
        picked.append(fn)
        per_file_bytes[fn["file"]] = \
            per_file_bytes.get(fn["file"], 0) + extra
        total += extra
        return True

    for fn in functions:
        _try_pick(fn, enforce_caps=True)
    # Fix16: fill the excerpt budget. Caps above spread the first
    # pass across files, but excerpts were landing at ~15 KiB of
    # the 56 KiB budget (per-file/count caps stopped picking while
    # ranked bodies remained). Second pass ignores spread caps and
    # keeps adding ranked bodies until the total budget is used.
    if total < MAX_EXCERPT_TOTAL_BYTES:
        for fn in functions:
            if total >= MAX_EXCERPT_TOTAL_BYTES:
                break
            _try_pick(fn, enforce_caps=False)

    if not picked:
        # No bodies discovered anywhere (interface-only fetch,
        # unsupported language): ranked file heads, still
        # scope-matched order, larger than the old 4 KiB.
        excerpts = []
        for r in ranked[:MAX_EXCERPT_FILES]:
            if total >= MAX_EXCERPT_TOTAL_BYTES:
                break
            if not r["content"]:
                continue
            room = MAX_EXCERPT_TOTAL_BYTES - total
            excerpt = _numbered_excerpt(
                r["content"], min(8 * 1024, room))
            total += len(excerpt)
            excerpts.append(f"--- {r['path']} ---\n{excerpt}")
            selection["files"].append(r["path"])
        selection["text"] = "\n\n".join(excerpts)
        selection["bytes"] = total
        return selection

    # Render grouped by file, in pick order (candidate first).
    file_order = []
    for fn in picked:
        if fn["file"] not in file_order:
            file_order.append(fn["file"])
    blocks = []
    for path in file_order:
        parts = [f"--- {path} ---"]
        for fn in picked:
            if fn["file"] != path:
                continue
            if fn.get("_context"):
                parts.append(fn.pop("_context"))
            parts.append(fn.pop("_rendered"))
        blocks.append("\n".join(parts))
    selection["text"] = "\n\n".join(blocks)
    selection["files"] = file_order
    selection["functions"] = [
        {"file": fn["file"], "name": fn["name"],
         "line_start": fn["line_start"], "line_end": fn["line_end"]}
        for fn in picked]
    selection["bytes"] = total
    for fn in picked:
        fn.pop("_bytes", None)
        fn.pop("_context", None)
    return selection


def _prior_attempts_section(prior_attempts) -> str:
    """Bounded summary of previous tries for the prompt (fix #12 §4).

    The 5 tries are 5 fresh attempts, not identical re-runs: each try
    sees the previous outcome reasons and PoC hashes and is told to try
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
                lines.append(f"- outcome: {text}")
            continue
        if not isinstance(entry, dict):
            continue
        reason = str(
            entry.get("denial_reason")
            or entry.get("reason")
            or entry.get("llm_error")
            or ""
        ).strip()[:500]
        gate = str(entry.get("gate_feedback") or entry.get("foundry_feedback") or "").strip()[:500]
        if gate and gate not in reason:
            reason = (reason + " | GATE/FOUNDRY FEEDBACK (do not repeat this hypothesis unless you disprove this exact failure): " + gate).strip()[:900]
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
            bits.append(f"outcome: {reason}")
        if poc_hash:
            bits.append(f"poc_sha256 {poc_hash}")
        if bits:
            lines.append("- " + "; ".join(bits))
    if not lines:
        return ""
    return (
        "Previous attempts on this bounty (Fleet 2 outcomes, never denied):\n"
        + "\n".join(lines)
        + "\nDo NOT repeat a previous attempt. Try a different target "
        "function, a different vulnerability class, or a different "
        "angle than every attempt above; a PoC identical to a previous "
        "one (same hash) is a failed repeat, not a new attempt."
    )


def _build_prompt(target: dict, bounty: dict, prior_attempts=None,
                  attempt_count: int = 1, repair_of: str = "",
                  selection: Optional[dict] = None,
                  specialist=None) -> str:
    """Prompt: rules + inventory + scope-ranked function bodies."""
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
    _profile = specialist_profile(specialist)
    if _profile:
        parts.append(
            f"You are {_profile.get('name')} (Agent {_profile.get('agent_id')}), "
            f"the routed {_profile.get('domain')} specialist and the AUTHOR of "
            "this attempt. Vet the fetched source against your domain "
            "checklist, then write the PoC yourself or honestly return "
            "confidence 0 with empty simulation_poc (NO REAL POC). Do not "
            "claim a bug outside your domain or one you cannot ground in "
            "the excerpts.\nDomain checklist:\n"
            + "\n".join(f"- {c}" for c in _profile.get("checklist") or []))
    if rules:
        parts.append(f"Program rules (excerpt):\n{rules}")
    inventory = [f.get("path", "") for f in source_files if isinstance(f, dict)]
    parts.append(f"Fetched source files ({len(inventory)}): {', '.join(inventory)}")
    scope = target.get("scope") or bounty.get("scope") or []
    if scope:
        parts.append("Program scope (published):\n"
                     + "\n".join(f"- {s}" for s in list(scope)[:20]))
    # Scope-ranked whole-function-body excerpts (diagnosis recs
    # 2-3,5): in-scope files first, archive/script/test/mock/
    # interface/old-version trees deprioritized, pre-flight
    # candidate body first on attempt 1, ranked bodies rotating
    # per attempt so tries see different code.
    if selection is None:
        try:
            selection = _select_excerpts(
                target, bounty, prior_attempts=prior_attempts,
                attempt_count=attempt_count)
        except Exception:
            selection = {"text": "", "files": [], "functions": [],
                         "bytes": 0, "ranked_files": [],
                         "preflight": None, "excerpt_candidate": None}
    preflight = selection.get("preflight") or {}
    steer = selection.get("excerpt_candidate") or {}
    cand_file = steer.get("file") or preflight.get("target_file")
    cand_fn = steer.get("function") or preflight.get("target_function")
    if cand_file and cand_fn:
        note = ""
        if steer.get("steered"):
            note = (f" (pre-flight named {steer.get('preflight_file')}:"
                    f"{steer.get('preflight_function')}; excerpted "
                    "from the better scope-ranked file above)")
        parts.append(
            "Specialist pre-flight candidate (start here; report any "
            f"real bug you can ground): {cand_file}:{cand_fn}{note}"
            + (f" — {preflight['reason']}"
               if preflight.get("reason") else ""))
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

    if selection.get("text"):
        parts.append(
            "Source excerpts: whole function bodies from the "
            "scope-ranked fetched files, with real line numbers "
            "(file context shows declaration/state; a truncation "
            "marker means the fetched source or budget cut that "
            "body). Cite only lines shown here.\n\n"
            + selection["text"])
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
        "with integer wei amounts logged and asserted on computed "
        "values. The math gate reads ONLY structured SIM_VALUE lines "
        "in exactly this format (free-text amounts are ignored and "
        "FAIL):\n"
        "import json\n"
        "gain = <computed integer, e.g. vault_balance - deposit>\n"
        "assert gain > 0\n"
        "print('SIM_VALUE ' + json.dumps({'kind': 'wei', "
        "'value': int(gain), 'computed_from': "
        "'<target_function>(<inputs>)', 'role': 'attacker_gain'}))\n"
        "value MUST be a positive int computed by the script "
        "(never a pasted literal, never a float/string); kind is "
        "'wei' for EVM, 'lamports' for Solana, 'token_units' / "
        "'raw_uint256' for other raw integer units; for 'token_units'/'raw_uint256' include 'decimals': <int> same on both lines, for 'wei'/'lamports' omit decimals (18/9 implied). You MUST emit "
        "BOTH role lines: a second SIM_VALUE with role 'vault_loss', "
        "value int(loss) computed by the script, computed_from naming "
        "the victim-side computation; gain and loss must be equal and "
        "both > 0. A single SIM_VALUE, or a zero, FAILS the math gate. "
        "This simulation is the PoC; a "
        "read-only on-chain observation probe is not a PoC and is never "
        "substituted. Keep simulation_poc compact (short script, no "
        "commentary) so the whole JSON fits the output budget. If no "
        "real bug is visible, confidence 0 and empty simulation_poc. "
        "FIDELITY: never cite an interface/declaration (no body = "
        "no bug); include every access check the real function has "
        "(only* modifiers, require(msg.sender...)) in the Python "
        "copy AND every internal callee check (grantRole/_grantRole/"
        "onlyRole/_checkRole/super/library) — trace internal calls "
        "before claiming missing access control; simulation must "
        "MODEL the access check and show unprivileged caller "
        "passing it, never assume success (no return True stub, no "
        "attacker_is_authorized = True literal); never subtract/compare share amounts against token "
        "amounts — convert units first or confidence 0."
    )
    if repair_of:
        parts.append(
            f"REPAIR: {repair_of}. Return ONLY "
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
        # Fix16: Rust `pub fn` / `pub(crate) async fn`, Move
        # `public entry fun`, Cairo `fn` never matched before, so
        # every Rust finding died ungrounded at this gate.
        r"(?:^|\b)(?:function|def|fun|fn)\s+" + re.escape(function_name)
        + r"\s*(?:<[^>{}]*>)?\s*\("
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


# Fix33 regression (AAVE addFlashBorrower, Dec 26 2026): the target
# had no modifier, but its internal callee grantRole enforces the
# role-admin check. Prompting for internal_call_trace is not enough;
# the trace is required deterministically whenever the real target
# body calls a known access-enforcing callee.
_ACCESS_CALLEES = (
    "grantRole", "revokeRole", "_grantRole", "_revokeRole",
    "_checkRole", "onlyRole", "_checkOwner", "onlyOwner",
    "onlyAdmin", "_authorizeUpgrade",
)
_TRACE_CHECK_TERMS = (
    "role admin", "role-admin", "onlyrole", "_checkrole",
    "accesscontrol", "missing role", "default_admin",
    "admin", "owner", "revert", "enforc", "check",
)


def _required_internal_callees(content, function_name):
    found = _find_function_lines(content or "", function_name or "")
    if not found:
        return []
    lines = (content or "").splitlines()
    body = "\n".join(lines[found[0] - 1:found[1]])
    return [c for c in _ACCESS_CALLEES
            if re.search(r"\b" + re.escape(c) + r"\s*\(", body)]


def _internal_call_trace_check(content, function_name, trace):
    """Return (ok, required, notes). ok only when every required
    access-enforcing callee is named in the trace together with the
    check it enforces. No required callees -> ok."""
    required = _required_internal_callees(content, function_name)
    if not required:
        return True, [], []
    text = trace if isinstance(trace, str) else json.dumps(
        trace or "", default=str)
    low = text.lower()
    missing = [c for c in required if c.lower() not in low]
    if missing:
        return False, required, [
            "internal_call_trace missing/incomplete: target calls "
            + ", ".join(required)
            + " (access-enforcing internal callee) but the trace "
            "does not name " + ", ".join(missing)
            + " and its check — a missing modifier on the target "
            "line is not a bug if the callee enforces access "
            "(AAVE grantRole regression)"]
    if not any(t in low for t in _TRACE_CHECK_TERMS):
        return False, required, [
            "internal_call_trace names " + ", ".join(required)
            + " but not the access check it enforces or whether an "
            "unprivileged caller passes it"]
    return True, required, []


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

    # Fix33 (AAVE addFlashBorrower miss): simulation assumed the
    # access-control bypass succeeded (stub return True /
    # attacker_is_flash_borrower = True). Reject assume-success sims.
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            body=[n for n in node.body if not (isinstance(n,ast.Expr) and isinstance(n.value,ast.Constant))]
            if body and all(isinstance(n,ast.Return) and isinstance(n.value,ast.Constant) for n in body):
                return False,[f"simulation PoC assumes success: {node.name}() is a constant-return stub; model the real access checks (incl. internal callees like grantRole) and show unprivileged caller passing them"],""
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and node.value.value is True:
            for t in node.targets:
                if isinstance(t,ast.Name) and re.search(r"(attacker|unauthorized|unprivileged).*(is_|has_|authorized|admin|role|borrower|owner)|(is_|has_)(authorized|admin|role)",t.id,re.I):
                    return False,[f"simulation PoC assumes success: {t.id} = True literal; derive it by modelling the real access check"],""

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

    # Fix16: the Accountant math gate reads ONLY SIM_VALUE typed
    # lines; a free-text "gain X wei" print passes nothing there.
    # Require the exact shape here so a sim that would die at the
    # math gate is caught (and repair-retried) at analysis instead:
    # print('SIM_VALUE ' + json.dumps({'kind': 'wei', 'value':
    # int(<computed>), ...})) referencing a computed variable.
    has_sim_value_print = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                and node.func.id == "print":
            try:
                segment = ast.get_source_segment(poc, node) or ""
            except Exception:
                segment = ""
            if "SIM_VALUE" in segment and "json.dumps" in segment and any(
                name in computed_names for name in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", segment)
            ):
                has_sim_value_print = True
                break
    if not has_sim_value_print:
        return False, [
            "simulation PoC emits no SIM_VALUE typed line with a "
            "computed value (required format: print('SIM_VALUE ' + "
            "json.dumps({'kind': 'wei', 'value': int(gain), "
            "'computed_from': '...', 'role': 'attacker_gain'})); "
            "free-text wei amounts fail the math gate)"
        ], ""

    # Fix19: math gate requires role-tagged gain AND loss; catch a
    # single-line sim here so repair retry can fix it.
    if "attacker_gain" not in poc or not ("vault_loss" in poc or "victim_loss" in poc):
        return False, [
            "simulation PoC must emit BOTH SIM_VALUE roles "
            "'attacker_gain' and 'vault_loss' (equal, >0, computed); "
            "a single typed value fails the Accountant math gate"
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


# ---------------------------------------------------------------------------
# Fix22 (Dec 19 2026, Blade fix packet): simulation-vs-contract fidelity.
#
# Both findings staged Dec 19 were false positives the old gates could
# not see: Origin cited mint() lines inside the Mintable INTERFACE
# (a declaration with no code) and the PoC "proved" its own unguarded
# Python copy unguarded; Lista's quoteDeposit "profit" subtracted
# token amounts from share counts (mixed units). The gates checked
# the PoC ran deterministically 3x and printed a value — nothing
# checked the Python matched the real contract. This gate does:
#   1. cited function must have a real body — interface/declaration
#      citations deny;
#   2. access checks on the real function (only* modifiers,
#      require(msg.sender...), role checks) must not be omitted
#      from the Python copy;
#   3. attacker gain must not mix units (shares vs tokens/assets).
# A fidelity failure rejects the simulation (repair-retry gets the
# named reason; an unrepaired sim stores no PoC and the attempt
# denies — never PENDING_FLEET1_REVIEW).
# ---------------------------------------------------------------------------

_UNIT_SHARE_PARTS = {"share", "shares"}
_UNIT_TOKEN_PARTS = {"token", "tokens", "asset", "assets", "wei",
                     "deposit", "deposited", "principal"}


def _name_unit(name: str) -> str:
    parts = set(re.split(r"[^a-z]+", str(name or "").lower())) - {""}
    if parts & _UNIT_SHARE_PARTS:
        return "shares"
    if parts & _UNIT_TOKEN_PARTS:
        return "tokens"
    return ""


def _unit_mix_in_sim(poc: str) -> str:
    """Reason string if the sim adds/subtracts/compares shares with
    tokens/assets, else ''. Units propagate through simple aliases."""
    try:
        tree = ast.parse(poc)
    except SyntaxError:
        return ""
    units = {}

    def expr_units(node):
        found = set()
        for sub in ast.walk(node):
            if isinstance(sub, ast.Name):
                unit = units.get(sub.id) or _name_unit(sub.id)
                if unit:
                    found.add(unit)
        return found

    for node in ast.walk(tree):
        if isinstance(node, ast.BinOp) and isinstance(
                node.op, (ast.Add, ast.Sub)):
            mixed = expr_units(node.left) | expr_units(node.right)
            if len(mixed) > 1:
                return ("simulation mixes units: adds/subtracts share "
                        "amounts and token/asset amounts as if they "
                        "were the same unit (share-vs-token unit "
                        "mismatch creates a false gain)")
        elif isinstance(node, ast.Compare):
            sides = [node.left] + list(node.comparators)
            mixed = set()
            for side in sides:
                mixed |= expr_units(side)
            if len(mixed) > 1:
                return ("simulation mixes units: compares share "
                        "amounts against token/asset amounts without "
                        "conversion (share-vs-token unit mismatch)")
        elif isinstance(node, ast.Assign):
            found = expr_units(node.value)
            if len(found) == 1:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        units[target.id] = next(iter(found))
    return ""


def _interface_ranges(content: str) -> list:
    """(start_line, end_line, name) for interface blocks."""
    cleaned = _clean_for_braces(content)
    ranges = []
    for m in re.finditer(r"\binterface\s+([A-Za-z_][A-Za-z0-9_]*)[^{;]*\{",
                         cleaned):
        end = _brace_body_end_line(content, cleaned, m.end() - 1)
        if end:
            ranges.append((_line_of(content, m.start()), end, m.group(1)))
    return ranges


def _access_checks_in(real_text: str) -> list:
    """Access-control checks present in the real function text."""
    checks = []
    for m in re.finditer(r"\bonly[A-Z][A-Za-z0-9_]*\b", real_text):
        if m.group(0) not in checks:
            checks.append(m.group(0))
    for pattern, label in (
            (r"require\s*\([^;]*msg\.sender", "require(msg.sender...)"),
            (r"if\s*\([^)]*msg\.sender[^)]*\)\s*(?:\{[^}]*\})?\s*revert",
             "msg.sender revert check"),
            (r"\b_checkRole\s*\(", "_checkRole(...)"),
            (r"\bhasRole\s*\(", "hasRole(...)"),
            (r"\bonlyRole\b", "onlyRole"),
            (r"require\s*\([^;]*(?:owner|admin|governance)\b",
             "require(owner/admin...)")):
        if re.search(pattern, real_text) and label not in checks:
            checks.append(label)
    return checks


def _simulation_fidelity_gate(content: str, target_file: str,
                              function_name: str, poc: str,
                              cited_start: int = 0,
                              cited_end: int = 0) -> tuple:
    """(ok, notes): does the Python sim match the real contract?

    Denies interface/declaration citations, omitted access checks,
    and share-vs-token unit mixing (fix22, Dec 19 false positives).
    """
    notes: List[str] = []
    bodies = [f for f in _discover_functions(target_file, content)
              if f.get("name") == function_name]
    # 1. Interface / declaration-only citation.
    for start, end, iface in _interface_ranges(content):
        cited = cited_start or 0
        if cited and start <= cited <= end and not any(
                start <= b["line_start"] <= end for b in bodies):
            notes.append(
                f"simulation fidelity: cited lines {cited_start}-"
                f"{cited_end} for {function_name}() are inside the "
                f"{iface} interface declaration, which contains no "
                "code and no access control to bypass — a Python "
                "copy proving itself unguarded is circular, not proof")
            return False, notes
    if not bodies:
        decl = re.search(
            r"\bfunction\s+" + re.escape(function_name) +
            r"\s*\([^;{]*\)[^;{]*;", _clean_for_braces(content))
        if decl:
            notes.append(
                f"simulation fidelity: {function_name}() in "
                f"{target_file} is an interface/declaration with no "
                "function body (ends in ';', no code) — there is no "
                "implementation to reimplement or bypass")
        else:
            notes.append(
                f"simulation fidelity: {function_name}() has no "
                f"function body in {target_file} (declaration only) "
                "— a self-written Python copy is not proof")
        return False, notes
    # 2. Access checks omitted from the Python copy.
    lines = content.splitlines()
    real_text = "\n".join(
        lines[max(0, bodies[0]["line_start"] - 1):bodies[0]["line_end"]])
    checks = _access_checks_in(real_text)
    if checks:
        sim_low = str(poc or "").lower()
        guard_evidence = re.search(
            r"msg\.sender|\bsender\b|\bcaller\b|\bonly[A-Z]\w*|"
            r"\bowner\b|check_?role|has_?role|unauthorized",
            sim_low)
        if not guard_evidence:
            notes.append(
                "simulation fidelity: real "
                f"{function_name}() has access check(s) "
                + ", ".join(checks)
                + " that the Python copy omits entirely (no "
                "sender/caller/owner/role guard) — the sim proves "
                "an unguarded copy, not the real function")
            return False, notes
    # 3. Unit mixing.
    mix = _unit_mix_in_sim(poc or "")
    if mix:
        notes.append("simulation fidelity: " + mix)
        return False, notes
    return True, notes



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
        "simulation_poc_rejected": "",
        "simulation_poc_notes": [],
        # Fix23: fidelity gate result is structured on EVERY
        # analysis (passed True/False, or None = gate never ran,
        # with the reason) — before, a pass was silence and a fail
        # was only a note string Fleet 1 could not read as a field.
        "simulation_fidelity": {
            "passed": None, "status": "not_run",
            "notes": ["fidelity gate did not run: " + reason],
        },
        "poc_author_agent_id": None,
        "poc_author": "",
        "confidence": 0.0,
        "confidence_basis": {
            "score": 0.0, "why": reason,
            "evidence_seen": [], "excerpts_checked": [],
            "model_basis": "",
        },
        "validation_notes": [reason] + (notes or []),
        "llm_error": "",
        "llm_raw_snippet": "",
        "llm_provider": "",
        "llm_model": "",
        "llm_attempts": [],
        "excerpt_files": [],
        "excerpt_functions": [],
        "excerpt_bytes": 0,
        "excerpt_ranked_files": [],
        "excerpt_candidate": None,
        "excerpt_attempt": 1,
        # Doability verdict/candidate recorded on every analysis
        # payload (diagnosis rec 5) so pass rate and excerpt
        # steering are measurable from the ledger.
        "preflight": None,
        "doability": None,
        "internal_call_trace": "",
        "internal_call_trace_required": [],
        "internal_call_trace_ok": None,
    }


def _normalize_target_file(raw, by_path):
    """Map the model's target_file to a fetched path (Fix16).

    Models return ./contracts/Vault.sol, contracts\\Vault.sol,
    /contracts/Vault.sol, or a bare Vault.sol. Exact-string match
    false-rejected all of those. Normalize separators/prefix, then
    accept a unique suffix or unique basename match — ambiguous
    (two Vault.sol) still fails closed, never a guess.
    """
    text = str(raw or "").strip().replace("\\", "/")
    text = re.sub(r"^\./", "", text).lstrip("/")
    if text in by_path:
        return text
    lowered = {path.lower(): path for path in by_path}
    if text.lower() in lowered:
        return lowered[text.lower()]
    suffix = [path for path in by_path
              if path.lower().endswith("/" + text.lower())]
    if len(suffix) == 1:
        return suffix[0]
    base = text.rsplit("/", 1)[-1].lower()
    by_base = [path for path in by_path
               if path.rsplit("/", 1)[-1].lower() == base]
    if len(by_base) == 1:
        return by_base[0]
    return ""


def _normalize_function_name(raw):
    """'withdraw(uint256)' / 'Vault.withdraw' -> 'withdraw'."""
    text = str(raw or "").strip()
    text = text.split("(")[0].strip()
    if "." in text:
        text = text.rsplit(".", 1)[-1]
    return text if IDENT_RE.match(text) else ""


def _normalize_confidence(raw):
    try:
        value = float(str(raw).strip().rstrip("%"))
    except (TypeError, ValueError):
        return 0.0
    if 1 < value <= 100:  # model answered 90 meaning 90%
        value /= 100.0
    return max(0.0, min(1.0, value))


def _confidence_basis(confidence, parsed, selection, why):
    """Blade Dec 25: confidence never arrives bare. Show evidence
    seen, excerpts checked, and why the score is what it is."""
    parsed = parsed or {}
    selection = selection or {}
    return {
        "score": confidence,
        "why": why,
        "evidence_seen": [
            str(parsed.get("hypothesis") or "")[:500],
            str(parsed.get("target_file") or ""),
            str(parsed.get("target_function") or ""),
        ],
        "excerpts_checked": list(selection.get("files") or []),
        "excerpt_functions_checked": list(selection.get("functions") or [])[:50],
        "excerpt_bytes": selection.get("bytes") or 0,
        "model_basis": str(parsed.get("confidence_basis") or "")[:1000],
    }


async def _analyze_source_once(
    target: dict,
    bounty: dict,
    query_llm: Optional[Callable] = None,
    prior_attempts=None,
    attempt_count: int = 1,
    repair_of: str = "",
    meta_out: Optional[list] = None,
    selection: Optional[dict] = None,
    specialist=None,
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
                           repair_of=repair_of, selection=selection,
                           specialist=specialist)

    # Fix23 provider label: snapshot LAST_USAGE identity BEFORE the
    # call. Only a record written by THIS call may label it — a
    # stale record from a previous attempt (e.g. nvidia) must never
    # label a call Groq (or nobody) actually served.
    try:
        from core import llm_client as _llm_client_pre
        _usage_before = getattr(_llm_client_pre, "LAST_USAGE", None)
    except Exception:
        _usage_before = None

    def _usage_meta(outcome, error=None):
        # Fix18: capture LAST_USAGE attempts/chain_config on EVERY
        # path. Before, the exception branch dropped them, so rows
        # where the whole chain failed recorded attempts=[] and
        # chain_config={} — exactly the rows needing diagnosis.
        provider = model = ""
        usage_attempts = []
        chain_config = {}
        try:
            from core import llm_client as _llm_client
            usage = getattr(_llm_client, "LAST_USAGE", None) or {}
            if usage is _usage_before:
                usage = {}
            if isinstance(usage, dict):
                provider = str(usage.get("provider") or "")
                model = str(usage.get("model") or "")
                usage_attempts = [
                    {k: a.get(k) for k in (
                        "provider", "model", "status", "error", "cap",
                        "skipped", "empty_content", "max_tokens",
                        "content_from_reasoning", "error_type",
                        "elapsed_ms", "timeout", "reasoning_effort",
                        "empty_retry_reasoning_effort")
                     if a.get(k) is not None}
                    for a in (usage.get("attempts") or [])
                    if isinstance(a, dict)]
                chain_config = usage.get("chain_config") or {}
        except Exception:
            pass
        meta = {
            "provider": provider, "model": model,
            "provider_attempts": usage_attempts,
            "chain_config": chain_config,
            "repair_of": repair_of,
            "outcome": outcome,
        }
        if error is not None:
            meta["error"] = error
        return meta

    try:
        raw = await query_llm(
            prompt,
            system_prompt=SYSTEM_PROMPT,
            temperature=ANALYSIS_TEMPERATURE,
            max_tokens=ANALYSIS_MAX_TOKENS,
            # Fix18: quality tier (Groq fallback = gpt-oss-120b,
            # not the 20b fast tier; NIM maps both tiers to GLM).
            model=GROQ_MODEL_QUALITY,
        )
    except Exception as e:  # LLM unavailable / transport error: fail closed.
        if meta_out is not None:
            meta_out.append(_usage_meta("exception", error=str(e)[:200]))
        result = _not_grounded("LLM call failed")
        result["llm_error"] = str(e)[:200]
        return result
    if meta_out is not None:
        meta_out.append(_usage_meta(
            "none" if raw is None else
            "empty" if not (isinstance(raw, str) and raw.strip())
            else "response"))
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
    confidence = _normalize_confidence(parsed.get("confidence", 0))
    if confidence < 0.5:
        # Record the model's actual confidence/hypothesis on the
        # denial instead of flattening it to 0.0 with no trace
        # (run #388's confidence-0.0 denials carried no signal).
        result = _not_grounded(
            f"LLM confidence too low ({confidence}) — no actionable finding"
        )
        result["confidence"] = confidence
        result["confidence_basis"] = _confidence_basis(
            confidence, parsed, selection,
            "model reported confidence below 0.5 gate; no actionable "
            "finding grounded in the excerpts checked")
        result["internal_call_trace"] = parsed.get(
            "internal_call_trace") or ""
        result["target_file"] = str(parsed.get("target_file") or "").strip()
        result["target_function"] = _normalize_function_name(
            parsed.get("target_function"))
        result["hypothesis"] = str(parsed.get("hypothesis") or "").strip()[:2000]
        result["impact"] = str(parsed.get("impact") or "").strip()[:2000]
        vuln_class = re.sub(r"[\s-]+", "_", str(parsed.get("vulnerability_class") or "other").strip().lower())
        result["vulnerability_class"] = (
            vuln_class if vuln_class in VULNERABILITY_CLASSES else "other"
        )
        return result
    result["confidence"] = confidence
    result["confidence_basis"] = _confidence_basis(
        confidence, parsed, selection,
        "model claimed a bug at/above 0.5 gate; grounding checks "
        "below verify target file/function against fetched source")

    # --- vulnerability class (descriptive only) ---
    vuln_class = re.sub(r"[\s-]+", "_", str(parsed.get("vulnerability_class") or "other").strip().lower())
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
    target_file = _normalize_target_file(parsed.get("target_file"), by_path)
    if not target_file:
        return _not_grounded(
            f"target file not in fetched source: "
            f"{str(parsed.get('target_file') or '')!r}"
        )
    result["target_file"] = target_file
    content = by_path[target_file]
    n_lines = max(1, len(content.splitlines()))

    # --- target function must occur in that file; repair its lines ---
    function_name = _normalize_function_name(parsed.get("target_function"))
    if not function_name:
        return _not_grounded(
            f"invalid target function name: "
            f"{str(parsed.get('target_function') or '')!r}")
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

    # Fix33: deterministic internal-call trace gate (AAVE regression).
    trace = parsed.get("internal_call_trace") or ""
    trace_ok, trace_required, trace_notes = _internal_call_trace_check(
        content, function_name, trace)
    result["internal_call_trace"] = trace
    result["internal_call_trace_required"] = trace_required
    result["internal_call_trace_ok"] = trace_ok
    notes.extend(trace_notes)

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
    if not trace_ok:
        notes.append(
            "simulation PoC not stored: internal_call_trace gate "
            "failed, so no PoC can be stored or pass")
    ok, sim_notes, cleaned = _validate_simulation_poc(
        parsed.get("simulation_poc") or "", function_name
    )
    notes.extend(sim_notes)
    if ok:
        # Fix22 fidelity gate: sim must match the real contract
        # (no interface citations, no omitted access checks, no
        # share-vs-token unit mixing) or it stores no PoC.
        fid_ok, fid_notes = _simulation_fidelity_gate(
            content, target_file, function_name, cleaned,
            cited_start=result.get("line_start") or 0,
            cited_end=result.get("line_end") or 0)
        result["simulation_fidelity"] = {
            "passed": bool(fid_ok),
            "status": "passed" if fid_ok else "failed",
            "notes": list(fid_notes),
            "target_file": target_file,
            "target_function": function_name,
        }
        if fid_ok and trace_ok:
            result["simulation_poc"] = cleaned
            sim_ok = True
        elif fid_ok and not trace_ok:
            result["simulation_poc_rejected"] = cleaned[:4096]
            result["simulation_poc_notes"] = list(trace_notes)
        else:
            notes.extend(fid_notes)
            result["simulation_poc_rejected"] = cleaned[:4096]
            result["simulation_poc_notes"] = list(fid_notes)
    else:
        result["simulation_fidelity"] = {
            "passed": None, "status": "not_run",
            "notes": ["fidelity gate did not run: simulation failed "
                      "static vetting first"],
            "target_file": target_file,
            "target_function": function_name,
        }
        # Fix16: keep the failed sim (bounded) instead of discarding
        # it — the repair retry and the ledger both need to see
        # what was actually produced and why it failed.
        result["simulation_poc_rejected"] = str(
            parsed.get("simulation_poc") or "")[:4096]
        result["simulation_poc_notes"] = list(sim_notes)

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
    specialist=None,
) -> dict:
    """One analysis, plus ONE repair retry on empty/unparseable.

    Empty and unparseable responses were 10 of 19 fetched-source
    failures in the Dec 17 batch; a single strict-JSON repair retry
    is cheap yield. Cap exhaustion (raw None) and exceptions never
    retry. Provider/model per call are recorded into the result so
    non-PASS payloads show which brain actually answered.
    """
    meta: list = []
    # One selection per attempt, shared by the prompt (and its
    # repair retry) and the recorded payload fields below.
    try:
        selection = _select_excerpts(
            target, bounty, prior_attempts=prior_attempts,
            attempt_count=attempt_count)
    except Exception:
        selection = None
    result = await _analyze_source_once(
        target, bounty, query_llm=query_llm,
        prior_attempts=prior_attempts, attempt_count=attempt_count,
        meta_out=meta, selection=selection,
        specialist=specialist)
    notes_text = " ".join(result.get("validation_notes") or [])
    repair_of = ""
    if result.get("llm_error") == "empty response":
        repair_of = "your previous response was empty"
    elif "not parseable JSON" in notes_text:
        repair_of = "your previous response was not parseable JSON"
    if repair_of:
        retry = await _analyze_source_once(
            target, bounty, query_llm=query_llm,
            prior_attempts=prior_attempts, attempt_count=attempt_count,
            repair_of=repair_of, meta_out=meta, selection=selection,
        specialist=specialist)
        retry_notes = list(retry.get("validation_notes") or [])
        retry_notes.append(
            f"repair retry after {repair_of} first response: "
            + ("grounded" if retry.get("grounded") else "still ungrounded"))
        retry["validation_notes"] = retry_notes
        result = retry
    # Fix16 sim-repair: grounded hypothesis, invalid/missing sim.
    # All 4 grounded rows in the Dec 18 diagnosis died exactly here
    # with no retry and the failed sim discarded. One retry feeding
    # back the exact vetting notes + the rejected script; keep the
    # grounded original if the retry does worse. Never on cap.
    if (result.get("grounded") and not result.get("simulation_poc")
            and not result.get("llm_error")):
        sim_notes = result.get("simulation_poc_notes") or [
            n for n in (result.get("validation_notes") or [])
            if "simulation" in str(n).lower()]
        rejected = result.get("simulation_poc_rejected") or ""
        repair_text = (
            "your previous response grounded a real bug in "
            f"{result.get('target_file')}:{result.get('target_function')} "
            f"(confidence {result.get('confidence')}) but its "
            "simulation_poc failed vetting: "
            + ("; ".join(str(n) for n in sim_notes) or "missing/invalid")
            + ". Keep the SAME target_file, target_function and "
            "hypothesis; rewrite ONLY simulation_poc so it passes: "
            "define/call the target function, assert on a computed "
            "value, and emit print('SIM_VALUE ' + json.dumps("
            "{'kind': 'wei', 'value': int(gain), 'computed_from': "
            "'...', 'role': 'attacker_gain'}) AND a second SIM_VALUE "
            "with role 'vault_loss', equal computed value > 0)."
            + (f" Rejected script was:\n{rejected[:2000]}"
               if rejected else " No script was provided."))
        # Fix23: remember who served the KEPT original. If the
        # repair retry fails and the original is kept, the label
        # must stay the original's provider — not the retry's
        # (that mislabelled Groq-served analyses as nvidia).
        _kept_provider = _kept_model = ""
        for _entry in reversed(meta):
            if _entry.get("provider") or _entry.get("model"):
                _kept_provider = _entry.get("provider", "")
                _kept_model = _entry.get("model", "")
                break
        retry = await _analyze_source_once(
            target, bounty, query_llm=query_llm,
            prior_attempts=prior_attempts, attempt_count=attempt_count,
            repair_of=repair_text, meta_out=meta, selection=selection,
        specialist=specialist)
        if retry.get("grounded") and retry.get("simulation_poc"):
            retry_notes = list(retry.get("validation_notes") or [])
            retry_notes.append(
                "sim-repair retry succeeded after vetting failure: "
                + ("; ".join(str(n) for n in sim_notes) or "invalid sim"))
            retry["validation_notes"] = retry_notes
            result = retry
        else:
            notes2 = list(result.get("validation_notes") or [])
            notes2.append(
                "sim-repair retry did not produce a valid simulation "
                "PoC; grounded original kept")
            result["validation_notes"] = notes2
            result["_kept_llm_provider"] = _kept_provider
            result["_kept_llm_model"] = _kept_model
    if selection is not None:
        result["excerpt_files"] = selection.get("files") or []
        result["excerpt_functions"] = selection.get("functions") or []
        result["excerpt_bytes"] = selection.get("bytes") or 0
        result["excerpt_ranked_files"] = \
            selection.get("ranked_files") or []
        result["excerpt_candidate"] = selection.get("excerpt_candidate")
        # Doability verdict + candidate on the payload (rec 5),
        # whether the runner supplied it or analysis computed it.
        result["preflight"] = selection.get("preflight")
        result["doability"] = selection.get("preflight")
    _prof = specialist_profile(specialist)
    result["poc_author_agent_id"] = _prof.get("agent_id") if _prof else None
    result["poc_author"] = _prof.get("name") if _prof else ""
    result["specialist_domain"] = _prof.get("domain") if _prof else ""
    result["excerpt_attempt"] = int(attempt_count or 1)
    result["llm_attempts"] = meta
    result["llm_provider_attempts"] = [
        attempt for entry in meta
        for attempt in (entry.get("provider_attempts") or [])]
    result["llm_chain_config"] = next(
        (entry.get("chain_config") for entry in reversed(meta)
         if entry.get("chain_config")), {})
    for entry in reversed(meta):
        if entry.get("provider") or entry.get("model"):
            result["llm_provider"] = entry.get("provider", "")
            result["llm_model"] = entry.get("model", "")
            break
    # Kept-original override (Fix23, see sim-repair above): the
    # provider attempts list still shows every call honestly; the
    # headline label names who served the analysis being stored.
    if "_kept_llm_provider" in result:
        result["llm_provider"] = result.pop("_kept_llm_provider")
        result["llm_model"] = result.pop("_kept_llm_model", "")
    return result


async def analyze_source(
    target: dict,
    bounty: dict,
    query_llm: Optional[Callable] = None,
    prior_attempts=None,
    attempt_count: int = 1,
    specialist=None,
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
    outcome reasons and PoC hashes — included in the prompt with an
    instruction to try a different function/class/angle (fix #12 §4:
    5 fresh attempts, never identical re-runs).
    """
    try:
        result = await _analyze_source_impl(
            target, bounty, query_llm=query_llm,
            prior_attempts=prior_attempts, attempt_count=attempt_count,
            specialist=specialist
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
        ("confidence_basis", {"score": 0.0, "why": "not recorded",
                              "evidence_seen": [],
                              "excerpts_checked": [],
                              "model_basis": ""}),
        ("llm_error", ""),
        ("validation_notes", []),
        ("simulation_poc", ""),
        ("llm_raw_snippet", ""),
        ("llm_provider", ""),
        ("llm_model", ""),
        ("llm_attempts", []),
        ("llm_provider_attempts", []),
        ("llm_chain_config", {}),
        ("simulation_poc_rejected", ""),
        ("simulation_poc_notes", []),
        ("simulation_fidelity", {
            "passed": None, "status": "not_run",
            "notes": ["fidelity gate did not run"]}),
        ("poc_author_agent_id", None),
        ("poc_author", ""),
        ("excerpt_files", []),
        ("excerpt_functions", []),
        ("excerpt_bytes", 0),
        ("excerpt_ranked_files", []),
        ("excerpt_candidate", None),
        ("excerpt_attempt", 1),
        ("preflight", None),
        ("doability", None),
        ("internal_call_trace", ""),
        ("internal_call_trace_required", []),
        ("internal_call_trace_ok", None),
    ):
        result.setdefault(key, default)
    return result
