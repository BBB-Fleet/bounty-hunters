"""Scanner capability-matching + specialist pre-flight doability.

Blade (Dec 17, 2026): the specialists (agents 3-7) write the PoCs.
The Scanner must find bounties they can actually do: it reads what
the program is looking for (scope / type / language), tells the
matched specialist, and the specialist checks the fetched source and
DECIDES doable-or-not BEFORE any PoC work. Doable -> write the proper
PoC (the expensive LLM analysis). Not doable -> next bounty, without
burning a try or the LLM cap.

This module is that decision layer, and it is deliberately cheap and
deterministic: no LLM call, no network. Cap is only spent after a
doable=yes verdict names a specific target file/function surface in
the fetched source. A rejection is honest and specific (no capability
match / no candidate surface / only interfaces+tests), never a
template and never a fabricated finding.
"""
import re

# Specialist roster (agents 3-7) and what each can actually do.
# keywords match against program scope/title/type text (scanner side)
# and against function names / source text (pre-flight side).
SPECIALIST_CAPABILITIES = {
    3: {"name": "bridge", "label": "Bridge",
        "languages": ("solidity", "vyper"),
        "keywords": ("bridge", "cross-chain", "cross chain", "relay",
                     "message", "lock", "unlock", "mint", "burn",
                     "deposit", "withdraw", "finalize", "prove")},
    4: {"name": "lender", "label": "Lender",
        "languages": ("solidity", "vyper"),
        "keywords": ("lending", "lend", "borrow", "oracle", "liquidat",
                     "collateral", "interest", "vault", "flash",
                     "price", "repay", "supply", "redeem", "deposit", "withdraw")},
    5: {"name": "gas_requester", "label": "Gas Payer",
        "languages": ("solidity", "vyper"),
        "keywords": ("gas", "dos", "loop", "batch", "multicall",
                     "queue", "process", "execute", "claim")},
    6: {"name": "solana_ghost", "label": "Solana Ghost",
        "languages": ("rust", "anchor"),
        "keywords": ("solana", "anchor", "rust", "program", "instruction",
                     "account", "lamport", "spl")},
    7: {"name": "minter", "label": "Minter",
        "languages": ("solidity", "vyper"),
        "keywords": ("mint", "token", "permit", "router", "allowance",
                     "swap", "transfer", "approve", "stake", "reward",
                     "nft", "erc20", "erc721", "erc1155")},
}

# Program types no specialist covers. Scanner must not assign these.
_UNCOVERED_MARKERS = (
    "website", "web app", "mobile", "android", "ios", "api only",
    "hardware", "social engineering", "phishing", "dns", "email",
)
_EVM_MARKERS = ("solidity", "vyper", "evm", "smart contract",
                "smart_contract", "ethereum", "erc20", "erc721")
_SOLANA_MARKERS = ("solana", "anchor", "spl-token", "spl token")


def _text_of(bounty):
    parts = [str(bounty.get(k) or "") for k in
             ("bounty_title", "title", "vulnerability_type",
              "bounty_type", "program_name")]
    for key in ("scope", "asset_names"):
        value = bounty.get(key) or []
        if isinstance(value, str):
            value = [value]
        parts.extend(str(v) for v in value)
    return " ".join(parts).lower()


def match_specialist(bounty):
    """Scanner-side capability match from what the program asks for.

    Returns dict {agent_id, specialist, matched_on, reason} or
    {agent_id: None, specialist: None, reason} when no specialist
    covers this bounty type — the Scanner then leaves it
    discovery-only instead of assigning undoable work.
    """
    text = _text_of(bounty)
    vuln = str(bounty.get("vulnerability_type") or "").lower()
    if vuln != "smart_contract_audit" and any(
            m in text for m in _UNCOVERED_MARKERS) and not any(
            m in text for m in _EVM_MARKERS):
        return {"agent_id": None, "specialist": None, "matched_on": "",
                "reason": "no specialist covers this bounty type "
                          "(website/mobile/api/hardware scope, no "
                          "smart-contract surface named)"}
    if any(m in text for m in _SOLANA_MARKERS):
        return {"agent_id": 6, "specialist": "solana_ghost",
                "matched_on": "solana/anchor scope",
                "reason": "Solana program scope -> Agent 6 Solana Ghost"}
    # Keyword specialists first (bridge/lender/gas before generic).
    for agent_id in (3, 4, 5, 7):
        cap = SPECIALIST_CAPABILITIES[agent_id]
        hits = [k for k in cap["keywords"] if k in text]
        # Generic words alone (mint/transfer in an asset name) are a
        # weak signal; require a distinctive hit for 3/4/5.
        distinctive = [h for h in hits if h not in
                       ("mint", "burn", "deposit", "withdraw", "lock",
                        "unlock", "message", "price", "claim", "process",
                        "execute", "transfer", "approve")]
        if agent_id in (3, 4, 5) and distinctive:
            return {"agent_id": agent_id, "specialist": cap["name"],
                    "matched_on": ", ".join(distinctive[:3]),
                    "reason": (f"scope/type matches Agent {agent_id} "
                               f"{cap['label']} ({', '.join(distinctive[:3])})")}
    if vuln == "smart_contract_audit" or any(m in text for m in _EVM_MARKERS):
        return {"agent_id": 7, "specialist": "minter",
                "matched_on": "smart-contract scope",
                "reason": "EVM smart-contract scope -> Agent 7 Minter "
                          "(general EVM specialist)"}
    if any(m in text for m in _UNCOVERED_MARKERS):
        return {"agent_id": None, "specialist": None, "matched_on": "",
                "reason": "no specialist covers this bounty type "
                          "(website/mobile/api/hardware scope, no "
                          "smart-contract surface named)"}
    # Unknown type with a repo: cannot tell from listing alone. The
    # specialist pre-flight on fetched source decides; assign the
    # general EVM specialist provisionally ONLY if scope names
    # contract-like assets, else leave unassigned for discovery.
    if re.search(r"\.(sol|vy|rs)\b|contract|vault|pool|token", text):
        return {"agent_id": 7, "specialist": "minter",
                "matched_on": "contract-like scope assets",
                "reason": "contract-like scope assets -> Agent 7 "
                          "Minter, pre-flight decides on source"}
    return {"agent_id": None, "specialist": None, "matched_on": "",
            "reason": "listing names no smart-contract scope a "
                      "specialist can do; discovery-only until scope "
                      "is published"}


_FUNC_RE = re.compile(
    r"function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)([^{;]*)", re.S)
_RUST_FN_RE = re.compile(
    r"(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>{}]*>)?\s*\(")
_SKIP_PATH = ("test", "mock", "interface", "/interfaces/", "script/",
              ".t.sol", "fixture")


def _source_files(target):
    out = []
    for f in (target or {}).get("source_files") or []:
        if isinstance(f, dict):
            out.append((str(f.get("path") or ""),
                        str(f.get("content") or f.get("source") or "")))
        else:
            out.append((str(f), ""))
    return out


def preflight_doability(bounty, target, match=None):
    """Specialist decision on fetched source, before any LLM spend.

    Doable only when a matched specialist finds a specific candidate
    surface: a named external/public (or Rust pub) function in a
    non-test, non-interface source file whose name/body touches the
    specialist's domain, or (general EVM) any external state-changing
    function. Otherwise reject with the specific reason; the runner
    moves to the next bounty without burning a try or cap.
    """
    match = match or match_specialist(bounty)
    files = _source_files(target)
    asset_class = str((target or {}).get("asset_class") or "").lower()
    if match.get("agent_id") is None:
        return {"doable": False, "agent_id": None, "specialist": None,
                "reason": match.get("reason") or "no specialist match",
                "target_file": "", "target_function": "",
                "candidates": []}
    agent_id = match["agent_id"]
    cap = SPECIALIST_CAPABILITIES[agent_id]
    sol_files = [(p, c) for p, c in files
                 if p.lower().endswith((".sol", ".vy"))]
    rust_files = [(p, c) for p, c in files if p.lower().endswith(".rs")]
    if agent_id == 6 and not rust_files:
        return {"doable": False, "agent_id": agent_id,
                "specialist": cap["name"],
                "reason": "Solana specialist assigned but fetched "
                          "source has no Rust/Anchor files",
                "target_file": "", "target_function": "",
                "candidates": []}
    if agent_id != 6 and not sol_files:
        return {"doable": False, "agent_id": agent_id,
                "specialist": cap["name"],
                "reason": (f"Agent {agent_id} {cap['label']} assigned but "
                           "fetched source has no Solidity/Vyper files"
                           + (f" (asset class {asset_class})"
                              if asset_class else "")),
                "target_file": "", "target_function": "",
                "candidates": []}
    pool = rust_files if agent_id == 6 else sol_files
    candidates = []
    for path, content in pool:
        low = path.lower()
        components = [c for c in re.split(r"[/\\]", low) if c]
        stem = components[-1].rsplit(".", 1)[0] if components else ""
        # Fix16: component match, not substring — "test" as a
        # substring skipped LatestVault.sol / Contest.sol.
        if (any(c in ("test", "tests", "mock", "mocks", "interface",
                      "interfaces", "script", "scripts", "fixture",
                      "fixtures") for c in components)
                or low.endswith(".t.sol")
                or stem.endswith(("test", "tests")) and len(stem) > 4
                or low.startswith("i")
                and "interface" in content[:2000].lower()):
            continue
        if agent_id == 6:
            for m in _RUST_FN_RE.finditer(content):
                name = m.group(1)
                if any(k in name.lower() for k in cap["keywords"]) \
                        or name not in ("main", "test"):
                    candidates.append((path, name))
        else:
            for m in _FUNC_RE.finditer(content):
                name, _params, attrs = m.group(1), m.group(2), m.group(3)
                attrs_low = attrs.lower()
                if "internal" in attrs_low or "private" in attrs_low:
                    continue
                if "view" in attrs_low or "pure" in attrs_low:
                    continue
                # external/public state-changing surface
                candidates.append((path, name))
    if not candidates:
        return {"doable": False, "agent_id": agent_id,
                "specialist": cap["name"],
                "reason": (f"Agent {agent_id} {cap['label']} checked the "
                           "fetched source: no external state-changing "
                           "function surface outside tests/interfaces "
                           "to write a PoC against"),
                "target_file": "", "target_function": "",
                "candidates": []}
    # Prefer a surface in the specialist's domain; general EVM (7)
    # accepts any external state-changing function.
    domain = [(p, n) for p, n in candidates
              if any(k.replace("-", "").replace(" ", "") in
                     n.lower().replace("_", "")
                     for k in cap["keywords"])]
    chosen = domain[0] if domain else (
        candidates[0] if agent_id in (6, 7) else None)
    if chosen is None:
        names = ", ".join(sorted({n for _p, n in candidates})[:6])
        return {"doable": False, "agent_id": agent_id,
                "specialist": cap["name"],
                "reason": (f"Agent {agent_id} {cap['label']} checked the "
                           f"fetched source: external functions exist "
                           f"({names}) but none in this specialist's "
                           "domain; not doable by this specialist"),
                "target_file": "", "target_function": "",
                "candidates": [f"{p}:{n}" for p, n in candidates[:10]]}
    return {"doable": True, "agent_id": agent_id,
            "specialist": cap["name"],
            "reason": (f"Agent {agent_id} {cap['label']} doable: "
                       f"{chosen[1]} in {chosen[0]} is a specific "
                       "external surface to audit/PoC"),
            "target_file": chosen[0], "target_function": chosen[1],
            "candidates": [f"{p}:{n}" for p, n in candidates[:10]]}
