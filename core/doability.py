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


# ---------------------------------------------------------------------------
# Fix26 (Blade Dec 20): route by FETCHED code, with specialist fallback.
#
# match_specialist() reads listing text only, so one word ("solana",
# "bridge") anywhere in a long scope list picked the specialist even
# when the fetched repo was something else (Solidity repo -> Solana
# Ghost; oracle contracts -> Bridge). The specialist then said "not
# doable" and the bounty was dropped with no second opinion.
#
# Now: the fetched source decides the language family (Rust/Anchor ->
# Agent 6, Solidity/Vyper -> EVM agents 3/4/5/7), the listing match is
# kept only when it fits that family, and when the routed specialist
# finds no surface in its domain the next fitting specialist gets the
# same source, ending with Agent 7 (general EVM, accepts any external
# state-changing function). Still deterministic, no LLM, no network.
# ---------------------------------------------------------------------------

_EVM_IDS = (3, 4, 5, 7)


def source_language_family(target):
    """'evm' | 'solana' | 'mixed' | 'none' from the fetched files."""
    files = _source_files(target)
    sol = sum(1 for p, _c in files if p.lower().endswith((".sol", ".vy")))
    rust = 0
    for p, c in files:
        if p.lower().endswith(".rs"):
            rust += 1
    anchor = any(("anchor_lang" in c or "solana_program" in c
                  or "declare_id!" in c)
                 for p, c in files if p.lower().endswith(".rs"))
    if sol and (rust and anchor):
        return "mixed"
    if sol:
        return "evm"
    if rust:
        return "solana"
    return "none"


def _keyword_order(bounty, target):
    """EVM specialists ordered by keyword hits in fetched function
    names + listing text; Agent 7 always last (general fallback)."""
    text = _text_of(bounty)
    names = " ".join(m.group(1).lower()
                     for _p, c in _source_files(target)
                     for m in _FUNC_RE.finditer(c or ""))
    scored = []
    for aid in (3, 4, 5):
        kws = SPECIALIST_CAPABILITIES[aid]["keywords"]
        hits = sum(1 for k in kws if k in names) * 2 + sum(
            1 for k in kws if k in text)
        scored.append((hits, aid))
    scored.sort(key=lambda t: (-t[0], t[1]))
    return [aid for hits, aid in scored if hits > 0] + [7]


def route_by_source(bounty, target, match=None):
    """Listing match corrected by the fetched code's language family.

    Returns (match, route_note). The listing match is kept when it
    fits the fetched language; otherwise it is replaced and the note
    says why, so the payload shows the reroute."""
    match = dict(match or match_specialist(bounty))
    family = source_language_family(target)
    aid = match.get("agent_id")
    if family == "evm" and (aid == 6 or aid is None):
        new = _keyword_order(bounty, target)[0]
        cap = SPECIALIST_CAPABILITIES[new]
        note = (f"rerouted by fetched source: Solidity/Vyper files "
                f"fetched, listing match was "
                f"{'Agent 6 Solana Ghost' if aid == 6 else 'none'} "
                f"-> Agent {new} {cap['label']}")
        return ({"agent_id": new, "specialist": cap["name"],
                 "matched_on": "fetched source language",
                 "reason": note}, note)
    if family == "solana" and aid in _EVM_IDS:
        cap = SPECIALIST_CAPABILITIES[6]
        note = (f"rerouted by fetched source: Rust/Anchor files "
                f"fetched, listing match was Agent {aid} -> "
                f"Agent 6 Solana Ghost")
        return ({"agent_id": 6, "specialist": cap["name"],
                 "matched_on": "fetched source language",
                 "reason": note}, note)
    return match, ""


def preflight_with_fallback(bounty, target, match=None):
    """Pre-flight with source-language routing and fallback.

    1. Correct the listing match by fetched source language.
    2. Pre-flight the routed specialist.
    3. If it found no surface in its domain (or the wrong language),
       try the next fitting specialist on the same fetched source,
       ending with Agent 7 for EVM code.
    The returned verdict records every specialist tried."""
    routed, note = route_by_source(bounty, target, match)
    tried = []
    first = preflight_doability(bounty, target, routed)
    tried.append({"agent_id": first.get("agent_id"),
                  "doable": bool(first.get("doable")),
                  "reason": first.get("reason", "")})
    if first.get("doable") or routed.get("agent_id") is None:
        first["route_note"] = note
        first["specialists_tried"] = tried
        return first
    family = source_language_family(target)
    order = []
    if family in ("evm", "mixed"):
        order = [a for a in _keyword_order(bounty, target)
                 if a != routed.get("agent_id")]
    if family in ("solana", "mixed") and routed.get("agent_id") != 6:
        order.append(6)
    for aid in order:
        cap = SPECIALIST_CAPABILITIES[aid]
        alt = {"agent_id": aid, "specialist": cap["name"],
               "matched_on": "fallback after pre-flight",
               "reason": f"fallback -> Agent {aid} {cap['label']}"}
        res = preflight_doability(bounty, target, alt)
        tried.append({"agent_id": aid, "doable": bool(res.get("doable")),
                      "reason": res.get("reason", "")})
        if res.get("doable"):
            res["reason"] = (f"{res['reason']} (fallback after Agent "
                             f"{routed.get('agent_id')}: "
                             f"{first.get('reason', '')})")
            res["route_note"] = note
            res["specialists_tried"] = tried
            return res
    first["route_note"] = note
    first["specialists_tried"] = tried
    if len(tried) > 1:
        first["reason"] = (f"{first.get('reason', '')}; also tried "
                           + ", ".join(f"Agent {t['agent_id']}"
                                       for t in tried[1:])
                           + " - none found a surface")
    return first
