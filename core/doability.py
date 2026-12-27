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
    2: {"name": "accountant", "label": "Accountant",
        "languages": ("solidity", "vyper"),
        "keywords": ("money", "math", "accounting", "fee", "fees",
                     "interest", "price", "oracle", "vault", "share",
                     "shares", "balance", "amount", "reward",
                     "liquidat", "collateral", "deposit", "withdraw")},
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

# Fix29 routing: whole-word/phrase matching everywhere, with
# EXPLICIT variants instead of substring/stem matching. A keyword
# only matches as a whole token (separators: anything that is not
# a letter/digit, so "anchor.toml" and "spl-token" match but
# "AnchorStateRegistry", "anchored", "approved" (prove),
# "blockchain" (lock) and "gasket" (gas) do not). Inflections and
# compounds that should match are listed here, never inferred by
# stemming: "bridging", "liquidations", "flashloan"/"flash loan".
_TERM_VARIANTS = {
    "bridge": ("bridge", "bridges", "bridging", "bridged"),
    "cross-chain": ("cross-chain", "cross chain", "cross-chains",
                    "cross chains", "crosschain"),
    "cross chain": ("cross-chain", "cross chain", "cross-chains",
                    "cross chains", "crosschain"),
    "relay": ("relay", "relays", "relaying", "relayed"),
    "message": ("message", "messages", "messaging"),
    "lock": ("lock", "locks", "locking", "locked"),
    "unlock": ("unlock", "unlocks", "unlocking", "unlocked"),
    "mint": ("mint", "mints", "minting", "minted"),
    "burn": ("burn", "burns", "burning", "burned", "burnt"),
    "deposit": ("deposit", "deposits", "depositing", "deposited"),
    "withdraw": ("withdraw", "withdraws", "withdrawing", "withdrew",
                 "withdrawn", "withdrawal", "withdrawals"),
    "finalize": ("finalize", "finalizes", "finalizing", "finalized",
                 "finalise", "finalises", "finalising", "finalised"),
    "prove": ("prove", "proves", "proving", "proved", "proven"),
    "lending": ("lending",),
    "lend": ("lend", "lends", "lending", "lent", "lender", "lenders"),
    "borrow": ("borrow", "borrows", "borrowing", "borrowed",
               "borrower", "borrowers"),
    "oracle": ("oracle", "oracles"),
    "liquidat": ("liquidate", "liquidates", "liquidating",
                 "liquidated", "liquidation", "liquidations",
                 "liquidator", "liquidators", "liquidatable"),
    "collateral": ("collateral", "collaterals", "collateralized",
                   "collateralised"),
    "interest": ("interest", "interests"),
    "vault": ("vault", "vaults"),
    "flash": ("flash", "flashloan", "flashloans", "flash loan",
              "flash loans", "flash-loan", "flash-loans"),
    "price": ("price", "prices", "pricing", "priced"),
    "repay": ("repay", "repays", "repaying", "repaid", "repayment",
              "repayments"),
    "supply": ("supply", "supplies", "supplying", "supplied"),
    "redeem": ("redeem", "redeems", "redeeming", "redeemed",
               "redemption", "redemptions"),
    "gas": ("gas", "gasless"),
    "dos": ("dos", "denial of service", "denial-of-service"),
    "loop": ("loop", "loops", "looping", "looped"),
    "batch": ("batch", "batches", "batching", "batched"),
    "multicall": ("multicall", "multicalls", "multi-call",
                  "multi call"),
    "queue": ("queue", "queues", "queuing", "queueing", "queued"),
    "process": ("process", "processes", "processing", "processed"),
    "execute": ("execute", "executes", "executing", "executed",
                "execution", "executions"),
    "claim": ("claim", "claims", "claiming", "claimed"),
    "solana": ("solana",),
    "anchor": ("anchor", "anchors"),
    "rust": ("rust",),
    "program": ("program", "programs", "programme", "programmes"),
    "instruction": ("instruction", "instructions"),
    "account": ("account", "accounts"),
    "lamport": ("lamport", "lamports"),
    "spl": ("spl", "spl-token", "spl token"),
    "spl-token": ("spl-token", "spl token"),
    "spl token": ("spl-token", "spl token"),
    "token": ("token", "tokens"),
    "permit": ("permit", "permits", "permitting", "permitted"),
    "router": ("router", "routers"),
    "allowance": ("allowance", "allowances"),
    "swap": ("swap", "swaps", "swapping", "swapped"),
    "transfer": ("transfer", "transfers", "transferring",
                 "transferred"),
    "approve": ("approve", "approves", "approving", "approved",
                "approval", "approvals"),
    "stake": ("stake", "stakes", "staking", "staked", "staker",
              "stakers"),
    "reward": ("reward", "rewards", "rewarding", "rewarded"),
    "nft": ("nft", "nfts"),
    "erc20": ("erc20", "erc-20"),
    "erc721": ("erc721", "erc-721"),
    "erc1155": ("erc1155", "erc-1155"),
    # Scope markers (uncovered / EVM families).
    "website": ("website", "websites", "web site", "web sites"),
    "web app": ("web app", "web apps", "webapp", "webapps",
                "web application", "web applications"),
    "mobile": ("mobile",),
    "android": ("android",),
    "ios": ("ios",),
    "api only": ("api only", "api-only"),
    "hardware": ("hardware",),
    "social engineering": ("social engineering",),
    "phishing": ("phishing",),
    "dns": ("dns",),
    "email": ("email", "emails", "e-mail", "e-mails"),
    "solidity": ("solidity",),
    "vyper": ("vyper",),
    "evm": ("evm",),
    "smart contract": ("smart contract", "smart contracts",
                       "smartcontract", "smartcontracts"),
    "smart_contract": ("smart contract", "smart contracts",
                       "smartcontract", "smartcontracts"),
    "ethereum": ("ethereum",),
    "interface": ("interface", "interfaces"),
    "contract": ("contract", "contracts"),
    "pool": ("pool", "pools"),
}
_TERM_PATTERNS = {}


def _term_pattern(term):
    pat = _TERM_PATTERNS.get(term)
    if pat is None:
        alts = []
        for variant in sorted(_TERM_VARIANTS.get(term, (term,)),
                              key=len, reverse=True):
            words = [re.escape(w) for w in
                     re.split(r"[\s_-]+", variant.lower()) if w]
            alts.append(r"[\s_-]+".join(words))
        # Whole token/phrase: neighbours must not be letters/digits
        # (underscore/hyphen/dot/slash are separators, so
        # smart_contract_audit, anchor.toml, spl-token match).
        pat = re.compile(r"(?<![a-z0-9])(?:%s)(?![a-z0-9])"
                         % "|".join(alts))
        _TERM_PATTERNS[term] = pat
    return pat


def _contains_term(text, term):
    return bool(_term_pattern(term).search(text or ""))


def _contains_any(text, terms):
    return any(_contains_term(text, t) for t in terms)


def _keyword_hits(text, keywords):
    return [k for k in keywords if _contains_term(text, k)]


def _name_text(name):
    """Function name as whole tokens: flashLoan -> 'flash loan',
    liquidate_position -> 'liquidate position'. Only for function
    names (identifiers the specialist would call); listing/scope
    text is matched as-is, so AnchorStateRegistry stays one token
    and never yields 'anchor'."""
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", str(name or ""))
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", s)
    return s.replace("_", " ").lower()


def _text_of(bounty):
    parts = [str(bounty.get(k) or "") for k in
             ("bounty_title", "title", "vulnerability_type",
              "bounty_type", "program_name")]
    for key in ("scope", "asset_names"):
        value = bounty.get(key) or []
        if isinstance(value, str):
            value = [value]
        parts.extend(str(v) for v in value)
    # Fix29: structured address-only scope names are scope text too.
    for entry in structured_scope_of(bounty):
        parts.append(str(entry.get("name") or ""))
    if structured_scope_of(bounty):
        parts.append("smart_contract evm")
    # " | " between fields: a phrase must not match across fields.
    return " | ".join(parts).lower()


def structured_scope_of(obj):
    """[{name,address,chain_id,explorer_url,...}] from a bounty or
    target dict (structured_scope / scope_contracts /
    scope_onchain.contracts), unvalidated beyond shape."""
    obj = obj or {}
    out = []
    for key in ("structured_scope", "scope_contracts"):
        out.extend(e for e in (obj.get(key) or []) if isinstance(e, dict))
    rec = obj.get("scope_onchain") or {}
    if isinstance(rec, dict):
        out.extend(e for e in (rec.get("contracts") or [])
                   if isinstance(e, dict))
    return out


def verified_structured_scope(obj):
    """Structured entries with pinned-block bytecode proof. These
    make a program intake-doable with NO repo (Fix29 address-only
    path); a bare listed address without verification does not."""
    return [e for e in structured_scope_of(obj)
            if (e.get("onchain_verification") or {}).get("has_bytecode")
            is True and e.get("address") and e.get("chain_id")]


def verified_source_scope(obj):
    """Entries with verified source (Sourcify/Routescan/Blockscout,
    Fix31). Repo OR verified source = eligible; unknown (e.g.
    Blockscout 403) never counts, and never reads as unverified."""
    seen, out = set(), []
    for e in structured_scope_of(obj):
        if (e.get("source_verification") or {}).get("status") != "verified":
            continue
        key = (e.get("chain_id"), str(e.get("address")).lower())
        if key in seen or not e.get("address") or not e.get("chain_id"):
            continue
        seen.add(key); out.append(e)
    return out


def match_specialist(bounty):
    """Scanner-side capability match from what the program asks for.

    Returns dict {agent_id, specialist, matched_on, reason} or
    {agent_id: None, specialist: None, reason} when no specialist
    covers this bounty type — the Scanner then leaves it
    discovery-only instead of assigning undoable work.
    """
    text = _text_of(bounty)
    vuln = str(bounty.get("vulnerability_type") or "").lower()
    if vuln != "smart_contract_audit" and _contains_any(
            text, _UNCOVERED_MARKERS) and not _contains_any(
            text, _EVM_MARKERS):
        return {"agent_id": None, "specialist": None, "matched_on": "",
                "reason": "no specialist covers this bounty type "
                          "(website/mobile/api/hardware scope, no "
                          "smart-contract surface named)"}
    # Verified structured scope is pinned-block EVM bytecode proof:
    # a whole-word "anchor"/"solana" in a contract NAME must not
    # route that proven EVM target to the Solana specialist.
    if _contains_any(text, _SOLANA_MARKERS) and not \
            verified_structured_scope(bounty):
        return {"agent_id": 6, "specialist": "solana_ghost",
                "matched_on": "solana/anchor scope",
                "reason": "Solana program scope -> Agent 6 Solana Ghost"}
    # Keyword specialists first (bridge/lender/gas before generic).
    for agent_id in (3, 4, 5, 7):
        cap = SPECIALIST_CAPABILITIES[agent_id]
        hits = _keyword_hits(text, cap["keywords"])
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
    if verified_structured_scope(bounty) or \
            verified_source_scope(bounty) or \
            vuln == "smart_contract_audit" or \
            _contains_any(text, _EVM_MARKERS):
        return {"agent_id": 7, "specialist": "minter",
                "matched_on": "smart-contract scope",
                "reason": "EVM smart-contract scope -> Agent 7 Minter "
                          "(general EVM specialist)"}
    if _contains_any(text, _UNCOVERED_MARKERS):
        return {"agent_id": None, "specialist": None, "matched_on": "",
                "reason": "no specialist covers this bounty type "
                          "(website/mobile/api/hardware scope, no "
                          "smart-contract surface named)"}
    # Unknown type with a repo: cannot tell from listing alone. The
    # specialist pre-flight on fetched source decides; assign the
    # general EVM specialist provisionally ONLY if scope names
    # contract-like assets, else leave unassigned for discovery.
    if re.search(r"\.(sol|vy|rs)(?![a-z0-9])", text) or \
            _contains_any(text, ("contract", "vault", "pool", "token")):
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
    if isinstance(target, (list, tuple)):
        files = list(target)
    elif isinstance(target, str):
        files = [target]
    else:
        # supported_files: scanner verification dicts
        # (route_by_source called with the verification record)
        # carry paths, no content.
        files = (target or {}).get("source_files") or \
            (target or {}).get("supported_files") or []
    for f in files:
        if isinstance(f, dict):
            out.append((str(f.get("path") or f.get("name") or
                            f.get("filename") or ""),
                        str(f.get("content") or f.get("source") or "")))
        elif isinstance(f, (list, tuple)) and f:
            out.append((str(f[0]),
                        str(f[1]) if len(f) > 1 else ""))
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
        # Fix29 address-only: on-chain-verified structured scope is
        # a real target surface with no repo/source files required
        # at intake. Unverified addresses do not qualify.
        verified = verified_structured_scope(bounty) or \
            verified_structured_scope(target) or \
            verified_source_scope(bounty) or \
            verified_source_scope(target)
        if verified:
            names = ", ".join(
                f"{e.get('name') or 'contract'} {e['address']} "
                f"(chain {e['chain_id']})" for e in verified[:4])
            return {"doable": True, "agent_id": agent_id,
                    "specialist": cap["name"], "address_only": True,
                    "reason": (f"Agent {agent_id} {cap['label']} doable "
                               f"address-only: {len(verified)} in-scope "
                               f"contract(s) verified on-chain with "
                               f"bytecode ({names}); no repo required"),
                    "target_file": verified[0].get("explorer_url") or "",
                    "target_function": "",
                    "candidates": [f"{e['address']}@chain{e['chain_id']}"
                                   for e in verified[:10]]}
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
                and _contains_term(content[:2000].lower(),
                                   "interface")):
            continue
        if agent_id == 6:
            for m in _RUST_FN_RE.finditer(content):
                name = m.group(1)
                if _keyword_hits(_name_text(name), cap["keywords"]) \
                        or name not in ("main", "test"):
                    candidates.append((path, name))
        else:
            for m in _FUNC_RE.finditer(content):
                name, _params, attrs = m.group(1), m.group(2), m.group(3)
                attrs_low = attrs.lower()
                if _contains_any(attrs_low, ("internal", "private")):
                    continue
                if _contains_any(attrs_low, ("view", "pure")):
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
    # Whole-token domain match on the function name's tokens
    # (flashLoan/liquidate_position match; approveAndCall is
    # approve, never prove).
    domain = [(p, n) for p, n in candidates
              if _keyword_hits(_name_text(n), cap["keywords"])]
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


def fetched_extension_counts(target):
    """{"evm": n, "rust": n} from fetched file extensions:
    .sol/.vy vs .rs (case-insensitive, final extension only).

    Shapes: a target/verification dict -- its tree-wide
    "extensions" counts ({".sol": 12, ".rs": 1}) are authoritative
    and supported_files (a subset) is not added on top; without
    usable extension counts, source_files/supported_files paths
    are counted -- or a plain list of paths / file dicts."""
    if isinstance(target, dict):
        exts = target.get("extensions") or {}
        if isinstance(exts, dict) and exts:
            counts = {"evm": 0, "rust": 0}
            for ext, n in exts.items():
                key = str(ext).strip().lower().lstrip(".")
                try:
                    n = int(n)
                except (TypeError, ValueError):
                    continue
                if key in ("sol", "vy"):
                    counts["evm"] += n
                elif key == "rs":
                    counts["rust"] += n
            if counts["evm"] or counts["rust"]:
                return counts
    counts = {"evm": 0, "rust": 0}
    for path, _content in _source_files(target):
        clean = path.strip().lower().split("?")[0].split("#")[0]
        if clean.endswith((".sol", ".vy")):
            counts["evm"] += 1
        elif clean.endswith(".rs"):
            counts["rust"] += 1
    return counts


def source_language_family(target):
    """'evm' | 'solana' | 'mixed' | 'none' from fetched file
    extensions (.sol/.vy vs .rs), whatever the listing claimed
    and whether or not Rust files carry Anchor markers."""
    counts = fetched_extension_counts(target)
    if counts["evm"] and counts["rust"]:
        return "mixed"
    if counts["evm"]:
        return "evm"
    if counts["rust"]:
        return "solana"
    return "none"


def _keyword_order(bounty, target):
    """EVM specialists ordered by whole-word keyword hits in
    fetched function names + listing text; Agent 7 always last
    (general fallback)."""
    text = _text_of(bounty)
    names = " | ".join(_name_text(m.group(1))
                       for _p, c in _source_files(target)
                       for m in _FUNC_RE.finditer(c or ""))
    scored = []
    for aid in (3, 4, 5):
        kws = SPECIALIST_CAPABILITIES[aid]["keywords"]
        hits = len(_keyword_hits(names, kws)) * 2 + len(
            _keyword_hits(text, kws))
        scored.append((hits, aid))
    scored.sort(key=lambda t: (-t[0], t[1]))
    return [aid for hits, aid in scored if hits > 0] + [7]


def route_by_source(bounty, target, match=None):
    """Listing match overridden by fetched file extensions.

    .sol/.vy vs .rs counts decide: an EVM majority reroutes a
    Solana/no listing match to the best-fitting EVM specialist, a
    Rust majority reroutes an EVM/no listing match to Agent 6.
    A mixed tie keeps a listing match that fits either family
    (no match at all -> EVM keyword order, pre-flight fallback
    still tries Agent 6). No fetched source keeps the listing.
    Returns (match, route_note); note is "" when nothing changed
    and otherwise carries the exact extension counts."""
    match = dict(match or match_specialist(bounty))
    aid = match.get("agent_id")
    counts = fetched_extension_counts(target)
    evm, rust = counts["evm"], counts["rust"]
    if not evm and not rust:
        return match, ""
    tally = f"{evm} .sol/.vy vs {rust} .rs"
    was = (f"Agent {aid} "
           f"{SPECIALIST_CAPABILITIES[aid]['label']}"
           if aid in SPECIALIST_CAPABILITIES else "none")
    if evm > rust and (aid == 6 or aid is None):
        new = _keyword_order(bounty, target)[0]
    elif rust > evm and (aid in _EVM_IDS or aid is None):
        new = 6
    elif evm == rust and aid is None:
        new = _keyword_order(bounty, target)[0]
    else:
        # Majority already fits the listing, or a tie with a
        # listing match that fits one of the fetched families.
        return match, ""
    cap = SPECIALIST_CAPABILITIES[new]
    note = (f"rerouted by fetched source: {tally} fetched, "
            f"listing match was {was} -> Agent {new} {cap['label']}")
    return ({"agent_id": new, "specialist": cap["name"],
             "matched_on": "fetched source language",
             "reason": note}, note)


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
