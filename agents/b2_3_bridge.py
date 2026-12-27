"""
BBB Fleet 2: Bounty Hunters — Agent 3: Bridge (Cross-Chain Specialist)
========================================================================
Phase 3 agent. Domain specialist for multi-chain bridges. Validates 
cross-chain messaging payloads, EIP-55 checksumming, and bridge contracts.
Generates PoC scripts targeting the target's named EVM chain via JSON-RPC.
Chain resolution comes from core.chain_registry; an unknown/non-EVM chain
or a non-contract asset class yields an honest not-applicable artifact,
never a default-chain (e.g. Base) template.
"""

import asyncio
import json
import os
import re
import sys
import urllib.request
from datetime import datetime, timezone

AGENT_ID = 3
AGENT_NAME = "B2 Bridge Specialist"

# ==============================================================================
# EIP-55 Checksum Implementation
# ==============================================================================

def pure_keccak256(data: bytes) -> bytes:
    """Pure Python implementation of Keccak-256 (original Keccak padding
    0x01 — NOT NIST SHA3's 0x06) for EIP-55 address validation and
    function-selector verification.

    Fix #11: the previous implementation was WRONG in two ways and
    matched no known hash — its round constant RC[16] was
    0x8000000000008082 instead of the published 0x8000000000008002,
    and its rho-pi step rotated by (t+1)(t+2)/2 instead of the
    rotation-offset table. It produced wrong EIP-55 checksums and
    could never have verified a real selector (which is also how the
    Lender's invented selectors 0x0902f1fe / 0x328dd293 / 0x7f0352ef /
    0x98d5fd96 went uncaught). This version is verified against
    hashlib.sha3_256 (with 0x06 padding), the Keccak-256 empty-input
    vector c5d24601…, and the 4byte.directory selectors for
    transfer/owner/totalSupply/balanceOf/withdraw/getReserves/
    getPrice/latestAnswer/latestRoundData/oracle/getOracle/
    priceOracle/getDeposit.
    """
    mask = 0xFFFFFFFFFFFFFFFF

    def rotl64(x, n):
        n %= 64
        if n == 0:
            return x
        return ((x << n) & mask) | (x >> (64 - n))

    rc = [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
        0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
        0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
        0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
        0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
        0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
        0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
        0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    ]
    # Rotation offsets r[x][y] (x = column, y = row).
    rot = [
        [0, 36, 3, 41, 18],
        [1, 44, 10, 45, 2],
        [62, 6, 43, 15, 61],
        [28, 55, 25, 21, 56],
        [27, 20, 39, 8, 14],
    ]

    rate = 136  # bytes (1088 bits) for Keccak-256
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] |= 0x80

    state = [0] * 25  # flat index x + 5*y
    for off in range(0, len(padded), rate):
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(
                padded[off + i * 8: off + i * 8 + 8], "little"
            )
        for rnd in range(24):
            # Theta
            c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
                 for x in range(5)]
            d = [c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1) for x in range(5)]
            state = [state[x + 5 * y] ^ d[x] for y in range(5) for x in range(5)]
            # Rho + Pi
            b = [0] * 25
            for x in range(5):
                for y in range(5):
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(
                        state[x + 5 * y], rot[x][y]
                    )
            # Chi
            state = [
                b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y] & mask) & b[(x + 2) % 5 + 5 * y])
                for y in range(5) for x in range(5)
            ]
            # Iota
            state[0] ^= rc[rnd]

    return b"".join(state[i].to_bytes(8, "little") for i in range(4))


def to_checksum_address_fallback(address: str) -> str:
    """Computes EIP-55 checksum address using pure Python keccak-256."""
    address = address.lower().replace("0x", "")
    if len(address) != 40:
        raise ValueError("Invalid address length")
    hash_hex = pure_keccak256(address.encode("ascii")).hex()
    checksummed = ""
    for i, c in enumerate(address):
        if c.isdigit():
            checksummed += c
        else:
            if int(hash_hex[i], 16) >= 8:
                checksummed += c.upper()
            else:
                checksummed += c.lower()
    return "0x" + checksummed


def validate_eip55_checksum(address: str) -> bool:
    """
    Validates if an Ethereum address conforms to EIP-55 checksum encoding.
    Uses web3.py Web3.to_checksum_address if available, otherwise pure Python fallback.
    """
    if not address or not isinstance(address, str):
        return False
    if not re.match(r"^0x[0-9a-fA-F]{40}$", address):
        return False
    
    try:
        from web3 import Web3
        return Web3.to_checksum_address(address) == address
    except ImportError:
        try:
            return to_checksum_address_fallback(address) == address
        except Exception:
            return False


def extract_target_contract(context: dict) -> str:
    """Extracts target contract address from context.

    Only an explicitly supplied address counts: the program's in-scope
    `target.contract_address` (or a top-level `contract_address`).
    Fix #11 (A-M7): the old fallback scanned fetched source for the
    first 0x address and adopted it as the target — a token, WETH, or
    test address in a comment could become "the" target, and the PoC
    would then "verify" on-chain state of an unrelated contract. That
    guessing is deleted; with no explicit address the caller refuses.
    """
    if not context:
        return ""

    # 1. Direct target field
    target = context.get("target", {})
    if isinstance(target, dict) and target.get("contract_address"):
        return target.get("contract_address").strip()

    # 2. Top-level contract_address
    if context.get("contract_address"):
        return str(context.get("contract_address")).strip()

    return ""


# ==============================================================================
# Structural-attempt helpers (fix #12, Blade Dec 15)
# Shared by the Phase-3 specialists. When source analysis is ungrounded
# the specialist still WRITES a PoC aimed at a REAL function taken from
# target.function_inventory or parsed from fetched source_files — never
# an invented function, selector, address, severity, or answer. The PoC
# probes that function on the real in-scope address (when one exists)
# and logs structured values honestly; read-only success is never a
# vulnerability pass. With no source and/or no address the specialist
# returns an honest error PLUS a non-empty poc_code artifact explaining
# exactly what was missing, so every attempt stores a PoC.
# ==============================================================================

_EVM_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_SOL_FN_RE = re.compile(
    r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*([^{;]*)", re.S)
_RUST_FN_RE = re.compile(r"\bpub\s+fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)")
_SIMPLE_TYPES = {"address", "bool", "bytes32", "string", "bytes"}


def _canonical_sol_signature(name, params):
    types = []
    for raw in (params or "").split(","):
        raw = raw.strip()
        if not raw:
            continue
        typ = raw.split()[0]
        typ = {"uint": "uint256", "int": "int256", "byte": "bytes1"}.get(typ, typ)
        types.append(typ)
    return f"{name}({','.join(types)})", types


def _zero_calldata(selector, types):
    """Selector + zero-encoded simple args; None if a type is not simple."""
    if not selector:
        return ""
    out = selector
    for typ in types:
        if typ in _SIMPLE_TYPES or re.fullmatch(r"(u?int\d+|bytes\d+)", typ or ""):
            out += "0" * 64
        else:
            return None
    return out


def parse_source_functions(source_files):
    """Real functions parsed from fetched source (Solidity + Rust/Anchor)."""
    found = []
    for f in source_files or []:
        if isinstance(f, str):
            path, content = f, ""
        elif isinstance(f, dict):
            path = str(f.get("path") or f.get("name") or "")
            content = str(f.get("content") or "")
        else:
            continue
        if not content:
            continue
        for m in _SOL_FN_RE.finditer(content):
            name, params, tail = m.group(1), m.group(2), m.group(3) or ""
            sig, types = _canonical_sol_signature(name, params)
            found.append({
                "name": name, "signature": sig, "arg_types": types,
                "file": path, "language": "solidity",
                "visibility": next((v for v in ("external", "public", "internal", "private")
                                    if re.search(rf"\b{v}\b", tail)), ""),
                "mutability": next((v for v in ("view", "pure", "payable")
                                    if re.search(rf"\b{v}\b", tail)), ""),
                "selector": "0x" + pure_keccak256(sig.encode()).hex()[:8],
                "origin": "source_files",
            })
        for m in _RUST_FN_RE.finditer(content):
            name = m.group(1)
            found.append({
                "name": name, "signature": name, "arg_types": [],
                "file": path, "language": "rust", "visibility": "public",
                "mutability": "", "selector": "",
                "origin": "source_files",
            })
    return found


def _normalize_inventory(inventory):
    out = []
    for e in inventory or []:
        if isinstance(e, str):
            m = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*$", e)
            if m:
                sig, types = _canonical_sol_signature(m.group(1), m.group(2))
                out.append({"name": m.group(1), "signature": sig, "arg_types": types,
                            "file": "", "language": "", "visibility": "",
                            "mutability": "", "selector": "", "origin": "function_inventory"})
            elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", e.strip()):
                out.append({"name": e.strip(), "signature": e.strip(), "arg_types": [],
                            "file": "", "language": "", "visibility": "",
                            "mutability": "", "selector": "", "origin": "function_inventory"})
            continue
        if not isinstance(e, dict):
            continue
        sig = str(e.get("signature") or e.get("sig") or "").strip()
        name = str(e.get("name") or e.get("function") or e.get("function_name") or "").strip()
        types = []
        if sig:
            m = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*$", sig)
            if m:
                name = name or m.group(1)
                sig, types = _canonical_sol_signature(m.group(1), m.group(2))
        if not name:
            continue
        if not sig:
            sig = name
        selector = str(e.get("selector") or e.get("function_selector") or "").strip().lower()
        if selector and not re.fullmatch(r"0x[0-9a-f]{8}", selector):
            selector = ""
        # A supplied selector is only trusted if it matches the signature.
        if "(" in sig:
            real = "0x" + pure_keccak256(sig.encode()).hex()[:8]
            if selector and selector != real:
                selector = real
            selector = selector or real
        out.append({
            "name": name, "signature": sig, "arg_types": types,
            "file": str(e.get("file") or e.get("path") or e.get("target_file") or ""),
            "language": str(e.get("language") or ""),
            "visibility": str(e.get("visibility") or ""),
            "mutability": str(e.get("mutability") or e.get("state_mutability") or ""),
            "selector": selector, "origin": "function_inventory",
        })
    return out


def extract_specialist_context(payload):
    """Normalize legacy + fix-#12 payload shapes without inventing data."""
    payload = payload or {}
    target = payload.get("target") if isinstance(payload.get("target"), dict) else {}
    intel = payload.get("intel") if isinstance(payload.get("intel"), dict) else {}
    bounty = payload.get("bounty") if isinstance(payload.get("bounty"), dict) else {}
    repo_data = intel.get("repo_data") if isinstance(intel.get("repo_data"), dict) else {}
    analysis = (target.get("analysis") or payload.get("analysis")
                or intel.get("analysis") or {})
    if not isinstance(analysis, dict):
        analysis = {}
    source_files = (target.get("source_files") or intel.get("source_files")
                    or repo_data.get("source_files") or payload.get("source_files") or [])
    inventory = (target.get("function_inventory") or intel.get("function_inventory")
                 or payload.get("function_inventory")
                 or target.get("source_inventory") or intel.get("source_inventory")
                 or payload.get("source_inventory") or [])
    in_scope = (target.get("in_scope_addresses") or intel.get("in_scope_addresses")
                or payload.get("in_scope_addresses") or [])
    in_scope = [str(a) for a in in_scope if a]
    in_scope_lower = {a.lower() for a in in_scope}
    # Explicit address only, or an address the program itself lists in
    # scope. Never the first 0x address found in source (fix #11 A-M7).
    contract_address = ""
    for cand in (target.get("contract_address"), payload.get("contract_address"),
                 target.get("target_address"), payload.get("target_address"),
                 analysis.get("target_address")):
        if cand and _EVM_ADDR_RE.match(str(cand).strip()):
            cand = str(cand).strip()
            # An analysis-supplied address must be in scope when a list exists;
            # an explicitly supplied target address is taken as given.
            explicit = cand in (str(target.get("contract_address") or "").strip(),
                                str(payload.get("contract_address") or "").strip())
            if explicit or not in_scope_lower or cand.lower() in in_scope_lower:
                contract_address = cand
                break
    if not contract_address:
        for cand in list(target.get("contract_addresses") or []) + in_scope:
            if cand and _EVM_ADDR_RE.match(str(cand).strip()) and \
                    (not in_scope_lower or str(cand).strip().lower() in in_scope_lower):
                contract_address = str(cand).strip()
                break
    program_id = ""
    for cand in [target.get("program_id"), payload.get("program_id")] + \
            list(target.get("program_ids") or []):
        if cand and isinstance(cand, str) and not cand.startswith("0x"):
            program_id = cand.strip()
            break
    return {
        "bounty": bounty, "target": target, "intel": intel,
        "analysis": analysis, "source_files": source_files,
        "function_inventory": inventory, "in_scope_addresses": in_scope,
        "contract_address": contract_address, "program_id": program_id,
        "prior_attempts": (payload.get("prior_attempts") or target.get("prior_attempts")
                           or intel.get("prior_attempts") or []),
        "title": (payload.get("bounty_title") or bounty.get("bounty_title")
                  or bounty.get("title") or payload.get("title") or ""),
        "repo_url": payload.get("repo_url") or bounty.get("repo_url")
                    or target.get("repo_url") or "",
        "chain": target.get("chain") or bounty.get("chain") or payload.get("chain") or "",
    }


def pick_structural_function(ctx, keywords=()):
    """Pick a real function to aim at; None if source/inventory has none.

    Prefers an analysis-named function ONLY if it really exists in the
    inventory/source, then specialist-keyword matches, then callable
    external/public functions with simple args. Functions already tried
    in prior_attempts are deprioritised so retries aim elsewhere.
    """
    candidates = _normalize_inventory(ctx.get("function_inventory")) + \
        parse_source_functions(ctx.get("source_files"))
    seen, uniq = set(), []
    for c in candidates:
        key = (c["signature"], c["file"])
        if key not in seen:
            seen.add(key)
            uniq.append(c)
    if not uniq:
        return None
    analysis = ctx.get("analysis") or {}
    wanted = str(analysis.get("target_function") or "").strip()
    tried = set()
    for a in ctx.get("prior_attempts") or []:
        text = a if isinstance(a, str) else json.dumps(a, default=str)
        for c in uniq:
            if c["name"] in text or c["signature"] in text:
                tried.add(c["signature"])

    def score(c):
        s = 0
        if wanted and c["name"] == wanted:
            s += 100
        hay = f"{c['name']} {c['file']}".lower()
        s += 10 * sum(1 for k in keywords if k in hay)
        if c["visibility"] in ("external", "public"):
            s += 5
        elif c["visibility"] in ("internal", "private"):
            s -= 20
        if c["mutability"] in ("view", "pure"):
            s += 3
        if not c["arg_types"]:
            s += 3
        if _zero_calldata(c["selector"], c["arg_types"]) is not None and c["selector"]:
            s += 2
        if re.search(r"(test|mock|interface|/lib/|forge-std)", c["file"], re.I):
            s -= 15
        if c["signature"] in tried:
            s -= 50
        return s

    best = max(uniq, key=score)
    best = dict(best)
    best["calldata"] = _zero_calldata(best["selector"], best["arg_types"]) or ""
    best["analysis_grounded"] = bool(analysis.get("grounded"))
    return best



def _safe_doc(text) -> str:
    """Text safe to splice into a generated artifact docstring (Fix19:
    a reason containing triple-quotes produced live injected code)."""
    return str(text or "").replace(chr(92), "/").replace('"' * 3, "'" * 3)

async def author_specialist_analysis(payload, agent_id):
    """Fix19: routed specialist AUTHORS the attempt (Blade Dec 17 flow).

    When payload author_mode is set and no grounded simulation exists
    yet, this specialist invokes source analysis with its own domain
    profile/checklist, vets the fetched source, and the resulting
    analysis (grounded PoC or honest confidence-0) is ITS work product
    -- not a generic prompt stamped with its name afterward. Returns
    (payload, analysis); payload is updated in place for ctx re-extract.
    """
    payload = payload if isinstance(payload, dict) else {}
    ctx = extract_specialist_context(payload)
    existing = ctx.get("analysis") or {}
    if not payload.get("author_mode"):
        return payload, existing
    if existing.get("grounded") and existing.get("simulation_poc"):
        return payload, existing
    from core.source_analysis import analyze_source, SPECIALIST_PROFILES
    target = dict(ctx.get("target") or {})
    if ctx.get("source_files") and not target.get("source_files"):
        target["source_files"] = ctx["source_files"]
    bounty = dict(ctx.get("bounty") or {})
    if not bounty.get("bounty_title") and ctx.get("title"):
        bounty["bounty_title"] = ctx["title"]
    analysis = await analyze_source(
        target, bounty,
        prior_attempts=payload.get("prior_attempts") or ctx.get("prior_attempts"),
        attempt_count=int(payload.get("attempt_count") or 1),
        specialist=SPECIALIST_PROFILES.get(agent_id) or agent_id)
    payload["analysis"] = analysis
    payload["target"] = target
    payload["bounty"] = bounty
    payload["poc_author_agent_id"] = agent_id
    return payload, analysis

def specialist_author_fields(payload, analysis):
    return {"analysis": analysis or {},
            "poc_author_agent_id": (payload or {}).get("poc_author_agent_id"),
            "author_mode": bool((payload or {}).get("author_mode"))}

def honest_no_target_poc(agent_name, reason, picked=None, source_count=0):
    """Non-empty PoC artifact for a truly un-aimable attempt.

    It states what was missing, names the real function it would have
    aimed at (if source supplied one), and exits 1 via a real assert on
    the missing target — stored as UNSURE, never a pass.
    """
    fn = (picked or {}).get("signature") or ""
    fn_file = (picked or {}).get("file") or ""
    reason, agent_name = _safe_doc(reason), _safe_doc(agent_name)
    fn, fn_file = _safe_doc(fn), _safe_doc(fn_file)
    return f'''#!/usr/bin/env python3
"""NO REAL POC — honest no-target artifact ({agent_name}).
Reason: {reason}
Real function from fetched source/inventory: {fn or "none available"}
Source file: {fn_file or "none available"}
Fetched source files: {source_count}
No address/function was invented to fill the gap; this exits 1.
"""
import json
import os
import sys

TARGET_ADDRESS = os.environ.get("TARGET_CONTRACT_ADDRESS", "")
TARGET_FUNCTION = {json.dumps(fn)}
print("STRUCTURAL_ATTEMPT " + json.dumps({{
    "agent": {json.dumps(agent_name)}, "target_address": TARGET_ADDRESS or None,
    "target_function": TARGET_FUNCTION or None,
    "outcome": "not_executed_no_target", "reason": {json.dumps(reason)},
}}))
assert TARGET_ADDRESS, "no real in-scope target address was provided; nothing demonstrated"
sys.exit(1)
'''

# ==============================================================================
# Chain resolution + asset-class guard (six-gap fix, workstream B)
# core.chain_registry (parallel workstream) interface:
#   normalize_chain(name), public_rpc_url(chain),
#   rpc_url_for_chain(chain, env=None), allowed_rpc_hosts(),
#   EVM_CHAINS, CHAINS[chain] has chain_id.
# Imported dynamically so a registry that appears after import (or a test
# stub in sys.modules) is picked up. If it is unavailable, every chain is
# honestly unknown -- there is NO default chain.
# ==============================================================================

# Alchemy subdomain per chain, for chains Alchemy serves. A chain absent
# here (e.g. Rootstock/RSK) uses its public RPC endpoint only.
_ALCHEMY_SUBDOMAINS = {
    "ethereum": "eth-mainnet", "base": "base-mainnet",
    "arbitrum": "arb-mainnet", "optimism": "opt-mainnet",
    "polygon": "polygon-mainnet", "bnb": "bnb-mainnet",
    "avalanche": "avax-mainnet", "linea": "linea-mainnet",
    "scroll": "scroll-mainnet", "blast": "blast-mainnet",
    "zksync": "zksync-mainnet", "celo": "celo-mainnet",
    "solana": "solana-mainnet",
}
_NON_CONTRACT_ASSET_CLASSES = ("website_app", "node_software")


def _chain_registry():
    """core.chain_registry module, or None if unavailable."""
    mod = sys.modules.get("core.chain_registry")
    if mod is not None:
        return mod
    for name in ("core.chain_registry", "chain_registry"):
        try:
            __import__(name)
            return sys.modules[name]
        except Exception:
            continue
    return None


def _registry_chain_entry(reg, chain):
    chains = getattr(reg, "CHAINS", None) or {}
    try:
        return chains.get(chain)
    except Exception:
        return None


def _entry_field(entry, *names):
    for n in names:
        if isinstance(entry, dict) and entry.get(n) not in (None, ""):
            return entry.get(n)
        if entry is not None and not isinstance(entry, dict):
            v = getattr(entry, n, None)
            if v not in (None, ""):
                return v
    return None


def normalize_chain_name(raw):
    """Canonical chain name via the registry; '' if unknown/unavailable."""
    if not raw or not isinstance(raw, (str, int)):
        return ""
    reg = _chain_registry()
    if reg is None or not hasattr(reg, "normalize_chain"):
        return ""
    try:
        out = reg.normalize_chain(raw)
    except Exception:
        return ""
    if isinstance(out, dict):
        out = out.get("chain") or out.get("name") or ""
    if isinstance(out, (list, tuple)) and out:
        out = out[0]
    return str(out).strip().lower() if out else ""


def _has_source_suffix(source_files, suffixes):
    for f in source_files or []:
        if isinstance(f, str):
            path = f
        elif isinstance(f, dict):
            path = str(f.get("path") or f.get("name") or "")
        else:
            continue
        if path.lower().endswith(suffixes):
            return True
    return False


def resolve_evm_chain(ctx):
    """Resolve the target's EVM chain; never defaults to any chain.

    Chain comes from target.chain, falling back to analysis.chain.
    Returns a dict: ok, chain, raw_chain, chain_id, public_rpc_url,
    alchemy_subdomain, asset_class, reason (when not ok).
    """
    ctx = ctx or {}
    target = ctx.get("target") if isinstance(ctx.get("target"), dict) else {}
    analysis = ctx.get("analysis") if isinstance(ctx.get("analysis"), dict) else {}
    raw = target.get("chain") or analysis.get("chain") or ""
    asset_class = str(target.get("asset_class")
                      or analysis.get("asset_class") or "").strip().lower()
    info = {"ok": False, "chain": "", "raw_chain": raw, "chain_id": None,
            "public_rpc_url": "", "alchemy_subdomain": "",
            "asset_class": asset_class, "reason": ""}
    status = str(target.get("chain_status") or "").strip().lower()
    if status in ("unknown", "unresolved", "not_evm", "unsupported"):
        info["reason"] = (f"chain unknown/not EVM: target chain_status="
                          f"{status!r} (chain={raw!r}); no EVM PoC template emitted")
        return info
    chain = normalize_chain_name(raw)
    reg = _chain_registry()
    evm_chains = set()
    if reg is not None:
        try:
            evm_chains = {str(c).strip().lower()
                          for c in (getattr(reg, "EVM_CHAINS", None) or [])}
        except Exception:
            evm_chains = set()
    if not chain or chain not in evm_chains:
        info["chain"] = chain
        info["reason"] = (f"chain unknown/not EVM: {raw!r} does not resolve "
                          f"to a known EVM chain; no EVM PoC template emitted "
                          f"for an unknown chain")
        return info
    entry = _registry_chain_entry(reg, chain)
    chain_id = _entry_field(entry, "chain_id", "id")
    if chain_id is None:
        chain_id = target.get("chain_id") or analysis.get("chain_id")
    try:
        chain_id = int(chain_id) if chain_id is not None else None
    except (TypeError, ValueError):
        chain_id = None
    if not chain_id:
        info.update(chain=chain, reason=(
            f"chain unknown/not EVM: no chain_id known for chain "
            f"{chain!r}; cannot ground a PoC on it"))
        return info
    public_rpc = str(target.get("rpc_url") or "").strip()
    if not public_rpc and reg is not None and hasattr(reg, "public_rpc_url"):
        try:
            public_rpc = str(reg.public_rpc_url(chain) or "").strip()
        except Exception:
            public_rpc = ""
    if not public_rpc:
        public_rpc = str(_entry_field(entry, "public_rpc_url", "rpc_url")
                         or "").strip()
    subdomain = str(_entry_field(entry, "alchemy_subdomain", "subdomain")
                    or _ALCHEMY_SUBDOMAINS.get(chain, "")).strip()
    if not public_rpc and not subdomain:
        info.update(chain=chain, chain_id=chain_id, reason=(
            f"chain unknown/not EVM: no RPC endpoint known for chain "
            f"{chain!r} (chain_id {chain_id}); no PoC template emitted"))
        return info
    if asset_class in _NON_CONTRACT_ASSET_CLASSES and not _has_source_suffix(
            ctx.get("source_files"), (".sol",)):
        info.update(chain=chain, chain_id=chain_id, public_rpc_url=public_rpc,
                    alchemy_subdomain=subdomain, reason=(
                        f"not applicable: asset_class={asset_class!r} with no "
                        f"Solidity (.sol) contract source; an EVM contract "
                        f"template does not apply to this asset"))
        return info
    info.update(ok=True, chain=chain, chain_id=chain_id,
                public_rpc_url=public_rpc, alchemy_subdomain=subdomain)
    return info


def rpc_url_for_chain_info(info, env=None):
    """Agent-side RPC URL for a resolved chain (Alchemy if key+subdomain)."""
    if not info or not info.get("ok"):
        return ""
    env = os.environ if env is None else env
    key = ""
    for name in ("ALCHEMY_API_KEY", "ALCHEMY_API_KEY_1",
                 "ALCHEMY_API_KEY_2", "ALCHEMY_API_KEY_3"):
        key = str(env.get(name) or "").strip()
        if key:
            break
    if key and not key.startswith(("http://", "https://")) \
            and info.get("alchemy_subdomain"):
        return f"https://{info['alchemy_subdomain']}.g.alchemy.com/v2/{key}"
    return info.get("public_rpc_url") or ""


def honest_not_applicable_poc(agent_name, reason, picked=None, source_count=0):
    """Honest not-applicable artifact: names the problem, asserts False.

    Stored and trial-run like any PoC; it always exits nonzero, so trials
    fail honestly and it can never pass. Contains no RPC endpoint/template.
    """
    fn = (picked or {}).get("signature") or (picked or {}).get("name") or ""
    fn_file = (picked or {}).get("file") or ""
    reason, agent_name = _safe_doc(reason), _safe_doc(agent_name)
    fn, fn_file = _safe_doc(fn), _safe_doc(fn_file)
    return f'''#!/usr/bin/env python3
"""NO REAL POC — not-applicable artifact.
Reason: {reason}
Real function from fetched source/inventory: {fn or "none available"}
Source file: {fn_file or "none available"}
Fetched source files: {source_count}
No vulnerability is demonstrated; this exits nonzero by design.
"""
import json
import sys

print("NOT_APPLICABLE " + json.dumps({{
    "agent": {json.dumps(agent_name)}, "outcome": "not_applicable",
    "target_function": {json.dumps(fn)} or None,
    "reason": {json.dumps(reason)},
}}))
assert False, {json.dumps(reason)}
sys.exit(1)
'''


def no_real_poc_artifact(agent_name, reason, picked=None, source_count=0,
                         what_tried=None):
    """Honest NO REAL POC UNSURE artifact (Blade, Dec 17/20 2026).

    The observation/sample template PoC is retired: read-only probes
    (slot0/owner/balance, exit 1 by design) are not attempts at a bug
    and must never be stored as a PoC. When source analysis did not
    ground a real bug with a demonstrable PoC, this artifact is the
    stored record instead: it says plainly that no real PoC exists,
    why, and what was actually tried. It claims no vulnerability and
    exits nonzero; the runner stages it as UNSURE without burning
    Watchdog trials or the math gate on it.
    """
    fn = (picked or {}).get("signature") or (picked or {}).get("name") or ""
    fn_file = (picked or {}).get("file") or ""
    reason, agent_name = _safe_doc(reason), _safe_doc(agent_name)
    fn, fn_file = _safe_doc(fn), _safe_doc(fn_file)
    tried_lines = "\n".join(
        f"- {_safe_doc(step)}" for step in (what_tried or []) if step) or "- (nothing recorded)"
    return f'''#!/usr/bin/env python3
"""NO REAL POC — UNSURE ATTEMPT ARTIFACT (NOT A FINDING, NOT A SAMPLE)
Agent: {agent_name}
Reason no real PoC was produced: {reason}
Real function from fetched source/inventory: {fn or "none available"}
Source file: {fn_file or "none available"}
Fetched source files: {source_count}
What was tried:
{tried_lines}
No exploit code was attempted and no vulnerability is claimed. A
read-only observation template is not a PoC and is never substituted
for one.
"""
import json
import sys

print("NO_REAL_POC " + json.dumps({{
    "agent": {json.dumps(agent_name)}, "outcome": "no_real_poc",
    "target_function": {json.dumps(fn)} or None,
    "reason": {json.dumps(reason)},
}}))
assert False, {json.dumps(reason)}
sys.exit(1)
'''


def specialist_grounded_poc(ctx, agent_name, picked=None):
    """Gate every specialist on a grounded, demonstrable bug.

    Returns (poc_code_or_None, reason, what_tried). The ONLY PoC a
    specialist may emit is the source analysis's vetted simulation
    PoC for a grounded hypothesis (real file/function/lines): that
    script reimplements the vulnerable function from the fetched
    source and asserts the invariant break. Ungrounded analysis, or
    a grounded hypothesis with no valid simulation, yields None plus
    an honest reason — the caller stores no_real_poc_artifact()
    instead of an observation template.
    """
    ctx = ctx or {}
    analysis = ctx.get("analysis") if isinstance(ctx.get("analysis"), dict) else {}
    source_files = ctx.get("source_files") or []
    what_tried = []
    if source_files:
        paths = [str(f.get("path") or "") for f in source_files
                 if isinstance(f, dict) and f.get("path")]
        what_tried.append(
            f"fetched source: {len(source_files)} file(s)"
            + (f" ({', '.join(paths[:8])})" if paths else ""))
    else:
        what_tried.append("fetched source: none")
    notes = "; ".join(
        str(n) for n in (analysis.get("validation_notes") or []) if n)
    what_tried.append(
        "source analysis: grounded=%s confidence=%s%s%s" % (
            bool(analysis.get("grounded")),
            analysis.get("confidence", 0.0),
            f" provider={analysis.get('llm_provider')}"
            if analysis.get("llm_provider") else "",
            f" notes: {notes}" if notes else ""))
    if picked:
        what_tried.append(
            f"real function available from source/inventory: "
            f"{picked.get('signature') or picked.get('name')}"
            f" in {picked.get('file') or 'unknown file'}")
    prior = ctx.get("prior_attempts") or []
    if prior:
        what_tried.append(
            f"prior attempts on this bounty: {len(prior)} (Fleet 2 outcomes)")
    if not analysis.get("grounded"):
        return None, (
            "source analysis did not ground a real bug in the fetched "
            "source, so no real PoC can be written; refusing to "
            "substitute a sample/observation template"), what_tried
    sim = str(analysis.get("simulation_poc") or "").strip()
    if not sim:
        return None, (
            f"source analysis grounded a hypothesis in "
            f"{analysis.get('target_file') or 'fetched source'} "
            f"{analysis.get('target_function') or ''}() but produced no "
            f"valid simulation PoC demonstrating it; refusing to "
            f"substitute a read-only observation template"), what_tried
    what_tried.append(
        f"grounded hypothesis: {analysis.get('vulnerability_class')} in "
        f"{analysis.get('target_file')} {analysis.get('target_function')}() "
        f"lines {analysis.get('line_start')}-{analysis.get('line_end')}; "
        f"simulation PoC demonstrates the invariant break")
    return sim, "", what_tried


def strip_internal_residue(poc_code):
    """Strip internal fix-number comments / template residue from a
    GENERATED PoC (agent source comments are unaffected)."""
    out = poc_code or ""
    out = re.sub(r"\s*\(fix #\d+[^)]*\)", "", out)
    out = re.sub(r"\bfix #\d+\s*[A-Z]-\w+\s*[:\-—]?", "", out, flags=re.I)
    out = re.sub(r"\bfix #\d+\b\s*[:\-—]?", "", out, flags=re.I)
    for ua in ("B2-Minter-Verifier/1.0", "BBB-Bridge-PoC/1.0",
               "Base44-LenderPoC/1.0", "BBB-Fleet2-GasPoC/1.0",
               "BBB-Fleet2-GasRequester/1.0"):
        out = out.replace(ua, "PoC-Verifier/1.0")
    out = out.replace("Generated by B2 Solana Ghost for Target Program",
                      "Target Program")
    return out


def evm_rpc_poc_block(info):
    """Standalone RPC resolver + chain grounding to embed in a PoC.

    The PoC resolves its RPC at runtime: Alchemy (env ALCHEMY_API_KEY,
    per-chain subdomain) when both exist, else the target chain's public
    RPC URL embedded as a literal. Only THIS chain's subdomain is embedded.
    """
    return f'''CHAIN = {json.dumps(info["chain"])}
EXPECTED_CHAIN_ID = {int(info["chain_id"])}
PUBLIC_RPC_URL = {json.dumps(info.get("public_rpc_url") or "")}
ALCHEMY_SUBDOMAIN = {json.dumps(info.get("alchemy_subdomain") or "")}


def rpc_url_for_chain():
    """RPC URL for CHAIN: Alchemy if a key and subdomain exist, else public."""
    key = ""
    for _name in ("ALCHEMY_API_KEY", "ALCHEMY_API_KEY_1",
                  "ALCHEMY_API_KEY_2", "ALCHEMY_API_KEY_3"):
        key = (os.environ.get(_name) or "").strip()
        if key:
            break
    if key and ALCHEMY_SUBDOMAIN and not key.startswith(("http://", "https://")):
        return "https://" + ALCHEMY_SUBDOMAIN + ".g.alchemy.com/v2/" + key
    return PUBLIC_RPC_URL


def _grounding_rpc(url, method, params):
    payload = json.dumps({{"jsonrpc": "2.0", "id": 1, "method": method,
                           "params": params}}).encode("utf-8")
    req = urllib.request.Request(
        url, data=payload,
        headers={{"Content-Type": "application/json",
                  "User-Agent": "PoC-Verifier/1.0"}})
    with urllib.request.urlopen(req, timeout=15) as resp:
        res = json.loads(resp.read().decode("utf-8"))
    if "error" in res:
        raise RuntimeError("RPC error: " + json.dumps(res["error"]))
    return res.get("result")


def assert_chain_grounding(url, target):
    """Ground on the named chain before any observation: the endpoint must
    report EXPECTED_CHAIN_ID and the target must have code there."""
    chain_id_hex = _grounding_rpc(url, "eth_chainId", [])
    actual_chain_id = int(chain_id_hex, 16)
    # Chain id is grounding, not an amount: it must never ride an
    # RPC_VALUE typed-amount line (the Accountant math gate rightly
    # rejects unknown amount kinds). CHAIN_GROUNDING is its own line.
    print("CHAIN_GROUNDING " + json.dumps({{"method": "eth_chainId",
                                            "chain": CHAIN,
                                            "chain_id": actual_chain_id}}))
    assert actual_chain_id == EXPECTED_CHAIN_ID, (
        "RPC endpoint chain_id %s != expected %s for chain %s"
        % (actual_chain_id, EXPECTED_CHAIN_ID, CHAIN))
    code = _grounding_rpc(url, "eth_getCode", [target, "latest"])
    assert code and code not in ("0x", "0x0") and len(code) > 2, (
        "target has no deployed bytecode on chain %s (chain_id %s)"
        % (CHAIN, EXPECTED_CHAIN_ID))
    print("[+] Grounded on chain %s (chain_id %s): target bytecode present"
          % (CHAIN, EXPECTED_CHAIN_ID))
    return code

'''



def generate_bridge_poc(contract_address: str, bounty_title: str = "", picked: dict = None, chain_info: dict = None, analysis: dict = None) -> str:
    """RETIRED observation template — never emits a sample PoC.

    Read-only probes (slot0/owner/balance/gas/account reads, exit 1
    by design) are not attempts at a bug. The only PoC this fleet
    emits is a grounded simulation PoC from source analysis (see
    specialist_grounded_poc); anything else is this honest
    NO REAL POC artifact.
    """
    ctx = {"analysis": analysis or {}, "source_files": []}
    poc, reason, what_tried = specialist_grounded_poc(ctx, AGENT_NAME, picked)
    if poc:
        return poc
    return no_real_poc_artifact(AGENT_NAME, reason, picked, 0, what_tried)


async def run(comms=None, context: dict = None) -> dict:
    """
    Fleet 2 Standard Agent Entrypoint.
    Executes Phase 3 Bridge Specialist analysis and generates PoC.
    """
    print(f"[{AGENT_NAME}] Phase 3: BRIDGE SPECIALIST analysis started...")
    
    payload = context or {}
    payload, _authored = await author_specialist_analysis(payload, AGENT_ID)
    ctx = extract_specialist_context(payload)
    bounty_title = ctx["title"] or "unknown (not provided)"
    repo_url = ctx["repo_url"]
    vulnerability_type = str(payload.get("vulnerability_type")
                             or ctx["bounty"].get("vulnerability_type") or "")
    contract_address = ctx["contract_address"]
    picked = pick_structural_function(
        ctx, keywords=("bridge", "relay", "message", "deposit", "withdraw",
                       "lock", "unlock", "mint", "burn", "send", "receive"))
    chain_info = resolve_evm_chain(ctx)
    if not chain_info["ok"] and not (ctx["analysis"].get("grounded") and ctx["analysis"].get("simulation_poc")):
        reason = chain_info["reason"]
        print(f"[{AGENT_NAME}] ❌ {reason}.")
        return {
            "agent_id": AGENT_ID, "agent_name": AGENT_NAME, "error": reason,
            "poc_code": honest_not_applicable_poc(
                AGENT_NAME, reason, picked, len(ctx["source_files"] or [])),
            "draft": f"Bridge attempt not applicable: {reason}.",
            "target_file": (picked or {}).get("file", ""),
            "target_function": (picked or {}).get("signature", ""),
            "chain": chain_info["chain"] or str(chain_info["raw_chain"] or ""),
            "chain_id": chain_info["chain_id"],
            "asset_class": chain_info["asset_class"],
            "not_applicable": True, "outcome_kind": "not_applicable",
            "structural_attempt": False,
            **specialist_author_fields(payload, _authored),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    # Grounded-bug gate (Blade, Dec 17): the only PoC emitted is the
    # vetted simulation for a grounded hypothesis. Ungrounded (or no
    # valid simulation) is an honest NO REAL POC UNSURE with what was
    # tried — never an observation template probing an arbitrary
    # address. A grounded simulation needs no contract address.
    poc_code, no_poc_reason, what_tried = specialist_grounded_poc(
        ctx, AGENT_NAME, picked)
    if not poc_code:
        print(f"[{AGENT_NAME}] NO REAL POC: {no_poc_reason}.")
        return {
            "agent_id": AGENT_ID, "agent_name": AGENT_NAME, "agent": AGENT_NAME,
            "error": no_poc_reason,
            "poc_code": no_real_poc_artifact(
                AGENT_NAME, no_poc_reason, picked,
                len(ctx["source_files"] or []), what_tried),
            "draft": f"Bridge NO REAL POC: {no_poc_reason}.",
            "target_file": (picked or {}).get("file", ""),
            "target_function": (picked or {}).get("signature", ""),
            "chain": chain_info["chain"], "chain_id": chain_info["chain_id"],
            "asset_class": chain_info["asset_class"],
            "no_real_poc": True, "outcome_kind": "no_real_poc",
            "what_tried": what_tried, "structural_attempt": False,
            **specialist_author_fields(payload, _authored),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    is_checksummed = validate_eip55_checksum(contract_address) if contract_address else False
    bridge_validation = {
        "is_cross_chain": "bridge" in vulnerability_type.lower() or "cross-chain" in vulnerability_type.lower(),
        "target_contract": contract_address,
        "eip55_compliant": is_checksummed,
        "validated": bool(contract_address and is_checksummed and ("bridge" in vulnerability_type.lower() or "cross-chain" in vulnerability_type.lower())),
    }
    _analysis = ctx["analysis"]
    vulnerability_draft = (
        f"### Grounded bridge finding draft (UNVERIFIED until gates pass)\n\n"
        f"**Target Contract**: `{contract_address or 'none published'}`\n"
        f"**Repository**: {repo_url or 'not provided'}\n"
        f"**Target file/function**: `{_analysis.get('target_file')}` "
        f"`{_analysis.get('target_function')}()` lines "
        f"{_analysis.get('line_start')}-{_analysis.get('line_end')}\n"
        f"**Hypothesis**: {_analysis.get('hypothesis')}\n"
        f"**Impact**: {_analysis.get('impact')}\n"
    )
    result = {
        "agent_id": AGENT_ID, "agent_name": AGENT_NAME,
        "bridge_validation": bridge_validation, "poc_code": poc_code,
        "draft": vulnerability_draft,
        "target_file": (picked or {}).get("file", ""),
        "target_function": (picked or {}).get("signature", ""),
        "function_selector": (picked or {}).get("selector", ""),
        "chain": chain_info["chain"], "chain_id": chain_info["chain_id"],
        "asset_class": chain_info["asset_class"],
        "structural_attempt": False, "grounded": True,
        "what_tried": what_tried,
        **specialist_author_fields(payload, _authored),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    if comms:
        await comms.save_pipeline_log(
            "phase_3_bridge",
            f"Bridge specialist analysis complete. Contract: {contract_address or 'None'}, PoC length: {len(poc_code)} bytes"
        )
    
    print(f"[{AGENT_NAME}] Bridge analysis complete.")
    return result


async def main():
    from core.bounty_comms import BountyComms
    comms = BountyComms(AGENT_ID, AGENT_NAME)
    await comms.startup()
    
    context = {
        # TEST ONLY demo payload (fix #11 A-L7): not a real finding.
        "bounty": {"bounty_title": "Test Base Bridge Vulnerability (TEST ONLY — not a real finding)"},
        "repo_url": "https://github.com/test/bridge",
        "vulnerability_type": "cross-chain_bridge",
        "target": {"contract_address": "0x4200000000000000000000000000000000000010", "chain": "base"}
    }
    result = await run(comms, context)
    print(f" -> Bridge PoC generated: {len(result.get('poc_code', ''))} bytes")
    await comms.shutdown()


if __name__ == "__main__":
    asyncio.run(main())


def pick_from_dataset(bounties, dataset=None):
    """Specialist role (Blade Dec 26): receives the WHOLE Scanner
    dataset (agents 2-8), verifies every program, picks its own
    work. Accountant (7th specialist) gets dataset, assigns nothing to others."""
    from core.role_pipeline import specialist_verify_and_pick
    result = specialist_verify_and_pick(bounties, dataset)
    mine = [p for p in result["picks"]
            if p.get("picked_by_agent_id") == AGENT_ID]
    return {"agent_id": AGENT_ID, "agent_name": AGENT_NAME,
            "dataset_hash": result["dataset_hash"],
            "dataset_program_count": len(
                result["dataset"].get("programs") or []),
            "recipient_agent_ids": result["recipient_agent_ids"],
            "accountant_recipient": True,
            "verified_program_ids": [
                v["bounty_id"] for v in result["picks"]],
            "picked": mine,
            "all_picks": result["picks"]}
