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
from datetime import datetime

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


def honest_no_target_poc(agent_name, reason, picked=None, source_count=0):
    """Non-empty PoC artifact for a truly un-aimable attempt.

    It states what was missing, names the real function it would have
    aimed at (if source supplied one), and exits 1 via a real assert on
    the missing target — stored and denied, never a pass.
    """
    fn = (picked or {}).get("signature") or ""
    fn_file = (picked or {}).get("file") or ""
    return f'''#!/usr/bin/env python3
"""Honest no-target PoC artifact ({agent_name}).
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
    return f'''#!/usr/bin/env python3
"""Not-applicable PoC artifact.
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
    print("RPC_VALUE " + json.dumps({{"method": "eth_chainId",
                                      "kind": "chain_id",
                                      "value": actual_chain_id}}))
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


def generate_bridge_poc(contract_address: str, bounty_title: str = "", picked: dict = None, chain_info: dict = None) -> str:
    """
    Generates a Python/JSON-RPC PoC script that queries live state on the
    target's named EVM chain (chain_info from resolve_evm_chain). Without a
    resolved chain it returns the honest not-applicable artifact.
    The PoC performs REAL on-chain assertions (code exists, balance/storage checks) and
    exits 0 ONLY on a demonstrated unauthorized state change. Read-only
    observations (a zero storage slot, a balance) are never a pass
    (fix #11 A-H3 — the slot-0-zero pass is deleted): this PoC reports
    what it observed and exits 1 unless a future version demonstrates
    an unauthorized state change.
    Exits 1 otherwise or if contract address is missing.
    """
    if not chain_info or not chain_info.get("ok"):
        return honest_not_applicable_poc(
            AGENT_NAME,
            (chain_info or {}).get("reason")
            or "chain unknown/not EVM: no resolved chain supplied",
            picked)
    _picked = picked or {}
    _rpc_block = evm_rpc_poc_block(chain_info)
    _chain = chain_info["chain"]
    _sig = json.dumps(_picked.get("signature", ""))
    _file = json.dumps(_picked.get("file", ""))
    _calldata = json.dumps(_picked.get("calldata", ""))
    return strip_internal_residue(f"""# Bridge PoC — live chain verification on chain: {_chain}
# Target Contract: {contract_address or 'MISSING'}
# Bounty: {bounty_title or 'unknown (not provided)'}

import os
import sys
import json
import urllib.request

TARGET_CONTRACT = "{contract_address}"
TARGET_FUNCTION = {_sig}
TARGET_FUNCTION_FILE = {_file}
FUNCTION_CALLDATA = {_calldata}

{_rpc_block}
def json_rpc_call(url: str, method: str, params: list):
    \"\"\"Executes raw JSON-RPC call over HTTPS using urllib.\"\"\"
    payload = json.dumps({{
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params
    }}).encode("utf-8")
    
    req = urllib.request.Request(
        url,
        data=payload,
        headers={{"Content-Type": "application/json", "User-Agent": "PoC-Verifier/1.0"}}
    )
    
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            res = json.loads(response.read().decode("utf-8"))
            if "error" in res:
                print(f"[!] RPC Error: {{res['error']}}")
                return None
            return res.get("result")
    except Exception as e:
        print(f"[!] HTTP/RPC Request failed: {{e}}")
        return None


def verify_bridge_vulnerability() -> bool:
    \"\"\"
    Fetches real contract state on the named chain via JSON-RPC:
    0. Grounds on the named chain (eth_chainId + eth_getCode asserts).
    1. Verifies contract bytecode (eth_getCode != '0x').
    2. Reads on-chain ETH balance (eth_getBalance).
    3. Reads contract storage slot 0 for bridge pause / owner state (eth_getStorageAt).
    Asserts real vulnerability condition without hardcoded values.
    \"\"\"
    if not TARGET_CONTRACT or len(TARGET_CONTRACT) != 42 or not TARGET_CONTRACT.startswith("0x"):
        print("[!] ERROR: Missing or invalid TARGET_CONTRACT address. Cannot verify.")
        return False

    rpc_url = rpc_url_for_chain()
    if not rpc_url:
        print("[!] ERROR: No RPC endpoint available for the named chain.")
        return False

    print(f"[*] Connecting to {{CHAIN}} RPC for contract: {{TARGET_CONTRACT}}")

    # 0. Ground on the named chain before any observation.
    try:
        code = assert_chain_grounding(rpc_url, TARGET_CONTRACT)
    except Exception as e:
        print(f"[!] FAIL: chain grounding failed: {{e}}")
        return False
    print(f"[+] Bytecode confirmed (len={{len(code)}} chars)")

    # 2. Fetch real ETH balance on-chain
    balance_hex = json_rpc_call(rpc_url, "eth_getBalance", [TARGET_CONTRACT, "latest"])
    if balance_hex is None:
        print("[!] FAIL: Could not query ETH balance.")
        return False
    
    balance_wei = int(balance_hex, 16)
    # Integer wei only (fix #11 A-M10): the old `:.6f` ETH rendering
    # guaranteed a decimal in the log, which the math gate then read as
    # a non-integer wei amount and failed on every Bridge PoC. The
    # balance is genuinely wei, so it is logged as an integer wei
    # amount plus a structured RPC_VALUE line for the math gate.
    print(f"[+] Live Contract ETH Balance: {{balance_wei}} wei")
    print("RPC_VALUE " + json.dumps({{"method": "eth_getBalance", "kind": "wei", "value": balance_wei}}))

    # 3. Read Storage Slot 0 for Access Control / State Flags
    storage_slot_0 = json_rpc_call(rpc_url, "eth_getStorageAt", [TARGET_CONTRACT, "0x0", "latest"])
    if storage_slot_0 is None:
        print("[!] FAIL: Could not read storage slot 0.")
        return False
    print(f"[+] Storage Slot 0: {{storage_slot_0}}")

    # 4. On-chain Invariant & Vulnerability Assertions against REALITY
    # Invariant A: Contract MUST have deployed bytecode on the named chain
    assert code != "0x" and len(code) > 2, "Contract has no deployed bytecode"

    # No read-only pass condition exists (fix #11 A-H3): storage slot 0
    # being all zeros — with no owner() check at all — is not a
    # vulnerability. Any contract whose first storage slot happens to
    # be zero would have passed. A pass requires a demonstrated
    # unauthorized state change, which read-only RPC calls cannot show.
    # Report the observation and exit 1.
    # Structural probe (fix #12): call the REAL function picked from
    # function_inventory/fetched source on the real target, log the
    # outcome honestly. eth_call success/revert alone is NOT a
    # vulnerability (permissionless functions exist by design).
    if FUNCTION_CALLDATA:
        probe = json_rpc_call(rpc_url, "eth_call",
                              [{{"to": TARGET_CONTRACT, "data": FUNCTION_CALLDATA}}, "latest"])
        print("STRUCTURAL_PROBE " + json.dumps({{
            "function": TARGET_FUNCTION, "file": TARGET_FUNCTION_FILE,
            "calldata": FUNCTION_CALLDATA,
            "result": probe if isinstance(probe, str) else None,
            "outcome": "returned" if isinstance(probe, str) and probe != "0x" else "reverted_or_empty",
        }}))
        if isinstance(probe, str) and len(probe) == 66:
            print("RPC_VALUE " + json.dumps({{"method": "eth_call", "kind": "raw_uint256",
                                              "value": int(probe, 16)}}))
    else:
        print("[*] No real function/calldata from source or inventory to probe.")

    print(f"[*] Analysis: StorageSlot0={{storage_slot_0}}, Balance={{balance_wei}} wei")
    print("[!] FAIL: Invariants held; no unauthorized state change demonstrated.")
    return False


if __name__ == "__main__":
    try:
        success = verify_bridge_vulnerability()
        sys.exit(0 if success else 1)
    except Exception as e:
        print(f"[!] Exception during PoC execution: {{e}}")
        sys.exit(1)
""")


async def run(comms=None, context: dict = None) -> dict:
    """
    Fleet 2 Standard Agent Entrypoint.
    Executes Phase 3 Bridge Specialist analysis and generates PoC.
    """
    print(f"[{AGENT_NAME}] Phase 3: BRIDGE SPECIALIST analysis started...")
    
    payload = context or {}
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
    if not chain_info["ok"]:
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
            "not_applicable": True, "structural_attempt": True,
            "timestamp": datetime.utcnow().isoformat(),
        }
    # Every attempt writes a PoC (fix #12): with no real address, return
    # an honest error PLUS the artifact, aimed at the real picked
    # function when source supplied one. Nothing is invented.
    if not contract_address:
        reason = ("No in-scope target contract address provided"
                  + (f"; real function {picked['signature']} from "
                     f"{picked['file'] or picked['origin']} could not be probed"
                     if picked else "; no source function available either"))
        print(f"[{AGENT_NAME}] ❌ {reason}.")
        return {
            "agent_id": AGENT_ID, "agent_name": AGENT_NAME, "error": reason,
            "poc_code": honest_no_target_poc(AGENT_NAME, reason, picked,
                                             len(ctx["source_files"] or [])),
            "draft": f"Bridge structural attempt not executed: {reason}.",
            "target_file": (picked or {}).get("file", ""),
            "target_function": (picked or {}).get("signature", ""),
            "structural_attempt": True,
            "timestamp": datetime.utcnow().isoformat(),
        }
    is_checksummed = validate_eip55_checksum(contract_address)
    bridge_validation = {
        "is_cross_chain": "bridge" in vulnerability_type.lower() or "cross-chain" in vulnerability_type.lower(),
        "target_contract": contract_address,
        "eip55_compliant": is_checksummed,
        "validated": bool(contract_address),
    }
    poc_code = generate_bridge_poc(contract_address, bounty_title, picked, chain_info)
    vulnerability_draft = (
        f"### Phase 3 Bridge Structural Attempt: {bounty_title}\n\n"
        f"**Target Contract**: `{contract_address}`\n"
        f"**Repository**: {repo_url or 'not provided'}\n"
        f"**Real function probed**: `{(picked or {}).get('signature') or 'none from source/inventory'}`"
        f" in `{(picked or {}).get('file') or 'unknown file'}` "
        f"(analysis grounded: {bool(ctx['analysis'].get('grounded'))})\n\n"
        f"Read-only observations are never a pass: no vulnerability is claimed "
        f"beyond what the PoC demonstrates, and a zero storage slot is not a vulnerability."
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
        "structural_attempt": True,
        "timestamp": datetime.utcnow().isoformat(),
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
