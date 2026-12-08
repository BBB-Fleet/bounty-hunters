"""
BBB Fleet 2: Bounty Hunters — Agent 3: Bridge (Cross-Chain Specialist)
========================================================================
Phase 3 agent. Domain specialist for multi-chain bridges. Validates 
cross-chain messaging payloads, EIP-55 checksumming, and bridge contracts.
Generates PoC scripts targeting live Base mainnet via Alchemy JSON-RPC.
"""

import asyncio
import json
import os
import re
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


def generate_bridge_poc(contract_address: str, bounty_title: str = "") -> str:
    """
    Generates a Python/JSON-RPC PoC script that queries live Base mainnet state via Alchemy.
    The PoC performs REAL on-chain assertions (code exists, balance/storage checks) and
    exits 0 ONLY on a demonstrated unauthorized state change. Read-only
    observations (a zero storage slot, a balance) are never a pass
    (fix #11 A-H3 — the slot-0-zero pass is deleted): this PoC reports
    what it observed and exits 1 unless a future version demonstrates
    an unauthorized state change.
    Exits 1 otherwise or if contract address is missing.
    """
    return f"""# Sandbox Bridge Exploit PoC — Live Chain Verification
# Target Contract: {contract_address or 'MISSING'}
# Bounty: {bounty_title or 'Cross-Chain Bridge Vulnerability'}

import os
import sys
import json
import urllib.request

TARGET_CONTRACT = "{contract_address}"

def get_alchemy_rpc_url() -> str:
    \"\"\"Resolves Base Mainnet Alchemy RPC URL from environment variables.\"\"\"
    keys = [
        os.getenv("ALCHEMY_API_KEY"),
        os.getenv("ALCHEMY_API_KEY_1"),
        os.getenv("ALCHEMY_API_KEY_2"),
        os.getenv("ALCHEMY_API_KEY_3"),
    ]
    key = next((k for k in keys if k), None)
    if not key:
        print("[!] ERROR: ALCHEMY_API_KEY not found in environment.")
        return ""
    return f"https://base-mainnet.g.alchemy.com/v2/{{key}}"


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
        headers={{"Content-Type": "application/json", "User-Agent": "BBB-Bridge-PoC/1.0"}}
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
    Fetches real Base mainnet contract state via Alchemy JSON-RPC:
    1. Verifies contract bytecode (eth_getCode != '0x').
    2. Reads on-chain ETH balance (eth_getBalance).
    3. Reads contract storage slot 0 for bridge pause / owner state (eth_getStorageAt).
    Asserts real vulnerability condition without hardcoded values.
    \"\"\"
    if not TARGET_CONTRACT or len(TARGET_CONTRACT) != 42 or not TARGET_CONTRACT.startswith("0x"):
        print("[!] ERROR: Missing or invalid TARGET_CONTRACT address. Cannot verify.")
        return False

    rpc_url = get_alchemy_rpc_url()
    if not rpc_url:
        print("[!] ERROR: Could not resolve Alchemy RPC endpoint.")
        return False

    print(f"[*] Connecting to Base Mainnet RPC for contract: {{TARGET_CONTRACT}}")

    # 1. Fetch Bytecode to confirm contract deployment
    code = json_rpc_call(rpc_url, "eth_getCode", [TARGET_CONTRACT, "latest"])
    if not code or code in ("0x", "0x0"):
        print(f"[!] FAIL: Target address {{TARGET_CONTRACT}} has no contract bytecode on Base.")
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
    # Invariant A: Contract MUST have deployed bytecode on Base
    assert code != "0x" and len(code) > 2, "Contract has no deployed bytecode"

    # No read-only pass condition exists (fix #11 A-H3): storage slot 0
    # being all zeros — with no owner() check at all — is not a
    # vulnerability. Any contract whose first storage slot happens to
    # be zero would have passed. A pass requires a demonstrated
    # unauthorized state change, which read-only RPC calls cannot show.
    # Report the observation and exit 1.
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
"""


async def run(comms=None, context: dict = None) -> dict:
    """
    Fleet 2 Standard Agent Entrypoint.
    Executes Phase 3 Bridge Specialist analysis and generates PoC.
    """
    print(f"[{AGENT_NAME}] Phase 3: BRIDGE SPECIALIST analysis started...")
    
    payload = context or {}
    bounty = payload.get("bounty", {})
    bounty_title = bounty.get("bounty_title", "Bridge Analysis")
    repo_url = payload.get("repo_url", "")
    vulnerability_type = payload.get("vulnerability_type", "")
    
    # Extract real target contract address
    contract_address = extract_target_contract(payload)

    # No target, no PoC (fix #11 A-M11 — mirrors the Minter): the other
    # specialists used to emit a full PoC + draft for an empty target.
    if not contract_address:
        print(f"[{AGENT_NAME}] ❌ No target contract address — cannot generate a PoC.")
        return {
            "agent_id": AGENT_ID,
            "agent_name": AGENT_NAME,
            "error": "No target contract/program address provided",
            "timestamp": datetime.utcnow().isoformat(),
        }

    # Validate address if present
    is_checksummed = validate_eip55_checksum(contract_address) if contract_address else False
    
    bridge_validation = {
        "is_cross_chain": "bridge" in vulnerability_type.lower() or "cross-chain" in vulnerability_type.lower(),
        "target_contract": contract_address,
        "eip55_compliant": is_checksummed,
        "validated": bool(contract_address),
    }
    
    # Generate PoC using real JSON-RPC queries
    poc_code = generate_bridge_poc(contract_address, bounty_title)
    
    vulnerability_draft = (
        f"### Phase 3 Bridge Vulnerability Draft: {bounty_title}\n\n"
        f"**Target Contract**: `{contract_address}`\n"
        f"**Repository**: {repo_url}\n"
        f"**Category**: Multi-Chain Bridge / Cross-Chain Messaging\n\n"
        f"#### Vulnerability Analysis:\n"
        f"1. **EIP-55 Compliance**: Address checksum status = {is_checksummed}.\n"
        f"2. **On-chain observation**: Generated PoC directly queries Base mainnet RPC via Alchemy (`eth_getCode`, `eth_getBalance`, `eth_getStorageAt`) "
        f"and reports what it observes. Read-only observations are never a pass: no vulnerability is claimed here beyond what the PoC demonstrates, "
        f"and a zero storage slot is not a vulnerability."
    )
    
    result = {
        "agent_id": AGENT_ID,
        "agent_name": AGENT_NAME,
        "bridge_validation": bridge_validation,
        "poc_code": poc_code,
        "draft": vulnerability_draft,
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
        "target": {"contract_address": "0x4200000000000000000000000000000000000010"}
    }
    result = await run(comms, context)
    print(f" -> Bridge PoC generated: {len(result.get('poc_code', ''))} bytes")
    await comms.shutdown()


if __name__ == "__main__":
    asyncio.run(main())
