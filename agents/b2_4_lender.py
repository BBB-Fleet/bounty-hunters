"""
agents/b2_4_lender.py
BBB Fleet 2 'bounty-hunters' - Agent 4: B2 Lender Specialist

Specialty: DeFi Lending & Price Oracle Vulnerability Analysis.
Generates a standalone Proof-of-Concept Python script that queries real on-chain
state on the target's named EVM chain via JSON-RPC HTTPS endpoints,
asserting against reality
without invented synthetic constants.
"""

import os
import sys
import json
import asyncio
from datetime import datetime, timezone
from typing import Dict, Any, Optional, List

try:
    from core.bounty_comms import BountyComms
except ImportError:
    # Fallback for standalone execution or testing environments
    class BountyComms:
        def __init__(self, agent_id: int, agent_name: str):
            self.agent_id = agent_id
            self.agent_name = agent_name
        async def startup(self):
            pass
        async def shutdown(self):
            pass
        async def save_pipeline_log(self, phase: str, message: str):
            pass

AGENT_ID = 4
AGENT_NAME = "B2 Lender Specialist"

try:
    from agents.b2_3_bridge import (extract_specialist_context,
                                    honest_no_target_poc, pick_structural_function,
                                    resolve_evm_chain, honest_not_applicable_poc,
                                    evm_rpc_poc_block, strip_internal_residue,
                                    rpc_url_for_chain_info)
except ImportError:
    from b2_3_bridge import (extract_specialist_context,
                             honest_no_target_poc, pick_structural_function,
                             resolve_evm_chain, honest_not_applicable_poc,
                                    evm_rpc_poc_block, strip_internal_residue,
                                    rpc_url_for_chain_info)


def get_alchemy_url(chain_info: dict = None) -> str:
    """RPC URL for a resolved chain (resolve_evm_chain); '' if unresolved.
    Never defaults to Base or any other chain."""
    return rpc_url_for_chain_info(chain_info)


def simulate_liquidation_math(
    collateral_amount: float,
    borrow_amount: float,
    collateral_price: float,
    borrow_price: float = None,
    liquidation_threshold: float = None,
    liquidation_penalty: float = None,
) -> Dict[str, Any]:
    """
    Computes real liquidation metrics (health factor, max borrow capacity, and liquidation profit)
    operating purely on REAL fetched on-chain values. No hardcoded or synthetic demo values.
    """
    # No invented defaults (fix #12): threshold/penalty/prices must come
    # from the real protocol/source; absent them, no HF is computed.
    if (collateral_price <= 0 or not borrow_price or borrow_price <= 0
            or liquidation_threshold is None or liquidation_penalty is None):
        return {
            "collateral_value_usd": 0.0,
            "borrow_value_usd": 0.0,
            "max_borrow_usd": 0.0,
            "health_factor": 0.0,
            "is_liquidatable": False,
            "liquidation_profit_usd": 0.0,
        }

    collateral_value = collateral_amount * collateral_price
    borrow_value = borrow_amount * borrow_price

    if borrow_value == 0:
        health_factor = float("inf")
        is_liquidatable = False
    else:
        health_factor = (collateral_value * liquidation_threshold) / borrow_value
        is_liquidatable = health_factor < 1.0

    max_borrow = collateral_value * liquidation_threshold
    liquidation_profit = 0.0
    if is_liquidatable:
        seized_value = min(
            collateral_value, borrow_value * (1.0 + liquidation_penalty)
        )
        liquidation_profit = max(0.0, seized_value - borrow_value)

    return {
        "collateral_value_usd": collateral_value,
        "borrow_value_usd": borrow_value,
        "max_borrow_usd": max_borrow,
        "health_factor": health_factor,
        "is_liquidatable": is_liquidatable,
        "liquidation_profit_usd": liquidation_profit,
    }


def generate_defi_poc(
    target_file: str = "",
    contract_address: str = "",
    source_files: Optional[List[Dict[str, Any]]] = None,
    target_function: str = "",
    function_selector: str = "",
    picked: dict = None,
    chain_info: dict = None,
) -> str:
    """
    Generates a STANDALONE Python script string that Agent 8 Watchdog writes to sandbox
    and executes via subprocess.

    Requirements enforced in the generated PoC:
    1. Resolves the named chain's RPC at runtime (Alchemy subdomain +
       ALCHEMY_API_KEY when available, else the chain's public RPC) and
       grounds on eth_chainId + eth_getCode before observations. Without a
       resolved chain, returns the honest not-applicable artifact.
    2. Uses stdlib (urllib.request + json) with zero external dependencies.
    3. Confirms deployed bytecode via `eth_getCode`.
    4. Queries real on-chain pool/oracle state via `eth_call` and `eth_getStorageAt`.
    5. Asserts against real on-chain conditions (a liquidatable health
       factor computed from fetched reserves and a real oracle price).
       No other pass exists: an unreadable price is NO SIGNAL (exit 1),
       never a vulnerability (fix #11 A-H4).
    6. Exits 0 ONLY if a real vulnerability condition holds; exits 1 otherwise or if target data is missing.
    7. Logs every observed value with its TRUE unit (fix #11 A-M4):
       reserves are token units, an oracle price is in feed decimals,
       a grounded function's return is a raw uint256 — none of these
       is a wei transfer and none is labelled "wei". Values obtained
       from RPC are also emitted as structured `RPC_VALUE` lines so
       the Accountant's math gate can validate them as typed values
       (fix #11 A-M3); free-text amounts are never evidence.
    8. When the source analysis grounded a target function (fix #9),
       calls its real selector and logs the integer result.
    """
    if not chain_info or not chain_info.get("ok"):
        return honest_not_applicable_poc(
            AGENT_NAME,
            (chain_info or {}).get("reason")
            or "chain unknown/not EVM: no resolved chain supplied",
            picked)
    _rpc_block = evm_rpc_poc_block(chain_info)
    _chain = chain_info["chain"]
    poc_script = f'''#!/usr/bin/env python3
"""
Standalone DeFi Lending / Oracle Vulnerability Proof-of-Concept
Target File: {target_file or "N/A"}
Target Address: {contract_address or "N/A"}

Executed by Agent 8 Watchdog in sandbox environment.
Fetches real on-chain state on chain {_chain} via JSON-RPC and verifies potential vulnerabilities.
Exits 0 ONLY if vulnerability condition holds on real chain state; exits 1 otherwise.
"""

import os
import sys
import json
import re
import urllib.request
import urllib.error
from datetime import datetime, timezone

TARGET_FILE = {json.dumps(target_file)}
TARGET_CONTRACT_ADDRESS = {json.dumps(contract_address)}
TARGET_FUNCTION = {json.dumps(target_function)}
FUNCTION_SELECTOR = {json.dumps(function_selector or (picked or {}).get("selector", ""))}
FUNCTION_CALLDATA = {json.dumps((picked or {}).get("calldata", ""))}

{_rpc_block}
def rpc_call(rpc_url: str, method: str, params: list) -> dict:
    payload = json.dumps({{
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params
    }}).encode('utf-8')
    
    req = urllib.request.Request(
        rpc_url,
        data=payload,
        headers={{"Content-Type": "application/json", "User-Agent": "PoC-Verifier/1.0"}}
    )
    
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = resp.read().decode('utf-8')
            res = json.loads(body)
            if "error" in res:
                raise RuntimeError(f"RPC Error: {{res['error']}}")
            return res.get("result")
    except Exception as e:
        raise RuntimeError(f"HTTP/RPC call failed: {{e}}")

def decode_address(hex_str: str) -> str:
    if not hex_str or hex_str == "0x" or len(hex_str) < 42:
        return ""
    clean = hex_str.replace("0x", "")
    return "0x" + clean[-40:]

def decode_uint256(hex_str: str) -> int:
    if not hex_str or hex_str == "0x":
        return 0
    try:
        return int(hex_str, 16)
    except ValueError:
        return 0

def main():
    print("[*] Agent 4 Lender PoC: Fetching real on-chain state...")
    
    rpc_url = rpc_url_for_chain()
    if not rpc_url:
        print("[!] ERROR: No RPC endpoint available for the named chain.")
        sys.exit(1)
        
    contract_addr = TARGET_CONTRACT_ADDRESS or os.environ.get("TARGET_CONTRACT_ADDRESS", "")
    if not contract_addr or not re.match(r"^0x[a-fA-F0-9]{{40}}$", contract_addr):
        print(f"[!] ERROR: Target contract address missing or invalid EVM address format: '{{contract_addr}}'")
        sys.exit(1)
        
    print(f"[*] Target Contract: {{contract_addr}}")
    print(f"[*] Connecting to {{CHAIN}} RPC...")
    
    # 0. Ground on the named chain before any observation.
    try:
        code = assert_chain_grounding(rpc_url, contract_addr)
    except Exception as e:
        print(f"[!] ERROR: chain grounding failed: {{e}}")
        sys.exit(1)

    assert len(code) > 2, "target has no deployed bytecode"
    bytecode_size = (len(code) - 2) // 2
    print(f"[+] Confirmed contract deployed on-chain (bytecode size: {{bytecode_size}} bytes).")
    
    # 2. Read oracle / pool state (eth_getStorageAt reads were removed
    # with the storage-slot oracle fallback, fix #11 A-H4: nothing in
    # this PoC consumes storage slots anymore).
            
    # Query common oracle view functions via eth_call
    # oracle(): 0x7dc0d1d0, priceOracle(): 0x2630c12f, getOracle(): 0x833b1fce
    oracle_address = ""
    for selector in ["0x7dc0d1d0", "0x2630c12f", "0x833b1fce"]:
        try:
            res = rpc_call(rpc_url, "eth_call", [{{"to": contract_addr, "data": selector}}, "latest"])
            if res and res != "0x" and len(res) >= 66:
                addr = decode_address(res)
                if addr and addr != "0x0000000000000000000000000000000000000000":
                    oracle_address = addr
                    break
        except Exception:
            pass
            
    # Fix #11 (A-H4): the old storage-slot fallback is deleted here —
    # the first address sitting in slots 0–4 may be an owner, an
    # implementation, a token, or any stored address, not an oracle.
    # No getter answer -> no oracle -> no signal (exit 1 below).

    print(f"[*] Identified Oracle Address: {{oracle_address or 'None'}}")
    
    # 3. Read reserves / price metrics via eth_call
    collateral_reserve = 0
    borrow_reserve = 0
    try:
        # getReserves() selector 0x0902f1ac
        reserves_raw = rpc_call(rpc_url, "eth_call", [{{"to": contract_addr, "data": "0x0902f1ac"}}, "latest"])
        if reserves_raw and len(reserves_raw) >= 130:
            collateral_reserve = decode_uint256("0x" + reserves_raw[2:66])
            borrow_reserve = decode_uint256("0x" + reserves_raw[66:130])
    except Exception:
        pass

    # True units (fix #11 A-M4): reserves are token units, not wei.
    # Structured RPC_VALUE lines carry the typed values for the math gate.
    print(f"[*] collateral reserve (token units): {{collateral_reserve}}")
    print("RPC_VALUE " + json.dumps({{"method": "eth_call", "kind": "token_units", "value": collateral_reserve}}))
    print(f"[*] borrow reserve (token units): {{borrow_reserve}}")
    print("RPC_VALUE " + json.dumps({{"method": "eth_call", "kind": "token_units", "value": borrow_reserve}}))

    # Grounded function call (fix #9): the source analysis identified a
    # real function in the fetched source; call its selector and log the
    # integer result. A revert/empty result is "no signal", not a pass.
    if FUNCTION_SELECTOR:
        try:
            fn_res = rpc_call(rpc_url, "eth_call", [{{"to": contract_addr, "data": FUNCTION_CALLDATA or FUNCTION_SELECTOR}}, "latest"])
            print("STRUCTURAL_PROBE " + json.dumps({{"function": TARGET_FUNCTION, "calldata": FUNCTION_CALLDATA or FUNCTION_SELECTOR, "result": fn_res if isinstance(fn_res, str) else None, "outcome": "returned" if isinstance(fn_res, str) and fn_res != "0x" else "reverted_or_empty"}}))
            fn_int = decode_uint256(fn_res) if fn_res and len(fn_res) >= 66 else 0
            # True unit: a raw uint256 return value, NOT wei (fix #11 A-M4).
            print(f"[*] Function {{TARGET_FUNCTION}}() returned raw uint256 value: {{fn_int}}")
            print("RPC_VALUE " + json.dumps({{"method": "eth_call", "kind": "raw_uint256", "value": fn_int}}))
        except Exception:
            pass

    # No pass condition from read-only data (fix #12): the old PoC
    # computed a "health factor" from pool reserves with an ASSUMED
    # 0.8 liquidation threshold, assumed 1e18 reserve decimals and a
    # guessed price scaling, then exited 0 as a confirmed liquidation
    # vulnerability. Reserves are not a borrower position and none of
    # those constants came from the target. Oracle/price/reserve reads
    # above are observations; without a real position + protocol
    # threshold from source, nothing is demonstrated. Exit 1.
    if oracle_address:
        for p_sel in ["0x98d5fdca", "0x50d25bcd", "0xfeaf968c"]:
            try:
                p_res = rpc_call(rpc_url, "eth_call", [{{"to": oracle_address, "data": p_sel}}, "latest"])
                if p_res and p_res != "0x":
                    val = decode_uint256(p_res[:66] if len(p_res) >= 66 else p_res)
                    if val > 0:
                        print(f"[*] oracle price observation (feed decimals, scale unknown): {{val}}")
                        print("RPC_VALUE " + json.dumps({{"method": "eth_call", "kind": "price_feed", "value": val}}))
                        break
            except Exception:
                pass
    else:
        print("[!] No oracle getter answered: no oracle established, no signal.")
    print("[-] FAIL: no oracle/lending vulnerability demonstrated (read-only observations only).")
    sys.exit(1)

if __name__ == "__main__":
    main()
'''
    return strip_internal_residue(poc_script)


def generate_draft_writeup(
    target_file: str,
    contract_address: str,
    source_files: Optional[List[Dict[str, Any]]] = None,
    analysis: Optional[Dict[str, Any]] = None,
    chain: str = "",
) -> str:
    """
    Generates a structured markdown writeup summarizing the on-chain DeFi lending & oracle findings.
    Fix #9: when the source analysis grounded a real file/function, the
    draft cites it (still UNVERIFIED until the PoC demonstrates it).
    Fix #11 (A-L5): the chain comes from the target/program, never a
    hardcoded "Base Mainnet", and the draft no longer asserts
    verification before the PoC runs.
    """
    analysis = analysis or {}
    if analysis.get("grounded"):
        target_line = (
            f"**Target File:** `{analysis.get('target_file')}`\n"
            f"**Target Function:** `{analysis.get('target_function')}()` "
            f"(lines {analysis.get('line_start')}-{analysis.get('line_end')})\n"
            f"**Hypothesis:** {analysis.get('hypothesis')}\n"
        )
    else:
        target_line = f"**Target File:** `{target_file or 'N/A'}`\n"
    return f"""# Security Analysis: DeFi Lending & Oracle Verification Report

{target_line}**Contract Address:** `{contract_address or "N/A"}`
**Chain:** {chain or "unknown"}
**Auditor Agent:** {AGENT_NAME} (ID: {AGENT_ID})
**Timestamp:** {datetime.now(timezone.utc).isoformat()}

---

## Executive Summary
This report describes the on-chain checks the PoC will perform on the target lending pool and price oracle infrastructure; nothing here is verified until the PoC exits 0.
Synthetic estimates and fake figures have been replaced with direct HTTPS JSON-RPC queries against the chain above.

## Verification Methodology
The PoC probes the real function named above (from function_inventory/fetched
source) on the real target address, and observes oracle getters, reserves and
price feeds via `eth_call`. Read-only observations are never a pass: no health
factor is computed from assumed thresholds/decimals, and no vulnerability is
claimed until a PoC demonstrates one.
"""


async def run(
    comms: Optional[Any] = None, context: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """
    Main entrypoint for B2 Lender Specialist agent.

    Expected payload keys in context:
      - context.get('target', {}) (may hold 'target_file', 'contract_address')
      - context.get('intel', {}).get('repo_data', {}).get('source_files', [])
      - context.get('repo_url', '')

    Returns dictionary containing at least:
      - 'agent' / 'agent_name'
      - 'poc_code' (standalone PoC string)
      - 'draft' (audit writeup)
      - 'target_file'
      - 'timestamp'
    """
    context = context or {}
    ctx = extract_specialist_context(context)
    target, intel, analysis = ctx["target"], ctx["intel"], ctx["analysis"]
    source_files = ctx["source_files"]
    picked = pick_structural_function(
        ctx, keywords=("borrow", "liquidat", "oracle", "price", "supply",
                       "repay", "collateral", "health", "redeem"))
    target_file = target.get("target_file", "") or analysis.get("target_file", "") \
        or (picked or {}).get("file", "")
    contract_address = ctx["contract_address"]
    chain_info = resolve_evm_chain(ctx)
    chain = chain_info["chain"] or ctx["chain"] or "unknown"
    if not chain_info["ok"]:
        reason = chain_info["reason"]
        return {
            "agent": AGENT_NAME, "agent_name": AGENT_NAME, "error": reason,
            "poc_code": honest_not_applicable_poc(
                AGENT_NAME, reason, picked, len(source_files or [])),
            "draft": f"Lender attempt not applicable: {reason}.",
            "target_file": target_file,
            "target_function": (picked or {}).get("signature", ""),
            "chain": chain_info["chain"] or str(chain_info["raw_chain"] or ""),
            "chain_id": chain_info["chain_id"],
            "asset_class": chain_info["asset_class"],
            "not_applicable": True, "structural_attempt": True,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    if not contract_address:
        reason = ("No in-scope target contract address provided"
                  + (f"; real function {picked['signature']} from "
                     f"{picked['file'] or picked['origin']} could not be probed"
                     if picked else "; no source function available either"))
        return {
            "agent": AGENT_NAME, "agent_name": AGENT_NAME, "error": reason,
            "poc_code": honest_no_target_poc(AGENT_NAME, reason, picked,
                                             len(source_files or [])),
            "draft": f"Lender structural attempt not executed: {reason}.",
            "target_file": target_file,
            "target_function": (picked or {}).get("signature", ""),
            "structural_attempt": True,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    # Generate standalone PoC script string (exits 1 if target is missing)
    poc_code = generate_defi_poc(
        target_file=target_file,
        contract_address=contract_address,
        source_files=source_files,
        target_function=(picked or {}).get("signature") or analysis.get("target_function", ""),
        function_selector=analysis.get("function_selector", ""),
        picked=picked, chain_info=chain_info,
    )

    # Generate writeup draft
    draft = generate_draft_writeup(
        target_file=target_file,
        contract_address=contract_address,
        source_files=source_files,
        analysis=analysis,
        chain=chain,
    )

    log_msg = f"Generated DeFi lending/oracle PoC for target file: '{target_file}' (Address: '{contract_address}')"
    if comms and hasattr(comms, "save_pipeline_log"):
        await comms.save_pipeline_log("phase_3_lender", log_msg)

    timestamp = datetime.now(timezone.utc).isoformat()

    return {
        "agent": AGENT_NAME,
        "agent_name": AGENT_NAME,
        "poc_code": poc_code,
        "draft": draft,
        "target_file": target_file,
        "target_function": (picked or {}).get("signature", ""),
        "function_selector": (picked or {}).get("selector", ""),
        "chain": chain_info["chain"], "chain_id": chain_info["chain_id"],
        "asset_class": chain_info["asset_class"],
        "structural_attempt": True,
        "timestamp": timestamp,
    }


async def main():
    comms = BountyComms(AGENT_ID, AGENT_NAME)
    await comms.startup()
    try:
        # TEST ONLY demo call (fix #11 A-L7): no target supplied, so
        # run() refuses with an error — that refusal is the demo.
        context = {}
        result = await run(comms, context)
        print(
            json.dumps(
                {
                    "agent": result.get("agent"),
                    "test_only": True,
                    "target_file": result.get("target_file"),
                    "timestamp": result.get("timestamp"),
                    "poc_code_length": len(result.get("poc_code", "")),
                },
                indent=2,
            )
        )
    finally:
        await comms.shutdown()


if __name__ == "__main__":
    asyncio.run(main())
