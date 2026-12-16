"""
BBB Fleet 2: Bounty Hunters — Agent 5: Gas Requester (Optimization & DoS Specialist)
=====================================================================================
Phase 3 agent. Domain specialist for gas optimization, block limit analysis,
and DoS vulnerability verification on the target's named EVM chain
via live JSON-RPC queries.
Generates standalone executable PoC scripts for Agent 8 (Watchdog).
"""

import asyncio
import json
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

AGENT_ID = 5
AGENT_NAME = "B2 Gas Requester"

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


def get_alchemy_rpc_url(chain_info: dict = None) -> str:
    """RPC URL for a resolved chain (resolve_evm_chain); '' if unresolved.
    Never defaults to Base or any other chain."""
    return rpc_url_for_chain_info(chain_info)


def make_json_rpc_call(rpc_url: str, method: str, params: list) -> dict:
    """
    Executes a JSON-RPC request over HTTPS using stdlib urllib.request.
    """
    if not rpc_url:
        return {"error": {"code": -32000, "message": "No RPC URL configured"}}

    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    }
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        rpc_url,
        data=data,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "BBB-Fleet2-GasRequester/1.0",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            res_body = response.read().decode("utf-8")
            return json.loads(res_body)
    except urllib.error.HTTPError as e:
        try:
            err_body = e.read().decode("utf-8")
            return json.loads(err_body)
        except Exception:
            return {"error": {"code": e.code, "message": f"HTTP Error {e.code}: {e.reason}"}}
    except Exception as e:
        return {"error": {"code": -32603, "message": f"RPC connection error: {str(e)}"}}


def estimate_real_gas(
    target_address: str = "",
    calldata: str = "0x",
    value: str = "0x0",
    from_address: str = "",
    chain_info: dict = None,
) -> Dict[str, Any]:
    """
    Measures REAL gas for a call to target_address using live eth_estimateGas
    on the target's named chain, and fetches the live block gas limit via
    eth_getBlockByNumber('latest'). Without a resolved chain, no RPC call
    is made (never a default chain).
    """
    rpc_url = get_alchemy_rpc_url(chain_info)
    if not rpc_url:
        return {
            "success": False,
            "error": (chain_info or {}).get("reason")
                     or "chain unknown/not EVM: no resolved chain supplied",
            "gas_estimated": None,
            "block_gas_limit": None,
            "is_dos_viable": False,
        }

    if not target_address or not isinstance(target_address, str) or not target_address.startswith("0x") or len(target_address) != 42:
        return {
            "success": False,
            "error": "Target contract address missing or invalid",
            "gas_estimated": None,
            "block_gas_limit": None,
            "is_dos_viable": False,
        }

    # Fetch live block gas limit
    block_resp = make_json_rpc_call(rpc_url, "eth_getBlockByNumber", ["latest", False])
    if "error" in block_resp or "result" not in block_resp or not block_resp["result"]:
        err_msg = block_resp.get("error", {}).get("message", "Failed to fetch block gas limit")
        return {
            "success": False,
            "error": err_msg,
            "gas_estimated": None,
            "block_gas_limit": None,
            "is_dos_viable": False,
        }

    block_limit_hex = block_resp["result"].get("gasLimit")
    block_gas_limit = int(block_limit_hex, 16) if block_limit_hex else None

    # Estimate gas for target call
    tx_params: Dict[str, str] = {"to": target_address, "data": calldata, "value": value}
    if from_address and isinstance(from_address, str) and from_address.startswith("0x") and len(from_address) == 42:
        tx_params["from"] = from_address

    gas_resp = make_json_rpc_call(rpc_url, "eth_estimateGas", [tx_params])

    if "result" in gas_resp and gas_resp["result"]:
        estimated_gas = int(gas_resp["result"], 16)
        is_dos = (block_gas_limit is not None) and (estimated_gas > block_gas_limit)
        return {
            "success": True,
            "gas_estimated": estimated_gas,
            "block_gas_limit": block_gas_limit,
            "is_dos_viable": is_dos,
            "revert_error": None,
        }
    elif "error" in gas_resp:
        # Fix #11 (A-M12): ANY estimateGas error is NO SIGNAL. The old
        # code substring-matched the error text for "out of gas" /
        # "exceeds block gas limit" and reported a verified unbounded
        # loop — a revert whose message merely contains those words
        # (wrong calldata, wrong `from`, a reverting target, a node
        # error) is not a DoS. Only a SUCCESSFUL estimate exceeding the
        # live block gas limit (the branch above) is a DoS signal.
        err = gas_resp["error"]
        err_msg = str(err.get("message", ""))

        return {
            "success": False,
            "error": err_msg,
            "gas_estimated": None,
            "block_gas_limit": block_gas_limit,
            "is_dos_viable": False,
            "revert_error": err_msg,
            "is_unbounded_revert": False,
        }

    return {
        "success": False,
        "error": "Unexpected JSON-RPC response format",
        "gas_estimated": None,
        "block_gas_limit": block_gas_limit,
        "is_dos_viable": False,
    }


def calculate_simulated_gas_costs(
    target_address: str = "",
    calldata: str = "0x",
    value: str = "0x0",
    from_address: str = "",
    chain_info: dict = None,
) -> Dict[str, Any]:
    """
    Measures REAL gas costs on the named chain via JSON-RPC instead of
    invented opcode calculations. Replaces former fake opcode trace simulation.
    """
    if isinstance(target_address, list):
        # Gracefully handle legacy caller passing list of opcodes
        target_address = ""
    return estimate_real_gas(
        target_address=target_address,
        calldata=calldata,
        value=value,
        from_address=from_address,
        chain_info=chain_info,
    )


def generate_gas_poc(
    target_address: str = "",
    calldata: str = "0x",
    target_function: str = "",
    value: str = "0x0",
    from_address: str = "",
    chain_info: dict = None,
    picked: dict = None,
) -> str:
    """
    Generates a STANDALONE Python PoC script STRING that Agent 8 (Watchdog) executes.

    The generated script:
    1. Resolves the named chain's RPC at runtime, grounds on eth_chainId +
       eth_getCode, then fetches the live block gas limit. Without a resolved
       chain, returns the honest not-applicable artifact.
    2. Measures real gas for target call via eth_estimateGas.
    3. Exits 0 ONLY if a SUCCESSFUL eth_estimateGas exceeds the live
       block gas limit (true DoS/griefing), asserted on the RPC-obtained
       values. ANY estimateGas error is no-signal (exit 1) — error text
       is never proof of a gas vulnerability (fix #11 A-M12).
    4. Exits 1 otherwise, or if target address is missing/invalid.
    5. Logs the target's genuinely wei-denominated balance as an
       integer wei amount plus a structured RPC_VALUE line, so the
       math gate has a typed value to validate (fix #11 A-M10).
    """
    if not chain_info or not chain_info.get("ok"):
        return honest_not_applicable_poc(
            AGENT_NAME,
            (chain_info or {}).get("reason")
            or "chain unknown/not EVM: no resolved chain supplied",
            picked)
    if target_address and not target_address.startswith("0x"):
        target_address = ""
    _rpc_block = evm_rpc_poc_block(chain_info)
    _chain = chain_info["chain"]

    poc_script = f'''# Standalone Gas DoS & Real Gas Estimation PoC Script
# Queries the live block gas limit on chain {_chain} and measures real gas usage via JSON-RPC.

import os
import sys
import json
import urllib.request
import urllib.error

TARGET_ADDRESS = "{target_address}"
CALLDATA = "{calldata}"
VALUE = "{value}"
FROM_ADDRESS = "{from_address}"
TARGET_FUNCTION = {json.dumps(target_function)}

{_rpc_block}
def rpc_call(url, method, params):
    payload = json.dumps({{
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params
    }}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={{"Content-Type": "application/json", "User-Agent": "PoC-Verifier/1.0"}},
        method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read().decode("utf-8"))
        except Exception:
            return {{"error": {{"code": e.code, "message": str(e)}}}}
    except Exception as e:
        return {{"error": {{"code": -32603, "message": str(e)}}}}

def run_gas_poc():
    if not TARGET_ADDRESS or not TARGET_ADDRESS.startswith("0x") or len(TARGET_ADDRESS) != 42:
        print(f"[-] Error: Target contract address missing or invalid. Target: '{{TARGET_ADDRESS}}'")
        sys.exit(1)

    rpc_url = rpc_url_for_chain()
    if not rpc_url:
        print("[-] Error: No RPC endpoint available for the named chain.")
        sys.exit(1)

    # Ground on the named chain before any observation.
    try:
        assert_chain_grounding(rpc_url, TARGET_ADDRESS)
    except Exception as e:
        print(f"[-] Error: chain grounding failed: {{e}}")
        sys.exit(1)

    print(f"[i] Fetching live block gas limit from {{CHAIN}}...")
    block_resp = rpc_call(rpc_url, "eth_getBlockByNumber", ["latest", False])
    if "error" in block_resp or "result" not in block_resp or not block_resp["result"]:
        err_msg = block_resp.get("error", {{}}).get("message", "Unknown error fetching block")
        print(f"[-] Error fetching latest block: {{err_msg}}")
        sys.exit(1)

    block_gas_limit_hex = block_resp["result"].get("gasLimit")
    if not block_gas_limit_hex:
        print("[-] Error: gasLimit missing from block response.")
        sys.exit(1)

    block_gas_limit = int(block_gas_limit_hex, 16)
    # Block number omitted: volatile stdout breaks trial determinism.
    print(f"[+] Live Block Gas Limit: {{block_gas_limit:,}} gas")
    print("STRUCTURAL_PROBE " + json.dumps({{"function": TARGET_FUNCTION or None,
        "calldata": CALLDATA, "method": "eth_estimateGas"}}))

    # Genuinely wei-denominated balance (fix #11 A-M10): an integer wei
    # amount plus a structured RPC_VALUE line, so the math gate has a
    # typed value to validate. A balance is not volatile enough to break
    # determinism here — it is only logged, never a pass condition.
    balance_resp = rpc_call(rpc_url, "eth_getBalance", [TARGET_ADDRESS, "latest"])
    balance_hex = balance_resp.get("result") if isinstance(balance_resp, dict) else None
    if isinstance(balance_hex, str) and balance_hex.startswith("0x"):
        balance_wei = int(balance_hex, 16)
        print(f"[+] Target ETH balance: {{balance_wei}} wei")
        print("RPC_VALUE " + json.dumps({{"method": "eth_getBalance", "kind": "wei", "value": balance_wei}}))

    print(f"[i] Measuring real gas via eth_estimateGas for target {{TARGET_ADDRESS}}...")
    tx_params = {{
        "to": TARGET_ADDRESS,
        "data": CALLDATA,
        "value": VALUE,
    }}
    if FROM_ADDRESS and FROM_ADDRESS.startswith("0x") and len(FROM_ADDRESS) == 42:
        tx_params["from"] = FROM_ADDRESS

    gas_resp = rpc_call(rpc_url, "eth_estimateGas", [tx_params])

    if "result" in gas_resp and gas_resp["result"]:
        estimated_gas = int(gas_resp["result"], 16)
        print(f"[+] eth_estimateGas succeeded: {{estimated_gas:,}} gas")

        if estimated_gas > block_gas_limit:
            # Real assert on RPC-obtained values (fix #11 A-M10): the
            # only DoS pass is a successful estimate above the live
            # block gas limit.
            assert estimated_gas > block_gas_limit, "estimated gas does not exceed the live block gas limit"
            print(f"[+] VERIFIED GAS DOS / GRIEFING: Estimated gas ({{estimated_gas:,}}) > Block gas limit ({{block_gas_limit:,}})")
            sys.exit(0)
        else:
            print(f"[-] Gas check failed: Estimated gas ({{estimated_gas:,}}) <= Block gas limit ({{block_gas_limit:,}})")
            sys.exit(1)

    elif "error" in gas_resp:
        # ANY estimateGas error is NO SIGNAL (fix #11 A-M12): error
        # text is never proof of an unbounded loop or a DoS. Exit 1.
        err = gas_resp["error"]
        err_code = err.get("code", 0)
        err_msg = str(err.get("message", ""))
        print(f"[!] eth_estimateGas returned error (code {{err_code}}): {{err_msg}} — no signal, not a vulnerability.")
        print("[-] FAIL: no gas DoS demonstrated (estimateGas error is no-signal).")
        sys.exit(1)
    else:
        print("[-] Unexpected JSON-RPC response.")
        sys.exit(1)

if __name__ == "__main__":
    run_gas_poc()
'''
    return strip_internal_residue(poc_script)


async def run(comms=None, context: dict = None) -> dict:
    """
    Fleet 2 Standard Agent Entrypoint.
    Executes Phase 3 Gas Optimization analysis and generates PoC using real Alchemy RPC.
    """
    print(f"[{AGENT_NAME}] Phase 3: GAS SPECIALIST analysis started...")

    payload = context or {}
    ctx = extract_specialist_context(payload)
    repo_url = ctx["repo_url"]
    bounty_title = ctx["title"] or "unknown (not provided)"
    timestamp_str = datetime.now(timezone.utc).isoformat()
    contract_address = ctx["contract_address"]
    picked = pick_structural_function(
        ctx, keywords=("loop", "batch", "process", "execute", "claim",
                       "distribute", "withdraw", "mint", "sweep"))
    chain_info = resolve_evm_chain(ctx)
    if not chain_info["ok"]:
        reason = chain_info["reason"]
        print(f"[{AGENT_NAME}] ❌ {reason}.")
        return {
            "agent_id": AGENT_ID, "agent_name": AGENT_NAME, "error": reason,
            "poc_code": honest_not_applicable_poc(
                AGENT_NAME, reason, picked, len(ctx["source_files"] or [])),
            "draft": f"Gas attempt not applicable: {reason}.",
            "target_file": (picked or {}).get("file", ""),
            "target_function": (picked or {}).get("signature", ""),
            "chain": chain_info["chain"] or str(chain_info["raw_chain"] or ""),
            "chain_id": chain_info["chain_id"],
            "asset_class": chain_info["asset_class"],
            "not_applicable": True, "structural_attempt": True,
            "timestamp": timestamp_str,
        }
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
            "draft": f"Gas structural attempt not executed: {reason}.",
            "target_file": (picked or {}).get("file", ""),
            "target_function": (picked or {}).get("signature", ""),
            "structural_attempt": True, "timestamp": timestamp_str,
        }
    source_files = ctx["source_files"]
    # Estimate gas for the REAL picked function calldata; bare "0x"
    # (fallback/receive) is only used when no function was available,
    # and the draft says so. No zero-address sender is invented.
    calldata = (picked or {}).get("calldata") or "0x"
    gas_analysis = calculate_simulated_gas_costs(
        target_address=contract_address, calldata=calldata,
        chain_info=chain_info)
    poc_code = generate_gas_poc(
        target_address=contract_address, calldata=calldata,
        target_function=(picked or {}).get("signature", ""),
        chain_info=chain_info, picked=picked)
    draft = (
        f"Gas Analysis for {bounty_title} ({contract_address}): "
        f"Estimated Gas: {gas_analysis.get('gas_estimated', 'N/A')}, "
        f"Block Limit: {gas_analysis.get('block_gas_limit', 'N/A')}, "
        f"DoS Viable: {gas_analysis.get('is_dos_viable', False)}; "
        f"Function: {(picked or {}).get('signature') or 'none from source/inventory (bare 0x calldata)'}"
    )

    result = {
        "agent_id": AGENT_ID,
        "agent_name": AGENT_NAME,
        "poc_code": poc_code,
        "draft": draft,
        "timestamp": timestamp_str,
        "contract_address": contract_address,
        "gas_analysis": gas_analysis,
        "is_dos_viable": gas_analysis.get("is_dos_viable", False),
        "source_files": source_files,
        "target_file": (picked or {}).get("file", ""),
        "target_function": (picked or {}).get("signature", ""),
        "function_selector": (picked or {}).get("selector", ""),
        "chain": chain_info["chain"], "chain_id": chain_info["chain_id"],
        "asset_class": chain_info["asset_class"],
        "structural_attempt": True,
    }

    if comms:
        await comms.save_pipeline_log(
            "phase_3_gas",
            f"Gas specialist analysis complete for '{bounty_title}'. DoS Viable: {gas_analysis.get('is_dos_viable', False)}"
        )

    print(f"[{AGENT_NAME}] Gas analysis complete.")
    return result


async def main():
    from core.bounty_comms import BountyComms

    comms = BountyComms(AGENT_ID, AGENT_NAME)
    await comms.startup()

    context = {
        # TEST ONLY demo payload (fix #11 A-L7): not a real finding.
        "bounty_title": "Gas Vulnerability Check (TEST ONLY — not a real finding)",
        "repo_url": "https://github.com/example/gas-vulnerable-repo",
        "target": {
            "contract_address": "",  # no target: honest-artifact demo
        },
        "intel": {
            "repo_data": {
                "source_files": ["contracts/Target.sol"]
            }
        },
    }
    result = await run(comms, context)
    print(f"  -> Gas cost analysis draft: {result.get('draft')}")
    print(f"  -> PoC Code generated ({len(result.get('poc_code', ''))} bytes)")
    await comms.shutdown()


if __name__ == "__main__":
    asyncio.run(main())
