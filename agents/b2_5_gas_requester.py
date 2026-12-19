"""
BBB Fleet 2: Bounty Hunters — Agent 5: Gas Requester (Optimization & DoS Specialist)
=====================================================================================
Phase 3 agent. Domain specialist for gas / DoS.
Fix19: this specialist AUTHORS the attempt -- vets fetched source
against its gas/DoS checklist (unbounded loops, block-limit scaling)
and writes a pure-Python simulation PoC (no network/RPC) or honest
NO REAL POC. gas_analysis/is_dos_viable stay None/{} unless measured.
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
                                    resolve_evm_chain, honest_not_applicable_poc, no_real_poc_artifact,
                                    specialist_grounded_poc, author_specialist_analysis,
                                    specialist_author_fields,
                                    evm_rpc_poc_block, strip_internal_residue,
                                    rpc_url_for_chain_info)
except ImportError:
    from b2_3_bridge import (extract_specialist_context,
                             honest_no_target_poc, pick_structural_function,
                             resolve_evm_chain, honest_not_applicable_poc, no_real_poc_artifact,
                                    specialist_grounded_poc, author_specialist_analysis,
                                    specialist_author_fields,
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



def generate_gas_poc(target_address: str = "", calldata: str = "0x",
                     target_function: str = "", value: str = "0x0",
                     from_address: str = "", chain_info: dict = None,
                     picked: dict = None, analysis: dict = None,
                     source_files=None) -> str:
    """RETIRED observation template — never emits a sample PoC.

    Read-only probes (slot0/owner/balance/gas/account reads, exit 1
    by design) are not attempts at a bug. The only PoC this fleet
    emits is a grounded simulation PoC from source analysis (see
    specialist_grounded_poc); anything else is this honest
    NO REAL POC artifact.
    """
    ctx = {"analysis": analysis or {},
           "source_files": source_files or []}
    poc, reason, what_tried = specialist_grounded_poc(ctx, AGENT_NAME, picked)
    if poc:
        return poc
    return no_real_poc_artifact(
        AGENT_NAME, reason, picked, len(source_files or []), what_tried)


async def run(comms=None, context: dict = None) -> dict:
    """
    Fleet 2 Standard Agent Entrypoint.
    Authors Phase 3 gas/DoS analysis + simulation PoC (no RPC).
    """
    print(f"[{AGENT_NAME}] Phase 3: GAS SPECIALIST analysis started...")

    payload = context or {}
    payload, _authored = await author_specialist_analysis(payload, AGENT_ID)
    ctx = extract_specialist_context(payload)
    repo_url = ctx["repo_url"]
    bounty_title = ctx["title"] or "unknown (not provided)"
    timestamp_str = datetime.now(timezone.utc).isoformat()
    contract_address = ctx["contract_address"]
    picked = pick_structural_function(
        ctx, keywords=("loop", "batch", "process", "execute", "claim",
                       "distribute", "withdraw", "mint", "sweep"))
    chain_info = resolve_evm_chain(ctx)
    if not chain_info["ok"] and not (ctx["analysis"].get("grounded") and ctx["analysis"].get("simulation_poc")):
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
            "not_applicable": True, "outcome_kind": "not_applicable",
            "structural_attempt": False,
            **specialist_author_fields(payload, _authored),
            "timestamp": timestamp_str,
        }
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
            "draft": f"Gas NO REAL POC: {no_poc_reason}.",
            "target_file": (picked or {}).get("file", ""),
            "target_function": (picked or {}).get("signature", ""),
            "chain": chain_info["chain"], "chain_id": chain_info["chain_id"],
            "asset_class": chain_info["asset_class"],
            "no_real_poc": True, "outcome_kind": "no_real_poc",
            "what_tried": what_tried, "structural_attempt": False,
            **specialist_author_fields(payload, _authored),
            "timestamp": timestamp_str,
        }
    source_files = ctx["source_files"]
    _analysis = ctx["analysis"]
    gas_analysis = {}
    draft = (
        f"Grounded gas/DoS finding draft for {bounty_title}: "
        f"{_analysis.get('target_file')} {_analysis.get('target_function')}() "
        f"lines {_analysis.get('line_start')}-{_analysis.get('line_end')}. "
        f"Hypothesis: {_analysis.get('hypothesis')} "
        f"Impact: {_analysis.get('impact')}"
    )

    result = {
        "agent_id": AGENT_ID,
        "agent_name": AGENT_NAME,
        "poc_code": poc_code,
        "draft": draft,
        "timestamp": timestamp_str,
        "contract_address": contract_address,
        "gas_analysis": gas_analysis,
        "is_dos_viable": None,
        "target_file": (picked or {}).get("file", ""),
        "target_function": (picked or {}).get("signature", ""),
        "function_selector": (picked or {}).get("selector", ""),
        "chain": chain_info["chain"], "chain_id": chain_info["chain_id"],
        "asset_class": chain_info["asset_class"],
        "structural_attempt": False, "grounded": True,
        "what_tried": what_tried,
        **specialist_author_fields(payload, _authored),
    }

    if comms:
        await comms.save_pipeline_log(
            "phase_3_gas",
            f"Gas specialist grounded PoC for '{bounty_title}'"
        )

    print(f"[{AGENT_NAME}] Gas grounded PoC ready.")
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
