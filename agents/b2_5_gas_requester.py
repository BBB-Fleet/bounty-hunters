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


# Fix29: estimate_real_gas / calculate_simulated_gas_costs /
# make_json_rpc_call removed -- dead code with no caller
# anywhere in the repo. This specialist authors a grounded
# simulation PoC with no RPC; live eth_estimateGas needs a
# real target/calldata/from that no pipeline step supplies,
# so wiring it would invent inputs. gas_analysis stays
# unmeasured (None/{}) until a real measurement exists.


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
