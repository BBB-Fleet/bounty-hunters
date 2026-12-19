"""
agents/b2_4_lender.py
BBB Fleet 2 'bounty-hunters' - Agent 4: B2 Lender Specialist

Specialty: DeFi Lending & Price Oracle Vulnerability Analysis.
Fix19: this specialist AUTHORS the attempt -- it vets fetched source
against its lending/oracle checklist and writes a pure-Python
simulation PoC (no network, no on-chain queries) or honest NO REAL POC.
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



def generate_defi_poc(target_file: str = "", contract_address: str = "",
                      source_files=None, target_function: str = "",
                      function_selector: str = "", picked: dict = None,
                      chain_info: dict = None, analysis: dict = None) -> str:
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
UNVERIFIED simulation finding: the PoC is a pure-Python simulation that
reimplements the named function from fetched source with its real
constants. It makes NO on-chain/RPC queries and observes no live oracle
state; nothing is verified until Watchdog trials + math/Boss gates pass.

## Verification Methodology
The simulation asserts the invariant break on computed values and emits
role-tagged SIM_VALUE gain/loss lines for the Accountant math gate.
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
    context, _authored = await author_specialist_analysis(context, AGENT_ID)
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
    if not chain_info["ok"] and not (analysis.get("grounded") and analysis.get("simulation_poc")):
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
            "not_applicable": True, "outcome_kind": "not_applicable",
            "structural_attempt": False,
            **specialist_author_fields(context, _authored),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    poc_code, no_poc_reason, what_tried = specialist_grounded_poc(
        ctx, AGENT_NAME, picked)
    if not poc_code:
        return {
            "agent": AGENT_NAME, "agent_name": AGENT_NAME,
            "error": no_poc_reason,
            "poc_code": no_real_poc_artifact(
                AGENT_NAME, no_poc_reason, picked,
                len(source_files or []), what_tried),
            "draft": f"Lender NO REAL POC: {no_poc_reason}.",
            "target_file": target_file,
            "target_function": (picked or {}).get("signature", ""),
            "chain": chain_info["chain"], "chain_id": chain_info["chain_id"],
            "asset_class": chain_info["asset_class"],
            "no_real_poc": True, "outcome_kind": "no_real_poc",
            "what_tried": what_tried, "structural_attempt": False,
            **specialist_author_fields(context, _authored),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    draft = generate_draft_writeup(
        target_file=target_file,
        contract_address=contract_address,
        source_files=source_files,
        analysis=analysis,
        chain=chain,
    )
    log_msg = f"Grounded DeFi lending/oracle PoC for target file: '{target_file}'"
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
        "structural_attempt": False, "grounded": True,
        "what_tried": what_tried,
        **specialist_author_fields(context, _authored),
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
