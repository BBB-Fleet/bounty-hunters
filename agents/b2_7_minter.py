"""
BBB Fleet 2: Bounty Hunters — Agent 7: Minter (Smart Contract Specialist)
========================================================================
Phase 3 agent. EVM smart-contract vulnerability specialist.

Fix19: this specialist AUTHORS the attempt -- vets fetched source
against its mint/token/vault checklist and writes a pure-Python
simulation PoC (no network, no on-chain verification claimed) or
honest NO REAL POC.
"""

import os
import sys
import json
import asyncio
from datetime import datetime, timezone

AGENT_ID = 7
AGENT_NAME = "B2 Minter Specialist"

try:
    from agents.b2_3_bridge import (extract_specialist_context,
                                    honest_no_target_poc, pick_structural_function,
                                    resolve_evm_chain, honest_not_applicable_poc, no_real_poc_artifact,
                                    specialist_grounded_poc, author_specialist_analysis,
                                    specialist_author_fields,
                                    evm_rpc_poc_block, strip_internal_residue)
except ImportError:  # standalone module execution
    from b2_3_bridge import (extract_specialist_context,
                             honest_no_target_poc, pick_structural_function,
                             resolve_evm_chain, honest_not_applicable_poc, no_real_poc_artifact,
                                    specialist_grounded_poc, author_specialist_analysis,
                                    specialist_author_fields,
                                    evm_rpc_poc_block, strip_internal_residue)



def _generate_executable_python_poc(target_address: str, title: str, repo_url: str,
                                    target_function: str = "",
                                    function_selector: str = "",
                                    target_file: str = "", picked: dict = None,
                                    chain_info: dict = None,
                                    analysis: dict = None,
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



def generate_dynamic_poc_and_draft(target_title: str, repo_url: str, contract_address: str = "", source_files: list = None, analysis: dict = None, picked: dict = None, chain_info: dict = None) -> tuple[str, str, str]:
    """(target_file, draft, poc_code) for a grounded bug only.

    No sample Foundry test, no observation template: with a grounded
    analysis + vetted simulation PoC the draft cites the real
    file/function/hypothesis and the PoC is that simulation; without
    one the draft and PoC both say NO REAL POC and what was tried.
    """
    analysis = analysis or {}
    ctx = {"analysis": analysis, "source_files": source_files or []}
    poc, reason, what_tried = specialist_grounded_poc(ctx, AGENT_NAME, picked)
    target_file = analysis.get("target_file") or ""
    if poc:
        draft = (
            f"# Grounded finding draft (UNVERIFIED until trials/gates pass)\n\n"
            f"**Target:** {target_title}\n"
            f"**Repository:** {repo_url or 'not provided'}\n"
            f"**Target contract:** {contract_address or 'none published'}\n"
            f"**Target file:** `{target_file}`\n"
            f"**Target function:** `{analysis.get('target_function')}()` "
            f"(lines {analysis.get('line_start')}-{analysis.get('line_end')})\n"
            f"**Vulnerability class:** {analysis.get('vulnerability_class')}\n\n"
            f"## Hypothesis\n{analysis.get('hypothesis')}\n\n"
            f"## Impact\n{analysis.get('impact')}\n\n"
            f"## PoC plan\n{analysis.get('poc_plan')}\n"
        )
        return target_file, draft, poc
    draft = (
        f"# NO REAL POC — UNSURE attempt (not a finding)\n\n"
        f"**Target:** {target_title}\n"
        f"**Repository:** {repo_url or 'not provided'}\n"
        f"**Reason:** {reason}\n\n"
        f"## What was tried\n"
        + "\n".join(f"- {step}" for step in what_tried) + "\n"
    )
    return target_file, draft, no_real_poc_artifact(
        AGENT_NAME, reason, picked, len(source_files or []), what_tried)


async def run(comms=None, context: dict = None) -> dict:
    payload = context or {}
    print(f"[{AGENT_NAME}] Phase 3: SMART CONTRACT DOMAIN TRIAGE started...")

    payload, _authored = await author_specialist_analysis(payload, AGENT_ID)
    ctx = extract_specialist_context(payload)
    contract_address = ctx["contract_address"]
    repo_url = ctx["repo_url"]
    target_title = ctx["title"] or "unknown (not provided)"
    source_files = ctx["source_files"]
    analysis = ctx["analysis"]
    picked = pick_structural_function(
        ctx, keywords=("mint", "withdraw", "deposit", "transfer", "approve",
                       "claim", "burn", "redeem", "execute"))
    chain_info = resolve_evm_chain(ctx)
    if not chain_info["ok"] and not (analysis.get("grounded") and analysis.get("simulation_poc")):
        reason = chain_info["reason"]
        print(f"[{AGENT_NAME}] ❌ {reason}.")
        return {
            "agent_id": AGENT_ID, "agent_name": AGENT_NAME, "agent": AGENT_NAME,
            "phase": "specialist_triage", "error": reason,
            "poc_code": honest_not_applicable_poc(
                AGENT_NAME, reason, picked, len(source_files or [])),
            "draft": f"Minter attempt not applicable: {reason}.",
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
    poc_code, no_poc_reason, what_tried = specialist_grounded_poc(
        ctx, AGENT_NAME, picked)
    if not poc_code:
        print(f"[{AGENT_NAME}] NO REAL POC: {no_poc_reason}.")
        return {
            "agent_id": AGENT_ID, "agent_name": AGENT_NAME, "agent": AGENT_NAME,
            "phase": "specialist_triage", "error": no_poc_reason,
            "poc_code": no_real_poc_artifact(
                AGENT_NAME, no_poc_reason, picked,
                len(source_files or []), what_tried),
            "draft": f"Minter NO REAL POC: {no_poc_reason}.",
            "target_file": (picked or {}).get("file", ""),
            "target_function": (picked or {}).get("signature", ""),
            "chain": chain_info["chain"], "chain_id": chain_info["chain_id"],
            "asset_class": chain_info["asset_class"],
            "no_real_poc": True, "outcome_kind": "no_real_poc",
            "what_tried": what_tried, "structural_attempt": False,
            **specialist_author_fields(payload, _authored),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    target_file, draft_text, poc_code = generate_dynamic_poc_and_draft(
        target_title=target_title,
        repo_url=repo_url,
        contract_address=contract_address,
        source_files=source_files,
        analysis=analysis, picked=picked, chain_info=chain_info,
    )

    timestamp = datetime.now(timezone.utc).isoformat()

    result = {
        "agent_id": AGENT_ID,
        "agent_name": AGENT_NAME,
        "agent": AGENT_NAME,
        "phase": "specialist_triage",
        "specialty": "smart_contracts",
        "target_file": target_file,
        "contract_address": contract_address,
        "poc_code": poc_code,
        "draft": draft_text,
        "target_function": (picked or {}).get("signature", ""),
        "function_selector": (picked or {}).get("selector", ""),
        "chain": chain_info["chain"], "chain_id": chain_info["chain_id"],
        "asset_class": chain_info["asset_class"],
        "structural_attempt": False, "grounded": True,
        "what_tried": what_tried,
        **specialist_author_fields(payload, _authored),
        "timestamp": timestamp,
    }

    if comms:
        status = "Grounded simulation PoC ready"
        await comms.save_pipeline_log("phase_3_minter", status)

    return result


async def main():
    try:
        from core.bounty_comms import BountyComms
        comms = BountyComms(AGENT_ID, AGENT_NAME)
        await comms.startup()
    except Exception as e:
        print(f"[{AGENT_NAME}] BountyComms initialization skipped/failed: {e}")
        comms = None

    # TEST ONLY demo payload (fix #11 A-L7): not a real finding.
    mock_payload = {
        "bounty_title": "[Sherlock] ERC-4337 Paymaster Signature Bypass (TEST ONLY — not a real finding)",
        "repo_url": "https://github.com/sherlock-audit/2026-08-paymaster-contest",
        "target": {
            "contract_address": "0x4730870191295c52c78a06e98b7f80509424c16a", "chain": "ethereum"
        }
    }

    res = await run(comms, mock_payload)
    print(f"[{AGENT_NAME}] Target File: {res['target_file']}")
    print(f"[{AGENT_NAME}] PoC Code Generated Length: {len(res['poc_code'])} bytes")

    if comms:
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
