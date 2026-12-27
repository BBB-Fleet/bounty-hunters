"""
BBB Fleet 2: Bounty Hunters — Agent 6: Solana Ghost (Solana / Rust / Anchor Specialist)
=======================================================================================
Phase 2 & Phase 3 Agent.
1. Performs Phase 2 repository safety pre-scan (honeypot, miner, obfuscation heuristics).
2. Performs Phase 3 Solana specialist analysis & PoC generation.
   Fix19: AUTHORS the attempt against its Anchor checklist; PoC is a
   pure-Python simulation (no network/RPC, no mainnet queries) or
   honest NO REAL POC. BLOCKED risk pre-scan aborts authoring.
"""

import asyncio
import hashlib
import json
import os
import urllib.request
from datetime import datetime, timezone

AGENT_ID = 6
AGENT_NAME = "B2 Solana Ghost"

try:
    from agents.b2_3_bridge import (extract_specialist_context,
                                    honest_no_target_poc, pick_structural_function,
                                    honest_not_applicable_poc, no_real_poc_artifact,
                                    specialist_grounded_poc, author_specialist_analysis,
                                    specialist_author_fields, strip_internal_residue,
                                    normalize_chain_name, _has_source_suffix)
except ImportError:
    from b2_3_bridge import (extract_specialist_context,
                             honest_no_target_poc, pick_structural_function,
                             honest_not_applicable_poc, no_real_poc_artifact,
                                    specialist_grounded_poc, author_specialist_analysis,
                                    specialist_author_fields, strip_internal_residue,
                             normalize_chain_name, _has_source_suffix)

# Base58 alphabet (no 0, O, I, l). A Solana program ID is a base58
# address of 32–44 characters (fix #11 A-M1).
_BASE58_ALPHABET = frozenset(
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
)


def is_valid_program_id(program_id) -> bool:
    """True only for a well-formed Solana program ID: base58, 32–44 chars."""
    if not isinstance(program_id, str):
        return False
    pid = program_id.strip()
    return 32 <= len(pid) <= 44 and all(c in _BASE58_ALPHABET for c in pid)


def calculate_repository_risk_score(repo_data: dict) -> dict:
    """
    Evaluates repository content for malicious/honeypot indicators.
    Returns a risk score and categorical state (LOW, MEDIUM, HIGH, BLOCKED).
    """
    risk_score = 0
    flags = []

    # 1. Check for Obfuscated Code
    for f in repo_data.get("source_files", []):
        if not isinstance(f, dict):
            continue
        content = f.get("content", "") or ""
        if "eval(unescape(" in content or "\\x" * 10 in content:
            risk_score += 40
            flags.append("Obfuscated code detected")

        # 2. Dangerous install scripts (e.g., hidden curl|bash)
        if f.get("path", "").endswith(".sh") or "Makefile" in f.get("path", ""):
            if "curl " in content and "| bash" in content:
                risk_score += 50
                flags.append("Suspicious shell execution (curl | bash)")

        # 3. Cryptocurrency Miners
        if "stratum+tcp://" in content or "xmrig" in content.lower():
            risk_score += 100
            flags.append("Cryptocurrency miner signatures detected")

        # 4. Binary Blobs disguised as text or hidden inside JSON
        if len(content) > 10000 and content.count("\\0") > 50:
            risk_score += 60
            flags.append("Suspicious binary blob detected in source file")

    # Determine Risk Category
    if risk_score >= 80:
        state = "BLOCKED"
    elif risk_score >= 50:
        state = "HIGH"
    elif risk_score >= 20:
        state = "MEDIUM"
    else:
        state = "LOW"

    return {
        "score": risk_score,
        "state": state,
        "flags": flags
    }



def generate_solana_poc(program_id: str, picked: dict = None,
                        analysis: dict = None, source_files=None) -> str:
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


async def run(comms, context: dict = None) -> dict:
    """
    Phase 2 repository safety pre-scan & Phase 3 Solana specialist PoC generation.
    """
    payload = context or {}
    print(f"[{AGENT_NAME}] Solana Security Assessment & Risk Scoring started...")

    ctx = extract_specialist_context(payload)
    _pre_risk = calculate_repository_risk_score({"source_files": ctx["source_files"] or []})
    if _pre_risk.get("state") == "BLOCKED":
        return {"agent": AGENT_NAME, "agent_name": AGENT_NAME, "agent_id": AGENT_ID,
                "error": "repository safety pre-scan BLOCKED; specialist refused to author",
                "poc_code": honest_not_applicable_poc(AGENT_NAME, "safety pre-scan BLOCKED", None, len(ctx["source_files"] or [])),
                "draft": "Solana attempt refused: safety pre-scan BLOCKED.",
                "risk_score": _pre_risk["score"], "risk_state": _pre_risk["state"],
                "flags": _pre_risk["flags"], "not_applicable": True,
                "outcome_kind": "not_applicable", "structural_attempt": False,
                "analysis": {}, "author_mode": bool(payload.get("author_mode")),
                "timestamp": datetime.now(timezone.utc).isoformat()}
    payload, _authored = await author_specialist_analysis(payload, AGENT_ID)
    ctx = extract_specialist_context(payload)
    repo_data = {"source_files": ctx["source_files"] or []}
    risk_assessment = calculate_repository_risk_score(repo_data)
    print(f"[{AGENT_NAME}] Pre-scan Risk Score: {risk_assessment['score']} -> {risk_assessment['state']}")
    for flag in risk_assessment["flags"]:
        print(f"[{AGENT_NAME}]  ! {flag}")
    # program_id ONLY (fix #11 A-M1): an EVM address is never a program ID.
    program_id = ctx["program_id"]
    picked = pick_structural_function(
        ctx, keywords=("withdraw", "deposit", "claim", "mint", "transfer",
                       "initialize", "execute", "liquidat"))
    # Solana template ONLY for a Solana target: an explicit non-Solana
    # chain, or a website/node asset with no Rust/Solidity source, is an
    # honest not-applicable -- never a Solana template on the wrong asset.
    _target = ctx["target"] if isinstance(ctx["target"], dict) else {}
    _analysis = ctx["analysis"] if isinstance(ctx["analysis"], dict) else {}
    _raw_chain = _target.get("chain") or _analysis.get("chain") or ""
    _chain = normalize_chain_name(_raw_chain) if _raw_chain else ""
    _asset = str(_target.get("asset_class")
                 or _analysis.get("asset_class") or "").strip().lower()
    _na_reason = ""
    if _raw_chain and _chain != "solana":
        _na_reason = (f"chain unknown/not Solana: {_raw_chain!r} is not the "
                      f"Solana chain; no Solana PoC template emitted")
    elif _asset in ("website_app", "node_software") and not _has_source_suffix(
            ctx["source_files"], (".rs", ".sol")):
        _na_reason = (f"not applicable: asset_class={_asset!r} with no "
                      f"Rust/Solidity contract source; a Solana program "
                      f"template does not apply to this asset")
    if _na_reason and not (_analysis.get("grounded") and _analysis.get("simulation_poc")):
        print(f"[{AGENT_NAME}] ❌ {_na_reason}.")
        return {
            "agent": AGENT_NAME, "agent_name": AGENT_NAME, "agent_id": AGENT_ID,
            "phase": "solana_security_assessment", "error": _na_reason,
            "poc_code": honest_not_applicable_poc(
                AGENT_NAME, _na_reason, picked, len(ctx["source_files"] or [])),
            "draft": f"Solana attempt not applicable: {_na_reason}.",
            "risk_score": risk_assessment["score"],
            "risk_state": risk_assessment["state"],
            "flags": risk_assessment["flags"],
            "target_file": (picked or {}).get("file", ""),
            "target_function": (picked or {}).get("name", ""),
            "chain": _chain or str(_raw_chain or ""),
            "asset_class": _asset,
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
            "agent": AGENT_NAME, "agent_name": AGENT_NAME, "agent_id": AGENT_ID,
            "phase": "solana_security_assessment", "error": no_poc_reason,
            "poc_code": no_real_poc_artifact(
                AGENT_NAME, no_poc_reason, picked,
                len(ctx["source_files"] or []), what_tried),
            "draft": f"Solana NO REAL POC: {no_poc_reason}.",
            "risk_score": risk_assessment["score"],
            "risk_state": risk_assessment["state"],
            "flags": risk_assessment["flags"],
            "target_file": (picked or {}).get("file", ""),
            "target_function": (picked or {}).get("name", ""),
            "chain": _chain or str(_raw_chain or ""),
            "asset_class": _asset,
            "no_real_poc": True, "outcome_kind": "no_real_poc",
            "what_tried": what_tried, "structural_attempt": False,
            **specialist_author_fields(payload, _authored),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    draft = (
        f"SOLANA / ANCHOR GROUNDED FINDING DRAFT (UNVERIFIED until gates pass):\n"
        f"Target Program ID: {program_id or 'none published'}\n"
        f"Target file/function: {_analysis.get('target_file')} "
        f"{_analysis.get('target_function')}() lines "
        f"{_analysis.get('line_start')}-{_analysis.get('line_end')}\n"
        f"Hypothesis: {_analysis.get('hypothesis')}\n"
        f"Impact: {_analysis.get('impact')}\n"
    )

    result = {
        "agent": AGENT_NAME,
        "agent_name": AGENT_NAME,
        "agent_id": AGENT_ID,
        "phase": "solana_security_assessment",
        "risk_score": risk_assessment["score"],
        "risk_state": risk_assessment["state"],
        "flags": risk_assessment["flags"],
        "poc_code": poc_code,
        "draft": draft,
        "target_file": (picked or {}).get("file", ""),
        "target_function": (picked or {}).get("name", ""),
        "structural_attempt": False, "grounded": True,
        "what_tried": what_tried,
        "program_id_valid": is_valid_program_id(program_id) if program_id else None,
        **specialist_author_fields(payload, _authored),
        "timestamp": datetime.now(timezone.utc).isoformat()
    }

    if comms:
        await comms.save_pipeline_log("phase_2_risk", f"Assessed repository risk as {risk_assessment['state']}")
        await comms.save_pipeline_log("phase_3_solana", "Grounded Solana simulation PoC ready")

    return result


async def main():
    try:
        from core.bounty_comms import BountyComms
        comms = BountyComms(AGENT_ID, AGENT_NAME)
        await comms.startup()
    except Exception:
        comms = None

    mock_payload = {
        # TEST ONLY demo payload (fix #11 A-L7): not a real finding.
        "intel": {
            "repo_data": {
                "source_files": [
                    {"path": "lib.rs", "content": "use anchor_lang::prelude::*;"},
                    {"path": "install.sh", "content": "echo 'safe'"}
                ]
            }
        },
        "target": {
            "program_id": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
            "chain": "solana"
        }
    }

    res = await run(comms, mock_payload)
    print(f"[{AGENT_NAME}] Risk Score: {res.get('risk_score')}, State: {res.get('risk_state')}")
    print(f"[{AGENT_NAME}] PoC Code Generated ({len(res.get('poc_code', ''))} chars)")

    if comms:
        await comms.shutdown("Solana assessment complete", "", "")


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
