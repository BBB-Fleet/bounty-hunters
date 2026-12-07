"""
BBB Fleet 2: Bounty Hunters — 16-Cycle Bounty Pipeline Runner
=============================================================
Orchestrates full Fleet 2 pipeline:

Phase 0: Practice cycle (real Damn Vulnerable DeFi target, real specialist run)
Phase 1: Scanner (Agent 1)
Phase 2: Accountant (Agent 2)
Phase 2.5: LLM source analysis (fix #9) — grounds the PoC in a real
  file/function/lines from the fetched source; writes a simulation PoC
  when the target has no reachable on-chain deployment
Phase 3: Specialist (Agents 3–7: Bridge / Lender / Gas / Solana / Minter)
Phase 4: Watchdog (Agent 8) — runs each PoC 3 times
Phase 4b: EVM math check (Accountant.validate_evm_math on the real trial logs)
Phase 5: Evidence (Agent 12) — seals the bundle with a persistent Ed25519 key
Phase 6: Boss (Agent 10) — triple-run consensus, no fabricated defaults
Phase 6.5: Finding-level severity (fix #10) — severity from grounded
  evidence + trial results; payout stays unestimated; program max
  travels only as `program_max_payout_usd`
Phase 7: Broadcaster (Agent 9)
Phase 8: Closer (Agent 11) — final gate + program-guideline check
Neon DB Handoff: BountyComms.save_to_handoff (fail-closed on missing hash)
Notify: BountyComms.notify_ready_for_review + $GITHUB_STEP_SUMMARY

Fail-closed pipeline (fixes #4–#8): a bounty is staged as
PENDING_FLEET1_REVIEW only when the Boss approves (real 3-trial
consensus), the EVM math verifies on the real logs, and the Closer
approves (real hash + in-scope guideline check). Anything else is
staged as FLEET2_DENIED — an auditable denial the Fleet 1 bridge
ignores — never as a pending review.

Safety Guardrail: NO live platform submissions, NO wallet operations.
The fleet NEVER submits to any bounty platform; Blade submits by hand.
"""

import asyncio
import json
import os
from datetime import datetime, timezone
from urllib.parse import urlparse

# ─── Agent Imports (ALL 12 Agents) ──────────────────────────────────────
from agents.b2_1_scanner import run as run_b2_scanner           # Agent 1:  Scanner
from agents.b2_2_accountant import run as run_b2_accountant, validate_evm_math  # Agent 2: Accountant
from agents.b2_3_bridge import run as run_b2_bridge             # Agent 3:  Bridge Specialist
from agents.b2_4_lender import run as run_b2_lender             # Agent 4:  Lender Specialist
from agents.b2_5_gas_requester import run as run_b2_gas         # Agent 5:  Gas Requester
from agents.b2_6_solana_ghost import run as run_b2_solana       # Agent 6:  Solana Ghost
from agents.b2_7_minter import run as run_b2_minter             # Agent 7:  Minter Specialist
from agents.b2_8_watchdog import run as run_b2_watchdog         # Agent 8:  Watchdog
from agents.b2_9_broadcaster import run as run_b2_broadcaster   # Agent 9:  Broadcaster
from agents.b2_10_boss import run as run_b2_boss                # Agent 10: Boss
from agents.b2_11_closer import run as run_b2_closer            # Agent 11: Closer
from agents.b2_12_evidence import run as run_b2_evidence        # Agent 12: Evidence

from core.bounty_comms import BountyComms
from core.bounty_shared_config import SPECIALIST_MAPPING
from core.target_intake import resolve_target
from core.source_analysis import analyze_source
from core.finding_severity import assess_finding_severity
from core.practice_arena_fleet2 import (
    get_daily_practice_target,
    review_and_file_practice_submission,
)


TARGET_PLATFORM = os.getenv("TARGET_PLATFORM", "all").lower()
TARGET_BOUNTY_URL = os.getenv("TARGET_BOUNTY_URL", "").strip()
MAX_CYCLES = 16

# Agent id -> (name, run fn). Ids match SPECIALIST_MAPPING in config.
SPECIALIST_BY_ID = {
    3: ("bridge", run_b2_bridge),
    4: ("lender", run_b2_lender),
    5: ("gas", run_b2_gas),
    6: ("solana", run_b2_solana),
    7: ("minter", run_b2_minter),
}


# ─── Helper: Step summary (GitHub Actions) ──────────────────────────────

def _append_step_summary(text: str) -> None:
    """Appends a line to $GITHUB_STEP_SUMMARY when running in Actions."""
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "")
    if summary_path:
        try:
            with open(summary_path, "a", encoding="utf-8") as f:
                f.write(text + "\n")
            return
        except OSError as e:
            print(f"[PIPELINE] Could not write step summary: {e}")
    print(f"[PIPELINE] {text}")


# ─── Helper: Manual hunt (TARGET_BOUNTY_URL) ────────────────────────────

def _manual_bounty_from_url(url: str) -> dict:
    """Builds a single-bounty dict from a program URL (fix #8 / manual_hunt.yml).

    The URL is the only input; the platform is derived from its host and
    the program slug from its path. Target intake then resolves real
    contract addresses / source from the program entry or repo.
    """
    parsed = urlparse(url)
    host = (parsed.netloc or "").lower()
    path_parts = [p for p in parsed.path.split("/") if p]
    slug = path_parts[-1] if path_parts else "manual"

    if "immunefi.com" in host:
        platform, bounty_id = "immunefi", f"immunefi:{slug}"
    elif "hackerone.com" in host:
        platform, bounty_id = "hackerone", f"hackerone:{slug}"
    elif "bugcrowd.com" in host:
        platform, bounty_id = "bugcrowd", f"bugcrowd:{slug}"
    elif "code4rena.com" in host:
        platform, bounty_id = "code4rena", f"code4rena:{slug}"
    elif "sherlock.xyz" in host:
        platform, bounty_id = "sherlock", f"sherlock:{slug}"
    elif "cantina.xyz" in host:
        platform, bounty_id = "cantina", f"cantina:{slug}"
    else:
        platform, bounty_id = "manual", f"manual:{slug}"

    return {
        "bounty_id": bounty_id,
        "bounty_title": f"Manual hunt: {slug}",
        "bounty_platform": platform,
        "platform_url": url,
        "repo_url": "",
        # Fix #10 (F2-M11): a manual URL carries no finding yet — no
        # CRITICAL-by-fiat severity, no payout. Finding-level severity
        # is assessed after the gates (Phase 6.5); the program maximum
        # is unknown for a bare URL.
        "severity": "UNKNOWN",
        "program_severity": "UNKNOWN",
        "program_max_payout_usd": None,
        "estimated_payout": None,
        "vulnerability_type": "smart_contract_audit",
        "raw": {"manual_url": url},
    }


# ─── Helper: Select Specialist Based on Bounty ──────────────────────────

def select_specialist_agent(bounty: dict):
    """
    Chooses the correct specialist agent based on bounty title / vulnerability type.
    Returns (agent_id, agent_name, agent_run_fn).

    Keyword routing first; then the config SPECIALIST_MAPPING keyed by
    vulnerability_type (fix #5/#6 — the mapping is the single source of
    truth for type -> agent); default is the Minter (Agent 7), the
    deliberate fallback for types with no dedicated specialist.
    """
    title = (bounty.get("bounty_title") or bounty.get("title") or "").lower()
    vuln_type = (bounty.get("vulnerability_type") or "").lower()

    text = f"{title} {vuln_type}"

    if any(k in text for k in ["bridge", "cross-chain", "cross chain"]):
        agent_id = 3
    elif any(k in text for k in ["lending", "oracle", "defi", "liquidation", "price"]):
        agent_id = 4
    elif any(k in text for k in ["permit2", "permit 2", "router", "allowance", "universal router"]):
        agent_id = 7
    elif any(k in text for k in ["gas", "dos", "loop", "out-of-gas", "out of gas"]):
        agent_id = 5
    elif any(k in text for k in ["solana", "rust", "anchor"]):
        agent_id = 6
    else:
        agent_id = SPECIALIST_MAPPING.get(vuln_type) or SPECIALIST_MAPPING.get("smart_contract_audit", 7)

    name, run_fn = SPECIALIST_BY_ID[agent_id]
    return agent_id, name, run_fn


# ─── Helper: Normalize Scanner Output ───────────────────────────────────

def normalize_scanner_output(scanner_result) -> list[dict]:
    """
    Takes Agent 1 (Scanner) output and returns a list of bounty dicts
    in a unified schema for downstream agents.
    Handles both dict and list returns from scanner.
    """
    if not scanner_result:
        return []

    # If scanner_result is already a list, use it directly
    if isinstance(scanner_result, list):
        bounties = scanner_result
    else:
        # Otherwise, extract bounties from dict
        bounties = scanner_result.get("bounties") or scanner_result.get("results") or []

    if isinstance(bounties, dict):
        bounties = [bounties]

    normalized = []
    for b in bounties:
        if not isinstance(b, dict):
            continue
        # Ensure core fields exist. Fix #10 (F2-H1): `severity` here is
        # the FINDING's severity and stays UNKNOWN until Phase 6.5
        # assesses it from grounded evidence + trial results. The
        # program's tier travels as `program_severity`; its published
        # maximum as `program_max_payout_usd`. `estimated_payout` is
        # ALWAYS None at intake — no finding-level estimate exists —
        # and is never filled from the program max.
        norm = {
            "bounty_id": b.get("bounty_id") or b.get("id") or f"UNKNOWN-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}",
            "bounty_title": b.get("bounty_title") or b.get("title") or "Untitled Bounty",
            "bounty_platform": b.get("platform") or b.get("source") or TARGET_PLATFORM,
            "platform_url": b.get("platform_url") or b.get("url") or "",
            "repo_url": b.get("repo_url") or b.get("target_repo") or "",
            "severity": "UNKNOWN",
            "program_severity": b.get("program_severity") or b.get("raw_severity") or "UNKNOWN",
            "program_max_payout_usd": b.get("program_max_payout_usd", b.get("bounty_size_usd")),
            "estimated_payout": None,
            "vulnerability_type": b.get("vulnerability_type") or "smart_contract_audit",
            "raw": b,
        }
        normalized.append(norm)

    return normalized


# ─── Helper: Stage an auditable denial ──────────────────────────────────

async def _stage_denied(comms: BountyComms, bounty: dict, target: dict, reason: str,
                        poc_code: str = "", cycle_index: int = 0,
                        analysis: dict = None) -> None:
    """Stages a FLEET2_DENIED row for a bounty that failed a gate (fix #5/#6).

    Denials are auditable but never reach Fleet 1: the bridge only pulls
    PENDING_FLEET1_REVIEW / FLEET1_REVIEW_HOLD rows, and the handoff's
    fail-closed hash gate does not apply to denied rows (they claim no
    proof). A Neon failure here must not mask the original denial.
    When a source analysis ran, it is attached to the payload (fix #9)
    so the denial shows what the LLM actually found, grounded or not.
    """
    bounty_id = bounty.get("bounty_id") or "UNKNOWN"
    print(f"[PIPELINE] 🚫 Denied {bounty_id}: {reason}")
    try:
        await comms.save_to_handoff({
            "review_id": f"REV-{bounty_id}-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}",
            "bounty_platform": bounty.get("bounty_platform"),
            "bounty_id": bounty_id,
            "bounty_title": bounty.get("bounty_title"),
            "bounty_url": bounty.get("platform_url"),
            "repo_url": bounty.get("repo_url") or (target or {}).get("repo_url") or "",
            # Fix #10: a denial establishes no finding, so it carries
            # no finding-level severity and no estimated payout. The
            # program maximum is kept under its honest name.
            "severity": "UNKNOWN",
            "program_max_payout_usd": bounty.get("program_max_payout_usd", bounty.get("bounty_size_usd")),
            "vulnerability_type": bounty.get("vulnerability_type", "smart_contract_audit"),
            "estimated_payout": None,
            "consensus_trials": 3,
            "poc_code": poc_code,
            "formatted_submission": None,
            "pipeline_standards": "BBB Fleet 2 Standard",
            "evidence_chain_hash": None,
            "sandbox_build_hash": None,
            "sandbox_destruction_hash": None,
            "verified_hash": None,
            "proof_hash": None,
            "status": "FLEET2_DENIED",
            "record_type": "REAL_RUN",
            "submission_payload": {
                "bounty": bounty,
                "target": target,
                "cycle": cycle_index,
                "denial_reason": reason,
                "denied_at": datetime.now(timezone.utc).isoformat(),
                "analysis": analysis,
            },
        })
    except Exception as e:
        print(f"[PIPELINE] ⚠️ Could not stage denial row for {bounty_id}: {e}")


def _analysis_draft(analysis: dict, bounty: dict, target: dict) -> str:
    """Markdown draft for a source-grounded simulation finding (fix #9).

    Cites only facts the analysis validated against the fetched source.
    Marked UNVERIFIED until the Watchdog trials + math gate + Boss pass
    and Fleet 1 reviews it — the simulation demonstrates the invariant
    break in the source logic; it is not an on-chain exploit.
    """
    return (
        f"# Security Analysis: Source-Grounded Simulation Report (UNVERIFIED)\n\n"
        f"**Target:** {bounty.get('bounty_title') or bounty.get('bounty_id')}\n"
        f"**Repository:** {target.get('repo_url') or 'none'}"
        f" @ {target.get('repo_commit') or 'unknown commit'}\n"
        f"**Target file:** `{analysis.get('target_file')}`\n"
        f"**Target function:** `{analysis.get('target_function')}` "
        f"(lines {analysis.get('line_start')}-{analysis.get('line_end')})\n"
        f"**Vulnerability class:** {analysis.get('vulnerability_class')}\n"
        f"**Chain:** {analysis.get('chain')} "
        f"(no reachable on-chain deployment in the sandbox — "
        f"finding demonstrated by source simulation, not an on-chain call)\n\n"
        f"## Hypothesis\n{analysis.get('hypothesis')}\n\n"
        f"## PoC plan\n{analysis.get('poc_plan')}\n\n"
        f"## Grounding\n"
        f"File, function, and line range were verified against the source "
        f"actually fetched from the repository above. Validation notes: "
        f"{'; '.join(analysis.get('validation_notes') or []) or 'none'}.\n"
    )


# ─── Practice Cycle (Cycle 0) ───────────────────────────────────────────

async def run_practice_cycle(comms: BountyComms) -> None:
    """Cycle 0: audit today's Damn Vulnerable DeFi practice target.

    Findings come from a REAL specialist run against the real practice
    repo (fix #6) — never from canned text. A practice failure is
    logged and the real run continues; practice never blocks bounties.
    """
    print("\n[PIPELINE] ===== Practice Cycle (Cycle 0) =====")
    try:
        target_repo = get_daily_practice_target()
        bounty = {
            "bounty_id": f"practice:{target_repo.get('id', 'PRAC-01')}",
            "bounty_title": target_repo.get("name", "Practice Target"),
            "bounty_platform": "practice_arena",
            "platform_url": target_repo.get("platform_url") or target_repo.get("repo_url", ""),
            "repo_url": target_repo.get("repo_url", ""),
            # Fix #10: practice has no finding yet and no program
            # maximum — no severity, no payout.
            "severity": "UNKNOWN",
            "program_severity": "UNKNOWN",
            "program_max_payout_usd": None,
            "estimated_payout": None,
            "vulnerability_type": target_repo.get("category") or "defi_vulnerability",
            "raw": target_repo,
        }
        target = resolve_target(bounty)
        intel = {
            "repo_data": {
                "source_files": target.get("source_files", []),
                "repo_commit": target.get("repo_commit", ""),
            },
            "program_rules": target.get("program_rules", ""),
            "in_scope_addresses": target.get("in_scope_addresses", []),
        }
        agent_id, specialist_name, specialist_run = select_specialist_agent(bounty)
        specialist_res = await specialist_run(comms, {
            "bounty_title": bounty.get("bounty_title"),
            "repo_url": target.get("repo_url") or bounty.get("repo_url"),
            "vulnerability_type": bounty.get("vulnerability_type"),
            "bounty": bounty,
            "target": target,
            "intel": intel,
        })
        findings = (
            specialist_res.get("draft")
            or specialist_res.get("poc_code")
            or "No findings produced by the specialist run."
        )
        result = await review_and_file_practice_submission(
            agent_id=agent_id,
            agent_name=f"B2 {specialist_name.title()}",
            target_repo=target_repo,
            agent_vulnerabilities_found=findings,
        )
        print(f"[PIPELINE] Practice cycle done: evaluated={result.get('evaluated')}, "
              f"proof={str(result.get('proof_hash', ''))[:16]}...")
    except Exception as e:
        print(f"[PIPELINE] ⚠️ Practice cycle failed (continuing to real bounties): {e}")


# ─── Main Pipeline for a Single Bounty ──────────────────────────────────

async def process_single_bounty(comms: BountyComms, bounty: dict, cycle_index: int) -> None:
    """
    Runs full Fleet 2 pipeline for a single bounty:
    Target intake -> Source analysis (fix #9) -> Accountant ->
    Specialist (or grounded simulation PoC) -> Watchdog (x3) -> EVM math
    -> Evidence -> Boss -> Broadcaster -> Closer -> Neon handoff (+ notify)

    Any gate failure stages a FLEET2_DENIED row and returns; only a
    bounty that passes every gate is staged PENDING_FLEET1_REVIEW.
    """
    bounty_id = bounty.get("bounty_id")
    bounty_title = bounty.get("bounty_title")
    platform = bounty.get("bounty_platform")

    print(f"[PIPELINE] Cycle {cycle_index} :: Processing bounty {bounty_id} :: {bounty_title} :: {platform}")

    # Phase 0: Target intake — real contract addresses + actually fetched
    # source code (fix #6). Unresolvable targets are denied, not guessed at.
    target = resolve_target(bounty)
    if not target.get("resolvable"):
        await _stage_denied(
            comms, bounty, target,
            f"Unresolvable target: {'; '.join(target.get('notes', [])) or 'no address, program ID, or source'}",
            cycle_index=cycle_index,
        )
        return
    # Intake may have filled in the repo URL (e.g. Immunefi githubUrl).
    if target.get("repo_url"):
        bounty["repo_url"] = target["repo_url"]

    intel = {
        "repo_data": {
            "source_files": target.get("source_files", []),
            "repo_commit": target.get("repo_commit", ""),
        },
        "program_rules": target.get("program_rules", ""),
        "in_scope_addresses": target.get("in_scope_addresses", []),
    }

    # Phase 2.5: LLM source analysis (fix #9) — one focused call, only
    # when source was actually fetched. It grounds the PoC in a real
    # file / function / line range and resolves the on-chain target.
    # - grounded + executable (base/solana + in-scope address): the
    #   grounded target is injected for the specialist below.
    # - grounded + simulation PoC: the target has no reachable on-chain
    #   deployment (e.g. Sky/Maker on Ethereum); the LLM-written
    #   simulation reimplements the vulnerable function from the source
    #   and is used as the PoC directly (the Watchdog + math gate +
    #   Boss still vet it). The specialist is skipped.
    # - source fetched but analysis ungrounded, or grounded with neither
    #   an executable target nor a valid simulation: fail-closed denial.
    #   The analysis rides in the denial payload for audit.
    # - no source fetched: the analysis is a no-op and the existing
    #   template path runs (address-only targets).
    analysis = await analyze_source(target, bounty)
    simulation_poc = ""
    if target.get("source_files"):
        if not analysis.get("grounded"):
            await _stage_denied(
                comms, bounty, target,
                f"Source analysis unusable: "
                f"{'; '.join(analysis.get('validation_notes', [])) or 'no grounded finding'}",
                cycle_index=cycle_index, analysis=analysis,
            )
            return
        if analysis.get("simulation_poc"):
            simulation_poc = analysis["simulation_poc"]
        elif analysis.get("executable"):
            target["target_file"] = analysis["target_file"]
            target["target_function"] = analysis["target_function"]
            target["function_selector"] = analysis.get("function_selector", "")
            target["contract_address"] = analysis["target_address"]
            target["analysis"] = analysis
            intel["analysis"] = analysis
        else:
            await _stage_denied(
                comms, bounty, target,
                "Grounded finding but no executable PoC: "
                f"{'; '.join(analysis.get('validation_notes', [])) or 'no on-chain target and no valid simulation'}",
                cycle_index=cycle_index, analysis=analysis,
            )
            return

    # Phase 2: Accountant (risk / payout normalization)
    accountant_payload = {
        "bounty": bounty,
        "target": target,
        "intel": intel,
        "telemetry": {
            "platform": platform,
            "repo_url": bounty.get("repo_url"),
        },
    }
    accountant_res = await run_b2_accountant(comms, accountant_payload)

    # Phase 3: Specialist selection + run (target + intel wired through).
    # The simulation path skips the specialist: its PoC is already the
    # grounded, statically vetted simulation from the analysis.
    if simulation_poc:
        specialist_res = {
            "agent": "B2 Source Analysis",
            "agent_name": "B2 Source Analysis",
            "poc_code": simulation_poc,
            "draft": _analysis_draft(analysis, bounty, target),
            "target_file": analysis.get("target_file", ""),
            "contract_address": analysis.get("target_address", ""),
            "analysis": analysis,
        }
        poc_code = simulation_poc
    else:
        agent_id, specialist_name, specialist_run = select_specialist_agent(bounty)
        print(f"[PIPELINE] Specialist: Agent {agent_id} ({specialist_name})")
        specialist_payload = {
            "bounty_title": bounty_title,
            "repo_url": bounty.get("repo_url"),
            "vulnerability_type": bounty.get("vulnerability_type"),
            "bounty": bounty,
            "target": target,
            "intel": intel,
            "accountant": accountant_res,
            "analysis": analysis,
        }
        specialist_res = await specialist_run(comms, specialist_payload)

        # Phase 4: Watchdog sandbox execution of PoC (3 trials, fix #6)
        poc_code = specialist_res.get("poc_code") or specialist_res.get("poc") or ""
        if specialist_res.get("error") or not poc_code or not poc_code.strip():
            await _stage_denied(
                comms, bounty, target,
                f"Specialist produced no usable PoC: {specialist_res.get('error') or 'empty PoC'}",
                poc_code=poc_code, cycle_index=cycle_index,
            )
            return
    watchdog_payload = {
        "bounty": bounty,
        "target": target,
        "intel": intel,
        "poc": poc_code,
        "telemetry": {
            "repo_url": bounty.get("repo_url"),
        },
    }
    watchdog_res = await run_b2_watchdog(comms, watchdog_payload)
    if watchdog_res.get("error"):
        await _stage_denied(
            comms, bounty, target,
            f"Watchdog failed: {watchdog_res.get('error')}",
            poc_code=poc_code, cycle_index=cycle_index,
        )
        return

    triple_run_results = watchdog_res.get("triple_run_results") or []
    execution_log = "\n".join(
        str(t.get("stdout") or "") for t in triple_run_results if isinstance(t, dict)
    )

    # Phase 4b: EVM math on the REAL trial logs (fix #6). The Boss also
    # gates on this; a log with no verifiable amounts fails closed.
    math_verified, math_reason = validate_evm_math(execution_log)
    if not math_verified:
        await _stage_denied(
            comms, bounty, target,
            f"EVM math not verified on trial logs: {math_reason}",
            poc_code=poc_code, cycle_index=cycle_index,
        )
        return

    # Phase 5: Evidence bundling (persistent key; fails closed without one)
    evidence_payload = {
        "bounty": bounty,
        "bounty_id": bounty_id,
        "sandbox_id": watchdog_res.get("sandbox_id") or "",
        "target_commit": target.get("repo_commit") or "",
        "poc_code": poc_code,
        "execution_log": execution_log,
        "accountant": accountant_res,
        "specialist": specialist_res,
        "watchdog": watchdog_res,
    }
    evidence_res = await run_b2_evidence(comms, evidence_payload)
    if evidence_res.get("error"):
        await _stage_denied(
            comms, bounty, target,
            f"Evidence failed: {evidence_res.get('error')}",
            poc_code=poc_code, cycle_index=cycle_index,
        )
        return

    # Phase 6: Boss consensus (real 3-trial results, no fabricated runs)
    boss_payload = {
        "bounty": bounty,
        "target": target,
        "poc": poc_code,
        "poc_code": poc_code,
        "triple_run_results": triple_run_results,
        "math_verified": math_verified,
        "accountant": accountant_res,
        "specialist": specialist_res,
        "watchdog": watchdog_res,
        "evidence": evidence_res,
    }
    boss_res = await run_b2_boss(comms, boss_payload)
    if boss_res.get("error") or not boss_res.get("consensus_passed"):
        await _stage_denied(
            comms, bounty, target,
            f"Boss denied: {boss_res.get('error') or 'consensus not passed'}",
            poc_code=poc_code, cycle_index=cycle_index,
        )
        return

    # Phase 6.5: Finding-level severity (fix #10 / F2-H1). The Boss
    # passed on real trials, but no severity or payout has been
    # established yet — the scanner's program tier and the program max
    # are NOT finding facts. Assess the severity from the finding's own
    # evidence (grounded analysis + trial results); the payout stays
    # unestimated (no pipeline step quantifies a finding's worth).
    # Ungrounded / template-path findings get UNKNOWN, never CRITICAL.
    finding = assess_finding_severity(
        analysis,
        trials_passed=boss_res.get("trials_passed", 0),
        trials_total=boss_res.get("consensus_trials", 3),
        math_verified=math_verified,
        executable_onchain=bool(not simulation_poc and (analysis or {}).get("executable")),
        simulation_only=bool(simulation_poc),
    )
    bounty["finding_severity"] = finding["severity"]
    bounty["finding_severity_basis"] = finding["basis"]
    bounty["severity"] = finding["severity"] or "UNKNOWN"
    print(f"[PIPELINE] Finding severity: {bounty['severity']} — {finding['basis']}")

    # Phase 7: Broadcaster (platform-specific markdown). Raises on
    # missing draft / PoC / hash / sandbox hashes — fail closed.
    broadcaster_payload = {
        "bounty_id": bounty_id,
        "bounty_title": bounty_title,
        "platform": platform,
        "severity": bounty.get("severity"),
        "finding_severity": bounty.get("severity"),
        "finding_severity_basis": bounty.get("finding_severity_basis"),
        # Program ceiling under its honest name; the finding-level
        # estimate is None (fix #10) — the Broadcaster renders it as
        # not established and never substitutes the program max.
        "program_max_payout_usd": bounty.get("program_max_payout_usd", bounty.get("bounty_size_usd")),
        "estimated_payout": None,
        "repo_url": bounty.get("repo_url"),
        "draft": specialist_res.get("draft") or boss_res.get("vulnerability_draft"),
        "poc_code": poc_code,
        "evidence": evidence_res,
        "boss": boss_res,
        "sandbox_build_hash": watchdog_res.get("sandbox_build_hash"),
        "sandbox_destruction_hash": watchdog_res.get("sandbox_destruction_hash"),
        "verified_hash": boss_res.get("verified_consensus_hash") or evidence_res.get("sha256_hash"),
    }
    try:
        broadcaster_res = await run_b2_broadcaster(comms, broadcaster_payload)
    except Exception as e:
        await _stage_denied(
            comms, bounty, target,
            f"Broadcaster refused the package: {e}",
            poc_code=poc_code, cycle_index=cycle_index,
        )
        return
    if broadcaster_res.get("error"):
        await _stage_denied(
            comms, bounty, target,
            f"Broadcaster failed: {broadcaster_res.get('error')}",
            poc_code=poc_code, cycle_index=cycle_index,
        )
        return

    # Phase 8: Closer (final status + program-guideline check, fix #7).
    # The runner must NOT stage when the closer errors (fix #5).
    closer_payload = {
        "bounty": bounty,
        "target": target,
        "state": "READY_FOR_REVIEW",
        "verified_hash": boss_res.get("verified_consensus_hash"),
        "verified_consensus_hash": boss_res.get("verified_consensus_hash"),
        "accountant": accountant_res,
        "specialist": specialist_res,
        "watchdog": watchdog_res,
        "evidence": evidence_res,
        "boss": boss_res,
        "broadcaster": broadcaster_res,
    }
    closer_res = await run_b2_closer(comms, closer_payload)
    if closer_res.get("error") or closer_res.get("status") != "PENDING_FLEET1_REVIEW":
        await _stage_denied(
            comms, bounty, target,
            f"Closer refused: {closer_res.get('error') or closer_res.get('status') or 'no PENDING status'}",
            poc_code=poc_code, cycle_index=cycle_index,
        )
        return

    # Neon DB Handoff — all gates passed. save_to_handoff re-checks the
    # hash fail-closed; a refusal here raises and is logged, not staged.
    review_id = boss_res.get("review_id") or f"REV-{bounty_id}-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"
    submission = {
        "review_id": review_id,
        "bounty_platform": platform,
        "bounty_id": bounty_id,
        "bounty_title": bounty_title,
        "bounty_url": bounty.get("platform_url"),
        "repo_url": bounty.get("repo_url"),
        # Fix #10: severity is the assessed FINDING severity (UNKNOWN
        # when none was established); the payout columns carry no
        # finding-level estimate — the program maximum travels under
        # its honest name only.
        "severity": bounty.get("severity", "UNKNOWN"),
        "finding_severity": bounty.get("finding_severity"),
        "finding_severity_basis": bounty.get("finding_severity_basis"),
        "program_max_payout_usd": bounty.get("program_max_payout_usd", bounty.get("bounty_size_usd")),
        "vulnerability_type": bounty.get("vulnerability_type", "smart_contract_audit"),
        "estimated_payout": None,
        "consensus_trials": boss_res.get("consensus_trials", 3),
        "poc_code": poc_code,
        "formatted_submission": broadcaster_res.get("formatted_submission"),
        "pipeline_standards": "BBB Fleet 2 Standard",
        "evidence_chain_hash": evidence_res.get("sha256_hash"),
        "sandbox_build_hash": watchdog_res.get("sandbox_build_hash"),
        "sandbox_destruction_hash": watchdog_res.get("sandbox_destruction_hash"),
        "verified_hash": boss_res.get("verified_consensus_hash"),
        "verified_consensus_hash": boss_res.get("verified_consensus_hash"),
        "proof_hash": boss_res.get("verified_consensus_hash"),
        "sha256_hash": evidence_res.get("sha256_hash"),
        "status": closer_res.get("status", "PENDING_FLEET1_REVIEW"),
        "submission_payload": {
            "bounty": bounty,
            "target": target,
            "accountant": accountant_res,
            "specialist": specialist_res,
            "watchdog": watchdog_res,
            "evidence": evidence_res,
            "boss": boss_res,
            "broadcaster": broadcaster_res,
            "closer": closer_res,
        },
    }

    await comms.save_to_handoff(submission)

    # Notify Blade (fix #7): Neon notification + GitHub step summary.
    # A notification failure must not undo the staging — log and continue.
    try:
        await comms.notify_ready_for_review(
            review_id=review_id,
            bounty_title=bounty_title,
            platform_url=bounty.get("platform_url"),
            verified_hash=boss_res.get("verified_consensus_hash"),
            bounty_id=bounty_id,
        )
        _append_step_summary(
            f"✅ Fleet 2: PoC ready for Fleet 1 review — **{bounty_title}** "
            f"({review_id}, {platform}). Verified hash "
            f"`{str(boss_res.get('verified_consensus_hash', ''))[:16]}...` "
            f"Guideline check: {closer_res.get('guideline_check', {}).get('guideline_check', 'n/a')}. "
            f"Submission stays manual — Blade reviews and submits by hand."
        )
    except Exception as e:
        print(f"[PIPELINE] ⚠️ Notification failed for {review_id} (row is still staged): {e}")


# ─── Top-Level Runner: 16 Cycles ────────────────────────────────────────

async def run_bounty_cycles():
    """
    Runs up to MAX_CYCLES bounty processing cycles.
    Design (fix #8): the scanner runs ONCE; cycle i processes
    bounties[i-1] — one bounty per cycle, 16 cycles per daily run.
    A practice cycle runs first (Cycle 0). Manual-hunt mode
    (TARGET_BOUNTY_URL) processes exactly that one program.
    """
    comms = BountyComms(agent_id=99, agent_name="Fleet2 Pipeline")
    await comms.startup()

    try:
        # Cycle 0: practice (guarded — never blocks the real run).
        await run_practice_cycle(comms)

        # Phase 1: Scanner — once per run, not once per cycle.
        if TARGET_BOUNTY_URL:
            print(f"[PIPELINE] Manual hunt mode: {TARGET_BOUNTY_URL}")
            bounties = [_manual_bounty_from_url(TARGET_BOUNTY_URL)]
        else:
            scanner_payload = {
                "target_platform": TARGET_PLATFORM,
            }
            scanner_res = await run_b2_scanner(comms, scanner_payload)
            bounties = normalize_scanner_output(scanner_res)

        if not bounties:
            print("[PIPELINE] No bounties discovered.")
            _append_step_summary("Fleet 2: no bounties discovered this run.")
            return

        print(f"[PIPELINE] {len(bounties)} bounties queued; running up to {MAX_CYCLES} cycles, one bounty each.")

        for cycle in range(1, MAX_CYCLES + 1):
            if cycle - 1 >= len(bounties):
                print(f"[PIPELINE] No bounty queued for cycle {cycle}; ending run.")
                break
            print(f"\n[PIPELINE] ===== Cycle {cycle}/{MAX_CYCLES} =====")
            bounty = bounties[cycle - 1]
            try:
                await process_single_bounty(comms, bounty, cycle)
            except Exception as e:
                print(f"[PIPELINE] Error processing bounty {bounty.get('bounty_id')}: {e}")

        _append_step_summary(
            f"Fleet 2 run complete: {min(len(bounties), MAX_CYCLES)} cycle(s) processed."
        )

    finally:
        await comms.shutdown("Fleet 2 pipeline complete", "", "")


if __name__ == "__main__":
    asyncio.run(run_bounty_cycles())
