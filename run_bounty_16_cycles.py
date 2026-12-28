"""
BBB Fleet 2: Bounty Hunters — Bounded-Run Pipeline Runner
==========================================================
Orchestrates full Fleet 2 pipeline (fix #11: the daily 17-cycle batch
was replaced by a continuous loop; Dec 9 2026: bounded runs — each
GitHub Actions run does ONE pool pass and exits cleanly, instead of
looping forever until GitHub's 6h job timeout kills it. The workflow
schedules these runs; each run picks up where the last left off via
the ledger-tracked 5-try cap, and rows are written per attempt as
each completes):

Fix34 (Blade Dec 27 2026) — 11 agents, no Agent 12, no Agent 99.
Accountant is the 7th specialist, gets the dataset, money/math
lane, checks/fixes math BEFORE the specialist run (three-part
check: specialist pick/vuln/PoC -> Accountant math -> specialist
run + Watchdog protects during -> Boss final agree/not).
Specialists 2-8 get the WHOLE Scanner dataset; specialists
verify, pick, and work it to find bugs. Watchdog is security:
no data leak when running the PoC, no public-info leak from the
specialist. Broadcaster helps verify sources / find more.
Accountant + Boss + Watchdog check math, verify work, sealed.
Closer + Watchdog verify submittable-info completion and make
sure it all gets to Neon for Fleet 1. Fleet 2 NEVER denies.

Phase 0: Practice cycle (real Damn Vulnerable DeFi target, real specialist run)
Phase 1: Scanner (1) checks all 12 bounty sites, builds dataset
Phase 1b: Broadcaster (9) verifies sources / finds more sources
Phase 2: 7 Specialists 2-8 receive WHOLE dataset, verify + pick
Phase 3: Specialist authoring (3 Bridge / 4 Lender / 5 Gas /
  6 Solana / 7 Minter); Watchdog (8) leak-security on output
Phase 4: Watchdog sandbox/scope containment, runs PoC x3
Phase 4b: Accountant verifies math on real trial logs
Phase 5: Boss (10) triple-run consensus, no fabricated defaults
Fix29: Foundry is PRIMARY EVM gate before Python-sim gates.
Phase 6: Broadcaster formats PASS package, Neon/dashboard only
Phase 7: Accountant+Boss+Watchdog math/work/sealed check;
  Closer+Watchdog completion check; Closer submits to Neon

Fail-closed for PASS: PENDING_FLEET1_REVIEW only when Boss 3-trial
consensus, Accountant math, Watchdog containment and Closer scope
all pass and the package is sealed + triple-verified. Anything
else stages as FLEET2_POSSIBLE / FLEET2_UNSURE /
FLEET2_MORE_RESEARCH_REQUIRED for Fleet 1 to approve/deny.

Safety Guardrail: NO live platform submissions, NO wallet operations.
The fleet NEVER submits to any bounty platform; Blade submits by hand.
"""

import asyncio
import hashlib
import inspect
import json
import os
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

# ─── Agent Imports (ALL 11 Agents — no 12, no 99) ───────────────────────
from agents.b2_1_scanner import (
    normalize_str_list,attemptable_reason, is_attemptable,
    LAST_SCAN_REPORT,
                                 run as run_b2_scanner)  # Agent 1:  Scanner
from agents.b2_2_accountant import (
    run as run_b2_accountant, validate_evm_math)  # Agent 2: Accountant (7th specialist)
from agents.b2_3_bridge import run as run_b2_bridge             # Agent 3:  Bridge Specialist
from agents.b2_4_lender import run as run_b2_lender             # Agent 4:  Lender Specialist
from agents.b2_5_gas_requester import run as run_b2_gas         # Agent 5:  Gas Requester
from agents.b2_6_solana_ghost import run as run_b2_solana       # Agent 6:  Solana Ghost
from agents.b2_7_minter import run as run_b2_minter             # Agent 7:  Minter Specialist
from agents.b2_8_watchdog import (
    security_gate as watchdog_security_gate,
    security_validate_draft,
    leak_validate_package)  # Agent 8: Watchdog security gate only
from agents.b2_9_broadcaster import (
    run as run_b2_broadcaster, status_summary,
    verify_sources as broadcaster_verify_sources)  # Agent 9
from agents.b2_10_boss import run as run_b2_boss                # Agent 10: Boss
from agents.b2_11_closer import (
    run as run_b2_closer,
    verify_completion as closer_watchdog_verify_completion)  # Agent 11

from core.bounty_comms import BountyComms
from core.bounty_shared_config import SPECIALIST_MAPPING, ATTEMPT_EPOCH
from core.target_intake import resolve_target
from core.source_analysis import analyze_source, cleared_files_at_commit
from core.doability import match_specialist, preflight_doability, preflight_with_fallback
from core.finding_severity import assess_finding_severity
from core.report_text import (
    chain_is_unknown,
    chain_label,
    hash_lines,
    hash_status,
    program_header_fields,
    strip_internal_comments,
)
from core.finding_gate import validate_bug_or_nothing
from core.foundry_runner import verify_with_foundry
from core.denial_category import (
    admin_signer_assessment, classify_denial, ready_for_review)
from core.agent_chain import (
    AGENT_NAMES, AgentHashChain, seal_package, triple_verify,
    verify_chain)
from core.work_proof import make_work_proof, finalize_work_proofs
from core.role_pipeline import (
    ROLE_DESIGN, handoff_dataset_to_specialists,
    specialist_execute_poc, specialist_verify_and_pick,
    specialist_verify_foundry, trio_check_math_work_seal)
from core.fleet2_outcome import (
    PASS, POSSIBLE, UNSURE, MORE_RESEARCH_REQUIRED,
    classify_fleet2_outcome, pass_outcome, OUTCOME_FIELD_KEYS)
from core.correction_loop import (
    format_return_owner, plan_correction_pickup,
    route_correction_owner, sanitize_review_category,
    wording_fields)
from core.platform_completeness import platform_completeness
from core.practice_arena_fleet2 import (
    get_daily_practice_target,
    review_and_file_practice_submission,
)


TARGET_PLATFORM = os.getenv("TARGET_PLATFORM", "all").lower()
TARGET_BOUNTY_URL = os.getenv("TARGET_BOUNTY_URL", "").strip()

# Fix #11, item 13 (Blade, Dec 7 2026 21:45 CST): 5 tries per bounty,
# then move on — NOT 3. Retries are tracked per bounty_id in the
# ledger (attempt_count column) so the cap survives loop restarts.
MAX_ATTEMPTS_PER_BOUNTY = 5
# Dec 9 2026, bounded runs (Blade, 04:51 CST): each GitHub Actions run
# does ONE pool pass and exits cleanly instead of looping until the
# 6h job timeout kills it. The workflow schedules these hourly; a run
# picks up where the last left off via the ledger-tracked 5-try cap.
# FLEET2_MAX_POOLS=0 restores the old endless loop (local debugging
# only). FLEET2_MAX_BOUNTIES_PER_RUN caps bounties attempted per run;
# a bounty whose 5 attempts are already used is skipped WITHOUT
# consuming a slot. The __main__ entrypoint wires these in; direct
# callers of run_bounty_loop() keep the old defaults (None = no limit).
def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        return default

FLEET2_MAX_POOLS = _env_int("FLEET2_MAX_POOLS", 1)
FLEET2_MAX_BOUNTIES_PER_RUN = _env_int("FLEET2_MAX_BOUNTIES_PER_RUN", 16)
# Distinct ledger reason when the LLM cap is exhausted (fix #11 §2):
# a cap-hit day is visibly a cap-hit day (MORE_RESEARCH_REQUIRED).
LLM_CAP_EXHAUSTED = "LLM_CAP_EXHAUSTED"
# Idle pacing for the continuous loop (seconds): between scrape pools,
# and when a scrape finds nothing to attempt. The loop never spins.
LOOP_POOL_PAUSE_SECONDS = 60
LOOP_IDLE_SLEEP_SECONDS = 600

# Agent id -> (name, run fn). Ids match SPECIALIST_MAPPING in config.
SPECIALIST_BY_ID = {
    3: ("bridge", run_b2_bridge),
    4: ("lender", run_b2_lender),
    5: ("gas", run_b2_gas),
    6: ("solana", run_b2_solana),
    7: ("minter", run_b2_minter),
}


def comms_for(comms, agent_id):
    """Neon comms attributed to the actual agent (Fix25: no Agent
    99 pipeline identity; the Closer submits final results). Test
    fakes without for_agent pass through unchanged."""
    fn = getattr(comms, "for_agent", None)
    if fn is None or agent_id not in AGENT_NAMES:
        return comms
    return fn(agent_id, AGENT_NAMES[agent_id])


def _chain_for(bounty: dict) -> AgentHashChain:
    chain = bounty.get("_hash_chain")
    if not isinstance(chain, AgentHashChain):
        chain = AgentHashChain(bounty.get("bounty_id") or "")
        bounty["_hash_chain"] = chain
    return chain


def _wp(bounty, agent_id, action, sources=None,
        verification_method=None, records=None, checks=None,
        outcome=None):
    """Record one agent's shown work (Blade Dec 25: sources,
    verification_method, actual records, checks with results,
    outcome -- like his bounties_onchain_data dataset. No
    run/not_run filler, a hash alone verifies nothing)."""
    if agent_id not in AGENT_NAMES:
        return None
    entry = make_work_proof(
        agent_id, action, sources=sources,
        verification_method=verification_method, records=records,
        checks=checks, outcome=outcome)
    bounty.setdefault("_work_proofs", []).append(entry)
    return entry


def _scanner_work(bounty, target):
    """Scanner's shown work, mirroring Blade's example dataset:
    sources, verification_method, programs[] with contracts[] and
    per-contract onchain_verification, summary counts."""
    target = target or {}
    contracts = []
    for entry in target.get("structured_scope") or []:
        if not isinstance(entry, dict):
            continue
        contracts.append({
            "name": entry.get("name") or "",
            "chain": entry.get("chain") or target.get("chain") or "",
            "chain_id": entry.get("chain_id"),
            "address": entry.get("address") or "",
            "explorer_url": entry.get("explorer_url") or "",
            "listed_in_official_scope": True,
            "onchain_verification":
                entry.get("onchain_verification") or {},
            "source_verification":
                entry.get("source_verification") or {},
        })
    if not contracts:
        code_on_chain = target.get("code_on_chain") or {}
        for addr in target.get("in_scope_addresses") or []:
            contracts.append({
                "name": "",
                "chain": (target.get("address_chains") or {}).get(
                    str(addr).lower()) or target.get("chain") or "",
                "chain_id": target.get("chain_id"),
                "address": addr,
                "explorer_url": "",
                "listed_in_official_scope": True,
                "onchain_verification": {
                    "rpc_endpoint": target.get("rpc_url") or "",
                    "has_bytecode": code_on_chain.get(addr),
                },
            })
    source_files = target.get("source_files") or []
    program = {
        "program_name": bounty.get("bounty_title")
        or bounty.get("bounty_id"),
        "platform": bounty.get("bounty_platform"),
        "program_slug": bounty.get("program_slug") or "",
        "program_url": bounty.get("platform_url")
        or bounty.get("program_url") or "",
        "scope_url": bounty.get("scope_url") or "",
        "max_bounty_usd": bounty.get("program_max_payout_usd"),
        "vulnerability_type": bounty.get("vulnerability_type") or "",
        "repo_url": target.get("repo_url")
        or bounty.get("repo_url") or "",
        "repo_commit": target.get("repo_commit") or "",
        "repo_source": target.get("repo_source") or "",
        "chain": target.get("chain") or "",
        "chain_id": target.get("chain_id"),
        "asset_class": target.get("asset_class") or "",
        "assets_in_scope_count": len(contracts),
        "contracts": contracts,
        "source_files_fetched": len(source_files),
        "source_file_paths": [
            f.get("path") for f in source_files
            if isinstance(f, dict) and f.get("path")][:50],
        "source_fetch_status": target.get("source_fetch_status") or "",
        "source_fetch_reason": target.get("source_fetch_reason") or "",
        "source_state": target.get("source_state") or "",
        "source_state_key": target.get("source_state_key") or "",
        "verified_source_records":
            target.get("verified_source_records") or [],
        "verified_source_fetch":
            target.get("verified_source_fetch") or {},
        "onchain_verified_count":
            target.get("onchain_verified_count") or 0,
        "onchain_verification_error":
            target.get("onchain_verification_error") or "",
    }
    return {
        "sources": {
            "program_listing": program["program_url"],
            "program_scope": program["scope_url"]
            or program["program_url"],
            "repo": program["repo_url"],
            "onchain_rpc": target.get("rpc_url") or "",
            "fleet1_market_data":
                bounty.get("fleet1_market_data") or {},
            "discovery_help_broadcaster_closer":
                bool(bounty.get("discovery_help")),
        },
        "verification_method": {
            "bytecode": "eth_getCode at the recorded block; "
                        "has_bytecode true when result != 0x",
            "balance": "eth_getBalance at the recorded block "
                       "(native token only)",
            "proxy": "eth_getStorageAt of EIP-1967 implementation "
                     "slot; non-zero means proxy",
            "chain_check": "eth_chainId on the RPC must equal the "
                           "expected chain_id",
            "scope": "contract listed in the program's published "
                     "scope; explorer host checked",
            "source": "repo tree fetched at pinned commit; "
                      "supported source files inventoried",
            "verified_source": "Sourcify v2 (all chains), Routescan "
                               "(ETH/AVAX), Blockscout; 403 = "
                               "unknown, not unverified",
        },
        "records": {
            "dataset": "Fleet 2 Scanner pick: program, published "
                       "scope contracts with on-chain verification, "
                       "fetched source inventory",
            "generated_at_utc":
                datetime.now(timezone.utc).isoformat(),
            "purpose": "Show Scanner's actual acquired data and "
                       "checks for this attempt; no exploit data.",
            "programs": [program],
            "platform_totals":
                (LAST_SCAN_REPORT.get("bounties_onchain_data") or {})
                .get("platform_totals") or {},
            "bounties_onchain_data_summary":
                (LAST_SCAN_REPORT.get("bounties_onchain_data") or {})
                .get("summary") or {},
            "summary": {
                "program_count": 1,
                "platform": program["platform"],
                "contract_count": len(contracts),
                "onchain_verified_count":
                    program["onchain_verified_count"],
                "source_files_fetched": len(source_files),
            },
        },
        "checks": [{
            "check": "in-scope contracts verified on-chain",
            "result": (f"{program['onchain_verified_count']}/"
                       f"{len(contracts)} with bytecode confirmed"),
            "error": program["onchain_verification_error"],
        }, {
            "check": "supported source fetched at pinned commit",
            "result": (f"{len(source_files)} file(s), commit "
                       f"{program['repo_commit'] or 'unpinned'}"),
            "source_fetch_status": program["source_fetch_status"],
        }],
        "outcome": {
            "bounty_id": bounty.get("bounty_id"),
            "platform": program["platform"],
            "passed_downstream":
                "program + scope contracts + source inventory "
                "whole dataset to 7 specialists 2-8 incl. Accountant",
        },
    }


def _wp_block(bounty, target=None, analysis=None, poc_code="",
              reason="", routed_specialist_id=None, trials=None,
              formatted_submission="", fleet2_outcome="",
              math_verified=None, math_reason="",
              sandbox_build_hash=None,
              sandbox_destruction_hash=None):
    """Assemble shown work for agents 1-11 before Neon staging:
    recorded entries, specialist domain checks, staging checks
    over actual outcome data; no fake filler entries."""
    analysis = analysis or {}
    target = target or {}
    context = {
        "source_inventory": target.get("source_inventory")
        or _source_inventory(target),
        "excerpt_files": analysis.get("excerpt_files") or [],
        "excerpt_functions": analysis.get("excerpt_functions") or [],
        "target_file": analysis.get("target_file") or "",
        "target_function": analysis.get("target_function") or "",
        "poc_code": poc_code or "",
        "poc_hash": _poc_hash(poc_code) if poc_code else None,
        "staging": {
            "bounty_id": bounty.get("bounty_id"),
            "program_name": bounty.get("bounty_title"),
            "platform": bounty.get("bounty_platform"),
            "program_url": bounty.get("platform_url")
            or bounty.get("program_url") or "",
            "program_max_payout_usd":
                bounty.get("program_max_payout_usd"),
            "estimated_payout": bounty.get("estimated_payout"),
            "in_scope_addresses":
                target.get("in_scope_addresses") or [],
            "target_address": analysis.get("target_address")
            or target.get("contract_address") or "",
            "repo_url": target.get("repo_url")
            or bounty.get("repo_url") or "",
            "source_files_fetched":
                len(target.get("source_files") or []),
            "poc_code": poc_code or "",
            "poc_hash": _poc_hash(poc_code) if poc_code else "",
            "trials": trials or [],
            "formatted_submission": formatted_submission or "",
            "fleet2_outcome": fleet2_outcome,
            "outcome_reason": reason,
            "math_verified": math_verified,
            "math_reason": math_reason,
            "sandbox_build_hash": sandbox_build_hash,
            "sandbox_destruction_hash": sandbox_destruction_hash,
        },
    }
    return finalize_work_proofs(
        bounty.get("_work_proofs") or [], context=context,
        not_run_reason=reason,
        routed_specialist_id=routed_specialist_id
        or bounty.get("assigned_agent_id"))


def _record_role_work(bounty, pool=None, dataset=None):
    """Fix32 shown work: Broadcaster source verification, then
    specialists 2-8 verify/pick from the WHOLE dataset.
    Accountant (7th specialist) receives dataset, assigns nothing to others.
    Idempotent per attempt via bounty flags."""
    if bounty.get("_role_work_recorded"):
        return bounty.get("_role_handoff") or {}
    pool = pool or bounty.get("_scanner_pool") or [bounty]
    dataset = (dataset or bounty.get("_scanner_dataset")
               or LAST_SCAN_REPORT.get("bounties_onchain_data"))
    broadcaster = broadcaster_verify_sources(pool, dataset)
    handoff = handoff_dataset_to_specialists(pool, dataset)
    picked = specialist_verify_and_pick(pool, handoff["dataset"])
    # specialist_verify_and_pick annotates the pool bounty objects;
    # if this bounty is a normalized copy, carry its pick across.
    for item in pool:
        if isinstance(item, dict) and item.get("bounty_id") == \
                bounty.get("bounty_id"):
            for key in ("broadcaster_source_check", "specialist_pick",
                        "specialist_dataset_hash",
                        "specialist_dataset_recipients",
                        "assigned_agent_id", "assigned_specialist",
                        "specialist_match"):
                if item.get(key) not in (None, "", {}, []):
                    bounty[key] = item[key]
            break
    bounty["accountant_gets_dataset"] = True
    bounty.pop("accountant_assignment", None)
    bounty["_scanner_dataset"] = handoff["dataset"]
    bounty["_role_handoff"] = {
        "broadcaster": broadcaster, "handoff": handoff,
        "specialist_picks": picked}
    bounty["_role_work_recorded"] = True
    check = bounty.get("broadcaster_source_check") or {}
    _wp(bounty, 9, "verify_sources_find_more",
        sources={"dataset_hash": handoff["dataset_hash"],
                 "source_urls": check.get("source_urls") or []},
        verification_method={
            "sources": "every source URL in Scanner records; "
                       "repo OR verified-source eligibility; "
                       "additional repo/explorer/scope/provider "
                       "sources named, missing named"},
        records=check,
        checks=[{
            "check": "sources verified / more sources found",
            "result": (f"{check.get('source_url_count', 0)} source "
                       f"URL(s), {len(check.get('additional_sources_found') or [])} "
                       "additional, eligible="
                       f"{check.get('eligible_repo_or_verified_source')}"),
            "missing_sources": check.get("missing_sources") or [],
        }],
        outcome=broadcaster["outcome"])
    pick = bounty.get("specialist_pick") or {}
    for agent_id in range(2, 9):
        mine = [x for x in picked["picks"]
                if x.get("picked_by_agent_id") == agent_id]
        verification = next(
            (v for v in pick.get("specialist_verifications") or []
             if v.get("agent_id") == agent_id), {})
        _wp(bounty, agent_id, "verify_pick_whole_dataset",
            sources={"dataset_hash": handoff["dataset_hash"],
                     "dataset_recipients":
                         handoff["recipient_agent_ids"],
                     "accountant_recipient": True},
            verification_method={
                "dataset": "specialist received WHOLE Scanner "
                           "dataset; verified every program; "
                           "eligibility repo OR verified source; "
                           "picked own work (Watchdog security)"},
            records={
                "dataset_program_count": handoff["program_count"],
                "dataset_contract_count": handoff["contract_count"],
                "this_bounty_verification": verification,
                "picked_bounty_ids": [x.get("bounty_id") for x in mine],
                "this_bounty_pick": pick,
            },
            checks=[{
                "check": "whole dataset verified; own pick made",
                "result": (f"verified {handoff['program_count']} "
                           f"program(s); picked {len(mine)}; "
                           "this bounty picked_by="
                           f"{pick.get('picked_by_agent_id')}"),
            }],
            outcome={
                "picked_bounty_ids": [x.get("bounty_id") for x in mine],
                "author_agent_id": pick.get("author_agent_id"),
                "passed_downstream": (
                    "specialist works picked dataset program; "
                    "Accountant participates in all decisions")})
    return bounty["_role_handoff"]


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

    # Fix #11, B-LOW-4: manual hunts are restricted to the 12 listed
    # platforms — and, among them, only the live ones with fetchable
    # program pages. Cantina is NOT on the 12-site list; HackerOne is
    # a deliberately skipped source (JS + GraphQL, needs a token).
    # Anything else is rejected with a log line, never staged as a
    # denial for a spent cycle.
    if "hackerone.com" in host:
        print(f"[PIPELINE] Manual hunt rejected: HackerOne is a skipped "
              f"source (not fetchable without a token): {url}")
        raise ValueError(f"manual hunt: HackerOne URLs are not accepted: {url}")
    if "cantina.xyz" in host:
        print(f"[PIPELINE] Manual hunt rejected: Cantina is not one of "
              f"the 12 listed bounty sources: {url}")
        raise ValueError(f"manual hunt: Cantina URLs are not accepted: {url}")
    if "immunefi.com" in host:
        platform, bounty_id = "immunefi", f"immunefi:{slug}"
    elif "bugcrowd.com" in host:
        platform, bounty_id = "bugcrowd", f"bugcrowd:{slug}"
    elif "code4rena.com" in host:
        platform, bounty_id = "code4rena", f"code4rena:{slug}"
    elif "sherlock.xyz" in host:
        platform, bounty_id = "sherlock", f"sherlock:{slug}"
    elif "disclose.io" in host:
        platform, bounty_id = "disclose", f"disclose:{slug}"
    elif "bountiesalert.com" in host:
        platform, bounty_id = "bountiesalert", f"bountiesalert:{slug}"
    else:
        print(f"[PIPELINE] Manual hunt rejected: {host or url} is not one "
              f"of the 12 listed bounty sources: {url}")
        raise ValueError(f"manual hunt: host is not a listed bounty source: {url}")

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
        # Fix #11, B-LOW-5: the type is "unknown" until intake /
        # source analysis sets it from the program — a bare URL
        # carries no type information.
        "vulnerability_type": "unknown",
        "raw": {"manual_url": url},
    }


# ─── Helper: Select Specialist Based on Bounty ──────────────────────────

def _has_rust_source(target) -> bool:
    return any(str((f or {}).get("path") or "").lower().endswith(".rs")
               for f in ((target or {}).get("source_files") or [])
               if isinstance(f, dict))


def _has_evm_source(target) -> bool:
    """True when fetched source includes a Solidity/Vyper file."""
    for f in (target or {}).get("source_files") or []:
        path = f.get("path", "") if isinstance(f, dict) else str(f)
        if str(path).lower().endswith((".sol", ".vy")):
            return True
    return False


def _foundry_verified(foundry) -> bool:
    """Structurally verified Foundry proof (Fix29): flag + asserting
    test + 3/3 ok runs. The flag alone is never trusted."""
    if not isinstance(foundry, dict) or foundry.get("verified") is not True:
        return False
    test_code = foundry.get("test_code")
    runs = foundry.get("runs")
    return bool(
        isinstance(test_code, str) and test_code.strip()
        and re.search(r"\bassert\w*\s*\(", test_code)
        and isinstance(runs, list) and len(runs) == 3
        and all(isinstance(r, dict) and r.get("ok") is True
                and r.get("rc", 0) == 0 for r in runs))


def _python_sim_optional(foundry) -> bool:
    """Python simulation is optional only when Foundry passed."""
    return _foundry_verified(foundry)


def _foundry_trial_records(foundry) -> list:
    """Real Foundry runs as trial records (labelled foundry, never
    dressed up as Python simulation trials)."""
    records = []
    for run in (foundry or {}).get("runs") or []:
        if not isinstance(run, dict):
            continue
        records.append({
            "tool": "foundry",
            "passed": run.get("ok") is True,
            "agreed": run.get("ok") is True,
            "exit_code": run.get("rc", 0),
            "stdout": str((foundry or {}).get("reason") or ""),
            "stderr": "",
            "tests_passed": run.get("passed"),
            "tests_failed": run.get("failed"),
        })
    return records


def select_specialist_agent(bounty: dict, target: dict = None):
    """
    Chooses the correct specialist agent based on bounty title / vulnerability type.
    Returns (agent_id, agent_name, agent_run_fn). One-arg calls keep
    working (existing tests / practice cycle).

    Asset-class routing (gap 3): a website_app / node_software target
    with no Solidity/Vyper source has NO applicable EVM specialist —
    returns (None, "not_applicable", None) instead of stamping an EVM
    template on it (the powpeg-node/Minter mismatch); the runner
    short-circuits such targets with an honest not-applicable denial
    before ever calling a specialist. A solana_program asset routes
    to the Solana specialist regardless of title keywords.

    Otherwise keyword routing first; then the config
    SPECIALIST_MAPPING keyed by vulnerability_type; default is the
    Minter (Agent 7), the deliberate fallback for types with no
    dedicated specialist.
    """
    asset_class = str((target or {}).get("asset_class") or "").strip().lower()
    if asset_class in ("website_app", "node_software") \
            and not _has_evm_source(target):
        return None, "not_applicable", None
    # Fix26: the pre-flight's assigned specialist (routed by fetched
    # source, with fallback) wins. solana_program only forces Agent 6
    # when Rust source was actually fetched — Stargate was tagged
    # solana_program while its fetched repo was Solidity.
    _pre_assigned = bounty.get("assigned_agent_id")
    if asset_class == "solana_program" and _pre_assigned is None \
            and _has_rust_source(target):
        name, run_fn = SPECIALIST_BY_ID[6]
        return 6, name, run_fn
    assigned = bounty.get("assigned_agent_id") or (
        (bounty.get("specialist_match") or {}).get("agent_id"))
    if assigned in SPECIALIST_BY_ID:
        name, run_fn = SPECIALIST_BY_ID[assigned]
        return assigned, name, run_fn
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
            # Fix #11, B-LOW-8: the old `bounty_size_usd` compat
            # alias is deleted; the program maximum is read from
            # `program_max_payout_usd` only.
            "program_max_payout_usd": b.get("program_max_payout_usd"),
            "estimated_payout": None,
            # Fix #11, B-LOW-5/6: "unknown" until intake / source
            # analysis sets the type from the program.
            "vulnerability_type": b.get("vulnerability_type") or "unknown",
            # Measured detail signals for the attemptability gate
            # (fix #11, item 12) — carried through from the scanner.
            "has_repo": bool(b.get("repo_url") or b.get("has_repo")),
            "has_scope": bool(b.get("has_scope") or b.get("scope")),
            "has_onchain_target": bool(b.get("has_onchain_target")),
            "detail_completeness": b.get("detail_completeness", 0.0),
            "github_org_url": b.get("github_org_url") or "",
            "repo_source": b.get("repo_source") or "",
            "repo_resolution": b.get("repo_resolution") or "",
            "scope": normalize_str_list(b.get("scope")),
            "asset_names": list(b.get("asset_names") or []),
            "program_url": b.get("program_url") or b.get("platform_url") or "",
            "program_max_payout_unknown_reason":
                b.get("program_max_payout_unknown_reason") or "",
            "solvability_score": b.get("solvability_score"),
            "priority_score": b.get("priority_score"),
            "attemptable": b.get("attemptable"),
            "specialist_match": b.get("specialist_match"),
            "assigned_specialist": b.get("assigned_specialist"),
            "assigned_agent_id": b.get("assigned_agent_id"),
            "attemptable_reason": b.get("attemptable_reason") or "",
            # Tree-verification verdict (Grafana gate): carried so
            # the loop's is_attemptable re-check sees the same
            # verdict the scanner made — docs-only/unverified repos
            # stay not picked, unassigned.
            "repo_source_status": b.get("repo_source_status") or "unverified",
            "repo_source_verified": bool(b.get("repo_source_verified")),
            "repo_source_reason": b.get("repo_source_reason") or "",
            "picked": bool(b.get("picked", b.get("attemptable"))),
            "not_picked_reason": b.get("not_picked_reason") or "",
            "rejected_repos": list(b.get("rejected_repos") or []),
            "fleet1_market_data": b.get("fleet1_market_data") or {},
            "discovery_help": b.get("discovery_help") or {},
            # Fix32 role records survive normalization.
            "broadcaster_source_check":
                b.get("broadcaster_source_check") or {},
            "specialist_pick": b.get("specialist_pick") or {},
            "specialist_dataset_hash":
                b.get("specialist_dataset_hash") or "",
            "specialist_dataset_recipients":
                list(b.get("specialist_dataset_recipients") or []),
            "accountant_gets_dataset": True,
            # Fix31: structured scope + dataset record must survive
            # normalization or the loop gate re-check loses the
            # verified-source/address-only verdict Scanner made.
            "platform": b.get("platform") or "",
            "program_slug": b.get("program_slug") or "",
            "scope_url": b.get("scope_url") or "",
            "structured_scope": list(b.get("structured_scope") or []),
            "scope_onchain": b.get("scope_onchain"),
            "raw": b,
        }
        normalized.append(norm)

    return normalized


# ─── Helper: Stage a Fleet 2 outcome (never a denial) ───────────────────

def _is_cap_exhaustion(text: str) -> bool:
    """True when `text` describes an LLM rate-limit / cap failure
    (fix #11 §2). `query_llm` returns None after 3 exhausted 429s and
    `analyze_source` records that as llm_error="query_llm returned
    None" with a "rate limit exhausted" note; a raised 429 surfaces
    as "429" / "rate limit" in the error text. Anything else (a
    transport error, an unparseable reply) is an ordinary failure,
    not a cap — it stages UNSURE and is retried, never the cap.
    """
    t = (text or "").lower()
    return "429" in t or "rate limit" in t or "rate_limit" in t


def _poc_hash(poc_code) -> str | None:
    """SHA-256 of a PoC (None when there is no PoC text to hash)."""
    if not poc_code or not str(poc_code).strip():
        return None
    return hashlib.sha256(str(poc_code).encode("utf-8")).hexdigest()



def _honest_no_poc_artifact(reason: str, bounty: dict = None,
                            what_tried: list = None) -> str:
    """NO REAL POC artifact when no real PoC was produced (UNSURE).

    Blade (Dec 17): "i dont want a sample poc i want the real problem
    with a real poc thats submittable". When analysis cannot ground
    a real bug with a demonstrable PoC, the stored record says so
    plainly, with what was tried — never a sample/observation
    template dressed as an attempt, never a fabricated finding.
    """
    title = (bounty or {}).get("bounty_title") or (bounty or {}).get("bounty_id") or "unknown bounty"
    tried = "\n".join(f"# - {step}" for step in (what_tried or []) if step)
    return (
        "# NO REAL POC — UNSURE ATTEMPT ARTIFACT (NOT A FINDING, NOT A SAMPLE)\n"
        f"# Target: {title}\n"
        f"# Reason no real PoC was produced: {reason}\n"
        + (f"# What was tried:\n{tried}\n" if tried else "")
        + "# No exploit code was attempted and no vulnerability is claimed.\n"
    )



def _not_applicable_artifact(reason: str, bounty: dict = None,
                             what_tried: list = None) -> str:
    """NO REAL POC not-applicable artifact: no specialist/source
    applies, so no PoC was attempted — stored instead of a
    wrong-chain or wrong-asset template."""
    title = (bounty or {}).get("bounty_title") or (bounty or {}).get("bounty_id") or "unknown bounty"
    tried = "\n".join(f"# - {step}" for step in (what_tried or []) if step)
    return (
        "# NO REAL POC — NOT APPLICABLE (MORE RESEARCH REQUIRED, NOT A FINDING)\n"
        f"# Target: {title}\n"
        f"# Reason: {reason}\n"
        + (f"# What was tried:\n{tried}\n" if tried else "")
        + "# No exploit code was attempted and no vulnerability is claimed.\n"
    )


def _root_cause_chain(target, analysis, gate_reason: str) -> list:
    """Earliest-first non-PASS cause chain (gap 5): the report must name
    the first thing that actually failed (no source / ungrounded
    analysis / unknown chain), not only the last gate that noticed.
    Ends with ``gate: <gate_reason>``."""
    target = target or {}
    chain = []
    source_files = target.get("source_files") or []
    fetch_status = str(target.get("source_fetch_status") or "").strip()
    fetch_reason = str(target.get("source_fetch_reason") or "").strip()
    if not source_files and (fetch_reason or fetch_status.lower() in (
            "failed", "unavailable", "not_fetched", "error", "none")
            or target.get("repo_url")):
        detail = fetch_reason or fetch_status or \
            "repo resolved but no source files were fetched"
        chain.append(f"no source fetched: {detail}")
    if analysis is None:
        chain.append("source analysis did not run")
    elif not analysis.get("grounded"):
        notes = "; ".join(
            str(n) for n in (analysis.get("validation_notes") or []) if n)
        detail = notes or str(analysis.get("llm_error") or "") or \
            "analysis not grounded in fetched source"
        chain.append(f"source analysis ungrounded: {detail}")
    if chain_is_unknown(target):
        chain.append(
            "chain unknown: intake could not resolve the chain "
            f"(chain_status={target.get('chain_status') or 'unset'}, "
            f"chain={target.get('chain') or 'unset'}, "
            f"chain_id={target.get('chain_id') or 'unset'}) — "
            "refusing a wrong-chain PoC")
    asset_class = str(target.get("asset_class") or "").strip()
    if asset_class in ("website_app", "node_software") \
            and not _has_evm_source(target):
        chain.append(
            f"asset class {asset_class}: no EVM specialist applies "
            "and no Solidity/Vyper source was fetched")
    if gate_reason:
        chain.append(f"gate: {gate_reason}")
    return chain


def _specialist_summary(specialist) -> dict:
    """Lean specialist record for non-PASS payloads/reports.

    The specialist result used to be thrown away on non-pass, so rows
    had no agent at all. Keep identity + target + outcome; drop
    bulky/duplicated fields (source_files, poc_code, draft).
    """
    if not isinstance(specialist, dict) or not specialist:
        return {}
    summary = {}
    for key in ("agent_id", "agent", "agent_name", "routed_specialist",
                # Fix23: author identity was stripped here, so Neon
                # rows lost who actually wrote the PoC.
                "poc_author_agent_id", "poc_author",
                "target_file", "target_function", "function_selector",
                "contract_address", "chain", "chain_id", "asset_class",
                "error", "not_applicable", "no_real_poc", "outcome_kind",
                "grounded", "what_tried", "timestamp"):
        if specialist.get(key) not in (None, "", [], {}):
            summary[key] = specialist[key]
    if "agent_name" not in summary and summary.get("agent"):
        summary["agent_name"] = summary["agent"]
    return summary


def _submitting_specialist(bounty, analysis=None,
                           specialist_summary=None):
    """(agent_id, name) of the bounty hunter who submitted these
    files to Neon and owns pulling a return back (Blade Dec 28):
    PoC author first, then the routed/assigned specialist, then
    the correction owner, then the Closer (11) who stages to
    Neon — every row records an owner."""
    a = analysis if isinstance(analysis, dict) else {}
    spec = specialist_summary if isinstance(
        specialist_summary, dict) else {}
    b = bounty if isinstance(bounty, dict) else {}
    candidates = (
        a.get("poc_author_agent_id"), spec.get("poc_author_agent_id"),
        spec.get("agent_id"), b.get("assigned_agent_id"),
        (b.get("specialist_match") or {}).get("agent_id"),
        b.get("_correction_owner_agent_id"))
    for cand in candidates:
        try:
            agent_id = int(cand)
        except (TypeError, ValueError):
            continue
        if 1 <= agent_id <= 11:
            return agent_id, AGENT_NAMES.get(agent_id, "")
    return 11, AGENT_NAMES[11]


def _fleet1_payload_fields(analysis=None, specialist_summary=None,
                           verdict="", verdict_reason="",
                           trial_results=None, scope_check=None,
                           simulation_poc=None, target=None,
                           category=None, outcome=None) -> dict:
    """Top-level Neon payload fields Fleet 1 reads (Fix23 audit).

    Audit vs the Fleet 1 renderer (fleet1_review_bridge
    extract_fleet2_info / denial builder): it reads flat payload
    keys (agent_name, agent_id, attempt_count, trial_results,
    poc_code, program_url, repo_url, target_address,
    target_function, chain, program_max_payout_usd,
    finding_severity, hashes, submitted_at/denied_at) and the
    denial_reason — everything else was buried in nested
    analysis/closer dicts or absent: provider attempts, fidelity
    gate result, PoC author, scope basis, verdict reason,
    simulation_poc. Those now travel flat on BOTH non-PASS and
    pending rows, with honest not_run/empty values (never
    invented) when a gate never ran. Nothing here submits
    anywhere; Fleet 1 / Blade review only.
    """
    analysis = analysis if isinstance(analysis, dict) else {}
    spec = specialist_summary if isinstance(specialist_summary, dict) else {}
    trials = list(trial_results) if trial_results else []
    fidelity = analysis.get("simulation_fidelity")
    if not isinstance(fidelity, dict) or "passed" not in fidelity:
        fidelity = {
            "passed": None, "status": "not_run",
            "notes": ["fidelity gate did not run for this attempt"],
        }
    if isinstance(scope_check, dict) and scope_check:
        scope = {
            "guideline_check": scope_check.get("guideline_check")
                               or scope_check.get("status") or "",
            "scope_basis": scope_check.get("scope_basis") or "",
            "in_scope": scope_check.get("in_scope"),
            "reason": scope_check.get("reason") or "",
        }
    else:
        scope = {
            "guideline_check": "not_run",
            "scope_basis": "",
            "in_scope": None,
            "reason": ("Closer scope check did not run for this "
                       "attempt (staged before the Closer gate); "
                       "scope is unproven, not assumed"),
        }
    author_id = analysis.get("poc_author_agent_id")
    if author_id is None:
        author_id = spec.get("poc_author_agent_id")
    author_name = (analysis.get("poc_author") or spec.get("poc_author")
                   or spec.get("agent_name") or "")
    # Fix24/25: Fleet 1 review category + chain metadata flat, so
    # Fleet 1 renders its review suggestion and the resolved chain
    # (status/source) without digging nested dicts. Fleet 2 itself
    # never denies: fleet2_outcome is PASS/POSSIBLE/UNSURE/
    # MORE_RESEARCH_REQUIRED.
    if not isinstance(category, dict) or not category:
        category = (ready_for_review()
                    if verdict == "PENDING_FLEET1_REVIEW"
                    else classify_denial(verdict_reason,
                                         analysis=analysis,
                                         scope_check=scope_check))
    _target = target if isinstance(target, dict) else {}
    if not isinstance(outcome, dict) or not outcome:
        outcome = (pass_outcome() if verdict == "PENDING_FLEET1_REVIEW"
                   else classify_fleet2_outcome(
                       verdict_reason, category=category,
                       analysis=analysis, trial_results=trials,
                       scope_check=scope_check))
    # Fix36: no outcome/report field renders a failed validation
    # as a denial, for any program/platform/chain. Every category
    # alias carries the sanitized value for this outcome.
    _outcome_name = outcome.get("fleet2_outcome", UNSURE)
    _complete = bool(
        (outcome.get("platform_completeness") or {}).get("complete")
        or outcome.get("correction_eligible") is False
        and outcome.get("fleet1_review_category") == "READY_FOR_REVIEW")
    _sanitized = sanitize_review_category(
        outcome.get("fleet1_review_category")
        or category.get("fleet1_review_category")
        or category.get("denial_category", ""),
        _outcome_name,
        gate_passed=(_outcome_name == PASS), complete=_complete)
    _wording = wording_fields(_outcome_name,
                              gate_passed=(_outcome_name == PASS),
                              complete=_complete)
    return {
        "fleet2_outcome": _outcome_name,
        "fleet2_outcome_reason": outcome.get("fleet2_outcome_reason", ""),
        **{k: (outcome.get(k) if outcome.get(k) is not None
               else _wording.get(k)) for k in OUTCOME_FIELD_KEYS},
        "fleet1_review_category": _sanitized,
        "denial_category": _sanitized,
        "review_category": _sanitized,
        "outcome_category": _sanitized,
        "validity_status": category.get("validity_status", ""),
        "category_reason": category.get("category_reason", ""),
        "admin_signer": category.get("admin_signer")
                        or admin_signer_assessment(analysis),
        "chain_status": _target.get("chain_status") or "",
        "chain_source": _target.get("chain_source") or "",
        "specialist_domain": analysis.get("specialist_domain") or "",
        "llm_provider": analysis.get("llm_provider") or "",
        "llm_model": analysis.get("llm_model") or "",
        "llm_provider_attempts":
            list(analysis.get("llm_provider_attempts") or []),
        "llm_chain_config": dict(analysis.get("llm_chain_config") or {}),
        "simulation_fidelity": fidelity,
        "fidelity_gate_result": fidelity,
        "poc_author_agent_id": author_id,
        "poc_author": author_name,
        "author_agent_id": author_id,
        "author_agent": author_name,
        "scope_basis": scope["scope_basis"],
        "scope_check": scope,
        "verdict": verdict,
        "verdict_reason": verdict_reason,
        "simulation_poc": (simulation_poc if simulation_poc is not None
                           else analysis.get("simulation_poc") or ""),
        "simulation_poc_rejected":
            analysis.get("simulation_poc_rejected") or "",
        "trial_results": trials,
        "trials_run": len(trials),
        "trials_passed": sum(
            1 for t in trials
            if isinstance(t, dict) and t.get("passed") is True),
        "consensus_trials": len(trials),
        "target_file": (analysis.get("target_file")
                        or spec.get("target_file") or ""),
        "target_function": (analysis.get("target_function")
                            or spec.get("target_function") or ""),
    }


def _payload_target(target: dict) -> dict:
    """Target copy for ledger payloads: source inventory, not content.

    Fetched source content does not belong in every Neon row; paths
    + sizes prove what was fetched without bloating the payload.
    """
    target = dict(target or {})
    files = target.pop("source_files", None) or []
    target["source_inventory"] = [
        {"path": f.get("path", ""), "bytes": len(f.get("content") or ""),
         "source_provider": f.get("source_provider"),
         "source_address": f.get("source_address"),
         "chain_id": f.get("chain_id"),
         "source_hash": f.get("source_hash")}
        for f in files if isinstance(f, dict)]
    target.pop("analysis", None)
    target.pop("source_analysis", None)
    return target


def _payload_bounty(bounty: dict) -> dict:
    """Bounty copy for payloads, minus runner-private keys."""
    return {k: v for k, v in (bounty or {}).items()
            if not str(k).startswith("_") and k != "raw"}


def _payout_lines(bounty: dict) -> tuple:
    """(program_max_line, estimated_line) — honest payout rendering.

    Program maximum is labelled as a ceiling, or unknown with the
    reason; the finding-level estimate is None with its reason,
    never $0.00 and never the program maximum.
    """
    program_max = (bounty or {}).get("program_max_payout_usd")
    if program_max is None:
        reason = ((bounty or {}).get("program_max_payout_unknown_reason")
                  or "source publishes no payout amount")
        program_line = f"unknown ({reason})"
    else:
        try:
            program_line = (f"${float(program_max):,.2f} "
                            f"(program maximum — not a finding estimate)")
        except (TypeError, ValueError):
            program_line = f"{program_max} (program maximum as published)"
    estimated_line = ("None — no finding established, so no "
                      "finding-level payout estimate exists")
    return program_line, estimated_line



def _outcome_formatted_submission(bounty: dict, reason: str, poc_code: str,
                                 trial_results: list, target: dict = None,
                                 analysis: dict = None,
                                 root_cause: list = None,
                                 specialist: dict = None,
                                 attempt_count: int = 1,
                                 attempt_started_at: str = None,
                                 what_tried: list = None,
                                 does_not_count: bool = False,
                                 sandbox_build_hash: str = None,
                                 sandbox_destruction_hash: str = None,
                                 fleet2_outcome: str = UNSURE) -> str:
    """Honest markdown for a non-PASS attempt, complete header.

    Labelled with the Fleet 2 outcome (POSSIBLE / UNSURE /
    MORE_RESEARCH_REQUIRED — Fleet 2 never denies) — never a
    finding. Reports go to Blade/Fleet 1 review, never a platform.
    """
    trials = trial_results or []
    if trials:
        lines = []
        for i, t in enumerate(trials, 1):
            if isinstance(t, dict):
                lines.append(
                    f"- Trial {t.get('trial', i)}: exit_code={t.get('exit_code')}, "
                    f"passed={t.get('passed')}")
            else:
                lines.append(f"- Trial {i}: {t!r}")
        trials_md = "\n".join(lines)
    else:
        trials_md = "- No trials ran for this attempt (see outcome reason)."
    header = program_header_fields(bounty, target, analysis,
                                   date_iso=attempt_started_at)
    target = target or {}
    fetch_status = target.get("source_fetch_status") or (
        "fetched" if target.get("source_files") else "unknown")
    fetch_reason = target.get("source_fetch_reason") or ""
    fetch_line = str(fetch_status) + (f" — {fetch_reason}" if fetch_reason else "")
    spec = _specialist_summary(specialist)
    agent_line = spec.get("agent_name") or spec.get("agent") or "not run"
    if spec.get("routed_specialist"):
        agent_line += f" (routed specialist: {spec['routed_specialist']})"
    attempt_line = f"{attempt_count}/{MAX_ATTEMPTS_PER_BOUNTY}"
    if does_not_count:
        attempt_line += (" (not-applicable/no-source or repeat: does "
                         "not count toward the 5 tries)")
    repo_url = bounty.get("repo_url") or target.get("repo_url") or ""
    repo_line = repo_url or "none resolved"
    if target.get("github_org_url") and not repo_url:
        repo_line += (f" (org link {target['github_org_url']}, "
                      f"{target.get('repo_resolution') or 'org_unresolved'})")
    target_line = header["target_address"] or "unknown"
    if header.get("target_address_provenance"):
        target_line += f" ({header['target_address_provenance']})"
    program_max_line, estimated_line = _payout_lines(bounty)
    root_cause_md = []
    if root_cause:
        root_cause_md = ["", "## Root cause (earliest first)", ""] + \
            [f"- {step}" for step in root_cause]
    what_tried_md = []
    if what_tried:
        what_tried_md = ["", "## What was tried", ""] + \
            [f"- {step}" for step in what_tried if step]
    _an = analysis if isinstance(analysis, dict) else {}
    _fid = _an.get("simulation_fidelity") or {}
    _fid_line = str(_fid.get("status") or "not_run")
    if _fid.get("notes"):
        _fid_line += " — " + "; ".join(str(n) for n in _fid["notes"])[:300]
    _category = classify_denial(reason, root_cause=root_cause,
                                analysis=_an)
    # Fix36: render the correction-loop wording for this outcome,
    # never a denial for a failed validation.
    _completeness = platform_completeness(
        bounty, target, _an, poc_code=poc_code,
        trial_results=trials)
    _wording = wording_fields(
        fleet2_outcome, gate_passed=(fleet2_outcome == PASS),
        complete=_completeness["complete"])
    _render_category = sanitize_review_category(
        _category.get("denial_category"), fleet2_outcome,
        gate_passed=(fleet2_outcome == PASS))
    _author_id = _an.get("poc_author_agent_id")
    if _author_id is None:
        _author_id = spec.get("poc_author_agent_id")
    rendered = "\n".join([
        f"# FLEET 2 {fleet2_outcome} — NOT A FINDING "
        "(Fleet 1 approves/denies)",
        "",
        f"**Target:** {bounty.get('bounty_title') or bounty.get('bounty_id')}",
        f"**Agent/specialist:** {agent_line}",
        f"**PoC author agent:** {_author_id if _author_id is not None else 'not run'}"
        + (f" ({_an.get('poc_author') or spec.get('poc_author')})"
           if (_an.get("poc_author") or spec.get("poc_author")) else ""),
        f"**LLM provider/model:** {_an.get('llm_provider') or 'none served'}"
        f" / {_an.get('llm_model') or 'none'}",
        f"**Simulation fidelity gate:** {_fid_line}",
        "**Scope basis:** not proven (Closer scope check did not "
        "run, or see payload scope_check)",
        f"**Attempt:** {attempt_line}",
        f"**Program URL:** {header['program_url'] or 'unknown'}",
        f"**Date:** {header['date_iso']} (attempt start, UTC)",
        f"**Repo:** {repo_line}",
        f"**Target address:** {target_line}",
        f"**Chain:** {chain_label(target, analysis)}",
        f"**Asset class:** {target.get('asset_class') or 'unknown'}",
        f"**Source fetch:** {fetch_line}",
        f"**Program maximum payout:** {program_max_line}",
        f"**Estimated payout (finding-level):** {estimated_line}",
        f"**Fleet 2 outcome:** {fleet2_outcome}",
        f"**Finding status:** {_wording['finding_status']}",
        f"**Evidence validation:** {_wording['evidence_validation']}",
        f"**Approval:** {_wording['approval']}",
        f"**Platform completeness ({_completeness['platform']}):** "
        + ("complete — not returnable"
           if _completeness["complete"] else
           "incomplete — missing: "
           + ", ".join(_completeness["missing"])),
        f"**Outcome reason:** {reason}",
        f"**Fleet 1 review category (suggestion):** "
        f"{_render_category} — "
        f"{_category['category_reason']}",
        f"**Validity:** {_category['validity_status']}"
        + (" (admin-signer hypothesis: authorized admin change "
           "is not by itself a vulnerability; unauthorized-actor "
           "evidence required)"
           if _category["admin_signer"].get(
               "requires_authorized_admin")
           and not _category["admin_signer"].get(
               "unauthorized_evidence") else ""),
        f"**Chain status/source:** "
        f"{target.get('chain_status') or 'unset'} / "
        f"{target.get('chain_source') or 'unset'}",
        *root_cause_md,
        *what_tried_md,
        "",
        "## Proof of concept (as attempted)",
        "",
        "```",
        strip_internal_comments(poc_code),
        "```",
        "",
        f"## Trial results ({len(trials)} run)",
        "",
        trials_md,
        "",
        "## Hashes",
        "",
        # Real PoC/artifact hash; sandbox/verified hashes only when
        # they exist — on no-trial rows they are honestly
        # not-applicable with the reason, never "MISSING".
        *hash_lines(_poc_hash(poc_code), sandbox_build_hash,
                    sandbox_destruction_hash, trials_run=len(trials)),
        "",
    ])
    return strip_internal_comments(rendered)


def _source_inventory(target: dict) -> list:
    """Fetched-source inventory (paths + sizes, no content) handed to
    the specialist so it writes the PoC from the real source."""
    inventory = []
    for f in (target or {}).get("source_files") or []:
        if isinstance(f, dict):
            inventory.append({
                "path": f.get("path", ""),
                "bytes": len(f.get("content") or ""),
            })
    return inventory



def _intake_what_tried(bounty: dict, target: dict) -> list:
    """What intake actually did, for NA/NO REAL POC records."""
    target = target or {}
    tried = []
    repo = target.get("repo_url") or bounty.get("repo_url") or ""
    tried.append(f"repo resolution: {repo or 'none resolved'}"
                 + (f" via {target.get('repo_source')}" if target.get("repo_source") else "")
                 + (f" ({target.get('repo_resolution')})"
                    if target.get("repo_resolution") else ""))
    if target.get("github_org_url"):
        tried.append(f"github org link: {target['github_org_url']} "
                     f"(repo matching against in-scope asset names: "
                     f"{target.get('repo_resolution') or 'unresolved'})")
    if target.get("asset_names"):
        tried.append("in-scope assets: "
                     + ", ".join(target["asset_names"][:10]))
    if target.get("scope"):
        tried.append(f"published scope items: {len(target['scope'])}")
    tried.append(f"source fetch: {target.get('source_fetch_status') or 'unknown'}"
                 + (f" — {target['source_fetch_reason']}"
                    if target.get("source_fetch_reason") else "")
                 + f"; {len(target.get('source_files') or [])} file(s) fetched")
    tried.append(f"chain: {target.get('chain') or 'unknown'} "
                 f"(status {target.get('chain_status') or 'unset'}), "
                 f"asset class {target.get('asset_class') or 'unknown'}")
    for rejected in (target.get("rejected_repos") or [])[:4]:
        if isinstance(rejected, dict):
            tried.append(
                f"rejected repo {rejected.get('repo_url')}: "
                f"{rejected.get('status')} — {rejected.get('reason')}")
    for note in (target.get("notes") or [])[:6]:
        tried.append(f"intake note: {note}")
    return tried


def _prior_na_same_state(prior_attempts, target: dict):
    """Prior NA/no-source row for the SAME source state, if any.

    Fix34: source state is four-valued (no_source /
    available_not_retrieved / retrieved_not_validated /
    validated_ready) with a change key over repo, fetch status,
    verified-source records and fetched file hashes. Identical
    state skips without staging/burning a try; genuinely changed
    source evidence (e.g. verified source now available after a
    prior no-source staging) must NOT skip. Legacy prior rows
    have no key: they only match when current state is still
    no_source with the same repo/fetch status."""
    target = target or {}
    if target.get("source_files"):
        return None  # validated source now: never same-state NA
    cur_state = target.get("source_state") or ""
    cur_key = target.get("source_state_key") or ""
    for prior in prior_attempts or []:
        if not isinstance(prior, dict):
            continue
        if not prior.get("does_not_count_toward_attempt_cap"):
            continue
        if prior.get("outcome_kind") not in (
                "not_applicable_no_source", "not_applicable"):
            continue
        prior_key = prior.get("source_state_key") or ""
        if prior_key and cur_key:
            if prior_key == cur_key:
                return prior
            continue
        prior_state = prior.get("source_state") or ""
        if prior_state and cur_state and prior_state != cur_state:
            continue
        if cur_state and cur_state != "no_source":
            continue  # legacy NA vs now-available source: changed
        if (prior.get("repo_url") or "") == (target.get("repo_url") or "") \
                and (prior.get("source_fetch_status") or "") == \
                (target.get("source_fetch_status") or ""):
            return prior
    return None


async def _stage_outcome(comms: BountyComms, bounty: dict, target: dict, reason: str,
                        poc_code: str = "", cycle_index: int = 0,
                        analysis: dict = None, attempt_count: int = 1,
                        trial_results: list = None, source_analysis: dict = None,
                        sandbox_build_hash: str = None,
                        sandbox_destruction_hash: str = None,
                        trial_results_reason: str = None,
                        repeat_of_try: int = None,
                        root_cause: list = None,
                        specialist: dict = None,
                        attempt_started_at: str = None,
                        outcome_kind: str = None,
                        does_not_count_toward_attempt_cap: bool = False,
                        what_tried: list = None,
                        scope_check: dict = None) -> dict:
    """Stage a complete non-PASS Fleet 2 outcome row for one attempt.

    Fix32: Fleet 2 NEVER denies. Accountant+Boss+Watchdog check
    math/work/sealed; Closer+Watchdog verify completion; Closer
    submits all of it to Neon for Fleet 1. Never a platform.
    """
    bounty_id = bounty.get("bounty_id") or "UNKNOWN"
    gate_reason = reason
    src_analysis_early = source_analysis if source_analysis is not None else analysis
    if root_cause is None:
        root_cause = _root_cause_chain(target, src_analysis_early, gate_reason)
    elif gate_reason and not any(
            str(step).startswith("gate:") for step in root_cause):
        root_cause = list(root_cause) + [f"gate: {gate_reason}"]
    if gate_reason.startswith(LLM_CAP_EXHAUSTED):
        reason = f"{gate_reason} | Root cause: {' -> '.join(root_cause)}"
    elif len(root_cause) > 1:
        reason = f"Root cause: {' -> '.join(root_cause)}"
    if specialist is None:
        specialist = bounty.get("_specialist_res")
    specialist_summary = _specialist_summary(specialist)
    if what_tried is None:
        what_tried = (specialist or {}).get("what_tried") \
            if isinstance(specialist, dict) else None
    attempt_started_at = (attempt_started_at
                          or bounty.get("_attempt_started_at")
                          or datetime.now(timezone.utc).isoformat())
    decided_at = datetime.now(timezone.utc).isoformat()
    stored_poc = poc_code if (poc_code and str(poc_code).strip()) else \
        _honest_no_poc_artifact(reason, bounty, what_tried)
    trials = list(trial_results) if trial_results else []
    if not trials and not trial_results_reason:
        trial_results_reason = f"no trials ran: {reason}"
    src_analysis = source_analysis if source_analysis is not None else analysis
    if src_analysis is None:
        src_analysis = {
            "grounded": False,
            "confidence": 0.0,
            "llm_error": None,
            "validation_notes": [
                f"source analysis did not run: {reason}"],
        }
    _category = classify_denial(gate_reason, root_cause=root_cause,
                                analysis=src_analysis,
                                scope_check=scope_check)
    _completeness = platform_completeness(
        bounty, target, src_analysis, poc_code=stored_poc,
        trial_results=trials)
    _outcome = classify_fleet2_outcome(
        gate_reason, category=_category, analysis=src_analysis,
        trial_results=trials, outcome_kind=outcome_kind,
        scope_check=scope_check,
        platform_complete=_completeness["complete"],
        incomplete=not _completeness["complete"])
    _outcome = {**_outcome,
                "platform_completeness": _completeness}
    _submitting_id, _submitting_name = _submitting_specialist(
        bounty, src_analysis, specialist_summary)
    fleet2_outcome = _outcome["fleet2_outcome"]
    status = _outcome["status"]
    print(f"[PIPELINE] Fleet 2 {fleet2_outcome} {bounty_id} "
          f"(attempt {attempt_count}): {reason}")
    header = program_header_fields(bounty, target, src_analysis,
                                   date_iso=attempt_started_at)
    formatted = _outcome_formatted_submission(
        bounty, reason, stored_poc, trials, target=target,
        analysis=src_analysis, root_cause=root_cause,
        specialist=specialist_summary, attempt_count=attempt_count,
        attempt_started_at=attempt_started_at, what_tried=what_tried,
        does_not_count=does_not_count_toward_attempt_cap,
        sandbox_build_hash=sandbox_build_hash,
        sandbox_destruction_hash=sandbox_destruction_hash,
        fleet2_outcome=fleet2_outcome)
    repo_url = bounty.get("repo_url") or (target or {}).get("repo_url") or ""
    program_max = bounty.get("program_max_payout_usd")
    # Per-agent hash chain; trio + completion below.
    chain = _chain_for(bounty)
    if not chain.entries:
        chain.record(1, "scan_pick",
                     {"bounty_id": bounty_id,
                      "platform": bounty.get("bounty_platform")})
        _wp(bounty, 1, "scan_pick", **_scanner_work(bounty, target))
    # Work-proof completeness gate (all agents 1-11) BEFORE sealing:
    # triple verification now records the ACTUAL verification state,
    # not canned check strings.
    _record_role_work(bounty)
    leak_check = leak_validate_package({
        "poc_code": stored_poc, "formatted_submission": formatted,
        "specialist_output": str(specialist_summary)})
    _wp(bounty, 8, "leak_security_check",
        sources={"fields": [c["field"] for c in leak_check["checked_fields"]]},
        verification_method={
            "leak_scan": "Watchdog security: secret/env/network/"
                         "public-disclosure/platform-submission "
                         "patterns; values redacted, hash only"},
        records=leak_check,
        checks=[{"check": "no data/public-info leak",
                 "result": str(leak_check["clean"]),
                 "findings": leak_check["findings"]}],
        outcome=leak_check["outcome"])
    work_proof = _wp_block(
        bounty, target, src_analysis, poc_code=stored_poc,
        reason=gate_reason, trials=trials,
        formatted_submission=formatted,
        fleet2_outcome=fleet2_outcome,
        sandbox_build_hash=sandbox_build_hash,
        sandbox_destruction_hash=sandbox_destruction_hash)
    _wp_summary = (
        f"work-proof {work_proof['verification_status']}: "
        f"{work_proof['verified_count']} verified, "
        f"{work_proof['unverified_count']} unverified, "
        f"{work_proof['mismatch_count']} mismatch of "
        f"{len(work_proof['agents'])} agent records; "
        f"{len(trials)} trial(s) recorded")
    trio = trio_check_math_work_seal(
        math_verified=None,
        math_reason="non-PASS staging: no PASS math gate claimed",
        work_proof=work_proof, seal={}, chain_entries=chain.entries,
        leak_check=leak_check)
    completion = closer_watchdog_verify_completion(
        bounty=bounty, target=target, analysis=src_analysis,
        poc_code=stored_poc, formatted_submission=formatted,
        trial_results=trials, severity="UNKNOWN",
        work_proof=work_proof, seal={}, leak_check=leak_check,
        guideline_check=scope_check)
    verifications = triple_verify(chain, {
        "bounty_id": bounty_id, "fleet2_outcome": fleet2_outcome,
        "poc_hash": _poc_hash(stored_poc), "reason": gate_reason,
        "attempt_count": attempt_count,
        "work_proof_hash": work_proof["work_proof_hash"],
        "verification_status": work_proof["verification_status"],
        "trio": trio, "completion": completion,
    }, checks={2: _wp_summary, 10: _wp_summary, 8: _wp_summary})
    payload = {
        "bounty": _payload_bounty(bounty),
        "target": _payload_target(target),
        "cycle": cycle_index,
        "attempt_count": attempt_count,
        "max_attempts": MAX_ATTEMPTS_PER_BOUNTY,
        "does_not_count_toward_attempt_cap":
            bool(does_not_count_toward_attempt_cap),
        "outcome_kind": outcome_kind or fleet2_outcome.lower(),
        "fleet2_outcome": fleet2_outcome,
        "fleet2_outcome_reason": _outcome["fleet2_outcome_reason"],
        **{k: _outcome.get(k) for k in OUTCOME_FIELD_KEYS},
        # Fix26: files a clean NO_FINDING review cleared at this commit.
        "cleared_files": (list((src_analysis or {}).get("excerpt_files") or [])
                          if _outcome.get("reviewed_no_finding") else []),
        "status": status,
        "specialist": specialist_summary,
        "agent_name": specialist_summary.get("agent_name", ""),
        "agent_id": specialist_summary.get("agent_id"),
        "outcome_reason": reason,
        # Legacy key Fleet 1 readers already consume; it is the
        # outcome reason, not a Fleet 2 denial.
        "denial_reason": reason,
        "gate_reason": gate_reason,
        "root_cause": root_cause,
        "denial_root_cause": root_cause,
        "what_tried": list(what_tried or []),
        "program_url": header["program_url"],
        "repo_url": repo_url,
        "github_org_url": (target or {}).get("github_org_url")
                          or bounty.get("github_org_url") or "",
        "repo_resolution": (target or {}).get("repo_resolution")
                           or bounty.get("repo_resolution") or "",
        "target_address": header["target_address"],
        "target_address_provenance":
            header.get("target_address_provenance", ""),
        "chain": chain_label(target, src_analysis),
        "chain_id": (target or {}).get("chain_id"),
        "asset_class": (target or {}).get("asset_class"),
        "source_fetch_status": (target or {}).get("source_fetch_status"),
        "source_fetch_reason": (target or {}).get("source_fetch_reason"),
        "source_state": (target or {}).get("source_state") or "",
        "source_state_key": (target or {}).get("source_state_key") or "",
        "verified_source_records":
            (target or {}).get("verified_source_records") or [],
        "verified_source_fetch":
            (target or {}).get("verified_source_fetch") or {},
        "date": attempt_started_at,
        "attempt_started_at": attempt_started_at,
        "decided_at": decided_at,
        # Legacy timestamp key for Fleet 1 renderers.
        "denied_at": decided_at,
        "program_max_payout_usd": program_max,
        "program_max_payout_unknown_reason": (
            "" if program_max is not None else
            bounty.get("program_max_payout_unknown_reason")
            or "source publishes no payout amount"),
        "estimated_payout": None,
        "estimated_payout_reason": (
            "no finding established; no finding-level payout "
            "estimate exists"),
        "analysis": src_analysis,
        "source_analysis": src_analysis,
        "poc_code": stored_poc,
        "poc_hash": _poc_hash(stored_poc),
        "trial_results": trials,
        "consensus_trials": len(trials),
        "trial_results_reason": trial_results_reason,
        "hash_status": hash_status(
            _poc_hash(stored_poc), sandbox_build_hash,
            sandbox_destruction_hash, trials_run=len(trials)),
        "repeat_of_try": repeat_of_try,
        "formatted_submission": formatted,
        "triple_verification": verifications,
        "role_design": ROLE_DESIGN,
        "broadcaster_source_check":
            bounty.get("broadcaster_source_check") or {},
        "specialist_pick": bounty.get("specialist_pick") or {},
        "specialist_dataset_hash":
            bounty.get("specialist_dataset_hash") or "",
        "accountant_gets_dataset": True,
        "watchdog_leak_check": leak_check,
        "trio_math_work_seal": trio,
        "closer_watchdog_completion": completion,
        "work_proof": work_proof,
        "work_proof_hash": work_proof["work_proof_hash"],
        "verification_status": work_proof["verification_status"],
        "submitted_to_neon_by_agent_id": 11,
        "submitted_to_neon_by": AGENT_NAMES[11],
        # Fix36 (Blade Dec 28): submitting specialist owns the
        # return; per-platform completeness shown; complete is
        # not returnable, only missing/incomplete may be returned.
        "submitting_agent_id": _submitting_id,
        "submitting_agent_name": _submitting_name,
        "return_owner_agent": format_return_owner(
            _submitting_id, _submitting_name),
        "return_owner_agent_id": _submitting_id,
        "return_status": "NONE",
        "return_reason": "",
        "platform_completeness": _completeness,
        "returnable": _completeness["returnable"],
        # Fix36: correction history travels with the corrected row
        # (every original review_id + notes), never overwritten.
        "correction_of": bounty.get("_correction_of"),
        "correction_review_ids": list(
            bounty.get("_correction_review_ids") or []),
        "correction_notes": bounty.get("_correction_notes") or "",
        "correction_history": list(
            bounty.get("_correction_history") or []),
        **chain.to_payload(),
    }
    payload.update(_fleet1_payload_fields(
        analysis=src_analysis, specialist_summary=specialist_summary,
        verdict=status, verdict_reason=gate_reason,
        trial_results=trials, scope_check=scope_check,
        target=target, category=_category, outcome=_outcome))
    if sandbox_build_hash:
        payload["sandbox_build_hash"] = sandbox_build_hash
    if sandbox_destruction_hash:
        payload["sandbox_destruction_hash"] = sandbox_destruction_hash
    _review_id = (f"REV-{bounty_id}-try{attempt_count}-"
                  f"{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}")
    _staged = False
    try:
        # The Closer submits the final result to Neon.
        await comms_for(comms, 11).save_to_handoff({
            "review_id": _review_id,
            "bounty_platform": bounty.get("bounty_platform"),
            "bounty_id": bounty_id,
            "bounty_title": bounty.get("bounty_title"),
            "bounty_url": bounty.get("platform_url"),
            "repo_url": repo_url,
            "severity": "UNKNOWN",
            "program_max_payout_usd": program_max,
            "vulnerability_type": bounty.get("vulnerability_type") or "unknown",
            "estimated_payout": None,
            "consensus_trials": len(trials),
            "attempt_count": attempt_count,
            "poc_code": stored_poc,
            "trial_results": trials,
            "source_analysis": src_analysis,
            "formatted_submission": formatted,
            "pipeline_standards": "BBB Fleet 2 Standard",
            # Legacy column name: agent hash-chain head hash.
            "evidence_chain_hash": chain.head_hash,
            "sandbox_build_hash": sandbox_build_hash,
            "sandbox_destruction_hash": sandbox_destruction_hash,
            "verified_hash": None,
            "proof_hash": None,
            "status": status,
            "record_type": "REAL_RUN",
            "submitting_agent_id": _submitting_id,
            "submitting_agent_name": _submitting_name,
            "submission_payload": payload,
        })
        _staged = True
    except Exception as e:
        print(f"[PIPELINE] ⚠️ Could not stage {fleet2_outcome} row for {bounty_id}: {e}")
    outcome = {"outcome": fleet2_outcome.lower(),
               "fleet2_outcome": fleet2_outcome,
               "status": status,
               "reason": reason,
               "gate_reason": gate_reason, "root_cause": root_cause,
               "denial_root_cause": root_cause,
               "bounty_id": bounty_id,
               "attempt_count": attempt_count, "poc_code": stored_poc,
               "poc_hash": _poc_hash(stored_poc), "trial_results": trials,
               "source_analysis": src_analysis,
               "specialist": specialist_summary,
               "agent_name": specialist_summary.get("agent_name", ""),
               "outcome_kind": outcome_kind or fleet2_outcome.lower(),
               "fleet1_review_category": _outcome["fleet1_review_category"],
               **{k: _outcome.get(k) for k in OUTCOME_FIELD_KEYS},
               "denial_category": _outcome["denial_category"],
               "submitting_agent_id": _submitting_id,
               "return_owner_agent": format_return_owner(
            _submitting_id, _submitting_name),
        "return_owner_agent_id": _submitting_id,
               "platform_completeness": _completeness,
               "review_id": _review_id,
               "validity_status": _category["validity_status"],
               "triple_verification": verifications,
               "work_proof": work_proof,
               "work_proof_hash": work_proof["work_proof_hash"],
               "verification_status": work_proof["verification_status"],
               "agent_hash_chain": list(chain.entries),
               "agent_chain_head_hash": chain.head_hash,
               "does_not_count_toward_attempt_cap":
                   bool(does_not_count_toward_attempt_cap),
               "what_tried": list(what_tried or []),
               "attempt_started_at": attempt_started_at,
               "staged": _staged}
    if repeat_of_try is not None:
        outcome["repeat_of_try"] = repeat_of_try
    return outcome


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


# ─── Daily Practice Cycle ───────────────────────────────────────────────

async def run_practice_cycle(comms: BountyComms) -> None:
    """Daily practice cycle: audit today's Damn Vulnerable DeFi practice target.

    Findings come from a REAL specialist run against the real practice
    repo (fix #6) — never from canned text. A practice failure is
    logged and the real run continues; practice never blocks bounties.
    """
    print("\n[PIPELINE] ===== Daily Practice Cycle =====")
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
        bounty["_work_proofs"] = []
        _record_role_work(bounty)
        _wp(bounty, 1, "practice_scan_pick",
            **_scanner_work(bounty, target))
        intel = {
            "repo_data": {
                "source_files": target.get("source_files", []),
                "repo_commit": target.get("repo_commit", ""),
            },
            "program_rules": target.get("program_rules", ""),
            "in_scope_addresses": target.get("in_scope_addresses", []),
        }
        agent_id, specialist_name, specialist_run = select_specialist_agent(bounty, target)
        # Fix19: practice specialist AUTHORS (own checklist), same as real.
        if specialist_run is None:
            findings = "NO REAL POC: no specialist applies to practice target."
            result = await review_and_file_practice_submission(
                agent_id=agent_id or 7,
                agent_name=f"B2 {specialist_name.title()}",
                target_repo=target_repo,
                agent_vulnerabilities_found=findings,
                work_proof=_wp_block(bounty, target, {},
                                     reason="practice: no specialist applies",
                                     routed_specialist_id=agent_id),
            )
            print(f"[PIPELINE] Practice cycle done: {result.get('status')}")
            return
        specialist_res = await specialist_run(
            comms_for(comms, agent_id or 7), {
            "author_mode": True, "attempt_count": 1, "prior_attempts": [],
            "bounty_title": bounty.get("bounty_title"),
            "repo_url": target.get("repo_url") or bounty.get("repo_url"),
            "vulnerability_type": bounty.get("vulnerability_type"),
            "bounty": bounty,
            "target": target,
            "intel": intel,
            "scanner_dataset": bounty.get("_scanner_dataset"),
            "specialist_pick": bounty.get("specialist_pick"),
        })
        target["analysis"] = specialist_res.get("analysis") or {}
        intel["analysis"] = target["analysis"]
        findings = (
            specialist_res.get("draft")
            or specialist_res.get("poc_code")
            or "No findings produced by the specialist run."
        )
        _analysis = target.get("analysis") or {}
        _wp(bounty, agent_id, "practice_author_attempt",
            sources={"repo": target.get("repo_url")
                     or bounty.get("repo_url") or "",
                     "repo_commit": target.get("repo_commit") or ""},
            verification_method={
                "grounding": "hypothesis target file/function must "
                             "exist in fetched source excerpts",
                "confidence": "score recorded with basis: evidence "
                              "seen, excerpts checked, why"},
            records={
                "excerpt_files": _analysis.get("excerpt_files") or [],
                "excerpt_functions":
                    _analysis.get("excerpt_functions") or [],
                "excerpt_bytes": _analysis.get("excerpt_bytes") or 0,
                "source_files_fetched":
                    len(target.get("source_files") or []),
                "validation_notes":
                    _analysis.get("validation_notes") or [],
                "findings_bytes": len(str(findings).encode("utf-8")),
            },
            checks=[{
                "check": "hypothesis grounded in fetched excerpts",
                "result": str(bool(_analysis.get("grounded"))),
                "target_file": _analysis.get("target_file") or "",
                "target_function":
                    _analysis.get("target_function") or "",
            }],
            outcome={"grounded": bool(_analysis.get("grounded")),
                     "confidence": _analysis.get("confidence", 0.0),
                     "confidence_basis":
                         _analysis.get("confidence_basis") or {},
                     "hypothesis": _analysis.get("hypothesis") or "",
                     "target_file": _analysis.get("target_file") or "",
                     "target_function":
                         _analysis.get("target_function") or ""})
        # Blade Dec 26: practice specialist also RUNS the PoC it
        # picked, after Watchdog leak/security gate. Non-blocking:
        # gate refusal / no PoC is recorded honestly.
        _practice_poc = (_analysis.get("simulation_poc")
                         or specialist_res.get("poc_code") or "")
        if str(_practice_poc).strip():
            _practice_payload = {
                "bounty": bounty, "target": target,
                "poc": _practice_poc,
                "draft": specialist_res.get("draft") or "",
                "hypothesis": _analysis.get("hypothesis") or "",
                "telemetry": {"repo_url": target.get("repo_url")
                              or bounty.get("repo_url")}}
            _practice_gate = watchdog_security_gate(_practice_payload)
            _wp(bounty, 8, "practice_watchdog_security_gate",
                sources={"poc_artifact": "practice specialist draft"},
                verification_method={
                    "gate": "scope + draft + leak; Watchdog "
                            "executes no trials"},
                records=_practice_gate,
                checks=[{"check": "Watchdog gate passed",
                         "result": str(_practice_gate["gate_passed"]),
                         "error": _practice_gate.get("error") or ""}],
                outcome={"gate_passed": _practice_gate["gate_passed"],
                         "trials_executed_by_watchdog": 0})
            _practice_exec = await specialist_execute_poc(
                agent_id, _practice_payload, _practice_gate)
            _wp(bounty, agent_id, "practice_execute_poc_trials",
                sources={"poc_artifact": "practice specialist draft",
                         "watchdog_gate_passed":
                             _practice_gate["gate_passed"]},
                verification_method={
                    "trials": "picking specialist sandbox execution "
                              "after Watchdog gate"},
                records=_practice_exec,
                checks=[{"check": "specialist practice trials",
                         "result": (
                             f"{_practice_exec.get('trials_passed')}/"
                             f"{_practice_exec.get('executed_trials')}"),
                         "executor_agent_id": agent_id,
                         "error": _practice_exec.get("error") or ""}],
                outcome={"executor_agent_id": agent_id,
                         "trials_passed":
                             _practice_exec.get("trials_passed"),
                         "executed_trials":
                             _practice_exec.get("executed_trials"),
                         "error": _practice_exec.get("error") or ""})
        _wp(bounty, 10, "practice_boss_evaluation",
            sources={"specialist_findings":
                     f"{len(str(findings).encode('utf-8'))} bytes "
                     f"from agent {agent_id}"},
            verification_method={
                "evaluation": "practice review engine evaluates "
                              "findings against the practice target"},
            records={"author_agent_id": agent_id,
                     "grounded": bool(_analysis.get("grounded")),
                     "confidence": _analysis.get("confidence", 0.0),
                     "target_file": _analysis.get("target_file") or "",
                     "target_function":
                         _analysis.get("target_function") or ""},
            checks=[{"check": "findings present for evaluation",
                     "result": f"{len(str(findings).encode('utf-8'))} bytes"}],
            outcome={"evaluated_in_review_engine": True})
        _wp(bounty, 11, "practice_neon_submit",
            sources={"bounty_id": bounty["bounty_id"],
                     "platform": "practice_arena"},
            verification_method={
                "destination": "Neon practice row only; never a platform"},
            records={"bounty_id": bounty["bounty_id"],
                     "repo_url": bounty.get("repo_url") or "",
                     "author_agent_id": agent_id},
            checks=[{"check": "submission destination",
                     "result": "Neon for Fleet 1 only"}],
            outcome={"submitted_to_neon_by_agent_id": 11})
        result = await review_and_file_practice_submission(
            agent_id=agent_id,
            agent_name=f"B2 {specialist_name.title()}",
            target_repo=target_repo,
            agent_vulnerabilities_found=findings,
            work_proof=_wp_block(bounty, target, _analysis,
                                 reason="practice cycle",
                                 routed_specialist_id=agent_id),
        )
        print(f"[PIPELINE] Practice cycle done: evaluated={result.get('evaluated')}, "
              f"status={result.get('status')}, "
              f"pdf_file_hash={str(result.get('pdf_file_hash') or 'none')[:16]}...")
    except Exception as e:
        print(f"[PIPELINE] ⚠️ Practice cycle failed (continuing to real bounties): {e}")


# ─── Main Pipeline for a Single Bounty ──────────────────────────────────

async def process_single_bounty(comms: BountyComms, bounty: dict, cycle_index: int = 0,
                              attempt_count: int = 1,
                              prior_attempts: list = None) -> dict:
    """
    Runs full Fleet 2 pipeline for a single bounty (one attempt):
    Scanner dataset -> Broadcaster verifies/finds sources ->
    specialists 2-8 get WHOLE dataset, verify/pick/work it
    (Accountant 7th specialist, assigns nothing to others) -> Watchdog
    leak security + trials -> Accountant math -> Boss consensus
    -> Broadcaster format -> Accountant+Boss+Watchdog math/work/
    sealed -> Closer+Watchdog completion -> Closer submits all
    to Neon for Fleet 1 (never a platform submission).

    Returns outcome pass/possible/unsure/more_research_required (or
    cap_exhausted for an LLM rate-limit kill, staged as
    MORE_RESEARCH_REQUIRED). Fleet 2 NEVER denies; Fleet 1 does.
    Only a PASS stages PENDING_FLEET1_REVIEW.
    """
    bounty_id = bounty.get("bounty_id")
    bounty_title = bounty.get("bounty_title")
    platform = bounty.get("bounty_platform")
    # Each try is a FRESH attempt that sees prior tries (ledger-seeded
    # by _attempt_with_retries: reasons + PoC hashes) and must try a
    # different angle — never an identical re-run.
    prior_attempts = list(prior_attempts or [])
    attempt_started_at = datetime.now(timezone.utc).isoformat()
    bounty["_attempt_started_at"] = attempt_started_at
    # Fix20: real state history, appended only at milestones that
    # actually passed (Closer validates the whole chain).
    state_history = ["DISCOVERED"]
    bounty.pop("_specialist_res", None)
    # Fix25 per-agent hash chain for this attempt.
    chain = AgentHashChain(bounty_id or "")
    bounty["_hash_chain"] = chain
    chain.record(1, "scan_pick", {
        "bounty_id": bounty_id, "platform": platform,
        "fleet1_market_data": bounty.get("fleet1_market_data") or {},
        "discovery_help": bool(bounty.get("discovery_help"))})
    bounty["_work_proofs"] = []
    # Fix32: Broadcaster source verification + specialists 2-8
    # whole-dataset verify/pick. Accountant: dataset recipient, no assign-to-others.
    _record_role_work(bounty)
    chain.record(9, "verify_sources_find_more", {
        "dataset_hash": bounty.get("specialist_dataset_hash"),
        "source_check": bounty.get("broadcaster_source_check") or {}})
    chain.record(3, "specialists_verify_pick_whole_dataset", {
        "dataset_hash": bounty.get("specialist_dataset_hash"),
        "recipient_agent_ids":
            bounty.get("specialist_dataset_recipients"),
        "accountant_recipient": True,
        "specialist_pick": bounty.get("specialist_pick") or {}})

    print(f"[PIPELINE] Cycle {cycle_index} :: Processing bounty {bounty_id} :: {bounty_title} :: {platform}")

    # Phase 0: target intake — repo/org resolution, scope, fetched
    # source. No source = NA short-circuit BEFORE analysis,
    # specialist, Watchdog and math: there is nothing to ground a
    # real bug in, and an address-only template probe is retired.
    # The NA row is staged once (auditable, what was tried) flagged
    # does-not-count, so it burns none of the 5 tries; a repeat NA
    # in the same repo/fetch state is skipped without staging.
    target = resolve_target(bounty)
    if target.get("repo_url"):
        bounty["repo_url"] = target["repo_url"]
    # Scanner shown work AFTER intake: program, scope contracts
    # with on-chain verification, fetched source inventory.
    _wp(bounty, 1, "scan_pick", **_scanner_work(bounty, target))
    if not target.get("source_files"):
        # No source fetched => NO specialist is assigned or recorded
        # as routed (the Grafana row named the Minter for a 4-file
        # markdown repo nobody audited). Assignment only follows
        # tree-verified source + pre-flight doability below.
        bounty["assigned_agent_id"] = None
        bounty["assigned_specialist"] = None
        specialist_record = {
            "agent_id": None,
            "agent_name": "not run",
            "error": "not run: no source fetched, no specialist assigned",
        }
        bounty["_specialist_res"] = specialist_record
        what_tried = _intake_what_tried(bounty, target)
        # Policy/docs-only gate (Grafana): intake tree-checked the
        # repo, found no supported source, and could not resolve a
        # real code repo from program scope. Discovery-only skip:
        # NO outcome report staged, NO attempt slot/try consumed,
        # NO specialist assigned. (Transient fetch failures and
        # no-repo targets keep the auditable NA row below — only
        # tree-proven docs-only is a pure skip.)
        if target.get("not_picked") or \
                target.get("source_fetch_status") == "no_supported_source":
            reason = (target.get("not_picked_reason")
                      or "not picked: repo is policy/docs-only "
                         "with no supported source and no real code "
                         "repo named in program scope resolved; no "
                         "specialist assigned, no attempt slot consumed")
            print(f"[PIPELINE] {bounty_id}: {reason} — skipping "
                  f"without staging or burning a try.")
            return {"outcome": "not_picked",
                    "reason": reason,
                    "bounty_id": bounty_id,
                    "attempt_count": attempt_count,
                    "outcome_kind": "not_picked_no_supported_source",
                    "does_not_count_toward_attempt_cap": True,
                    "not_picked": True,
                    "not_picked_reason": reason,
                    "what_tried": what_tried,
                    "specialist": specialist_record,
                    "agent_name": "not run",
                    "agent_id": None,
                    "trial_results": [],
                    "trial_results_reason": (
                        "no trials ran: not picked policy/docs "
                        "repo, no attempt made"),
                    "hash_status": hash_status(trials_run=0),
                    "attempt_started_at": attempt_started_at,
                    "staged": False}
        prior_na = _prior_na_same_state(prior_attempts, target)
        if prior_na is not None:
            print(f"[PIPELINE] {bounty_id}: NA/no-source already staged "
                  f"(try {prior_na.get('attempt_count')}) with same "
                  f"source state ({target.get('source_state')}) — skipping without staging or "
                  f"burning a try.")
            return {"outcome": "more_research_required",
                    "fleet2_outcome": MORE_RESEARCH_REQUIRED,
                    "reason": ("not applicable/no source: already staged "
                               "for this repo/fetch state; skipped"),
                    "bounty_id": bounty_id,
                    "attempt_count": attempt_count,
                    "outcome_kind": "not_applicable_no_source",
                    "does_not_count_toward_attempt_cap": True,
                    "what_tried": what_tried,
                    "specialist": specialist_record,
                    "agent_name": specialist_record["agent_name"],
                    "attempt_started_at": attempt_started_at,
                    "staged": False}
        fetch_status = target.get("source_fetch_status") or "unknown"
        na_reason = (
            f"Not applicable — no source to audit: source fetch "
            f"{fetch_status}"
            + (f" ({target['source_fetch_reason']})"
               if target.get("source_fetch_reason") else "")
            + "; no real bug can be grounded and no real PoC written "
              "without fetched source, and an address-only "
              "observation template is not a PoC")
        return await _stage_outcome(
            comms, bounty, target, na_reason,
            poc_code=_not_applicable_artifact(na_reason, bounty, what_tried),
            cycle_index=cycle_index, attempt_count=attempt_count,
            specialist=specialist_record,
            attempt_started_at=attempt_started_at,
            outcome_kind="not_applicable_no_source",
            does_not_count_toward_attempt_cap=True,
            what_tried=what_tried,
            trial_results=[],
            trial_results_reason=("no trials ran: not applicable/no "
                                  "source (short-circuit before "
                                  "analysis/specialist/Watchdog/math)"),
            source_analysis={
                "grounded": False, "confidence": 0.0, "llm_error": None,
                "validation_notes": ["source analysis did not run: "
                                     "no source fetched"],
            },
            root_cause=_root_cause_chain(target, None, na_reason),
        )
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

    # Phase 2.4 (Blade Dec 17): specialist pre-flight doability.
    # Scanner matched this bounty to a specialist (agents 3-7) on
    # scope/type/language; that specialist now checks the fetched
    # source and DECIDES doable-or-not BEFORE any LLM spend. Not
    # doable -> honest MORE_RESEARCH_REQUIRED row, does-not-count: no
    # try burned, no cap burned (the Proof Of Humanity / IOTA cap
    # kills were cap spent on targets nobody had decided were
    # doable). Cap is only spent after doable=yes names a specific
    # target file/function surface.
    match = bounty.get("specialist_match") or match_specialist(bounty)
    bounty["specialist_match"] = match
    # Fix26: fetched source language corrects the listing match, and
    # a specialist that finds nothing in its domain hands off to the
    # next fitting one (Agent 7 last for EVM code).
    preflight = preflight_with_fallback(bounty, target, match)
    bounty["_preflight"] = preflight
    if not preflight.get("doable"):
        agent_id = preflight.get("agent_id")
        spec_name = preflight.get("specialist") or "not run"
        specialist_record = {
            "agent_id": agent_id,
            "agent_name": (f"B2 {spec_name.title()}" if agent_id
                           else "not run"),
            "routed_specialist": spec_name,
            "error": "pre-flight: not doable, PoC not attempted",
        }
        bounty["_specialist_res"] = specialist_record
        reason = (f"Specialist pre-flight — not doable, moving to "
                  f"next bounty: {preflight.get('reason')}")
        what_tried = _intake_what_tried(bounty, target) + [
            f"scanner capability match: {match.get('reason')}",
            f"specialist pre-flight on fetched source: {preflight.get('reason')}",
            "no LLM analysis run, no PoC attempted, no try/cap burned",
        ]
        return await _stage_outcome(
            comms, bounty, target, reason,
            poc_code=_not_applicable_artifact(reason, bounty, what_tried),
            cycle_index=cycle_index, attempt_count=attempt_count,
            specialist=specialist_record,
            attempt_started_at=attempt_started_at,
            outcome_kind="specialist_not_doable",
            does_not_count_toward_attempt_cap=True,
            what_tried=what_tried,
            trial_results=[],
            trial_results_reason=("no trials ran: specialist "
                                  "pre-flight rejected before PoC "
                                  "work (no LLM cap spent)"),
            source_analysis={
                "grounded": False, "confidence": 0.0, "llm_error": None,
                "validation_notes": [
                    "source analysis did not run: specialist "
                    "pre-flight not doable",
                    str(preflight.get("reason") or "")],
                "preflight": preflight,
            },
            root_cause=_root_cause_chain(target, None, reason),
        )
    # Fix26: rest a bounty whose core files were all cleared by clean
    # NO_FINDING reviews at this exact commit. Re-reading the same
    # files burned 20+ tries on one program; it resumes by itself when
    # the repo commit changes. No try, no LLM cap spent.
    _commit = str(target.get("repo_commit") or "")
    _cleared = cleared_files_at_commit(prior_attempts, _commit)
    _core = [str(f.get("path") or "") for f in (target.get("source_files") or [])
             if isinstance(f, dict)
             and str(f.get("path") or "").lower().endswith((".sol", ".vy", ".rs"))
             and not re.search(r"(^|/)(test|tests|mock|mocks|interfaces?|script|scripts|"
                               r"test-purposes|lib|node_modules)(/|$)",
                               str(f.get("path") or "").lower())]
    if _core and _cleared and all(pth in _cleared for pth in _core):
        reason = (f"Rested: all {len(_core)} core source file(s) were cleared by "
                  f"prior no-finding reviews at commit {_commit[:12]}; resumes "
                  f"when the code changes (not applicable until then)")
        what_tried = _intake_what_tried(bounty, target) + [
            f"cleared files at this commit: {len(_cleared)}",
            "no LLM analysis run, no PoC attempted, no try/cap burned",
        ]
        print(f"[PIPELINE] {bounty_id}: {reason}")
        return await _stage_outcome(
            comms, bounty, target, reason,
            poc_code=_not_applicable_artifact(reason, bounty, what_tried),
            cycle_index=cycle_index, attempt_count=attempt_count,
            specialist={"agent_id": preflight.get("agent_id"),
                        "agent_name": "not run",
                        "routed_specialist": preflight.get("specialist") or ""},
            attempt_started_at=attempt_started_at,
            outcome_kind="not_applicable",
            does_not_count_toward_attempt_cap=True,
            what_tried=what_tried, trial_results=[],
            trial_results_reason="no trials ran: bounty rested (files cleared)",
            source_analysis={"grounded": False, "confidence": 0.0,
                             "llm_error": None,
                             "validation_notes": [reason]},
            root_cause=_root_cause_chain(target, None, reason),
        )
    bounty["assigned_agent_id"] = preflight["agent_id"]
    bounty["assigned_specialist"] = preflight["specialist"]
    print(f"[PIPELINE] {bounty_id}: {preflight['reason']}")

    # Phase 2.5 Fix19 (Blade Dec 17/19): the ROUTED SPECIALIST authors
    # the attempt. Scanner picked a doable bounty, pre-flight named the
    # specialist; that specialist now vets fetched source against its
    state_history.append("TRIAGED")  # pre-flight doable passed
    # domain checklist and writes the PoC or honest NO REAL POC.
    # Generic analysis stamped with a specialist name is retired.
    agent_id, specialist_name, specialist_run = \
        select_specialist_agent(bounty, target)
    if specialist_run is None:
        analysis = {"grounded": False, "confidence": 0.0,
                    "simulation_poc": "", "llm_error": "",
                    "validation_notes": ["no specialist applies to this asset class"]}
        authored_res = {"agent_id": agent_id, "agent_name": "not run",
                        "routed_specialist": specialist_name,
                        "analysis": analysis}
    else:
        authored_res = await specialist_run(
            comms_for(comms, agent_id or 7), {
            "author_mode": True, "attempt_count": attempt_count,
            "prior_attempts": prior_attempts,
            "bounty_title": bounty.get("bounty_title"),
            "repo_url": bounty.get("repo_url") or target.get("repo_url"),
            "vulnerability_type": bounty.get("vulnerability_type"),
            "bounty": bounty, "target": target, "intel": intel,
            "scanner_dataset": bounty.get("_scanner_dataset"),
            "specialist_dataset": bounty.get("_scanner_dataset"),
            "specialist_pick": bounty.get("specialist_pick"),
            "broadcaster_source_check":
                bounty.get("broadcaster_source_check"),
        })
        analysis = authored_res.get("analysis") or {}
    bounty["_authored_res"] = authored_res
    source_inventory = _source_inventory(target)
    target["analysis"] = analysis
    target["source_analysis"] = analysis
    target["source_inventory"] = source_inventory
    intel["analysis"] = analysis
    intel["source_analysis"] = analysis
    intel["source_inventory"] = source_inventory
    intel["repo_data"]["source_inventory"] = source_inventory
    intel["prior_attempts"] = prior_attempts
    # Fix #11 §2: a rate-limit-exhausted LLM is a cap, not an ordinary
    # denial. Stage the attempt with the DISTINCT reason and an honest
    # no-PoC artifact (fix #12: every attempt stores a PoC; for a cap
    # that is the artifact stating none was produced due to the cap,
    # never a fabricated PoC), then tell the loop to stop.
    if analysis.get("llm_error") and _is_cap_exhaustion(
            f"{analysis.get('llm_error', '')} "
            f"{' '.join(analysis.get('validation_notes') or [])}"):
        cap_reason = (f"{LLM_CAP_EXHAUSTED}: LLM rate limit exhausted "
                      f"during source analysis")
        _agent_id, _spec_name = agent_id, specialist_name
        staged = await _stage_outcome(
            comms, bounty, target, cap_reason,
            poc_code=_honest_no_poc_artifact(
                cap_reason, bounty, _intake_what_tried(bounty, target)),
            cycle_index=cycle_index, attempt_count=attempt_count,
            analysis=analysis, source_analysis=analysis,
            specialist={"agent_id": _agent_id,
                        "agent_name": f"B2 {_spec_name.title()}",
                        "routed_specialist": _spec_name},
            attempt_started_at=attempt_started_at,
            outcome_kind="llm_cap_exhausted",
            # Cap is infrastructure, not a failed attempt: the
            # specialist said doable but no PoC work happened, so
            # this must not burn one of the 5 tries in the ledger.
            does_not_count_toward_attempt_cap=True,
            what_tried=_intake_what_tried(bounty, target),
            trial_results=[],
            trial_results_reason="no trials ran: LLM cap exhausted "
                                 "during source analysis",
        )
        return {"outcome": "cap_exhausted",
                "fleet2_outcome": MORE_RESEARCH_REQUIRED,
                "reason": LLM_CAP_EXHAUSTED,
                "bounty_id": bounty_id, "attempt_count": attempt_count,
                "poc_code": staged.get("poc_code"),
                "poc_hash": staged.get("poc_hash")}
    simulation_poc = ""
    if analysis.get("grounded"):
        # Fix29: target file/function travel even with no Python
        # simulation -- Foundry and Watchdog repo scope need them.
        target["target_file"] = analysis.get("target_file", "")
        target["target_function"] = analysis.get("target_function", "")
        target["function_selector"] = analysis.get("function_selector", "")
        if analysis.get("target_address"):
            target["contract_address"] = analysis["target_address"]
            target["target_address_provenance"] = \
                "analysis-chosen in-scope target"
        if analysis.get("simulation_poc"):
            simulation_poc = analysis["simulation_poc"]

    asset_class = str(target.get("asset_class") or "").strip().lower()
    specialist_record = {
        "agent_id": agent_id,
        "agent_name": authored_res.get("agent_name") or (
            f"B2 {specialist_name.title()}" if specialist_name else "not run"),
        "routed_specialist": specialist_name,
        "poc_author_agent_id": authored_res.get("poc_author_agent_id"),
        "author_mode": True,
        "target_file": analysis.get("target_file", ""),
        "target_function": analysis.get("target_function", ""),
    }
    bounty["_specialist_res"] = specialist_record
    analysis_tried = _intake_what_tried(bounty, target) + [
        f"source analysis attempt {attempt_count}: grounded="
        f"{bool(analysis.get('grounded'))} confidence="
        f"{analysis.get('confidence', 0.0)} provider="
        f"{analysis.get('llm_provider') or 'unknown'} model="
        f"{analysis.get('llm_model') or 'unknown'} excerpt_files="
        f"{', '.join(analysis.get('excerpt_files') or []) or 'none'}",
    ] + [f"analysis note: {n}"
         for n in (analysis.get("validation_notes") or [])[:6]] + (
        [f"prior attempts: {len(prior_attempts)} (Fleet 2 outcomes)"]
        if prior_attempts else [])

    _wp(bounty, agent_id, "author_attempt",
        sources={"repo": bounty.get("repo_url")
                 or target.get("repo_url") or "",
                 "repo_commit": target.get("repo_commit") or "",
                 "program_url": bounty.get("platform_url") or "",
                 "llm_provider": analysis.get("llm_provider") or "",
                 "llm_model": analysis.get("llm_model") or ""},
        verification_method={
            "grounding": "hypothesis target file/function/line "
                         "range verified against fetched source "
                         "excerpts at pinned commit",
            "confidence": "score recorded with basis: evidence "
                          "seen, excerpts checked, why",
            "poc": "simulation PoC must demonstrate the hypothesis; "
                   "no template substitution"},
        records={
            "excerpt_files": analysis.get("excerpt_files") or [],
            "excerpt_functions":
                analysis.get("excerpt_functions") or [],
            "excerpt_bytes": analysis.get("excerpt_bytes") or 0,
            "source_files_fetched":
                len(target.get("source_files") or []),
            "in_scope_addresses":
                target.get("in_scope_addresses") or [],
            "target_address": analysis.get("target_address") or "",
            "validation_notes":
                analysis.get("validation_notes") or [],
            "what_tried": list(analysis_tried),
            "prior_attempts": len(prior_attempts or []),
            "simulation_poc_bytes": len(
                str(analysis.get("simulation_poc") or "")
                .encode("utf-8")),
        },
        checks=[{
            "check": "hypothesis grounded in fetched excerpts",
            "result": str(bool(analysis.get("grounded"))),
            "target_file": analysis.get("target_file") or "",
            "target_function": analysis.get("target_function") or "",
        }, {
            "check": "confidence basis shown",
            "result": str(bool(analysis.get("confidence_basis"))),
            "confidence": analysis.get("confidence", 0.0),
        }],
        outcome={"grounded": bool(analysis.get("grounded")),
                 "confidence": analysis.get("confidence", 0.0),
                 "confidence_basis":
                     analysis.get("confidence_basis") or {},
                 "hypothesis": analysis.get("hypothesis") or "",
                 "target_file": analysis.get("target_file") or "",
                 "target_function":
                     analysis.get("target_function") or "",
                 "poc_hash": _poc_hash(
                     analysis.get("simulation_poc") or ""),
                 "llm_provider": analysis.get("llm_provider") or "",
                 "llm_model": analysis.get("llm_model") or ""})
    # Watchdog leak security on specialist output before any
    # PoC execution / downstream public-info handling.
    leak_check = leak_validate_package({
        "poc_code": analysis.get("simulation_poc") or "",
        "draft": authored_res.get("draft") or "",
        "specialist_output": str(authored_res.get("what_tried") or ""),
        "hypothesis": analysis.get("hypothesis") or ""})
    bounty["_watchdog_leak_check"] = leak_check
    chain.record(8, "leak_security_check", leak_check)
    _wp(bounty, 8, "leak_security_check",
        sources={"fields": [c["field"]
                            for c in leak_check["checked_fields"]]},
        verification_method={
            "leak_scan": "no data leak running PoC; no public-info "
                         "leak from specialist; values redacted"},
        records=leak_check,
        checks=[{"check": "specialist output leak-free",
                 "result": str(leak_check["clean"]),
                 "findings": leak_check["findings"]}],
        outcome=leak_check["outcome"])
    if not leak_check["clean"]:
        return await _stage_outcome(
            comms, bounty, target,
            "Watchdog leak security blocked specialist output: "
            + ", ".join(f"{f['field']}:{f['pattern']}"
                        for f in leak_check["findings"]),
            poc_code=_honest_no_poc_artifact(
                "Watchdog leak block; values redacted", bounty,
                analysis_tried),
            cycle_index=cycle_index, attempt_count=attempt_count,
            analysis=analysis, source_analysis=analysis,
            specialist=specialist_record,
            attempt_started_at=attempt_started_at,
            outcome_kind="watchdog_leak_block",
            what_tried=analysis_tried, trial_results=[],
            trial_results_reason="no trials ran: Watchdog leak block",
            root_cause=_root_cause_chain(
                target, analysis, "watchdog leak block"))
    # Fix34 three-part check part 1: Accountant (7th specialist,
    # dataset recipient) checks/fixes math BEFORE specialist run
    # (Foundry + trials below); Watchdog protects during; Boss
    # final agree/not. Safe literal fixes patch the PoC here.
    accountant_payload = {
        "phase": "pre_run_math_check",
        "poc_code": simulation_poc or analysis.get("simulation_poc") or "",
        "analysis": analysis,
        "bounty": {k: v for k, v in bounty.items()
                   if k not in ("_scanner_pool", "_role_handoff")},
        "dataset": bounty.get("_scanner_dataset"),
        "dataset_recipients": [2, 3, 4, 5, 6, 7, 8],
        "target": target,
        "intel": intel,
        "telemetry": {
            "platform": platform,
            "repo_url": bounty.get("repo_url"),
        },
    }
    accountant_res = await run_b2_accountant(
        comms_for(comms, 2), accountant_payload)
    _wp(bounty, 2, "accountant_pre_run_math_check",
        sources={"program_url": bounty.get("platform_url") or "",
                 "platform": platform,
                 "repo": bounty.get("repo_url") or ""},
        verification_method={
            "payout": "program maximum is a ceiling, never a "
                      "finding estimate (fix #10)",
            "pre_run": "typed gain/loss contract checked/fixed before specialist run"},
        records={
            "bounty_id": bounty_id,
            "program_max_payout_usd":
                bounty.get("program_max_payout_usd"),
            "accountant_result": {
                k: v for k, v in (accountant_res or {}).items()
                if k != "poc_code"}
            if isinstance(accountant_res, dict) else {},
        },
        checks=[{
            "check": "Accountant math checked/fixed BEFORE specialist run",
            "result": str((accountant_res or {}).get("math_precheck_passed")
                          if isinstance(accountant_res, dict) else None),
            "error": (accountant_res or {}).get("error") or ""
            if isinstance(accountant_res, dict) else "",
        }],
        outcome={k: accountant_res.get(k) for k in
                 ("checked_before_run", "math_precheck_passed",
                  "fixes", "problems", "poc_changed")
                 if isinstance(accountant_res, dict)})

    if isinstance(accountant_res, dict) and accountant_res.get("poc_changed"):
        simulation_poc = accountant_res["poc_code"]
        analysis["simulation_poc"] = simulation_poc
        print(f"[PIPELINE] Accountant pre-run math fixes: "
              f"{accountant_res.get('fixes')}")
    bounty["_accountant_pre_run"] = accountant_res
    chain.record(2, "pre_run_math_check", {
        "checked_before_run": True,
        "fixes": (accountant_res or {}).get("fixes") or [],
        "problems": (accountant_res or {}).get("problems") or [],
        "math_precheck_passed":
            (accountant_res or {}).get("math_precheck_passed")})
    # Fix29: Foundry PRIMARY EVM gate, evaluated before the
    # Python-simulation gates below (Fix27 had it last, after sim
    # trials/math/Boss, so a grounded EVM hypothesis with no valid
    # simulation died at NO REAL POC without ever reaching real
    # Solidity execution). Verified Foundry makes the Python sim
    # optional; unverified Foundry on EVM source still cannot PASS
    # on sim alone (Boss + bug-or-nothing enforce that).
    _needs_foundry = _has_evm_source(target) and bool(analysis.get("grounded"))
    foundry_res = None
    if _needs_foundry:
        try:
            # Blade Dec 26: picking specialist runs its own
            # Foundry verify after Watchdog leak gate above.
            foundry_res = await specialist_verify_foundry(
                agent_id, analysis, target, bounty,
                verify_with_foundry)
        except Exception as e:  # never crash the run; record honestly
            foundry_res = {"attempted": True, "verified": False,
                           "executor_agent_id": agent_id,
                           "execution_credit": "picking_specialist",
                           "stage": "error", "reason": f"Foundry step error: {e}"}
        analysis["foundry"] = foundry_res
        chain.record(agent_id, "foundry_primary_gate", {
            "executor_agent_id": agent_id,
            "verified": bool(foundry_res.get("verified")),
            "stage": foundry_res.get("stage"),
            "commit": foundry_res.get("commit") or target.get("repo_commit") or "",
            "test_hash": foundry_res.get("test_hash") or "",
            "python_sim_optional": _python_sim_optional(foundry_res)})
        _wp(bounty, agent_id, "foundry_primary_gate",
            sources={"repo": target.get("repo_url") or "",
                     "repo_commit": target.get("repo_commit") or ""},
            verification_method={
                "foundry": "picking specialist executed real "
                           "Solidity test against fetched source "
                           "at pinned commit after Watchdog leak "
                           "gate; identical reruns required"},
            records={
                "executor_agent_id": agent_id,
                "execution_credit": "picking_specialist",
                "target_file": analysis.get("target_file") or "",
                "target_function":
                    analysis.get("target_function") or "",
                "commit": foundry_res.get("commit")
                or target.get("repo_commit") or "",
                "stage": foundry_res.get("stage"),
                "runs": foundry_res.get("runs") or [],
                "test_hash": foundry_res.get("test_hash") or "",
            },
            checks=[{
                "check": "Foundry test verifies hypothesis",
                "result": str(bool(foundry_res.get("verified"))),
                "reason": foundry_res.get("reason") or "",
            }],
            outcome={"verified": bool(foundry_res.get("verified")),
                     "stage": foundry_res.get("stage"),
                     "reason": foundry_res.get("reason") or "",
                     "test_hash": foundry_res.get("test_hash") or ""})
        print(f"[PIPELINE] Foundry primary gate {bounty_id}: verified="
              f"{foundry_res.get('verified')} stage={foundry_res.get('stage')} "
              f"- {foundry_res.get('reason')}")
    _foundry_ok = _foundry_verified(foundry_res)

    # Asset-class NA: website/node target, no EVM source, and no
    # grounded simulation demonstrating a bug in its own source.
    # Does not burn a try (retrying the same source cannot change
    # the asset class).
    if not simulation_poc and asset_class in ("website_app", "node_software") \
            and not _has_evm_source(target):
        na_reason = (
            f"Not applicable: asset class {asset_class} — no EVM "
            "specialist applies, no Solidity/Vyper source was "
            "fetched, and source analysis grounded no demonstrable "
            "bug in the fetched source")
        return await _stage_outcome(
            comms, bounty, target, na_reason,
            poc_code=_not_applicable_artifact(na_reason, bounty,
                                              analysis_tried),
            cycle_index=cycle_index, attempt_count=attempt_count,
            analysis=analysis, source_analysis=analysis,
            specialist=specialist_record,
            attempt_started_at=attempt_started_at,
            outcome_kind="not_applicable",
            does_not_count_toward_attempt_cap=True,
            what_tried=analysis_tried,
            trial_results=[],
            trial_results_reason=("no trials ran: not applicable "
                                  f"(asset class {asset_class})"),
            root_cause=_root_cause_chain(target, analysis, na_reason),
        )

    # NO REAL POC gate (Blade, Dec 17/20): ungrounded analysis, or a
    # grounded hypothesis with no valid simulation demonstrating
    # it, is UNSURE (theory, no PoC — never denied) with what was
    # tried. No template, no trials, no math gate on an artifact.
    # This DOES count as a try.
    if not simulation_poc and not _foundry_ok:
        if analysis.get("grounded"):
            no_poc_reason = (
                f"NO REAL POC: source analysis grounded a hypothesis "
                f"in {analysis.get('target_file')} "
                f"{analysis.get('target_function')}() but produced "
                f"no valid simulation PoC demonstrating it"
                + (f" and the Foundry primary gate did not verify "
                   f"({(foundry_res or {}).get('reason') or 'not attempted'})"
                   if _needs_foundry else "")
                + "; refusing to substitute a sample/observation template")
        else:
            no_poc_reason = (
                "NO REAL POC: source analysis did not ground a real "
                "bug in the fetched source, so no real PoC can be "
                "written; refusing to substitute a "
                "sample/observation template")
        return await _stage_outcome(
            comms, bounty, target, no_poc_reason,
            poc_code=_honest_no_poc_artifact(no_poc_reason, bounty,
                                             analysis_tried),
            cycle_index=cycle_index, attempt_count=attempt_count,
            analysis=analysis, source_analysis=analysis,
            specialist=specialist_record,
            attempt_started_at=attempt_started_at,
            outcome_kind="no_real_poc",
            what_tried=analysis_tried,
            trial_results=[],
            trial_results_reason=("no trials ran: NO REAL POC — no "
                                  "grounded demonstrable bug to trial"),
            root_cause=_root_cause_chain(target, analysis, no_poc_reason),
        )

    if agent_id in AGENT_NAMES:
        chain.record(agent_id, "draft_poc", {
            "poc_hash": _poc_hash(
                simulation_poc
                or (foundry_res or {}).get("test_code") or ""),
            "target_file": analysis.get("target_file", ""),
            "target_function": analysis.get("target_function", "")})
    # Phase 3 Fix19: specialist output is the authored result itself.
    specialist_res = dict(authored_res)
    specialist_res.update({
        "agent": authored_res.get("agent_name") or f"B2 {specialist_name.title()}",
        "agent_name": authored_res.get("agent_name") or f"B2 {specialist_name.title()}",
        "agent_id": agent_id,
        "routed_specialist": specialist_name,
        "poc_code": authored_res.get("poc_code") or simulation_poc,
        "draft": authored_res.get("draft") or _analysis_draft(analysis, bounty, target),
        "target_file": analysis.get("target_file", ""),
        "target_function": analysis.get("target_function", ""),
        "function_selector": analysis.get("function_selector", ""),
        "contract_address": analysis.get("target_address", ""),
        "grounded": True,
        "what_tried": authored_res.get("what_tried") or analysis_tried,
        "analysis": analysis,
    })
    # Canonical PoC text: specialist may strip trailing newline; keep
    # analysis text when identical modulo strip so ledger repeat-hash
    # comparison matches prior tries.
    if (specialist_res["poc_code"] or "").strip() == (simulation_poc or "").strip():
        specialist_res["poc_code"] = simulation_poc
    if not simulation_poc and _foundry_ok:
        # No Python sim, Foundry verified: the real Solidity test
        # IS the PoC. simulation_poc stays "" (truthful: no sim ran
        # as proof); the specialist's NO REAL POC artifact is not
        # staged as the PoC.
        specialist_res["poc_code"] = foundry_res["test_code"]
        specialist_res["proof_basis"] = "foundry_primary"
        specialist_res["python_sim_optional"] = True
    poc_code = specialist_res["poc_code"]
    if simulation_poc:
        simulation_poc = poc_code
    bounty["_specialist_res"] = specialist_res

    # Repeat detection against ledger-seeded prior PoC hashes: an
    # identical PoC is not a fresh attempt. It stages no new row,
    # re-runs no trials, and burns none of the 5 tries.
    poc_hash = _poc_hash(poc_code)
    if poc_hash:
        for prior in prior_attempts:
            if not isinstance(prior, dict):
                continue
            prior_hash = prior.get("poc_hash") or _poc_hash(prior.get("poc_code"))
            if prior_hash and prior_hash == poc_hash:
                repeat_reason = (
                    f"Repeat of try {prior.get('attempt_count')}: "
                    f"identical PoC (sha256 {poc_hash[:16]}...) — "
                    f"not a fresh attempt, not staged, no try burned")
                print(f"[PIPELINE] {bounty_id}: {repeat_reason}")
                return {"outcome": "unsure", "fleet2_outcome": UNSURE,
                        "reason": repeat_reason,
                        "bounty_id": bounty_id,
                        "attempt_count": attempt_count,
                        "poc_code": poc_code, "poc_hash": poc_hash,
                        "repeat_of_try": prior.get("attempt_count"),
                        "outcome_kind": "repeat_identical_poc",
                        "does_not_count_toward_attempt_cap": True,
                        "what_tried": analysis_tried,
                        "specialist": _specialist_summary(specialist_res),
                        "agent_name": specialist_res.get("agent_name", ""),
                        "attempt_started_at": attempt_started_at,
                        "trial_results": [],
                        "source_analysis": analysis,
                        "staged": False}
    watchdog_payload = {
        "bounty": bounty,
        "target": target,
        "intel": intel,
        "poc": poc_code,
        # Fix29: with no Python sim and Foundry verified, Watchdog
        # validates scope (repo scope needs no addresses) + sandbox
        # lifecycle; it does not execute Solidity as Python.
        "execution_mode": ("foundry_primary"
                           if not simulation_poc and _foundry_ok
                           else "python_simulation"),
        "python_sim_optional": bool(not simulation_poc and _foundry_ok),
        "foundry": foundry_res,
        "require_foundry": _needs_foundry,
        "telemetry": {
            "repo_url": bounty.get("repo_url"),
        },
    }
    # Agent 8 decides security validation of the draft first
    # (asset/wallet security: no keys, no network in the sim).
    draft_security = security_validate_draft(poc_code)
    chain.record(8, "security_validate_draft", draft_security)
    if not draft_security["security_validated"] and _foundry_ok \
            and poc_code != foundry_res["test_code"]:
        # Refused Python sim is optional once Foundry verified:
        # the staged PoC becomes the Foundry test (itself
        # security-validated below), never the refused draft.
        poc_code = foundry_res["test_code"]
        specialist_res["poc_code"] = poc_code
        watchdog_payload.update({
            "poc": poc_code, "execution_mode": "foundry_primary",
            "python_sim_optional": True})
        draft_security = security_validate_draft(poc_code)
        chain.record(8, "security_validate_foundry_draft",
                     draft_security)
    if not draft_security["security_validated"]:
        return await _stage_outcome(
            comms, bounty, target,
            f"Watchdog asset-security refusal: {draft_security['reason']}",
            poc_code=poc_code, cycle_index=cycle_index,
            attempt_count=attempt_count,
            analysis=analysis, source_analysis=analysis,
            trial_results=[],
            trial_results_reason="no trials ran: Watchdog refused draft",
        )
    # Blade Dec 26: Watchdog security gate first (scope + draft
    # + leak, executes nothing), then the PICKING SPECIALIST
    # executes its own PoC simulation trials. Trial records and
    # execution credit are under the specialist id.
    gate = watchdog_security_gate(watchdog_payload)
    chain.record(8, "watchdog_security_gate", {
        "gate_passed": gate["gate_passed"],
        "scope_basis": gate.get("scope_basis"),
        "leak_clean": (gate.get("leak_check") or {}).get("clean"),
        "trials_executed_by_watchdog": 0,
        "error": gate.get("error")})
    _wp(bounty, 8, "watchdog_security_gate",
        sources={"poc_artifact": "specialist draft for this attempt",
                 "repo": target.get("repo_url") or "",
                 "repo_commit": target.get("repo_commit") or ""},
        verification_method={
            "gate": "scope fail-closed + draft security + leak "
                    "check; Watchdog executes no trials"},
        records=gate,
        checks=[{
            "check": "Watchdog security gate passed",
            "result": str(gate["gate_passed"]),
            "scope_basis": gate.get("scope_basis"),
            "error": gate.get("error") or "",
        }],
        outcome={"gate_passed": gate["gate_passed"],
                 "trials_executed_by_watchdog": 0,
                 "execution_credit": "picking_specialist"})
    execution_res = await specialist_execute_poc(
        agent_id, watchdog_payload, gate)
    _wp(bounty, agent_id, "execute_poc_trials",
        sources={"poc_artifact": "specialist draft for this attempt",
                 "repo": target.get("repo_url") or "",
                 "repo_commit": target.get("repo_commit") or "",
                 "watchdog_gate_passed": gate["gate_passed"]},
        verification_method={
            "trials": "picking specialist sandbox execution after "
                      "Watchdog gate, identical reruns; scope "
                      "gate on repo/address"},
        records={
            "executor_agent_id": agent_id,
            "execution_credit": "picking_specialist",
            "poc_hash": _poc_hash(poc_code),
            "poc_bytes": len(str(poc_code).encode("utf-8")),
            "execution_mode": watchdog_payload["execution_mode"],
            "trials": execution_res.get("triple_run_results") or [],
            "scope_basis": execution_res.get("scope_basis"),
            "sandbox_build_hash":
                execution_res.get("sandbox_build_hash"),
            "sandbox_destruction_hash":
                execution_res.get("sandbox_destruction_hash"),
        },
        checks=[{
            "check": "specialist sandbox trials passed",
            "result": (f"{execution_res.get('trials_passed')}/"
                       f"{execution_res.get('executed_trials')}"),
            "executor_agent_id": agent_id,
            "error": execution_res.get("error") or "",
        }],
        outcome={"executor_agent_id": agent_id,
                 "trials_passed": execution_res.get("trials_passed"),
                 "executed_trials":
                     execution_res.get("executed_trials"),
                 "sandbox_build_hash":
                     execution_res.get("sandbox_build_hash"),
                 "error": execution_res.get("error") or ""})
    chain.record(agent_id, "poc_trials", {
        "executor_agent_id": agent_id,
        "trials_passed": execution_res.get("trials_passed"),
        "executed_trials": execution_res.get("executed_trials"),
        "sandbox_build_hash": execution_res.get("sandbox_build_hash"),
        "error": execution_res.get("error")})
    # Downstream keys keep working; credit stays specialist.
    watchdog_res = {**gate, **execution_res,
                    "watchdog_gate": gate,
                    "specialist_execution": execution_res}
    specialist_res["poc_execution"] = execution_res
    specialist_res["executor_agent_id"] = agent_id
    bounty["_specialist_execution"] = execution_res
    bounty["_watchdog_gate"] = gate
    # Capture trials + sandbox hashes before any non-PASS staging.
    triple_run_results = watchdog_res.get("triple_run_results") or []
    sandbox_build_hash = watchdog_res.get("sandbox_build_hash")
    sandbox_destruction_hash = watchdog_res.get("sandbox_destruction_hash")
    if watchdog_res.get("error") and _foundry_ok \
            and watchdog_payload["execution_mode"] != "foundry_primary":
        # Python sim failed/refused but Foundry already verified:
        # sim is optional. Specialist re-executes in
        # foundry_primary mode after Watchdog gate so scope
        # (repo/address) + sandbox lifecycle still gate; a scope
        # failure there still blocks below.
        _fb_payload = {**watchdog_payload,
                       "poc": foundry_res["test_code"],
                       "execution_mode": "foundry_primary",
                       "python_sim_optional": True}
        _fb_gate = watchdog_security_gate(_fb_payload)
        _fallback_exec = await specialist_execute_poc(
            agent_id, _fb_payload, _fb_gate)
        _fallback = {**_fb_gate, **_fallback_exec,
                     "watchdog_gate": _fb_gate,
                     "specialist_execution": _fallback_exec}
        if not _fallback.get("error"):
            _fallback["python_sim_error"] = watchdog_res.get("error")
            watchdog_res = _fallback
            sandbox_build_hash = watchdog_res.get("sandbox_build_hash")
            sandbox_destruction_hash = watchdog_res.get(
                "sandbox_destruction_hash")
            chain.record(agent_id, "foundry_primary_specialist", {
                "executor_agent_id": agent_id,
                "scope_basis": watchdog_res.get("scope_basis"),
                "python_sim_error": _fallback["python_sim_error"]})
    if watchdog_res.get("error"):
        return await _stage_outcome(
            comms, bounty, target,
            f"Specialist PoC execution failed after Watchdog "
            f"gate: {watchdog_res.get('error')}",
            poc_code=poc_code, cycle_index=cycle_index,
            attempt_count=attempt_count,
            analysis=analysis, source_analysis=analysis,
            trial_results=triple_run_results,
            trial_results_reason=("no trials ran: specialist "
                                  "execution failed before "
                                  "completing trials"
                                  if not triple_run_results else None),
            sandbox_build_hash=sandbox_build_hash,
            sandbox_destruction_hash=sandbox_destruction_hash,
        )
    execution_log = "\n".join(
        str(t.get("stdout") or "") for t in triple_run_results if isinstance(t, dict)
    )
    state_history.append("SANDBOX_VALIDATED")  # specialist trials ran

    # Phase 4b: EVM math on the REAL trial logs (fix #6). The Boss also
    # gates on this; a log with no verifiable amounts fails closed.
    math_verified, math_reason = validate_evm_math(execution_log)
    chain.record(2, "verify_math", {"math_verified": math_verified,
                                    "math_reason": math_reason})
    _wp(bounty, 2, "verify_math",
        sources={"trial_logs":
                 f"{len(triple_run_results)} specialist trial log(s)"},
        verification_method={
            "math": "amounts re-derived from real trial stdout; "
                    "log with no verifiable amounts fails closed"},
        records={
            "trial_count": len(triple_run_results),
            "trials": [{"passed": t.get("passed"),
                        "stdout_bytes": len(
                            str(t.get("stdout") or "")
                            .encode("utf-8"))}
                       for t in triple_run_results
                       if isinstance(t, dict)],
            "execution_log_excerpt": execution_log[:2000],
        },
        checks=[{"check": "EVM math re-derived from trial logs",
                 "result": str(math_verified),
                 "reason": math_reason}],
        outcome={"math_verified": math_verified,
                 "math_reason": math_reason})
    if not math_verified and _foundry_ok:
        # Sim-log math is part of the optional Python simulation;
        # record it unverified, do not block the Foundry proof.
        print(f"[PIPELINE] {bounty_id}: sim math unverified "
              f"({math_reason}); Python sim optional, Foundry "
              "primary gate verified -- continuing.")
        math_reason = (f"{math_reason}; Python simulation optional "
                       "(Foundry primary gate verified)")
    if not math_verified and not _foundry_ok:
        return await _stage_outcome(
            comms, bounty, target,
            f"EVM math not verified on trial logs: {math_reason}",
            poc_code=poc_code, cycle_index=cycle_index,
            attempt_count=attempt_count,
            analysis=analysis, source_analysis=analysis,
            trial_results=triple_run_results,
            sandbox_build_hash=sandbox_build_hash,
            sandbox_destruction_hash=sandbox_destruction_hash,
        )

    # Phase 6: Boss consensus (real 3-trial results, no fabricated runs)
    boss_payload = {
        "bounty": bounty,
        "target": target,
        "poc": poc_code,
        "poc_code": poc_code,
        "triple_run_results": triple_run_results,
        "math_verified": math_verified,
        "foundry": foundry_res,
        "require_foundry": _needs_foundry,
        "accountant": accountant_res,
        "specialist": specialist_res,
        "watchdog": watchdog_res.get("watchdog_gate") or {},
        "specialist_execution": execution_res,
    }
    boss_res = await run_b2_boss(comms_for(comms, 10), boss_payload)
    _wp(bounty, 10, "consensus",
        sources={"trial_results":
                 f"{len(triple_run_results)} specialist trial(s)",
                 "accountant_math": math_reason,
                 "foundry": (foundry_res or {}).get("stage")},
        verification_method={
            "consensus": "real trial results only; no fabricated "
                         "runs; verified consensus hash required"},
        records={
            "poc_hash": _poc_hash(poc_code),
            "trials": triple_run_results,
            "math_verified": math_verified,
            "accountant": accountant_res,
            "specialist_trials_passed":
                watchdog_res.get("trials_passed"),
        },
        checks=[{
            "check": "consensus over recorded trials",
            "result": (f"{boss_res.get('trials_passed')}/"
                       f"{boss_res.get('consensus_trials')}"),
            "error": boss_res.get("error") or "",
        }],
        outcome={"verdict": boss_res.get("verdict"),
                 "consensus_passed":
                     boss_res.get("consensus_passed"),
                 "trials_passed": boss_res.get("trials_passed"),
                 "verified_consensus_hash":
                     boss_res.get("verified_consensus_hash"),
                 "error": boss_res.get("error") or ""})
    chain.record(10, "consensus", {
        "verdict": boss_res.get("verdict"),
        "trials_passed": boss_res.get("trials_passed"),
        "verified_consensus_hash": boss_res.get("verified_consensus_hash")})
    if boss_res.get("error") or not boss_res.get("consensus_passed"):
        if _is_cap_exhaustion(str(boss_res.get("error") or "")):
            staged = await _stage_outcome(
                comms, bounty, target,
                f"{LLM_CAP_EXHAUSTED}: LLM rate limit exhausted in Boss consensus",
                poc_code=poc_code, cycle_index=cycle_index,
                attempt_count=attempt_count,
                analysis=analysis, source_analysis=analysis,
                trial_results=triple_run_results,
                sandbox_build_hash=sandbox_build_hash,
                sandbox_destruction_hash=sandbox_destruction_hash,
            )
            return {"outcome": "cap_exhausted",
                    "fleet2_outcome": MORE_RESEARCH_REQUIRED,
                    "reason": LLM_CAP_EXHAUSTED,
                    "bounty_id": bounty_id, "attempt_count": attempt_count,
                    "poc_code": staged.get("poc_code"),
                    "poc_hash": staged.get("poc_hash")}
        return await _stage_outcome(
            comms, bounty, target,
            f"Boss consensus not passed ({boss_res.get('fleet2_outcome') or UNSURE}): "
            f"{boss_res.get('error') or 'consensus not passed'}",
            poc_code=poc_code, cycle_index=cycle_index,
            attempt_count=attempt_count,
            analysis=analysis, source_analysis=analysis,
            trial_results=triple_run_results,
            sandbox_build_hash=sandbox_build_hash,
            sandbox_destruction_hash=sandbox_destruction_hash,
        )

    # NEVER substitute the seal/chain hash for the Boss verified
    # hash. If the Boss passed without one: UNSURE, no PASS.
    boss_hash = boss_res.get("verified_consensus_hash")
    if not boss_hash:
        return await _stage_outcome(
            comms, bounty, target,
            "Boss passed without a verified consensus hash — refusing "
            "to substitute the hash-chain seal hash",
            poc_code=poc_code, cycle_index=cycle_index,
            attempt_count=attempt_count,
            analysis=analysis, source_analysis=analysis,
            trial_results=triple_run_results,
            sandbox_build_hash=sandbox_build_hash,
            sandbox_destruction_hash=sandbox_destruction_hash,
        )

    state_history.append("TRIPLE_RUN_VERIFIED")  # Boss APPROVED 3/3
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
        # Real trial total from the Boss; 0 when unreported and 0
        # stays 0 in finding_severity (no fabricated default of 3).
        trials_total=boss_res.get("consensus_trials", boss_res.get("trials_passed", 0)),
        math_verified=math_verified,
        executable_onchain=bool(not simulation_poc and (analysis or {}).get("executable")),
        simulation_only=bool(simulation_poc),
    )
    if _foundry_ok and not finding.get("severity"):
        # core/finding_severity knows sim/on-chain bases only; a
        # verified Foundry proof is real-source execution capped
        # at MEDIUM here (no quantified impact), never HIGH+.
        finding = {
            "severity": "MEDIUM",
            "basis": ("Foundry primary gate verified 3/3 identical "
                      "runs on real source at the pinned commit; "
                      "Python simulation optional; capped at MEDIUM, "
                      "no quantified impact exists."),
            "finding_severity_known": True,
        }
    bounty["finding_severity"] = finding["severity"]
    bounty["finding_severity_basis"] = finding["basis"]
    bounty["severity"] = finding["severity"] or "UNKNOWN"
    print(f"[PIPELINE] Finding severity: {bounty['severity']} — {finding['basis']}")

    # Gap 6 (bug-or-nothing): Boss consensus alone is not a bug
    # report. Before formatting/staging, the attempt must name a bug
    # (class + hypothesis), its file/function, its impact, a
    # justified severity, and a runnable asserting PoC with a passed
    # trial. Anything missing stages POSSIBLE/UNSURE, listing pieces.
    # Fix27/Fix29: Foundry already ran as the primary gate above.
    # Passed-trial evidence is the Python sim trials when they
    # passed, else the real Foundry runs (labelled foundry).
    _gate_trials = triple_run_results
    if _foundry_ok and not any(
            isinstance(tr, dict) and tr.get("passed") is True
            for tr in triple_run_results):
        _gate_trials = _foundry_trial_records(foundry_res)
    bug_ok, bug_missing = validate_bug_or_nothing(
        analysis, poc_code, _gate_trials, finding,
        foundry=foundry_res, require_foundry=_needs_foundry)
    if not bug_ok:
        gate_reason = ("Bug-or-nothing gate failed — missing: "
                       + "; ".join(bug_missing))
        return await _stage_outcome(
            comms, bounty, target, gate_reason,
            poc_code=poc_code, cycle_index=cycle_index,
            attempt_count=attempt_count,
            analysis=analysis, source_analysis=analysis,
            trial_results=triple_run_results,
            sandbox_build_hash=sandbox_build_hash,
            sandbox_destruction_hash=sandbox_destruction_hash,
            root_cause=_root_cause_chain(target, analysis, gate_reason),
        )

    # Fix24 admin-signer gate: a hypothesis that only works when
    # the authorized admin/owner signs is not a finding without
    # unauthorized-actor evidence. Fleet 2 outcome POSSIBLE/UNSURE,
    # returned for correction / not_disproven (Fix36) — never a
    # denial, never READY_FOR_REVIEW, never validity-disproven.
    _admin = admin_signer_assessment(analysis)
    if _admin["requires_authorized_admin"] \
            and not _admin["unauthorized_evidence"]:
        gate_reason = ("Admin-signer gate: " + _admin["note"])
        return await _stage_outcome(
            comms, bounty, target, gate_reason,
            poc_code=poc_code, cycle_index=cycle_index,
            attempt_count=attempt_count,
            analysis=analysis, source_analysis=analysis,
            trial_results=triple_run_results,
            sandbox_build_hash=sandbox_build_hash,
            sandbox_destruction_hash=sandbox_destruction_hash,
            root_cause=_root_cause_chain(target, analysis, gate_reason),
        )

    header = program_header_fields(bounty, target, analysis)

    # Fix25 seal: Accountant seals the package (hashing/sealing =
    # Accountant + Boss + Watchdog; no Agent 12). Fails closed
    # without the persistent fleet key -> MORE_RESEARCH_REQUIRED.
    try:
        chain_seal = seal_package({
            "bounty_id": bounty_id,
            "sandbox_id": watchdog_res.get("sandbox_id") or "",
            "target_commit": target.get("repo_commit") or "",
            "poc_hash": _poc_hash(poc_code),
            "boss_verified_consensus_hash": boss_hash,
            "trials_passed": boss_res.get("trials_passed"),
            "chain_head_before_seal": chain.head_hash,
        }, chain, signer_agent_id=2)
    except Exception as e:
        return await _stage_outcome(
            comms, bounty, target,
            f"Fleet seal failed: {e}",
            poc_code=poc_code, cycle_index=cycle_index,
            attempt_count=attempt_count,
            analysis=analysis, source_analysis=analysis,
            trial_results=triple_run_results,
            sandbox_build_hash=sandbox_build_hash,
            sandbox_destruction_hash=sandbox_destruction_hash,
        )

    # Phase 7: Broadcaster (formats PASS package; posts status to
    # Neon/dashboard only). Raises on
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
        "program_max_payout_usd": bounty.get("program_max_payout_usd"),
        "estimated_payout": None,
        "repo_url": bounty.get("repo_url"),
        # Gap 4: header fields from the single source, so the
        # formatted report shows the real program URL / date /
        # target address / chain instead of N/A or a scope address
        # that differs from the PoC target.
        "program_url": header["program_url"],
        "target_address": header["target_address"],
        "chain": chain_label(target, analysis),
        "chain_id": target.get("chain_id"),
        "date": header["date_iso"],
        "asset_class": target.get("asset_class"),
        "source_fetch_status": target.get("source_fetch_status"),
        "source_fetch_reason": target.get("source_fetch_reason"),
        "draft": specialist_res.get("draft") or boss_res.get("vulnerability_draft"),
        "poc_code": poc_code,
        "chain_seal": chain_seal,
        "boss": boss_res,
        "sandbox_build_hash": watchdog_res.get("sandbox_build_hash"),
        "sandbox_destruction_hash": watchdog_res.get("sandbox_destruction_hash"),
        # Boss hash only — the seal hash is never a substitute.
        "verified_hash": boss_hash,
        # Fix #11 (item 9, merge phase): pass the specialist result
        # through so _remediation_text() can read a nested
        # remediation/remediation_text/mitigation key. No specialist
        # currently emits one, so the section renders as omitted until
        # one does — the wiring is live, the content is not invented.
        "specialist": specialist_res,
    }
    try:
        broadcaster_res = await run_b2_broadcaster(
            comms_for(comms, 9), broadcaster_payload)
        chain.record(9, "format_package", {
            "submission_ready": broadcaster_res.get("submission_ready")})
        _wp(bounty, 9, "format_package",
            sources={"draft": "specialist draft + Boss verdict",
                     "program_url": header["program_url"]},
            verification_method={
                "format": "PASS package rendered from header fields "
                          "(real program URL/date/target/chain); "
                          "internal only, never a platform"},
            records={
                "poc_hash": _poc_hash(poc_code),
                "severity": bounty.get("severity"),
                "finding_severity_basis":
                    bounty.get("finding_severity_basis"),
                "program_max_payout_usd":
                    bounty.get("program_max_payout_usd"),
                "estimated_payout": None,
                "target_address": header["target_address"],
                "chain": chain_label(target, analysis),
                "chain_id": target.get("chain_id"),
                "formatted_submission_bytes": len(
                    str(broadcaster_res.get("formatted_submission")
                        or "").encode("utf-8")),
            },
            checks=[{
                "check": "package submission-ready for Fleet 1",
                "result": str(broadcaster_res.get("submission_ready")),
            }],
            outcome={
                "submission_ready":
                    broadcaster_res.get("submission_ready"),
                "formatted_submission_hash": _poc_hash(
                    broadcaster_res.get("formatted_submission") or "")})
    except Exception as e:
        return await _stage_outcome(
            comms, bounty, target,
            f"Broadcaster refused the package: {e}",
            poc_code=poc_code, cycle_index=cycle_index,
            attempt_count=attempt_count,
            analysis=analysis, source_analysis=analysis,
            trial_results=triple_run_results,
            sandbox_build_hash=sandbox_build_hash,
            sandbox_destruction_hash=sandbox_destruction_hash,
        )
    if broadcaster_res.get("error"):
        return await _stage_outcome(
            comms, bounty, target,
            f"Broadcaster failed: {broadcaster_res.get('error')}",
            poc_code=poc_code, cycle_index=cycle_index,
            attempt_count=attempt_count,
            analysis=analysis, source_analysis=analysis,
            trial_results=triple_run_results,
            sandbox_build_hash=sandbox_build_hash,
            sandbox_destruction_hash=sandbox_destruction_hash,
        )

    state_history += ["FORMATTED", "READY_FOR_REVIEW"]
    # Watchdog leak check on formatted package before completion.
    formatted_leak = leak_validate_package({
        "poc_code": poc_code,
        "formatted_submission":
            broadcaster_res.get("formatted_submission") or "",
        "draft": specialist_res.get("draft") or ""})
    bounty["_watchdog_leak_check"] = formatted_leak
    chain.record(8, "leak_security_formatted_package", formatted_leak)
    _wp(bounty, 8, "leak_security_formatted_package",
        sources={"fields": [c["field"]
                            for c in formatted_leak["checked_fields"]]},
        verification_method={
            "leak_scan": "no data/public-info leak in formatted "
                         "submittable info; values redacted"},
        records=formatted_leak,
        checks=[{"check": "formatted package leak-free",
                 "result": str(formatted_leak["clean"]),
                 "findings": formatted_leak["findings"]}],
        outcome=formatted_leak["outcome"])
    if not formatted_leak["clean"]:
        return await _stage_outcome(
            comms, bounty, target,
            "Watchdog leak security blocked formatted package: "
            + ", ".join(f"{f['field']}:{f['pattern']}"
                        for f in formatted_leak["findings"]),
            poc_code=poc_code, cycle_index=cycle_index,
            attempt_count=attempt_count,
            analysis=analysis, source_analysis=analysis,
            trial_results=triple_run_results,
            sandbox_build_hash=sandbox_build_hash,
            sandbox_destruction_hash=sandbox_destruction_hash)
    # Phase 8: Closer+Watchdog completion (below) + guideline check.
    # The runner must NOT stage when the closer errors (fix #5).
    closer_payload = {
        "bounty": bounty,
        "target": target,
        "state": state_history[-1],
        "state_history": list(state_history),
        "poc_code": poc_code,
        "verified_hash": boss_res.get("verified_consensus_hash"),
        "verified_consensus_hash": boss_res.get("verified_consensus_hash"),
        "accountant": accountant_res,
        "specialist": specialist_res,
        "watchdog": watchdog_res,
        "chain_seal": chain_seal,
        "boss": boss_res,
        "broadcaster": broadcaster_res,
        # Gap 6: empty — the runner's bug-or-nothing gate passed;
        # the Closer refuses if this is ever non-empty.
        "bug_or_nothing_missing": bug_missing,
    }
    closer_res = await run_b2_closer(comms_for(comms, 11), closer_payload)
    chain.record(11, "scope_gate", {
        "status": closer_res.get("status"),
        "error": closer_res.get("error")})
    _wp(bounty, 11, "scope_gate",
        sources={"program_url": bounty.get("platform_url") or "",
                 "scope": "program-published in-scope addresses"},
        verification_method={
            "guideline_check": "program guidelines + scope "
                               "membership before Neon staging",
            "destination": "Neon for Fleet 1 only; never a platform"},
        records={
            "poc_hash": _poc_hash(poc_code),
            "state_history": list(state_history),
            "in_scope_addresses":
                target.get("in_scope_addresses") or [],
            "target_address": analysis.get("target_address")
            or target.get("contract_address") or "",
            "guideline_check": closer_res.get("guideline_check"),
        },
        checks=[{
            "check": "program guideline/scope gate",
            "result": str(closer_res.get("status")),
            "error": closer_res.get("error") or "",
        }],
        outcome={"status": closer_res.get("status"),
                 "error": closer_res.get("error") or "",
                 "guideline_check":
                     closer_res.get("guideline_check")})
    if closer_res.get("error") or closer_res.get("status") != "PENDING_FLEET1_REVIEW":
        return await _stage_outcome(
            comms, bounty, target,
            f"Closer refused: {closer_res.get('error') or closer_res.get('status') or 'no PENDING status'}",
            poc_code=poc_code, cycle_index=cycle_index,
            attempt_count=attempt_count,
            analysis=analysis, source_analysis=analysis,
            trial_results=triple_run_results,
            sandbox_build_hash=sandbox_build_hash,
            sandbox_destruction_hash=sandbox_destruction_hash,
            scope_check=closer_res.get("guideline_check"),
        )

    # Closer + Watchdog verify submittable completion to Neon.
    # Work-proof block first so completion can check its hash;
    # trio check after final seal below.
    work_proof = _wp_block(
        bounty, target, analysis, poc_code=poc_code,
        reason="PASS path", routed_specialist_id=agent_id,
        trials=triple_run_results,
        formatted_submission=broadcaster_res.get(
            "formatted_submission") or "",
        fleet2_outcome=PASS, math_verified=math_verified,
        math_reason=math_reason,
        sandbox_build_hash=watchdog_res.get("sandbox_build_hash"),
        sandbox_destruction_hash=watchdog_res.get(
            "sandbox_destruction_hash"))
    _wp_summary = (
        f"work-proof {work_proof['verification_status']}: "
        f"{work_proof['verified_count']} verified, "
        f"{work_proof['unverified_count']} unverified, "
        f"{work_proof['mismatch_count']} mismatch of "
        f"{len(work_proof['agents'])} agent records; Boss "
        f"{boss_res.get('trials_passed')}/{boss_res.get('consensus_trials')} "
        f"trials; math: {math_reason}")
    completion = closer_watchdog_verify_completion(
        bounty=bounty, target=target, analysis=analysis,
        poc_code=poc_code,
        formatted_submission=broadcaster_res.get(
            "formatted_submission") or "",
        trial_results=triple_run_results,
        severity=bounty.get("finding_severity") or "",
        work_proof=work_proof, seal=chain_seal,
        leak_check=formatted_leak,
        guideline_check=closer_res.get("guideline_check"))
    chain.record(11, "closer_watchdog_completion", completion)
    _wp(bounty, 11, "closer_watchdog_completion",
        sources={"destination": "Neon console for Fleet 1"},
        verification_method={
            "completion": "Closer+Watchdog checklist: submittable "
                          "info complete, leak-clean, work-proof "
                          "present, Neon/Fleet 1 only"},
        records=completion,
        checks=[{"check": "submittable info complete",
                 "result": str(completion["complete"]),
                 "missing": completion["missing"]}],
        outcome=completion["outcome"])
    if not completion["complete"]:
        return await _stage_outcome(
            comms, bounty, target,
            "Closer+Watchdog completion incomplete: "
            + ", ".join(completion["missing"]),
            poc_code=poc_code, cycle_index=cycle_index,
            attempt_count=attempt_count,
            analysis=analysis, source_analysis=analysis,
            trial_results=triple_run_results,
            sandbox_build_hash=sandbox_build_hash,
            sandbox_destruction_hash=sandbox_destruction_hash,
            scope_check=closer_res.get("guideline_check"))
    # Rebuild work-proof including completion entry.
    work_proof = _wp_block(
        bounty, target, analysis, poc_code=poc_code,
        reason="PASS path", routed_specialist_id=agent_id,
        trials=triple_run_results,
        formatted_submission=broadcaster_res.get(
            "formatted_submission") or "",
        fleet2_outcome=PASS, math_verified=math_verified,
        math_reason=math_reason,
        sandbox_build_hash=watchdog_res.get("sandbox_build_hash"),
        sandbox_destruction_hash=watchdog_res.get(
            "sandbox_destruction_hash"))
    trio = trio_check_math_work_seal(
        math_verified=math_verified, math_reason=math_reason,
        work_proof=work_proof, seal=chain_seal,
        chain_entries=chain.entries, leak_check=formatted_leak,
        boss=boss_res)
    # Fix32: Accountant+Boss+Watchdog verify math/work/sealed.
    # Final seal by Boss. Failure stages MORE_RESEARCH_REQUIRED.
    final_package = {
        "bounty_id": bounty_id, "platform": platform,
        "repo_url": bounty.get("repo_url"),
        "target_commit": target.get("repo_commit") or "",
        "poc_hash": _poc_hash(poc_code),
        "formatted_submission_hash": _poc_hash(
            broadcaster_res.get("formatted_submission") or ""),
        "boss_verdict": boss_res.get("verdict"),
        "fleet2_outcome": PASS,
        "trials_passed": boss_res.get("trials_passed"),
        "consensus_trials": boss_res.get("consensus_trials"),
        "verified_consensus_hash": boss_hash,
        "chain_seal_hash": chain_seal.get("sha256_hash"),
        "chain_seal_id": chain_seal.get("seal_id"),
        "guideline_check": closer_res.get("guideline_check"),
        "state_history": closer_res.get("state_history"),
        "finding_severity": bounty.get("finding_severity"),
        "target_file": analysis.get("target_file", ""),
        "target_function": analysis.get("target_function", ""),
        "work_proof_hash": work_proof["work_proof_hash"],
        "verification_status": work_proof["verification_status"],
        "role_design": ROLE_DESIGN,
        "specialist_dataset_hash":
            bounty.get("specialist_dataset_hash"),
        "accountant_gets_dataset": True,
        "watchdog_leak_check": formatted_leak,
        "trio_math_work_seal": trio,
        "closer_watchdog_completion": completion,
    }
    verifications = triple_verify(chain, final_package, checks={
        2: _wp_summary, 10: _wp_summary, 8: _wp_summary,
    })
    try:
        final_seal = seal_package(
            {**final_package,
             "triple_verification_hashes": [
                 v["sha256_hash"] for v in verifications]},
            chain, signer_agent_id=10)
    except Exception as e:
        return await _stage_outcome(
            comms, bounty, target,
            f"Fleet final seal failed: {e}",
            poc_code=poc_code, cycle_index=cycle_index,
            attempt_count=attempt_count,
            analysis=analysis, source_analysis=analysis,
            trial_results=triple_run_results,
            sandbox_build_hash=sandbox_build_hash,
            sandbox_destruction_hash=sandbox_destruction_hash,
            scope_check=closer_res.get("guideline_check"),
        )

    # Neon DB Handoff — all gates passed. save_to_handoff re-checks the
    # hash fail-closed; a refusal here raises and is logged, not staged.
    review_id = boss_res.get("review_id") or f"REV-{bounty_id}-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"
    _completeness = platform_completeness(
        bounty, target, analysis, poc_code=poc_code,
        trial_results=triple_run_results,
        severity=bounty.get("finding_severity"))
    _submitting_id, _submitting_name = _submitting_specialist(
        bounty, analysis, _specialist_summary(specialist_res))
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
        "program_max_payout_usd": bounty.get("program_max_payout_usd"),
        "vulnerability_type": bounty.get("vulnerability_type") or "unknown",
        "estimated_payout": None,
        # Real trial count from the Boss, never a default of 3.
        "consensus_trials": boss_res.get("consensus_trials", boss_res.get("trials_passed", 0)),
        "attempt_count": attempt_count,
        "poc_code": poc_code,
        "trial_results": triple_run_results,
        "source_analysis": analysis,
        "formatted_submission": broadcaster_res.get("formatted_submission"),
        "pipeline_standards": "BBB Fleet 2 Standard",
        # Legacy column name: final seal hash (agent hash chain).
        "evidence_chain_hash": final_seal.get("sha256_hash"),
        "sandbox_build_hash": watchdog_res.get("sandbox_build_hash"),
        "sandbox_destruction_hash": watchdog_res.get("sandbox_destruction_hash"),
        # Boss hash only as verified/proof; seal hash is separate.
        "verified_hash": boss_hash,
        "verified_consensus_hash": boss_hash,
        "proof_hash": boss_hash,
        "status": closer_res.get("status", "PENDING_FLEET1_REVIEW"),
        "submitting_agent_id": _submitting_id,
        "submitting_agent_name": _submitting_name,
        "submission_payload": {
            "bounty": _payload_bounty(bounty),
            "target": _payload_target(target),
            "accountant": accountant_res,
            "specialist": _specialist_summary(specialist_res),
            "agent_name": specialist_res.get("agent_name", ""),
            "attempt_count": attempt_count,
            "date": attempt_started_at,
            "attempt_started_at": attempt_started_at,
            "repo_url": bounty.get("repo_url") or target.get("repo_url") or "",
            "program_max_payout_usd": bounty.get("program_max_payout_usd"),
            "estimated_payout": None,
            "estimated_payout_reason": (
                "no finding-level payout estimate established"),
            "poc_hash": _poc_hash(poc_code),
            "watchdog": watchdog_res,
            "chain_seal": chain_seal,
            "boss": boss_res,
            "broadcaster": broadcaster_res,
            "closer": closer_res,
            "final_seal": {k: v for k, v in final_seal.items()
                           if k != "sealed_record"},
            "final_seal_hash": final_seal.get("sha256_hash"),
            "fleet2_outcome": PASS,
            "role_design": ROLE_DESIGN,
            "broadcaster_source_check":
                bounty.get("broadcaster_source_check") or {},
            "specialist_pick": bounty.get("specialist_pick") or {},
            "specialist_dataset_hash":
                bounty.get("specialist_dataset_hash") or "",
            "accountant_gets_dataset": True,
            "watchdog_leak_check": formatted_leak,
            "trio_math_work_seal": trio,
            "closer_watchdog_completion": completion,
            "triple_verification": verifications,
            "work_proof": work_proof,
            "work_proof_hash": work_proof["work_proof_hash"],
            "verification_status": work_proof["verification_status"],
            "submitted_to_neon_by_agent_id": 11,
            "submitted_to_neon_by": AGENT_NAMES[11],
            "submitting_agent_id": _submitting_id,
            "submitting_agent_name": _submitting_name,
            "return_owner_agent": format_return_owner(
            _submitting_id, _submitting_name),
        "return_owner_agent_id": _submitting_id,
            "return_status": "NONE",
            "return_reason": "",
            "platform_completeness": _completeness,
            "returnable": _completeness["returnable"],
            "correction_of": bounty.get("_correction_of"),
            "correction_review_ids": list(
                bounty.get("_correction_review_ids") or []),
            "correction_history": list(
                bounty.get("_correction_history") or []),
            **chain.to_payload(),
            "poc_code": poc_code,
            # Fix27: the real-source Foundry proof (test + 3 runs).
            "foundry": analysis.get("foundry"),
            "foundry_test": (analysis.get("foundry") or {}).get("test_code", ""),
            "foundry_verified": bool((analysis.get("foundry") or {}).get("verified")),
            "trial_results": triple_run_results,
            "source_analysis": analysis,
            "analysis": analysis,
            "prior_attempts": prior_attempts,
            "program_url": header["program_url"],
            "target_address": header["target_address"],
            "chain": chain_label(target, analysis),
            "chain_id": target.get("chain_id"),
            "asset_class": target.get("asset_class"),
            "source_fetch_status": target.get("source_fetch_status"),
            "source_fetch_reason": target.get("source_fetch_reason"),
            "bug_or_nothing_missing": bug_missing,
            # Fix23 flat Fleet 1 fields + renderer flat keys that
            # were nested-only (agent_id, submitted_at, severity,
            # hashes): provider attempts, fidelity result, author,
            # scope basis, verdict reason, simulation_poc, trials.
            "agent_id": specialist_res.get("agent_id"),
            "submitted_at": attempt_started_at,
            "outcome_kind": "pending_fleet1_review",
            "finding_severity": bounty.get("finding_severity"),
            "finding_severity_basis": bounty.get("finding_severity_basis"),
            "verified_hash": boss_hash,
            "verified_consensus_hash": boss_hash,
            "evidence_chain_hash": final_seal.get("sha256_hash"),
            "sandbox_build_hash": watchdog_res.get("sandbox_build_hash"),
            "sandbox_destruction_hash":
                watchdog_res.get("sandbox_destruction_hash"),
            "boss_verdict": boss_res.get("verdict"),
            **_fleet1_payload_fields(
                analysis=analysis,
                specialist_summary=_specialist_summary(specialist_res),
                verdict="PENDING_FLEET1_REVIEW",
                verdict_reason=(
                    f"Boss {boss_res.get('verdict')} "
                    f"{boss_res.get('trials_passed')}/"
                    f"{boss_res.get('consensus_trials')} trials; "
                    f"Closer scope: "
                    f"{(closer_res.get('guideline_check') or {}).get('reason') or 'passed'}"),
                trial_results=triple_run_results,
                scope_check=closer_res.get("guideline_check"),
                simulation_poc=simulation_poc, target=target,
                category=ready_for_review(), outcome=pass_outcome()),
        },
    }

    # The Closer submits the final result to Neon.
    await comms_for(comms, 11).save_to_handoff(submission)

    # Notify Blade (fix #7): Neon notification + GitHub step summary.
    # A notification failure must not undo the staging — log and continue.
    try:
        # Broadcaster posts the status summary to Neon/dashboard.
        await comms_for(comms, 9).notify_ready_for_review(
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

    return {"outcome": "pass", "fleet2_outcome": PASS,
            "review_id": review_id, "staged": True,
            **{k: pass_outcome().get(k) for k in OUTCOME_FIELD_KEYS},
            "fleet1_review_category": "READY_FOR_REVIEW",
            "denial_category": "READY_FOR_REVIEW",
            "status": "PENDING_FLEET1_REVIEW",
            "reason": "all Fleet 2 gates passed; Fleet 1 approves/denies",
            "triple_verification": verifications,
            "work_proof": work_proof,
            "work_proof_hash": work_proof["work_proof_hash"],
            "verification_status": work_proof["verification_status"],
            "agent_hash_chain": list(chain.entries),
            "agent_chain_head_hash": chain.head_hash,
            "bounty_id": bounty_id, "attempt_count": attempt_count,
            "poc_code": poc_code, "poc_hash": _poc_hash(poc_code),
            "trial_results": triple_run_results,
            "source_analysis": analysis}


# ─── Continuous loop (fix #11, item 13) ──────────────────────────────────

def _utc_today():
    """Today's UTC date (seam for the practice-once-per-day rollover)."""
    return datetime.now(timezone.utc).date()


async def _seconds_until_next_utc_day(now: datetime = None) -> float:
    """Seconds from `now` (UTC) until the next UTC midnight — the Groq
    daily-cap reset point. A cap-hit loop sleeps this long, then resumes."""
    now = now or datetime.now(timezone.utc)
    tomorrow = (now + timedelta(days=1)).replace(
        hour=0, minute=0, second=0, microsecond=0)
    return max(0.0, (tomorrow - now).total_seconds())


async def _ledger_attempt_count(comms, bounty_id: str) -> int:
    """Attempts already recorded for a bounty (ledger = source of
    truth across restarts). Comms objects without the method (older
    fakes) report 0 — the loop still enforces the cap in-memory."""
    fn = getattr(comms, "get_attempt_count", None)
    if fn is None:
        return 0
    try:
        return int(await fn(bounty_id) or 0)
    except Exception as e:
        print(f"[PIPELINE] ⚠️ Ledger attempt lookup failed for {bounty_id}: {e}")
        return 0


async def _ledger_prior_attempts(comms, bounty_id: str) -> list:
    """Prior attempts seeded from the ledger (reasons + PoC hashes).

    Fresh attempts must see prior tries across runs, and repeat
    detection must catch a PoC identical to a previous run's — the
    in-process list alone restarted empty every hourly run.
    Comms without the method (older fakes) report [].
    """
    fn = getattr(comms, "get_prior_attempts", None)
    if fn is None:
        return []
    try:
        rows = await fn(bounty_id)
        return [r for r in (rows or []) if isinstance(r, dict)]
    except Exception as e:
        print(f"[PIPELINE] ⚠️ Ledger prior-attempts lookup failed for {bounty_id}: {e}")
        return []


async def _attempt_with_retries(comms, bounty: dict, attempts: dict,
                                process_fn) -> dict:
    """Attempt one bounty up to MAX_ATTEMPTS_PER_BOUNTY times in total
    (ledger count + in-memory count), then move on. Returns the last
    attempt's outcome dict, plus "attempt_ran": True when at least one
    attempt actually ran in this call. It is False when the ledger
    already held all 5 attempts — the caller must NOT count that
    bounty against a run's bounty budget (Dec 9 2026, bounded runs:
    an exhausted bounty is skipped, not spent). A cap_exhausted
    outcome stops retrying immediately — the caller stops the whole
    loop, it is not retried.
    """
    bounty_id = bounty.get("bounty_id") or "UNKNOWN"
    prior = await _ledger_attempt_count(comms, bounty_id)
    # Seed prior attempts + PoC hashes from the ledger: repeat
    # detection and fresh-angle prompting work across runs, not
    # just within one process.
    prior_attempts: list = await _ledger_prior_attempts(comms, bounty_id)
    if bounty.get("_correction_notes"):
        prior_attempts.append({
            "attempt_count": 0, "outcome": "RETURNED_FOR_CORRECTION",
            "fleet2_outcome": (bounty.get("_correction_finding_status")
                               or "POSSIBLE"),
            "reason": ("Fleet 1 correction notes — fix exactly "
                       "these and resubmit: "
                       + str(bounty["_correction_notes"])),
            "correction_of": bounty.get("_correction_of"),
            "correction_review_ids": list(
                bounty.get("_correction_review_ids") or []),
            "correction_history": list(
                bounty.get("_correction_history") or []),
            "does_not_count_toward_attempt_cap": True,
        })
    # Only tries made under the current attempt epoch count toward the
    # cap; older-epoch rows remain in prior_attempts as history.
    counted_prior = [int(p.get("attempt_count") or 0) for p in prior_attempts
                     if not p.get("does_not_count_toward_attempt_cap")
                     and p.get("attempt_epoch", ATTEMPT_EPOCH) == ATTEMPT_EPOCH]
    attempts[bounty_id] = max(attempts.get(bounty_id, 0), prior,
                              max(counted_prior, default=0))
    last = {"outcome": "unsure", "fleet2_outcome": UNSURE,
            "reason": "no attempt ran",
            "bounty_id": bounty_id, "attempt_count": attempts[bounty_id]}
    ran = False
    seen_poc_hashes: dict = {}
    for prior_row in prior_attempts:
        if prior_row.get("poc_hash"):
            seen_poc_hashes.setdefault(
                prior_row["poc_hash"], prior_row.get("attempt_count"))
    # Pass prior_attempts only when process_fn accepts it — test fakes
    # with the old (comms, bounty, n, attempt_count=n) signature keep
    # working unchanged.
    accepts_prior = process_fn is process_single_bounty
    if not accepts_prior:
        try:
            params = inspect.signature(process_fn).parameters
            accepts_prior = ("prior_attempts" in params or any(
                q.kind is inspect.Parameter.VAR_KEYWORD
                for q in params.values()))
        except (TypeError, ValueError):
            accepts_prior = False
    # Fix35: a correction rework runs once even at the 5-try cap —
    # Fleet 1 sent it back to be corrected, it is not a fresh hunt.
    _correction_pass = bool(bounty.get("_correction_of")
                            or bounty.get("_correction_review_ids"))
    while attempts[bounty_id] < MAX_ATTEMPTS_PER_BOUNTY or _correction_pass:
        _correction_pass = False
        attempts[bounty_id] += 1
        n = attempts[bounty_id]
        print(f"[PIPELINE] Attempt {n}/{MAX_ATTEMPTS_PER_BOUNTY} for {bounty_id}")
        try:
            if accepts_prior:
                last = await process_fn(
                    comms, bounty, n, attempt_count=n,
                    prior_attempts=list(prior_attempts))
            else:
                last = await process_fn(comms, bounty, n, attempt_count=n)
        except Exception as e:
            print(f"[PIPELINE] Error processing bounty {bounty_id} "
                  f"(attempt {n}): {e}")
            last = {"outcome": "error", "reason": str(e),
                    "bounty_id": bounty_id, "attempt_count": n}
            try:
                staged = await _stage_outcome(
                    comms, bounty, {},
                    f"Pipeline error on attempt {n}: {e}",
                    cycle_index=n, attempt_count=n,
                    trial_results=[],
                    trial_results_reason="no trials ran: pipeline "
                                         "error before trials",
                )
                last["poc_code"] = staged.get("poc_code")
                last["poc_hash"] = staged.get("poc_hash")
            except Exception:
                pass
        if last is None:
            last = {"outcome": "unsure", "fleet2_outcome": UNSURE,
                    "reason": "no outcome returned",
                    "bounty_id": bounty_id, "attempt_count": n}
        last = dict(last)
        poc = last.get("poc_code") or last.get("poc")
        poc_hash = last.get("poc_hash") or _poc_hash(poc)
        if poc_hash:
            last.setdefault("poc_hash", poc_hash)
        if last.get("outcome") in ("pass", "cap_exhausted") or \
                last.get("fleet2_outcome") == PASS:
            last["attempt_ran"] = True
            return last
        # NA/no-source and repeat outcomes do not burn a try and do
        # not consume a run attempt slot: restore the count, stop
        # retrying this bounty, let the loop fill the slot with a
        # solvable program.
        if last.get("does_not_count_toward_attempt_cap"):
            attempts[bounty_id] = max(0, n - 1)
            last["attempt_ran"] = False
            print(f"[PIPELINE] {bounty_id}: {last.get('outcome_kind') or 'not applicable'} "
                  f"— no try burned, moving on.")
            return last
        ran = True
        # Identical PoC to an earlier try (ledger or this run) that
        # process_single_bounty did not already flag: repeat.
        if (poc_hash and poc_hash in seen_poc_hashes
                and not last.get("repeat_of_try")):
            last["repeat_of_try"] = seen_poc_hashes[poc_hash]
            last["does_not_count_toward_attempt_cap"] = True
            attempts[bounty_id] = max(0, n - 1)
            last["attempt_ran"] = False
            print(f"[PIPELINE] {bounty_id}: try repeats try "
                  f"{last['repeat_of_try']} (identical PoC) — no try burned.")
            return last
        if poc_hash and poc_hash not in seen_poc_hashes:
            seen_poc_hashes[poc_hash] = n
        prior_attempts.append({
            "attempt_count": n,
            "outcome": last.get("outcome"),
            "reason": last.get("reason"),
            "poc_hash": poc_hash,
            "trial_results": last.get("trial_results") or [],
            "repeat_of_try": last.get("repeat_of_try"),
            "outcome_kind": last.get("outcome_kind") or "",
            "does_not_count_toward_attempt_cap": bool(
                last.get("does_not_count_toward_attempt_cap")),
            "repo_url": bounty.get("repo_url") or "",
            "source_fetch_status": "",
        })
        if last.get("repeat_of_try"):
            print(f"[PIPELINE] {bounty_id}: try {n} repeats try "
                  f"{last['repeat_of_try']} (identical PoC) — moving on.")
            last["attempt_ran"] = False
            return last
    print(f"[PIPELINE] {bounty_id}: {MAX_ATTEMPTS_PER_BOUNTY} attempts used — moving on.")
    last = dict(last)
    last["attempt_ran"] = ran
    return last

async def _has_practice_row_today(comms) -> bool:
    """True when an AUDIT_RUN practice row already exists for today
    (UTC) — the bounded-run guard (Dec 9 2026): hourly runs must not
    stage 24 practice rows a day. Comms objects without the method
    (older fakes) report False, so the practice cycle still runs. A
    lookup failure also reports False (fail-open: a duplicate practice
    row is harmless; skipping practice on a failed lookup is not)."""
    fn = getattr(comms, "has_practice_row_today", None)
    if fn is None:
        return False
    try:
        return bool(await fn())
    except Exception as e:
        print(f"[PIPELINE] ⚠️ Practice-row lookup failed: {e}")
        return False


async def run_bounty_loop(comms=None, scanner_fn=None, process_fn=None,
                          sleep_fn=None, max_pools=None,
                          max_bounties_per_run=None):
    """Fleet 2 loop (fix #11, item 13 — replaced the daily 17-cycle
    batch; Dec 9 2026 — bounded runs replace the endless loop).

    Bounded mode (what the GitHub workflow runs): `max_pools` pools,
    at most `max_bounties_per_run` bounties attempted, then the run
    exits cleanly. The __main__ entrypoint wires the env vars in
    (FLEET2_MAX_POOLS default 1, FLEET2_MAX_BOUNTIES_PER_RUN default
    16). A bounty whose 5 ledger attempts are already used is skipped
    WITHOUT consuming a run slot. On LLM cap exhaustion a bounded run
    ENDS immediately — the next scheduled run retries — instead of
    sleeping until the next UTC day.

    Unbounded mode (local debugging only): `max_pools=0` restores the
    old endless loop, and `max_bounties_per_run=None` (the default for
    direct callers) means no per-run bounty budget, so existing callers
    without that parameter stay uncapped. In unbounded mode a cap-hit
    loop still sleeps until the next UTC day, as before.

    Per pool:
    - one practice cycle per UTC day, at loop start and again on day
      rollover — SKIPPED when a practice row already exists for today
      (ledger guard), so hourly runs stage at most one practice row
      a day;
    - scrape a ranked pool, attempt each fully-detailed bounty in
      order (thin listings are logged as skipped, never staged);
    - each bounty gets up to 5 attempts total (ledger-tracked), then
      the loop moves on; rows are written per attempt as it completes;
    - manual-hunt mode (TARGET_BOUNTY_URL) attempts exactly that one
      program (up to 5 times) and then exits; single-platform mode
      (TARGET_PLATFORM) still bypasses selection in the scanner.

    `sleep_fn` defaults to asyncio.sleep (tests inject a no-op).
    """
    scanner_fn = scanner_fn or run_b2_scanner
    process_fn = process_fn or process_single_bounty
    sleep_fn = sleep_fn or asyncio.sleep
    # Fix16 NIM diagnosis: key PRESENCE only (never values), so a
    # missing/empty NVIDIA_API_KEY secret is visible in run logs.
    print("[PIPELINE] LLM keys present: "
          f"nvidia={bool(os.environ.get('NVIDIA_API_KEY'))} "
          f"groq={bool(os.environ.get('GROQ_API_KEY'))} "
          f"gemini={bool(os.environ.get('GEMINI_API_KEY'))} "
          "(chain NIM -> Groq; Gemini skipped)")
    own_comms = comms is None
    if own_comms:
        # Closer (11) owns the Neon connection and submits final
        # results; every other agent logs via its own view.
        comms = BountyComms(agent_id=11, agent_name=AGENT_NAMES[11])
        await comms.startup()

    # Bounded when a positive pool limit is set; 0 (or None from a
    # direct caller) means the old endless loop.
    bounded = max_pools is not None and max_pools > 0
    capped_bounties = (max_bounties_per_run is not None
                       and max_bounties_per_run > 0)

    attempts: dict = {}
    last_practice_date = None
    pools_done = 0
    attempted_this_run = 0
    corrections_selected_this_run = 0
    try:
        while True:
            today = _utc_today()
            if last_practice_date != today:
                # One practice cycle per day, at loop start and on
                # UTC day rollover — unless a practice row already
                # exists for today (ledger guard, Dec 9 2026).
                # Guarded either way — never blocks bounties.
                if await _has_practice_row_today(comms):
                    print(f"[PIPELINE] Practice row already exists for "
                          f"{today} — skipping practice cycle.")
                else:
                    await run_practice_cycle(comms)
                last_practice_date = _utc_today()

            if TARGET_BOUNTY_URL:
                print(f"[PIPELINE] Manual hunt mode: {TARGET_BOUNTY_URL}")
                try:
                    bounty = _manual_bounty_from_url(TARGET_BOUNTY_URL)
                except ValueError as e:
                    print(f"[PIPELINE] Manual hunt rejected: {e}")
                    return
                await _attempt_with_retries(comms, bounty, attempts, process_fn)
                return

            scanner_res = await scanner_fn(
                comms_for(comms, 1), {"target_platform": TARGET_PLATFORM})
            bounties = normalize_scanner_output(scanner_res)
            # Fix35/Fix36 correction pickup (Blade Dec 27-28,
            # whole system): Fleet 1 returns incomplete findings
            # to Neon for ANY program/platform/chain; bounty
            # hunters correct those FIRST, oldest first, with
            # Fleet 1's exact notes as feedback, then send back
            # for re-review. ALL returned rows are considered;
            # same-bounty rows dedupe keeping every review_id and
            # note. Cap per run: max 5 correction bounties or 1/3
            # of run slots, whichever smaller, at least 1 — the
            # remainder stay queued in Neon for the next run, so
            # corrections never starve new hunting (and queued
            # bounties are not hunted fresh past the cap).
            _returned = []
            _fn = getattr(comms, "get_returned_for_correction", None)
            if _fn is not None:
                try:
                    _returned = await _fn()
                except Exception as e:
                    print(f"[PIPELINE] correction pickup failed: {e}")
            from core.correction_loop import correction_cap
            _run_cap = correction_cap(
                max_bounties_per_run if capped_bounties else None)
            _remaining_cap = max(
                0, _run_cap - corrections_selected_this_run)
            _plan = plan_correction_pickup(
                _returned or [], cap=_remaining_cap)
            corrections_selected_this_run += len(_plan["selected"])
            _queued_ids = {g.get("bounty_id")
                           for g in _plan["queued"]}
            _correction_bounties = []
            for _group in _plan["selected"]:
                _match = next((b for b in bounties
                               if b.get("bounty_id")
                               == _group.get("bounty_id")), None)
                if _match is None:
                    _match = {
                        "bounty_id": _group.get("bounty_id"),
                        "bounty_title": _group.get("bounty_title"),
                        "title": _group.get("bounty_title"),
                        "bounty_platform": _group.get("bounty_platform"),
                        "platform": _group.get("bounty_platform"),
                        "platform_url": _group.get("platform_url"),
                        "url": _group.get("platform_url"),
                        "repo_url": _group.get("repo_url") or "",
                        "attemptable": True,
                        "attemptable_reason": "correction pickup",
                    }
                _match["_correction_of"] = _group.get("review_id")
                _match["_correction_review_ids"] = list(
                    _group.get("review_ids") or [])
                _match["_correction_notes"] = _group.get(
                    "correction_notes") or ""
                _match["_correction_history"] = list(
                    _group.get("correction_history") or [])
                _match["_correction_finding_status"] = _group.get(
                    "finding_status") or ""
                # Blade Dec 28: whoever submitted the files to
                # Neon pulls the return back — route to that
                # same specialist first, then domain, then any.
                _route_id, _routing, _owner = route_correction_owner(
                    _group, _match)
                _match["_correction_owner_agent_id"] = _owner
                _match["_correction_routing"] = _routing
                _match["return_owner_agent"] = format_return_owner(
                    _owner)
                _match["return_owner_agent_id"] = _owner
                if _route_id is not None:
                    _match["assigned_agent_id"] = _route_id
                print(f"[PIPELINE] Correction ownership: "
                      f"{_group.get('bounty_id')} owner agent "
                      f"{_owner} routed to agent {_route_id} "
                      f"({_routing})")
                _correction_bounties.append(_match)
                print(f"[PIPELINE] Correction pickup: "
                      f"{_group.get('bounty_id')} "
                      f"({', '.join(_group.get('review_ids') or [])}) "
                      f"reworked in oldest-first order")
            if _plan["queued"]:
                print(f"[PIPELINE] Correction pickup cap "
                      f"{_run_cap}/run: {len(_plan['selected'])} "
                      f"selected, {len(_plan['queued'])} correction "
                      f"bounty(ies) stay queued in Neon for the "
                      f"next run (new hunting keeps its slots)")
            # Corrections first (oldest first), then the scanner
            # pool in its own order, minus selected/queued
            # correction bounties (no duplicate or past-cap hunt).
            _selected_ids = {b.get("bounty_id")
                             for b in _correction_bounties}
            bounties = _correction_bounties + [
                b for b in bounties
                if b.get("bounty_id") not in _selected_ids
                and b.get("bounty_id") not in _queued_ids]
            # Fix34: Broadcaster verifies/finds sources; 7
            # specialists 2-8 get WHOLE dataset, verify/pick/work.
            dataset = LAST_SCAN_REPORT.get("bounties_onchain_data")
            broadcaster_sources = broadcaster_verify_sources(
                bounties, dataset)
            handoff = handoff_dataset_to_specialists(bounties, dataset)
            specialist_picks = specialist_verify_and_pick(
                bounties, handoff["dataset"])
            for bounty in bounties:
                bounty["_scanner_pool"] = bounties
                bounty["_scanner_dataset"] = handoff["dataset"]
            print(f"[PIPELINE] Broadcaster verified sources for "
                  f"{broadcaster_sources['program_count']} program(s), "
                  f"{broadcaster_sources['additional_source_count']} "
                  f"additional source(s); specialists 2-8 received "
                  f"whole dataset ({handoff['program_count']} programs, "
                  f"hash {handoff['dataset_hash'][:16]}...) and picked "
                  f"{specialist_picks['picked_count']}; Accountant "
                  f"included; Scanner checked "
                  f"{LAST_SCAN_REPORT.get('sources_checked', 12)} sites")
            pools_done += 1

            if not bounties:
                print("[PIPELINE] No bounties discovered; idling before re-scanning.")
                _append_step_summary("Fleet 2: no bounties discovered; idling.")
                if bounded and pools_done >= max_pools:
                    return
                await sleep_fn(LOOP_IDLE_SLEEP_SECONDS)
                continue

            cap_hit = False
            attempted_any = False
            pool_outcomes = []
            for bounty in bounties:
                # Correction rework is attemptable by construction
                # (Fleet 1 returned it to be corrected) even when
                # the scanner pool no longer lists the program.
                if not (bounty.get("_correction_review_ids")
                        or bounty.get("_correction_of")) \
                        and not is_attemptable(bounty):
                    continue  # scanner pool invariant; never staged
                if capped_bounties and attempted_this_run >= max_bounties_per_run:
                    print(f"[PIPELINE] Run bounty budget reached "
                          f"({max_bounties_per_run}) — ending run.")
                    _append_step_summary(
                        f"Fleet 2: run bounty budget reached "
                        f"({max_bounties_per_run} bounties) — ending run.")
                    return
                result = await _attempt_with_retries(comms, bounty, attempts, process_fn)
                _correction_ids = list(
                    bounty.get("_correction_review_ids")
                    or ([bounty["_correction_of"]]
                        if bounty.get("_correction_of") else []))
                # Mark EVERY original returned row resubmitted,
                # but only after the corrected row was staged.
                if _correction_ids and result.get("attempt_ran") \
                        and result.get("staged") is not False:
                    _mark_all = getattr(
                        comms, "mark_corrections_resubmitted", None)
                    _mark = getattr(
                        comms, "mark_correction_resubmitted", None)
                    if _mark_all is not None:
                        await _mark_all(_correction_ids,
                                        result.get("review_id"))
                    elif _mark is not None:
                        for _rid in _correction_ids:
                            await _mark(_rid, result.get("review_id"))
                pool_outcomes.append(result)
                if result.get("attempt_ran"):
                    attempted_this_run += 1
                    attempted_any = True
                if result.get("outcome") == "cap_exhausted":
                    cap_hit = True
                    break

            # Broadcaster posts Fleet 2 status summary to Neon only.
            try:
                summary = status_summary(pool_outcomes)
                await comms_for(comms, 9).save_pipeline_log(
                    "fleet2_status", summary["summary"])
            except Exception as e:
                print(f"[PIPELINE] Broadcaster status summary failed: {e}")
            if cap_hit:
                if bounded:
                    # Bounded run: end immediately — the next scheduled
                    # run retries. Sleeping until midnight here would
                    # hold the GitHub job open for hours doing nothing.
                    print(f"[PIPELINE] {LLM_CAP_EXHAUSTED}: ending bounded "
                          f"run immediately; next scheduled run retries.")
                    _append_step_summary(
                        f"Fleet 2: {LLM_CAP_EXHAUSTED} — ending run; "
                        f"next scheduled run retries.")
                    return
                # Unbounded loop: sleep until the next UTC day, as
                # before — no retries past the cap, no evasion.
                wait = await _seconds_until_next_utc_day()
                print(f"[PIPELINE] {LLM_CAP_EXHAUSTED}: stopping new attempts; "
                      f"sleeping {wait / 3600:.1f}h until the next UTC day.")
                _append_step_summary(
                    f"Fleet 2: {LLM_CAP_EXHAUSTED} — sleeping until the next UTC day.")
                await sleep_fn(wait)
                continue
            if bounded and pools_done >= max_pools:
                return
            if not attempted_any:
                await sleep_fn(LOOP_IDLE_SLEEP_SECONDS)
            else:
                await sleep_fn(LOOP_POOL_PAUSE_SECONDS)
    finally:
        if own_comms:
            await comms.shutdown("Fleet 2 pipeline complete", "", "")


# Backwards-compatible name: the old daily-batch entrypoint now runs
# the bounded loop (one pool per run, via the env defaults below).
async def run_bounty_cycles(*args, **kwargs):
    """Alias for run_bounty_loop (the 17-cycle batch is gone)."""
    return await run_bounty_loop(*args, **kwargs)


if __name__ == "__main__":
    # Same entrypoint as before: `python run_bounty_16_cycles.py`
    # now starts ONE bounded run (FLEET2_MAX_POOLS pools, up to
    # FLEET2_MAX_BOUNTIES_PER_RUN bounties) and exits cleanly.
    # FLEET2_MAX_POOLS=0 restores the old endless loop, for local
    # debugging only.
    asyncio.run(run_bounty_loop(max_pools=FLEET2_MAX_POOLS,
                                max_bounties_per_run=FLEET2_MAX_BOUNTIES_PER_RUN))
