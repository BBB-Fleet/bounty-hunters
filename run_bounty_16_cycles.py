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
import hashlib
import inspect
import json
import os
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

# ─── Agent Imports (ALL 12 Agents) ──────────────────────────────────────
from agents.b2_1_scanner import is_attemptable, run as run_b2_scanner  # Agent 1:  Scanner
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
from core.report_text import (
    chain_is_unknown,
    chain_label,
    program_header_fields,
    strip_internal_comments,
)
from core.finding_gate import validate_bug_or_nothing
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
# a cap-hit day is visibly a cap-hit day, not "N bounties denied".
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

def _has_evm_source(target) -> bool:
    """True when fetched source includes a Solidity/Vyper file."""
    for f in (target or {}).get("source_files") or []:
        path = f.get("path", "") if isinstance(f, dict) else str(f)
        if str(path).lower().endswith((".sol", ".vy")):
            return True
    return False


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
    if asset_class == "solana_program":
        name, run_fn = SPECIALIST_BY_ID[6]
        return 6, name, run_fn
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
            "has_scope": bool(b.get("has_scope")),
            "has_onchain_target": bool(b.get("has_onchain_target")),
            "detail_completeness": b.get("detail_completeness", 0.0),
            "raw": b,
        }
        normalized.append(norm)

    return normalized


# ─── Helper: Stage an auditable denial ──────────────────────────────────

def _is_cap_exhaustion(text: str) -> bool:
    """True when `text` describes an LLM rate-limit / cap failure
    (fix #11 §2). `query_llm` returns None after 3 exhausted 429s and
    `analyze_source` records that as llm_error="query_llm returned
    None" with a "rate limit exhausted" note; a raised 429 surfaces
    as "429" / "rate limit" in the error text. Anything else (a
    transport error, an unparseable reply) is an ordinary failure,
    not a cap — it is denied and retried, never treated as the cap.
    """
    t = (text or "").lower()
    return "429" in t or "rate limit" in t or "rate_limit" in t


def _poc_hash(poc_code) -> str | None:
    """SHA-256 of a PoC (None when there is no PoC text to hash)."""
    if not poc_code or not str(poc_code).strip():
        return None
    return hashlib.sha256(str(poc_code).encode("utf-8")).hexdigest()


def _honest_no_poc_artifact(reason: str, bounty: dict = None) -> str:
    """Honest failed-attempt artifact stored when no PoC was produced.

    Fix #12 (Blade, Dec 15 2026): EVERY attempt stores a PoC — a
    failed PoC is still a PoC. When the pipeline genuinely produced
    none (LLM cap exhausted, specialist error, unresolvable target),
    the row carries this explicit artifact saying so and why. It is
    never a fabricated PoC and never presented as a finding.
    """
    title = (bounty or {}).get("bounty_title") or (bounty or {}).get("bounty_id") or "unknown bounty"
    return (
        "# NO POC PRODUCED — FAILED ATTEMPT ARTIFACT (DENIED, NOT A FINDING)\n"
        f"# Target: {title}\n"
        f"# Reason no PoC was produced: {reason}\n"
        "# This artifact exists so the attempt is auditable. It contains "
        "no exploit code and claims no vulnerability.\n"
    )


def _not_applicable_artifact(reason: str, bounty: dict = None) -> str:
    """Honest not-applicable artifact (gap 3): no specialist applies to
    this asset class / chain state, so no PoC was attempted — stored
    instead of a wrong-chain or wrong-asset template."""
    title = (bounty or {}).get("bounty_title") or (bounty or {}).get("bounty_id") or "unknown bounty"
    return (
        "# NOT APPLICABLE — NO POC PRODUCED (DENIED, NOT A FINDING)\n"
        f"# Target: {title}\n"
        f"# Reason: {reason}\n"
        "# No exploit code was attempted and no vulnerability is claimed.\n"
    )


def _root_cause_chain(target, analysis, gate_reason: str) -> list:
    """Earliest-first denial cause chain (gap 5): the report must name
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


def _denied_formatted_submission(bounty: dict, reason: str, poc_code: str,
                                 trial_results: list, target: dict = None,
                                 analysis: dict = None,
                                 root_cause: list = None) -> str:
    """Honest markdown for a denied attempt (fix #12 Phase 6): denial
    reason + PoC + trials summary, labeled DENIED — never a finding,
    never a payout estimate."""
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
        trials_md = "- No trials ran for this attempt (see denial reason)."
    # Gap 4: header fields come from the payload via the single
    # source in core.report_text — program URL / date / target
    # address are never "N/A" when the payload carries them, and the
    # header address is the PoC's target address.
    header = program_header_fields(bounty, target, analysis)
    target = target or {}
    fetch_status = target.get("source_fetch_status") or (
        "fetched" if target.get("source_files") else "unknown")
    fetch_reason = target.get("source_fetch_reason") or ""
    fetch_line = str(fetch_status) + (f" — {fetch_reason}" if fetch_reason else "")
    root_cause_md = []
    if root_cause:
        root_cause_md = ["", "## Root cause (earliest first)", ""] + \
            [f"- {step}" for step in root_cause]
    rendered = "\n".join([
        "# DENIED ATTEMPT — NOT A FINDING",
        "",
        f"**Target:** {bounty.get('bounty_title') or bounty.get('bounty_id')}",
        f"**Program URL:** {header['program_url'] or 'unknown'}",
        f"**Date:** {header['date_iso']}",
        f"**Target address:** {header['target_address'] or 'unknown'}",
        f"**Chain:** {chain_label(target, analysis)}",
        f"**Asset class:** {target.get('asset_class') or 'unknown'}",
        f"**Source fetch:** {fetch_line}",
        f"**Denial reason:** {reason}",
        *root_cause_md,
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


async def _stage_denied(comms: BountyComms, bounty: dict, target: dict, reason: str,
                        poc_code: str = "", cycle_index: int = 0,
                        analysis: dict = None, attempt_count: int = 1,
                        trial_results: list = None, source_analysis: dict = None,
                        sandbox_build_hash: str = None,
                        sandbox_destruction_hash: str = None,
                        trial_results_reason: str = None,
                        repeat_of_try: int = None,
                        root_cause: list = None) -> dict:
    """Stages a FLEET2_DENIED row for a bounty that failed a gate (fix #5/#6).

    Denials are auditable but never reach Fleet 1: the bridge only pulls
    PENDING_FLEET1_REVIEW / FLEET1_REVIEW_HOLD rows, and the handoff's
    fail-closed hash gate does not apply to denied rows (they claim no
    proof). A Neon failure here must not mask the original denial.
    One row is written per attempt, as the attempt completes (fix #11,
    item 13) — the review_id carries the attempt number so retries of
    one bounty are distinct rows, not a re-stage of the first.

    Fix #12: EVERY denied attempt carries the full record — a
    non-empty poc_code (the real PoC when one exists, else an honest
    failed-attempt artifact explaining why none was produced, never
    fabricated), structured trial_results ([] plus a payload reason
    when no trials ran), the source_analysis (including a failed
    analysis), sandbox hashes when the Watchdog ran, and
    consensus_trials = the real number of trials that ran. The
    formatted_submission is honest DENIED markdown, not a finding.
    """
    bounty_id = bounty.get("bounty_id") or "UNKNOWN"
    gate_reason = reason
    src_analysis_early = source_analysis if source_analysis is not None else analysis
    if root_cause is None:
        # Gap 5: every denial site gets a root-cause chain built from
        # the current target/analysis state it already passes in;
        # sites may pass an explicit chain (unresolvable / NA /
        # unknown-chain / bug gate) when they know more.
        root_cause = _root_cause_chain(target, src_analysis_early, gate_reason)
    elif gate_reason and not any(
            str(step).startswith("gate:") for step in root_cause):
        root_cause = list(root_cause) + [f"gate: {gate_reason}"]
    if gate_reason.startswith(LLM_CAP_EXHAUSTED):
        # Cap prefix stays FIRST (hourly watch / cap detection keys
        # off it); the root cause is appended, never prepended.
        reason = f"{gate_reason} | Root cause: {' -> '.join(root_cause)}"
    elif len(root_cause) > 1:
        reason = f"Root cause: {' -> '.join(root_cause)}"
    print(f"[PIPELINE] 🚫 Denied {bounty_id} (attempt {attempt_count}): {reason}")
    stored_poc = poc_code if (poc_code and str(poc_code).strip()) else \
        _honest_no_poc_artifact(reason, bounty)
    trials = list(trial_results) if trial_results else []
    if not trials and not trial_results_reason:
        trial_results_reason = f"no trials ran before denial: {reason}"
    src_analysis = source_analysis if source_analysis is not None else analysis
    if src_analysis is None:
        src_analysis = {
            "grounded": False,
            "confidence": 0.0,
            "llm_error": None,
            "validation_notes": [
                f"source analysis did not run before denial: {reason}"],
        }
    header = program_header_fields(bounty, target, src_analysis)
    formatted = _denied_formatted_submission(
        bounty, reason, stored_poc, trials, target=target,
        analysis=src_analysis, root_cause=root_cause)
    try:
        await comms.save_to_handoff({
            "review_id": f"REV-{bounty_id}-try{attempt_count}-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}",
            "bounty_platform": bounty.get("bounty_platform"),
            "bounty_id": bounty_id,
            "bounty_title": bounty.get("bounty_title"),
            "bounty_url": bounty.get("platform_url"),
            "repo_url": bounty.get("repo_url") or (target or {}).get("repo_url") or "",
            # Fix #10: a denial establishes no finding, so it carries
            # no finding-level severity and no estimated payout. The
            # program maximum is kept under its honest name.
            "severity": "UNKNOWN",
            "program_max_payout_usd": bounty.get("program_max_payout_usd"),
            "vulnerability_type": bounty.get("vulnerability_type") or "unknown",
            "estimated_payout": None,
            # Fix #12: real trial count (supersedes B-LOW-2's zero —
            # trials now run on denied attempts too; never claim a
            # count that did not run).
            "consensus_trials": len(trials),
            "attempt_count": attempt_count,
            "poc_code": stored_poc,
            "trial_results": trials,
            "source_analysis": src_analysis,
            "formatted_submission": formatted,
            "pipeline_standards": "BBB Fleet 2 Standard",
            "evidence_chain_hash": None,
            "sandbox_build_hash": sandbox_build_hash,
            "sandbox_destruction_hash": sandbox_destruction_hash,
            "verified_hash": None,
            "proof_hash": None,
            "status": "FLEET2_DENIED",
            "record_type": "REAL_RUN",
            "submission_payload": {
                "bounty": bounty,
                "target": target,
                "cycle": cycle_index,
                "attempt_count": attempt_count,
                "denial_reason": reason,
                "gate_reason": gate_reason,
                "denial_root_cause": root_cause,
                "program_url": header["program_url"],
                "target_address": header["target_address"],
                "chain": chain_label(target, src_analysis),
                "chain_id": (target or {}).get("chain_id"),
                "asset_class": (target or {}).get("asset_class"),
                "source_fetch_status": (target or {}).get("source_fetch_status"),
                "source_fetch_reason": (target or {}).get("source_fetch_reason"),
                "denied_at": header["date_iso"],
                "analysis": src_analysis,
                "source_analysis": src_analysis,
                "poc_code": stored_poc,
                "trial_results": trials,
                "trial_results_reason": trial_results_reason,
                "sandbox_build_hash": sandbox_build_hash,
                "sandbox_destruction_hash": sandbox_destruction_hash,
                "repeat_of_try": repeat_of_try,
                "formatted_submission": formatted,
            },
        })
    except Exception as e:
        print(f"[PIPELINE] ⚠️ Could not stage denial row for {bounty_id}: {e}")
    outcome = {"outcome": "denied", "reason": reason,
               "gate_reason": gate_reason, "denial_root_cause": root_cause,
               "bounty_id": bounty_id,
               "attempt_count": attempt_count, "poc_code": stored_poc,
               "poc_hash": _poc_hash(stored_poc), "trial_results": trials,
               "source_analysis": src_analysis}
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
    Target intake -> Source analysis (fix #9) -> Accountant ->
    Specialist (or grounded simulation PoC) -> Watchdog (x3) -> EVM math
    -> Evidence -> Boss -> Broadcaster -> Closer -> Neon handoff (+ notify)

    Returns {"outcome": "approved" | "denied" | "cap_exhausted",
    "reason": ..., "bounty_id": ..., "attempt_count": ...}. Any gate
    failure stages a FLEET2_DENIED row for THIS attempt, as the attempt
    completes (fix #11, item 13) — rows are never bulk-inserted at run
    end; only a bounty that passes every gate is staged
    PENDING_FLEET1_REVIEW. A rate-limit-exhausted LLM (Groq 429s)
    returns "cap_exhausted" with reason LLM_CAP_EXHAUSTED so the loop
    stops attempting and sleeps until the next UTC day.
    """
    bounty_id = bounty.get("bounty_id")
    bounty_title = bounty.get("bounty_title")
    platform = bounty.get("bounty_platform")
    # Fix #12 §4: each try is a FRESH attempt that sees the prior
    # tries' outcomes (reason + PoC hash) and must try a different
    # angle — never an identical re-run.
    prior_attempts = list(prior_attempts or [])

    print(f"[PIPELINE] Cycle {cycle_index} :: Processing bounty {bounty_id} :: {bounty_title} :: {platform}")

    # Phase 0: Target intake — real contract addresses + actually fetched
    # source code (fix #6). Unresolvable targets are denied, not guessed at.
    target = resolve_target(bounty)
    if not target.get("resolvable"):
        return await _stage_denied(
            comms, bounty, target,
            f"Unresolvable target: {'; '.join(target.get('notes', [])) or 'no address, program ID, or source'}",
            cycle_index=cycle_index, attempt_count=attempt_count,
            trial_results=[],
            trial_results_reason="no trials ran: target unresolvable "
                                 "before source analysis/specialist",
            source_analysis={
                "grounded": False, "confidence": 0.0, "llm_error": None,
                "validation_notes": ["source analysis did not run: "
                                     "target unresolvable"],
            },
            root_cause=_root_cause_chain(
                target, None,
                "unresolvable target: "
                + ("; ".join(target.get('notes', []))
                   or 'no address, program ID, or source')),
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

    # Phase 2.5: LLM source analysis (fix #9) — one focused call, only
    # when source was actually fetched. Fix #12 §3: analysis is INPUT,
    # never a kill-gate. Run #388 denied 37/52 attempts here with zero
    # poc_code stored; that gate is gone.
    # - grounded + simulation PoC: used as the PoC directly (Watchdog +
    #   math gate + Boss still vet it); the specialist is skipped.
    # - grounded + executable: grounded target injected for specialist.
    # - ungrounded / failed / grounded-but-no-executable-or-simulation,
    #   with source fetched: the analysis (or its failure) is recorded
    #   and handed to the specialist WITH the fetched-source inventory;
    #   the specialist must write the PoC from the real source.
    # - no source fetched: analysis is a no-op; existing path runs.
    # Only LLM cap exhaustion stops the attempt here.
    analysis = await analyze_source(target, bounty,
                                    prior_attempts=prior_attempts)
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
        denied = await _stage_denied(
            comms, bounty, target, cap_reason,
            poc_code=_honest_no_poc_artifact(cap_reason, bounty),
            cycle_index=cycle_index, attempt_count=attempt_count,
            analysis=analysis, source_analysis=analysis,
            trial_results=[],
            trial_results_reason="no trials ran: LLM cap exhausted "
                                 "during source analysis",
        )
        return {"outcome": "cap_exhausted", "reason": LLM_CAP_EXHAUSTED,
                "bounty_id": bounty_id, "attempt_count": attempt_count,
                "poc_code": denied.get("poc_code"),
                "poc_hash": denied.get("poc_hash")}
    simulation_poc = ""
    if target.get("source_files") and analysis.get("grounded"):
        if analysis.get("simulation_poc"):
            simulation_poc = analysis["simulation_poc"]
        elif analysis.get("executable"):
            target["target_file"] = analysis["target_file"]
            target["target_function"] = analysis["target_function"]
            target["function_selector"] = analysis.get("function_selector", "")
            target["contract_address"] = analysis["target_address"]
        # else: grounded but neither executable nor simulation — fall
        # through to the specialist with analysis + source inventory.
    elif target.get("source_files"):
        print(f"[PIPELINE] Source analysis ungrounded/failed for "
              f"{bounty_id} — proceeding to specialist with fetched "
              f"source ({len(source_inventory)} files); analysis is "
              f"input, not a gate (fix #12).")

    # Gap 3 (asset-class routing, runner side): a website_app /
    # node_software target with no Solidity/Vyper source has no
    # applicable EVM specialist — deny honestly with the analysis
    # recorded instead of stamping an EVM template on it.
    asset_class = str(target.get("asset_class") or "").strip().lower()
    if not simulation_poc and asset_class in ("website_app", "node_software") \
            and not _has_evm_source(target):
        na_reason = (
            f"Not applicable: asset class {asset_class} — no EVM "
            "specialist applies and no Solidity/Vyper source was "
            "fetched; refusing to run an EVM template on a "
            "non-contract target")
        return await _stage_denied(
            comms, bounty, target, na_reason,
            poc_code=_not_applicable_artifact(na_reason, bounty),
            cycle_index=cycle_index, attempt_count=attempt_count,
            analysis=analysis, source_analysis=analysis,
            trial_results=[],
            trial_results_reason="no trials ran: not applicable "
                                 f"(asset class {asset_class})",
            root_cause=_root_cause_chain(target, analysis, na_reason),
        )
    # Gap 1/3 compromise (documented choice): chain unknown + source
    # FETCHED -> the specialist still runs; it receives the source
    # inventory and can write a source-grounded PoC (or return its
    # own honest NA artifact). Chain unknown + NO source -> deny
    # here, immediately: the only PoC possible would be a template
    # against a guessed chain (the Rootstock-on-Base bug), and
    # short-circuiting saves the LLM/trial spend.
    if not simulation_poc and chain_is_unknown(target) \
            and not target.get("source_files") \
            and asset_class != "solana_program":
        chain_reason = (
            "chain unknown — refusing wrong-chain PoC: intake could "
            "not resolve the chain and no source was fetched to "
            "ground a source-only PoC")
        return await _stage_denied(
            comms, bounty, target, chain_reason,
            poc_code=_not_applicable_artifact(chain_reason, bounty),
            cycle_index=cycle_index, attempt_count=attempt_count,
            analysis=analysis, source_analysis=analysis,
            trial_results=[],
            trial_results_reason="no trials ran: chain unknown and "
                                 "no source fetched",
            root_cause=_root_cause_chain(target, analysis, chain_reason),
        )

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
        agent_id, specialist_name, specialist_run = \
            select_specialist_agent(bounty, target)
        if specialist_run is None:
            na_reason = (
                f"Not applicable: asset class {asset_class or 'unknown'} "
                "— no EVM specialist applies to this target")
            return await _stage_denied(
                comms, bounty, target, na_reason,
                poc_code=_not_applicable_artifact(na_reason, bounty),
                cycle_index=cycle_index, attempt_count=attempt_count,
                analysis=analysis, source_analysis=analysis,
                trial_results=[],
                trial_results_reason="no trials ran: not applicable "
                                     "(no specialist for asset class)",
                root_cause=_root_cause_chain(target, analysis, na_reason),
            )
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
            "source_analysis": analysis,
            "source_inventory": source_inventory,
            "prior_attempts": prior_attempts,
            "different_angle_instruction": (
                "Write the PoC from the real fetched source "
                "(target.source_files / intel.source_inventory), using "
                "the source analysis as input even when it is "
                "ungrounded or failed. Prior attempts are listed in "
                "prior_attempts: try a DIFFERENT angle — a different "
                "target function, vulnerability class, or PoC approach "
                "— and do not repeat a prior attempt's PoC."
            ),
        }
        specialist_res = await specialist_run(comms, specialist_payload)

        # Phase 4: Watchdog sandbox execution of PoC (3 trials, fix #6)
        poc_code = specialist_res.get("poc_code") or specialist_res.get("poc") or ""
        # Fix #12: a specialist error WITH a PoC (structural attempt /
        # honest artifact) still goes to the Watchdog so the attempt
        # is trial-run and stored with real trial results; the math /
        # Boss gates deny it on evidence. Only no-PoC-at-all (or cap)
        # ends here.
        if specialist_res.get("error") and poc_code and poc_code.strip() \
                and not _is_cap_exhaustion(str(specialist_res.get("error"))):
            print(f"[PIPELINE] Specialist error with PoC present "
                  f"({specialist_res.get('error')}) — trial-running "
                  f"the attempt anyway (fix #12).")
        elif specialist_res.get("error") or not poc_code or not poc_code.strip():
            spec_reason = (f"Specialist produced no usable PoC: "
                           f"{specialist_res.get('error') or 'empty PoC'}")
            if _is_cap_exhaustion(str(specialist_res.get("error") or "")):
                cap_reason = (f"{LLM_CAP_EXHAUSTED}: LLM rate limit "
                              f"exhausted in specialist ({spec_reason})")
                denied = await _stage_denied(
                    comms, bounty, target, cap_reason,
                    poc_code=_honest_no_poc_artifact(cap_reason, bounty),
                    cycle_index=cycle_index, attempt_count=attempt_count,
                    analysis=analysis, source_analysis=analysis,
                    trial_results=[],
                    trial_results_reason="no trials ran: LLM cap "
                                         "exhausted in specialist",
                )
                return {"outcome": "cap_exhausted",
                        "reason": LLM_CAP_EXHAUSTED,
                        "bounty_id": bounty_id,
                        "attempt_count": attempt_count,
                        "poc_code": denied.get("poc_code"),
                        "poc_hash": denied.get("poc_hash")}
            return await _stage_denied(
                comms, bounty, target, spec_reason,
                poc_code=poc_code, cycle_index=cycle_index,
                attempt_count=attempt_count,
                analysis=analysis, source_analysis=analysis,
                trial_results=[],
                trial_results_reason="no trials ran: specialist "
                                     "produced no usable PoC",
            )
    # Fix #12 §4: an identical PoC to a prior try is a repeat, not a
    # fresh attempt — stage it flagged and move on without re-running
    # trials that already failed on this exact code.
    poc_hash = _poc_hash(poc_code)
    if poc_hash:
        for prior in prior_attempts:
            if not isinstance(prior, dict):
                continue
            prior_hash = prior.get("poc_hash") or _poc_hash(prior.get("poc_code"))
            if prior_hash and prior_hash == poc_hash:
                return await _stage_denied(
                    comms, bounty, target,
                    f"Repeat of try {prior.get('attempt_count')}: "
                    f"identical PoC (sha256 {poc_hash[:16]}...) — "
                    f"not a fresh attempt, moving on",
                    poc_code=poc_code, cycle_index=cycle_index,
                    attempt_count=attempt_count,
                    analysis=analysis, source_analysis=analysis,
                    trial_results=[],
                    trial_results_reason="no trials ran: identical PoC "
                                         "to a prior try, trials not re-run",
                    repeat_of_try=prior.get("attempt_count"),
                )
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
    # Fix #12: capture trials + sandbox hashes BEFORE any denial so
    # every post-Watchdog denial carries them.
    triple_run_results = watchdog_res.get("triple_run_results") or []
    sandbox_build_hash = watchdog_res.get("sandbox_build_hash")
    sandbox_destruction_hash = watchdog_res.get("sandbox_destruction_hash")
    if watchdog_res.get("error"):
        return await _stage_denied(
            comms, bounty, target,
            f"Watchdog failed: {watchdog_res.get('error')}",
            poc_code=poc_code, cycle_index=cycle_index,
            attempt_count=attempt_count,
            analysis=analysis, source_analysis=analysis,
            trial_results=triple_run_results,
            trial_results_reason=("no trials ran: Watchdog failed "
                                  "before completing trials"
                                  if not triple_run_results else None),
            sandbox_build_hash=sandbox_build_hash,
            sandbox_destruction_hash=sandbox_destruction_hash,
        )
    execution_log = "\n".join(
        str(t.get("stdout") or "") for t in triple_run_results if isinstance(t, dict)
    )

    # Phase 4b: EVM math on the REAL trial logs (fix #6). The Boss also
    # gates on this; a log with no verifiable amounts fails closed.
    math_verified, math_reason = validate_evm_math(execution_log)
    if not math_verified:
        return await _stage_denied(
            comms, bounty, target,
            f"EVM math not verified on trial logs: {math_reason}",
            poc_code=poc_code, cycle_index=cycle_index,
            attempt_count=attempt_count,
            analysis=analysis, source_analysis=analysis,
            trial_results=triple_run_results,
            sandbox_build_hash=sandbox_build_hash,
            sandbox_destruction_hash=sandbox_destruction_hash,
        )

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
        return await _stage_denied(
            comms, bounty, target,
            f"Evidence failed: {evidence_res.get('error')}",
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
        "accountant": accountant_res,
        "specialist": specialist_res,
        "watchdog": watchdog_res,
        "evidence": evidence_res,
    }
    boss_res = await run_b2_boss(comms, boss_payload)
    if boss_res.get("error") or not boss_res.get("consensus_passed"):
        if _is_cap_exhaustion(str(boss_res.get("error") or "")):
            denied = await _stage_denied(
                comms, bounty, target,
                f"{LLM_CAP_EXHAUSTED}: LLM rate limit exhausted in Boss consensus",
                poc_code=poc_code, cycle_index=cycle_index,
                attempt_count=attempt_count,
                analysis=analysis, source_analysis=analysis,
                trial_results=triple_run_results,
                sandbox_build_hash=sandbox_build_hash,
                sandbox_destruction_hash=sandbox_destruction_hash,
            )
            return {"outcome": "cap_exhausted", "reason": LLM_CAP_EXHAUSTED,
                    "bounty_id": bounty_id, "attempt_count": attempt_count,
                    "poc_code": denied.get("poc_code"),
                    "poc_hash": denied.get("poc_hash")}
        return await _stage_denied(
            comms, bounty, target,
            f"Boss denied: {boss_res.get('error') or 'consensus not passed'}",
            poc_code=poc_code, cycle_index=cycle_index,
            attempt_count=attempt_count,
            analysis=analysis, source_analysis=analysis,
            trial_results=triple_run_results,
            sandbox_build_hash=sandbox_build_hash,
            sandbox_destruction_hash=sandbox_destruction_hash,
        )

    # Fix #11, item 10: NEVER substitute the Evidence hash for the
    # Boss verified hash. If the Boss passed without one, the cycle is
    # denied — there is no verified finding to stage.
    boss_hash = boss_res.get("verified_consensus_hash")
    if not boss_hash:
        return await _stage_denied(
            comms, bounty, target,
            "Boss approved without a verified consensus hash — refusing "
            "to substitute the Evidence hash",
            poc_code=poc_code, cycle_index=cycle_index,
            attempt_count=attempt_count,
            analysis=analysis, source_analysis=analysis,
            trial_results=triple_run_results,
            sandbox_build_hash=sandbox_build_hash,
            sandbox_destruction_hash=sandbox_destruction_hash,
        )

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
    bounty["finding_severity"] = finding["severity"]
    bounty["finding_severity_basis"] = finding["basis"]
    bounty["severity"] = finding["severity"] or "UNKNOWN"
    print(f"[PIPELINE] Finding severity: {bounty['severity']} — {finding['basis']}")

    # Gap 6 (bug-or-nothing): Boss consensus alone is not a bug
    # report. Before formatting/staging, the attempt must name a bug
    # (class + hypothesis), its file/function, its impact, a
    # justified severity, and a runnable asserting PoC with a passed
    # trial. Anything missing denies, listing every missing piece.
    bug_ok, bug_missing = validate_bug_or_nothing(
        analysis, poc_code, triple_run_results, finding)
    if not bug_ok:
        gate_reason = ("Bug-or-nothing gate failed — missing: "
                       + "; ".join(bug_missing))
        return await _stage_denied(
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
        "evidence": evidence_res,
        "boss": boss_res,
        "sandbox_build_hash": watchdog_res.get("sandbox_build_hash"),
        "sandbox_destruction_hash": watchdog_res.get("sandbox_destruction_hash"),
        # Fix #11, item 10: the Boss hash only — the Evidence bundle
        # hash is never a substitute (boss_hash was checked above).
        "verified_hash": boss_hash,
        # Fix #11 (item 9, merge phase): pass the specialist result
        # through so _remediation_text() can read a nested
        # remediation/remediation_text/mitigation key. No specialist
        # currently emits one, so the section renders as omitted until
        # one does — the wiring is live, the content is not invented.
        "specialist": specialist_res,
    }
    try:
        broadcaster_res = await run_b2_broadcaster(comms, broadcaster_payload)
    except Exception as e:
        return await _stage_denied(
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
        return await _stage_denied(
            comms, bounty, target,
            f"Broadcaster failed: {broadcaster_res.get('error')}",
            poc_code=poc_code, cycle_index=cycle_index,
            attempt_count=attempt_count,
            analysis=analysis, source_analysis=analysis,
            trial_results=triple_run_results,
            sandbox_build_hash=sandbox_build_hash,
            sandbox_destruction_hash=sandbox_destruction_hash,
        )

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
        # Gap 6: empty — the runner's bug-or-nothing gate passed;
        # the Closer refuses if this is ever non-empty.
        "bug_or_nothing_missing": bug_missing,
    }
    closer_res = await run_b2_closer(comms, closer_payload)
    if closer_res.get("error") or closer_res.get("status") != "PENDING_FLEET1_REVIEW":
        return await _stage_denied(
            comms, bounty, target,
            f"Closer refused: {closer_res.get('error') or closer_res.get('status') or 'no PENDING status'}",
            poc_code=poc_code, cycle_index=cycle_index,
            attempt_count=attempt_count,
            analysis=analysis, source_analysis=analysis,
            trial_results=triple_run_results,
            sandbox_build_hash=sandbox_build_hash,
            sandbox_destruction_hash=sandbox_destruction_hash,
        )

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
        "evidence_chain_hash": evidence_res.get("sha256_hash"),
        "sandbox_build_hash": watchdog_res.get("sandbox_build_hash"),
        "sandbox_destruction_hash": watchdog_res.get("sandbox_destruction_hash"),
        # Fix #11, item 10: Boss hash only. The Evidence sha is NOT
        # passed here — comms no longer accepts it as a verified hash.
        "verified_hash": boss_hash,
        "verified_consensus_hash": boss_hash,
        "proof_hash": boss_hash,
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
            "poc_code": poc_code,
            "trial_results": triple_run_results,
            "source_analysis": analysis,
            "analysis": analysis,
            "prior_attempts": prior_attempts,
            "program_url": header["program_url"],
            "target_address": header["target_address"],
            "chain": chain_label(target, analysis),
            "chain_id": target.get("chain_id"),
            "date": header["date_iso"],
            "asset_class": target.get("asset_class"),
            "source_fetch_status": target.get("source_fetch_status"),
            "source_fetch_reason": target.get("source_fetch_reason"),
            "bug_or_nothing_missing": bug_missing,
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

    return {"outcome": "approved", "reason": "all gates passed",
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
    attempts[bounty_id] = max(attempts.get(bounty_id, 0), prior)
    last = {"outcome": "denied", "reason": "no attempt ran",
            "bounty_id": bounty_id, "attempt_count": attempts[bounty_id]}
    ran = False
    # Fix #12 §4: 5 FRESH attempts. Each try receives the prior tries'
    # outcomes (reason + PoC hash) so the specialist tries a different
    # angle; an identical PoC hash is flagged repeat_of_try and stops
    # retrying this bounty (move on) instead of re-running it.
    prior_attempts: list = []
    seen_poc_hashes: dict = {}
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
    while attempts[bounty_id] < MAX_ATTEMPTS_PER_BOUNTY:
        ran = True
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
                denied = await _stage_denied(
                    comms, bounty, {},
                    f"Pipeline error on attempt {n}: {e}",
                    cycle_index=n, attempt_count=n,
                    trial_results=[],
                    trial_results_reason="no trials ran: pipeline "
                                         "error before trials",
                )
                last["poc_code"] = denied.get("poc_code")
                last["poc_hash"] = denied.get("poc_hash")
            except Exception:
                pass
        if last is None:
            last = {"outcome": "denied", "reason": "no outcome returned",
                    "bounty_id": bounty_id, "attempt_count": n}
        last = dict(last)
        poc = last.get("poc_code") or last.get("poc")
        poc_hash = last.get("poc_hash") or _poc_hash(poc)
        if poc_hash:
            last.setdefault("poc_hash", poc_hash)
        if last.get("outcome") in ("approved", "cap_exhausted"):
            last["attempt_ran"] = True
            return last
        # Identical PoC to an earlier try (and process_single_bounty
        # did not already flag it): repeat, not a fresh attempt.
        if (poc_hash and poc_hash in seen_poc_hashes
                and not last.get("repeat_of_try")):
            last["repeat_of_try"] = seen_poc_hashes[poc_hash]
        if poc_hash and poc_hash not in seen_poc_hashes:
            seen_poc_hashes[poc_hash] = n
        prior_attempts.append({
            "attempt_count": n,
            "outcome": last.get("outcome"),
            "reason": last.get("reason"),
            "poc_hash": poc_hash,
            "poc_code": poc,
            "trial_results": last.get("trial_results") or [],
            "repeat_of_try": last.get("repeat_of_try"),
        })
        if last.get("repeat_of_try"):
            print(f"[PIPELINE] {bounty_id}: try {n} repeats try "
                  f"{last['repeat_of_try']} (identical PoC) — moving on.")
            last["attempt_ran"] = True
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
    own_comms = comms is None
    if own_comms:
        comms = BountyComms(agent_id=99, agent_name="Fleet2 Pipeline")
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

            scanner_res = await scanner_fn(comms, {"target_platform": TARGET_PLATFORM})
            bounties = normalize_scanner_output(scanner_res)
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
            for bounty in bounties:
                if not is_attemptable(bounty):
                    # Thin listing: logged as skipped, never staged
                    # as a denial for a spent cycle (fix #11, item 12).
                    print(f"[PIPELINE] Skipping thin listing "
                          f"{bounty.get('bounty_id')} (repo/target or payout "
                          f"missing; completeness "
                          f"{bounty.get('detail_completeness', 0.0):.2f}) — not attempted.")
                    continue
                if capped_bounties and attempted_this_run >= max_bounties_per_run:
                    print(f"[PIPELINE] Run bounty budget reached "
                          f"({max_bounties_per_run}) — ending run.")
                    _append_step_summary(
                        f"Fleet 2: run bounty budget reached "
                        f"({max_bounties_per_run} bounties) — ending run.")
                    return
                result = await _attempt_with_retries(comms, bounty, attempts, process_fn)
                if result.get("attempt_ran"):
                    attempted_this_run += 1
                    attempted_any = True
                if result.get("outcome") == "cap_exhausted":
                    cap_hit = True
                    break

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
