"""Fix32 (Blade Dec 26 2026): Fleet 2 role design, exactly.

- Fix34 (Blade Dec 27): Accountant (2) IS the 7th specialist
  and gets the Scanner dataset; money/math is his lane and he
  participates in all other specialists' decisions. He does not
  hand out / assign bounties to others.
- Specialists (agents 2-8) get the WHOLE Scanner dataset.
  Specialists verify it, pick from it, work it to find bugs, and
  RUN the vulnerability/PoC they picked (simulation trials +
  Foundry verify, credited to the picking specialist 3-7;
  8 Watchdog receives the dataset for security only).
- Watchdog (8) is security: no data leak when running the PoC,
  no public-info leak from the specialist.
- Broadcaster (9) helps verify sources / find more sources.
- Accountant (2) + Boss (10) + Watchdog (8) check the math,
  verify the work, and make sure it is sealed.
- Closer (11) + Watchdog (8) verify completion of the
  submittable bounty info and make sure it all gets to the Neon
  console for Fleet 1. Nothing is submitted externally; Blade
  submits by hand.

Deterministic, no network, no LLM: every function returns the
actual records/checks it used so the runner can record shown
work (sources/records/checks/outcome), never a label alone.
Eligibility stays repo OR verified source (Fix31).
"""
import hashlib
import re

from core.agent_chain import AGENT_NAMES, canonical_hash
from core.doability import (
    SPECIALIST_CAPABILITIES, match_specialist, verified_source_scope)
from core.scanner_dataset import has_code_repo, has_public_repo

DATASET_RECIPIENT_IDS = (2, 3, 4, 5, 6, 7, 8)  # 7 specialists incl. Accountant+Watchdog
AUTHOR_SPECIALIST_IDS = (3, 4, 5, 6, 7)
ACCOUNTANT_ID = 2
WATCHDOG_ID = 8
BROADCASTER_ID = 9
BOSS_ID = 10
CLOSER_ID = 11
SEALING_TRIO_IDS = (2, 10, 8)  # Accountant, Boss, Watchdog

ROLE_DESIGN = {
    "dataset_recipients": list(DATASET_RECIPIENT_IDS),
    "accountant_gets_dataset": True,
    "specialists_verify_pick_work_dataset": True,
    "specialists_run_picked_vulnerability_and_poc": True,
    "poc_execution_credit": "picking_specialist",
    "foundry_execution_credit": "picking_specialist",
    "watchdog_executes_trials": False,
    "watchdog": "security: no data leak running PoC, no public-info "
                "leak from specialist",
    "broadcaster": "verify sources / find more sources",
    "accountant_boss_watchdog": "check math, verify work, sealed",
    "closer_watchdog": "verify submittable-info completion; all of "
                       "it to Neon console for Fleet 1",
    "external_submission": False,
}


def _sha(text):
    return hashlib.sha256(str(text or "").encode("utf-8")).hexdigest()


def dataset_hash(dataset):
    return canonical_hash(dataset or {})


def whole_dataset(bounties, dataset=None):
    """The WHOLE Scanner dataset handed to specialists.

    Uses Scanner's bounties_onchain_data when present; otherwise
    builds the same-shape program list from the bounty records so
    specialists still receive every program, not a pick.
    """
    if isinstance(dataset, dict) and dataset.get("programs"):
        return dataset
    programs = []
    for b in bounties or []:
        if not isinstance(b, dict):
            continue
        rec = b.get("scope_onchain") or {}
        programs.append({
            "bounty_id": b.get("bounty_id"),
            "program_name": b.get("bounty_title") or rec.get("program_name"),
            "platform": b.get("bounty_platform") or b.get("platform"),
            "program_url": b.get("platform_url") or b.get("program_url"),
            "scope_url": b.get("scope_url") or rec.get("scope_url"),
            "repo_url": b.get("repo_url") or None,
            "repo_candidates": rec.get("repo_candidates") or [],
            "max_bounty_usd": b.get("program_max_payout_usd"),
            "attemptable": b.get("attemptable"),
            "attemptable_reason": b.get("attemptable_reason") or "",
            "contracts": rec.get("contracts")
            or b.get("structured_scope") or [],
        })
    return {
        "dataset": "Fleet 2 Scanner dataset (whole pool)",
        "programs": programs,
        "summary": {"program_count": len(programs),
                    "contract_count": sum(
                        len(p["contracts"] or []) for p in programs)},
    }


def handoff_dataset_to_specialists(bounties, dataset=None):
    """Scanner -> 7 specialists (2-8) incl. Accountant."""
    whole = whole_dataset(bounties, dataset)
    dhash = dataset_hash(whole)
    handoff = {
        "dataset": whole,
        "dataset_hash": dhash,
        "program_count": len(whole.get("programs") or []),
        "contract_count": (whole.get("summary") or {}).get(
            "contract_count"),
        "recipient_agent_ids": list(DATASET_RECIPIENT_IDS),
        "recipients": [AGENT_NAMES[i] for i in DATASET_RECIPIENT_IDS],
        "accountant_recipient": True,
        "accountant_agent_id": ACCOUNTANT_ID,
        "passed_downstream": (
            "whole Scanner dataset to specialists 2-8 to verify, "
            "pick, and work; Accountant is the 7th specialist and gets the dataset"),
    }
    for b in bounties or []:
        if isinstance(b, dict):
            b["specialist_dataset_hash"] = dhash
            b["specialist_dataset_recipients"] = list(
                DATASET_RECIPIENT_IDS)
            b["accountant_gets_dataset"] = True
            # Legacy assignment is retired: specialists pick.
            b.pop("accountant_assignment", None)
    return handoff


def _source_urls(bounty):
    rec = bounty.get("scope_onchain") or {}
    urls = []
    for value in (
            bounty.get("platform_url"), bounty.get("program_url"),
            bounty.get("scope_url"), bounty.get("repo_url"),
            bounty.get("github_org_url")):
        if value and str(value) not in urls:
            urls.append(str(value))
    for value in rec.get("repo_candidates") or []:
        if value and str(value) not in urls:
            urls.append(str(value))
    for entry in (rec.get("contracts")
                  or bounty.get("structured_scope") or []):
        if not isinstance(entry, dict):
            continue
        for key in ("explorer_url", "scope_source_url"):
            if entry.get(key) and str(entry[key]) not in urls:
                urls.append(str(entry[key]))
    return urls


def broadcaster_verify_sources(bounties, dataset=None):
    """Broadcaster (9): verify sources / find more sources.

    Deterministic over the records Scanner actually fetched:
    every source URL present, repo vs verified-source basis,
    additional source candidates already in scope/on-chain data
    (repo candidates, explorer/scope links, verified-source
    providers). Missing sources are named, never invented.
    """
    whole = whole_dataset(bounties, dataset)
    per_bounty = []
    for b in bounties or []:
        if not isinstance(b, dict):
            continue
        urls = _source_urls(b)
        vsrc = verified_source_scope(b)
        providers = sorted({
            str((e.get("source_verification") or {}).get("provider")
                or (e.get("source_verification") or {}).get("source")
                or "")
            for e in vsrc} - {""})
        additional = [u for u in urls
                      if u not in (b.get("platform_url"),
                                   b.get("program_url"))]
        check = {
            "bounty_id": b.get("bounty_id"),
            "program_name": b.get("bounty_title"),
            "platform": b.get("bounty_platform") or b.get("platform"),
            "source_urls": urls,
            "source_url_count": len(urls),
            "has_public_repo": has_public_repo(b),
            "has_code_repo": has_code_repo(b),
            "repo_url": b.get("repo_url") or "",
            "verified_source_contracts": len(vsrc),
            "verified_source_providers": providers,
            "additional_sources_found": additional,
            "missing_sources": (
                [] if (has_public_repo(b) or vsrc)
                else ["no repo URL and no verified source in "
                      "Scanner records"]),
            "eligible_repo_or_verified_source": bool(
                has_public_repo(b) or vsrc),
            "checked_by_agent_id": BROADCASTER_ID,
            "checked_by": AGENT_NAMES[BROADCASTER_ID],
        }
        b["broadcaster_source_check"] = check
        per_bounty.append(check)
    return {
        "agent_id": BROADCASTER_ID,
        "agent_name": AGENT_NAMES[BROADCASTER_ID],
        "action": "verify_sources_find_more",
        "dataset_hash": dataset_hash(whole),
        "program_count": len(per_bounty),
        "eligible_count": sum(
            1 for c in per_bounty
            if c["eligible_repo_or_verified_source"]),
        "additional_source_count": sum(
            len(c["additional_sources_found"]) for c in per_bounty),
        "records": per_bounty,
        "outcome": {
            "passed_downstream": (
                "verified source list + additional sources to "
                "specialists 2-8 with the whole dataset"),
        },
    }


def _domain_hits(agent_id, bounty):
    cap = SPECIALIST_CAPABILITIES.get(agent_id) or {}
    text = " ".join(str(bounty.get(k) or "") for k in (
        "bounty_title", "vulnerability_type", "bounty_platform",
        "platform")).lower()
    scope = bounty.get("scope") or []
    if isinstance(scope, str):
        scope = [scope]
    text += " " + " ".join(str(s) for s in scope).lower()
    return [k for k in cap.get("keywords") or () if k in text]


def specialist_verify_and_pick(bounties, dataset=None):
    """Specialists 2-8 verify the WHOLE dataset and pick.

    Every specialist checks every program: eligibility is repo
    OR verified source; author pick follows the capability match
    when eligible, else the strongest domain-hit specialist.
    Watchdog (8) verifies the whole set for security and picks
    nothing to author. Accountant (2) verifies the whole set
    for money/math and participates in every pick decision. Accountant verifies/picks with the other specialists; money/math is his lane.
    """
    whole = whole_dataset(bounties, dataset)
    dhash = dataset_hash(whole)
    per_specialist = {i: {"agent_id": i, "agent_name": AGENT_NAMES[i],
                          "verified_program_ids": [],
                          "eligible_program_ids": [],
                          "picked_bounty_ids": []}
                      for i in DATASET_RECIPIENT_IDS}
    picks = []
    for b in bounties or []:
        if not isinstance(b, dict):
            continue
        eligible = bool(has_public_repo(b)
                        or verified_source_scope(b))
        match = b.get("specialist_match") or match_specialist(b)
        b["specialist_match"] = match
        verifications = []
        for agent_id in DATASET_RECIPIENT_IDS:
            hits = (_domain_hits(agent_id, b)
                    if agent_id in AUTHOR_SPECIALIST_IDS
                    or agent_id == ACCOUNTANT_ID else [])
            verifications.append({
                "agent_id": agent_id,
                "agent_name": AGENT_NAMES[agent_id],
                "dataset_hash": dhash,
                "program_count_verified": len(
                    whole.get("programs") or []),
                "eligible_repo_or_verified_source": eligible,
                "domain_hits": hits,
                "capability_match": match.get("agent_id") == agent_id,
            })
            per_specialist[agent_id]["verified_program_ids"].append(
                b.get("bounty_id"))
            if eligible:
                per_specialist[agent_id][
                    "eligible_program_ids"].append(b.get("bounty_id"))
        author_id = None
        reason = ""
        # Fix36 (Blade Dec 28): a correction return goes back to
        # the specialist who submitted it to Neon first — the
        # pick must not reassign their return to someone else.
        _owner = b.get("_correction_owner_agent_id")
        _routed = b.get("assigned_agent_id")
        if b.get("_correction_review_ids") and \
                _routed in AUTHOR_SPECIALIST_IDS:
            author_id = _routed
            reason = (f"correction return routed to submitting "
                      f"specialist (owner agent {_owner}, "
                      f"{b.get('_correction_routing') or 'owner'})")
            eligible = True
        elif eligible and match.get("agent_id") in AUTHOR_SPECIALIST_IDS:
            author_id = match["agent_id"]
            reason = match.get("reason") or "capability match"
        elif eligible:
            scored = [(len(v["domain_hits"]), v["agent_id"])
                      for v in verifications
                      if v["agent_id"] in AUTHOR_SPECIALIST_IDS
                      and v["domain_hits"]]
            if scored:
                author_id = max(scored)[1]
                reason = "strongest specialist domain hits in dataset"
        pick = {
            "bounty_id": b.get("bounty_id"),
            "dataset_hash": dhash,
            "dataset_program_count": len(whole.get("programs") or []),
            "recipient_agent_ids": list(DATASET_RECIPIENT_IDS),
            "accountant_recipient": True,
            "eligible_repo_or_verified_source": eligible,
            "has_public_repo": has_public_repo(b),
            "has_code_repo": has_code_repo(b),
            "verified_source_contracts": len(
                verified_source_scope(b)),
            "specialist_verifications": verifications,
            "picked_by_agent_id": author_id,
            "picked_by": (AGENT_NAMES.get(author_id)
                          if author_id else None),
            "author_agent_id": author_id,
            "author_specialist": (
                (SPECIALIST_CAPABILITIES.get(author_id) or {}).get(
                    "name") if author_id else None),
            "security_validation_agent_id": WATCHDOG_ID,
            "reason": reason or (
                "no specialist pick: not eligible (no repo and no "
                "verified source)" if not eligible else
                "no specialist pick: no capability/domain match"),
        }
        b["specialist_pick"] = pick
        if author_id:
            b["assigned_agent_id"] = author_id
            b["assigned_specialist"] = pick["author_specialist"]
            per_specialist[author_id]["picked_bounty_ids"].append(
                b.get("bounty_id"))
        picks.append(pick)
    return {
        "dataset": whole,
        "dataset_hash": dhash,
        "recipient_agent_ids": list(DATASET_RECIPIENT_IDS),
        "accountant_recipient": True,
        "per_specialist": [per_specialist[i]
                           for i in DATASET_RECIPIENT_IDS],
        "picks": picks,
        "picked_count": sum(1 for p in picks if p["author_agent_id"]),
        "outcome": {
            "passed_downstream": (
                "specialists verified whole dataset and picked "
                "their own work; Accountant participates in all specialist decisions (money/math)"),
        },
    }


# ─── Watchdog leak security ─────────────────────────────────────
_LEAK_PATTERNS = (
    ("private_key_context",
     re.compile(r"(?i)(private[_ ]?key|secret[_ ]?key)\s*[:=]\s*"
                r"['\"]?(0x)?[0-9a-f]{64}")),
    ("mnemonic_or_seed",
     re.compile(r"(?i)(mnemonic|seed[_ ]?phrase)\s*[:=]")),
    ("env_secret_assignment",
     re.compile(r"(?i)\b(api[_ ]?key|access[_ ]?token|auth[_ ]?token|"
                r"password|client[_ ]?secret)\s*[:=]\s*['\"][^'\"]{8,}")),
    ("bearer_token", re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{16,}")),
    ("connection_string",
     re.compile(r"(?i)(postgres(?:ql)?|mysql|mongodb(?:\+srv)?)://"
                r"[^\s'\"]+:[^\s'\"]+@")),
    ("env_read", re.compile(
        r"(os\.environ|os\.getenv|process\.env|dotenv|load_dotenv)")),
    ("network_exfil",
     re.compile(r"(?i)(requests\.(post|put|patch)|urllib\.request|"
                r"socket\.|curl\s+https?://|wget\s+https?://|"
                r"webhook|discord\.com/api|api\.telegram\.org)")),
    ("public_disclosure",
     re.compile(r"(?i)(post\w*|publish\w*|tweet\w*|disclos\w*).{0,60}"
                r"(public|twitter|discord|telegram|github issue)")),
    ("platform_submission",
     re.compile(r"(?i)(submit\w*|upload\w*).{0,60}"
                r"(immunefi|cantina|sherlock|hackenproof|platform)")),
)


def watchdog_leak_check(fields):
    """Watchdog (8): no data leak running PoC / from specialist.

    Scans named text fields (poc, draft, formatted, specialist
    output). Findings name the pattern + field + hash only --
    the leaked value itself is never copied into the record.
    """
    findings = []
    checked = []
    for name, value in (fields or {}).items():
        text = value if isinstance(value, str) else str(value or "")
        checked.append({"field": str(name),
                        "bytes": len(text.encode("utf-8")),
                        "sha256": _sha(text)})
        for label, pattern in _LEAK_PATTERNS:
            if pattern.search(text):
                findings.append({
                    "field": str(name), "pattern": label,
                    "field_sha256": _sha(text),
                    "value_redacted": True})
    return {
        "agent_id": WATCHDOG_ID,
        "agent_name": AGENT_NAMES[WATCHDOG_ID],
        "action": "leak_security_check",
        "clean": not findings,
        "leak_free": not findings,
        "findings": findings,
        "checked_fields": checked,
        "outcome": {
            "passed_downstream": (
                "leak-clean specialist output" if not findings else
                "BLOCKED: leak patterns found; not passed as "
                "submittable, values redacted"),
        },
    }


def trio_check_math_work_seal(*, math_verified=None, math_reason="",
                              work_proof=None, seal=None,
                              chain_entries=None, leak_check=None,
                              boss=None):
    """Accountant + Boss + Watchdog: math, work, sealed.

    Each of the three records its own check over the same
    subject; sealed means a seal hash is present AND the hash
    chain recomputes. No canned strings: values are the actual
    math/work/seal state supplied.
    """
    from core.agent_chain import verify_chain
    work_proof = work_proof or {}
    seal = seal or {}
    chain_state = verify_chain(chain_entries or [])
    sealed = bool(seal.get("sha256_hash")) and bool(
        chain_state.get("verified"))
    subject = {
        "math_verified": math_verified,
        "work_proof_hash": work_proof.get("work_proof_hash"),
        "verification_status": work_proof.get("verification_status"),
        "seal_hash": seal.get("sha256_hash"),
        "chain_head": chain_state.get("head_hash"),
    }
    checks = {
        ACCOUNTANT_ID: {
            "check": "math checked; program max is ceiling, never "
                     "a finding estimate",
            "result": str(math_verified), "reason": math_reason or ""},
        BOSS_ID: {
            "check": "work verified; consensus over recorded trials",
            "result": str(work_proof.get("verification_status")),
            "boss_verdict": (boss or {}).get("verdict"),
            "trials_passed": (boss or {}).get("trials_passed")},
        WATCHDOG_ID: {
            "check": "sealed + leak-free",
            "result": str(sealed),
            "seal_hash": seal.get("sha256_hash"),
            "chain_verified": chain_state.get("verified"),
            "leak_clean": (leak_check or {}).get("clean")},
    }
    records = []
    for agent_id in SEALING_TRIO_IDS:
        records.append({
            "agent_id": agent_id, "agent_name": AGENT_NAMES[agent_id],
            "subject_hash": canonical_hash(subject),
            **checks[agent_id]})
    return {
        "trio_agent_ids": list(SEALING_TRIO_IDS),
        "math_verified": math_verified,
        "math_reason": math_reason or "",
        "work_proof_hash": work_proof.get("work_proof_hash"),
        "verification_status": work_proof.get("verification_status"),
        "sealed": sealed,
        "seal_hash": seal.get("sha256_hash"),
        "chain_verified": chain_state.get("verified"),
        "records": records,
        "outcome": {
            "passed_downstream": (
                "math/work/seal state to Closer + Watchdog "
                "completion check for Neon/Fleet 1")},
    }


def closer_watchdog_completion(*, bounty=None, target=None,
                               analysis=None, poc_code="",
                               formatted_submission="",
                               trial_results=None, severity="",
                               work_proof=None, seal=None,
                               leak_check=None, guideline_check=None):
    """Closer (11) + Watchdog (8): submittable info complete?

    Complete means every piece Fleet 1 needs is present, leak
    check clean, work-proof present, destination Neon console
    for Fleet 1 -- never a platform submission.
    """
    bounty = bounty or {}
    target = target or {}
    analysis = analysis or {}
    work_proof = work_proof or {}
    checklist = {
        "bounty_id": bool(bounty.get("bounty_id")),
        "program_url": bool(bounty.get("platform_url")
                            or bounty.get("program_url")),
        "repo_or_verified_source": bool(
            bounty.get("repo_url") or target.get("repo_url")
            or verified_source_scope(bounty)
            or verified_source_scope(target)),
        "hypothesis": bool(analysis.get("hypothesis")),
        "target_file": bool(analysis.get("target_file")),
        "target_function": bool(analysis.get("target_function")),
        "poc_code": bool(str(poc_code or "").strip()),
        "trial_results": bool(trial_results),
        "severity": bool(severity and severity != "UNKNOWN"),
        "formatted_submission": bool(
            str(formatted_submission or "").strip()),
        "work_proof": bool(work_proof.get("work_proof_hash")),
        "confidence_basis": bool(analysis.get("confidence_basis")),
        "leak_clean": bool((leak_check or {}).get("clean")),
        "guideline_check": bool(
            (guideline_check or {}).get("guideline_check") == "PASSED"),
        "destination_neon_fleet1": True,
        "external_submission": False,
    }
    missing = [k for k, v in checklist.items()
               if k != "external_submission" and not v]
    return {
        "agent_ids": [CLOSER_ID, WATCHDOG_ID],
        "agents": [AGENT_NAMES[CLOSER_ID], AGENT_NAMES[WATCHDOG_ID]],
        "action": "verify_submittable_completion_to_neon",
        "complete": not missing,
        "missing": missing,
        "checklist": checklist,
        "seal_hash": (seal or {}).get("sha256_hash"),
        "destination": "neon_console_fleet1",
        "external_submission": False,
        "outcome": {
            "passed_downstream": (
                "complete submittable info to Neon console for "
                "Fleet 1" if not missing else
                "incomplete pieces named; staged to Neon for "
                "Fleet 1 as non-PASS, never to a platform")},
    }


async def specialist_verify_foundry(agent_id, analysis, target, bounty,
                                    verify_fn):
    """Picking specialist runs Foundry verify on its own pick,
    after the Watchdog leak/security gate. Execution credit and
    the trial record belong to the specialist, never the runner
    or Watchdog (Blade Dec 26)."""
    result = await verify_fn(analysis, target, bounty)
    result = dict(result or {})
    result["executor_agent_id"] = agent_id
    result["executor_agent_name"] = AGENT_NAMES.get(agent_id, "")
    result["execution_credit"] = "picking_specialist"
    result["watchdog_role"] = "leak/security gate only"
    return result


async def specialist_execute_poc(agent_id, payload, gate=None):
    """Picking specialist (3-7) executes its own PoC simulation
    trials in the sandbox, AFTER the Watchdog security gate
    (scope + draft + leak) passes. Watchdog executes nothing.
    Result keeps the downstream trial/sandbox keys; every trial
    record is stamped with the specialist executor id."""
    payload = payload if isinstance(payload, dict) else {}
    gate = gate if isinstance(gate, dict) else {}
    poc = payload.get("poc")
    if poc is None:
        poc = payload.get("poc_code") or ""
    base = {
        "agent_id": agent_id,
        "agent_name": AGENT_NAMES.get(agent_id, ""),
        "executor_agent_id": agent_id,
        "executor_agent_name": AGENT_NAMES.get(agent_id, ""),
        "execution_credit": "picking_specialist",
        "action": "specialist_execute_poc_trials",
        "watchdog_gate": {
            "agent_id": WATCHDOG_ID,
            "gate_passed": bool(gate.get("gate_passed")),
            "scope_verified": gate.get("scope_verified"),
            "scope_basis": gate.get("scope_basis"),
            "leak_clean": (gate.get("leak_check") or {}).get("clean"),
            "trials_executed_by_watchdog": 0,
        },
        "scope_verified": gate.get("scope_verified"),
        "scope_basis": gate.get("scope_basis"),
        "scope_note": gate.get("scope_note") or "",
        "scope_evidence": gate.get("scope_evidence") or {},
        "asset_security": gate.get("asset_security") or {},
        "triple_run_results": [], "trials_passed": 0,
        "executed_trials": 0,
        "sandbox_build_hash": None,
        "sandbox_destruction_hash": None,
        "sandbox_id": "", "sandbox_created": False,
        "sandbox_destroyed": False,
        "network": "none", "network_allowed_hosts": [],
        "error": None,
    }
    if agent_id not in AUTHOR_SPECIALIST_IDS:
        base["error"] = (f"PoC execution refused: executor "
                         f"{agent_id!r} is not a picking specialist "
                         f"(3-7); Watchdog/runner do not execute")
        return base
    if not gate.get("gate_passed"):
        base["error"] = (gate.get("error")
                         or "Watchdog security gate did not pass; "
                            "specialist did not execute")
        return base
    from agents.b2_8_watchdog import (
        destroy_isolated_sandbox, initialize_isolated_sandbox,
        verify_poc_execution)
    bounty = payload.get("bounty") if isinstance(
        payload.get("bounty"), dict) else {}
    repo_url = (bounty.get("repo_url")
                or (payload.get("telemetry") or {}).get("repo_url")
                or (gate.get("scope_evidence") or {}).get("repo_url")
                or "")
    foundry_primary = (
        payload.get("execution_mode") == "foundry_primary"
        or payload.get("python_sim_optional") is True)
    base["execution_mode"] = ("foundry_primary" if foundry_primary
                              else "python_simulation")
    base["python_sim_optional"] = bool(foundry_primary)
    base["poc_sha256"] = _sha(poc) if isinstance(poc, str) and poc else None
    sandbox_path = ""
    destroyed = False
    try:
        sandbox_path, build_hash = initialize_isolated_sandbox(repo_url)
        base["sandbox_created"] = True
        base["sandbox_build_hash"] = build_hash
        base["sandbox_build_record_hash"] = build_hash
        base["sandbox_id"] = sandbox_path.rstrip("/").rsplit("/", 1)[-1]
        base["sandbox_path_used"] = sandbox_path
        if foundry_primary:
            # Proof already ran as the specialist's Foundry test;
            # specialist runs sandbox lifecycle, zero Python trials
            # fabricated.
            base["note"] = ("Python simulation optional: Foundry is "
                            "the primary EVM gate and was run by the "
                            "picking specialist; no Python trials "
                            "executed")
            base["execution_results"] = {
                "exit_code": 0, "stdout": "", "stderr": "",
                "execution_time_ms": 0, "passed": False,
                "agreed": False, "triple_run_results": [],
                "trials_passed": 0, "executed_trials": 0,
                "execution_mode": "foundry_primary",
                "python_sim_optional": True,
                "executor_agent_id": agent_id,
            }
        else:
            exec_results = verify_poc_execution(sandbox_path, poc)
            trials = []
            for t in exec_results.get("triple_run_results") or []:
                t = dict(t)
                t["executor_agent_id"] = agent_id
                t["executor_agent_name"] = AGENT_NAMES.get(agent_id, "")
                trials.append(t)
            exec_results["triple_run_results"] = trials
            exec_results["executor_agent_id"] = agent_id
            base["execution_results"] = exec_results
            base["triple_run_results"] = trials
            base["trials_passed"] = exec_results.get("trials_passed", 0)
            base["executed_trials"] = exec_results.get(
                "executed_trials", 0)
            if exec_results.get("error"):
                base["error"] = exec_results["error"]
    except Exception as exc:  # structured failure, never no-record
        base["error"] = f"Specialist sandbox failure: {exc}"
    finally:
        if base["sandbox_created"]:
            destroyed, destroy_hash = destroy_isolated_sandbox(
                sandbox_path)
            base["sandbox_destroyed"] = destroyed
            base["sandbox_destruction_hash"] = destroy_hash or None
            base["sandbox_destruction_record_hash"] = destroy_hash or None
            if not destroyed and not base["error"]:
                base["error"] = "Sandbox destruction failure"
    return base
