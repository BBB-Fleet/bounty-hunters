"""Work-proof records (Blade Dec 25 2026, revised same night).

Blade: "no i dont want a run not run i want there work shown like
this" -- pointing at his bounties_onchain_data dataset: sources,
verification_method, programs[] with contracts[] and per-contract
onchain_verification (rpc, block, bytecode, balance, proxy slot).
A SHA-256 alone only says an agent ran; a run/not_run label says
even less. Every Fleet 2 agent (1-11, no 12, no 99) therefore
records its actual work in that style:

  sources             where the data came from (URLs/APIs/RPC)
  verification_method how each value was checked
  records             the raw fetched values/records themselves
                      (programs, contracts, addresses, blocks,
                      balances, excerpts, math inputs, trials...)
  checks              checks performed, each with its result
  outcome             what was passed downstream

There is no status filler and no fake entry: an agent that did no
work in a cycle gets no entry and is named in agents_without_work.
Non-routed specialists still show real work -- a deterministic
domain search over the fetched source inventory (terms searched,
files/functions matched) -- and agents whose pipeline phase never
reached still show their staging check over the actual outcome
data (scope addresses, artifact hash, trial counts, formatted
package), labelled as the staging check it is.

Hashes bind sources+method+records+checks+outcome, and
verify_work_proof() recomputes them and cross-checks the outcome
against the records/context (grounding, PoC hash, confidence
basis) before anything is labelled verified.
"""
import hashlib
import re
from datetime import datetime, timezone

from core.agent_chain import AGENT_NAMES, canonical_hash

ROSTER = tuple(range(1, 12))
VERIFIED = "verified"
UNVERIFIED = "unverified"
MISMATCH = "mismatch"

_BODY_KEYS = ("agent_id", "action", "sources", "verification_method",
              "records", "checks", "outcome",
              "records_hash", "outcome_hash")


def _clean(value, limit=4000):
    """JSON-safe, bounded copy: readable, never secret-sized blobs."""
    if isinstance(value, dict):
        return {str(k): _clean(v, limit) for k, v in value.items()
                if not str(k).startswith("_")}
    if isinstance(value, (list, tuple)):
        return [_clean(v, limit) for v in list(value)[:100]]
    if isinstance(value, str):
        return value if len(value) <= limit else value[:limit] + "...[truncated]"
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return str(value)[:limit]


def make_work_proof(agent_id, action, sources=None,
                    verification_method=None, records=None,
                    checks=None, outcome=None,
                    inputs=None, work=None, output=None, status=None):
    """One agent's shown work: sources/method/records/checks/outcome.

    Legacy inputs/work/output kwargs map onto records/checks/outcome
    so older call sites keep recording real data; `status` is
    accepted and dropped -- run/not_run filler is not work.
    """
    if agent_id not in AGENT_NAMES:
        raise ValueError(
            f"Fleet 2 has agents 1-11 only; agent {agent_id!r} does not exist")
    if records is None and inputs is not None:
        records = inputs
    if checks is None and work is not None:
        checks = [{"check": str(w), "result": "recorded"} for w in work]
    if outcome is None and output is not None:
        outcome = output
    entry = {
        "agent_id": agent_id,
        "agent_name": AGENT_NAMES[agent_id],
        "action": str(action),
        "sources": _clean(sources or {}),
        "verification_method": _clean(verification_method or {}),
        "records": _clean(records or {}),
        "checks": _clean(list(checks or [])),
        "outcome": _clean(outcome or {}),
        "recorded_at": datetime.now(timezone.utc).isoformat(),
    }
    entry["records_hash"] = canonical_hash(entry["records"])
    entry["outcome_hash"] = canonical_hash(entry["outcome"])
    entry["proof_hash"] = canonical_hash(
        {k: entry[k] for k in _BODY_KEYS})
    return entry


def _inventory_paths(context):
    paths, functions = set(), set()
    for item in (context or {}).get("source_inventory") or []:
        if isinstance(item, dict):
            if item.get("path"):
                paths.add(str(item["path"]))
            for fn in item.get("functions") or []:
                functions.add(str(fn).split("(")[0].strip())
        elif isinstance(item, str):
            paths.add(item)
    for path in (context or {}).get("excerpt_files") or []:
        paths.add(str(path))
    for fn in (context or {}).get("excerpt_functions") or []:
        functions.add(str(fn).split("(")[0].strip())
    return paths, functions


def verify_work_proof(entry, context=None):
    """Recompute hashes + cross-check outcome against records/context.

    Returns {status: verified|unverified|mismatch, reasons: [...]}.
    Tampered record = mismatch. No work shown (empty records/checks,
    no sources/method, bare confidence, ungrounded target) =
    unverified, never silently verified.
    """
    reasons = []
    if not isinstance(entry, dict):
        return {"status": MISMATCH, "reasons": ["work-proof entry is not a dict"]}
    if entry.get("agent_id") not in AGENT_NAMES:
        return {"status": MISMATCH,
                "reasons": [f"non-roster agent {entry.get('agent_id')!r}"]}
    if canonical_hash(entry.get("records") or {}) != entry.get("records_hash"):
        reasons.append("records_hash mismatch: records altered after recording")
    if canonical_hash(entry.get("outcome") or {}) != entry.get("outcome_hash"):
        reasons.append("outcome_hash mismatch: outcome altered after recording")
    body = {k: entry.get(k) for k in _BODY_KEYS}
    if canonical_hash(body) != entry.get("proof_hash"):
        reasons.append("proof_hash mismatch: work record altered after recording")
    if reasons:
        return {"status": MISMATCH, "reasons": reasons}

    # Work must actually be shown, in the dataset style.
    if not entry.get("sources"):
        reasons.append("no sources shown for the data used")
    if not entry.get("verification_method"):
        reasons.append("no verification_method shown")
    if not entry.get("records"):
        reasons.append("no records shown: fetched values/records missing")
    if not entry.get("checks"):
        reasons.append("no checks shown with results")

    out = entry.get("outcome") or {}
    ctx = context or {}
    # Confidence must arrive with its basis shown, never bare 0.0.
    if "confidence" in out and not out.get("confidence_basis"):
        reasons.append("confidence recorded without confidence_basis "
                       "(evidence/excerpts/why not shown)")
    # Grounding: claimed target must be in the fetched source.
    paths, functions = _inventory_paths(ctx)
    target_file = out.get("target_file") or ctx.get("target_file") or ""
    target_fn = out.get("target_function") or ctx.get("target_function") or ""
    if out.get("grounded") or out.get("hypothesis"):
        if target_file and paths and target_file not in paths:
            reasons.append(
                f"target_file {target_file!r} not in fetched source inventory")
        if target_fn and functions and target_fn not in functions:
            reasons.append(
                f"target_function {target_fn!r} not in fetched source inventory")
        if not target_file:
            reasons.append("hypothesis claimed with no target_file to ground it")
    # PoC hash must match the PoC actually passed on.
    poc_code = ctx.get("poc_code")
    poc_hash = out.get("poc_hash") or ctx.get("poc_hash")
    if poc_code and poc_hash:
        actual = hashlib.sha256(str(poc_code).encode("utf-8")).hexdigest()
        if actual != poc_hash:
            return {"status": MISMATCH,
                    "reasons": ["poc_hash does not match poc_code passed on"]}
    if reasons:
        return {"status": UNVERIFIED, "reasons": reasons}
    return {"status": VERIFIED,
            "reasons": ["hashes recompute; work shown and outcome "
                        "cross-checks against records"]}


# ─── Real work for agents whose phase is routed/staged ─────────────
# Specialist domains: deterministic search terms over the fetched
# source inventory. The matched files/functions ARE the work shown.
SPECIALIST_DOMAINS = {
    3: ("bridge", ["bridge", "crosschain", "cross-chain", "relay",
                   "message", "lock", "mint", "burn", "gateway",
                   "endpoint", "layerzero", "wormhole", "axelar"]),
    4: ("lender", ["lend", "borrow", "supply", "collateral",
                   "liquidat", "interest", "vault", "aave",
                   "compound", "morpho", "flashloan", "flash"]),
    5: ("gas_payer", ["4337", "paymaster", "bundler", "useroperation",
                      "entrypoint", "gas", "sponsor", "relayer",
                      "account", "validateuserop"]),
    6: ("solana_ghost", ["solana", "anchor", "program", "pda",
                         "lamport", "spl", "token-2022", "cpi",
                         "instruction", "account"]),
    7: ("minter", ["mint", "nft", "erc721", "erc1155", "tokenuri",
                   "collection", "supply", "burn", "metadata"]),
}


def specialist_domain_entry(agent_id, context, routed_specialist_id=None):
    """Non-routed specialist's real work: domain search of inventory."""
    domain, terms = SPECIALIST_DOMAINS[agent_id]
    paths, functions = _inventory_paths(context)
    matched_files = sorted(
        p for p in paths
        if any(t in p.lower() for t in terms))
    matched_functions = sorted(
        f for f in functions
        if any(t in f.lower() for t in terms))
    relevant = bool(matched_files or matched_functions)
    return make_work_proof(
        agent_id, f"{domain}_domain_inventory_check",
        sources={
            "source_inventory": (
                f"{len(paths)} fetched source file(s), "
                f"{len(functions)} inventoried function(s)"),
            "excerpt_files": sorted(
                str(p) for p in (context or {}).get("excerpt_files") or []),
        },
        verification_method={
            "domain_search": (
                "case-insensitive substring match of the specialist's "
                "domain terms against every fetched file path and "
                "inventoried function name; matches listed verbatim"),
        },
        records={
            "domain": domain,
            "terms_searched": terms,
            "inventory_file_count": len(paths),
            "inventory_function_count": len(functions),
            "matched_files": matched_files[:50],
            "matched_functions": matched_functions[:50],
            "matched_file_count": len(matched_files),
            "matched_function_count": len(matched_functions),
            "routed_author_agent_id": routed_specialist_id,
        },
        checks=[{
            "check": f"{domain} surface present in fetched source",
            "result": ("relevant: matched files/functions listed in records"
                       if relevant else
                       "no domain surface matched in fetched inventory"),
            "matched_files": len(matched_files),
            "matched_functions": len(matched_functions),
        }],
        outcome={
            "domain_relevant": relevant,
            "authored_attempt": False,
            "routed_author_agent_id": routed_specialist_id,
            "passed_downstream": (
                "domain relevance + matched inventory for Fleet 1; "
                "only the routed specialist authors the attempt"),
        })


def _staging_entry(agent_id, context):
    """Staging check over actual outcome data for agents whose
    pipeline phase never reached. Real values, labelled as staging.
    Returns None when there is no staging data to check."""
    staging = (context or {}).get("staging") or {}
    if not staging:
        return None
    poc_code = staging.get("poc_code") or ""
    poc_hash = staging.get("poc_hash") or (
        hashlib.sha256(poc_code.encode("utf-8")).hexdigest()
        if poc_code else "")
    trials = staging.get("trials") or []
    trials_passed = sum(1 for t in trials
                        if isinstance(t, dict) and t.get("passed") is True)
    if agent_id == 1:
        return make_work_proof(
            1, "scan_pick_staging_check",
            sources={"program_url": staging.get("program_url") or "",
                     "platform": staging.get("platform") or ""},
            verification_method={
                "scope": "in-scope addresses as published by the program"},
            records={
                "bounty_id": staging.get("bounty_id"),
                "program_name": staging.get("program_name"),
                "platform": staging.get("platform"),
                "program_max_payout_usd":
                    staging.get("program_max_payout_usd"),
                "in_scope_addresses":
                    staging.get("in_scope_addresses") or [],
                "repo_url": staging.get("repo_url") or "",
                "source_files_fetched":
                    staging.get("source_files_fetched"),
            },
            checks=[{
                "check": "program picked with published scope",
                "result": (f"{len(staging.get('in_scope_addresses') or [])} "
                           "in-scope address(es) recorded"),
            }],
            outcome={"bounty_id": staging.get("bounty_id"),
                     "fleet2_outcome": staging.get("fleet2_outcome")})
    if agent_id == 2:
        return make_work_proof(
            2, "accountant_staging_math_check",
            sources={"program_url": staging.get("program_url") or "",
                     "trial_logs": f"{len(trials)} recorded trial(s)"},
            verification_method={
                "payout": "program maximum is a ceiling, never a "
                          "finding estimate (fix #10)",
                "math": "EVM math re-derived from real trial logs only"},
            records={
                "program_max_payout_usd":
                    staging.get("program_max_payout_usd"),
                "estimated_payout": staging.get("estimated_payout"),
                "math_verified": staging.get("math_verified"),
                "math_reason": staging.get("math_reason") or "",
                "trial_count": len(trials),
                "trials_passed": trials_passed,
            },
            checks=[{
                "check": "finding payout not fabricated from program max",
                "result": ("estimated_payout="
                           f"{staging.get('estimated_payout')!r} "
                           "(unestimated unless quantified)"),
            }, {
                "check": "trial-log math verified",
                "result": str(staging.get("math_verified")),
                "reason": staging.get("math_reason") or "",
            }],
            outcome={"math_verified": staging.get("math_verified"),
                     "passed_downstream": "math/payout state for Boss + Fleet 1"})
    if agent_id == 8:
        flags = [pat for pat in
                 ("private_key", "mnemonic", "seed_phrase",
                  "requests.", "urllib", "socket.", "subprocess")
                 if pat in poc_code]
        return make_work_proof(
            8, "watchdog_staging_security_check",
            sources={"poc_artifact": "staged poc_code for this attempt"},
            verification_method={
                "artifact_scan": "substring scan for key material and "
                                 "network/process calls in the staged "
                                 "artifact text",
                "hash": "sha256 of staged poc_code"},
            records={
                "poc_hash": poc_hash,
                "poc_bytes": len(poc_code.encode("utf-8")),
                "trial_count": len(trials),
                "trials_passed": trials_passed,
                "sandbox_build_hash": staging.get("sandbox_build_hash"),
                "sandbox_destruction_hash":
                    staging.get("sandbox_destruction_hash"),
            },
            checks=[{
                "check": "no key material / network / process calls "
                         "in staged artifact",
                "result": ("clean" if not flags
                           else f"flagged patterns: {flags}"),
            }],
            outcome={"poc_hash": poc_hash,
                     "artifact_flags": flags,
                     "passed_downstream": "security state for Fleet 1"})
    if agent_id == 9:
        formatted = staging.get("formatted_submission") or ""
        return make_work_proof(
            9, "broadcaster_staging_format_check",
            sources={"formatted_submission":
                     "Fleet 2 outcome report staged for Fleet 1 (internal only)"},
            verification_method={
                "hash": "sha256 of formatted submission text",
                "sections": "header/target/outcome markers present"},
            records={
                "formatted_submission_hash": (
                    hashlib.sha256(formatted.encode("utf-8")).hexdigest()
                    if formatted else ""),
                "formatted_submission_bytes":
                    len(formatted.encode("utf-8")),
                "fleet2_outcome": staging.get("fleet2_outcome"),
                "outcome_reason": staging.get("outcome_reason") or "",
            },
            checks=[{
                "check": "formatted report present for Fleet 1",
                "result": (f"{len(formatted.encode('utf-8'))} bytes staged"
                           if formatted else "no formatted report staged"),
            }],
            outcome={"submission_ready": bool(formatted),
                     "passed_downstream": "internal only; never a platform"})
    if agent_id == 10:
        return make_work_proof(
            10, "boss_staging_consensus_check",
            sources={"trial_results": f"{len(trials)} recorded trial(s)",
                     "math": staging.get("math_reason") or ""},
            verification_method={
                "consensus": "PASS requires 3/3 passed trials + "
                             "verified math + verified consensus hash; "
                             "counts below are the actual records"},
            records={
                "trial_count": len(trials),
                "trials_passed": trials_passed,
                "math_verified": staging.get("math_verified"),
                "fleet2_outcome": staging.get("fleet2_outcome"),
                "outcome_reason": staging.get("outcome_reason") or "",
            },
            checks=[{
                "check": "consensus threshold met on recorded trials",
                "result": (f"{trials_passed}/{len(trials)} trials passed; "
                           + ("threshold met" if trials_passed >= 3
                              else "threshold NOT met, no PASS claimed")),
            }],
            outcome={"consensus_passed": trials_passed >= 3
                     and bool(staging.get("math_verified")),
                     "passed_downstream": "consensus state for Fleet 1"})
    if agent_id == 11:
        in_scope = [str(a).lower()
                    for a in staging.get("in_scope_addresses") or []]
        target_address = str(staging.get("target_address") or "")
        return make_work_proof(
            11, "closer_staging_scope_check",
            sources={"program_url": staging.get("program_url") or "",
                     "scope": "program-published in-scope addresses"},
            verification_method={
                "scope_membership": "target address (lowercased) "
                                    "checked against published "
                                    "in-scope address list"},
            records={
                "platform": staging.get("platform"),
                "program_url": staging.get("program_url") or "",
                "in_scope_addresses":
                    staging.get("in_scope_addresses") or [],
                "target_address": target_address,
                "target_in_scope": (
                    target_address.lower() in in_scope
                    if target_address else None),
                "fleet2_outcome": staging.get("fleet2_outcome"),
            },
            checks=[{
                "check": "target inside published program scope",
                "result": (str(target_address.lower() in in_scope)
                           if target_address else
                           "no target address claimed this attempt"),
            }, {
                "check": "submission destination",
                "result": "Neon for Fleet 1 only; never a platform",
            }],
            outcome={"submitted_to": "neon_fleet1_review",
                     "fleet2_outcome": staging.get("fleet2_outcome")})
    return None


def finalize_work_proofs(entries, context=None, not_run_reason="",
                         routed_specialist_id=None):
    """Assemble shown work for agents 1-11; no filler entries.

    Missing specialists get their real domain-inventory check;
    missing phase agents get their staging check over the actual
    outcome data. An agent with neither gets NO entry and is named
    in agents_without_work with the reason -- never a fake record.
    Overall status is mismatch if any entry mismatches, unverified
    if any entry is unverified or any agent shows no work, else
    verified. Returns the Neon-ready work_proof block.
    """
    entries = [e for e in (entries or []) if isinstance(e, dict)]
    present = {e.get("agent_id") for e in entries}
    agents_without_work = []
    for agent_id in ROSTER:
        if agent_id in present:
            continue
        entry = None
        if agent_id in SPECIALIST_DOMAINS:
            entry = specialist_domain_entry(
                agent_id, context, routed_specialist_id)
        else:
            entry = _staging_entry(agent_id, context)
        if entry is None:
            agents_without_work.append({
                "agent_id": agent_id,
                "agent_name": AGENT_NAMES[agent_id],
                "reason": (not_run_reason
                           or "no work data available this cycle"),
            })
        else:
            entries.append(entry)
    entries.sort(key=lambda e: (e.get("agent_id") or 99,
                                e.get("recorded_at") or ""))
    verified_entries = []
    for entry in entries:
        result = verify_work_proof(entry, context)
        verified_entries.append({**entry,
                                 "verification_status": result["status"],
                                 "verification_reasons": result["reasons"]})
    statuses = [e["verification_status"] for e in verified_entries]
    if MISMATCH in statuses:
        overall = MISMATCH
    elif UNVERIFIED in statuses or agents_without_work:
        overall = UNVERIFIED
    else:
        overall = VERIFIED
    block = {
        "agents": verified_entries,
        "roster_complete": not agents_without_work,
        "agents_without_work": agents_without_work,
        "verification_status": overall,
        "verified_count": statuses.count(VERIFIED),
        "unverified_count": statuses.count(UNVERIFIED),
        "mismatch_count": statuses.count(MISMATCH),
        "label": ("VERIFIED work-proof: shown work recomputed "
                  "and cross-checked" if overall == VERIFIED else
                  f"{overall.upper()} work-proof: do not treat "
                  "unverified agent output as fact"),
    }
    block["work_proof_hash"] = canonical_hash(
        [e["proof_hash"] for e in verified_entries])
    return block
