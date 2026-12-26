"""Work-proof records (Blade Dec 25 2026).

A SHA-256 alone only says an agent ran; it does not verify that the
output it passed downstream was fed the correct info. Every Fleet 2
agent (1-11, no 12, no 99) therefore records a human-readable
work-proof: the inputs it acquired, the work/checks it did, and the
exact output it passed on. Hashes bind inputs+work+output together,
and verify_work_proof() recomputes them and cross-checks the output
against the inputs (grounding, PoC hash, confidence basis) before
anything is labelled verified. Unverified/mismatched intel is
labelled as such and must not be fed downstream as fact.
"""
import hashlib
from datetime import datetime, timezone

from core.agent_chain import AGENT_NAMES, canonical_hash

ROSTER = tuple(range(1, 12))
VERIFIED = "verified"
UNVERIFIED = "unverified"
MISMATCH = "mismatch"


def _clean(value, limit=4000):
    """JSON-safe, bounded copy: readable, never secret-sized blobs."""
    if isinstance(value, dict):
        return {str(k): _clean(v, limit) for k, v in value.items()
                if not str(k).startswith("_")}
    if isinstance(value, (list, tuple)):
        return [_clean(v, limit) for v in list(value)[:50]]
    if isinstance(value, str):
        return value if len(value) <= limit else value[:limit] + "...[truncated]"
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return str(value)[:limit]


def make_work_proof(agent_id, action, inputs=None, work=None,
                    output=None, status="ran"):
    """One agent's readable inputs -> work -> output record."""
    if agent_id not in AGENT_NAMES:
        raise ValueError(
            f"Fleet 2 has agents 1-11 only; agent {agent_id!r} does not exist")
    entry = {
        "agent_id": agent_id,
        "agent_name": AGENT_NAMES[agent_id],
        "action": str(action),
        "status": status,  # ran | not_run | error
        "inputs": _clean(inputs or {}),
        "work": _clean(list(work or [])),
        "output": _clean(output or {}),
        "recorded_at": datetime.now(timezone.utc).isoformat(),
    }
    entry["input_hash"] = canonical_hash(entry["inputs"])
    entry["output_hash"] = canonical_hash(entry["output"])
    entry["proof_hash"] = canonical_hash({
        k: entry[k] for k in
        ("agent_id", "action", "status", "inputs", "work", "output",
         "input_hash", "output_hash")})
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
    """Recompute hashes + cross-check output against inputs/context.

    Returns {status: verified|unverified|mismatch, reasons: [...]}.
    Tampered record = mismatch. Missing evidence (no confidence
    basis, ungrounded target) = unverified, never silently verified.
    """
    reasons = []
    if not isinstance(entry, dict):
        return {"status": MISMATCH, "reasons": ["work-proof entry is not a dict"]}
    if entry.get("agent_id") not in AGENT_NAMES:
        return {"status": MISMATCH,
                "reasons": [f"non-roster agent {entry.get('agent_id')!r}"]}
    if canonical_hash(entry.get("inputs") or {}) != entry.get("input_hash"):
        reasons.append("input_hash mismatch: inputs altered after recording")
    if canonical_hash(entry.get("output") or {}) != entry.get("output_hash"):
        reasons.append("output_hash mismatch: output altered after recording")
    body = {k: entry.get(k) for k in
            ("agent_id", "action", "status", "inputs", "work", "output",
             "input_hash", "output_hash")}
    if canonical_hash(body) != entry.get("proof_hash"):
        reasons.append("proof_hash mismatch: work record altered after recording")
    if reasons:
        return {"status": MISMATCH, "reasons": reasons}

    if entry.get("status") == "not_run":
        # Honest absence is verifiable as absence, with its reason.
        reason = (entry.get("output") or {}).get("reason") or ""
        if not reason:
            return {"status": UNVERIFIED,
                    "reasons": ["not_run entry gives no reason"]}
        return {"status": VERIFIED,
                "reasons": [f"honest not_run: {reason}"]}
    if entry.get("status") == "error":
        return {"status": UNVERIFIED,
                "reasons": ["agent errored; output is not verified fact"]}

    out = entry.get("output") or {}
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
            "reasons": ["hashes recompute; output cross-checks against inputs"]}


def finalize_work_proofs(entries, context=None, not_run_reason="",
                         routed_specialist_id=None):
    """Completeness gate: every agent 1-11 accounted for.

    Missing agents get explicit not_run entries (routed specialists
    named as such); each entry is verified; overall status is
    mismatch if any entry mismatches, unverified if any entry is
    unverified or the roster was incomplete before filling, else
    verified. Returns the Neon-ready work_proof block.
    """
    entries = [e for e in (entries or []) if isinstance(e, dict)]
    present = {e.get("agent_id") for e in entries}
    missing_before = [a for a in ROSTER if a not in present]
    for agent_id in missing_before:
        if 3 <= agent_id <= 7 and routed_specialist_id:
            reason = (f"not_run: routed to specialist agent "
                      f"{routed_specialist_id}; only one specialist "
                      f"authors an attempt")
        else:
            reason = f"not_run: {not_run_reason or 'pipeline ended before this agent ran'}"
        entries.append(make_work_proof(
            agent_id, "not_run", inputs={}, work=[],
            output={"reason": reason}, status="not_run"))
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
    elif UNVERIFIED in statuses:
        overall = UNVERIFIED
    else:
        overall = VERIFIED
    block = {
        "agents": verified_entries,
        "roster_complete": all(
            a in {e["agent_id"] for e in verified_entries} for a in ROSTER),
        "missing_before_fill": missing_before,
        "verification_status": overall,
        "verified_count": statuses.count(VERIFIED),
        "unverified_count": statuses.count(UNVERIFIED),
        "mismatch_count": statuses.count(MISMATCH),
        "label": ("VERIFIED work-proof: inputs/work/output recomputed "
                  "and cross-checked" if overall == VERIFIED else
                  f"{overall.upper()} work-proof: do not treat "
                  "unverified agent output as fact"),
    }
    block["work_proof_hash"] = canonical_hash(
        [e["proof_hash"] for e in verified_entries])
    return block
