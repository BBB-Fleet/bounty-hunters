"""
BBB Fleet 2: Bounty Hunters — Agent 12: Evidence (Forensics Collector)
======================================================================
Phase 7 agent. Responsible for the unbroken cryptographic chain of custody.
Signs the evidence payload with the fleet's persistent Ed25519 key.

Fix #6: the signing key is NO LONGER generated fresh per run — a
fresh-random key makes every past signature unverifiable, which is the
opposite of a chain of custody. The key is derived from the
EVIDENCE_SIGNING_KEY secret (hex-encoded 32-byte seed, set as a GitHub
repository secret). The Evidence step FAILS CLOSED when the secret is
absent or the `cryptography` library is missing: a fake HMAC "fallback
signature" is not evidence and is never minted.
"""

import asyncio
import json
import hashlib
import os
import uuid
from datetime import datetime, timezone

from core.bounty_shared_config import EVIDENCE_SIGNING_KEY

AGENT_ID = 12
AGENT_NAME = "B2 Evidence"


def _load_signing_key():
    """
    Load the fleet's persistent Ed25519 private key from the
    EVIDENCE_SIGNING_KEY secret. Raises (fail closed) when the secret
    is absent/invalid or the cryptography library is unavailable.
    """
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519
    except ImportError as e:
        raise RuntimeError(
            "cryptography library is required for Evidence signing "
            "(add it to requirements.txt); refusing to mint a fake signature."
        ) from e
    # Fix20: read env at call time (config snapshot at import went
    # stale in long-lived runners / tests).
    signing_key = os.environ.get("EVIDENCE_SIGNING_KEY") or EVIDENCE_SIGNING_KEY
    if not signing_key:
        raise RuntimeError(
            "EVIDENCE_SIGNING_KEY secret is not configured. The Evidence "
            "agent will not generate a throwaway key: signatures must be "
            "verifiable against one persistent fleet key. Set the secret "
            "and re-run."
        )
    try:
        seed = bytes.fromhex(signing_key.strip())
    except ValueError as e:
        raise RuntimeError("EVIDENCE_SIGNING_KEY is not valid hex.") from e
    if len(seed) != 32:
        raise RuntimeError(
            f"EVIDENCE_SIGNING_KEY must be 32 bytes (64 hex chars); got {len(seed)} bytes."
        )
    return ed25519.Ed25519PrivateKey.from_private_bytes(seed)


def _canonical_hash(record: dict) -> str:
    """Fix20: canonical-JSON hash. The old colon-joined preimage was
    ambiguous (field boundaries could shift without changing the
    hash input). Sorted keys + explicit fields = one record, one hash."""
    return hashlib.sha256(json.dumps(
        record, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, default=str).encode("utf-8")).hexdigest()


def _sign_hash(sha256_hash: str):
    from cryptography.hazmat.primitives import serialization
    private_key = _load_signing_key()
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw).hex()
    # Fix20 pinned key: when EVIDENCE_PUBLIC_KEY is configured, the
    # signer MUST be that key — a self-asserted signer proves nothing.
    pinned = (os.environ.get("EVIDENCE_PUBLIC_KEY") or "").strip().lower()
    if pinned and pinned != public_bytes:
        raise RuntimeError(
            "Evidence signer does not match pinned EVIDENCE_PUBLIC_KEY; "
            "refusing to seal with an unpinned key.")
    return private_key.sign(sha256_hash.encode("utf-8")).hex(), public_bytes


def verify_evidence_bundle(bundle: dict, record: dict = None) -> dict:
    """Fix20: verification exists now. Recompute the canonical hash
    over the sealed record and verify the Ed25519 signature against
    the pinned key when configured, else the bundle's signer key
    (reported as unpinned so nobody over-trusts it)."""
    bundle = bundle or {}
    sealed = record if record is not None else bundle.get("sealed_record")
    if not isinstance(sealed, dict) or not sealed:
        return {"verified": False, "reason": "no sealed record to verify"}
    recomputed = _canonical_hash(sealed)
    if recomputed != bundle.get("sha256_hash"):
        return {"verified": False, "reason": "hash mismatch: record was altered after sealing"}
    pinned = (os.environ.get("EVIDENCE_PUBLIC_KEY") or "").strip().lower()
    pub_hex = pinned or str(bundle.get("signer_public_key") or "")
    if pinned and pinned != str(bundle.get("signer_public_key") or "").lower():
        return {"verified": False, "reason": "signer is not the pinned fleet key"}
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519
        from cryptography.exceptions import InvalidSignature
        ed25519.Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(pub_hex)).verify(
            bytes.fromhex(str(bundle.get("cryptographic_signature") or "")),
            recomputed.encode("utf-8"))
    except Exception as e:
        return {"verified": False, "reason": f"signature verification failed: {type(e).__name__}"}
    return {"verified": True, "pinned": bool(pinned),
            "reason": "hash + signature verified" + (" against pinned key" if pinned else " (signer unpinned)")}


def create_final_seal(package: dict) -> dict:
    """Fix20 (audit item 6): final seal AFTER Boss/Broadcaster/Closer
    over the complete submittable package (draft, formatted report,
    verdict, hashes, guideline basis, severity). The pre-verdict
    bundle alone sealed an incomplete record nobody could verify."""
    if not isinstance(package, dict) or not package:
        raise RuntimeError("final seal requires the complete package record")
    sha256_hash = _canonical_hash(package)
    signature, public_bytes = _sign_hash(sha256_hash)
    return {
        "bundle_id": f"EV-FINAL-{uuid.uuid4().hex[:16].upper()}",
        "sealed_record": package,
        "sha256_hash": sha256_hash,
        "cryptographic_signature": signature,
        "signer_public_key": public_bytes,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def create_evidence_bundle(bounty_id: str, sandbox_id: str, target_commit: str, poc_code: str, patch_diff: str, execution_log: str) -> dict:
    """Creates a cryptographically sealed bundle containing all artifacts."""
    # Fix20: 16-hex bundle id (was 24-bit, collision-prone).
    bundle_id = f"EV-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:16].upper()}"
    sealed_record = {
        "bounty_id": bounty_id, "target_commit": target_commit,
        "sandbox_id": sandbox_id, "poc_code": poc_code,
        "patch_diff": patch_diff, "execution_log": execution_log,
    }
    sha256_hash = _canonical_hash(sealed_record)

    signature, public_bytes = _sign_hash(sha256_hash)

    print(f"[{AGENT_NAME}] Created Evidence Bundle: {bundle_id}")
    print(f"[{AGENT_NAME}] Payload Hash: {sha256_hash[:16]}...")
    print(f"[{AGENT_NAME}] Signer Public Key: {public_bytes[:16]}...")

    return {
        "bundle_id": bundle_id,
        "bounty_id": bounty_id,
        "target_commit": target_commit,
        "sandbox_id": sandbox_id,
        "artifacts": {
            "poc_code": poc_code,
            "patch_diff": patch_diff,
            "execution_log": execution_log
        },
        "sealed_record": sealed_record,
        "sha256_hash": sha256_hash,
        "cryptographic_signature": signature,
        "signer_public_key": public_bytes,
        "timestamp": datetime.now(timezone.utc).isoformat()
    }


async def run(comms, context: dict = None) -> dict:
    payload = context or {}
    if not isinstance(payload, dict):
        return {"error": "Evidence payload must be a dict", "phase": "evidence_collection"}
    # Fix20 final seal: runner calls again after Closer with the
    # complete package; failure denies staging (fail closed).
    if payload.get("phase") == "final_seal":
        try:
            seal = create_final_seal(payload.get("package") or {})
        except Exception as e:
            print(f"[{AGENT_NAME}] ❌ Final seal failed: {e}")
            return {"error": f"final seal failed: {e}", "phase": "final_seal"}
        if comms:
            await comms.save_pipeline_log(
                "phase_9_final_seal",
                f"Final seal {seal['bundle_id']} ({seal['sha256_hash'][:12]}...)")
        return {"agent": AGENT_NAME, "phase": "final_seal",
                "final_seal": seal, "sha256_hash": seal["sha256_hash"],
                "signature": seal["cryptographic_signature"],
                "signer_public_key": seal["signer_public_key"],
                "bundle_id": seal["bundle_id"],
                "timestamp": datetime.now(timezone.utc).isoformat()}
    print(f"[{AGENT_NAME}] Phase 7: EVIDENCE COLLECTION started...")

    # Real inputs only — no "UNKNOWN-BOUNTY" / "SANDBOX-VERIFIED" /
    # "HEAD" defaults. The runner passes the real values; without them
    # there is nothing honest to seal.
    bounty = payload.get("bounty", {}) or {}
    bounty_id = payload.get("bounty_id") or bounty.get("bounty_id") or ""
    sandbox_id = payload.get("sandbox_id") or ""
    target_commit = payload.get("target_commit") or ""
    poc_code = payload.get("poc_code", payload.get("poc", ""))
    patch_diff = payload.get("patch_diff", "")
    execution_log = payload.get("execution_log", payload.get("execution_stdout", ""))

    if not bounty_id:
        return {"error": "Evidence requires a real bounty_id", "phase": "evidence_collection"}
    if not sandbox_id:
        return {"error": "Evidence requires a real sandbox_id from the Watchdog", "phase": "evidence_collection"}
    if not poc_code or not poc_code.strip():
        return {"error": "Evidence requires the executed PoC code", "phase": "evidence_collection"}
    # Fix #11 (A-M9): a sealed bundle must record WHICH code was
    # audited and WHAT executed. For a repo target an empty commit
    # fails closed — a signature over an empty target_commit looks
    # like a complete chain of custody with no code in it. For an
    # address-only target (no repo was resolved) the absence is
    # recorded explicitly instead of sealed as an empty string.
    repo_url = (
        payload.get("repo_url")
        or bounty.get("repo_url")
        or (payload.get("target") or {}).get("repo_url")
        or ""
    )
    if repo_url and not target_commit:
        return {
            "error": "Evidence requires a real target_commit for a repo target",
            "phase": "evidence_collection",
        }
    if not target_commit:
        target_commit = "ADDRESS-ONLY — no repo resolved"
    if not execution_log or not str(execution_log).strip():
        return {
            "error": "Evidence requires a non-empty execution_log",
            "phase": "evidence_collection",
        }

    try:
        evidence_bundle = create_evidence_bundle(
            bounty_id, sandbox_id, target_commit, poc_code, patch_diff, execution_log
        )
    except Exception as e:
        # Fix20: ImportError/type errors deny too — the old
        # RuntimeError-only catch crashed the cycle with no denied row.
        print(f"[{AGENT_NAME}] ❌ Evidence signing failed: {e}")
        return {"error": str(e), "phase": "evidence_collection"}

    # Canonical top-level key is `sha256_hash` (what the runner reads).
    # `evidence_hash` carries the identical value as an alias.
    result = {
        "agent": AGENT_NAME,
        "phase": "evidence_collection",
        "evidence_bundle": evidence_bundle,
        "sha256_hash": evidence_bundle["sha256_hash"],
        "evidence_hash": evidence_bundle["sha256_hash"],
        "signature": evidence_bundle["cryptographic_signature"],
        "signer_public_key": evidence_bundle["signer_public_key"],
        "bundle_id": evidence_bundle["bundle_id"],
        "timestamp": datetime.now(timezone.utc).isoformat()
    }

    if comms:
        await comms.save_pipeline_log("phase_7_evidence", f"Created Evidence Bundle {evidence_bundle['bundle_id']} ({evidence_bundle['sha256_hash'][:12]}...)")

    return result


async def main():
    from core.bounty_comms import BountyComms
    comms = BountyComms(AGENT_ID, AGENT_NAME)
    await comms.startup()
    # TEST ONLY demo payload (fix #11 A-L7): not a real finding. It is
    # refused (no sandbox_id) — that refusal is the demo.
    res = await run(comms, {"bounty_id": "TEST-01", "poc_code": "test()", "execution_log": "pass"})
    print(res)
    await comms.shutdown("Evidence collection complete", "", "")

if __name__ == "__main__":
    asyncio.run(main())
