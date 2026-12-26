"""Fix25 (Blade Dec 20 2026): per-agent SHA-256 hash chain.

There is NO Agent 12 and NO Agent 99. Fleet 2 is agents 1-11 only.
Every agent does its OWN SHA-256 after each move/action; each entry
chains to the previous entry's hash (prev_hash), so altering any
earlier move breaks every later hash. Fix32 (Blade Dec 26): Accountant + Boss + Watchdog check the
math, verify the work, and make sure it is sealed — the final
package is verified three times by those three distinct agents.
Closer + Watchdog then verify submittable-info completion and
the Closer submits the final result to Neon for Fleet 1. Fleet 1 is the approval/denial side; Fleet 2
only ever reports PASS / POSSIBLE / UNSURE / MORE_RESEARCH_REQUIRED.

The persistent Ed25519 fleet signing key (env EVIDENCE_SIGNING_KEY,
kept under its existing secret name so Blade's configured secret
keeps working) seals the final package record. Only the sealing
agents (Accountant 2, Watchdog 8, Boss 10) may sign; signing fails
closed when the secret/library is absent — a fake signature is
never minted.
"""
import hashlib
import json
import os
import uuid
from datetime import datetime, timezone

# The whole Fleet 2 roster. 12 and 99 do not exist.
AGENT_NAMES = {
    1: "B2 Scanner",
    2: "B2 Accountant",
    3: "B2 Bridge Specialist",
    4: "B2 Lender Specialist",
    5: "B2 Gas Requester",
    6: "B2 Solana Ghost",
    7: "B2 Minter Specialist",
    8: "B2 Watchdog",
    9: "B2 Broadcaster",
    10: "B2 Boss",
    11: "B2 Closer",
}
SEALING_AGENT_IDS = (2, 8, 10)  # Accountant, Watchdog, Boss
# Verified 3 times by Accountant + Boss + Watchdog (Fix32).
TRIPLE_VERIFIERS = ((2, "B2 Accountant"), (10, "B2 Boss"),
                    (8, "B2 Watchdog"))
GENESIS_HASH = "0" * 64


def canonical_hash(record) -> str:
    """SHA-256 over canonical JSON (sorted keys, explicit fields)."""
    return hashlib.sha256(json.dumps(
        record, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, default=str).encode("utf-8")).hexdigest()


def _check_agent(agent_id):
    if agent_id not in AGENT_NAMES:
        raise ValueError(
            f"Fleet 2 has agents 1-11 only; agent {agent_id!r} does "
            "not exist (no Agent 12, no Agent 99)")


class AgentHashChain:
    """Append-only chain of per-agent move hashes for one attempt."""

    def __init__(self, bounty_id=""):
        self.bounty_id = str(bounty_id or "")
        self.entries = []

    @property
    def head_hash(self):
        return self.entries[-1]["sha256_hash"] if self.entries \
            else GENESIS_HASH

    def record(self, agent_id, action, detail=None, agent_name=None):
        """One agent's own SHA-256 after one move, chained to prev."""
        _check_agent(agent_id)
        entry = {
            "seq": len(self.entries) + 1,
            "bounty_id": self.bounty_id,
            "agent_id": agent_id,
            "agent_name": agent_name or AGENT_NAMES[agent_id],
            "action": str(action),
            "detail": detail if isinstance(detail, (dict, list, str,
                                                     int, float, bool))
            or detail is None else str(detail),
            "prev_hash": self.head_hash,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        entry["sha256_hash"] = canonical_hash(entry)
        self.entries.append(entry)
        return entry

    def to_payload(self):
        return {
            "agent_hash_chain": list(self.entries),
            "agent_chain_head_hash": self.head_hash,
            "agent_chain_length": len(self.entries),
        }


def verify_chain(entries) -> dict:
    """Recompute every link; any altered move breaks the chain."""
    prev = GENESIS_HASH
    for i, entry in enumerate(entries or [], 1):
        if not isinstance(entry, dict):
            return {"verified": False, "reason": f"entry {i} not a dict"}
        if entry.get("agent_id") not in AGENT_NAMES:
            return {"verified": False,
                    "reason": f"entry {i} has non-roster agent "
                              f"{entry.get('agent_id')!r}"}
        if entry.get("prev_hash") != prev:
            return {"verified": False,
                    "reason": f"entry {i} prev_hash does not chain"}
        body = {k: v for k, v in entry.items() if k != "sha256_hash"}
        if canonical_hash(body) != entry.get("sha256_hash"):
            return {"verified": False,
                    "reason": f"entry {i} hash mismatch (altered move)"}
        prev = entry["sha256_hash"]
    return {"verified": True, "head_hash": prev,
            "entries": len(entries or [])}


def triple_verify(chain: AgentHashChain, subject: dict,
                  checks: dict = None) -> list:
    """Verified 3 times: Accountant, Boss, Watchdog.

    Each verifier records its OWN chained hash over the same subject
    hash plus its own check result — three distinct records/hashes,
    never one agent stamping three times.
    """
    checks = checks or {}
    subject_hash = canonical_hash(subject)
    records = []
    for agent_id, name in TRIPLE_VERIFIERS:
        entry = chain.record(
            agent_id, "triple_verification",
            {"subject_hash": subject_hash,
             "check": checks.get(agent_id, checks.get(name, ""))},
            agent_name=name)
        records.append({
            "agent_id": agent_id, "agent_name": name,
            "subject_hash": subject_hash,
            "check": entry["detail"]["check"],
            "prev_hash": entry["prev_hash"],
            "sha256_hash": entry["sha256_hash"],
            "timestamp": entry["timestamp"],
        })
    return records


def _sign_hash(sha256_hash: str):
    """Ed25519-sign with the persistent fleet key (fail closed)."""
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519
        from cryptography.hazmat.primitives import serialization
    except ImportError as e:
        raise RuntimeError(
            "cryptography library is required for fleet sealing; "
            "refusing to mint a fake signature.") from e
    signing_key = os.environ.get("EVIDENCE_SIGNING_KEY") or ""
    if not signing_key:
        try:
            from core.bounty_shared_config import EVIDENCE_SIGNING_KEY
            signing_key = EVIDENCE_SIGNING_KEY or ""
        except Exception:
            signing_key = ""
    if not signing_key:
        raise RuntimeError(
            "EVIDENCE_SIGNING_KEY secret is not configured. The "
            "Accountant/Boss/Watchdog seal will not generate a "
            "throwaway key: signatures must verify against one "
            "persistent fleet key. Set the secret and re-run.")
    try:
        seed = bytes.fromhex(signing_key.strip())
    except ValueError as e:
        raise RuntimeError("EVIDENCE_SIGNING_KEY is not valid hex.") from e
    if len(seed) != 32:
        raise RuntimeError(
            f"EVIDENCE_SIGNING_KEY must be 32 bytes (64 hex chars); "
            f"got {len(seed)} bytes.")
    private_key = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw).hex()
    pinned = (os.environ.get("EVIDENCE_PUBLIC_KEY") or "").strip().lower()
    if pinned and pinned != public_bytes:
        raise RuntimeError(
            "Fleet signer does not match pinned EVIDENCE_PUBLIC_KEY; "
            "refusing to seal with an unpinned key.")
    return private_key.sign(sha256_hash.encode("utf-8")).hex(), public_bytes


def seal_package(package: dict, chain: AgentHashChain,
                 signer_agent_id: int = 2) -> dict:
    """Seal the complete package. Signer must be Accountant (2),
    Watchdog (8) or Boss (10) — hashing/sealing is their job.
    Raises (fail closed) on a bad signer or missing fleet key."""
    _check_agent(signer_agent_id)
    if signer_agent_id not in SEALING_AGENT_IDS:
        raise ValueError(
            f"Agent {signer_agent_id} may not seal; sealing is the "
            "Accountant's, Boss's and Watchdog's job")
    if not isinstance(package, dict) or not package:
        raise RuntimeError("fleet seal requires the complete package record")
    sha256_hash = canonical_hash(package)
    signature, public_bytes = _sign_hash(sha256_hash)
    entry = chain.record(
        signer_agent_id, "seal_package",
        {"sealed_package_hash": sha256_hash})
    return {
        "seal_id": f"SEAL-{uuid.uuid4().hex[:16].upper()}",
        "signer_agent_id": signer_agent_id,
        "signer_agent_name": AGENT_NAMES[signer_agent_id],
        "sealed_record": package,
        "sha256_hash": sha256_hash,
        "cryptographic_signature": signature,
        "signer_public_key": public_bytes,
        "chain_entry_hash": entry["sha256_hash"],
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def verify_seal(seal: dict, record: dict = None) -> dict:
    """Recompute the sealed hash and verify the Ed25519 signature."""
    seal = seal or {}
    sealed = record if record is not None else seal.get("sealed_record")
    if not isinstance(sealed, dict) or not sealed:
        return {"verified": False, "reason": "no sealed record to verify"}
    recomputed = canonical_hash(sealed)
    if recomputed != seal.get("sha256_hash"):
        return {"verified": False,
                "reason": "hash mismatch: record was altered after sealing"}
    pinned = (os.environ.get("EVIDENCE_PUBLIC_KEY") or "").strip().lower()
    pub_hex = pinned or str(seal.get("signer_public_key") or "")
    if pinned and pinned != str(seal.get("signer_public_key") or "").lower():
        return {"verified": False, "reason": "signer is not the pinned fleet key"}
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519
        ed25519.Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(pub_hex)).verify(
            bytes.fromhex(str(seal.get("cryptographic_signature") or "")),
            recomputed.encode("utf-8"))
    except Exception as e:
        return {"verified": False,
                "reason": f"signature verification failed: {type(e).__name__}"}
    return {"verified": True, "pinned": bool(pinned),
            "reason": "hash + signature verified"
                      + (" against pinned key" if pinned
                         else " (signer unpinned)")}
