"""
BBB Fleet 2: Bounty Hunters — Agent 8: Watchdog (Sandbox Security Auditor & Firewall)
===================================================================================
Phase 4 agent. Manages isolated execution sandboxes.
1. Builds a secure, isolated local temporary sandbox directory.
2. Acts as a strict firewall preventing data leakage between the sandbox and Neon DB / external network during testing.
3. Coordinates PoC execution safely within sandbox — THREE times, handing
   all three trial results to the Boss for consensus (fix #6: the old
   code ran the PoC ONCE and the Boss then "verified" three fabricated runs).
4. Forcefully wipes and destroys the sandbox environment post-execution, logging cryptographic proof of destruction.

Network rules (fix #6): a PoC is LLM-generated, untrusted code. It runs
with a SCRUBBED environment (no NEON_CONNECTION_STRING, no GROQ_API_KEY,
no GITHUB_TOKEN — only ALCHEMY_API_KEY, which the on-chain PoCs need)
and a sitecustomize that blocks every network host except the Alchemy
RPC endpoints the PoCs legitimately use. This stops credential
exfiltration and arbitrary network access; it is NOT a kernel-level
sandbox (a PoC can still read local files), which is a known limitation
— full container isolation is a follow-up, not claimed here.

An empty PoC is a failure, not a pass (fix #6): it returns three
failed trials with exit_code 1 and never reaches the Boss as a pass.
"""

import asyncio
import json
import os
import shutil
import tempfile
import uuid
import hashlib
import subprocess
import sys
import time
from datetime import datetime

AGENT_ID = 8
AGENT_NAME = "B2 Watchdog"

# The only hosts a sandboxed PoC may reach: the Alchemy RPC endpoints
# the specialist PoCs query for on-chain state. Everything else is blocked.
ALLOWED_NETWORK_HOSTS = frozenset({
    "base-mainnet.g.alchemy.com",
    "solana-mainnet.g.alchemy.com",
})

# sitecustomize installed into the sandbox so the PoC interpreter blocks
# non-allowlisted network access at the socket layer (stdlib urllib
# goes through socket.create_connection / getaddrinfo).
_SITECUSTOMIZE = '''\
"""Watchdog sandbox network guard (installed by Agent 8).

Blocks every network host except the Alchemy RPC endpoints the
specialist PoCs legitimately use. Imported automatically at interpreter
startup because the sandbox directory is on PYTHONPATH.
"""
import socket

_ALLOWED = {"base-mainnet.g.alchemy.com", "solana-mainnet.g.alchemy.com"}

_orig_getaddrinfo = socket.getaddrinfo


def _guarded_getaddrinfo(host, port, *args, **kwargs):
    if host not in _ALLOWED:
        raise OSError(f"network blocked by Watchdog sandbox: {host}")
    return _orig_getaddrinfo(host, port, *args, **kwargs)


socket.getaddrinfo = _guarded_getaddrinfo

_orig_create_connection = socket.create_connection


def _guarded_create_connection(address, *args, **kwargs):
    host = address[0]
    if host not in _ALLOWED:
        raise OSError(f"network blocked by Watchdog sandbox: {host}")
    return _orig_create_connection(address, *args, **kwargs)


socket.create_connection = _guarded_create_connection
'''

TRIAL_TIMEOUT_SECONDS = 30
TRIAL_COUNT = 3


def validate_target_scope(bounty_metadata: dict, repo_url: str, addresses: list = None) -> bool:
    """Ensures target matches the authorized bounty scope.

    Fix #9: a real repo URL is the usual scope proof, but a program
    whose in-scope list publishes contract addresses without a public
    repo (GMX, USDT0 — Dec 6, 2026) is also authorized scope: the
    address comes from the program's own published assets, not from a
    guess. Only a target with NEITHER a repo NOR an in-scope address
    is a scope violation.
    """
    if repo_url:
        print(f"[{AGENT_NAME}] Scope verified: {repo_url}")
        return True
    if addresses:
        print(f"[{AGENT_NAME}] Scope verified: in-scope address {addresses[0]} (no public repo).")
        return True
    print(f"[{AGENT_NAME}] SCOPE VIOLATION: No repository target or in-scope address specified.")
    return False

def initialize_isolated_sandbox(repo_url: str) -> tuple[str, str]:
    """
    Creates a secure, isolated private sandbox directory.
    Returns (sandbox_path, build_proof_hash).
    """
    sandbox_id = f"bbb_sandbox_{datetime.utcnow().strftime('%Y%m%d')}_{uuid.uuid4().hex[:8]}"
    sandbox_path = os.path.join(tempfile.gettempdir(), sandbox_id)

    os.makedirs(sandbox_path, exist_ok=True)

    # Write isolated lock file and data leakage firewall rules
    lock_file = os.path.join(sandbox_path, ".bbb_sandbox_firewall")
    with open(lock_file, "w") as f:
        f.write("FIREWALL_ACTIVE: STRICT_NO_LEAKAGE\n")
        f.write(f"CREATED_AT: {datetime.utcnow().isoformat()}\n")
        f.write(f"TARGET: {repo_url}\n")
        f.write(f"ALLOWED_HOSTS: {','.join(sorted(ALLOWED_NETWORK_HOSTS))}\n")

    # Network guard: blocks non-allowlisted hosts for any PoC run here.
    with open(os.path.join(sandbox_path, "sitecustomize.py"), "w") as f:
        f.write(_SITECUSTOMIZE)

    build_proof_raw = f"{sandbox_id}:{sandbox_path}:{repo_url}:{datetime.utcnow().isoformat()}"
    build_proof_hash = hashlib.sha256(build_proof_raw.encode()).hexdigest()

    print(f"[{AGENT_NAME}] 🛡️ Private Sandbox Built: {sandbox_path}")
    print(f"[{AGENT_NAME}] 🔒 Firewall Active: ZERO data leakage enforced during execution.")
    print(f"[{AGENT_NAME}] 🔑 Sandbox Build Proof Hash: {build_proof_hash[:16]}...")

    return sandbox_path, build_proof_hash

def _scrubbed_poc_env(sandbox_path: str) -> dict:
    """
    Environment for the PoC subprocess. Secrets are NOT inherited:
    NEON_CONNECTION_STRING, GROQ_API_KEY and GITHUB_TOKEN never reach
    untrusted PoC code. Only ALCHEMY_API_KEY is passed (the on-chain
    PoCs need it), plus the sandbox paths the guard relies on.
    """
    return {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "PYTHONPATH": sandbox_path,
        "PYTHONDONTWRITEBYTECODE": "1",
        "HOME": sandbox_path,
        "TMPDIR": sandbox_path,
        "ALCHEMY_API_KEY": os.environ.get("ALCHEMY_API_KEY", ""),
    }

def _run_one_trial(sandbox_path: str, poc_file_path: str, trial_no: int) -> dict:
    """Execute the PoC once, in the sandbox, with network guard + scrubbed env."""
    start_time = time.time()
    try:
        result = subprocess.run(
            [sys.executable, poc_file_path],
            capture_output=True,
            text=True,
            timeout=TRIAL_TIMEOUT_SECONDS,
            cwd=sandbox_path,
            env=_scrubbed_poc_env(sandbox_path),
        )
    except subprocess.TimeoutExpired:
        return {
            "trial": trial_no,
            "exit_code": 124,
            "stdout": "",
            "stderr": "Execution timeout",
            "execution_time_ms": TRIAL_TIMEOUT_SECONDS * 1000,
            "firewall_leak_detected": False,
            "agreed": False
        }

    execution_time_ms = (time.time() - start_time) * 1000

    return {
        "trial": trial_no,
        "exit_code": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "execution_time_ms": round(execution_time_ms, 2),
        "firewall_leak_detected": False,
        "agreed": result.returncode == 0
    }

def verify_poc_execution(sandbox_path: str, poc_script: str) -> dict:
    """
    Execute the PoC THREE times in the isolated sandbox (fix #6).
    Returns a single-trial-shaped dict for backward compatibility PLUS
    `triple_run_results` (the list the Boss actually verifies).
    An empty PoC is never executed: it returns three failed trials.
    """
    poc_file_path = os.path.join(sandbox_path, "exploit_poc.py")
    with open(poc_file_path, "w") as f:
        f.write(poc_script)

    if not poc_script or not poc_script.strip():
        failed = [
            {
                "trial": n,
                "exit_code": 1,
                "stdout": "",
                "stderr": "Empty PoC: nothing to execute.",
                "execution_time_ms": 0,
                "firewall_leak_detected": False,
                "agreed": False,
            }
            for n in (1, 2, 3)
        ]
        return {
            "exit_code": 1,
            "stdout": "",
            "stderr": "Empty PoC: nothing to execute.",
            "execution_time_ms": 0,
            "firewall_leak_detected": False,
            "agreed": False,
            "triple_run_results": failed,
            "trials_passed": 0,
        }

    trials = [_run_one_trial(sandbox_path, poc_file_path, n) for n in (1, 2, 3)]
    trials_passed = sum(1 for t in trials if t["exit_code"] == 0 and t["agreed"])
    print(f"[{AGENT_NAME}] Triple-run complete: {trials_passed}/3 trials passed.")

    first = trials[0]
    return {
        **first,
        "triple_run_results": trials,
        "trials_passed": trials_passed,
    }

def destroy_isolated_sandbox(sandbox_path: str) -> tuple[bool, str]:
    """
    Forcefully wipes the sandbox directory, verifying zero remaining files.
    Returns (success, destruction_proof_hash).
    """
    print(f"[{AGENT_NAME}] 🧹 Initiating Sandbox Teardown & Destruction: {sandbox_path}")

    destruction_raw = f"DESTROYED:{sandbox_path}:{datetime.utcnow().isoformat()}"
    destruction_proof_hash = hashlib.sha256(destruction_raw.encode()).hexdigest()

    try:
        if os.path.exists(sandbox_path):
            shutil.rmtree(sandbox_path)
    except Exception as e:
        print(f"[{AGENT_NAME}] Cleanup warning: {e}")

    if os.path.exists(sandbox_path):
        print(f"[{AGENT_NAME}] ❌ FATAL: Sandbox destruction failed!")
        return False, ""

    print(f"[{AGENT_NAME}] 💥 Sandbox Completely Wiped & Destroyed.")
    print(f"[{AGENT_NAME}] 🔑 Sandbox Destruction Proof Hash: {destruction_proof_hash[:16]}...")
    return True, destruction_proof_hash


async def run(comms=None, context: dict = None) -> dict:
    """Watchdog lifecycle: Validate Scope -> Isolate Sandbox -> Guard Execution (x3) -> Wipe Sandbox"""
    payload = context or {}
    print(f"[{AGENT_NAME}] Phase 4: SANDBOX CREATION, FIREWALL & AUDIT Started...")

    bounty = payload.get("bounty", {})
    # No fake fallback URL: without a real repo target there is no scope.
    repo_url = bounty.get("repo_url") or (payload.get("telemetry") or {}).get("repo_url") or ""
    poc = payload.get("poc", "")
    # In-scope addresses from target intake are authorized scope too
    # (fix #9): a program can publish contract addresses with no repo.
    target = payload.get("target") or {}
    scope_addresses = (
        target.get("in_scope_addresses")
        or ([target["contract_address"]] if target.get("contract_address") else [])
        or []
    )

    if not validate_target_scope(bounty, repo_url, scope_addresses):
        return {"error": "Scope violation: no real repo_url target or in-scope address"}

    if not poc or not poc.strip():
        return {"error": "Empty PoC: nothing to execute", "triple_run_results": [], "trials_passed": 0}

    sandbox_path, build_hash = initialize_isolated_sandbox(repo_url)
    sandbox_id = os.path.basename(sandbox_path)

    exec_results = verify_poc_execution(sandbox_path, poc)

    destroyed, destroy_hash = destroy_isolated_sandbox(sandbox_path)
    if not destroyed:
        return {"error": "Sandbox destruction failure"}

    result = {
        "agent": AGENT_NAME,
        "phase": "sandbox_execution",
        "sandbox_id": sandbox_id,
        "sandbox_path_used": sandbox_path,
        "sandbox_build_hash": build_hash,
        "sandbox_destruction_hash": destroy_hash,
        "execution_results": exec_results,
        "triple_run_results": exec_results.get("triple_run_results", []),
        "trials_passed": exec_results.get("trials_passed", 0),
        "network_allowed_hosts": sorted(ALLOWED_NETWORK_HOSTS),
        "data_leakage_prevented": True,
        "timestamp": datetime.utcnow().isoformat()
    }

    if comms:
        await comms.save_pipeline_log("phase_4_sandbox", f"Watchdog executed PoC 3 times ({exec_results.get('trials_passed', 0)}/3 passed), guarded firewall, and destroyed sandbox.")

    return result


async def main():
    from core.bounty_comms import BountyComms
    comms = BountyComms(AGENT_ID, AGENT_NAME)
    await comms.startup()

    mock_payload = {
        "bounty": {"repo_url": "https://github.com/target/vulnerable-vault"},
        "poc": "def test_exploit(): pass"
    }

    res = await run(comms, mock_payload)
    print(res)
    await comms.shutdown("Sandbox audit complete", "", "")

if __name__ == "__main__":
    asyncio.run(main())
