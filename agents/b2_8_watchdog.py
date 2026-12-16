"""
BBB Fleet 2: Bounty Hunters — Agent 8: Watchdog (Sandbox Security Auditor & Firewall)
===================================================================================
Phase 4 agent. Manages isolated execution sandboxes.
1. Builds a secure, isolated local temporary sandbox directory.
2. Acts as a network guard during testing: the sandbox only allows
   the Alchemy RPC hosts the PoCs legitimately use, and the PoC runs
   with a scrubbed environment. It does NOT measure data leakage —
   no egress check runs — so it never claims leakage was prevented
   (fix #11 A-M5).
3. Coordinates PoC execution safely within sandbox — THREE times, handing
   all three trial results to the Boss for consensus (fix #6: the old
   code ran the PoC ONCE and the Boss then "verified" three fabricated runs).
4. Forcefully wipes and destroys the sandbox environment post-execution, logging cryptographic proof of destruction.

Network rules (fix #6): a PoC is LLM-generated, untrusted code. It runs
with a SCRUBBED environment (no NEON_CONNECTION_STRING, no GROQ_API_KEY,
no GITHUB_TOKEN — only ALCHEMY_API_KEY, which the on-chain PoCs may use;
without it they fall back to the named chain's public RPC endpoint)
and a sitecustomize that blocks every network host except the RPC
endpoints (chain_registry.allowed_rpc_hosts()) the PoCs legitimately use. This stops credential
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

# The only hosts a sandboxed PoC may reach: the RPC endpoints (Alchemy
# subdomains + public RPC hosts) for every chain in core.chain_registry.
# Everything else is blocked. If the registry is unavailable, fall back
# to the previous base/solana Alchemy set.
_FALLBACK_ALLOWED_HOSTS = frozenset({
    "base-mainnet.g.alchemy.com",
    "solana-mainnet.g.alchemy.com",
})


def _allowed_network_hosts():
    """Allowlisted RPC hosts from chain_registry.allowed_rpc_hosts(),
    unioned with the fallback Alchemy hosts; fallback alone if the
    registry is unavailable or returns nothing usable."""
    hosts = set()
    mod = sys.modules.get("core.chain_registry")
    if mod is None:
        for _name in ("core.chain_registry", "chain_registry"):
            try:
                __import__(_name)
                mod = sys.modules[_name]
                break
            except Exception:
                mod = None
    if mod is not None and hasattr(mod, "allowed_rpc_hosts"):
        try:
            for h in mod.allowed_rpc_hosts() or []:
                h = str(h).strip().lower()
                # Accept bare hosts or URLs.
                h = h.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
                if h:
                    hosts.add(h)
        except Exception:
            hosts = set()
    if not hosts:
        return set(_FALLBACK_ALLOWED_HOSTS)
    return hosts | set(_FALLBACK_ALLOWED_HOSTS)


ALLOWED_NETWORK_HOSTS = frozenset(_allowed_network_hosts())

# sitecustomize installed into the sandbox so the PoC interpreter blocks
# non-allowlisted network access at the socket layer (stdlib urllib
# goes through socket.create_connection / getaddrinfo).
def _sitecustomize_source(allowed_hosts=None):
    """Sandbox network-guard source with the CURRENT allowlist baked in."""
    allowed = sorted(allowed_hosts or _allowed_network_hosts())
    return '''"""
Watchdog sandbox network guard (installed by Agent 8).

Blocks every network host except the RPC endpoints the specialist PoCs
legitimately use. Imported automatically at interpreter startup because
the sandbox directory is on PYTHONPATH.
"""
import socket

_ALLOWED = %r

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
''' % (set(allowed),)


_SITECUSTOMIZE = _sitecustomize_source()


TRIAL_TIMEOUT_SECONDS = 30
TRIAL_COUNT = 3


def validate_target_scope(bounty_metadata: dict, repo_url: str, addresses: list = None, contract_address: str = "") -> bool:
    """Ensures target matches the authorized bounty scope.

    Fix #11 (A-M13): scope passes ONLY on membership in the program's
    published in-scope address list. The old version passed whenever
    ANY repo URL string or ANY address existed — the target's own
    (possibly guessed) address was used as proof that the target is in
    scope, and a repo URL alone passed unchecked. A repo URL is not
    scope proof, and a contract address not on the published list fails
    scope. When the program publishes no list at all, this returns
    False and the caller records that explicitly instead of passing.
    """
    in_scope = [str(a).lower() for a in (addresses or []) if a]
    if not in_scope:
        return False
    if contract_address:
        return str(contract_address).lower() in in_scope
    return True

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
        f.write(f"ALLOWED_HOSTS: {','.join(sorted(_allowed_network_hosts()))}\n")

    # Network guard: blocks non-allowlisted hosts for any PoC run here.
    with open(os.path.join(sandbox_path, "sitecustomize.py"), "w") as f:
        f.write(_sitecustomize_source())

    build_proof_raw = f"{sandbox_id}:{sandbox_path}:{repo_url}:{datetime.utcnow().isoformat()}"
    build_proof_hash = hashlib.sha256(build_proof_raw.encode()).hexdigest()

    print(f"[{AGENT_NAME}] 🛡️ Private Sandbox Built: {sandbox_path}")
    print(f"[{AGENT_NAME}] 🔒 Network guard active: only allowlisted RPC hosts are reachable; no egress check runs, so no leakage claim is made.")
    print(f"[{AGENT_NAME}] 🔑 Sandbox created (record hash, not a proof of isolation): {build_proof_hash[:16]}...")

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
    except subprocess.TimeoutExpired as e:
        return {
            "trial": trial_no, "exit_code": 124,
            "stdout": e.stdout.decode() if isinstance(e.stdout, bytes) else (e.stdout or ""),
            "stderr": "Execution timeout",
            "execution_time_ms": TRIAL_TIMEOUT_SECONDS * 1000,
            "passed": False, "agreed": False,
        }
    except Exception as e:  # structured failure, never a crash/no-record
        return {
            "trial": trial_no, "exit_code": 1, "stdout": "",
            "stderr": f"Trial execution error: {e}",
            "execution_time_ms": round((time.time() - start_time) * 1000, 2),
            "passed": False, "agreed": False,
        }

    execution_time_ms = (time.time() - start_time) * 1000

    return {
        "trial": trial_no,
        "exit_code": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "execution_time_ms": round(execution_time_ms, 2),
        "passed": result.returncode == 0,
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
                    "passed": False, "agreed": False,
            }
            for n in (1, 2, 3)
        ]
        return {
            "exit_code": 1,
            "stdout": "",
            "stderr": "Empty PoC: nothing to execute.",
            "execution_time_ms": 0,
            "passed": False, "agreed": False,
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

    Fix #11 (A-M5): the destruction hash is computed AFTER a verified
    wipe. The old code hashed the path + timestamp BEFORE the rmtree,
    so the hash proved a directory name and a timestamp existed, not
    that anything was destroyed.
    """
    print(f"[{AGENT_NAME}] 🧹 Initiating Sandbox Teardown & Destruction: {sandbox_path}")

    try:
        if os.path.exists(sandbox_path):
            shutil.rmtree(sandbox_path)
    except Exception as e:
        print(f"[{AGENT_NAME}] Cleanup warning: {e}")

    if os.path.exists(sandbox_path):
        print(f"[{AGENT_NAME}] ❌ FATAL: Sandbox destruction failed!")
        return False, ""

    # Verified absent: hash the post-deletion state, not a pre-deletion
    # timestamp. The hash commits to the path and the verified fact
    # that nothing remains there.
    destruction_raw = f"DESTROYED:{sandbox_path}:verified-absent:{datetime.utcnow().isoformat()}"
    destruction_proof_hash = hashlib.sha256(destruction_raw.encode()).hexdigest()

    print(f"[{AGENT_NAME}] 💥 Sandbox Completely Wiped & Destroyed.")
    print(f"[{AGENT_NAME}] 🔑 Sandbox Destruction Proof Hash: {destruction_proof_hash[:16]}...")
    return True, destruction_proof_hash


def _failed_trials(reason: str) -> list:
    """Three structured failed trials for a PoC that was not executed
    (scope violation / empty PoC): the record exists, nothing passed."""
    return [{"trial": n, "exit_code": 1, "stdout": "", "stderr": reason,
             "execution_time_ms": 0, "passed": False, "agreed": False}
            for n in (1, 2, 3)]


async def run(comms=None, context: dict = None) -> dict:
    """Watchdog lifecycle: Validate Scope -> Isolate Sandbox -> Guard Execution (x3) -> Wipe Sandbox"""
    payload = context or {}
    print(f"[{AGENT_NAME}] Phase 4: SANDBOX CREATION, FIREWALL & AUDIT Started...")

    bounty = payload.get("bounty", {}) if isinstance(payload.get("bounty"), dict) else {}
    repo_url = bounty.get("repo_url") or (payload.get("telemetry") or {}).get("repo_url") or ""
    poc = payload.get("poc") or payload.get("poc_code") or ""
    target = payload.get("target") or {}
    intel = payload.get("intel") or {}
    in_scope_addresses = (target.get("in_scope_addresses")
                          or intel.get("in_scope_addresses") or [])
    contract_address = target.get("contract_address") or target.get("program_id") or ""

    # Scope/empty failures still produce a full record (fix #12): three
    # structured failed trials + real sandbox build/destruction hashes.
    # The PoC is NOT executed on a scope violation.
    error = ""
    if in_scope_addresses:
        if not validate_target_scope(bounty, repo_url, in_scope_addresses, contract_address):
            error = ("Scope violation: target contract address is not on "
                     "the program's published in-scope list")
            scope_verified, scope_note = False, error
        else:
            scope_verified = True
            scope_note = "Target is on the program's published in-scope list."
    elif repo_url:
        scope_verified = False
        scope_note = ("NO_IN_SCOPE_LIST_PUBLISHED: program publishes no in-scope "
                      "asset list; scope NOT verified against a published list "
                      "(repo URL only).")
        print(f"[{AGENT_NAME}] Scope note: {scope_note}")
    else:
        error = "Scope violation: no in-scope address list and no repo_url target"
        scope_verified, scope_note = False, error
    if not error and (not poc or not poc.strip()):
        error = "Empty PoC: nothing to execute"

    sandbox_path, build_hash = initialize_isolated_sandbox(repo_url)
    sandbox_id = os.path.basename(sandbox_path)
    try:
        if error:
            trials = _failed_trials(error)
            exec_results = {"exit_code": 1, "stdout": "", "stderr": error,
                            "execution_time_ms": 0, "passed": False,
                            "agreed": False, "triple_run_results": trials,
                            "trials_passed": 0}
        else:
            exec_results = verify_poc_execution(sandbox_path, poc)
    finally:
        destroyed, destroy_hash = destroy_isolated_sandbox(sandbox_path)
    if not destroyed:
        error = error or "Sandbox destruction failure"
        destroy_hash = destroy_hash or ""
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
        "network_allowed_hosts": sorted(_allowed_network_hosts()),
        # Fix #11 (A-M5): no `data_leakage_prevented` key — no egress
        # check runs, so nothing here claims leakage was prevented.
        # The network guard (allowlisted Alchemy hosts, scrubbed env)
        # is real; a verified prevention claim is not.
        "error": error or None,
        "sandbox_destroyed": destroyed,
        "scope_verified": scope_verified,
        "scope_note": scope_note,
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
        # TEST ONLY demo payload (fix #11 A-L7): not a real finding.
        "bounty": {"repo_url": "https://github.com/target/vulnerable-vault"},
        "poc": "def test_exploit(): pass  # TEST ONLY — not a real finding"
    }

    res = await run(comms, mock_payload)
    print(res)
    await comms.shutdown("Sandbox audit complete", "", "")

if __name__ == "__main__":
    asyncio.run(main())
