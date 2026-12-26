"""
BBB Fleet 2: Bounty Hunters — Agent 8: Watchdog
====================================================================
Fix25 (Blade Dec 20 2026): "Watchdog is the asset security hardcore
fleet wallet security." The Watchdog guards the fleet's assets and
wallets: no keys, no wallet material and no network ever reach a
simulation; scope containment fails closed; it decides/runs the
security validation of specialist drafts (agents 3-8) and seals
hashes with the Accountant and Boss (no Agent 12). Executes an
untrusted, LLM-written SIMULATION PoC three times and hands the
three real trial records to the Boss. A containment/scope refusal
is Fleet 2 MORE_RESEARCH_REQUIRED/UNSURE, never a denial — Fleet 1
is the approval/denial side.

Fix19 (Dec 19, 2026, Blade-approved top-3; Agent 8 audit CRITICAL):
simulation PoCs need NO network and NO secrets, so they now get neither.

Containment, strongest feasible without a workflow/image change
(only this file was in scope; no pinned container image is pre-pulled
on the runner, and a non-root GitHub Actions job cannot setuid to a
separate uid or rely on sudo/docker being configured for this):

1. No network. There is no RPC allowlist anymore and no
   ALCHEMY_API_KEY (or any other secret) in the child environment.
   When the host permits unprivileged user+network namespaces
   (probed once, exact trial configuration), each trial runs under
   `unshare --user --map-current-user --net --ipc`: a kernel network
   namespace with no external connectivity. When that probe fails
   (e.g. AppArmor-restricted user namespaces on some runners), the
   fallback is the in-process guard below. The mode actually used is
   recorded per run in `containment` — never claimed beyond that.
2. Scrubbed allowlist environment, built from scratch: PATH points
   nowhere, PYTHONPATH is only the per-trial guard dir, HOME/TMPDIR
   are the per-trial work dir, plus locale/hash-seed/marker vars.
   Nothing is inherited, so NEON/GROQ/NVIDIA/GITHUB/ALCHEMY/
   EVIDENCE_SIGNING_KEY etc. cannot reach PoC code via env.
3. Fresh isolated directory per trial, created sequentially: trial
   N's directory is destroyed before trial N+1's is created, and the
   PoC + guard are rewritten from parent-held strings (hash-verified
   before spawn) each time. Trial 1 therefore has no trial-2/3 PoC
   or guard on disk to tamper with, and no state carries over. The
   PoC file and guard live in read-only (0555/0444) dirs outside the
   writable work dir (cwd/HOME/TMPDIR).
4. In-process guard (sitecustomize in the read-only guard dir):
   all socket creation/DNS/connect blocked, dangerous imports
   (socket, subprocess, ctypes, urllib, http, multiprocessing, ...)
   blocked, exec/spawn/fork/system/posix_spawn/setsid/kill/chmod/
   unlink/rename etc. blocked, and open()/os.open() restricted to
   reading the Python prefix + guard/PoC/work dirs and writing only
   inside the work dir.
5. Resource limits (POSIX rlimits, soft == hard so the child cannot
   raise them): CPU, address space (memory), file size, open files,
   processes/threads, stack, no core dumps; umask 0077. Plus a
   wall-clock timeout, per-stream output caps, a trial work-dir
   size cap polled during execution, and process-GROUP termination
   (SIGTERM, grace, SIGKILL) on timeout/limit breach so
   grandchildren do not survive. When the parent runs as root, the
   child additionally drops to uid `nobody` (not available to a
   non-root GitHub Actions job — recorded in `containment`).
6. Scope fails closed, on either of two bases (Fix29):
   (a) address scope: a published in-scope list (structured intake
   fields: in_scope_addresses and/or the intake-derived
   contract_addresses/program_ids) AND a target
   contract_address/program_id that is a member of it; or
   (b) repo scope: a github.com repo URL AND a pinned full 40-hex
   commit AND a target file that is one of the in-scope paths
   fetched at that commit (explicit in_scope_paths/scope_paths or
   the fetched source_files paths). Repo scope does NOT require
   contract addresses -- a repo-only program is in scope on its
   pinned code. A repo URL alone is not scope evidence on either
   basis; a list with no target verifies nothing. EVM addresses
   compare case-insensitively; Solana program IDs (and any non-EVM
   ID) compare case-sensitively, exactly. No evidence => the PoC is
   NOT executed, `error` says why, and no trials/hashes are
   fabricated.
7. Pass means evidence, not exit 0: a trial passes only on exit 0
   with no traceback in stderr, at least one valid typed SIM_VALUE
   line (known kind, integer value > 0) in stdout, and an assert
   (or assertTrue call) in the PoC source. A `pass`-only PoC fails
   0/3. `agreed` is kept as an alias of `passed` for the Boss's
   derived-pass veto; it is not peer agreement.
8. Truthful records: sandbox build/destruction hashes are record
   hashes over real content (the sandbox manifest incl. guard hash
   and limits; the verified-absent destruction record), labelled as
   such in `hash_semantics` — not proof of isolation. Legacy keys
   `sandbox_build_hash`/`sandbox_destruction_hash` are kept for the
   runner/Broadcaster/DB, with `*_record_hash` aliases. Logs state
   how many trials actually executed; a PoC that was not executed
   produces zero trial records, not three fabricated failures.

Known limits (stated, not hidden): without a container/VM this is
not kernel filesystem isolation. In fallback mode (no net namespace)
the guard runs inside the untrusted interpreter, so native code or
interpreter-internal tricks that bypass the guard could still reach
the network or same-uid files; the import/exec/open blocks raise
that bar but do not eliminate it. Same-uid PoC code could in
principle read other same-uid files if it bypasses the open guard
(root parents drop to `nobody`, which closes that). A child that
escapes its process group via native code could outlive the timeout
kill. Container isolation with a pinned image remains the follow-up
if a workflow change is approved.
"""

import ast
import asyncio
import hashlib
import json
import math
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone

try:
    import resource
except ImportError:  # non-POSIX (e.g. Windows dev): no rlimits
    resource = None
try:
    import pwd
except ImportError:
    pwd = None

AGENT_ID = 8
AGENT_NAME = "B2 Watchdog"

# Simulation PoCs get NO network: the allowlist is empty by design.
# Kept as a name for backward compatibility with older consumers.
ALLOWED_NETWORK_HOSTS = frozenset()


def _allowed_network_hosts():
    """Deprecated: simulation PoCs may reach no hosts at all."""
    return set()


TRIAL_TIMEOUT_SECONDS = 30
TRIAL_COUNT = 3
MAX_POC_BYTES = 256 * 1024
MAX_OUTPUT_BYTES = 256 * 1024          # per stream, stored + counted
MAX_TRIAL_DIR_BYTES = 64 * 1024 * 1024  # writable work dir cap
MEMORY_LIMIT_BYTES = 1024 * 1024 * 1024
FILE_SIZE_LIMIT_BYTES = 16 * 1024 * 1024
STACK_LIMIT_BYTES = 64 * 1024 * 1024
OPEN_FILES_LIMIT = 64
PROCESS_LIMIT = 128
_KILL_GRACE_SECONDS = 1.0
_DIR_POLL_SECONDS = 0.5

_EVM_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_SIM_VALUE_RE = re.compile(r"^\s*SIM_VALUE\s+(\{.*\})\s*$")
_SIM_VALUE_KINDS = {"wei", "lamports", "token_units", "price_feed",
                    "raw_uint256"}
_TRACEBACK_MARKERS = (
    "Traceback (most recent call last):",
    "During handling of the above exception",
    "The above exception was the direct cause",
)

# Exact environment keys a PoC may see. Anything else is a bug.
_ENV_ALLOWLIST = frozenset({
    "PATH", "PYTHONPATH", "PYTHONDONTWRITEBYTECODE", "PYTHONNOUSERSITE",
    "PYTHONSAFEPATH", "PYTHONHASHSEED", "HOME", "TMPDIR", "LANG",
    "LC_ALL", "TZ", "BBB_WATCHDOG_WORKDIR", "BBB_WATCHDOG_GUARDDIR",
    "BBB_WATCHDOG_POCDIR", "BBB_WATCHDOG_NETWORK",
})


def _sitecustomize_source(allowed_hosts=None):
    """In-process guard installed per trial (read-only guard dir).

    `allowed_hosts` is accepted for signature compatibility and
    ignored: no host is allowed. The guard is defense-in-depth; see
    the module docstring for its stated limits.
    """
    return '''"""
Watchdog sandbox guard (installed by Agent 8, Fix19).

Simulation PoCs get no network, no subprocesses, and filesystem
access only inside their fresh per-trial work dir (plus read-only
Python prefix / guard / PoC dirs). Imported automatically at
interpreter startup because the guard dir is on PYTHONPATH.
"""
import builtins
import io
import os
import socket
import sys

_WORK = os.path.realpath(os.environ.get("BBB_WATCHDOG_WORKDIR", ""))
_GUARD = os.path.realpath(os.environ.get("BBB_WATCHDOG_GUARDDIR", ""))
_POCDIR = os.path.realpath(os.environ.get("BBB_WATCHDOG_POCDIR", ""))
_READ_ROOTS = tuple(
    os.path.realpath(p) for p in
    (sys.prefix, sys.base_prefix, _GUARD, _POCDIR, _WORK) if p)


def _blocked(what):
    raise PermissionError("blocked by Watchdog sandbox: " + what)


def _resolve(path):
    if isinstance(path, int):
        return None
    try:
        path = os.fspath(path)
    except TypeError:
        return None
    if isinstance(path, bytes):
        path = os.fsdecode(path)
    if not os.path.isabs(path):
        path = os.path.join(os.getcwd(), path)
    return os.path.realpath(path)


def _under(path, roots):
    if path is None:
        return False
    for root in roots:
        if path == root or path.startswith(root + os.sep):
            return True
    return False


_orig_open = builtins.open


def _guarded_open(file, mode="r", *args, _orig=_orig_open, **kwargs):
    path = _resolve(file)
    if any(c in str(mode) for c in "wax+"):
        if not _under(path, (_WORK,)):
            _blocked("write outside trial work dir: %r" % (file,))
    elif not _under(path, _READ_ROOTS):
        _blocked("read outside sandbox roots: %r" % (file,))
    return _orig(file, mode, *args, **kwargs)


builtins.open = _guarded_open
io.open = _guarded_open

_orig_os_open = os.open


def _guarded_os_open(path, flags, mode=0o777, *, dir_fd=None,
                     _orig=_orig_os_open):
    if dir_fd is not None:
        _blocked("os.open with dir_fd")
    resolved = _resolve(path)
    writing = bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT
                            | os.O_TRUNC | os.O_APPEND))
    if writing:
        if not _under(resolved, (_WORK,)):
            _blocked("os.open write outside trial work dir: %r" % (path,))
    elif not _under(resolved, _READ_ROOTS):
        _blocked("os.open read outside sandbox roots: %r" % (path,))
    return _orig(path, flags, mode)


os.open = _guarded_os_open

_orig_listdir = os.listdir
_orig_scandir = os.scandir


def _guarded_listdir(path=".", _orig=_orig_listdir):
    if not _under(_resolve(path), _READ_ROOTS):
        _blocked("listdir outside sandbox roots: %r" % (path,))
    return _orig(path)


def _guarded_scandir(path=".", _orig=_orig_scandir):
    if not _under(_resolve(path), _READ_ROOTS):
        _blocked("scandir outside sandbox roots: %r" % (path,))
    return _orig(path)


os.listdir = _guarded_listdir
os.scandir = _guarded_scandir

_orig_chdir = os.chdir


def _guarded_chdir(path, _orig=_orig_chdir):
    if not _under(_resolve(path), (_WORK,)):
        _blocked("chdir outside trial work dir: %r" % (path,))
    return _orig(path)


os.chdir = _guarded_chdir

# No network at all: no sockets, no DNS, no connections.
def _no_network(*args, **kwargs):
    raise OSError("network blocked by Watchdog sandbox: "
                  "simulation PoCs get no network")


socket.socket = _no_network
if hasattr(socket, "SocketType"):
    socket.SocketType = _no_network
for _name in ("create_connection", "getaddrinfo", "gethostbyname",
              "gethostbyname_ex", "gethostbyaddr", "getnameinfo",
              "socketpair", "fromfd", "fromshare"):
    if hasattr(socket, _name):
        setattr(socket, _name, _no_network)

# No escaping into another process / process group, no killing
# other processes, no tampering with read-only PoC/guard files.
for _name in ("system", "popen", "posix_spawn", "posix_spawnp",
              "fork", "forkpty", "setsid", "setpgid", "kill",
              "killpg", "chmod", "lchmod", "chown", "lchown",
              "setuid", "setgid", "setgroups", "seteuid", "setegid",
              "setreuid", "setregid", "initgroups",
              "mknod", "mkfifo", "link", "symlink", "rename",
              "replace", "remove", "unlink", "rmdir", "removedirs",
              "truncate"):
    if hasattr(os, _name):
        setattr(os, _name,
                (lambda n: lambda *a, **k: _blocked("os." + n))(_name))
for _name in list(vars(os)):
    if _name.startswith("exec") or _name.startswith("spawn"):
        setattr(os, _name,
                (lambda n: lambda *a, **k: _blocked("os." + n))(_name))

# Block imports that would bypass the guard. Legitimate simulation
# PoCs import only math/json/decimal/hashlib/typing (source_analysis
# SIM_ALLOWED_IMPORTS); stdlib internals of those are unaffected.
_BLOCKED_IMPORTS = frozenset({
    "socket", "_socket", "ssl", "_ssl", "subprocess", "_subprocess",
    "ctypes", "_ctypes", "urllib", "http", "ftplib", "smtplib",
    "poplib", "imaplib", "telnetlib", "webbrowser", "multiprocessing",
    "pty", "asyncio", "importlib", "gc", "inspect", "code",
    "codeop",
})


class _GuardFinder:
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split(".")[0] in _BLOCKED_IMPORTS:
            raise ImportError(
                "blocked by Watchdog sandbox: import " + fullname)
        return None


sys.meta_path.insert(0, _GuardFinder())

# Patch preloaded C modules in place (blocking/purging _io breaks
# stdlib imports) so sys.modules lookups cannot retrieve originals.
try:
    import _io
    _io.open = _guarded_open
    _io.FileIO = lambda *a, **k: _blocked("_io.FileIO")
    del _io
except Exception:
    pass
try:
    import _socket
    for _name in ("socket", "getaddrinfo", "gethostbyname",
                  "gethostbyaddr", "getnameinfo", "socketpair",
                  "fromfd"):
        if hasattr(_socket, _name):
            setattr(_socket, _name, _no_network)
    del _socket
except Exception:
    pass
if "importlib" in sys.modules:
    # reload(os) would restore unpatched os functions.
    sys.modules["importlib"].reload = \
        lambda *a, **k: _blocked("importlib.reload")

# Purge preloaded dangerous modules so PoC code cannot retrieve
# them via sys.modules; re-import is blocked by the finder above.
for _name in list(sys.modules):
    if _name.split(".")[0] in _BLOCKED_IMPORTS:
        del sys.modules[_name]

# Scrub originals from this guard module's namespace: PoC code can
# reach sys.modules["sitecustomize"], so nothing sensitive may
# remain in its globals (guarded functions hold originals as
# closure defaults, not globals).
for _name in ("_orig_open", "_orig_os_open", "_orig_listdir",
              "_orig_scandir", "_orig_chdir", "socket"):
    globals().pop(_name, None)
'''


_GUARD_SOURCE = _sitecustomize_source()
_GUARD_SHA256 = hashlib.sha256(_GUARD_SOURCE.encode("utf-8")).hexdigest()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _canonical_hash(record: dict) -> str:
    return hashlib.sha256(
        json.dumps(record, sort_keys=True, separators=(",", ":"),
                   default=str).encode("utf-8")).hexdigest()


# ---------------------------------------------------------------- scope

def _normalize_id(value):
    """Scope ID comparison key: EVM addresses case-insensitive;
    Solana program IDs and every other ID case-sensitive, exact."""
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value:
        return None
    if _EVM_ADDRESS_RE.match(value):
        return value.lower()
    return value


def validate_target_scope(bounty_metadata: dict, repo_url: str,
                          addresses: list = None,
                          contract_address: str = "",
                          program_id: str = "") -> bool:
    """True ONLY on membership in a published in-scope list.

    Fix19 fail-closed: no list, or a list but no target
    contract_address/program_id, or a target not on the list, all
    return False. A repo URL is not scope evidence and is ignored.
    EVM addresses compare case-insensitively; Solana program IDs
    compare case-sensitively.
    """
    if not isinstance(addresses, (list, tuple)):
        return False
    in_scope = {_normalize_id(a) for a in addresses}
    in_scope.discard(None)
    if not in_scope:
        return False
    targets = [t for t in (contract_address, program_id)
               if isinstance(t, str) and t.strip()]
    if not targets:
        return False
    return all(_normalize_id(t) in in_scope for t in targets)


def _normalize_repo_path(value):
    """Repo-relative path key, or None for absolute/traversing paths."""
    if not isinstance(value, str):
        return None
    path = value.strip().replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    if not path or path.startswith("/") or ".." in path.split("/"):
        return None
    return path.rstrip("/")


def validate_repo_scope(bounty_metadata: dict, repo_url: str,
                        repo_commit: str, in_scope_paths: list = None,
                        target_file: str = "") -> bool:
    """True ONLY on pinned-commit repo scope (Fix29).

    Requires all of: a github.com owner/repo URL, a pinned full
    40-hex commit (a branch name or short SHA is not a pin), and a
    target file that is an in-scope path fetched at that commit
    (exact file, or under an explicit in-scope directory). No
    contract address is required on this basis."""
    if not isinstance(repo_url, str) or not re.fullmatch(
            r"https://github\.com/[\w.-]+/[\w.-]+?(?:\.git)?/?",
            repo_url.strip()):
        return False
    if not isinstance(repo_commit, str) or not re.fullmatch(
            r"[0-9a-fA-F]{40}", repo_commit.strip()):
        return False
    target = _normalize_repo_path(target_file)
    if not target or not isinstance(in_scope_paths, (list, tuple)):
        return False
    for entry in in_scope_paths:
        scoped = _normalize_repo_path(entry)
        if scoped and (target == scoped
                       or target.startswith(scoped + "/")):
            return True
    return False


def _collect_repo_scope(payload: dict) -> dict:
    """Repo-scope evidence from structured intake fields.

    Trusted provenance: target/intel dicts built by target_intake +
    runner (repo_url + repo_commit + source_files fetched at that
    commit; analysis.target_file names the audited file)."""
    sources = []
    for key in ("target", "intel", "bounty"):
        value = payload.get(key)
        if isinstance(value, dict):
            sources.append(value)
    repo_url = ""
    repo_commit = ""
    target_file = ""
    in_scope_paths = []
    for src in sources + [payload]:
        if not repo_url and isinstance(src.get("repo_url"), str):
            repo_url = src["repo_url"].strip()
        for key in ("repo_commit", "pinned_commit", "target_commit",
                    "commit"):
            if not repo_commit and isinstance(src.get(key), str) \
                    and src[key].strip():
                repo_commit = src[key].strip()
        if not target_file and isinstance(src.get("target_file"), str):
            target_file = src["target_file"].strip()
        analysis = src.get("analysis")
        if not target_file and isinstance(analysis, dict) \
                and isinstance(analysis.get("target_file"), str):
            target_file = analysis["target_file"].strip()
        for key in ("in_scope_paths", "scope_paths", "in_scope_files"):
            value = src.get(key)
            if isinstance(value, (list, tuple)):
                for entry in value:
                    if isinstance(entry, str) and entry.strip() \
                            and entry.strip() not in in_scope_paths:
                        in_scope_paths.append(entry.strip())
        repo_data = src.get("repo_data")
        file_lists = [src.get("source_files")]
        if isinstance(repo_data, dict):
            file_lists.append(repo_data.get("source_files"))
            if not repo_commit and isinstance(
                    repo_data.get("repo_commit"), str):
                repo_commit = repo_data["repo_commit"].strip()
        for files in file_lists:
            if isinstance(files, (list, tuple)):
                for entry in files:
                    path = entry.get("path") if isinstance(entry, dict) \
                        else entry
                    if isinstance(path, str) and path.strip() \
                            and path.strip() not in in_scope_paths:
                        in_scope_paths.append(path.strip())
    return {
        "repo_url": repo_url,
        "repo_commit": repo_commit,
        "target_file": target_file,
        "in_scope_paths": in_scope_paths,
        "verified": validate_repo_scope(
            payload.get("bounty") or {}, repo_url, repo_commit,
            in_scope_paths, target_file),
    }


def _collect_scope(payload: dict):
    """(in_scope_ids, target_ids, error) from structured intake fields.

    Trusted provenance: target/intel dicts built by target_intake +
    runner. in_scope_addresses is the published list;
    contract_addresses/program_ids are intake-derived subsets of the
    published scope assets (Solana program IDs never land in
    in_scope_addresses, so they must count or Solana can never run).
    Repo URLs and free-text scope are NOT evidence.
    """
    sources = []
    for key in ("target", "intel", "bounty"):
        value = payload.get(key)
        if isinstance(value, dict):
            sources.append(value)
    in_scope, targets = [], []
    for src in sources[:2]:  # target, intel: target identity lives here
        for key in ("contract_address", "program_id", "target_address"):
            value = src.get(key)
            if value is None or value == "":
                continue
            if not isinstance(value, str):
                return [], [], (f"Scope violation: {key} is not a string; "
                                "refusing to execute")
            if value.strip() and value.strip() not in targets:
                targets.append(value.strip())
    for src in sources:
        for key in ("in_scope_addresses", "in_scope_program_ids",
                    "contract_addresses", "program_ids"):
            value = src.get(key)
            if value is None:
                continue
            if not isinstance(value, (list, tuple)):
                return [], [], (f"Scope violation: {key} is not a list; "
                                "refusing to execute")
            for entry in value:
                if isinstance(entry, str) and entry.strip() \
                        and entry.strip() not in in_scope:
                    in_scope.append(entry.strip())
    return in_scope, targets, ""


# ------------------------------------------------------- child process

def _scrubbed_poc_env(guard_dir: str, poc_dir: str, work_dir: str) -> dict:
    """Allowlist environment built from scratch. No secret is ever
    inherited; PATH points nowhere so bare command names resolve to
    nothing."""
    env = {
        "PATH": "/nonexistent",
        "PYTHONPATH": guard_dir,
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "PYTHONSAFEPATH": "1",
        "PYTHONHASHSEED": "0",
        "HOME": work_dir,
        "TMPDIR": work_dir,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TZ": "UTC",
        "BBB_WATCHDOG_WORKDIR": work_dir,
        "BBB_WATCHDOG_GUARDDIR": guard_dir,
        "BBB_WATCHDOG_POCDIR": poc_dir,
        "BBB_WATCHDOG_NETWORK": "none",
    }
    assert set(env) <= _ENV_ALLOWLIST
    return env


def _drop_uid():
    """(uid, gid) to drop to when parent is root, else None.

    Operator/test toggles are read from the PARENT environment only
    and never passed to the child."""
    if os.environ.get("BBB_WATCHDOG_DISABLE_UID_DROP") == "1":
        return None
    if pwd is None or not hasattr(os, "geteuid") or os.geteuid() != 0:
        return None
    try:
        entry = pwd.getpwnam("nobody")
    except (KeyError, OSError):
        return None
    return entry.pw_uid, entry.pw_gid


def _apply_child_limits(timeout_seconds: float, drop_uid: bool = True):
    """preexec_fn: umask, rlimits (soft == hard), optional uid drop.
    With a network namespace the drop happens in the bootstrap AFTER
    namespace creation (dropping first breaks user-namespace setup
    on AppArmor-restricted hosts, and a one-uid user namespace
    cannot drop to nobody inside it)."""
    drop = _drop_uid() if drop_uid else None

    def _preexec():
        os.umask(0o077)
        if resource is not None:
            cpu = max(1, math.ceil(timeout_seconds))
            limits = [
                (resource.RLIMIT_CPU, cpu),
                (resource.RLIMIT_AS, MEMORY_LIMIT_BYTES),
                (resource.RLIMIT_FSIZE, FILE_SIZE_LIMIT_BYTES),
                (resource.RLIMIT_STACK, STACK_LIMIT_BYTES),
                (resource.RLIMIT_NOFILE, OPEN_FILES_LIMIT),
                (resource.RLIMIT_CORE, 0),
            ]
            if hasattr(resource, "RLIMIT_NPROC"):
                limits.append((resource.RLIMIT_NPROC, PROCESS_LIMIT))
            for what, value in limits:
                try:
                    resource.setrlimit(what, (value, value))
                except (ValueError, OSError):
                    pass
        if drop is not None:
            uid, gid = drop
            os.setgroups([])
            os.setgid(gid)
            os.setuid(uid)

    return _preexec


# Parent-controlled bootstrap run inside the network namespace with
# -S (no site, so the guard is not loaded yet): drop to nobody when
# root, then exec the PoC interpreter, which loads the guard via
# PYTHONPATH sitecustomize. argv[1] is the PoC path, or --probe.
_BOOTSTRAP = (
    "import os, sys\n"
    "if os.geteuid() == 0:\n"
    "    os.setgroups([]); os.setgid(65534); os.setuid(65534)\n"
    "if sys.argv[1] == '--probe':\n"
    "    os.execv(sys.executable, [sys.executable, '-B', '-s', '-c', 'pass'])\n"
    "os.execv(sys.executable, [sys.executable, '-B', '-s', sys.argv[1]])\n"
)

_NETNS_PREFIX_CACHE = {"probed": False, "prefix": None}


def _netns_prefix():
    """`unshare` network-namespace prefix if the host permits it
    under the exact trial configuration, else None (guard fallback).
    Root parent: --net --ipc (bootstrap then drops to nobody, so
    both kernel network isolation and separate uid). Non-root
    (GitHub Actions): --user --map-current-user --net --ipc (uid
    stays the runner uid; separate uid is not available there).
    Probed once per process; failure is a recorded limitation."""
    if os.environ.get("BBB_WATCHDOG_DISABLE_NETNS") == "1":
        return None
    if _NETNS_PREFIX_CACHE["probed"]:
        return _NETNS_PREFIX_CACHE["prefix"]
    prefix = None
    unshare = shutil.which("unshare") if os.name == "posix" else None
    if unshare:
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            candidate = [unshare, "--net", "--ipc"]
        else:
            candidate = [unshare, "--user", "--map-current-user",
                         "--net", "--ipc"]
        try:
            probe = subprocess.run(
                candidate + [os.path.realpath(sys.executable), "-B", "-s", "-S", "-c",
                             _BOOTSTRAP, "--probe"],
                stdin=subprocess.DEVNULL, capture_output=True,
                timeout=5, env={"PATH": "/nonexistent"},
                preexec_fn=_apply_child_limits(5, drop_uid=False)
                if os.name == "posix" else None)
            if probe.returncode == 0:
                prefix = candidate
        except Exception:
            prefix = None
    _NETNS_PREFIX_CACHE.update(probed=True, prefix=prefix)
    return prefix


def _containment_record() -> dict:
    netns = _netns_prefix() is not None
    drop = _drop_uid() is not None
    limitations = []
    if not netns:
        limitations.append(
            "no network namespace on this host: network block is the "
            "in-process guard only, bypassable by native code that "
            "evades the import/exec blocks")
    if not drop:
        limitations.append(
            "no separate uid (non-root parent): PoC runs as the "
            "runner uid; filesystem isolation is the open guard + "
            "read-only PoC/guard dirs, not kernel isolation")
    limitations.append(
        "no container/VM: not kernel filesystem isolation; a child "
        "escaping its process group via native code could outlive "
        "the timeout kill")
    return {
        "network": ("none (kernel network namespace + in-process guard)"
                    if netns else
                    "none intended (in-process guard only)"),
        "network_namespace": netns,
        "separate_uid": drop,
        "env": "scrubbed allowlist, no secrets, no ALCHEMY_API_KEY",
        "env_keys": sorted(_ENV_ALLOWLIST),
        "fresh_dir_per_trial": True,
        "poc_read_only": True,
        "guard_outside_writable_dir": True,
        "limits": {
            "timeout_seconds": TRIAL_TIMEOUT_SECONDS,
            "memory_bytes": MEMORY_LIMIT_BYTES,
            "file_size_bytes": FILE_SIZE_LIMIT_BYTES,
            "output_bytes_per_stream": MAX_OUTPUT_BYTES,
            "trial_dir_bytes": MAX_TRIAL_DIR_BYTES,
            "open_files": OPEN_FILES_LIMIT,
            "processes": PROCESS_LIMIT,
        },
        "limitations": limitations,
    }


def _terminate_process_group(proc) -> None:
    """SIGTERM the whole process group, grace, then SIGKILL."""
    if proc.poll() is not None:
        # Leader exited; still try to reap leftover group members.
        pass
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGTERM)
        else:
            proc.terminate()
    except (ProcessLookupError, PermissionError, OSError):
        pass
    try:
        proc.wait(timeout=_KILL_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        pass
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
    except (ProcessLookupError, PermissionError, OSError):
        pass
    try:
        proc.wait(timeout=_KILL_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        pass


class _CappedReader(threading.Thread):
    """Drain a pipe counting total bytes, storing at most the cap."""

    def __init__(self, stream, cap):
        super().__init__(daemon=True)
        self._fd = stream.fileno()
        self._cap = cap
        self.data = bytearray()
        self.total = 0
        self.exceeded = False

    def run(self):
        try:
            while True:
                chunk = os.read(self._fd, 65536)
                if not chunk:
                    break
                self.total += len(chunk)
                if self.total > self._cap:
                    self.exceeded = True
                room = self._cap - len(self.data)
                if room > 0:
                    self.data.extend(chunk[:room])
        except OSError:
            pass


def _dir_size_bytes(root: str, cap: int) -> int:
    total, seen = 0, 0
    stack = [root]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    seen += 1
                    if seen > 10000:
                        return cap + 1
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        else:
                            total += entry.stat(
                                follow_symlinks=False).st_size
                    except OSError:
                        continue
                    if total > cap:
                        return total
        except OSError:
            continue
    return total


def _poc_has_assert(poc_script: str) -> bool:
    try:
        tree = ast.parse(poc_script)
    except (SyntaxError, ValueError):
        return False
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert):
            return True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                and node.func.id == "assertTrue":
            return True
    return False


def _sim_value_evidence(stdout: str) -> dict:
    valid, invalid = 0, 0
    for line in stdout.splitlines():
        match = _SIM_VALUE_RE.match(line)
        if not match:
            continue
        try:
            data = json.loads(match.group(1))
        except (json.JSONDecodeError, ValueError):
            invalid += 1
            continue
        value = data.get("value") if isinstance(data, dict) else None
        if isinstance(data, dict) \
                and data.get("kind") in _SIM_VALUE_KINDS \
                and type(value) is int and value > 0:
            valid += 1
        else:
            invalid += 1
    return {"valid_sim_value_lines": valid,
            "invalid_sim_value_lines": invalid}


def _write_readonly(path: str, content: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
    try:
        os.write(fd, content.encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(path, 0o444)


def _remove_tree(path: str) -> bool:
    def _onerror(func, target, _exc):
        try:
            os.chmod(target, 0o700)
            func(target)
        except OSError:
            pass

    if not os.path.lexists(path):
        return True
    shutil.rmtree(path, onerror=_onerror)
    return not os.path.lexists(path)


def _run_one_trial(sandbox_root: str, poc_script: str, trial_no: int,
                   poc_sha256: str) -> dict:
    """Execute the PoC once in a brand-new trial dir, then destroy
    that dir. The next trial's dir does not exist yet, so this trial
    cannot tamper with it."""
    start = time.monotonic()
    base = {"trial": trial_no, "executed": False, "exit_code": 1,
            "stdout": "", "stderr": "", "execution_time_ms": 0,
            "passed": False, "agreed": False, "fail_reasons": []}
    trial_dir = tempfile.mkdtemp(prefix=f"trial{trial_no}-",
                                 dir=sandbox_root)
    try:
        guard_dir = os.path.join(trial_dir, "guard")
        poc_dir = os.path.join(trial_dir, "readonly")
        work_dir = os.path.join(trial_dir, "work")
        for path in (guard_dir, poc_dir, work_dir):
            os.mkdir(path, 0o700)
        _write_readonly(os.path.join(guard_dir, "sitecustomize.py"),
                        _GUARD_SOURCE)
        poc_path = os.path.join(poc_dir, "exploit_poc.py")
        _write_readonly(poc_path, poc_script)
        # Hash-verify exactly what will execute, before spawn.
        with open(poc_path, "rb") as fh:
            if hashlib.sha256(fh.read()).hexdigest() != poc_sha256:
                base["fail_reasons"] = ["PoC hash mismatch before spawn; "
                                        "not executed"]
                return base
        with open(os.path.join(guard_dir, "sitecustomize.py"), "rb") as fh:
            if hashlib.sha256(fh.read()).hexdigest() != _GUARD_SHA256:
                base["fail_reasons"] = ["guard hash mismatch before spawn; "
                                        "not executed"]
                return base
        drop = _drop_uid()
        if drop is not None:
            os.chown(work_dir, drop[0], drop[1])
        os.chmod(work_dir, 0o700)
        os.chmod(guard_dir, 0o555)
        os.chmod(poc_dir, 0o555)
        os.chmod(trial_dir, 0o555)

        netns = _netns_prefix()
        if netns:
            command = netns + [os.path.realpath(sys.executable), "-B", "-s", "-S", "-c",
                               _BOOTSTRAP, poc_path]
        else:
            command = [os.path.realpath(sys.executable), "-B", "-s", poc_path]
        timeout = TRIAL_TIMEOUT_SECONDS
        try:
            proc = subprocess.Popen(
                command, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                cwd=work_dir,
                env=_scrubbed_poc_env(guard_dir, poc_dir, work_dir),
                start_new_session=(os.name == "posix"),
                preexec_fn=_apply_child_limits(
                    timeout, drop_uid=netns is None)
                if os.name == "posix" else None)
        except Exception as exc:  # spawn failure: structured, no crash
            base["fail_reasons"] = [f"spawn failed: {exc}"]
            return base
        base["executed"] = True
        out_reader = _CappedReader(proc.stdout, MAX_OUTPUT_BYTES)
        err_reader = _CappedReader(proc.stderr, MAX_OUTPUT_BYTES)
        out_reader.start()
        err_reader.start()
        deadline = start + timeout
        timed_out = output_exceeded = dir_exceeded = False
        exited_at = None
        last_dir_poll = 0.0
        while True:
            now = time.monotonic()
            if proc.poll() is not None and exited_at is None:
                exited_at = now
            if out_reader.exceeded or err_reader.exceeded:
                output_exceeded = True
                _terminate_process_group(proc)
                break
            if exited_at is not None and not out_reader.is_alive() \
                    and not err_reader.is_alive():
                break
            if now >= deadline:
                # Still running, or leader done but pipes held open
                # by grandchildren past the deadline: timeout breach.
                timed_out = True
                _terminate_process_group(proc)
                break
            if exited_at is not None:
                if now - exited_at > 2.0:
                    # Background grandchildren holding pipes: kill group.
                    _terminate_process_group(proc)
                    break
            elif now - last_dir_poll >= _DIR_POLL_SECONDS:
                last_dir_poll = now
                if _dir_size_bytes(work_dir, MAX_TRIAL_DIR_BYTES) \
                        > MAX_TRIAL_DIR_BYTES:
                    dir_exceeded = True
                    _terminate_process_group(proc)
                    break
            time.sleep(0.02)
        try:
            proc.wait(timeout=_KILL_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            _terminate_process_group(proc)
        out_reader.join(timeout=2)
        err_reader.join(timeout=2)
        # No leftover group members after a normal exit either.
        if os.name == "posix":
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                pass
        stdout = bytes(out_reader.data).decode("utf-8", "replace")
        stderr = bytes(err_reader.data).decode("utf-8", "replace")
        exit_code = 124 if timed_out else proc.returncode
        if exit_code is None:
            exit_code = 1
        evidence = _sim_value_evidence(stdout)
        evidence["poc_has_assert"] = _poc_has_assert(poc_script)
        fail_reasons = []
        if timed_out:
            fail_reasons.append(
                f"timeout after {timeout}s (process group killed)")
        if output_exceeded:
            fail_reasons.append(
                f"output exceeded {MAX_OUTPUT_BYTES} bytes per stream "
                "(process group killed)")
        if dir_exceeded:
            fail_reasons.append(
                f"trial work dir exceeded {MAX_TRIAL_DIR_BYTES} bytes "
                "(process group killed)")
        if exit_code != 0:
            fail_reasons.append(f"exit_code={exit_code}")
        if any(marker in stderr for marker in _TRACEBACK_MARKERS):
            fail_reasons.append("traceback in stderr")
        if evidence["valid_sim_value_lines"] < 1:
            fail_reasons.append(
                "no valid SIM_VALUE evidence line in stdout "
                "(typed kind, integer value > 0 required)")
        if not evidence["poc_has_assert"]:
            fail_reasons.append("no assert/assertTrue in PoC source")
        passed = not fail_reasons
        return {
            "trial": trial_no, "executed": True,
            "exit_code": exit_code, "stdout": stdout, "stderr": stderr,
            "execution_time_ms": round(
                (time.monotonic() - start) * 1000, 2),
            "passed": passed, "agreed": passed,
            "evidence": evidence, "fail_reasons": fail_reasons,
            "stdout_bytes_total": out_reader.total,
            "stderr_bytes_total": err_reader.total,
            "stdout_truncated": out_reader.exceeded,
            "stderr_truncated": err_reader.exceeded,
            "timed_out": timed_out,
        }
    finally:
        try:
            os.chmod(trial_dir, 0o700)
        except OSError:
            pass
        _remove_tree(trial_dir)


def verify_poc_execution(sandbox_path: str, poc_script: str) -> dict:
    """Execute the PoC THREE times, each in a fresh trial dir inside
    `sandbox_path`. Returns a single-trial-shaped dict for backward
    compatibility PLUS `triple_run_results` (what the Boss verifies).

    An empty/oversized/non-string PoC is NOT executed and produces
    zero trial records — never fabricated failures.
    """
    if not isinstance(poc_script, str) or not poc_script.strip():
        return {"exit_code": 1, "stdout": "", "stderr": "",
                "execution_time_ms": 0, "passed": False, "agreed": False,
                "triple_run_results": [], "trials_passed": 0,
                "executed_trials": 0,
                "error": "Empty PoC: nothing to execute"}
    if len(poc_script.encode("utf-8")) > MAX_POC_BYTES:
        return {"exit_code": 1, "stdout": "", "stderr": "",
                "execution_time_ms": 0, "passed": False, "agreed": False,
                "triple_run_results": [], "trials_passed": 0,
                "executed_trials": 0,
                "error": f"PoC exceeds {MAX_POC_BYTES} bytes; not executed"}
    poc_sha256 = _sha256_text(poc_script)
    trials = [_run_one_trial(sandbox_path, poc_script, n, poc_sha256)
              for n in range(1, TRIAL_COUNT + 1)]
    trials_passed = sum(1 for t in trials if t["passed"])
    executed = sum(1 for t in trials if t["executed"])
    print(f"[{AGENT_NAME}] Executed PoC {executed} time(s): "
          f"{trials_passed}/{TRIAL_COUNT} trials passed "
          f"(exit 0 + SIM_VALUE/assert evidence required).")
    first = trials[0]
    return {**first, "triple_run_results": trials,
            "trials_passed": trials_passed, "executed_trials": executed,
            "poc_sha256": poc_sha256, "guard_sha256": _GUARD_SHA256}


# ------------------------------------------------------------- sandbox

def initialize_isolated_sandbox(repo_url: str) -> tuple:
    """Create the per-run sandbox root. Returns (path, record_hash)
    where record_hash is sha256 of the manifest file actually
    written (guard hash, limits, network=none) — a content record,
    not a proof of isolation."""
    sandbox_path = tempfile.mkdtemp(prefix="bbb_sandbox_")
    # Execute-only for a dropped-uid child to traverse; not listable.
    os.chmod(sandbox_path, 0o711 if _drop_uid() else 0o700)
    manifest = {
        "sandbox_id": os.path.basename(sandbox_path),
        "repo_url": repo_url or "",
        "guard_sha256": _GUARD_SHA256,
        "network": "none",
        "env_keys": sorted(_ENV_ALLOWLIST),
        "limits": _containment_record()["limits"],
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    manifest_bytes = json.dumps(manifest, sort_keys=True).encode("utf-8")
    with open(os.path.join(sandbox_path, "manifest.json"), "wb") as fh:
        fh.write(manifest_bytes)
    build_record_hash = hashlib.sha256(manifest_bytes).hexdigest()
    print(f"[{AGENT_NAME}] Sandbox root created: {sandbox_path} "
          f"(network: none, env: scrubbed allowlist, "
          f"fresh dir per trial)")
    print(f"[{AGENT_NAME}] Sandbox build record hash "
          f"(manifest content, not proof of isolation): "
          f"{build_record_hash[:16]}...")
    return sandbox_path, build_record_hash


def destroy_isolated_sandbox(sandbox_path: str) -> tuple:
    """Remove a sandbox root created by initialize_isolated_sandbox.
    Refuses arbitrary paths. Returns (success, record_hash) where
    the hash commits to the manifest hash + verified absence — a
    destruction record, not a proof beyond that check."""
    if not isinstance(sandbox_path, str) or not sandbox_path:
        return False, ""
    real = os.path.realpath(sandbox_path)
    temp_root = os.path.realpath(tempfile.gettempdir())
    if os.path.dirname(real) != temp_root \
            or not os.path.basename(real).startswith("bbb_sandbox_") \
            or os.path.islink(sandbox_path):
        print(f"[{AGENT_NAME}] Refusing to destroy non-sandbox path: "
              f"{sandbox_path}")
        return False, ""
    manifest_hash = ""
    try:
        with open(os.path.join(real, "manifest.json"), "rb") as fh:
            manifest_hash = hashlib.sha256(fh.read()).hexdigest()
    except OSError:
        pass
    try:
        os.chmod(real, 0o700)
    except OSError:
        pass
    destroyed = _remove_tree(real)
    if not destroyed or os.path.lexists(real):
        print(f"[{AGENT_NAME}] Sandbox destruction FAILED: {real}")
        return False, ""
    record_hash = _canonical_hash({
        "sandbox_id": os.path.basename(real),
        "manifest_sha256": manifest_hash,
        "verified_absent": True,
        "destroyed_at": datetime.now(timezone.utc).isoformat(),
    })
    print(f"[{AGENT_NAME}] Sandbox destroyed and verified absent: "
          f"{real} (record hash {record_hash[:16]}...)")
    return True, record_hash


# Wallet/key material that must never appear in a draft PoC or the
# sandbox. The Watchdog is fleet wallet security: a draft naming
# key material is refused before execution, full stop.
_KEY_MATERIAL_MARKERS = (
    "private_key", "privatekey", "seed_phrase", "mnemonic",
    "eip1559", "sign_transaction", "signtransaction",
    "eth_sendrawtransaction", "send_raw_transaction",
    "keypair.from_secret", "fromsecretkey", "wallet.dat",
    "evidence_signing_key", "neon_connection_string",
    "groq_api_key", "nvidia_api_key", "github_token",
)


def leak_validate_package(fields: dict) -> dict:
    """Watchdog security role (Blade Dec 26): no data leak when
    running the PoC, no public-info leak from the specialist.
    Findings are pattern+field+hash only, values redacted."""
    from core.role_pipeline import watchdog_leak_check
    return watchdog_leak_check(fields)


def security_validate_draft(poc_code: str) -> dict:
    """Agent 8's security decision on a specialist draft (3-8):
    no network, no keys/wallet material, no subprocess. Refusal is
    a containment outcome (UNSURE/MORE_RESEARCH), never a denial."""
    text = str(poc_code or "").lower()
    hits = [m for m in _KEY_MATERIAL_MARKERS if m in text]
    net_hits = [m for m in ("import socket", "urllib", "requests.",
                            "http.client", "subprocess", "os.system")
                if m in text]
    ok = not hits and not net_hits
    return {
        "agent_id": AGENT_ID, "agent_name": AGENT_NAME,
        "security_validated": ok,
        "fleet2_outcome_if_refused": "MORE_RESEARCH_REQUIRED",
        "key_material_markers": hits,
        "network_markers": net_hits,
        "asset_security": {
            "wallet_keys_in_sandbox": False,
            "network": "none",
            "secrets_in_env": False,
        },
        "reason": ("draft carries no key/wallet material and no "
                   "network/subprocess surface" if ok else
                   f"draft refused by Watchdog asset security: "
                   f"key markers={hits} network markers={net_hits}"),
    }



def _scope_verdict(payload: dict) -> dict:
    """Watchdog scope decision only (fail-closed). No execution:
    Blade Dec 26 -- the picking specialist runs its own PoC after
    this gate; Watchdog is leak/scope/draft security + trio seal."""
    payload = payload if isinstance(payload, dict) else {}
    bounty = payload.get("bounty") if isinstance(
        payload.get("bounty"), dict) else {}
    telemetry = payload.get("telemetry") if isinstance(
        payload.get("telemetry"), dict) else {}
    repo_url = bounty.get("repo_url") or telemetry.get("repo_url") or ""
    if not isinstance(repo_url, str):
        repo_url = ""
    poc = payload.get("poc")
    if poc is None:
        poc = payload.get("poc_code")
    if poc is None:
        poc = ""
    in_scope, target_ids, scope_error = _collect_scope(payload)
    repo_scope = _collect_repo_scope(payload)
    if not repo_url:
        repo_url = repo_scope["repo_url"]
    address_verified = bool(
        not scope_error and in_scope and target_ids
        and validate_target_scope(
            bounty, repo_url, in_scope, target_ids[0],
            target_ids[1] if len(target_ids) > 1 else "")
        and all(_normalize_id(t) in {_normalize_id(a) for a in in_scope}
                for t in target_ids))
    scope_verified = False
    scope_basis = None
    if scope_error and not repo_scope["verified"]:
        error, scope_note = scope_error, scope_error
    elif address_verified:
        error = ""
        scope_verified = True
        scope_basis = "address"
        scope_note = (f"Target {target_ids} verified on the published "
                      f"in-scope list ({len(in_scope)} entr"
                      f"{'y' if len(in_scope) == 1 else 'ies'}; EVM "
                      "case-insensitive, Solana case-sensitive).")
    elif repo_scope["verified"]:
        error = ""
        scope_verified = True
        scope_basis = "repo"
        scope_note = (f"Repo scope verified: {repo_scope['target_file']} "
                      f"is an in-scope path of {repo_scope['repo_url']} "
                      f"at pinned commit "
                      f"{repo_scope['repo_commit'][:12]}... "
                      f"({len(repo_scope['in_scope_paths'])} in-scope "
                      "path(s); no contract address required).")
    elif not in_scope:
        error = ("Scope violation: no published in-scope address/program "
                 "list in structured intake fields and no repo scope "
                 "(github repo + pinned 40-hex commit + in-scope "
                 "target path); refusing to execute "
                 "(a repo URL alone is not scope evidence)")
        scope_note = error
    elif not target_ids:
        error = ("Scope violation: in-scope list present but no target "
                 "contract_address/program_id to check against it, "
                 "and no repo scope (pinned commit + in-scope target "
                 "path); refusing to execute")
        scope_note = error
    else:
        error = (f"Scope violation: target {target_ids} is not on the "
                 "program's published in-scope list and no repo scope "
                 "(pinned commit + in-scope target path) verifies it; "
                 "refusing to execute")
        scope_note = error
    if not error:
        if not isinstance(poc, str) or not poc.strip():
            error = "Empty PoC: nothing to execute"
        elif len(poc.encode("utf-8")) > MAX_POC_BYTES:
            error = f"PoC exceeds {MAX_POC_BYTES} bytes; not executed"
    return {
        "repo_url": repo_url, "poc": poc, "error": error or "",
        "scope_verified": scope_verified, "scope_basis": scope_basis,
        "scope_note": scope_note,
        "scope_evidence": {"in_scope_count": len(in_scope),
                           "target_ids": target_ids,
                           "basis": scope_basis,
                           "repo_url": repo_scope["repo_url"],
                           "repo_commit": repo_scope["repo_commit"],
                           "target_file": repo_scope["target_file"],
                           "in_scope_path_count": len(
                               repo_scope["in_scope_paths"])},
    }


def security_gate(payload: dict) -> dict:
    """Watchdog (8) security gate BEFORE specialist execution:
    scope + draft security + leak check. Executes nothing, runs
    no trials -- execution credit belongs to the picking
    specialist (Blade Dec 26)."""
    payload = payload if isinstance(payload, dict) else {}
    verdict = _scope_verdict(payload)
    poc = verdict["poc"] if isinstance(verdict["poc"], str) else ""
    draft = security_validate_draft(poc)
    leak = leak_validate_package({
        "poc_code": poc,
        "draft": payload.get("draft") or "",
        "specialist_output": str(payload.get("specialist_output") or ""),
        "hypothesis": payload.get("hypothesis") or ""})
    errors = []
    if verdict["error"]:
        errors.append(verdict["error"])
    if not draft["security_validated"]:
        errors.append(draft["reason"])
    if not leak["clean"]:
        errors.append("Watchdog leak security blocked specialist "
                      "output: " + ", ".join(
                          f"{f['field']}:{f['pattern']}"
                          for f in leak["findings"]))
    return {
        "agent_id": AGENT_ID, "agent_name": AGENT_NAME,
        "action": "watchdog_security_gate",
        "gate_passed": not errors,
        "error": "; ".join(errors) or None,
        "scope_verified": verdict["scope_verified"],
        "scope_basis": verdict["scope_basis"],
        "scope_note": verdict["scope_note"],
        "scope_evidence": verdict["scope_evidence"],
        "draft_security": draft,
        "leak_check": leak,
        "trials_executed_by_watchdog": 0,
        "execution_credit": "picking_specialist",
        "asset_security": {
            "wallet_keys_in_sandbox": False,
            "network": "none",
            "secrets_in_env": False,
            "scope_fail_closed": True,
            "draft_security": draft,
        },
    }

# ------------------------------------------------------------------ run

async def run(comms=None, context: dict = None) -> dict:
    """Watchdog lifecycle: scope (fail-closed) -> fresh-dir trials
    x3 with no network/secrets -> destroy sandbox. Never raises for
    malformed payloads, scope/empty failures, or comms failures;
    the structured record always returns."""
    payload = context if isinstance(context, dict) else {}
    print(f"[{AGENT_NAME}] Phase 4: SANDBOX EXECUTION Started...")
    bounty = payload.get("bounty") if isinstance(
        payload.get("bounty"), dict) else {}
    telemetry = payload.get("telemetry") if isinstance(
        payload.get("telemetry"), dict) else {}
    repo_url = bounty.get("repo_url") or telemetry.get("repo_url") or ""
    if not isinstance(repo_url, str):
        repo_url = ""
    poc = payload.get("poc")
    if poc is None:
        poc = payload.get("poc_code")
    if poc is None:
        poc = ""

    in_scope, target_ids, scope_error = _collect_scope(payload)
    repo_scope = _collect_repo_scope(payload)
    if not repo_url:
        repo_url = repo_scope["repo_url"]
    # Fix29: two scope bases. Address scope as before; repo scope
    # (pinned commit + in-scope target path) needs no addresses.
    address_verified = bool(
        not scope_error and in_scope and target_ids
        and validate_target_scope(
            bounty, repo_url, in_scope, target_ids[0],
            target_ids[1] if len(target_ids) > 1 else "")
        and all(_normalize_id(t) in {_normalize_id(a) for a in in_scope}
                for t in target_ids))
    scope_verified = False
    scope_basis = None
    if scope_error and not repo_scope["verified"]:
        error, scope_note = scope_error, scope_error
    elif address_verified:
        error = ""
        scope_verified = True
        scope_basis = "address"
        scope_note = (f"Target {target_ids} verified on the published "
                      f"in-scope list ({len(in_scope)} entr"
                      f"{'y' if len(in_scope) == 1 else 'ies'}; EVM "
                      "case-insensitive, Solana case-sensitive).")
    elif repo_scope["verified"]:
        error = ""
        scope_verified = True
        scope_basis = "repo"
        scope_note = (f"Repo scope verified: {repo_scope['target_file']} "
                      f"is an in-scope path of {repo_scope['repo_url']} "
                      f"at pinned commit "
                      f"{repo_scope['repo_commit'][:12]}... "
                      f"({len(repo_scope['in_scope_paths'])} in-scope "
                      "path(s); no contract address required).")
    elif not in_scope:
        error = ("Scope violation: no published in-scope address/program "
                 "list in structured intake fields and no repo scope "
                 "(github repo + pinned 40-hex commit + in-scope "
                 "target path); refusing to execute "
                 "(a repo URL alone is not scope evidence)")
        scope_note = error
    elif not target_ids:
        error = ("Scope violation: in-scope list present but no target "
                 "contract_address/program_id to check against it, "
                 "and no repo scope (pinned commit + in-scope target "
                 "path); refusing to execute")
        scope_note = error
    else:
        error = ("Scope violation: target "
                 f"{target_ids} is not on the program's published "
                 "in-scope list and no repo scope (pinned commit + "
                 "in-scope target path) verifies it; "
                 "refusing to execute")
        scope_note = error
    if not error:
        if not isinstance(poc, str) or not poc.strip():
            error = "Empty PoC: nothing to execute"
        elif len(poc.encode("utf-8")) > MAX_POC_BYTES:
            error = f"PoC exceeds {MAX_POC_BYTES} bytes; not executed"

    sandbox_path, build_hash, destroy_hash = "", None, None
    destroyed = False
    sandbox_created = False
    exec_results = {"exit_code": 1, "stdout": "", "stderr": "",
                    "execution_time_ms": 0, "passed": False,
                    "agreed": False, "triple_run_results": [],
                    "trials_passed": 0, "executed_trials": 0}
    # Fix29: Foundry-primary mode. The proof already ran as a
    # Foundry test on real source; the Python simulation is
    # optional, so the Watchdog validates scope and runs the
    # sandbox lifecycle (real build/destruction record hashes)
    # without executing the Solidity PoC as Python. Zero Python
    # trials are recorded -- none are fabricated.
    foundry_primary = (
        payload.get("execution_mode") == "foundry_primary"
        or payload.get("python_sim_optional") is True)
    if not error:
        try:
            sandbox_path, build_hash = initialize_isolated_sandbox(repo_url)
            sandbox_created = True
            if foundry_primary:
                exec_results = {
                    "exit_code": 0, "stdout": "", "stderr": "",
                    "execution_time_ms": 0, "passed": False,
                    "agreed": False, "triple_run_results": [],
                    "trials_passed": 0, "executed_trials": 0,
                    "execution_mode": "foundry_primary",
                    "python_sim_optional": True,
                    "note": ("Python simulation optional: Foundry is "
                             "the primary EVM gate; Watchdog "
                             "validated scope + sandbox lifecycle "
                             "only, no Python trials executed"),
                }
            else:
                exec_results = verify_poc_execution(sandbox_path, poc)
                if exec_results.get("error"):
                    error = exec_results["error"]
        except Exception as exc:  # structured failure, never no-record
            error = f"Watchdog sandbox failure: {exc}"
        finally:
            if sandbox_created:
                destroyed, destroy_hash = destroy_isolated_sandbox(
                    sandbox_path)
                destroy_hash = destroy_hash or None
                if not destroyed:
                    error = error or "Sandbox destruction failure"

    trials = exec_results.get("triple_run_results", [])
    executed = exec_results.get("executed_trials", 0)
    result = {
        "agent": AGENT_NAME,
        "phase": "sandbox_execution",
        "sandbox_id": os.path.basename(sandbox_path) if sandbox_path else "",
        "sandbox_path_used": sandbox_path,
        "sandbox_created": sandbox_created,
        # Legacy keys (runner/Broadcaster/DB) + truthful aliases.
        "sandbox_build_hash": build_hash,
        "sandbox_destruction_hash": destroy_hash,
        "sandbox_build_record_hash": build_hash,
        "sandbox_destruction_record_hash": destroy_hash,
        "hash_semantics": (
            "record hashes over real content (sandbox manifest / "
            "verified-absent destruction record); not proof of "
            "isolation or destruction beyond the stated checks"),
        "poc_sha256": _sha256_text(poc) if isinstance(poc, str) and poc
        else None,
        "guard_sha256": _GUARD_SHA256,
        "execution_results": exec_results,
        "triple_run_results": trials,
        "trials_passed": exec_results.get("trials_passed", 0),
        "executed_trials": executed,
        "network_allowed_hosts": [],
        "network": "none",
        # Fix25 asset/wallet security record.
        "asset_security": {
            "wallet_keys_in_sandbox": False,
            "network": "none",
            "secrets_in_env": False,
            "scope_fail_closed": True,
            "draft_security": security_validate_draft(
                poc if isinstance(poc, str) else ""),
        },
        "containment": _containment_record(),
        "error": error or None,
        "sandbox_destroyed": destroyed,
        "scope_verified": scope_verified,
        "scope_basis": scope_basis,
        "scope_note": scope_note,
        "execution_mode": ("foundry_primary" if foundry_primary
                           else "python_simulation"),
        "python_sim_optional": bool(foundry_primary),
        "scope_evidence": {"in_scope_count": len(in_scope),
                           "target_ids": target_ids,
                           "basis": scope_basis,
                           "repo_url": repo_scope["repo_url"],
                           "repo_commit": repo_scope["repo_commit"],
                           "target_file": repo_scope["target_file"],
                           "in_scope_path_count": len(
                               repo_scope["in_scope_paths"])},
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    if comms:
        if executed:
            message = (f"Watchdog executed PoC {executed} time(s) "
                       f"({result['trials_passed']}/3 passed) in fresh "
                       f"per-trial dirs, network disabled, sandbox "
                       f"destroyed={destroyed}.")
        else:
            message = f"Watchdog did not execute PoC: {error}"
        try:
            await comms.save_pipeline_log("phase_4_sandbox", message)
        except Exception as exc:  # comms failure must not lose result
            result["comms_log_error"] = str(exc)
    return result


async def main():
    from core.bounty_comms import BountyComms
    comms = BountyComms(AGENT_ID, AGENT_NAME)
    await comms.startup()
    # TEST ONLY demo payload: not a real finding. In-scope list +
    # target are required now; a pass-only PoC would fail 0/3.
    address = "0x0000000000000000000000000000000000000001"
    mock_payload = {
        "bounty": {"repo_url": "https://github.com/target/vulnerable-vault"},
        "target": {"contract_address": address,
                   "in_scope_addresses": [address]},
        "poc": ("import json\n"
                "gain = 1000 - 400\n"
                "assert gain > 0\n"
                "print('SIM_VALUE ' + json.dumps("
                "{'kind': 'wei', 'value': int(gain)}))\n"),
    }
    res = await run(comms, mock_payload)
    print(res)
    await comms.shutdown("Sandbox audit complete", "", "")


if __name__ == "__main__":
    asyncio.run(main())
