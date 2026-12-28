"""Fix27 (Blade Dec 20): real Solidity proof with Foundry.

Why: a Python simulation of a contract only re-proves whatever logic the
LLM wrote into the simulation (circular). Two false positives got through
every Fleet 2 gate that way. A finding on EVM code now needs a Foundry
test that

  1. compiles against the REAL repo source at the recorded commit,
  2. imports the real target contract and calls the real target function
     (it may not re-declare either),
  3. asserts the impact, and
  4. passes in 3 independent runs on a local EVM (no network, no fork).

No Foundry / clone failure / compile failure / failing test all mean
"not verified" with the exact reason; nothing is ever assumed verified.
Pure helpers (static_check_test, parse_forge_json) need no toolchain.
"""
import asyncio
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from typing import Optional

FOUNDRY_ENABLED = os.getenv("FLEET2_FOUNDRY", "1").strip() not in ("0", "false", "no")
CLONE_TIMEOUT_S = int(os.getenv("FLEET2_FOUNDRY_CLONE_TIMEOUT_S", "300"))
BUILD_TIMEOUT_S = int(os.getenv("FLEET2_FOUNDRY_BUILD_TIMEOUT_S", "900"))
TEST_TIMEOUT_S = int(os.getenv("FLEET2_FOUNDRY_TEST_TIMEOUT_S", "120"))
MAX_AUTHOR_TRIES = int(os.getenv("FLEET2_FOUNDRY_AUTHOR_TRIES", "3"))
TEST_RUNS = 3
POC_DIR = "bbb_poc_test"

# Cheatcodes that would let a test fabricate the state it claims to find,
# touch the host, or reach the network. Rejected before anything runs.
_FORBIDDEN = (
    ("createFork", "forking/network"), ("createSelectFork", "forking/network"),
    ("rpc(", "network"), ("vm.ffi", "host command"), ("vm.readFile", "host files"),
    ("vm.writeFile", "host files"), ("vm.removeFile", "host files"),
    ("vm.setEnv", "host env"), ("vm.envString", "host env"),
    ("vm.envUint", "host env"), ("vm.envBytes", "host env"),
    ("vm.etch", "replaces contract code"), ("vm.store(", "writes raw storage"),
    ("vm.loadAllocs", "host files"), ("vm.projectRoot", "host paths"),
)
_ASSERT_RE = re.compile(r"\b(assert\w*|vm\.expectRevert|vm\.expectEmit)\b")


def forge_path() -> Optional[str]:
    return shutil.which("forge")


def foundry_available() -> bool:
    return FOUNDRY_ENABLED and forge_path() is not None


def declared_contracts(source: str) -> list:
    return re.findall(r"(?m)^\s*(?:abstract\s+)?contract\s+([A-Za-z_]\w*)", source or "")


def static_check_test(test_src: str, target_file: str, target_function: str,
                      target_source: str = "") -> tuple:
    """(ok, reasons). Rejects tests that cannot be real proof."""
    src = test_src or ""
    reasons = []
    if not src.strip():
        return False, ["empty test"]
    if "forge-std/Test.sol" not in src:
        reasons.append("does not import forge-std/Test.sol")
    for token, why in _FORBIDDEN:
        if token in src:
            reasons.append(f"uses forbidden cheatcode {token!r} ({why})")
    base = (target_file or "").replace("\\", "/").rsplit("/", 1)[-1]
    stem = base.rsplit(".", 1)[0]
    imports = re.findall(r'import\s+(?:[^"\';]*from\s+)?["\']([^"\']+)["\']', src)
    if not any(i.replace("\\", "/").endswith(base) or
               (target_file and i.replace("\\", "/").lstrip("./").endswith(target_file.lstrip("./")))
               for i in imports):
        reasons.append(f"does not import the real target file {target_file!r}")
    fn = (target_function or "").strip()
    if not fn:
        reasons.append("no target function named")
    else:
        if not re.search(r"\.\s*" + re.escape(fn) + r"\s*(\{[^}]*\})?\s*\(", src):
            reasons.append(f"never calls the real target function {fn}()")
        if re.search(r"function\s+" + re.escape(fn) + r"\s*\(", src):
            reasons.append(f"re-declares {fn}() inside the test (circular proof)")
    real_names = set(declared_contracts(target_source)) or ({stem} if stem else set())
    for name in declared_contracts(src):
        if name in real_names:
            reasons.append(f"re-declares real contract {name} inside the test (circular proof)")
    if not _ASSERT_RE.search(src):
        reasons.append("no assertion of the impact")
    if not re.search(r"function\s+test\w*\s*\(", src):
        reasons.append("no test function")
    return (not reasons), reasons


def parse_forge_json(raw: str) -> dict:
    """{ok, tests:[{name,status}], failed, passed}. Fails closed."""
    try:
        data = json.loads(raw)
    except Exception:
        # forge can print build lines before the JSON object
        i = raw.find("{")
        try:
            data = json.loads(raw[i:]) if i >= 0 else None
        except Exception:
            data = None
    if not isinstance(data, dict):
        return {"ok": False, "tests": [], "passed": 0, "failed": 0,
                "error": "unparseable forge output"}
    tests = []
    for suite, body in data.items():
        for name, res in ((body or {}).get("test_results") or {}).items():
            tests.append({"suite": suite, "name": name,
                          "status": str((res or {}).get("status", "")),
                          "reason": ((res or {}).get("reason") or "")[:200]})
    passed = sum(1 for t in tests if t["status"].lower() == "success")
    failed = len(tests) - passed
    return {"ok": bool(tests) and failed == 0, "tests": tests,
            "passed": passed, "failed": failed, "error": ""}


def _run(cmd, cwd, timeout, env=None):
    e = dict(os.environ)
    e.update(env or {})
    try:
        p = subprocess.run(cmd, cwd=cwd, env=e, stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout after {timeout}s"
    except Exception as ex:  # missing binary etc.
        return 127, "", f"{type(ex).__name__}: {ex}"


def derive_verified_source_remappings(source_files) -> list:
    """Generic Foundry remappings from fetched verified-source
    paths, for any no-repo program (Fix36).

    Derived from path structure only, nothing hardcoded to a
    program: any scoped package `@scope/pkg/...` wherever it was
    fetched (e.g. under a `verified/<chain>/<address>/` prefix),
    `forge-std/...` (including the `forge-std/src/...` layout),
    `lib/<pkg>/...` (including `lib/<pkg>/src/...`, imported as
    `<pkg>/...`), and `node_modules/...` packages. When the same
    package was fetched under several prefixes, the shortest
    prefix wins (deterministic; one remapping per package).
    """
    paths = []
    for f in source_files or []:
        rel = f.get("path") if isinstance(f, dict) else f
        rel = str(rel or "").replace("\\", "/").lstrip("/")
        if rel.lower().endswith(".sol"):
            paths.append(rel)
    best = {}  # import prefix -> (priority, target length, target)

    def offer(import_prefix, target, priority=1):
        cand = (priority, len(target), target)
        if import_prefix not in best or cand < best[import_prefix]:
            best[import_prefix] = cand

    for rel in sorted(paths):
        parts = [seg for seg in rel.split("/") if seg not in ("", ".")]
        for i, seg in enumerate(parts[:-1]):
            prefix = "/".join(parts[:i]) + ("/" if i else "")
            nxt = parts[i + 1]
            if seg.startswith("@") and len(seg) > 1:
                # @scope/pkg/... wherever fetched.
                offer(f"{seg}/{nxt}/", f"{prefix}{seg}/{nxt}/")
            elif seg == "forge-std":
                # forge-std/Test.sol, or forge-std/src/Test.sol
                # imported as forge-std/Test.sol.
                if nxt == "src":
                    offer("forge-std/", f"{prefix}forge-std/src/")
                else:
                    offer("forge-std/", f"{prefix}forge-std/")
            elif seg in ("lib", "node_modules"):
                if nxt.startswith("@") and i + 2 < len(parts):
                    pkg = parts[i + 2]
                    offer(f"{nxt}/{pkg}/",
                          f"{prefix}{seg}/{nxt}/{pkg}/")
                elif i + 2 < len(parts) and parts[i + 2] == "src":
                    # lib/<pkg>/src/X.sol imported as <pkg>/X.sol;
                    # the src layout beats the plain lib layout.
                    offer(f"{nxt}/", f"{prefix}{seg}/{nxt}/src/",
                          priority=0)
                else:
                    offer(f"{nxt}/", f"{prefix}{seg}/{nxt}/")
    return sorted(f"{k}={v[2]}" for k, v in best.items())


def prepare_verified_source(source_files, workdir: str) -> tuple:
    """Fix35: build from fetched verified source when there is no
    repo (verified-source programs). Writes the exact fetched
    files, path-traversal safe, and makes them forge-buildable.
    Returns (project_dir, note); (None, exact reason) if no usable
    verified source was fetched."""
    files = [f for f in (source_files or []) if isinstance(f, dict)
             and str(f.get("path") or "").lower().endswith(".sol")
             and str(f.get("content") or "").strip()]
    if not files:
        fetched = [f for f in (source_files or [])
                   if isinstance(f, dict) and f.get("path")]
        detail = (f"{len(fetched)} fetched file(s), none usable "
                  f".sol verified source" if fetched else
                  "no fetched verified source files")
        return None, (f"gate unverified: repo_url empty and {detail} "
                      "to build from; not assumed verified")
    root = os.path.join(workdir, "verified_source")
    written = 0
    for f in files:
        rel = str(f["path"]).replace("\\", "/").lstrip("/")
        dest = os.path.normpath(os.path.join(root, rel))
        if not dest.startswith(os.path.normpath(root) + os.sep):
            continue
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "w") as fh:
            fh.write(str(f["content"]))
        written += 1
    if not written:
        return None, ("gate unverified: fetched verified source had "
                      "no writable .sol files")
    # Fix36: remappings derived generically from the fetched
    # paths (any @scope/ package, forge-std, lib/, node_modules),
    # for every no-repo program — nothing program-specific.
    remaps = derive_verified_source_remappings(files)
    with open(os.path.join(root, "foundry.toml"), "w") as fh:
        fh.write('[profile.default]\nsrc = "."\nout = "out_bbb"\n'
                 'libs = ["lib"]\nauto_detect_solc = true\n'
                 'bytecode_hash = "none"\n')
        if remaps:
            fh.write("remappings = [%s]\n" % ", ".join(
                '"%s"' % r for r in remaps))
    note = _ensure_foundry_config(root)
    remap_note = (f"; remappings derived from fetched paths: "
                  f"{', '.join(remaps)}" if remaps else
                  "; no package remappings derivable from fetched paths")
    return root, (f"built from {written} fetched verified-source "
                  f"file(s); {note}{remap_note}")


def prepare_repo(repo_url: str, commit: str, workdir: str) -> tuple:
    """Clone at the recorded commit and make it forge-buildable.
    Returns (project_dir, note). project_dir None on failure.
    Fix35: never clone an empty/invalid URL."""
    if not str(repo_url or "").strip().startswith(("http://", "https://", "git@")):
        return None, f"gate unverified: repo_url empty/invalid ({repo_url!r}); no clone attempted"
    root = os.path.join(workdir, "repo")
    rc, _o, err = _run(["git", "clone", "--quiet", "--depth", "1",
                        "--recurse-submodules", "--shallow-submodules",
                        repo_url, root], workdir, CLONE_TIMEOUT_S)
    if rc != 0 and not os.path.isdir(os.path.join(root, ".git")):
        return None, f"clone failed: {err.strip()[:200]}"
    if commit:
        rc, _o, _e = _run(["git", "rev-parse", "HEAD"], root, 30)
        head = _o.strip()
        if head and not head.startswith(commit[:12]) and not commit.startswith(head[:12]):
            rc, _o, err = _run(["git", "fetch", "--quiet", "--depth", "1", "origin", commit], root, CLONE_TIMEOUT_S)
            if rc == 0:
                _run(["git", "checkout", "--quiet", commit], root, 60)
                _run(["git", "submodule", "update", "--init", "--depth", "1", "--recursive"], root, CLONE_TIMEOUT_S)
    return root, _ensure_foundry_config(root)


def _ensure_foundry_config(root: str) -> str:
    notes = []
    if not os.path.isfile(os.path.join(root, "foundry.toml")):
        src = next((d for d in ("src", "contracts", "contract") if os.path.isdir(os.path.join(root, d))), "contracts")
        remaps = []
        pj = os.path.join(root, "package.json")
        if os.path.isfile(pj) and not os.path.isdir(os.path.join(root, "node_modules")):
            _run(["npm", "install", "--ignore-scripts", "--no-audit", "--no-fund", "--omit=dev"], root, 240)
            notes.append("npm install for dependencies")
        nm = os.path.join(root, "node_modules")
        if os.path.isdir(nm):
            for ent in sorted(os.listdir(nm)):
                if ent.startswith("@"):
                    for sub in sorted(os.listdir(os.path.join(nm, ent))):
                        remaps.append(f"{ent}/{sub}/=node_modules/{ent}/{sub}/")
                else:
                    remaps.append(f"{ent}/=node_modules/{ent}/")
        with open(os.path.join(root, "foundry.toml"), "w") as fh:
            fh.write('[profile.default]\nsrc = "%s"\nout = "out_bbb"\nlibs = ["lib", "node_modules"]\n'
                     'auto_detect_solc = true\nbytecode_hash = "none"\n' % src)
            if remaps:
                fh.write("remappings = [%s]\n" % ", ".join('"%s"' % r for r in remaps[:200]))
        notes.append("generated foundry.toml")
    if not os.path.isdir(os.path.join(root, "lib", "forge-std")):
        os.makedirs(os.path.join(root, "lib"), exist_ok=True)
        _run(["git", "clone", "--quiet", "--depth", "1",
              "https://github.com/foundry-rs/forge-std.git",
              os.path.join(root, "lib", "forge-std")], root, 120)
        notes.append("added forge-std")
    return "; ".join(notes) or "repo foundry config used"


def build_and_test(project_dir: str, test_src: str) -> dict:
    """Write the test into an isolated dir, build, run TEST_RUNS times."""
    out = {"stage": "build", "compiled": False, "runs": [], "verified": False,
           "reason": "", "compile_errors": "", "tests": []}
    pdir = os.path.join(project_dir, POC_DIR)
    os.makedirs(pdir, exist_ok=True)
    with open(os.path.join(pdir, "BBBPoC.t.sol"), "w") as fh:
        fh.write(test_src)
    env = {"FOUNDRY_TEST": POC_DIR, "FOUNDRY_OFFLINE": "false",
           "FOUNDRY_FFI": "false", "NO_COLOR": "1"}
    rc, so, se = _run([forge_path(), "build", "--quiet"], project_dir, BUILD_TIMEOUT_S, env)
    if rc != 0:
        out["compile_errors"] = ((se or "") + (so or ""))[-2500:]
        out["reason"] = "Solidity did not compile against the real repo source"
        return out
    out["compiled"] = True
    out["stage"] = "test"
    results = []
    for i in range(TEST_RUNS):
        rc, so, se = _run([forge_path(), "test", "--json", "--fuzz-seed", "1",
                           "--match-path", f"{POC_DIR}/BBBPoC.t.sol"],
                          project_dir, TEST_TIMEOUT_S, env)
        parsed = parse_forge_json(so or "")
        parsed["rc"] = rc
        results.append(parsed)
    out["runs"] = [{"ok": r["ok"], "passed": r["passed"], "failed": r["failed"], "rc": r["rc"]} for r in results]
    out["tests"] = results[0]["tests"] if results else []
    sig = {json.dumps([(t["name"], t["status"]) for t in r["tests"]]) for r in results}
    if all(r["ok"] for r in results) and len(sig) == 1:
        out["verified"] = True
        out["reason"] = f"{results[0]['passed']} test(s) passed in {TEST_RUNS}/{TEST_RUNS} identical runs on real source"
    else:
        failing = next((t for r in results for t in r["tests"] if t["status"].lower() != "success"), None)
        out["reason"] = ("Foundry test did not pass 3/3 identical runs"
                         + (f": {failing['name']} {failing['status']} {failing['reason']}" if failing else
                            ": " + (results[0].get("error") or "no tests ran")))
    return out


def _extract_solidity(text: str) -> str:
    m = re.search(r"```(?:solidity|sol)?\s*\n(.*?)```", text or "", re.S)
    code = (m.group(1) if m else text or "").strip()
    return code


def _excerpt(source: str, line_start, line_end, pad=40, head=60) -> str:
    lines = (source or "").splitlines()
    try:
        a, b = int(line_start or 0), int(line_end or 0)
    except (TypeError, ValueError):
        a = b = 0
    top = "\n".join(lines[:head])
    if a <= 0:
        return top + "\n...\n" + "\n".join(lines[head:head + 120])
    s, e = max(0, a - pad), min(len(lines), (b or a) + pad)
    return top + "\n...\n" + "\n".join(f"{i + 1}: {lines[i]}" for i in range(s, e))


def _author_prompt(analysis, target_file, target_source, file_list, prev_test="", errors=""):
    repair = ""
    if errors:
        repair = ("\nYour previous test failed. Fix it and return the full corrected file.\n"
                  f"PREVIOUS TEST:\n{prev_test[:6000]}\nFORGE OUTPUT:\n{errors[-2000:]}\n")
    return (
        "You write ONE Foundry (forge-std) test that proves or fails to prove a suspected bug in REAL contract source.\n"
        "Rules: import forge-std/Test.sol and the REAL target file by its repo-root path; deploy the real contract "
        "(real constructor args, real dependencies from the repo, mocks only for external inputs, never for the target); "
        "call the real target function; assert the harmful impact with assert* (e.g. attacker gains funds, balances break "
        "an invariant, unauthorized caller succeeds). Do NOT re-declare the target contract or function. "
        "Do NOT use vm.etch, vm.store, forking, ffi, or env cheatcodes. Set up state only through real public calls, "
        "vm.prank, vm.deal, and deal(). If the suspected behaviour is NOT reachable, write the test so it FAILS "
        "(do not force a pass). Output only the Solidity file in one ```solidity block.\n\n"
        f"HYPOTHESIS: {analysis.get('hypothesis', '')}\nIMPACT: {analysis.get('impact', '')}\n"
        f"POC PLAN: {analysis.get('poc_plan', '')}\nTARGET FILE: {target_file}\n"
        f"TARGET FUNCTION: {analysis.get('target_function', '')}\n\n"
        f"TARGET SOURCE (excerpt):\n{_excerpt(target_source, analysis.get('line_start'), analysis.get('line_end'))}\n\n"
        f"OTHER SOURCE FILES IN THE REPO:\n" + "\n".join(file_list[:80]) + repair)


async def verify_with_foundry(analysis: dict, target: dict, bounty: dict, llm=None,
                              prepared_dir: Optional[str] = None) -> dict:
    """Author, statically check, build and run a real-source Foundry PoC.

    Always returns a dict with verified True/False + reason. `llm` is an
    async callable like core.llm_client.query_llm. `prepared_dir` skips the
    clone (tests)."""
    res = {"attempted": False, "verified": False, "stage": "skipped", "reason": "",
           "test_code": "", "test_hash": "", "tool": "foundry", "commit": "",
           "authoring_tries": 0, "compile_errors": "", "static_reasons": [],
           "runs": [], "tests": []}
    analysis = analysis or {}
    target = target or {}
    target_file = str(analysis.get("target_file") or "")
    function = str(analysis.get("target_function") or "")
    commit = str(target.get("repo_commit") or "")
    res["commit"] = commit
    if not FOUNDRY_ENABLED:
        res["reason"] = "Foundry disabled (FLEET2_FOUNDRY=0)"
        return res
    if not foundry_available():
        res["reason"] = "Foundry (forge) is not installed on this runner"
        return res
    if not target_file.lower().endswith(".sol") or not function:
        res["reason"] = "no Solidity target file/function to build a Foundry test against"
        return res
    files = [f for f in (target.get("source_files") or []) if isinstance(f, dict)]
    by_path = {str(f.get("path")): str(f.get("content") or "") for f in files}
    target_source = by_path.get(target_file, "")
    repo_url = str(target.get("repo_url") or bounty.get("repo_url") or "")
    if llm is None:
        from core.llm_client import query_llm as llm
    res["attempted"] = True
    work = None
    try:
        if prepared_dir:
            project = prepared_dir
        else:
            work = tempfile.mkdtemp(prefix="bbb_foundry_")
            if repo_url.strip().startswith(("http://", "https://", "git@")):
                project, note = await asyncio.to_thread(prepare_repo, repo_url, commit, work)
                stage = "clone"
            else:
                # Verified-source program, no repo: build from the
                # fetched verified source. Never clone ''.
                project, note = await asyncio.to_thread(
                    prepare_verified_source, files, work)
                stage = "verified_source"
            res["source_note"] = note
            if not project:
                res.update(stage=stage, reason=note)
                return res
        full = os.path.join(project, target_file)
        if os.path.isfile(full):
            target_source = open(full, errors="ignore").read()
        file_list = sorted(p for p in by_path if p.lower().endswith(".sol"))
        prev, errors = "", ""
        for attempt in range(1, MAX_AUTHOR_TRIES + 1):
            res["authoring_tries"] = attempt
            raw = await llm(_author_prompt(analysis, target_file, target_source, file_list, prev, errors),
                            system_prompt="You are a smart-contract security engineer. Output only Solidity.",
                            temperature=0.2, max_tokens=3500)
            test_src = _extract_solidity(raw)
            if not test_src:
                res.update(stage="author", reason="LLM returned no Solidity test")
                continue
            res["test_code"] = test_src
            res["test_hash"] = hashlib.sha256(test_src.encode()).hexdigest()
            ok, reasons = static_check_test(test_src, target_file, function, target_source)
            res["static_reasons"] = reasons
            if not ok:
                res.update(stage="static", reason="test rejected before running: " + "; ".join(reasons))
                prev, errors = test_src, "STATIC CHECK FAILED: " + "; ".join(reasons)
                continue
            built = await asyncio.to_thread(build_and_test, project, test_src)
            res.update(stage=built["stage"], reason=built["reason"], runs=built["runs"],
                       tests=built["tests"], compile_errors=built["compile_errors"])
            if built["verified"]:
                res["verified"] = True
                res["result_hash"] = hashlib.sha256(json.dumps(
                    [res["test_hash"], commit, built["tests"]], sort_keys=True).encode()).hexdigest()
                return res
            prev, errors = test_src, (built["compile_errors"] or built["reason"])
            if built["compiled"]:
                break  # compiled but the claim did not hold: do not force it
        return res
    finally:
        if work:
            shutil.rmtree(work, ignore_errors=True)
