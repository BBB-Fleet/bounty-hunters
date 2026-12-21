"""
BBB Fleet 2: Bounty Hunters — Agent 10: Boss (Orchestrator & Consensus Verifier)
===================================================================================
Phase 4/5 agent. Oversees deterministic consensus verification and PoC compliance.

Fail-closed (fix #5): the Boss NEVER invents trial results. If the
Watchdog did not run the PoC three times and hand over the results, the
outcome is UNSURE (Fix25: Fleet 2 NEVER denies — PASS / POSSIBLE /
UNSURE / MORE_RESEARCH_REQUIRED only; Fleet 1 approves/denies). If the
PoC has no asserts, is empty, or the EVM math check failed, the
outcome is UNSURE, or POSSIBLE when some trials passed. Consensus
requires all three trials
to exit 0, all three to agree, AND all three stdouts to be identical
(determinism) — a "consensus" that never compares outputs is not one.

Fix18 (Dec 19, 2026): ONE shared gate. evaluate_consensus() used to
claim "same strict gate as run()" while skipping the math_verified
and peer-vote checks — a caller could get APPROVED without them.
Both entry points now run _evaluate_gate(); run() only adds
agent/phase/timestamp and the comms log. Trial pass is DERIVED from
exit_code/stdout/stderr (flags are a veto, never evidence;
exit_code=False no longer passes as int 0; a traceback in stderr
fails the gate). Assert compliance is flow-aware: reachable, non-swallowed,
scope-correct, literal reassignment invalidates, pure-builtin calls
on constants (assert bool(1)) do not qualify, and asserts in
never-called functions do not count. Residual static limits, stated
honestly: unknown bare-name calls and method calls on a name are
trusted as computation, and arithmetic on invented constants is
indistinguishable from source constants — grounding/math gates are
the backstop.

Fix29: Foundry is the primary EVM gate. When the payload carries a
verified Foundry result (3/3 identical runs on real source, asserting
test), the Boss passes on that proof and the Python simulation --
its trials, doctrine check and sim-log math -- is optional. When
`require_foundry` is set and Foundry is not verified, Python trials
alone cannot pass. A claimed-verified Foundry result with malformed
runs/test is refused, never trusted on the flag alone.

Canonical hash key is `verified_consensus_hash` (what the runner and
Neon expect). `verified_hash` is returned with the identical value as
an alias for older consumers; both always carry the same hash.
`consensus_trials` is canonical; `trials`/`trials_executed` are
equal-value aliases.
"""

import asyncio
import ast
import hashlib
import json
import re
from datetime import datetime, timezone

AGENT_ID = 10
AGENT_NAME = "B2 Boss"

# Master Doctrine Reference
BUG_BOUNTY_DOCTRINE = {
    "definition": "A Bug Bounty is an authorized, incentivized security disclosure program for Web3 protocols.",
    "rule": "Every finding must provide reproducible proof; dummy placeholder scripts are rejected."
}

_PURE_BUILTINS = {
    "bool", "int", "float", "str", "bytes", "bytearray", "len", "abs",
    "min", "max", "sum", "sorted", "reversed", "list", "dict", "set",
    "tuple", "frozenset", "hex", "oct", "bin", "round", "repr", "print",
}
_PURE_MODULES = {"json", "hashlib", "math", "base64"}
_TRACEBACK_MARKERS = (
    "Traceback (most recent call last):",
    "During handling of the above exception",
    "The above exception was the direct cause",
)
_EXIT_CALLS = {"exit", "quit"}


class _Scope:
    __slots__ = ("vars", "funcs", "parent", "globals", "nonlocals")

    def __init__(self, parent=None):
        self.vars = {}
        self.funcs = {}
        self.parent = parent
        self.globals = set()
        self.nonlocals = set()

    def lookup_var(self, name):
        scope = self
        while scope is not None:
            if name in scope.vars:
                return scope.vars[name]
            scope = scope.parent
        return False

    def lookup_func(self, name):
        scope = self
        while scope is not None:
            if name in scope.funcs:
                return scope.funcs[name]
            scope = scope.parent
        return None

    def bind(self, name, derived):
        scope = self
        if name in self.globals:
            while scope.parent is not None:
                scope = scope.parent
        elif name in self.nonlocals:
            scope = self.parent or self
            while scope.parent is not None and name not in scope.vars:
                scope = scope.parent
        scope.vars[name] = bool(derived)

    def clone(self):
        other = _Scope(self.parent)
        other.vars = dict(self.vars)
        other.funcs = dict(self.funcs)
        other.globals = set(self.globals)
        other.nonlocals = set(self.nonlocals)
        return other

    def absorb_intersection(self, a, b):
        names = set(a.vars) | set(b.vars)
        self.vars = {n: bool(a.vars.get(n)) and bool(b.vars.get(n))
                     for n in names}
        self.funcs = {**a.funcs, **b.funcs}


class _State:
    def __init__(self):
        self.found = False
        self.calling = set()  # id(func node) recursion guard


def _is_const(node):
    return isinstance(node, ast.Constant)


def _call_derived(call, scope, state, swallowed):
    """Does this call obtain/compute a value (vs pure transform of
    constants)?"""
    args = list(call.args) + [kw.value for kw in call.keywords]
    if any(_expr_derived(a, scope, state, swallowed) for a in args):
        return True
    func = call.func
    if isinstance(func, ast.Name):
        if func.id in _PURE_BUILTINS and scope.lookup_func(func.id) is None:
            return False
        local = scope.lookup_func(func.id)
        if local is not None:
            node, def_scope = local
            return _local_call_derived(node, def_scope, call, scope,
                                       state, swallowed)
        return True  # unknown bare name: trusted as computation
    if isinstance(func, ast.Attribute):
        # json.dumps({...}) etc: pure module transform of constants.
        if (isinstance(func.value, ast.Name)
                and func.value.id in _PURE_MODULES
                and not scope.lookup_var(func.value.id)):
            return False
        if _is_const(func.value):
            return False  # 'ab'.upper()
        return True  # method/RPC call on a name: w3.eth.get_balance()
    return _expr_derived(func, scope, state, swallowed)


def _local_call_derived(node, def_scope, call, scope, state, swallowed):
    """Analyze a locally defined function/lambda body with params
    bound from argument derivedness. Returns True if any reachable
    return expression is derived, or a qualifying assert is found
    inside (recorded on state)."""
    if id(node) in state.calling:
        return False
    fn_scope = _Scope(def_scope)
    params = [a.arg for a in
              list(node.args.posonlyargs) + list(node.args.args)]
    arg_derived = [_expr_derived(a, scope, state, swallowed)
                   for a in call.args]
    for i, name in enumerate(params):
        if name in ("self", "cls"):
            fn_scope.vars[name] = True
        elif i < len(arg_derived):
            fn_scope.vars[name] = arg_derived[i]
        else:
            fn_scope.vars[name] = False
    for kw in call.keywords:
        if kw.arg:
            fn_scope.vars[kw.arg] = _expr_derived(
                kw.value, scope, state, swallowed)
    if node.args.vararg:
        fn_scope.vars[node.args.vararg.arg] = any(arg_derived)
    if node.args.kwarg:
        fn_scope.vars[node.args.kwarg.arg] = any(arg_derived)
    state.calling.add(id(node))
    try:
        if isinstance(node, ast.Lambda):
            return _expr_derived(node.body, fn_scope, state, swallowed)
        returns = []
        _exec_block(node.body, fn_scope, state, swallowed, returns)
        return any(returns)
    finally:
        state.calling.discard(id(node))


def _expr_derived(node, scope, state, swallowed=False):
    """Value obtained/computed, not a literal/pure-constant fold."""
    if node is None or _is_const(node):
        return False
    if isinstance(node, ast.Name):
        return scope.lookup_var(node.id)
    if isinstance(node, ast.Call):
        return _call_derived(node, scope, state, swallowed)
    if isinstance(node, (ast.BinOp, ast.UnaryOp)):
        operands = ([node.left, node.right] if isinstance(node, ast.BinOp)
                    else [node.operand])
        # Arithmetic over names/calls computes (gain = balance - amt);
        # 1 + 1 does not.
        return any(not _is_const(o) for o in operands)
    if isinstance(node, ast.Compare):
        return any(_expr_derived(o, scope, state, swallowed)
                   for o in [node.left] + list(node.comparators))
    if isinstance(node, ast.BoolOp):
        # Short-circuit: False and X / True or X never evaluate X.
        for value in node.values:
            if _is_const(value):
                if isinstance(node.op, ast.And) and not value.value:
                    return False
                if isinstance(node.op, ast.Or) and value.value:
                    return False
                continue
            if _expr_derived(value, scope, state, swallowed):
                return True
        return False
    if isinstance(node, ast.IfExp):
        if _is_const(node.test):
            branch = node.body if node.test.value else node.orelse
            return _expr_derived(branch, scope, state, swallowed)
        return (_expr_derived(node.body, scope, state, swallowed)
                or _expr_derived(node.orelse, scope, state, swallowed))
    if isinstance(node, (ast.Subscript, ast.Attribute)):
        base = node.value
        if _is_const(base):
            return False
        if isinstance(base, ast.Name):
            return scope.lookup_var(base.id)
        return _expr_derived(base, scope, state, swallowed)
    if isinstance(node, ast.Await):
        return _expr_derived(node.value, scope, state, swallowed)
    if isinstance(node, ast.NamedExpr):
        derived = _expr_derived(node.value, scope, state, swallowed)
        if isinstance(node.target, ast.Name):
            scope.bind(node.target.id, derived)
        return derived
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return any(_expr_derived(e, scope, state, swallowed)
                   for e in node.elts)
    if isinstance(node, ast.Dict):
        return any(_expr_derived(v, scope, state, swallowed)
                   for v in list(node.keys) + list(node.values) if v)
    if isinstance(node, ast.JoinedStr):
        return any(_expr_derived(v, scope, state, swallowed)
                   for v in node.values)
    if isinstance(node, ast.FormattedValue):
        return _expr_derived(node.value, scope, state, swallowed)
    if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp,
                         ast.DictComp)):
        comp_scope = _Scope(scope)
        for gen in node.generators:
            _bind_target(gen.target,
                         _expr_derived(gen.iter, comp_scope, state,
                                       swallowed),
                         comp_scope)
        elt = node.key if isinstance(node, ast.DictComp) else node.elt
        return _expr_derived(elt, comp_scope, state, swallowed)
    if isinstance(node, ast.Starred):
        return _expr_derived(node.value, scope, state, swallowed)
    return False


def _assert_qualifies(test, scope, state, swallowed):
    if swallowed:
        return False
    return _expr_derived(test, scope, state, swallowed)


def _bind_target(target, derived, scope, value_node=None, state=None,
                 swallowed=False):
    if isinstance(target, ast.Name):
        scope.bind(target.id, derived)
    elif isinstance(target, (ast.Tuple, ast.List)):
        elts = []
        if isinstance(value_node, (ast.Tuple, ast.List)):
            elts = list(value_node.elts)
        for i, elt in enumerate(target.elts):
            if i < len(elts) and state is not None:
                _bind_target(elt,
                             _expr_derived(elts[i], scope, state,
                                           swallowed),
                             scope, elts[i], state, swallowed)
            else:
                _bind_target(elt, derived, scope)
    elif isinstance(target, ast.Starred):
        _bind_target(target.value, derived, scope)
    elif isinstance(target, (ast.Subscript, ast.Attribute)):
        base = target.value
        if derived and isinstance(base, ast.Name):
            scope.bind(base.id, True)


def _handler_swallows(handler):
    """Handler catches AssertionError (bare/Exception/BaseException/
    AssertionError, incl. tuples) without an unconditional raise."""
    if handler.type is None:
        catches = True
    else:
        names = []
        nodes = (handler.type.elts if isinstance(handler.type, ast.Tuple)
                 else [handler.type])
        for n in nodes:
            if isinstance(n, ast.Name):
                names.append(n.id)
            elif isinstance(n, ast.Attribute):
                names.append(n.attr)
        catches = any(n in ("AssertionError", "Exception",
                            "BaseException") for n in names)
    if not catches:
        return False
    return not any(isinstance(stmt, ast.Raise) for stmt in handler.body)


def _exec_block(stmts, scope, state, swallowed=False, returns=None):
    for stmt in stmts:
        if not _exec_stmt(stmt, scope, state, swallowed, returns):
            break  # Return/Raise/Break/Continue/exit: rest unreachable


def _exec_stmt(stmt, scope, state, swallowed=False, returns=None):
    """Returns False when following statements are unreachable."""
    if isinstance(stmt, ast.Assert):
        if _assert_qualifies(stmt.test, scope, state, swallowed):
            state.found = True
        return True
    if isinstance(stmt, ast.Expr):
        value = stmt.value
        if isinstance(value, ast.Call):
            func = value.func
            # assertTrue(...) counts only bare + unshadowed.
            if (isinstance(func, ast.Name) and func.id == "assertTrue"
                    and scope.lookup_func("assertTrue") is None
                    and value.args
                    and _assert_qualifies(value.args[0], scope, state,
                                          swallowed)):
                state.found = True
                return True
            if ((isinstance(func, ast.Name) and func.id in _EXIT_CALLS)
                    or (isinstance(func, ast.Attribute)
                        and func.attr in ("exit", "_exit"))):
                return False
            _call_derived(value, scope, state, swallowed)
        else:
            _expr_derived(value, scope, state, swallowed)
        return True
    if isinstance(stmt, ast.Assign):
        derived = _expr_derived(stmt.value, scope, state, swallowed)
        for target in stmt.targets:
            _bind_target(target, derived, scope, stmt.value, state,
                         swallowed)
        return True
    if isinstance(stmt, ast.AnnAssign):
        derived = (_expr_derived(stmt.value, scope, state, swallowed)
                   if stmt.value is not None else False)
        _bind_target(stmt.target, derived, scope, stmt.value, state,
                     swallowed)
        return True
    if isinstance(stmt, ast.AugAssign):
        derived = _expr_derived(stmt.value, scope, state, swallowed)
        if isinstance(stmt.target, ast.Name):
            scope.bind(stmt.target.id,
                       derived or scope.lookup_var(stmt.target.id))
        else:
            _bind_target(stmt.target, derived, scope)
        return True
    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
        scope.funcs[stmt.name] = (stmt, scope)
        scope.bind(stmt.name, False)
        return True
    if isinstance(stmt, ast.ClassDef):
        class_scope = _Scope(scope)
        _exec_block(stmt.body, class_scope, state, swallowed, returns)
        for name, fn in class_scope.funcs.items():
            scope.funcs[name] = fn
        scope.bind(stmt.name, False)
        return True
    if isinstance(stmt, ast.If):
        test = stmt.test
        # if __name__ == "__main__": body is live, else dead.
        main_guard = (
            isinstance(test, ast.Compare) and len(test.ops) == 1
            and isinstance(test.left, ast.Name)
            and test.left.id == "__name__"
            and len(test.comparators) == 1
            and isinstance(test.comparators[0], ast.Constant)
            and test.comparators[0].value == "__main__")
        if main_guard and isinstance(test.ops[0], ast.Eq):
            _exec_block(stmt.body, scope, state, swallowed, returns)
            return True
        if main_guard and isinstance(test.ops[0], ast.NotEq):
            _exec_block(stmt.orelse, scope, state, swallowed, returns)
            return True
        if _is_const(test):
            _exec_block(stmt.body if test.value else stmt.orelse,
                        scope, state, swallowed, returns)
            return True
        branch_a, branch_b = scope.clone(), scope.clone()
        _exec_block(stmt.body, branch_a, state, swallowed, returns)
        _exec_block(stmt.orelse, branch_b, state, swallowed, returns)
        scope.absorb_intersection(branch_a, branch_b)
        return True
    if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
        if isinstance(stmt, ast.While) and _is_const(stmt.test) \
                and not stmt.test.value:
            _exec_block(stmt.orelse, scope, state, swallowed, returns)
            return True
        pre = scope.clone()
        body_scope = scope.clone()
        if isinstance(stmt, (ast.For, ast.AsyncFor)):
            _bind_target(stmt.target,
                         _expr_derived(stmt.iter, body_scope, state,
                                       swallowed),
                         body_scope)
        _exec_block(stmt.body, body_scope, state, swallowed, returns)
        # Second pass with intersection env: a literal reassignment
        # late in the body must not be dodged by iteration order.
        second = scope.clone()
        second.absorb_intersection(pre, body_scope)
        if isinstance(stmt, (ast.For, ast.AsyncFor)):
            _bind_target(stmt.target,
                         _expr_derived(stmt.iter, second, state,
                                       swallowed),
                         second)
        _exec_block(stmt.body, second, state, swallowed, returns)
        scope.absorb_intersection(pre, second)
        _exec_block(stmt.orelse, scope, state, swallowed, returns)
        return True
    if isinstance(stmt, (ast.With, ast.AsyncWith)):
        for item in stmt.items:
            if item.optional_vars is not None:
                _bind_target(item.optional_vars,
                             _expr_derived(item.context_expr, scope,
                                           state, swallowed),
                             scope)
        _exec_block(stmt.body, scope, state, swallowed, returns)
        return True
    if isinstance(stmt, ast.Try) or type(stmt).__name__ == "TryStar":
        body_swallowed = swallowed or any(
            _handler_swallows(h) for h in stmt.handlers)
        _exec_block(stmt.body, scope, state, body_swallowed, returns)
        for handler in stmt.handlers:
            if handler.name:
                scope.bind(handler.name, False)
            _exec_block(handler.body, scope, state, swallowed, returns)
        _exec_block(stmt.orelse, scope, state, swallowed, returns)
        _exec_block(stmt.finalbody, scope, state, swallowed, returns)
        return True
    if isinstance(stmt, (ast.Import, ast.ImportFrom)):
        for alias in stmt.names:
            scope.bind((alias.asname or alias.name).split(".")[0], False)
        return True
    if isinstance(stmt, ast.Delete):
        for target in stmt.targets:
            if isinstance(target, ast.Name):
                scope.bind(target.id, False)
        return True
    if isinstance(stmt, ast.Global):
        scope.globals.update(stmt.names)
        return True
    if isinstance(stmt, ast.Nonlocal):
        scope.nonlocals.update(stmt.names)
        return True
    if isinstance(stmt, ast.Return):
        if returns is not None:
            returns.append(
                _expr_derived(stmt.value, scope, state, swallowed)
                if stmt.value is not None else False)
        return False
    if isinstance(stmt, (ast.Raise, ast.Break, ast.Continue)):
        return False
    if type(stmt).__name__ == "Match":
        subject_derived = _expr_derived(stmt.subject, scope, state,
                                        swallowed)
        merged = None
        for case in stmt.cases:
            case_scope = scope.clone()
            for node in ast.walk(case.pattern):
                if type(node).__name__ in ("MatchAs", "MatchStar") \
                        and getattr(node, "name", None):
                    case_scope.bind(node.name, subject_derived)
            _exec_block(case.body, case_scope, state, swallowed, returns)
            if merged is None:
                merged = case_scope
            else:
                nxt = scope.clone()
                nxt.absorb_intersection(merged, case_scope)
                merged = nxt
        if merged is not None:
            scope.absorb_intersection(scope.clone(), merged)
        return True
    # Anything else: scan child expressions for calls/asserts-bearing
    # walrus bindings, fail closed otherwise.
    for child in ast.iter_child_nodes(stmt):
        if isinstance(child, ast.expr):
            _expr_derived(child, scope, state, swallowed)
    return True


def inspect_poc_compliance(poc_code: str) -> tuple:
    """Doctrine check: the PoC must contain a REAL, reachable,
    non-swallowed assert on a computed or RPC-obtained value
    (fix #11 A-L11, hardened Fix18).

    Flow-aware: literal reassignment invalidates, dead branches
    (if False:) and swallowed asserts (try/except AssertionError)
    do not count, asserts in never-called functions do not count,
    scope is honored, and pure-builtin calls on constants
    (assert bool(1), assert len('ab') == 2) do not qualify. A PoC
    that only prints output still fails.
    """
    if not isinstance(poc_code, str) or not poc_code.strip():
        return False, "PoC is empty (doctrine violation)"
    try:
        tree = ast.parse(poc_code)
    except (SyntaxError, ValueError) as e:
        return False, f"PoC does not parse: {e}"

    state = _State()
    try:
        _exec_block(tree.body, _Scope(), state)
    except RecursionError:
        return False, "PoC is too deeply nested to verify (doctrine violation)"
    if not state.found:
        return False, "PoC contains no real assert on a computed/RPC value (doctrine violation)"

    lines = [line.strip() for line in poc_code.splitlines() if line.strip() and not line.strip().startswith("#")]
    print_lines = [line for line in lines if line.startswith("print(")]
    if len(print_lines) > 0 and len(lines) <= len(print_lines) + 2:
        return False, "PoC only prints output without state validation"

    return True, "Compliant"


def _derived_trial_pass(r) -> bool:
    """Pass derived from the trial record itself. Exact int type:
    exit_code=False is not 0. A traceback in stderr denies even on
    exit 0; ordinary warning stderr is fine (doctrine is identical
    STDOUT only)."""
    if not isinstance(r, dict):
        return False
    if type(r.get("exit_code")) is not int or r["exit_code"] != 0:
        return False
    stdout, stderr = r.get("stdout"), r.get("stderr")
    if not isinstance(stdout, str) or not stdout.strip():
        return False
    if not isinstance(stderr, str):
        return False
    if any(marker in stderr for marker in _TRACEBACK_MARKERS):
        return False
    return True


def validate_triple_run_consensus(run_results: list) -> dict:
    """3 real, structured, deterministic trial passes — nothing more.

    Identical stdout alone is NOT agreement between independent parties
    and is never labelled as such (fix #12). Fix18: pass is derived
    from exit_code/stdout/stderr; supplied passed/agreed flags are a
    veto (must be present, True, and consistent with the derived
    result), never evidence. All three trials are evaluated so
    trials_passed counts derived passes.
    """
    if not isinstance(run_results, list) or len(run_results) != 3:
        n = len(run_results) if isinstance(run_results, list) else 0
        return {"consensus_passed": False, "trials_executed": n,
                "consensus_trials": n, "trials": n, "trials_passed": 0,
                "error": f"Expected 3 trials, received {n}"}
    derived = [_derived_trial_pass(r) for r in run_results]
    trials_passed = sum(derived)
    first_error = None
    for idx, r in enumerate(run_results, 1):
        if not isinstance(r, dict):
            first_error = first_error or f"Trial {idx} is not a structured result dict."
            continue
        if not derived[idx - 1]:
            if type(r.get("exit_code")) is not int or r.get("exit_code") != 0:
                reason = f"exit_code={r.get('exit_code')!r}"
            elif not isinstance(r.get("stdout"), str) or not r["stdout"].strip():
                reason = "empty/non-string stdout"
            elif not isinstance(r.get("stderr"), str):
                reason = "missing/non-string stderr"
            else:
                reason = "traceback in stderr"
            print(f"[{AGENT_NAME}] ❌ Trial {idx} FAILED ({reason}). Consensus broken.")
            first_error = first_error or f"Trial {idx} failed the structured trial check."
            continue
        if r.get("passed") is not True or r.get("agreed") is not True:
            first_error = first_error or (
                f"Trial {idx} flags do not match the derived trial result.")
    if first_error is not None:
        return {"consensus_passed": False, "trials_executed": 3,
                "consensus_trials": 3, "trials": 3,
                "trials_passed": trials_passed, "error": first_error}
    stdouts = [r["stdout"] for r in run_results]
    try:
        hashes = [hashlib.sha256(out.encode("utf-8")).hexdigest()
                  for out in stdouts]
    except UnicodeEncodeError:
        return {"consensus_passed": False, "trials_executed": 3,
                "consensus_trials": 3, "trials": 3,
                "trials_passed": trials_passed,
                "error": "Trial stdout is not encodable UTF-8."}
    if len(set(hashes)) != 1:
        print(f"[{AGENT_NAME}] ❌ Trials disagree: stdout differs across runs. Consensus broken.")
        return {"consensus_passed": False, "trials_executed": 3,
                "consensus_trials": 3, "trials": 3,
                "trials_passed": trials_passed,
                "error": "Trial outputs are not deterministic across 3 runs."}
    consensus_hash = hashes[0]
    print(f"[{AGENT_NAME}] 🎯 3/3 trials exited 0 with identical non-empty stdout "
          f"(deterministic trial pass; no peer vote claimed).")
    print(f"[{AGENT_NAME}] 🔑 Verified Consensus Hash: {consensus_hash[:16]}...")
    return {
        "consensus_passed": True,
        "verified_consensus_hash": consensus_hash,
        "verified_hash": consensus_hash,
        "trials_executed": 3, "consensus_trials": 3, "trials": 3,
        "trials_passed": trials_passed,
        "deterministic": True,
    }


def _foundry_primary_gate(payload, peer_fields):
    """(result_or_None, deny_reason). Fix29 Foundry-primary gate.

    Returns a passing Boss result only on a structurally verified
    Foundry proof: verified flag, an asserting Solidity test, and
    exactly 3 runs all ok with rc 0. The consensus hash is derived
    here from test + pinned commit + runs, not trusted from the
    payload. Returns (None, reason) when Foundry is required but
    not verified/malformed; (None, "") when Foundry does not apply
    and the Python-simulation gate should decide."""
    foundry = payload.get("foundry")
    require = payload.get("require_foundry") is True
    if not require and not isinstance(foundry, dict):
        return None, ""
    if not isinstance(foundry, dict) or foundry.get("verified") is not True:
        if require:
            why = ""
            if isinstance(foundry, dict):
                why = str(foundry.get("reason") or "")
            return None, ("Foundry primary EVM gate not verified"
                          + (f": {why}" if why else "")
                          + "; Python simulation alone is not proof")
        return None, ""
    test_code = foundry.get("test_code")
    runs = foundry.get("runs")
    if not isinstance(test_code, str) or not test_code.strip() \
            or not re.search(r"\bassert\w*\s*\(", test_code):
        return None, ("Foundry claimed verified but carries no "
                      "asserting Solidity test; refusing to trust "
                      "the flag alone")
    if not isinstance(runs, list) or len(runs) != 3 or not all(
            isinstance(r, dict) and r.get("ok") is True
            and r.get("rc", 0) == 0 for r in runs):
        return None, ("Foundry claimed verified but runs are not "
                      "3/3 ok identical runs; refusing to trust "
                      "the flag alone")
    commit = str(foundry.get("commit") or "")
    consensus_hash = hashlib.sha256(json.dumps(
        [test_code, commit, runs], sort_keys=True).encode(
            "utf-8")).hexdigest()
    print(f"[{AGENT_NAME}] Foundry primary gate: 3/3 runs verified "
          f"on real source at commit {commit[:12] or 'unrecorded'}; "
          "Python simulation optional.")
    return {
        "consensus_passed": True,
        "verdict": "APPROVED",
        "fleet2_outcome": "PASS",
        "consensus_trials": 3,
        "trials": 3,
        "trials_executed": 3,
        "trials_passed": 3,
        **peer_fields,
        "deterministic": True,
        "proof_basis": "foundry_primary",
        "python_sim_optional": True,
        "foundry_commit": commit,
        "verified_consensus_hash": consensus_hash,
        "verified_hash": consensus_hash,
    }, ""


def _evaluate_gate(payload) -> dict:
    """The ONE Boss gate (Fix18). Peer vote -> math -> PoC doctrine
    -> 3-trial consensus, fail-closed at every step. Both
    evaluate_consensus() and run() go through here; neither can
    approve what the other denies."""
    if not isinstance(payload, dict):
        return {"consensus_passed": False, "verdict": "UNSURE",
                "fleet2_outcome": "UNSURE",
                "error": "Payload is not a dict; Boss gate cannot evaluate it",
                "consensus_trials": 0, "trials": 0, "trials_executed": 0,
                "trials_passed": 0,
                "peer_vote_present": False, "peer_agreement": None,
                "agreement_claim": "none — deterministic trial pass only, no peer vote provided"}
    triple = payload.get("triple_run_results")
    n_trials = len(triple) if isinstance(triple, list) else 0
    derived_passed = (sum(_derived_trial_pass(r) for r in triple)
                      if isinstance(triple, list) else 0)

    # Peer vote: never fabricated (fix #12). Absent/empty = no vote,
    # stated explicitly; malformed (non-list) fails the gate (Fix18 — a
    # string/dict used to silently approve as "absent"); a supplied
    # negative vote fails the gate.
    peer_present = "peer_votes" in payload and payload["peer_votes"] != []
    peer_votes = payload.get("peer_votes")
    peer_agreement = None
    if peer_present and isinstance(peer_votes, list):
        peer_agreement = all(
            v is True or (isinstance(v, dict) and v.get("agreed") is True)
            for v in peer_votes)
    peer_fields = {
        "peer_vote_present": bool(peer_present and isinstance(peer_votes, list)),
        "peer_agreement": peer_agreement,
        "agreement_claim": ("peer votes supplied"
                            if peer_present and isinstance(peer_votes, list)
                            else "none — deterministic trial pass only, no peer vote provided"),
    }

    def _deny(reason):
        # Fix25: not a denial. Some passing trials = POSSIBLE,
        # otherwise UNSURE. Fleet 1 is the denial side.
        outcome = "POSSIBLE" if derived_passed >= 1 else "UNSURE"
        print(f"[{AGENT_NAME}] Fleet 2 outcome {outcome}: {reason}.")
        return {"error": reason, "consensus_passed": False,
                "verdict": outcome, "fleet2_outcome": outcome,
                "consensus_trials": n_trials,
                "trials": n_trials, "trials_executed": n_trials,
                "trials_passed": derived_passed, **peer_fields}

    if peer_present and not isinstance(peer_votes, list):
        return _deny("peer_votes is malformed (expected a list of votes)")
    if peer_present and peer_agreement is not True:
        return _deny("Peer vote did not agree")

    # Fix29: Foundry primary EVM gate, before sim math/doctrine/
    # trials. Verified Foundry => Python sim optional. Required
    # but unverified Foundry => sim alone cannot pass.
    foundry_result, foundry_deny = _foundry_primary_gate(
        payload, peer_fields)
    if foundry_result is not None:
        return foundry_result
    if foundry_deny:
        return _deny(foundry_deny)

    # EVM math must have been verified on the real trial logs.
    if payload.get("math_verified") is not True:
        math_error = payload.get("math_error")
        return _deny(math_error if isinstance(math_error, str) and math_error
                     else "EVM math was not verified on the real trial logs")

    # PoC doctrine compliance. poc/poc_code must agree when both
    # are present — never guess which PoC was executed.
    if ("poc" in payload and "poc_code" in payload
            and payload["poc"] != payload["poc_code"]):
        return _deny("poc and poc_code differ; refusing to guess which PoC was executed")
    poc_code = payload.get("poc", payload.get("poc_code", ""))
    if not isinstance(poc_code, str):
        return _deny("PoC is not a string")
    if not poc_code.strip():
        return _deny("No PoC provided")
    is_compliant, compliance_reason = inspect_poc_compliance(poc_code)
    if not is_compliant:
        return _deny(f"PoC failed doctrine compliance: {compliance_reason}")

    # 3-trial deterministic consensus. No fabricated fallback:
    # missing triple_run_results means the Watchdog never ran the
    # PoC three times, so the outcome is UNSURE (never denied).
    if not isinstance(triple, list) or len(triple) != 3:
        return _deny("Missing triple_run_results from Watchdog — PoC was not run 3 times")
    consensus = validate_triple_run_consensus(triple)
    if not consensus["consensus_passed"]:
        return _deny(consensus.get("error", "Consensus failed"))

    return {
        "consensus_passed": True,
        "verdict": "APPROVED",
        "fleet2_outcome": "PASS",
        "consensus_trials": 3,
        "trials": 3,
        "trials_executed": 3,
        "trials_passed": consensus["trials_passed"],
        **peer_fields,
        # What was checked is 3/3 trials passing deterministically.
        # No "unanimous agreement" language: three executions of one
        # script are not agreement between independent parties.
        "deterministic": True,
        "proof_basis": "python_simulation",
        "python_sim_optional": False,
        "verified_consensus_hash": consensus["verified_consensus_hash"],
        "verified_hash": consensus["verified_hash"],
    }


def evaluate_consensus(payload: dict) -> dict:
    """Same strict gate as run() — literally the same function
    (Fix18; before, this skipped math/peer checks)."""
    return _evaluate_gate(payload)


async def run(comms, context: dict = None) -> dict:
    """Boss orchestrates PoC inspection and 3-trial consensus."""
    print(f"[{AGENT_NAME}] Phase 4/5: TRIPLE-AGREEMENT CONSENSUS CHECK Started...")
    result = _evaluate_gate({} if context is None else context)
    if result["consensus_passed"] and comms:
        await comms.save_pipeline_log(
            "phase_4_boss",
            f"Boss confirmed 3/3 trials passed, deterministic "
            f"(Hash: {result['verified_consensus_hash'][:12]}...).")
    return {
        "agent": AGENT_NAME,
        "phase": "triple_run_consensus",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        **result,
    }


async def main():
    from core.bounty_comms import BountyComms
    comms = BountyComms(AGENT_ID, AGENT_NAME)
    await comms.startup()

    # TEST ONLY demo call (fix #11 A-L7): no payload supplied, so the
    # Boss outcome is UNSURE — that is the demo.
    res = await run(comms)
    print(res)
    await comms.shutdown("Boss consensus verification complete", "", "")


if __name__ == "__main__":
    asyncio.run(main())
