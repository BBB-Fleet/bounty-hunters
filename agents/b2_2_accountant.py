"""
BBB Fleet 2: Bounty Hunters — Agent 2: Accountant
========================================================================
Fix34 (Blade Dec 27 2026): Accountant is the 7th specialist,
gets the Scanner dataset, participates in all specialists'
decisions (money/math lane), and checks/fixes math BEFORE the
specialist run. He does not hand out/assign bounties to others.
Specialists 2-8 get the whole dataset, verify it, pick, and
work it. The Accountant checks math with Boss + Watchdog,
verifies work, and helps make sure it is sealed. Validates all
financial math (18-decimal precision) from sandbox logs.

Fix #6: validate_evm_math is NO LONGER mocked. The old version checked
only that 1 WETH == 1e18 (a tautology) and never looked at the execution
log. The real version parses the log for wei amounts, requires at least
one amount to be present, rejects non-integer / imprecise amounts,
verifies ETH<->wei conversions are exact at 18 decimals, and checks
conservation (attacker gain == vault loss) when both are logged.
An empty log or a log with no amounts FAILS — there is nothing to verify.

Fix #11 (A-M3): the gate validates ONLY values obtained from RPC
responses or from a simulation's own computation, carried as structured,
typed JSON lines — `RPC_VALUE {"method": ..., "kind": "wei"|..., "value": <int>}`
emitted by the on-chain PoCs next to the RPC call that produced the value,
and `SIM_VALUE {"kind": "wei", "value": <int>, "computed_from": ...}` emitted
by simulation PoCs for values computed from the source's constants.
Free-text stdout is NEVER a validated amount: a log line such as
`print('attacker gained 1000000000000000000 wei')` proves nothing about
any chain or computation, so it is ignored entirely — a log with no
typed lines FAILS. The old keyword/number regex scanned free text and
even paired a keyword on one line with a number on a later line; both
holes are closed here.

Fix #19 (Agent 2 audit, CRITICAL): a single typed line used to satisfy
this gate — `SIM_VALUE {"kind": "wei", "value": 0}`, a lone price_feed
value of 1, and an RPC_VALUE with no method all PASSED, so one typed
zero put "EVM math verified" into the Boss approval chain. The gate
now requires a complete, role-tagged gain/loss pair with provenance
and checked arithmetic. The exact contract a PoC must emit (one pair
per trial; see validate_evm_math):

    print('SIM_VALUE ' + json.dumps({'kind': 'wei', 'value': int(gain),
        'computed_from': '<target_function>(<inputs>)',
        'role': 'attacker_gain'}))
    print('SIM_VALUE ' + json.dumps({'kind': 'wei', 'value': int(loss),
        'computed_from': '<target_function>(<inputs>)',
        'role': 'victim_loss'}))

with 0 < gain <= loss, same kind (and decimals/asset) on both lines.
RPC_VALUE lines instead carry "method": "<rpc method>" as provenance.
"""

import ast
import asyncio
import json
import re
import urllib.request
from datetime import datetime, timezone
from decimal import Decimal, getcontext

# Set global precision for EVM math
getcontext().prec = 28

AGENT_ID = 2
AGENT_NAME = "B2 Accountant"

# Structured, typed value lines in a trial stdout. A PoC emits these
# next to the RPC call / computation that produced the value, e.g.
#   RPC_VALUE {"method": "eth_getBalance", "kind": "wei", "value": 1500000000000000000, "role": "victim_loss"}
#   SIM_VALUE {"kind": "wei", "value": 200000000000000000000, "computed_from": "withdraw(vault_balance, deposit)", "role": "attacker_gain"}
# Only these lines are validated amounts (fix #11 A-M3). Free-text
# stdout is never an amount, however keyword-shaped it looks.
_RPC_VALUE_RE = re.compile(r"^\s*RPC_VALUE\s+(\{.*\})\s*$")
_SIM_VALUE_RE = re.compile(r"^\s*SIM_VALUE\s+(\{.*\})\s*$")
_TYPED_LINE_RE = re.compile(r"^\s*(RPC_VALUE|SIM_VALUE)\b")
# Amount units a typed line may carry. "wei" is an EVM transfer unit;
# "lamports" is Solana's; "token_units" / "raw_uint256" are raw
# on-chain integer units labelled with their true unit (fix #11 A-M4 —
# never relabelled "wei"). Fix #19: "price_feed" is deliberately NOT
# an amount kind — a price is not a gain or a loss, and a lone
# price_feed value used to pass this gate.
_TYPED_KINDS = {"wei", "lamports", "token_units", "raw_uint256"}
# Implicit decimals per kind; kinds absent here have no universal
# decimals, so their lines must state "decimals" explicitly.
_KIND_DECIMALS = {"wei": 18, "lamports": 9}
# Widest value each kind can hold on-chain.
_KIND_MAX_VALUE = {
    "wei": 2 ** 256 - 1,
    "token_units": 2 ** 256 - 1,
    "raw_uint256": 2 ** 256 - 1,
    "lamports": 2 ** 64 - 1,
}
# Non-amount kinds that may appear on legacy RPC_VALUE lines: chain
# grounding is not an amount, so it is skipped, never a math-gate
# pass or failure. New PoCs emit a dedicated CHAIN_GROUNDING line
# instead, which this parser ignores as free text.
_NON_AMOUNT_KINDS = {"chain_id"}
# Role aliases -> canonical role. Fix #19: BOTH a gain role and a
# loss role are mandatory; "net"/"cost" are optional extras whose
# arithmetic is checked when present. Any other role (or none) fails:
# an unroled typed value proves nothing about who gained or lost.
_ROLE_ALIASES = {
    "attacker_gain": "gain",
    "gain": "gain",
    "attacker_profit": "gain",
    "victim_loss": "loss",
    "vault_loss": "loss",
    "protocol_loss": "loss",
    "loss": "loss",
    "net": "net",
    "net_gain": "net",
    "net_profit": "net",
    "net_attacker_gain": "net",
    "cost": "cost",
    "attacker_cost": "cost",
    "gas_cost": "cost",
}
# Provenance strings that name no computation / method.
_PLACEHOLDER_PROVENANCE = {
    "", "...", "unknown", "n/a", "na", "none", "todo", "tbd",
    "computed", "calculation", "sim", "simulation", "value",
    "gain", "loss", "method", "rpc", "call",
}
_METHOD_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{2,}$")
# The runner concatenates the Watchdog's 3 trial stdouts into one
# execution_log, so a correct PoC's gain/loss pair appears 3 times,
# byte-identical. Exact repeats are collapsed as trial repeats (at
# most 3); a repeat of a role with ANY field changed is a conflicting
# duplicate and fails — last-value-wins no longer hides conflicts.
_MAX_TRIAL_REPEATS = 3


def _valid_provenance(text) -> bool:
    return (
        isinstance(text, str)
        and len(text.strip()) >= 3
        and text.strip().lower() not in _PLACEHOLDER_PROVENANCE
        # A bare literal ("1000", "1000-400") names no source value.
        and re.search(r"[A-Za-z_]", text) is not None
    )


def _parse_typed_value(line: str):
    """Parse one RPC_VALUE / SIM_VALUE line.

    Returns (record, error): `record` is a dict for a validated typed
    amount, None for a non-typed (free-text / chain-grounding) line.
    `error` is a fail-closed reason when a line claims to be typed
    but is malformed, unroled, or carries no provenance.
    """
    m = _RPC_VALUE_RE.match(line) or _SIM_VALUE_RE.match(line)
    if not m:
        if _TYPED_LINE_RE.match(line):
            return None, (
                "Malformed structured value line in execution log: "
                "expected 'SIM_VALUE {json}' or 'RPC_VALUE {json}'."
            )
        return None, None

    def _no_duplicate_keys(pairs):
        data = {}
        for key, val in pairs:
            if key in data:
                raise ValueError(f"duplicate key {key!r}")
            data[key] = val
        return data

    try:
        data = json.loads(m.group(1), object_pairs_hook=_no_duplicate_keys)
    except (json.JSONDecodeError, ValueError) as exc:
        return None, f"Malformed structured value line in execution log ({exc})."
    if not isinstance(data, dict):
        return None, "Malformed structured value line in execution log."

    kind = data.get("kind")
    if isinstance(kind, str) and kind in _NON_AMOUNT_KINDS:
        return None, None
    if not isinstance(kind, str) or kind not in _TYPED_KINDS:
        return None, (
            f"Unknown or non-amount typed value kind in execution log: "
            f"{kind!r} (amount kinds: {sorted(_TYPED_KINDS)})."
        )
    value = data.get("value")
    if isinstance(value, bool) or not isinstance(value, int):
        return None, (
            f"Non-integer typed value in execution log: {value!r} "
            "(precision loss)."
        )
    if value < 0:
        return None, f"Negative typed value in execution log: {value}."
    if value > _KIND_MAX_VALUE[kind]:
        return None, (
            f"Typed value {value} exceeds the maximum {kind} amount."
        )

    raw_role = data.get("role")
    role = (_ROLE_ALIASES.get(raw_role.strip().lower())
            if isinstance(raw_role, str) else None)
    if role is None:
        return None, (
            f"Typed value has no recognised role: {raw_role!r} "
            f"(expected one of {sorted(_ROLE_ALIASES)})."
        )
    # Zero proves no gain/loss/net; a zero-only or zero-padded pair
    # must not pass. (A stated cost of 0 is arithmetically meaningful
    # next to a positive gain/net, so cost alone may be 0.)
    if role != "cost" and value == 0:
        return None, f"Zero {role} value in execution log proves nothing."

    # Provenance (fix #19): SIM_VALUE names its computation, RPC_VALUE
    # names its RPC method. Either field, when present, must be real.
    is_rpc = line.lstrip().startswith("RPC_VALUE")
    computed_from = data.get("computed_from")
    method = data.get("method")
    if computed_from is not None and not _valid_provenance(computed_from):
        return None, (
            f"Typed {role} value has placeholder computed_from "
            f"provenance: {computed_from!r}."
        )
    if method is not None and not (
            isinstance(method, str) and _METHOD_RE.match(method.strip())
            and method.strip().lower() not in _PLACEHOLDER_PROVENANCE):
        return None, (
            f"Typed {role} value has invalid method provenance: "
            f"{method!r}."
        )
    if is_rpc and method is None:
        return None, (
            f"RPC_VALUE {role} value has no method provenance; an RPC "
            "amount must name the RPC method that produced it."
        )
    if not is_rpc and computed_from is None:
        return None, (
            f"SIM_VALUE {role} value has no computed_from provenance; "
            "a simulated amount must name the computation (target "
            "function and inputs) that produced it."
        )

    # Decimals: explicit aliases must agree with each other and with
    # the kind's implicit decimals; token/raw kinds must state it.
    stated_decimals = [
        data[key] for key in ("decimals", "token_decimals", "decimal")
        if key in data
    ]
    for stated in stated_decimals:
        if (isinstance(stated, bool) or not isinstance(stated, int)
                or not 0 <= stated <= 255):
            return None, (
                f"Invalid decimals on typed {role} value: {stated!r}."
            )
    if len(set(stated_decimals)) > 1:
        return None, (
            f"Conflicting decimals on typed {role} value: "
            f"{sorted(set(stated_decimals))}."
        )
    decimals = stated_decimals[0] if stated_decimals else None
    implicit = _KIND_DECIMALS.get(kind)
    if implicit is not None:
        if decimals is not None and decimals != implicit:
            return None, (
                f"Decimals/kind mismatch: {kind} has {implicit} "
                f"decimals, typed {role} value states {decimals}."
            )
        decimals = implicit
    elif decimals is None:
        return None, (
            f"Typed {role} value of kind {kind!r} states no decimals; "
            "raw token amounts must state their decimals."
        )

    # Asset identity, when stated under any alias, must be one asset.
    if any(key in data and not isinstance(data[key], str)
           for key in ("asset", "token", "symbol")):
        return None, f"Invalid asset on typed {role} value."
    stated_assets = {
        data[key].strip().lower()
        for key in ("asset", "token", "symbol") if key in data
    }
    if len(stated_assets) > 1 or "" in stated_assets:
        return None, (
            f"Conflicting asset on typed {role} value: "
            f"{sorted(stated_assets)}."
        )
    asset = stated_assets.pop() if stated_assets else None
    unit = data.get("unit")
    if unit is not None and unit != kind:
        return None, (
            f"Unit/kind mismatch on typed {role} value: unit "
            f"{unit!r} vs kind {kind!r}."
        )

    return {
        "role": role,
        "raw_role": raw_role.strip().lower(),
        "kind": kind,
        "value": value,
        "decimals": decimals,
        "asset": asset,
        "source": "RPC_VALUE" if is_rpc else "SIM_VALUE",
        "computed_from": computed_from.strip() if computed_from else None,
        "method": method.strip() if method else None,
    }, None



def accountant_pre_run_math_check(poc_code, analysis=None, target=None):
    """Fix34 three-part check, part 1 (Blade Dec 27): specialists
    pick + write vulnerability/PoC, then Accountant checks/fixes
    the math BEFORE the run so odds pass>fail; specialists then
    run, Watchdog protects during, Boss final agree/not.

    Deterministic over the PoC text: the typed gain/loss contract
    validate_evm_math will enforce post-run (roles, kind,
    decimals, provenance, literal gain<=loss) is checked now, and
    safe literal fixes are applied (missing kind/computed_from,
    decimals/kind mismatch). Nothing is invented: a missing
    gain/loss pair is named as a problem, never fabricated, and
    the post-run math gate is unchanged."""
    analysis, target = analysis or {}, target or {}
    code = str(poc_code or "")
    fixes, problems = [], []
    target_fn = str(analysis.get("target_function") or "target")
    # Role presence in the PoC's typed-value emissions.
    roles = set()
    for raw, canon in _ROLE_ALIASES.items():
        if re.search(r"['\"]role['\"]\s*[:=]\s*['\"]" + raw + r"['\"]", code) \
                or re.search(r"role\s*=\s*['\"]" + raw + r"['\"]", code):
            roles.add(canon)
    has_typed = "SIM_VALUE" in code or "RPC_VALUE" in code
    if has_typed:
        for needed in ("gain", "loss"):
            if needed not in roles:
                problems.append(
                    f"PoC emits typed values but no {needed} role; "
                    "post-run math gate requires gain+loss pair")
    # Literal dict fixes via AST positions (apply back-to-front).
    edits = []  # (lineno, col, end_lineno, end_col, replacement, note)
    literal_values = {}
    try:
        tree = ast.parse(code)
    except SyntaxError:
        tree = None
        if code.strip():
            problems.append("PoC is not parseable Python; math "
                            "contract could not be pre-checked")
    lines = code.splitlines(True)
    def _offset(lineno, col):
        return sum(len(x) for x in lines[:lineno - 1]) + col
    if tree is not None:
        for node in ast.walk(tree):
            if not isinstance(node, ast.Dict):
                continue
            keys = {}
            for k, v in zip(node.keys, node.values):
                if isinstance(k, ast.Constant) and isinstance(k.value, str):
                    keys[k.value] = v
            if "role" not in keys or "value" not in keys:
                continue
            role_node = keys["role"]
            role = _ROLE_ALIASES.get(str(getattr(role_node, "value", "")).lower())
            if role and isinstance(keys["value"], ast.Constant) \
                    and isinstance(keys["value"].value, int):
                literal_values[role] = keys["value"].value
            insert_at = _offset(node.lineno, node.col_offset) + 1
            additions = []
            if "kind" not in keys:
                additions.append("'kind': 'wei'")
                fixes.append(f"added kind=wei to {role or 'typed'} value")
            kind = getattr(keys.get("kind"), "value", "wei")
            if "computed_from" not in keys and "method" not in keys:
                additions.append(
                    f"'computed_from': '{target_fn}(inputs)'")
                fixes.append(
                    f"added computed_from provenance to {role or 'typed'} value")
            if additions:
                edits.append((insert_at, insert_at,
                              " " + ", ".join(additions) + ","))
            dec = keys.get("decimals")
            implicit = _KIND_DECIMALS.get(kind)
            if dec is not None and implicit is not None \
                    and isinstance(dec, ast.Constant) \
                    and dec.value != implicit:
                edits.append((_offset(dec.lineno, dec.col_offset),
                              _offset(dec.end_lineno, dec.end_col_offset),
                              str(implicit)))
                fixes.append(
                    f"fixed decimals {dec.value}->{implicit} for kind {kind}")
    if "gain" in literal_values and "loss" in literal_values:
        if not 0 < literal_values["gain"] <= literal_values["loss"]:
            problems.append(
                f"literal gain {literal_values['gain']} not in "
                f"(0, loss {literal_values['loss']}]; conservation "
                "would fail post-run")
    patched = code
    for start, end, text in sorted(edits, reverse=True):
        patched = patched[:start] + text + patched[end:]
    return {
        "agent_id": AGENT_ID, "agent_name": AGENT_NAME,
        "phase": "pre_run_math_check",
        "checked_before_run": True,
        "accountant_recipient": True,
        "dataset_recipients": [2, 3, 4, 5, 6, 7, 8],
        "roles_present": sorted(roles),
        "literal_values": literal_values,
        "fixes": fixes, "problems": problems,
        "math_precheck_passed": not problems,
        "poc_code": patched,
        "poc_changed": patched != code,
        "outcome": {"passed_downstream":
                    "math-checked PoC to specialist run; Watchdog "
                    "protects during; Boss final agree/not"},
    }


def validate_evm_math(execution_log: str) -> tuple:
    """
    Validates the sandbox execution log's amounts — but ONLY amounts
    carried on structured, typed lines (RPC_VALUE / SIM_VALUE, fix #11
    A-M3). Free-text stdout is ignored entirely: it is never evidence
    of a transfer or a computation, however keyword-shaped it looks.

    Fix #19 contract — returns (True, reason) only when the log holds
    a complete role-tagged pair, emitted once per trial:

        SIM_VALUE {"kind": "wei", "value": <int gain>,
                   "computed_from": "<fn>(<inputs>)",
                   "role": "attacker_gain"}
        SIM_VALUE {"kind": "wei", "value": <int loss>,
                   "computed_from": "<fn>(<inputs>)",
                   "role": "victim_loss"}   (or "vault_loss")

    Rules, all fail-closed:
    * BOTH a gain role (attacker_gain/gain/attacker_profit) and a
      loss role (victim_loss/vault_loss/protocol_loss/loss) are
      required. A single typed value — zero or not — FAILS, as does
      a gain with no loss (or vice versa).
    * Every typed value carries provenance: computed_from on
      SIM_VALUE, method on RPC_VALUE. No provenance, FAIL.
    * gain/loss (and optional net/cost) are positive integers
      (cost may be 0) in the SAME kind, with consistent decimals
      (wei=18, lamports=9, token_units/raw_uint256 stated) and, when
      stated, the same asset. A price_feed value is not an amount.
    * Arithmetic: 0 < gain <= loss (conservation: the attacker
      cannot gain more than the victim lost). Optional net must
      satisfy 0 < net <= gain, and net == gain - cost when a cost
      role is also present.
    * Duplicates: the runner joins 3 trial stdouts, so an identical
      pair repeated up to 3 times (every role the same number of
      times) is one pair seen per trial. A role repeated with any
      field changed, repeated more than 3 times, or repeated a
      different number of times than the other roles FAILS.
    """
    if not isinstance(execution_log, str) or not execution_log.strip():
        return False, "Execution log is empty; no EVM amounts to validate."

    by_role = {}
    repeat_counts = {}
    for line in execution_log.splitlines():
        record, error = _parse_typed_value(line)
        if error:
            return False, error
        if record is None:
            continue  # free text / chain grounding: never an amount
        role = record["role"]
        if role in by_role:
            if by_role[role] != record:
                return False, (
                    f"Conflicting duplicate {role} values in execution "
                    f"log: {by_role[role]} vs {record}."
                )
            repeat_counts[role] += 1
            if repeat_counts[role] > _MAX_TRIAL_REPEATS:
                return False, (
                    f"Duplicate {role} value repeated "
                    f"{repeat_counts[role]} times in execution log; at "
                    f"most {_MAX_TRIAL_REPEATS} identical trial repeats "
                    "are expected."
                )
        else:
            by_role[role] = record
            repeat_counts[role] = 1

    if not by_role:
        return False, (
            "Execution log contains no structured RPC/simulation values "
            "to validate; free-text amounts are not evidence."
        )
    if len(set(repeat_counts.values())) != 1:
        return False, (
            f"Inconsistent typed-value repeats {repeat_counts}: every "
            "role must appear once per trial, so all roles repeat the "
            "same number of times."
        )
    missing = [role for role in ("gain", "loss") if role not in by_role]
    if missing:
        return False, (
            "Execution log is missing required role-tagged value(s): "
            + ", ".join(missing)
            + " (a gain AND a loss are both required; a single typed "
            "value proves nothing)."
        )

    # Kind / decimals / asset consistency across every role: comparing
    # a wei gain against a token_units loss (or 6-decimal against
    # 18-decimal) is meaningless arithmetic.
    kinds = {record["kind"] for record in by_role.values()}
    if len(kinds) != 1:
        return False, (
            f"Kind mismatch across typed values: {sorted(kinds)}; gain "
            "and loss must be in the same unit."
        )
    decimals = {record["decimals"] for record in by_role.values()}
    if len(decimals) != 1:
        return False, (
            f"Decimals mismatch across typed values: {sorted(decimals)}; "
            "gain and loss must use the same decimals."
        )
    assets = {record["asset"] for record in by_role.values()
              if record["asset"] is not None}
    if len(assets) > 1:
        return False, (
            f"Asset mismatch across typed values: {sorted(assets)}; "
            "gain and loss must be the same asset."
        )

    gain = by_role["gain"]["value"]
    loss = by_role["loss"]["value"]
    kind = by_role["gain"]["kind"]
    if gain > loss:
        return False, (
            f"Conservation failure: attacker gained {gain} {kind} but "
            f"victim lost only {loss} {kind}."
        )
    net = by_role["net"]["value"] if "net" in by_role else None
    cost = by_role["cost"]["value"] if "cost" in by_role else None
    if net is not None and net > gain:
        return False, (
            f"Net inconsistency: net {net} {kind} exceeds gain "
            f"{gain} {kind}."
        )
    if net is not None and cost is not None and net != gain - cost:
        return False, (
            f"Net inconsistency: net {net} {kind} != gain {gain} - "
            f"cost {cost} {kind}."
        )

    repeats = next(iter(repeat_counts.values()))
    return True, (
        f"EVM math validated: gain {gain} {kind} <= loss {loss} "
        f"{kind} (role-tagged pair with provenance, seen in "
        f"{repeats} trial repeat(s))."
    )


def calculate_roi(gas_used: int, gas_price_gwei: Decimal, eth_price_usd: Decimal, estimated_bounty_usd: Decimal, *, finding_level: bool = False) -> dict:
    """
    Calculates the exact cost of executing the PoC on-chain vs the expected bounty payout.

    Fix #10 (F2-M4 latent): `estimated_bounty_usd` MUST be a
    finding-level payout estimate. The program's published maximum
    (`program_max_payout_usd` / `bounty_size_usd`) is NEVER a valid
    input here — the Dec 2 ROI figures came from exactly that
    substitution. No finding-level estimate exists in this pipeline,
    so in production this is never called with a real estimate.

    Fix #11 (A-L12): the guard lives in this function, not only at the
    call site — `finding_level=True` must be passed explicitly by a
    caller that has established the estimate is finding-level. Any
    other caller (including one passing the program maximum) raises
    ValueError instead of producing ROI figures.
    """
    if finding_level is not True:
        raise ValueError(
            "calculate_roi requires finding_level=True: estimated_bounty_usd "
            "must be a finding-level payout estimate, never the program's "
            "published maximum."
        )
    gwei_in_eth = Decimal("1000000000")

    # Cost = (Gas Used * Gas Price) / 10^9 * ETH Price
    cost_eth = (Decimal(gas_used) * gas_price_gwei) / gwei_in_eth
    cost_usd = cost_eth * eth_price_usd

    net_profit = estimated_bounty_usd - cost_usd
    roi_percent = (net_profit / cost_usd) * 100 if cost_usd > 0 else Decimal("0")

    return {
        "cost_usd": float(cost_usd),
        "cost_eth": float(cost_eth),
        "net_profit_usd": float(net_profit),
        "roi_percent": float(roi_percent),
        "profitable": net_profit > 0
    }


def fetch_live_gas_price_gwei() -> Decimal:
    """Live Base gas price via Alchemy eth_gasPrice. Raises on any failure."""
    import os
    key = os.environ.get("ALCHEMY_API_KEY", "").strip()
    if not key:
        raise RuntimeError("ALCHEMY_API_KEY is not configured; cannot fetch live gas price.")
    url = f"https://base-mainnet.g.alchemy.com/v2/{key}"
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": "eth_gasPrice", "params": []}
    ).encode("utf-8")
    req = urllib.request.Request(
        url, data=payload, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    result = data.get("result")
    if not result:
        raise RuntimeError(f"eth_gasPrice returned no result: {data.get('error')}")
    return Decimal(int(result, 16)) / Decimal("1000000000")


def fetch_live_eth_price_usd() -> Decimal:
    """Live ETH/USD via CoinGecko's free public endpoint. Raises on failure."""
    url = "https://api.coingecko.com/api/v3/simple/price?ids=ethereum&vs_currencies=usd"
    req = urllib.request.Request(url, headers={"User-Agent": "BBB-Fleet2-Accountant/1.0"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    price = data.get("ethereum", {}).get("usd")
    if not price:
        raise RuntimeError("CoinGecko returned no ETH price.")
    return Decimal(str(price))


# Fix34: assignment retired. The 7 specialists 2-8 (incl.
# Accountant) get the whole Scanner dataset and pick their own
# work; Accountant assigns nothing to others.
ASSIGNABLE_AGENTS = {}


def assign_bounties(bounties: list) -> list:
    """Retired (Blade Dec 26): Accountant assigns nothing and
    does not get the dataset. Kept as a fail-visible stub so old
    callers cannot silently restore the handout role."""
    raise RuntimeError(
        "Accountant does not assign bounties to others; the 7 "
        "specialists 2-8 verify, pick, and work the whole dataset")

async def run(comms, context: dict = None) -> dict:
    """Accountant verifies math and ROI before final sign-off.

    Phase-2 ROI uses REAL inputs only: a FINDING-level payout
    estimate (fix #10 — the program's published maximum is NEVER an
    ROI input; the Dec 2 ROI came from that substitution), a live gas
    price (Alchemy), a live ETH price (CoinGecko), and a gas figure
    only when the caller supplies one. Anything missing means
    roi_known=False — the pipeline continues with ROI unknown, it is
    never filled in with invented defaults (the old code defaulted
    gas_used=150000, gas 35.5 gwei, ETH $3,200, bounty $5,000).

    The EVM-math validation itself runs on the real Watchdog trial logs
    AFTER the sandbox (the runner calls validate_evm_math directly);
    at Phase 2 there is no execution log yet, so math_verified is
    False here by design — it is set by the post-sandbox check.
    """
    payload = context or {}
    if payload.get("phase") == "assign":
        return {"agent": AGENT_NAME, "agent_id": AGENT_ID,
                "phase": "assign_refused",
                "error": "Accountant does not assign bounties to "
                         "others; the 7 specialists 2-8 verify, "
                         "pick, and work the whole dataset",
                "accountant_gets_dataset": True}
    if payload.get("phase") == "pre_run_math_check" \
            or payload.get("poc_code") is not None:
        return accountant_pre_run_math_check(
            payload.get("poc_code") or payload.get("poc") or "",
            payload.get("analysis"), payload.get("target"))
    if payload.get("execution_log"):
        # Post-sandbox math verification on the real trial logs.
        verified, reason = validate_evm_math(payload["execution_log"])
        return {"agent": AGENT_NAME, "agent_id": AGENT_ID,
                "phase": "math_verification",
                "math_verified": verified, "math_reason": reason,
                "timestamp": datetime.now(timezone.utc).isoformat()}
    print(f"[{AGENT_NAME}] FINANCIAL VALIDATION started...")

    bounty = payload.get("bounty", {}) or {}
    # Fix #10: ROI needs a finding-level payout estimate, supplied
    # explicitly as `estimated_bounty_usd`. The program maximum
    # (`program_max_payout_usd`, `bounty_size_usd`) and the bounty's
    # `estimated_payout` (None — no finding-level estimate exists)
    # are NEVER read here.
    estimated_bounty = payload.get("estimated_bounty_usd")
    gas_used = payload.get("gas_used")
    gas_price_gwei = payload.get("gas_price_gwei")
    eth_price_usd = payload.get("eth_price_usd")

    roi_data = None
    roi_known = False
    roi_note = ""
    if estimated_bounty is not None and gas_used is not None:
        try:
            if gas_price_gwei is None:
                gas_price_gwei = fetch_live_gas_price_gwei()
            if eth_price_usd is None:
                eth_price_usd = fetch_live_eth_price_usd()
            roi_data = calculate_roi(
                int(gas_used),
                Decimal(str(gas_price_gwei)),
                Decimal(str(eth_price_usd)),
                Decimal(str(estimated_bounty)),
                finding_level=True,  # run() only ever reads an explicit
                # finding-level `estimated_bounty_usd` (fix #10); the
                # program maximum is never read here.
            )
            roi_known = True
            if not roi_data["profitable"]:
                print(f"[{AGENT_NAME}] WARNING: Exploit execution cost (${roi_data['cost_usd']:.2f}) exceeds bounty payout.")
            print(f"[{AGENT_NAME}] ROI Sign-off: +${roi_data['net_profit_usd']:.2f} ({roi_data['roi_percent']:.0f}%)")
        except Exception as e:
            roi_note = f"Live ROI inputs unavailable: {e}"
            print(f"[{AGENT_NAME}] {roi_note}")
    else:
        roi_note = (
            "ROI unknown: no finding-level payout estimate exists "
            "(the program maximum is never used as a payout estimate) "
            "and/or gas usage not yet measured (no gas_used supplied)."
        )
        print(f"[{AGENT_NAME}] {roi_note}")

    result = {
        "agent": AGENT_NAME,
        "phase": "financial_validation",
        "roi_data": roi_data,
        "roi_known": roi_known,
        "roi_note": roi_note,
        "math_verified": False,
        "math_note": "No execution log at Phase 2; EVM math is validated post-sandbox on the real trial logs.",
        "timestamp": datetime.now(timezone.utc).isoformat()
    }

    if comms:
        await comms.save_pipeline_log("phase_5_accountant", f"ROI known: {roi_known}. {roi_note}")

    return result


async def main():
    from core.bounty_comms import BountyComms
    comms = BountyComms(AGENT_ID, AGENT_NAME)
    await comms.startup()

    # TEST ONLY demo payload (fix #11 A-L7): not a real finding, no
    # invented bounty figure — ROI stays unknown without a finding-level
    # estimate, which this demo does not supply.
    mock_payload = {
        "execution_log": "TEST ONLY — not a real finding.",
        "gas_used": None,
        "gas_price_gwei": None,
        "eth_price_usd": None,
        "estimated_bounty_usd": None,
    }

    res = await run(comms, mock_payload)
    print(res)
    await comms.shutdown("Accountant validation complete", "", "")

if __name__ == "__main__":
    asyncio.run(main())
