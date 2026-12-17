"""
BBB Fleet 2: Bounty Hunters — Agent 2: Accountant (Yield & ROI Optimizer)
========================================================================
Phase 5 agent. Validates all financial math (18-decimal precision) derived
from the sandbox execution logs. Calculates exact gas costs and signs off
on the ROI before handing the package to the Broadcaster/Closer.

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
"""

import asyncio
import json
import re
import urllib.request
from datetime import datetime
from decimal import Decimal, getcontext

# Set global precision for EVM math
getcontext().prec = 28

AGENT_ID = 2
AGENT_NAME = "B2 Accountant"

# Structured, typed value lines in a trial stdout. A PoC emits one of
# these next to the RPC call / computation that produced the value, e.g.
#   RPC_VALUE {"method": "eth_getBalance", "kind": "wei", "value": 1500000000000000000}
#   SIM_VALUE {"kind": "wei", "value": 200000000000000000000, "computed_from": "withdraw(vault_balance, deposit)", "role": "attacker_gain"}
# Only these lines are validated amounts (fix #11 A-M3). Free-text
# stdout is never an amount, however keyword-shaped it looks.
_RPC_VALUE_RE = re.compile(r"^\s*RPC_VALUE\s+(\{.*\})\s*$")
_SIM_VALUE_RE = re.compile(r"^\s*SIM_VALUE\s+(\{.*\})\s*$")
# Integer units a typed line may carry. "wei" is an EVM transfer unit;
# "lamports" is Solana's; "token_units" / "price_feed" / "raw_uint256"
# are raw on-chain uint256 reads labelled with their true unit (fix #11
# A-M4 — never relabelled "wei").
_TYPED_KINDS = {"wei", "lamports", "token_units", "price_feed", "raw_uint256"}
# Non-amount kinds that may appear on legacy RPC_VALUE lines: chain
# grounding is not an amount, so it is skipped (noted by omission
# from `amounts`), never a math-gate failure. New PoCs emit a
# dedicated CHAIN_GROUNDING line instead, which this parser ignores
# as free text.
_NON_AMOUNT_KINDS = {"chain_id"}


def _parse_typed_value(line: str):
    """Parse one RPC_VALUE / SIM_VALUE line.

    Returns (kind, value, role, error). `error` is a fail-closed reason
    when the line claims to be typed but is malformed or mistyped; a
    non-typed line returns (None, None, None, None).
    """
    m = _RPC_VALUE_RE.match(line) or _SIM_VALUE_RE.match(line)
    if not m:
        return None, None, None, None
    try:
        data = json.loads(m.group(1))
    except (json.JSONDecodeError, ValueError):
        return None, None, None, "Malformed structured value line in execution log."
    if not isinstance(data, dict):
        return None, None, None, "Malformed structured value line in execution log."
    kind = data.get("kind")
    if kind in _NON_AMOUNT_KINDS:
        return None, None, None, None
    if kind not in _TYPED_KINDS:
        return None, None, None, f"Unknown typed value kind in execution log: {kind!r}."
    value = data.get("value")
    if isinstance(value, bool) or not isinstance(value, int):
        return None, None, None, (
            f"Non-integer typed value in execution log: {value!r} (precision loss)."
        )
    if value < 0:
        return None, None, None, f"Negative typed value in execution log: {value}."
    return kind, value, data.get("role"), None


def validate_evm_math(execution_log: str) -> tuple:
    """
    Validates the sandbox execution log's amounts — but ONLY amounts
    carried on structured, typed lines (RPC_VALUE / SIM_VALUE, fix #11
    A-M3). Free-text stdout is ignored entirely: it is never evidence
    of a transfer or a computation, however keyword-shaped it looks.

    Returns (True, reason) or (False, reason). Fail-closed: an empty
    log, or a log with no typed values at all, FAILS. A typed line
    with a non-integer or negative value FAILS. Conservation
    (attacker gain == vault loss) is checked when both roles are
    logged as typed wei values.
    """
    if not execution_log or not execution_log.strip():
        return False, "Execution log is empty; no EVM amounts to validate."

    amounts = []
    wei_amounts = []
    gain = None
    loss = None
    for line in execution_log.splitlines():
        kind, value, role, error = _parse_typed_value(line)
        if error:
            return False, error
        if kind is None:
            continue  # free text: never a validated amount
        amounts.append(value)
        if kind == "wei":
            wei_amounts.append(value)
            if role == "attacker_gain":
                gain = value
            elif role == "vault_loss":
                loss = value
    if not amounts:
        return False, (
            "Execution log contains no structured RPC/simulation values "
            "to validate; free-text amounts are not evidence."
        )

    # Conservation: attacker gain must equal vault loss when both logged
    # as typed wei values with those roles.
    if gain is not None and loss is not None and gain != loss:
        return False, (
            f"Conservation failure: attacker gained {gain} wei but "
            f"vault lost {loss} wei."
        )

    return True, f"EVM math validated on {len(amounts)} structured value(s)."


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
    print(f"[{AGENT_NAME}] Phase 5: FINANCIAL VALIDATION started...")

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
        "timestamp": datetime.utcnow().isoformat()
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
