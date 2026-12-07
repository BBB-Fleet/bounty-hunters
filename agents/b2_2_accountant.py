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
"""

import asyncio
import json
import re
import urllib.request
from datetime import datetime
from decimal import Decimal, getcontext, InvalidOperation

# Set global precision for EVM math
getcontext().prec = 28

AGENT_ID = 2
AGENT_NAME = "B2 Accountant"

WEI_PER_ETH = Decimal("1000000000000000000")

# Lines in a trial stdout that carry a wei amount, e.g.
#   "Amount: 1500000000000000000 wei"
#   "attacker balance increased by 2500000000000000000 wei"
#   "Balance: 1000000000000000000"
_AMOUNT_RE = re.compile(
    r"(?i)\b(?:amount|balance|wei|gained|lost|drained|increased|decreased)\b[^0-9\-]*?(-?[\d,]+(?:\.\d+)?)\s*(wei)?\b"
)
# "1.5 ETH (1500000000000000000 wei)" — ETH and wei stated together.
_ETH_WEI_RE = re.compile(
    r"(-?[\d,]+(?:\.\d+)?)\s*ETH\s*\(\s*(-?[\d,]+)\s*wei\s*\)"
)
_GAIN_RE = re.compile(
    r"(?i)\battacker\b[^0-9\-]*?(?:gained|increased|profit)[^0-9\-]*?(-?[\d,]+)\s*wei\b"
)
_LOSS_RE = re.compile(
    r"(?i)\b(?:vault|pool|contract)\b[^0-9\-]*?(?:lost|decreased|drained)[^0-9\-]*?(-?[\d,]+)\s*wei\b"
)


def _parse_int_amount(raw: str):
    """Strict integer parse: '1,500' -> 1500; '1.5' / '1e18' -> None."""
    cleaned = raw.replace(",", "").strip()
    if not re.fullmatch(r"-?\d+", cleaned):
        return None
    return int(cleaned)


def validate_evm_math(execution_log: str) -> tuple:
    """
    Parses the sandbox execution log for token transfers and ensures
    no precision loss or rounding errors occurred in the exploit path.
    Returns (True, reason) or (False, reason). Fail-closed: an empty
    log, or a log with no wei amounts at all, FAILS.
    """
    if not execution_log or not execution_log.strip():
        return False, "Execution log is empty; no EVM amounts to validate."

    # 1. Every amount the log claims must be an exact integer (wei).
    amounts = []
    for m in _AMOUNT_RE.finditer(execution_log):
        raw = m.group(1)
        value = _parse_int_amount(raw)
        if value is None:
            return False, f"Non-integer wei amount in execution log: {raw!r} (precision loss)."
        if value < 0:
            return False, f"Negative wei amount in execution log: {value}."
        amounts.append(value)
    if not amounts:
        return False, "Execution log contains no wei amounts to validate."

    # 2. ETH <-> wei conversions stated in the log must be exact at 18 decimals.
    for m in _ETH_WEI_RE.finditer(execution_log):
        try:
            eth_value = Decimal(m.group(1).replace(",", ""))
            wei_value = int(m.group(2).replace(",", ""))
        except (InvalidOperation, ValueError):
            return False, "Unparseable ETH/wei pair in execution log."
        if eth_value * WEI_PER_ETH != Decimal(wei_value):
            return False, (
                f"ETH/wei mismatch in execution log: {m.group(1)} ETH != "
                f"{wei_value} wei at 18 decimals."
            )

    # 3. Conservation: attacker gain must equal vault loss when both logged.
    gain_m = _GAIN_RE.search(execution_log)
    loss_m = _LOSS_RE.search(execution_log)
    if gain_m and loss_m:
        gain = _parse_int_amount(gain_m.group(1))
        loss = _parse_int_amount(loss_m.group(1))
        if gain is None or loss is None:
            return False, "Unparseable gain/loss amounts in execution log."
        if gain != loss:
            return False, (
                f"Conservation failure: attacker gained {gain} wei but "
                f"vault lost {loss} wei."
            )

    return True, f"EVM math validated on {len(amounts)} logged wei amount(s)."


def calculate_roi(gas_used: int, gas_price_gwei: Decimal, eth_price_usd: Decimal, estimated_bounty_usd: Decimal) -> dict:
    """
    Calculates the exact cost of executing the PoC on-chain vs the expected bounty payout.

    Fix #10 (F2-M4 latent): `estimated_bounty_usd` MUST be a
    finding-level payout estimate. The program's published maximum
    (`program_max_payout_usd` / `bounty_size_usd`) is NEVER a valid
    input here — the Dec 2 ROI figures came from exactly that
    substitution. No finding-level estimate exists in this pipeline,
    so in production this is never called with a real estimate.
    """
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

    mock_payload = {
        "execution_log": "Transferred 1000000000000000000 wei.",
        "gas_used": 300000,
        "gas_price_gwei": 45.0,
        "eth_price_usd": 3200.0,
        "estimated_bounty_usd": 15000.0
    }

    res = await run(comms, mock_payload)
    print(res)
    await comms.shutdown("Accountant validation complete", "", "")

if __name__ == "__main__":
    asyncio.run(main())
