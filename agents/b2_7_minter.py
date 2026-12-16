"""
BBB Fleet 2: Bounty Hunters — Agent 7: Minter (Smart Contract Specialist)
========================================================================
Phase 3 agent. EVM smart-contract vulnerability specialist.

Generates real EVM/Solidity PoCs that verify target contract state on-chain
via Alchemy JSON-RPC over HTTPS. The generated PoC is a standalone Python script
executable via stdlib only (urllib.request + json) that queries real chain state
(eth_getCode, eth_call, eth_getStorageAt) and exits 0 ONLY when on-chain state
confirms the vulnerability (or target state condition), and exits 1 otherwise.
"""

import os
import sys
import json
import asyncio
from datetime import datetime

AGENT_ID = 7
AGENT_NAME = "B2 Minter Specialist"

try:
    from agents.b2_3_bridge import (extract_specialist_context,
                                    honest_no_target_poc, pick_structural_function,
                                    resolve_evm_chain, honest_not_applicable_poc,
                                    evm_rpc_poc_block, strip_internal_residue)
except ImportError:  # standalone module execution
    from b2_3_bridge import (extract_specialist_context,
                             honest_no_target_poc, pick_structural_function,
                             resolve_evm_chain, honest_not_applicable_poc,
                                    evm_rpc_poc_block, strip_internal_residue)


def _generate_executable_python_poc(target_address: str, title: str, repo_url: str,
                                    target_function: str = "",
                                    function_selector: str = "",
                                    target_file: str = "", picked: dict = None,
                                    chain_info: dict = None) -> str:
    """
    Generates a STANDALONE python script string that verifies on-chain EVM target state
    via Alchemy JSON-RPC HTTPS (stdlib only: urllib.request + json).

    The returned script:
    1. Resolves the named chain's RPC at runtime (Alchemy subdomain +
       ALCHEMY_API_KEY when available, else the chain's public RPC);
       without a resolved chain, returns the not-applicable artifact.
    2. Grounds on eth_chainId + eth_getCode (exit 1 on mismatch/no code)
    3. Performs on-chain reads (eth_call / eth_getStorageAt) to verify target state
    4. Logs every observed on-chain value with its TRUE unit (fix #11
       A-M4): a storage-slot word is a raw uint256 and a probed
       function's return is a raw uint256.
       None of these is a wei transfer and none is labelled "wei".
       Values obtained from RPC are also emitted as structured
       `RPC_VALUE {"method": ..., "kind": ..., "value": <int>}` lines
       so the Accountant's math gate can validate them as typed
       values (fix #11 A-M3); free-text amounts are never evidence.
       Volatile reads (eth_getBalance) are deliberately NOT logged: a
       balance that moves between the three trials breaks the Boss's
       stdout-determinism check.
    5. When the source analysis grounded a target function (fix #9), calls
       its real selector and logs the integer result.
    6. Exits 0 ONLY on a demonstrated unauthorized state change.
       Read-only on-chain reads (storage slots, owner(), eth_call probe)
       can only OBSERVE state: a zero storage slot or a zero owner()
       is exactly the state of a contract whose ownership was
       RENOUNCED (a deliberate hardening step), not a vulnerability,
       so there is no read-only pass condition left in this PoC
       (fix #11 A-H2 — the uninitialized-owner pass is deleted).
       This PoC therefore reports its observations and exits 1 unless
       a future version demonstrates an unauthorized state change.
    """
    if not chain_info or not chain_info.get("ok"):
        return honest_not_applicable_poc(
            AGENT_NAME,
            (chain_info or {}).get("reason")
            or "chain unknown/not EVM: no resolved chain supplied",
            picked)
    _rpc_block = evm_rpc_poc_block(chain_info)
    _chain = chain_info["chain"]
    script = f'''#!/usr/bin/env python3
"""
On-Chain Vulnerability Verification PoC for Target: {target_address}
Chain: {_chain}
Title: {title}
Repo: {repo_url}
Target File: {target_file or "N/A"}
Target Function: {target_function or "N/A"}
"""

import os
import sys
import json
import urllib.request
import urllib.error

TARGET_ADDRESS = "{target_address}".strip()
TITLE = {json.dumps(title)}
TARGET_FUNCTION = {json.dumps(target_function)}
FUNCTION_SELECTOR = {json.dumps(function_selector or (picked or {}).get("selector", ""))}
FUNCTION_CALLDATA = {json.dumps((picked or {}).get("calldata", ""))}

{_rpc_block}
def rpc_call(url, method, params):
    payload = json.dumps({{
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params
    }}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={{"Content-Type": "application/json", "User-Agent": "PoC-Verifier/1.0"}}
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if "error" in data:
                print(f"[!] RPC Error: {{data['error']}}")
                return None
            return data.get("result")
    except Exception as e:
        print(f"[!] HTTP/Network Request Failed: {{e}}")
        return None

def _as_uint256(hex_str):
    """Decode a 32-byte eth_call result to an int, or None."""
    if not hex_str or not isinstance(hex_str, str):
        return None
    h = hex_str.strip()
    if not h.startswith("0x") or len(h) != 66:
        return None
    try:
        return int(h, 16)
    except ValueError:
        return None

def verify():
    if not TARGET_ADDRESS or not TARGET_ADDRESS.startswith("0x") or len(TARGET_ADDRESS) != 42:
        print(f"[!] Failure: Invalid or missing target address: '{{TARGET_ADDRESS}}'")
        sys.exit(1)

    url = rpc_url_for_chain()
    if not url:
        print("[!] Failure: No RPC endpoint available for the named chain.")
        sys.exit(1)

    print(f"[*] Target Contract: {{TARGET_ADDRESS}}")
    print(f"[*] Checking on-chain deployment on {{CHAIN}}...")

    try:
        code = assert_chain_grounding(url, TARGET_ADDRESS)
    except Exception as e:
        print(f"[!] Failure: chain grounding failed: {{e}}")
        sys.exit(1)

    assert len(code) > 2, "target has no deployed bytecode"
    print(f"[+] Verified target contract code exists at {{TARGET_ADDRESS}} (byte length: {{(len(code)-2)//2}} bytes)")

    # Perform domain-specific on-chain inspection based on target title / bug class.
    # These reads are OBSERVATIONS ONLY. The old code set verified=True
    # whenever any read returned a non-None value — i.e. whenever the
    # contract merely existed and answered RPC — so every deployed
    # contract "verified". That tautology is removed (fix #6).
    slot0 = rpc_call(url, "eth_getStorageAt", [TARGET_ADDRESS, "0x0", "latest"])
    owner_res = rpc_call(url, "eth_call", [{{"to": TARGET_ADDRESS, "data": "0x8da5cb5b"}}, "latest"])
    print(f"[*] Storage slot 0: {{slot0}}")
    slot0_int = _as_uint256(slot0)
    if slot0_int is not None:
        # True unit: a raw storage word, NOT a wei amount (fix #11 A-M4).
        print(f"[*] Storage slot 0 word (raw uint256): {{slot0_int}}")
        print("RPC_VALUE " + json.dumps({{"method": "eth_getStorageAt", "kind": "raw_uint256", "value": slot0_int}}))
    print(f"[*] owner() call result: {{owner_res}}")

    # Grounded function call (fix #9): the source analysis identified a
    # real function in the fetched source; call its selector and log the
    # integer result. A revert/empty result is "no signal", not a pass.
    if FUNCTION_SELECTOR:
        # Structural probe (fix #12): real selector/calldata for the real
        # function picked from inventory/source; outcome logged honestly,
        # eth_call success alone is never a vulnerability pass.
        fn_res = rpc_call(url, "eth_call", [{{"to": TARGET_ADDRESS, "data": FUNCTION_CALLDATA or FUNCTION_SELECTOR}}, "latest"])
        print("STRUCTURAL_PROBE " + json.dumps({{"function": TARGET_FUNCTION,
            "calldata": FUNCTION_CALLDATA or FUNCTION_SELECTOR,
            "result": fn_res if isinstance(fn_res, str) else None,
            "outcome": "returned" if isinstance(fn_res, str) and fn_res != "0x" else "reverted_or_empty"}}))
        fn_int = _as_uint256(fn_res)
        if fn_int is not None:
            # True unit: a raw uint256 return value, NOT wei (fix #11 A-M4).
            print(f"[*] Function {{TARGET_FUNCTION}}() returned raw uint256 value: {{fn_int}}")
            print("RPC_VALUE " + json.dumps({{"method": "eth_call", "kind": "raw_uint256", "value": fn_int}}))
        else:
            print(f"[*] Function {{TARGET_FUNCTION}}() returned no uint256 value: {{fn_res}}")

    # No read-only pass condition exists (fix #11 A-H2): a zero storage
    # slot, or owner() returning the zero address, is exactly the state
    # of a contract whose ownership was RENOUNCED — a deliberate
    # hardening step — or of any contract whose first state variable
    # happens to be zero. It is an observation, not a vulnerability,
    # and it must never exit 0. A pass requires a demonstrated
    # unauthorized state change, which read-only RPC calls cannot show.
    # This PoC therefore reports what it observed and exits 1.
    print(f"[!] Failure: no unauthorized state change demonstrated for {{TARGET_ADDRESS}} (read-only observations only).")
    sys.exit(1)

if __name__ == "__main__":
    verify()
'''
    return strip_internal_residue(script)


def generate_dynamic_poc_and_draft(target_title: str, repo_url: str, contract_address: str = "", source_files: list = None, analysis: dict = None, picked: dict = None, chain_info: dict = None) -> tuple[str, str, str]:
    """
    Generates (target_file, vulnerability_draft, executable_python_poc).

    Honesty rules (fix #6):
    - The draft states an UNVERIFIED HYPOTHESIS keyed off the program
      title, never a confirmed vulnerability. The old code asserted a
      specific bug (paymaster bypass / Permit2 drain / reentrancy) as
      fact with a root cause and impact, without any evidence from
      source code. Nothing here claims the bug exists until a PoC
      demonstrates it.
    - target_file comes from actually fetched source when available;
      otherwise it is "" (unknown), never a guessed path presented
      as the vulnerable file.
    - No contract address -> no PoC target: the caller must refuse to
      generate a PoC (see run()). The zero address is never used as a
      stand-in target.

    Fix #9: when the source analysis grounded a real file/function in
    the fetched source, that citation replaces the keyword guess, and
    the hypothesis is the analysis's (still UNVERIFIED until the PoC
    demonstrates it). The PoC calls the grounded function's selector.
    """
    analysis = analysis or {}
    target_addr = contract_address or ""
    # No keyword-invented bug class or file (fix #12): the old draft
    # guessed "Paymaster.sol / UniversalRouter.sol / YieldVault.sol" and
    # a reentrancy/paymaster/permit2 class from the program title alone.
    # The attempt is aimed at the real picked function, or says none.
    if analysis.get("grounded"):
        vuln_class = f"{analysis.get('vulnerability_class', 'other')} (source analysis, UNVERIFIED)"
        suspected = (f"{analysis.get('target_file')} {analysis.get('target_function')}() "
                     f"lines {analysis.get('line_start')}-{analysis.get('line_end')} "
                     f"(grounded in fetched source)")
    elif picked:
        vuln_class = "unclassified — structural attempt, no grounded hypothesis"
        suspected = (f"{picked.get('signature')} in {picked.get('file') or 'unknown file'} "
                     f"(real function from {picked.get('origin')}; analysis ungrounded)")
    else:
        vuln_class = "unclassified — no source function available"
        suspected = "none — no function confirmed from fetched source/inventory"
    # Prefer the analysis's grounded file, then a real file from fetched
    # source, over the keyword guess.
    target_file = analysis.get("target_file") or ""
    if not target_file:
        for f in (source_files or []):
            path = (f or {}).get("path", "")
            if path.endswith(".sol") and ("contracts/" in path or path.startswith("src/")):
                target_file = path
                break
    # Fix #11 (A-L4): the keyword guess (`suspected`) NEVER becomes the
    # structured target_file — it stays prose only. An unconfirmed
    # target file is "" (unknown), never a guessed path presented as
    # the vulnerable file. The draft below carries the guess as a
    # labelled hypothesis, not as a fact.

    hypothesis_text = analysis.get("hypothesis") or (
        "No grounded hypothesis: this is a structural attempt on the real "
        "function above. "
        "It is NOT evidence of a vulnerability. The executable PoC verifies on-chain "
        "state via JSON-RPC with read-only calls only: it observes state and "
        "exits 1 unless an unauthorized state change is demonstrated. "
        "A zero storage slot or a zero owner() is NOT a vulnerability "
        "(renounced ownership); anything else exits 1 and this finding "
        "is denied before Fleet 1."
    )
    foundry_test = ""
    if target_addr:
        foundry_test = (
            f"contract TargetVerificationTest is Test {{\n"
            f"    address public target = {target_addr};\n"
            f"    function test_target_state() public {{\n"
            f"        assertTrue(target.code.length > 0, \"Target contract must be deployed on-chain\");\n"
            f"    }}\n"
            f"}}\n"
        )
    else:
        # No zero-address stand-in (fix #11 A-L4): without a real
        # target address there is no reference test to write.
        foundry_test = (
            "// No target address provided — reference test omitted "
            "(the zero address is never used as a stand-in target).\n"
        )
    draft = (
        f"TARGET ANALYSIS — UNVERIFIED HYPOTHESIS (not a confirmed finding).\n"
        f"Target: {target_title}\n"
        f"Target contract: {target_addr or 'NOT PROVIDED — no PoC demonstration possible without a real address'}\n"
        f"Repository: {repo_url or 'not provided'}\n"
        f"Suspected file: {target_file or 'unknown — no file confirmed from fetched source'}\n"
        f"Function aimed at (NOT a confirmed vulnerability): {suspected}\n"
        f"Hypothesized class: {vuln_class}\n\n"
        f"{hypothesis_text}\n\n"
        f"--- FOUNDRY REFERENCE TEST (DOCUMENTATION ONLY — not executed) ---\n"
        f"```solidity\n"
        f"// SPDX-License-Identifier: MIT\n"
        f"pragma solidity ^0.8.20;\n"
        f"import \"forge-std/Test.sol\";\n\n"
        f"{foundry_test}"
        f"```"
    )

    poc_code = _generate_executable_python_poc(
        target_addr, target_title, repo_url,
        target_function=(picked or {}).get("signature") or analysis.get("target_function", ""),
        function_selector=analysis.get("function_selector", ""),
        target_file=target_file, picked=picked, chain_info=chain_info,
    )
    return target_file, draft, poc_code


async def run(comms=None, context: dict = None) -> dict:
    payload = context or {}
    print(f"[{AGENT_NAME}] Phase 3: SMART CONTRACT DOMAIN TRIAGE started...")

    ctx = extract_specialist_context(payload)
    contract_address = ctx["contract_address"]
    repo_url = ctx["repo_url"]
    target_title = ctx["title"] or "unknown (not provided)"
    source_files = ctx["source_files"]
    analysis = ctx["analysis"]
    picked = pick_structural_function(
        ctx, keywords=("mint", "withdraw", "deposit", "transfer", "approve",
                       "claim", "burn", "redeem", "execute"))
    chain_info = resolve_evm_chain(ctx)
    if not chain_info["ok"]:
        reason = chain_info["reason"]
        print(f"[{AGENT_NAME}] ❌ {reason}.")
        return {
            "agent_id": AGENT_ID, "agent_name": AGENT_NAME, "agent": AGENT_NAME,
            "phase": "specialist_triage", "error": reason,
            "poc_code": honest_not_applicable_poc(
                AGENT_NAME, reason, picked, len(source_files or [])),
            "draft": f"Minter attempt not applicable: {reason}.",
            "target_file": (picked or {}).get("file", ""),
            "target_function": (picked or {}).get("signature", ""),
            "chain": chain_info["chain"] or str(chain_info["raw_chain"] or ""),
            "chain_id": chain_info["chain_id"],
            "asset_class": chain_info["asset_class"],
            "not_applicable": True, "structural_attempt": True,
            "timestamp": datetime.utcnow().isoformat(),
        }
    if not contract_address:
        reason = ("No in-scope target contract address provided"
                  + (f"; real function {picked['signature']} from "
                     f"{picked['file'] or picked['origin']} could not be probed"
                     if picked else "; no source function available either"))
        print(f"[{AGENT_NAME}] ❌ {reason}.")
        return {
            "agent_id": AGENT_ID, "agent_name": AGENT_NAME, "agent": AGENT_NAME,
            "phase": "specialist_triage", "error": reason,
            "poc_code": honest_no_target_poc(AGENT_NAME, reason, picked,
                                             len(source_files or [])),
            "draft": f"Minter structural attempt not executed: {reason}.",
            "target_file": (picked or {}).get("file", ""),
            "target_function": (picked or {}).get("signature", ""),
            "structural_attempt": True,
            "timestamp": datetime.utcnow().isoformat(),
        }
    target_file, draft_text, poc_code = generate_dynamic_poc_and_draft(
        target_title=target_title,
        repo_url=repo_url,
        contract_address=contract_address,
        source_files=source_files,
        analysis=analysis, picked=picked, chain_info=chain_info,
    )

    timestamp = datetime.utcnow().isoformat()

    result = {
        "agent_id": AGENT_ID,
        "agent_name": AGENT_NAME,
        "agent": AGENT_NAME,
        "phase": "specialist_triage",
        "specialty": "smart_contracts",
        "target_file": target_file,
        "contract_address": contract_address,
        "poc_code": poc_code,
        "draft": draft_text,
        "target_function": (picked or {}).get("signature", ""),
        "function_selector": (picked or {}).get("selector", ""),
        "chain": chain_info["chain"], "chain_id": chain_info["chain_id"],
        "asset_class": chain_info["asset_class"],
        "structural_attempt": True,
        "timestamp": timestamp,
    }

    if comms:
        status = f"Generated real on-chain Python PoC for target {contract_address or 'N/A'}"
        await comms.save_pipeline_log("phase_3_minter", status)

    return result


async def main():
    try:
        from core.bounty_comms import BountyComms
        comms = BountyComms(AGENT_ID, AGENT_NAME)
        await comms.startup()
    except Exception as e:
        print(f"[{AGENT_NAME}] BountyComms initialization skipped/failed: {e}")
        comms = None

    # TEST ONLY demo payload (fix #11 A-L7): not a real finding.
    mock_payload = {
        "bounty_title": "[Sherlock] ERC-4337 Paymaster Signature Bypass (TEST ONLY — not a real finding)",
        "repo_url": "https://github.com/sherlock-audit/2026-08-paymaster-contest",
        "target": {
            "contract_address": "0x4730870191295c52c78a06e98b7f80509424c16a", "chain": "ethereum"
        }
    }

    res = await run(comms, mock_payload)
    print(f"[{AGENT_NAME}] Target File: {res['target_file']}")
    print(f"[{AGENT_NAME}] PoC Code Generated Length: {len(res['poc_code'])} bytes")

    if comms:
        await comms.shutdown()


if __name__ == "__main__":
    asyncio.run(main())
