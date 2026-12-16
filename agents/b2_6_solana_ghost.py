"""
BBB Fleet 2: Bounty Hunters — Agent 6: Solana Ghost (Solana / Rust / Anchor Specialist)
=======================================================================================
Phase 2 & Phase 3 Agent.
1. Performs Phase 2 repository safety pre-scan (honeypot, miner, obfuscation heuristics).
2. Performs Phase 3 Solana specialist analysis & real PoC generation.
   Queries real Solana mainnet state via Alchemy Solana RPC using stdlib urllib.request + json.
"""

import asyncio
import hashlib
import json
import os
import urllib.request
from datetime import datetime

AGENT_ID = 6
AGENT_NAME = "B2 Solana Ghost"

try:
    from agents.b2_3_bridge import (extract_specialist_context,
                                    honest_no_target_poc, pick_structural_function,
                                    honest_not_applicable_poc, strip_internal_residue,
                                    normalize_chain_name, _has_source_suffix)
except ImportError:
    from b2_3_bridge import (extract_specialist_context,
                             honest_no_target_poc, pick_structural_function,
                             honest_not_applicable_poc, strip_internal_residue,
                             normalize_chain_name, _has_source_suffix)

# Base58 alphabet (no 0, O, I, l). A Solana program ID is a base58
# address of 32–44 characters (fix #11 A-M1).
_BASE58_ALPHABET = frozenset(
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
)


def is_valid_program_id(program_id) -> bool:
    """True only for a well-formed Solana program ID: base58, 32–44 chars."""
    if not isinstance(program_id, str):
        return False
    pid = program_id.strip()
    return 32 <= len(pid) <= 44 and all(c in _BASE58_ALPHABET for c in pid)


def calculate_repository_risk_score(repo_data: dict) -> dict:
    """
    Evaluates repository content for malicious/honeypot indicators.
    Returns a risk score and categorical state (LOW, MEDIUM, HIGH, BLOCKED).
    """
    risk_score = 0
    flags = []

    # 1. Check for Obfuscated Code
    for f in repo_data.get("source_files", []):
        if not isinstance(f, dict):
            continue
        content = f.get("content", "") or ""
        if "eval(unescape(" in content or "\\x" * 10 in content:
            risk_score += 40
            flags.append("Obfuscated code detected")

        # 2. Dangerous install scripts (e.g., hidden curl|bash)
        if f.get("path", "").endswith(".sh") or "Makefile" in f.get("path", ""):
            if "curl " in content and "| bash" in content:
                risk_score += 50
                flags.append("Suspicious shell execution (curl | bash)")

        # 3. Cryptocurrency Miners
        if "stratum+tcp://" in content or "xmrig" in content.lower():
            risk_score += 100
            flags.append("Cryptocurrency miner signatures detected")

        # 4. Binary Blobs disguised as text or hidden inside JSON
        if len(content) > 10000 and content.count("\\0") > 50:
            risk_score += 60
            flags.append("Suspicious binary blob detected in source file")

    # Determine Risk Category
    if risk_score >= 80:
        state = "BLOCKED"
    elif risk_score >= 50:
        state = "HIGH"
    elif risk_score >= 20:
        state = "MEDIUM"
    else:
        state = "LOW"

    return {
        "score": risk_score,
        "state": state,
        "flags": flags
    }


def generate_solana_poc(program_id: str, picked: dict = None) -> str:
    """
    Generates a Python PoC script querying Solana mainnet state via Alchemy RPC.
    Uses stdlib urllib.request + json for getAccountInfo, getBalance, getProgramAccounts.
    Exits 0 ONLY on a demonstrated unauthorized state-changing action.
    Read-only observations are never a pass (fix #11 A-M2): an upgrade
    authority is normal for upgradeable programs, and "the program has
    accounts" is true of every live program — neither is a vulnerability.
    This PoC therefore reports what it observed and exits 1 unless a
    future version demonstrates an unauthorized action.
    Exits 1 otherwise or when target program ID is missing.
    """
    clean_program_id = (program_id or "").strip()

    # Fail closed on a missing/malformed program ID (fix #11 A-M1):
    # never emit an empty-target template PoC.
    if not is_valid_program_id(clean_program_id):
        raise ValueError(
            "generate_solana_poc requires a valid Solana program ID "
            "(base58, 32-44 chars); got "
            f"{clean_program_id!r}"
        )

    poc_script = f'''# Solana Mainnet Security Vulnerability PoC
# Target Program: {clean_program_id}

import os
import sys
import json
import urllib.request

TARGET_PROGRAM_ID = "{clean_program_id}"
# Real instruction from fetched Rust source/inventory (fix #12). Anchor
# discriminator = sha256("global:<name>")[:8]; logged as an observation.
# Accounts are NOT invented, so no instruction is sent/simulated.
TARGET_INSTRUCTION = {json.dumps((picked or {}).get("name", ""))}
TARGET_INSTRUCTION_FILE = {json.dumps((picked or {}).get("file", ""))}

def main():
    if not TARGET_PROGRAM_ID:
        print("[-] Error: Target program ID is missing.")
        sys.exit(1)

    api_key = (
        os.environ.get("ALCHEMY_API_KEY")
        or os.environ.get("ALCHEMY_API_KEY_1")
        or os.environ.get("ALCHEMY_API_KEY_2")
        or os.environ.get("ALCHEMY_API_KEY_3")
        or ""
    ).strip()
    # Alchemy when a key exists, else the public Solana RPC endpoint.
    if api_key and not api_key.startswith(("http://", "https://")):
        rpc_url = f"https://solana-mainnet.g.alchemy.com/v2/{{api_key}}"
    else:
        rpc_url = "https://api.mainnet-beta.solana.com"

    def call_rpc(method, params):
        payload = json.dumps({{
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params
        }}).encode("utf-8")
        req = urllib.request.Request(
            rpc_url,
            data=payload,
            headers={{"Content-Type": "application/json", "User-Agent": "PoC-Verifier/1.0"}}
        )
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if "error" in data:
                raise RuntimeError(f"RPC Error: {{data['error']}}")
            return data.get("result")

    print(f"[*] Querying Solana mainnet state for program: {{TARGET_PROGRAM_ID}}")

    # 1. getAccountInfo - Check target program account on mainnet
    try:
        acc_info = call_rpc("getAccountInfo", [TARGET_PROGRAM_ID, {{"encoding": "jsonParsed"}}])
    except Exception as e:
        print(f"[-] RPC call failed for getAccountInfo: {{e}}")
        sys.exit(1)

    if not acc_info or not acc_info.get("value"):
        print(f"[-] Target account {{TARGET_PROGRAM_ID}} not found on Solana mainnet.")
        sys.exit(1)

    val = acc_info["value"]
    is_executable = val.get("executable", False)
    owner = val.get("owner", "")
    lamports = val.get("lamports", 0)

    print(f"[+] Account found: executable={{is_executable}}, owner={{owner}}, lamports={{lamports}}")

    # 2. getBalance - Fetch on-chain balance
    try:
        bal_res = call_rpc("getBalance", [TARGET_PROGRAM_ID])
        balance = bal_res.get("value", 0) if bal_res else 0
        print(f"[+] On-chain balance: {{balance}} lamports")
        # Integer lamports plus a structured RPC_VALUE line (fix #11
        # A-M10): the balance is genuinely lamport-denominated, so it
        # is logged with its true unit and a typed value for the math gate.
        print("RPC_VALUE " + json.dumps({{"method": "getBalance", "kind": "lamports", "value": balance}}))
    except Exception as e:
        print(f"[*] getBalance query note: {{e}}")
        balance = 0

    # Real assert on an RPC-obtained value (fix #11 A-M10): the target
    # account must be an executable program account for any further
    # reasoning to apply. This is a precondition, not a vulnerability
    # pass — it only guards the observations below.
    assert is_executable, "target program account is not executable"

    # No read-only pass condition exists (fix #11 A-M2). Deleted:
    # (a) "an upgrade authority exists = confirmed vulnerability" —
    # an upgrade authority is normal for upgradeable programs;
    # (b) "the program has accounts = confirmed vulnerability" —
    # every live program has accounts. The upgrade authority (when
    # present) and the account count are OBSERVATIONS, recorded below.
    if owner == "BPFLoaderUpgradeab1e11111111111111111111111":
        parsed_data = val.get("data", {{}}).get("parsed", {{}})
        info = parsed_data.get("info", {{}}) if isinstance(parsed_data, dict) else {{}}
        program_data_addr = info.get("programData")
        if program_data_addr:
            try:
                pdata_info = call_rpc("getAccountInfo", [program_data_addr, {{"encoding": "jsonParsed"}}])
                if pdata_info and pdata_info.get("value"):
                    pd_val = pdata_info["value"]
                    pd_parsed = pd_val.get("data", {{}}).get("parsed", {{}})
                    pd_info = pd_parsed.get("info", {{}}) if isinstance(pd_parsed, dict) else {{}}
                    authority = pd_info.get("authority")
                    print(f"[*] Program upgrade authority (observation only, not a vulnerability): {{authority}}")
                else:
                    print("[*] Program upgrade authority is immutable/frozen (null).")
            except Exception as e:
                print(f"[-] Error querying ProgramData {{program_data_addr}}: {{e}}")
    if TARGET_INSTRUCTION:
        import hashlib
        disc = hashlib.sha256(f"global:{{TARGET_INSTRUCTION}}".encode()).hexdigest()[:16]
        print("STRUCTURAL_PROBE " + json.dumps({{"instruction": TARGET_INSTRUCTION,
            "file": TARGET_INSTRUCTION_FILE, "anchor_discriminator": disc,
            "outcome": "not_sent_accounts_unknown"}}))
    print("[-] Program on-chain state does not demonstrate an unauthorized action.")
    sys.exit(1)

if __name__ == "__main__":
    main()
'''
    return strip_internal_residue(poc_script)


async def run(comms, context: dict = None) -> dict:
    """
    Phase 2 repository safety pre-scan & Phase 3 Solana specialist PoC generation.
    """
    payload = context or {}
    print(f"[{AGENT_NAME}] Solana Security Assessment & Risk Scoring started...")

    ctx = extract_specialist_context(payload)
    repo_data = {"source_files": ctx["source_files"] or []}
    risk_assessment = calculate_repository_risk_score(repo_data)
    print(f"[{AGENT_NAME}] Pre-scan Risk Score: {risk_assessment['score']} -> {risk_assessment['state']}")
    for flag in risk_assessment["flags"]:
        print(f"[{AGENT_NAME}]  ! {flag}")
    # program_id ONLY (fix #11 A-M1): an EVM address is never a program ID.
    program_id = ctx["program_id"]
    picked = pick_structural_function(
        ctx, keywords=("withdraw", "deposit", "claim", "mint", "transfer",
                       "initialize", "execute", "liquidat"))
    # Solana template ONLY for a Solana target: an explicit non-Solana
    # chain, or a website/node asset with no Rust/Solidity source, is an
    # honest not-applicable -- never a Solana template on the wrong asset.
    _target = ctx["target"] if isinstance(ctx["target"], dict) else {}
    _analysis = ctx["analysis"] if isinstance(ctx["analysis"], dict) else {}
    _raw_chain = _target.get("chain") or _analysis.get("chain") or ""
    _chain = normalize_chain_name(_raw_chain) if _raw_chain else ""
    _asset = str(_target.get("asset_class")
                 or _analysis.get("asset_class") or "").strip().lower()
    _na_reason = ""
    if _raw_chain and _chain != "solana":
        _na_reason = (f"chain unknown/not Solana: {_raw_chain!r} is not the "
                      f"Solana chain; no Solana PoC template emitted")
    elif _asset in ("website_app", "node_software") and not _has_source_suffix(
            ctx["source_files"], (".rs", ".sol")):
        _na_reason = (f"not applicable: asset_class={_asset!r} with no "
                      f"Rust/Solidity contract source; a Solana program "
                      f"template does not apply to this asset")
    if _na_reason:
        print(f"[{AGENT_NAME}] ❌ {_na_reason}.")
        return {
            "agent": AGENT_NAME, "agent_name": AGENT_NAME, "agent_id": AGENT_ID,
            "phase": "solana_security_assessment", "error": _na_reason,
            "poc_code": honest_not_applicable_poc(
                AGENT_NAME, _na_reason, picked, len(ctx["source_files"] or [])),
            "draft": f"Solana attempt not applicable: {_na_reason}.",
            "risk_score": risk_assessment["score"],
            "risk_state": risk_assessment["state"],
            "flags": risk_assessment["flags"],
            "target_file": (picked or {}).get("file", ""),
            "target_function": (picked or {}).get("name", ""),
            "chain": _chain or str(_raw_chain or ""),
            "asset_class": _asset,
            "not_applicable": True, "structural_attempt": True,
            "timestamp": datetime.utcnow().isoformat(),
        }
    if not program_id or not is_valid_program_id(program_id):
        reason = (f"Invalid Solana program ID format: {program_id!r} (expected base58, 32-44 chars)"
                  if program_id else
                  "No Solana program ID provided"
                  + (f"; real instruction {picked['name']} from "
                     f"{picked['file'] or picked['origin']} could not be probed"
                     if picked else "; no source instruction available either"))
        print(f"[{AGENT_NAME}] ❌ {reason}.")
        return {
            "agent": AGENT_NAME, "agent_name": AGENT_NAME, "agent_id": AGENT_ID,
            "phase": "solana_security_assessment", "error": reason,
            "poc_code": honest_no_target_poc(AGENT_NAME, reason, picked,
                                             len(ctx["source_files"] or [])),
            "draft": f"Solana structural attempt not executed: {reason}.",
            "risk_score": risk_assessment["score"],
            "risk_state": risk_assessment["state"],
            "flags": risk_assessment["flags"],
            "target_file": (picked or {}).get("file", ""),
            "target_function": (picked or {}).get("name", ""),
            "structural_attempt": True,
            "timestamp": datetime.utcnow().isoformat(),
        }
    # Phase 3 PoC Generation
    poc_code = generate_solana_poc(program_id, picked)

    draft = (
        f"SOLANA / ANCHOR SECURITY ANALYSIS:\n"
        f"Target Program ID: {program_id}\n"
        f"Repository Safety Pre-Scan: Score={risk_assessment['score']}, State={risk_assessment['state']}\n"
        f"Flags: {', '.join(risk_assessment['flags']) if risk_assessment['flags'] else 'None'}\n"
        f"Real instruction aimed at: {(picked or {}).get('name') or 'none from source/inventory'} "
        f"in {(picked or {}).get('file') or 'unknown file'} (observation only, accounts not invented). "
        f"PoC queries Solana mainnet state via Alchemy RPC; read-only observations are never a pass."
    )

    result = {
        "agent": AGENT_NAME,
        "agent_name": AGENT_NAME,
        "agent_id": AGENT_ID,
        "phase": "solana_security_assessment",
        "risk_score": risk_assessment["score"],
        "risk_state": risk_assessment["state"],
        "flags": risk_assessment["flags"],
        "poc_code": poc_code,
        "draft": draft,
        "target_file": (picked or {}).get("file", ""),
        "target_function": (picked or {}).get("name", ""),
        "structural_attempt": True,
        "timestamp": datetime.utcnow().isoformat()
    }

    if comms:
        await comms.save_pipeline_log("phase_2_risk", f"Assessed repository risk as {risk_assessment['state']}")
        await comms.save_pipeline_log("phase_3_solana", f"Generated Solana PoC for program: {program_id or 'NONE'}")

    return result


async def main():
    try:
        from core.bounty_comms import BountyComms
        comms = BountyComms(AGENT_ID, AGENT_NAME)
        await comms.startup()
    except Exception:
        comms = None

    mock_payload = {
        # TEST ONLY demo payload (fix #11 A-L7): not a real finding.
        "intel": {
            "repo_data": {
                "source_files": [
                    {"path": "lib.rs", "content": "use anchor_lang::prelude::*;"},
                    {"path": "install.sh", "content": "echo 'safe'"}
                ]
            }
        },
        "target": {
            "program_id": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
            "chain": "solana"
        }
    }

    res = await run(comms, mock_payload)
    print(f"[{AGENT_NAME}] Risk Score: {res.get('risk_score')}, State: {res.get('risk_state')}")
    print(f"[{AGENT_NAME}] PoC Code Generated ({len(res.get('poc_code', ''))} chars)")

    if comms:
        await comms.shutdown("Solana assessment complete", "", "")


if __name__ == "__main__":
    asyncio.run(main())
