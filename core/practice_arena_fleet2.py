"""
BBB Fleet 2 — Daily Practice & Real Bounty Pipeline Engine
==========================================================
Handles daily practice repository assignments and real bounty intake evaluations.
Generates structured PDF audit sheets to ~/Desktop/Practice Audits Fleet 2
and stages records to Neon DB (`bbb_bounty_master_ledger`) via
BountyComms.save_to_handoff (fix #11, B-MED-1): practice rows are
never PENDING_FLEET1_REVIEW — unevaluated rows stage as
PRACTICE_UNEVALUATED, evaluated rows as PRACTICE_EVALUATED — and
carry proof_hash NULL (a PDF file's hash is not evidence).

Safety Guardrail: NO live platform submissions, NO wallet operations.
"""

import asyncio
import hashlib
import json
import os
import sys
from datetime import datetime

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from dotenv import load_dotenv
from fpdf import FPDF
from fpdf.enums import XPos, YPos

load_dotenv()

# Safe imports from config
try:
    from core.bounty_shared_config import (
        AGENTS,
        BOUNTY_TYPES,
        FLEET2_PRACTICE_CATALOG,
        MASTER_BUG_BOUNTY_SOURCES,
        NEON_CONNECTION_STRING,
        OLLAMA_BASE_URL,
        OLLAMA_MODEL,
        SPECIALIST_MAPPING,
        TARGET_DISCOVERY_RULES,
    )
except ImportError:
    NEON_CONNECTION_STRING = os.environ.get("NEON_CONNECTION_STRING", "")
    OLLAMA_BASE_URL = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")
    OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "llama3")
    FLEET2_PRACTICE_CATALOG = []
    SPECIALIST_MAPPING = {}
    AGENTS = {}

try:
    from core.llm_client import query_llm
except ImportError:
    async def query_llm(prompt: str) -> str:
        return ""

# Output directory for Fleet 2 Practice & Audit PDFs
FLEET2_PRACTICE_PDF_DIR = os.path.expanduser("~/Desktop/Practice Audits Fleet 2")
os.makedirs(FLEET2_PRACTICE_PDF_DIR, exist_ok=True)

DEFAULT_PRACTICE_TARGET = {
    "id": "PRAC-UNSTOPPABLE-01",
    "name": "Damn-Vulnerable-DeFi / Unstoppable",
    "repo_url": "https://github.com/tinchoabbate/damn-vulnerable-defi",
    "platform": "practice_arena",
    "platform_url": "https://github.com/tinchoabbate/damn-vulnerable-defi",
    "target_file": "contracts/unstoppable/UnstoppableVault.sol",
    "category": "defi_vulnerability",
    "bounty_type": "defi_vulnerability",
    "vulnerability_types": ["Flash loan pool invariant balance check desynchronization", "Strict equality DOS"],
    # Fix #11, B-LOW-9: the old "ai_friendliness": 5 was off-scale
    # (every other use is 0–1) and the key is deleted, not rescaled —
    # practice targets are never ranked.
    "reward_info": "Practice Run ($0)",
    "scope": ["contracts/unstoppable/UnstoppableVault.sol"],
    "source_tier": "Practice Sandbox",
}


def safe_latin(text: str) -> str:
    """Sanitizes unicode strings for standard Latin-1 PDF encoding."""
    if text is None:
        return ""
    return str(text).encode("latin-1", "ignore").decode("latin-1")


def get_daily_practice_target(day_offset: int = 0) -> dict:
    """Selects a practice repo target deterministically based on the current calendar day."""
    if not FLEET2_PRACTICE_CATALOG:
        return DEFAULT_PRACTICE_TARGET
    day_index = (datetime.now().timetuple().tm_yday + day_offset) % len(FLEET2_PRACTICE_CATALOG)
    return FLEET2_PRACTICE_CATALOG[day_index]


class Fleet2PracticePDF(FPDF):
    def header(self):
        self.set_font("helvetica", "B", 15)
        self.set_text_color(20, 80, 50)
        self.cell(0, 10, "BBB Fleet 2 (Bounty Hunters) -- Intelligence & Audit Report", new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="L")
        self.set_draw_color(180, 210, 180)
        self.line(10, 22, 200, 22)
        self.ln(4)

    def footer(self):
        self.set_y(-15)
        self.set_font("helvetica", "I", 8)
        self.set_text_color(120, 120, 120)
        self.cell(0, 10, f"BBB Fleet 2 Review Record | Practice Audit - Not a Live Finding | Page {self.page_no()}", align="C")


def _str_list(value) -> list:
    """vulnerability_types may be a ';'-joined string in shared
    config or a list in practice targets — normalize, never
    iterate a string character by character."""
    if value is None:
        return []
    if isinstance(value, str):
        return [s.strip() for s in value.split(";") if s.strip()]
    return [str(v) for v in value]


async def review_and_file_practice_submission(
    agent_id: int,
    agent_name: str,
    target_repo: dict,
    agent_vulnerabilities_found: str,
    work_proof: dict = None,
) -> dict:
    """B2 Boss (Agent 10) evaluates audit findings, generates PDF report, and stages in Neon DB."""
    repo_name = target_repo.get("name") or target_repo.get("program_name", "Target Program")
    repo_url = target_repo.get("repo_url") or target_repo.get("platform_url", "https://github.com")
    target_file = target_repo.get("target_file", "Main Scope / Contract Files")
    category = target_repo.get("category") or target_repo.get("bounty_type", "smart_contract_audit")
    target_id = target_repo.get("id") or target_repo.get("bounty_id", f"PRAC-{agent_id:02d}")
    vuln_types = _str_list(target_repo.get("vulnerability_types", [category]))

    print(f"\n[Fleet 2 Review Engine] 🎯 Evaluating Audit from Agent {agent_id} ({agent_name})...")
    print(f"[Fleet 2 Review Engine] Target: {repo_name} | Scope: {', '.join(vuln_types)}")

    prompt = (
        f"You are Agent 10 (B2 Boss), Orchestrator for BBB Fleet 2 Bounty Hunters.\n"
        f"You assigned Agent {agent_id} ({agent_name}) to audit target: {repo_name} ({repo_url}).\n"
        f"Target Vulnerability Scope: {', '.join(vuln_types)}\n\n"
        f"AGENT'S SUBMITTED FINDINGS:\n{agent_vulnerabilities_found[:1200]}\n\n"
        f"INSTRUCTIONS:\n"
        f"Provide a structured evaluation with EXACTLY these 3 sections:\n"
        f"1. VERDICT & SCORE (e.g. 78/100 - NEEDS MORE EVIDENCE)\n"
        f"2. RIGHT DOINGS (What the agent identified correctly regarding scope and contracts)\n"
        f"3. WRONG DOINGS & LESSONS (Actionable notes for Fleet 1 manual review)\n\n"
        f"Do not approve a finding unless it cites concrete evidence (a demonstrated exploit or a "
        f"verified on-chain signal). When evidence is missing, say so plainly.\n\n"
        f"Keep the feedback constructive, precise, and under 250 words."
    )

    feedback = await query_llm(prompt)
    if not feedback or "unavailable" in feedback.lower():
        # Honest fallback (fix #6): the old code fabricated a
        # "90/100 - APPROVED FOR FLEET 1 REVIEW" verdict with invented
        # praise ("correctly scoped ... verified balance invariant
        # logic") whenever the LLM was unreachable. An unevaluated
        # finding is recorded as UNEVALUATED — never approved.
        feedback = (
            "1. VERDICT & SCORE: NOT EVALUATED — LLM feedback unavailable; no approval granted.\n"
            "2. RIGHT DOINGS: Not evaluated (no LLM feedback received).\n"
            "3. WRONG DOINGS & LESSONS: Re-run the evaluation when the LLM is reachable. "
            "This finding must NOT be treated as approved or staged as verified."
        )
        evaluated = False
    else:
        evaluated = True

    # Render PDF Report
    pdf = Fleet2PracticePDF()
    pdf.add_page()

    pdf.set_font("helvetica", "B", 13)
    pdf.set_text_color(30, 80, 40)
    pdf.cell(0, 8, safe_latin(f"Target: {repo_name}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_font("helvetica", "", 9)
    pdf.set_text_color(90, 90, 90)
    pdf.cell(0, 5, safe_latin(f"Agent: {agent_name} (ID: {agent_id})  |  Date: {datetime.now().strftime('%Y-%m-%d %H:%M UTC')}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.cell(0, 5, safe_latin(f"Category: {category}  |  Target Scope: {target_file}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(4)

    # Submitted Findings Box
    pdf.set_font("helvetica", "B", 11)
    pdf.set_text_color(0, 0, 0)
    pdf.cell(0, 6, "Specialist Audit Findings & Analysis:", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("helvetica", "", 8.5)
    pdf.multi_cell(0, 4, text=safe_latin(agent_vulnerabilities_found[:600]))
    pdf.ln(4)

    # B2 Boss Feedback Section
    pdf.set_font("helvetica", "B", 11)
    pdf.set_text_color(180, 40, 40)
    pdf.cell(0, 6, "B2 Boss Evaluation Notes:", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("helvetica", "", 8.5)
    pdf.set_text_color(20, 20, 20)
    pdf.multi_cell(0, 4.5, text=safe_latin(feedback.strip()))

    # Write PDF to disk
    file_stub = f"FLEET2_AUDIT_{agent_id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
    pdf_path = os.path.join(FLEET2_PRACTICE_PDF_DIR, file_stub)
    pdf.output(pdf_path)

    with open(pdf_path, "rb") as f:
        # Fix #11, B-MED-1: this is the hash of the generated PDF
        # FILE — it proves only that a file existed. It is never a
        # proof_hash (there is no evidence here); the row stages with
        # proof_hash NULL and the file hash under its honest name.
        pdf_file_hash = hashlib.sha256(f.read()).hexdigest()

    print(f"[Fleet 2 Review Engine] 📄 Generated Audit Report: {pdf_path}")
    print(f"[Fleet 2 Review Engine] PDF file hash (SHA-256, not evidence): {pdf_file_hash[:16]}...")

    # Log to Neon DB Master Ledger — through the save_to_handoff
    # hash gate (fix #11, B-MED-1), never a direct asyncpg insert.
    # Unevaluated rows stage as PRACTICE_UNEVALUATED, evaluated rows
    # as PRACTICE_EVALUATED — never PENDING_FLEET1_REVIEW (that status
    # means "evaluated, awaiting Fleet 1", which a practice audit is
    # not). proof_hash is NULL: there is no evidence. The `evaluated`
    # flag is stored in the payload.
    status_val = "PRACTICE_EVALUATED" if evaluated else "PRACTICE_UNEVALUATED"
    if NEON_CONNECTION_STRING:
        try:
            from core.bounty_comms import BountyComms

            # Fix25: Closer submits final results to Neon.
            comms = BountyComms(agent_id=11, agent_name="B2 Closer")
            await comms.startup()
            try:
                await comms.save_to_handoff({
                    "review_id": f"REV-{target_id}-{datetime.now().strftime('%Y%m%d%H%M%S')}",
                    "bounty_platform": "practice_arena",
                    "bounty_id": target_id,
                    "bounty_title": f"Audit: {repo_name}",
                    "bounty_url": repo_url,
                    "repo_url": repo_url,
                    "severity": "AUDITED",
                    "vulnerability_type": category,
                    "estimated_payout": None,
                    "program_max_payout_usd": None,
                    "consensus_trials": 0,
                    "attempt_count": 1,
                    "poc_code": None,
                    "formatted_submission": None,
                    "pipeline_standards": "BBB Fleet 2 Practice",
                    "evidence_chain_hash": None,
                    "sandbox_build_hash": None,
                    "sandbox_destruction_hash": None,
                    "verified_hash": None,
                    "proof_hash": None,
                    "status": status_val,
                    "record_type": "AUDIT_RUN",
                    "submission_payload": {
                        "agent_id": agent_id,
                        "agent_name": agent_name,
                        "target": target_repo,
                        "submission": agent_vulnerabilities_found[:1000],
                        "boss_feedback": feedback[:1000],
                        "evaluated": evaluated,
                        "status": status_val,
                        "pdf_file_hash": pdf_file_hash,
                        "pdf_path": pdf_path,
                        "live_submission": False,
                        "fleet2_outcome": "UNSURE",
                        "work_proof": work_proof or {},
                        "work_proof_hash": (work_proof or {}).get("work_proof_hash"),
                        "verification_status": (work_proof or {}).get("verification_status"),
                        "submitted_to_neon_by_agent_id": 11,
                    },
                })
            finally:
                await comms.shutdown()
            print(f"[Fleet 2 Review Engine] ✅ Staged audit record to "
                  f"`bbb_bounty_master_ledger` ({status_val})")
        except Exception as e:
            print(f"[Fleet 2 Review Engine] Neon DB note: {e}")

    return {
        "target": repo_name,
        "agent": agent_name,
        "feedback": feedback,
        "evaluated": evaluated,
        "pdf_path": pdf_path,
        # Fix #11, B-MED-1: no evidence, so no proof hash — the PDF
        # file's hash rides under its honest name.
        "proof_hash": None,
        "pdf_file_hash": pdf_file_hash,
        "status": status_val,
        "work_proof": work_proof or {},
        "verification_status": (work_proof or {}).get("verification_status"),
    }


# Unified entry point for both practice runs and real bounty staging
async def process_and_file_bounty_audit(target: dict, findings: str, run_type: str = "REAL_BOUNTY_RUN") -> dict:
    """Unified handler for filing practice and real bounty audit reports."""
    normalized_target = {
        "id": target.get("id") or target.get("bounty_id", "TARGET-01"),
        "name": target.get("name") or target.get("program_name", "Target Program"),
        "repo_url": target.get("repo_url") or target.get("platform_url", "https://github.com"),
        "target_file": target.get("target_file", "Scope Contracts/Source"),
        "category": target.get("category") or target.get("bounty_type", "smart_contract_audit"),
        "vulnerability_types": target.get("vulnerability_types", [target.get("bounty_type", "smart_contract_audit")]),
    }
    return await review_and_file_practice_submission(
        agent_id=1,
        agent_name="B2 Scanner",
        target_repo=normalized_target,
        agent_vulnerabilities_found=findings,
    )


async def main():
    target = get_daily_practice_target()
    print("=" * 75)
    print(f"FLEET 2 PRACTICE ARENA -- TARGET FOR TODAY: {target.get('name', 'Target')}")
    print(f"URL: {target.get('repo_url')} | Scope: {', '.join(_str_list(target.get('vulnerability_types', [])))}")
    print("=" * 75)

    # Standalone demo only. These are SAMPLE findings, not a real audit:
    # they assert a vulnerability with no evidence and must never be
    # treated as a verified finding. The runner's practice cycle always
    # supplies real specialist output instead.
    sample_findings = (
        "TEST ONLY — SAMPLE FINDINGS ONLY (not a real audit, no evidence attached): "
        "hypothesized reentrancy in withdrawal logic — state _balances[msg.sender] "
        "updated after an external call. UNVERIFIED: no PoC, no on-chain signal."
    )
    result = await review_and_file_practice_submission(1, "B2 Scanner", target, sample_findings)
    print("\n[B2 Boss Practice Feedback Summary]:")
    print(result["feedback"])


if __name__ == "__main__":
    asyncio.run(main())
