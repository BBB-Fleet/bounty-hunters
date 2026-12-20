"""Fix20: next-3 submittable-PoC blockers (Blade Dec 19 go).
4 Closer scope bases/state/Boss truth; 8 Scanner derived type +
solvability enrichment + repo corroboration; 6 seal/verify (Fix25: Accountant/Boss/Watchdog seal, no Agent 12)
+ Broadcaster hash separation/PASS-only."""
import asyncio
import hashlib
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for _n in ("aiohttp", "asyncpg", "dotenv", "fpdf"):
    try:
        __import__(_n)
    except ImportError:
        sys.modules[_n] = types.ModuleType(_n)
if not hasattr(sys.modules["aiohttp"], "ClientTimeout"):
    sys.modules["aiohttp"].ClientTimeout = lambda total=None: None
    sys.modules["aiohttp"].ClientSession = object
if not hasattr(sys.modules["dotenv"], "load_dotenv"):
    sys.modules["dotenv"].load_dotenv = lambda *a, **k: None
if not hasattr(sys.modules["fpdf"], "FPDF"):
    sys.modules["fpdf"].FPDF = object
    _e = types.ModuleType("fpdf.enums"); _e.XPos = _e.YPos = object
    sys.modules["fpdf.enums"] = _e

from agents import b2_1_scanner as scanner
from agents import b2_9_broadcaster as bc
from agents import b2_11_closer as closer
from core.agent_chain import AgentHashChain, seal_package, verify_seal

H = "a" * 64
HISTORY = ["DISCOVERED", "TRIAGED", "SANDBOX_VALIDATED",
           "TRIPLE_RUN_VERIFIED", "FORMATTED", "READY_FOR_REVIEW"]


def closer_payload(**kw):
    p = {
        "bounty": {"bounty_id": "immunefi:x", "finding_severity": "MEDIUM",
                   "platform_url": "https://immunefi.com/bug-bounty/x/",
                   "repo_url": "https://github.com/acme/contracts"},
        "target": {"contract_address": "", "in_scope_addresses": [],
                   "repo_url": "https://github.com/acme/contracts",
                   "repo_source": "immunefi_githubUrl",
                   "source_verified": True, "source_files": [{"path": "V.sol"}]},
        "state": "READY_FOR_REVIEW", "state_history": list(HISTORY),
        "verified_consensus_hash": H, "poc_code": "assert x",
        "boss": {"verdict": "APPROVED", "trials_passed": 3,
                 "consensus_trials": 3, "verified_consensus_hash": H},
        "broadcaster": {"submission_ready": True,
                        "formatted_submission": "# report"},
    }
    p.update(kw)
    return p


class CloserFix20(unittest.TestCase):
    def run_closer(self, p):
        return asyncio.run(closer.run(None, p))

    def test_repo_only_program_stageable(self):
        r = self.run_closer(closer_payload())
        self.assertEqual(r["status"], "PENDING_FLEET1_REVIEW")
        self.assertEqual(r["guideline_check"]["scope_basis"],
                         "repo_program_listing_verified_source")

    def test_solana_program_id_stageable(self):
        pid = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
        p = closer_payload(target={
            "program_id": pid, "program_ids": [pid],
            "repo_url": "https://github.com/acme/program",
            "source_files": [{"path": "lib.rs"}]})
        p["bounty"]["repo_url"] = "https://github.com/acme/program"
        r = self.run_closer(p)
        self.assertEqual(r["guideline_check"]["scope_basis"],
                         "solana_program_id")

    def test_off_list_address_still_vetoes(self):
        p = closer_payload()
        p["target"]["contract_address"] = "0x" + "1" * 40
        p["target"]["in_scope_addresses"] = ["0x" + "2" * 40]
        self.assertIn("error", self.run_closer(p))

    def test_no_basis_unavailable_denies(self):
        p = closer_payload(target={"repo_url": "https://github.com/a/b"})
        self.assertIn("error", self.run_closer(p))

    def test_missing_state_and_history_deny(self):
        p = closer_payload(); del p["state"]
        self.assertIn("error", self.run_closer(p))
        p = closer_payload(state_history=["DISCOVERED", "READY_FOR_REVIEW"])
        self.assertIn("error", self.run_closer(p))

    def test_boss_not_pass_or_unknown_severity_refuses(self):
        p = closer_payload(boss={"verdict": "UNSURE", "trials_passed": 0,
                                 "consensus_trials": 3})
        self.assertIn("error", self.run_closer(p))
        p = closer_payload()
        p["bounty"]["finding_severity"] = "UNKNOWN"
        self.assertIn("error", self.run_closer(p))


class ScannerFix20(unittest.TestCase):
    def test_website_program_not_stamped_contract(self):
        raw = scanner._raw(
            program_name="WebCo", platform_url="https://immunefi.com/x",
            reward=1000, vulnerability_type="smart_contract_audit",
            repo_url="https://github.com/webco/app", tier_name="Tier 4",
            bounty_id="immunefi:webco", has_scope=True,
            scope=["websites_and_applications: https://webco.example"],
            asset_types=["websites_and_applications"])
        b = scanner.normalize_bounty(raw, "immunefi", raw["platform_url"])
        self.assertEqual(b["vulnerability_type"], "website")
        self.assertIsNone(b["specialist_match"]["agent_id"])

    def test_contract_asset_derives_contract(self):
        self.assertEqual(scanner.derive_vulnerability_type(
            ["smart_contract: Vault"], [], ["smart_contract"], True),
            "smart_contract_audit")
        self.assertEqual(scanner.derive_vulnerability_type(
            ["solana program"], [], [], False), "solana_rust")
        self.assertEqual(scanner.derive_vulnerability_type(
            [], [], [], False), "unknown")

    def test_single_footer_repo_rejected(self):
        self.assertEqual(scanner._pick_github_repo(
            ["https://github.com/somefooter/unrelated"], "Lido"), "")
        self.assertEqual(scanner._pick_github_repo(
            ["https://github.com/lidofinance/lido-dao"], "Lido"),
            "https://github.com/lidofinance/lido-dao")

    def test_enrichment_solvability_beats_payout(self):
        rich_thin = {"reward_info": 1_000_000}
        scoped = {"reward_info": 1000, "has_scope": True,
                  "has_onchain_target": True,
                  "github_org_url": "https://github.com/acme"}
        self.assertGreater(scanner._enrichment_key(scoped),
                           scanner._enrichment_key(rich_thin))


def bc_payload(**kw):
    p = {"bounty_id": "immunefi:x", "platform": "immunefi",
         "repo_url": "https://github.com/acme/contracts",
         "finding_severity": "MEDIUM", "draft": "bug", "poc_code": "assert 1",
         "chain_seal": {"seal_id": "SEAL-1", "sha256_hash": "b" * 64},
         "verified_consensus_hash": H,
         "sandbox_build_hash": "c" * 64,
         "sandbox_destruction_hash": "d" * 64,
         "boss": {"verdict": "APPROVED", "trials_passed": 3,
                  "consensus_trials": 3, "deterministic": True}}
    p.update(kw)
    return p


class PackageFix20(unittest.TestCase):
    def test_hashes_separated_and_full(self):
        out = bc.format_platform_submission(bc_payload())
        self.assertIn("Hash-Chain Seal SHA-256:** `" + "b" * 64, out)
        self.assertIn("Boss Verified Consensus Hash", out)
        self.assertIn(H, out)
        self.assertIn("c" * 64, out)

    def test_non_pass_not_submission_ready(self):
        p = bc_payload(boss={"verdict": "UNSURE", "trials_passed": 0,
                             "consensus_trials": 3})
        r = asyncio.run(bc.run(None, p))
        self.assertFalse(r["submission_ready"])

    def test_fake_hash_and_missing_platform_raise(self):
        with self.assertRaises(ValueError):
            bc.format_platform_submission(bc_payload(
                chain_seal={"seal_id": "SEAL-1", "sha256_hash": "nope"}))
        p = bc_payload(); del p["platform"]
        with self.assertRaises(ValueError):
            bc.format_platform_submission(p)

    def test_poc_fence_cannot_break_out(self):
        out = bc.format_platform_submission(
            bc_payload(poc_code="x\n````\n# injected"))
        self.assertIn("`````python", out)

    def test_final_seal_and_verify(self):
        # Fix25: Accountant seals; no Agent 12 bundle exists.
        os.environ["EVIDENCE_SIGNING_KEY"] = "11" * 32
        try:
            chain = AgentHashChain("x")
            seal = seal_package({"bounty_id": "x", "poc_code": "assert 1"},
                                chain, signer_agent_id=2)
            self.assertTrue(verify_seal(seal)["verified"])
            seal["sealed_record"]["poc_code"] = "tampered"
            self.assertFalse(verify_seal(seal)["verified"])
            self.assertGreaterEqual(
                len(seal["seal_id"].rsplit("-", 1)[-1]), 16)
            with self.assertRaises(ValueError):
                seal_package({"a": 1}, chain, signer_agent_id=12)
        finally:
            os.environ.pop("EVIDENCE_SIGNING_KEY", None)


if __name__ == "__main__":
    unittest.main()
