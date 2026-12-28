"""Fix24 Raydium: chain handoff, denial categories, admin signer."""
import asyncio
import unittest
from unittest import mock

from core import target_intake as ti
from core.denial_category import (
    admin_signer_assessment, classify_denial, ready_for_review)
import run_bounty_16_cycles as runner

RAYDIUM_ANALYSIS = {
    "grounded": True, "specialist_domain": "Solana / Anchor",
    "poc_author_agent_id": 6,
    "hypothesis": ("update_amm_config param 4 installs arbitrary "
                   "pubkey; only gate is Signer constrained to "
                   "hardcoded crate::admin::ID, signed by the "
                   "holder of crate::admin::ID"),
    "poc_plan": "craft instruction signed by admin, then collect",
    "impact": "theft of unclaimed yield after fund_owner change",
}


class ChainHandoff(unittest.TestCase):
    def test_anchor_source_resolves_solana_chain(self):
        bounty = {"bounty_id": "immunefi:raydium",
                  "bounty_title": "Raydium",
                  "platform_url": "https://immunefi.com/bug-bounty/raydium/",
                  "repo_url": "https://github.com/raydium-io/raydium-amm-v3",
                  "scope": [], "asset_names": []}
        src = [{"path": "programs/amm/src/instructions/admin/"
                        "update_amm_config.rs",
                "content": "use anchor_lang::prelude::*;\n"
                           "pub fn update_amm_config() {}"}]
        def fake_fetch(repo_url, notes, *a, **k):
            return src, "6d7a0f8", {"status": "fetched", "reason": "",
                                    "extensions": {".rs": 1}}
        with mock.patch.object(ti, "_fetch_repo_source_files",
                               side_effect=fake_fetch):
            target = ti.resolve_target(bounty)
        self.assertEqual(target["chain"], "solana")
        self.assertEqual(target["chain_status"], "resolved")
        self.assertEqual(target["chain_source"], "fetched_source")
        self.assertEqual(target["asset_class"], "solana_program")
        # Scope still unproven: no program ID invented.
        self.assertEqual(target["program_ids"], [])

    def test_plain_rust_does_not_guess_solana(self):
        bounty = {"bounty_id": "x:plain", "bounty_title": "Plain",
                  "repo_url": "https://github.com/a/b",
                  "scope": [], "asset_names": []}
        src = [{"path": "src/main.rs", "content": "fn main() {}"}]
        def fake_fetch(repo_url, notes, *a, **k):
            return src, "abc", {"status": "fetched", "reason": "",
                                "extensions": {".rs": 1}}
        with mock.patch.object(ti, "_fetch_repo_source_files",
                               side_effect=fake_fetch):
            target = ti.resolve_target(bounty)
        self.assertEqual(target["chain"], "")
        self.assertEqual(target["chain_status"], "unknown")


class Categories(unittest.TestCase):
    def test_raydium_scope_denial_not_disproven(self):
        c = classify_denial(
            "Watchdog failed: Scope violation: no published "
            "in-scope address/program list",
            root_cause=["chain unknown: intake could not resolve"],
            analysis=RAYDIUM_ANALYSIS)
        self.assertEqual(c["denial_category"],
                         "RETURNED_FOR_CORRECTION")
        self.assertEqual(c["validity_status"], "not_disproven")

    def test_admin_only_is_evidence_not_validity(self):
        a = admin_signer_assessment(RAYDIUM_ANALYSIS)
        self.assertTrue(a["requires_authorized_admin"])
        self.assertFalse(a["unauthorized_evidence"])
        c = classify_denial("Admin-signer gate: insufficient",
                            analysis=RAYDIUM_ANALYSIS)
        self.assertEqual(c["denial_category"],
                         "RETURNED_FOR_CORRECTION")
        self.assertEqual(c["validity_status"], "not_disproven")

    def test_unauthorized_evidence_clears_admin_gate(self):
        a = admin_signer_assessment({
            "hypothesis": "admin signer required but missing "
                          "signer check: anyone can call it"})
        self.assertTrue(a["unauthorized_evidence"])

    def test_validity_only_on_explicit_disproof(self):
        self.assertEqual(
            classify_denial("no trials ran")["denial_category"],
            "RETURNED_FOR_CORRECTION")
        c = classify_denial("tested and disproven on fork")
        self.assertEqual(c["denial_category"], "DENIED_VALIDITY")
        self.assertEqual(c["validity_status"], "disproven")

    def test_ready_category(self):
        self.assertEqual(ready_for_review()["review_category"],
                         "READY_FOR_REVIEW")


class PayloadAndRender(unittest.TestCase):
    def test_outcome_payload_and_markdown_carry_category(self):
        # Fix25/Fix36: scope unverifiable =
        # MORE_RESEARCH_REQUIRED, returned for correction —
        # never rendered as a denial.
        saved = []
        class Comms:
            async def save_to_handoff(self, sub):
                saved.append(sub)
        bounty = {"bounty_id": "immunefi:raydium",
                  "bounty_title": "Raydium",
                  "platform_url": "https://immunefi.com/bug-bounty/raydium/",
                  "repo_url": "https://github.com/raydium-io/raydium-amm-v3"}
        target = {"chain": "solana", "chain_status": "resolved",
                  "chain_source": "fetched_source",
                  "asset_class": "solana_program",
                  "repo_url": bounty["repo_url"], "source_files": []}
        outcome = asyncio.run(runner._stage_outcome(
            Comms(), bounty, target,
            "Watchdog failed: Scope violation: no published "
            "in-scope address/program list in structured intake",
            poc_code="assert True", analysis=RAYDIUM_ANALYSIS,
            source_analysis=RAYDIUM_ANALYSIS))
        payload = saved[0]["submission_payload"]
        self.assertEqual(payload["denial_category"],
                         "RETURNED_FOR_CORRECTION")
        self.assertEqual(payload["validity_status"], "not_disproven")
        self.assertEqual(payload["chain_status"], "resolved")
        self.assertEqual(payload["chain_source"], "fetched_source")
        self.assertEqual(payload["specialist_domain"],
                         "Solana / Anchor")
        self.assertTrue(payload["admin_signer"]
                        ["requires_authorized_admin"])
        self.assertEqual(outcome["denial_category"],
                         "RETURNED_FOR_CORRECTION")
        md = saved[0]["formatted_submission"]
        self.assertEqual(payload["fleet2_outcome"],
                         "MORE_RESEARCH_REQUIRED")
        self.assertEqual(payload["fleet1_review_category"],
                         "RETURNED_FOR_CORRECTION")
        self.assertIn("**Fleet 1 review category (suggestion):** "
                      "RETURNED_FOR_CORRECTION", md)
        self.assertNotIn("DENIED_EVIDENCE", md)
        self.assertNotIn("DENIED_SCOPE", md)
        self.assertIn("**Validity:** not_disproven", md)
        self.assertIn("admin-signer hypothesis", md)


if __name__ == "__main__":
    unittest.main()
