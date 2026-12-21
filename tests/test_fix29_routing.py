"""Fix29: routing only.

1. Word-boundary keyword matching -- "anchor" inside
   AnchorStateRegistry must not route Solana (nor prove/approved,
   lock/blockchain, gas/<word containing gas>).
2. Fetched file extensions .sol/.vy vs .rs override the listing
   match, including mixed trees (majority) and no-match listings.
3. Side-repo scoring -- governance/adapter/metadata repos are
   ineligible unless they contain an in-scope contract name or
   are the core repo.
"""
import unittest

from core.doability import (fetched_extension_counts, match_specialist,
                            preflight_with_fallback, route_by_source,
                            source_language_family)
from core.repo_scoring import (contains_in_scope_contract,
                               filter_side_repos, is_core_repo,
                               rank_repo_candidates, side_repo_verdict)

SOL = """pragma solidity 0.8.0;
contract AnchorStateRegistry {
    function registerAnchor(bytes32 id) external { total = id; }
    function setRate(uint256 r) external { rate = r; }
}"""
RUST = """use anchor_lang::prelude::*;
declare_id!("x");
pub fn deposit(ctx: Context<D>, amt: u64) -> Result<()> { Ok(()) }"""
RUST_PLAIN = "pub fn process_instruction() {}"


def tgt(*files):
    return {"source_files": [{"path": p, "content": c}
                             for p, c in files]}


class WordBoundaryListing(unittest.TestCase):
    def test_anchor_state_registry_does_not_route_solana(self):
        m = match_specialist({
            "vulnerability_type": "smart_contract_audit",
            "scope": ["AnchorStateRegistry.sol", "StateRegistry"],
            "asset_names": ["AnchorStateRegistry"]})
        self.assertNotEqual(m["agent_id"], 6)

    def test_anchor_state_registry_unknown_type_not_solana(self):
        m = match_specialist({"scope": ["AnchorStateRegistry.sol"]})
        self.assertNotEqual(m["agent_id"], 6)
        self.assertEqual(m["agent_id"], 7)  # contract-like .sol asset

    def test_whole_word_anchor_and_solana_still_route_6(self):
        for scope in (["solana program"], ["Anchor program"],
                      ["anchor.toml"], ["spl-token program"],
                      ["SPL Token"], ["solana-program"]):
            m = match_specialist({"scope": scope})
            self.assertEqual(m["agent_id"], 6, scope)

    def test_anchored_is_not_anchor(self):
        m = match_specialist({
            "vulnerability_type": "smart_contract_audit",
            "scope": ["anchored price feed", "solidity"]})
        self.assertNotEqual(m["agent_id"], 6)

    def test_substring_false_positives_gone(self):
        # prove in approved / lock in blockchain must not pick Bridge;
        # gas inside another word must not pick Gas Payer.
        m = match_specialist({
            "vulnerability_type": "smart_contract_audit",
            "scope": ["approved blockchain token"]})
        self.assertNotEqual(m["agent_id"], 3)
        m = match_specialist({
            "vulnerability_type": "smart_contract_audit",
            "scope": ["gasket token"]})
        self.assertNotEqual(m["agent_id"], 5)

    def test_inflections_still_match(self):
        cases = [(["cross-chain bridge relay"], 3),
                 (["bridging messages"], 3),
                 (["lending market oracle"], 4),
                 (["liquidations and collateral"], 4),
                 (["flashloan vault"], 4),
                 (["flash loan"], 4),
                 (["batch multicall queue"], 5),
                 (["staking rewards"], 7)]
        for scope, agent in cases:
            m = match_specialist({
                "vulnerability_type": "smart_contract_audit",
                "scope": scope})
            # 7 is the general-EVM fallback; keyword cases must be exact
            if agent != 7:
                self.assertEqual(m["agent_id"], agent, scope)
            else:
                self.assertIn(m["agent_id"], (7,), scope)


class ExtensionOverride(unittest.TestCase):
    def test_sol_files_override_solana_listing(self):
        bounty = {"scope": ["solana", "AnchorStateRegistry.sol"]}
        t = tgt(("src/AnchorStateRegistry.sol", SOL))
        self.assertEqual(source_language_family(t), "evm")
        match, note = route_by_source(bounty, t)
        self.assertNotEqual(match["agent_id"], 6)
        self.assertIn("1 .sol/.vy vs 0 .rs", note)
        pre = preflight_with_fallback(bounty, t)
        self.assertTrue(pre["doable"])
        self.assertNotEqual(pre["agent_id"], 6)

    def test_vy_files_override_solana_listing(self):
        match, _ = route_by_source(
            {"scope": ["solana anchor"]},
            tgt(("contracts/Vault.vy", "def deposit(): pass")))
        self.assertNotEqual(match["agent_id"], 6)

    def test_rs_files_override_evm_listing(self):
        bounty = {"vulnerability_type": "smart_contract_audit",
                  "scope": ["smart contract", "lending oracle"]}
        t = tgt(("programs/p/src/lib.rs", RUST))
        self.assertEqual(source_language_family(t), "solana")
        match, note = route_by_source(bounty, t)
        self.assertEqual(match["agent_id"], 6)
        self.assertIn("0 .sol/.vy vs 1 .rs", note)

    def test_plain_rust_without_anchor_marker_still_solana(self):
        t = tgt(("src/lib.rs", RUST_PLAIN))
        self.assertEqual(source_language_family(t), "solana")
        match, _ = route_by_source({"scope": ["smart contract"]}, t)
        self.assertEqual(match["agent_id"], 6)

    def test_rs_overrides_no_listing_match(self):
        # Website-only listing matched nobody; fetched Rust decides.
        bounty = {"vulnerability_type": "unknown",
                  "scope": ["website: example.com"]}
        self.assertIsNone(match_specialist(bounty)["agent_id"])
        match, note = route_by_source(
            bounty, tgt(("programs/p/src/lib.rs", RUST)))
        self.assertEqual(match["agent_id"], 6)
        self.assertIn("none", note)

    def test_sol_overrides_no_listing_match(self):
        bounty = {"vulnerability_type": "unknown",
                  "scope": ["website: example.com"]}
        match, _ = route_by_source(
            bounty, tgt(("src/AnchorStateRegistry.sol", SOL)))
        self.assertIn(match["agent_id"], (3, 4, 5, 7))

    def test_mixed_majority_extensions_decide(self):
        sol_heavy = tgt(("a/A.sol", SOL), ("a/B.sol", SOL),
                        ("a/C.vy", ""), ("p/lib.rs", RUST))
        self.assertEqual(source_language_family(sol_heavy), "mixed")
        match, note = route_by_source({"scope": ["solana"]}, sol_heavy)
        self.assertNotEqual(match["agent_id"], 6)
        self.assertIn("3 .sol/.vy vs 1 .rs", note)
        rust_heavy = tgt(("a/A.sol", SOL), ("p/lib.rs", RUST),
                         ("p/state.rs", RUST))
        match, _ = route_by_source(
            {"scope": ["smart contract", "lending"]}, rust_heavy)
        self.assertEqual(match["agent_id"], 6)

    def test_mixed_tie_keeps_fitting_listing(self):
        t = tgt(("a/A.sol", SOL), ("p/lib.rs", RUST))
        match, note = route_by_source({"scope": ["solana"]}, t)
        self.assertEqual(match["agent_id"], 6)
        self.assertEqual(note, "")

    def test_no_source_keeps_listing(self):
        match, note = route_by_source({"scope": ["solana"]}, tgt())
        self.assertEqual(match["agent_id"], 6)
        self.assertEqual(note, "")
        self.assertEqual(source_language_family(tgt()), "none")

    def test_scanner_verification_shape(self):
        # Tree-verification dict: extensions counts are tree-wide.
        verification = {"extensions": {".sol": 12, ".rs": 1, ".md": 4},
                        "supported_files": ["src/A.sol"]}
        self.assertEqual(fetched_extension_counts(verification),
                         {"evm": 12, "rust": 1})
        match, _ = route_by_source({"scope": ["solana anchor"]},
                                   verification)
        self.assertNotEqual(match["agent_id"], 6)
        match, _ = route_by_source(
            {"scope": ["smart contract"]},
            {"extensions": {".rs": 9, ".sol": 2}})
        self.assertEqual(match["agent_id"], 6)
        # Plain path list shape.
        self.assertEqual(
            fetched_extension_counts(["x/A.SOL", "y/b.rs", "z/c.md"]),
            {"evm": 1, "rust": 1})


class SideRepoScoring(unittest.TestCase):
    ASSETS = ["AnchorStateRegistry", "Vault"]
    PROGRAM = "Acme"

    def test_side_repos_ineligible_without_exemption(self):
        for name in ("acme-governance", "acme-adapters",
                     "acme-adapter", "acme-metadata",
                     "acme-meta-data", "GovernanceAdapter",
                     "MetadataRegistry", "acme-governance-core"):
            v = side_repo_verdict(name, self.ASSETS, self.PROGRAM)
            self.assertTrue(v["is_side_repo"], name)
            self.assertFalse(v["eligible"], name)
            self.assertLess(v["score_delta"], 0, name)

    def test_brand_plus_side_asset_does_not_exempt(self):
        # "Origin Governance" is brand + side word: no contract
        # identity, so origin-governance stays ineligible.
        v = side_repo_verdict("origin-governance",
                              ["Origin Governance", "Origin Dollar"],
                              "Origin Protocol")
        self.assertFalse(v["eligible"])
        self.assertEqual(contains_in_scope_contract(
            "origin-governance", ["Origin Governance"],
            "Origin Protocol"), "")

    def test_in_scope_contract_name_exempts(self):
        for name in ("anchor-state-registry-adapter",
                     "anchorstateregistry-metadata",
                     "acme-vault-governance"):
            v = side_repo_verdict(name, self.ASSETS, self.PROGRAM)
            self.assertTrue(v["eligible"], name)
            self.assertIn("in-scope contract", v["exemption"], name)

    def test_core_repo_exempt_and_outranks_side(self):
        for name in ("acme-core", "acme-contracts", "acme",
                     "acme-core-governance"):
            v = side_repo_verdict(name, self.ASSETS, self.PROGRAM)
            self.assertTrue(v["eligible"], name)
            self.assertEqual(v["score_delta"], 30, name)
        self.assertTrue(is_core_repo("acme-core", "Acme"))
        self.assertFalse(is_core_repo("acme-governance-core", "Acme"))
        self.assertFalse(is_core_repo("acme-governance", "Acme"))

    def test_plain_repo_eligible_zero_delta(self):
        v = side_repo_verdict("acme-vaults", self.ASSETS, self.PROGRAM)
        self.assertFalse(v["is_side_repo"])
        self.assertTrue(v["eligible"])
        self.assertEqual(v["score_delta"], 0)

    def test_filter_and_rank(self):
        repos = [{"name": "acme-governance", "language": "Solidity"},
                 {"name": "acme-metadata"},
                 {"name": "acme-vaults"},
                 {"name": "acme-core"},
                 {"name": "anchor-state-registry-adapter"}]
        kept, rejected = filter_side_repos(repos, self.ASSETS,
                                           self.PROGRAM)
        self.assertEqual([r["name"] for r in kept],
                         ["acme-vaults", "acme-core",
                          "anchor-state-registry-adapter"])
        self.assertEqual([r["name"] for r, _v in rejected],
                         ["acme-governance", "acme-metadata"])
        for _r, verdict in rejected:
            self.assertIn("side repo", verdict["reason"])
        ranked = rank_repo_candidates(repos, self.ASSETS, self.PROGRAM)
        self.assertEqual(ranked[0]["name"], "acme-core")
        self.assertEqual(ranked[-1]["name"], "acme-metadata")

    def test_only_side_repos_keeps_none(self):
        kept, rejected = filter_side_repos(
            ["acme-governance", "acme-adapters"], self.ASSETS,
            self.PROGRAM)
        self.assertEqual(kept, [])
        self.assertEqual(len(rejected), 2)

    def test_repo_dict_and_url_shapes(self):
        v = side_repo_verdict(
            {"full_name": "acme/acme-governance"}, self.ASSETS, "Acme")
        self.assertFalse(v["eligible"])
        v = side_repo_verdict(
            "https://github.com/acme/acme-core", self.ASSETS, "Acme")
        self.assertTrue(v["eligible"])


if __name__ == "__main__":
    unittest.main()
