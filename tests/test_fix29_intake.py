"""Fix29 intake/onchain: Sherlock bug-bounty API, Cantina/
HackenProof normalization + per-source health, address-only
structured scope, full on-chain verification, tree cache,
side-repo wiring, route_by_source wiring. No network."""
import asyncio, json, os, sys, tempfile, unittest
from unittest import mock
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core import scanner_scope as ss
from core import target_intake as ti
from core.doability import match_specialist, preflight_doability
from agents import b2_1_scanner as scanner

A = "0x674Ee2FFe588c4b1Fde6D5481c55Ef6133004cbA"
B = "0x1111111111111111111111111111111111111111"
VER = {"has_bytecode": True, "bytecode_size_bytes": 100,
       "block_number": 16}
STRUCT = [{"name": "Vault", "address": A, "chain_id": 8453,
           "explorer_url": f"https://basescan.org/address/{A}",
           "onchain_verification": VER}]


class FakeResp:
    def __init__(self, status, payload=None, text=""):
        self.status, self._payload, self._text = status, payload, text
    async def __aenter__(self): return self
    async def __aexit__(self, *a): return False
    async def json(self, content_type=None): return self._payload
    async def text(self): return self._text


class FakeSession:
    def __init__(self, routes): self.routes, self.calls = routes, []
    def get(self, url, timeout=None):
        self.calls.append(url)
        for frag, resp in self.routes:
            if frag in url:
                return resp
        return FakeResp(404)


class T(unittest.TestCase):
    def test_regex_trailing_boundary_and_dedupe_eip55(self):
        self.assertEqual(ss.extract_contracts(
            [{"name": "x", "url": f"https://etherscan.io/address/{A}g"}]), [])
        self.assertEqual(ti._extract_addresses(f"{A} {A.lower()} {A}1"), [A])

    def test_explorer_host_trust(self):
        cs = ss.extract_contracts([{"name": "V", "chain_id": 8453,
            "text": f"https://basescan.org.evil.example/address/{A}"}])
        self.assertEqual(cs[0]["explorer_url"],
                         f"https://basescan.org/address/{A}")
        self.assertFalse(cs[0]["explorer_host_trusted"])
        self.assertIsNone(cs[0]["scope_source_url"])
        st = ss.normalize_structured_scope(
            [{"name": "V", "address": A.lower(), "chain_id": 8453,
              "explorer_url": "https://evil.example/x"},
             {"name": "dup", "address": A, "chain_id": 8453,
              "explorer_url": ""},
             {"name": "bad", "address": A, "chain_id": 999999,
              "explorer_url": ""}])
        self.assertEqual(st, [{"name": "V", "address": A, "chain_id": 8453,
                               "explorer_url":
                               f"https://basescan.org/address/{A}"}])

    def test_verify_full_and_unknown_nulls(self):
        cs = [{"name": "V", "address": A.lower(), "chain_id": 1},
              {"name": "dup", "address": A, "chain_id": 1}]
        impl = "0x" + "0" * 24 + B[2:]
        def post(url, payload):
            out = []
            for r in payload:
                v = {"eth_chainId": "0x1", "eth_blockNumber": "0x10",
                     "eth_getBlockByNumber": {"timestamp": "0x1"},
                     "eth_getCode": "0x6000",
                     "eth_getBalance": "0xde0b6b3a7640000",
                     "eth_getStorageAt": impl}[r["method"]]
                if r["method"] in ("eth_getCode", "eth_getBalance",
                                   "eth_getStorageAt"):
                    self.assertEqual(r["params"][-1], "0x10")  # pinned
                out.append({"id": r["id"], "result": v})
            return out
        out = ss.verify_contracts(cs, post)
        self.assertEqual(len(out), 1)
        v = out[0]["onchain_verification"]
        self.assertEqual((v["chain_id"], v["block_number"],
                          v["bytecode_size_bytes"], v["native_balance"]),
                         (1, 16, 2, 1.0))
        self.assertTrue(v["is_eip1967_proxy"])
        self.assertEqual(v["eip1967_implementation"]["address"], B)
        # RPC nulls -> unknown, never 0/False
        def post_null(url, payload):
            return [{"id": r["id"], "result":
                     {"eth_chainId": "0x1", "eth_blockNumber": "0x10",
                      "eth_getBlockByNumber": None}.get(r["method"])}
                    for r in payload]
        cs2 = ss.verify_contracts(
            [{"name": "V", "address": A, "chain_id": 1}], post_null)
        v2 = cs2[0]["onchain_verification"]
        self.assertIsNone(v2["has_bytecode"])
        self.assertIsNone(v2["native_balance"])
        self.assertIsNone(v2["is_eip1967_proxy"])

    def test_sherlock_pagination_bug_bounty(self):
        def page(items, total, per):
            return FakeResp(200, {"items": items, "total": total,
                                  "per_page": per})
        sess = FakeSession([
            ("page=2", page([{"number": 2, "title": "Two",
                              "ready": True}], 2, 1)),
            ("programs", page([{"number": 1, "title": "One",
                                "ready": True,
                                "max_payout_cents": 500}], 2, 1))])
        raws = asyncio.run(scanner._fetch_sherlock(
            sess, "https://api-audit-engine.sherlock.xyz/v1/bug-bounty/programs",
            "Tier 4", "", "sherlock"))
        self.assertEqual([r["bounty_id"] for r in raws],
                         ["sherlock:1", "sherlock:2"])
        self.assertFalse(raws[0]["has_onchain_target"])
        self.assertEqual(raws[0]["reward_info"], 5.0)

    def test_cantina_structured_and_hackenproof_honest(self):
        item = {"id": 7, "name": "Acme", "status": "live",
                "kind": "public_bounty", "totalRewardPot": 1000,
                "url": "https://cantina.xyz/bounties/7",
                "assetGroups": [{"outOfScope": False, "assets": [
                    {"name": "Vault",
                     "reference": f"https://basescan.org/address/{A}"},
                    {"name": "Token",
                     "reference": f"https://etherscan.io/address/{B}"}],
                    "description": "", "subGroups": []}],
                "instructions": ""}
        sess = FakeSession([("cantina", FakeResp(200, [item]))])
        raws = asyncio.run(scanner._fetch_cantina(
            sess, "https://cantina.xyz/api/v0/bounties", "Tier 4", "",
            "cantina"))
        self.assertEqual(len(raws), 1)
        self.assertEqual({(e["name"], e["chain_id"])
                          for e in raws[0]["structured_scope"]},
                         {("Vault", 8453), ("Token", 1)})
        sess = FakeSession([("sitemap", FakeResp(
            200, text="<loc>https://hackenproof.com/programs/acme</loc>"))])
        raws = asyncio.run(scanner._fetch_hackenproof(
            sess, "https://hackenproof.com/sitemap.xml", "Tier 4", "",
            "hackenproof"))
        self.assertFalse(raws[0]["has_scope"])
        self.assertFalse(raws[0]["has_onchain_target"])

    def test_health_200_zero_warning(self):
        sess = FakeSession([("cantina", FakeResp(200, []))])
        out = asyncio.run(scanner._fetch_one_source(
            sess, "cantina", "https://cantina.xyz/api/v0/bounties",
            "Tier 4", ""))
        self.assertEqual(out, [])
        h = scanner.SOURCE_HEALTH["cantina"]
        self.assertEqual((h["http_status"], h["fetched"],
                          h["status"]), (200, 0, "warning_200_zero"))
        self.assertIn("WARNING", h["warning"])

    def test_address_only_scanner_doability(self):
        bounty = scanner.normalize_bounty(
            {"program_name": "Acme Vault", "platform_url": "https://x",
             "reward_info": 1000, "vulnerability_type": "smart_contract_audit",
             "repo_url": "", "scope": [A], "has_scope": True,
             "structured_scope": STRUCT, "bounty_id": "cantina:7"},
            "cantina", "https://x")
        self.assertTrue(bounty["attemptable"], bounty["attemptable_reason"])
        self.assertIn("address-only", bounty["attemptable_reason"])
        self.assertTrue(bounty["assigned_agent_id"])
        verdict = preflight_doability(bounty, {"source_files": []})
        self.assertTrue(verdict["doable"] and verdict["address_only"])
        # unverified address does not qualify
        bounty2 = dict(bounty, structured_scope=[
            {k: v for k, v in STRUCT[0].items()
             if k != "onchain_verification"}],
            specialist_match=match_specialist(bounty))
        self.assertFalse(scanner.is_attemptable(bounty2))

    def test_route_by_source_on_verified_regardless_type(self):
        bounty = {"program_name": "Acme", "platform_url": "https://x",
                  "repo_url": "https://github.com/acme/contracts",
                  "vulnerability_type": "solana_rust",
                  "specialist_match": {"agent_id": 6,
                                       "specialist": "solana_ghost",
                                       "reason": "listing"}}
        scanner.apply_source_verification(bounty, {
            "status": "verified_source", "reason": "tree",
            "supported_files": ["contracts/Vault.sol"],
            "extensions": {".sol": 1}, "supported_file_count": 1,
            "tree_file_count": 1})
        self.assertNotEqual(bounty["assigned_agent_id"], 6)
        self.assertIn("rerouted", bounty["specialist_route_note"])

    def test_side_repo_wiring(self):
        repos = [
            {"name": "acme-governance", "full_name": "acme/acme-governance",
             "html_url": "https://github.com/acme/acme-governance",
             "language": "Solidity"},
            {"name": "acme-contracts", "full_name": "acme/acme-contracts",
             "html_url": "https://github.com/acme/acme-contracts",
             "language": "Solidity"}]
        url, reason = ti.match_org_repo(
            repos, ["Acme Governance", "Acme Vault"], "Acme")
        self.assertEqual(url, "https://github.com/acme/acme-contracts")
        url, reason = ti.match_org_repo(
            repos[:1], ["Acme Governance"], "Acme")
        self.assertEqual(url, "")
        self.assertIn("side repo", reason)
        # scope-named URLs unfiltered
        self.assertIn("https://github.com/acme/acme-governance",
                      ti.scope_repo_candidates(
                          ["https://github.com/acme/acme-governance"]))

    def test_tree_cache(self):
        tree = {"tree": [{"path": "contracts/Vault.sol",
                          "type": "blob", "size": 10}]}
        calls = []
        def fetch(url):
            calls.append(url); return tree
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.dict(os.environ, {"FLEET2_CACHE_DIR": d}):
            t1, hit1 = ti._github_tree("acme", "contracts", "main",
                                       fetch, use_cache=True)
            t2, hit2 = ti._github_tree("acme", "contracts", "main",
                                       fetch, use_cache=True)
        self.assertEqual((hit1, hit2, len(calls)), (False, True, 1))
        self.assertEqual(t1, t2)

    def test_resolve_target_structured_no_repo(self):
        def fake_verify(entries):
            for e in entries:
                e["onchain_verification"] = dict(VER)
            return entries
        bounty = {"platform": "cantina", "bounty_id": "cantina:7",
                  "repo_url": "", "scope": [], "asset_names": [],
                  "structured_scope": [
                      {k: v for k, v in STRUCT[0].items()
                       if k != "onchain_verification"}]}
        with mock.patch.object(ti, "_verify_onchain_contracts",
                               fake_verify):
            target = ti.resolve_target(bounty)
        self.assertTrue(target["resolvable"])
        self.assertTrue(target["address_only"])
        self.assertEqual(target["chain"], "base")
        self.assertEqual(target["chain_id"], 8453)
        self.assertEqual(target["onchain_verified_count"], 1)
        self.assertEqual(target["structured_scope"][0]["name"], "Vault")
        self.assertEqual(target["contract_address"], A)


if __name__ == "__main__":
    unittest.main()
