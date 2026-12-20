"""Fix 13 (Blade, Dec 17 2026): solvability-first selection, real
PoC or honest NO REAL POC, complete denied payloads.

No live network: fetchers run against a fake session, intake/LLM
are stubbed. Missing third-party deps are stubbed so the suite
runs with plain unittest anywhere.
"""
import asyncio
import hashlib
import json
import os
import re
import sys
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _stub_missing():
    try:
        import aiohttp  # noqa: F401
    except ImportError:
        mod = types.ModuleType("aiohttp")

        class ClientTimeout:
            def __init__(self, total=None):
                self.total = total

        class ClientSession:
            def __init__(self, *a, **k):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

        mod.ClientTimeout = ClientTimeout
        mod.ClientSession = ClientSession
        sys.modules["aiohttp"] = mod
    try:
        import asyncpg  # noqa: F401
    except ImportError:
        sys.modules["asyncpg"] = types.ModuleType("asyncpg")
    try:
        import dotenv  # noqa: F401
    except ImportError:
        mod = types.ModuleType("dotenv")
        mod.load_dotenv = lambda *a, **k: None
        sys.modules["dotenv"] = mod
    try:
        import fpdf  # noqa: F401
    except ImportError:
        mod = types.ModuleType("fpdf")
        mod.FPDF = object
        enums = types.ModuleType("fpdf.enums")
        enums.XPos = enums.YPos = object
        mod.enums = enums
        sys.modules["fpdf"] = mod
        sys.modules["fpdf.enums"] = enums


_stub_missing()

from agents import b2_1_scanner as scanner          # noqa: E402
from agents import b2_2_accountant as accountant    # noqa: E402
from agents import b2_3_bridge as bridge            # noqa: E402
from agents import b2_7_minter as minter            # noqa: E402
from core import bounty_comms as comms_mod          # noqa: E402
from core import source_analysis as sa              # noqa: E402
from core import target_intake as ti                # noqa: E402
import run_bounty_16_cycles as runner               # noqa: E402

ADDR = "0x1111111111111111111111111111111111111111"
SIM_POC = (
    "import json\n"
    "def withdraw(amount, balance):\n"
    "    gain = amount * 2\n"
    "    print(f'attacker gain {gain} wei')\n"
    "    print('SIM_VALUE ' + json.dumps({'kind': 'wei', 'value': gain, 'computed_from': 'withdraw', 'role': 'attacker_gain'}))\n"
    "    print('SIM_VALUE ' + json.dumps({'kind': 'wei', 'value': gain, 'computed_from': 'vault', 'role': 'vault_loss'}))\n"
    "    assert gain > balance\n"
    "    return gain\n"
    "withdraw(600, 1000)\n"
)
SOURCE = [{"path": "contracts/Vault.sol",
           "content": "contract Vault {\n"
                      "  function withdraw(uint256 amount) external {\n"
                      "    balances[msg.sender] -= amount;\n"
                      "  }\n}\n"}]


def run(coro):
    return asyncio.run(coro)


def verify_source(bounty):
    """Simulate the scanner tree check passing (Grafana gate):
    assignment/attemptable only follow verified supported source."""
    return scanner.apply_source_verification(bounty, {
        "status": "verified_source", "repo_url": bounty.get("repo_url"),
        "reason": "tree contains supported source",
        "supported_file_count": 1,
        "supported_files": ["contracts/Vault.sol"],
        "tree_file_count": 2, "extensions": {".sol": 1},
        "docs_only": False, "policy_docs_repo": False})


class FakeResponse:
    def __init__(self, payload, is_json):
        self._payload = payload
        self._is_json = is_json
        self.status = 200 if payload is not None else 404

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def json(self, content_type=None):
        return self._payload

    async def text(self):
        return self._payload if isinstance(self._payload, str) else json.dumps(self._payload)


class FakeSession:
    """Routes: substring -> (payload, is_json). First match wins."""

    def __init__(self, routes):
        self.routes = routes
        self.requested = []

    def get(self, url, timeout=None, headers=None):
        self.requested.append(url)
        for needle, (payload, is_json) in self.routes:
            if needle in url:
                return FakeResponse(payload, is_json)
        return FakeResponse(None, False)


class ChainGrounding(unittest.TestCase):
    def test_evm_block_emits_chain_grounding_not_amount(self):
        block = bridge.evm_rpc_poc_block(
            {"chain": "ethereum", "chain_id": 1,
             "public_rpc_url": "https://example.invalid",
             "alchemy_subdomain": ""})
        self.assertIn("CHAIN_GROUNDING", block)
        self.assertNotIn('"kind": "chain_id"', block)
        self.assertNotIn("'kind': 'chain_id'", block)

    def test_math_gate_accepts_grounding_plus_amount(self):
        log = ('CHAIN_GROUNDING {"method": "eth_chainId", "chain": '
               '"ethereum", "chain_id": 1}\n'
               'SIM_VALUE {"kind": "wei", "value": 1000, '
               '"computed_from": "withdraw(1000)", "role": "attacker_gain"}\n'
               'SIM_VALUE {"kind": "wei", "value": 1000, '
               '"computed_from": "vault.withdraw", "role": "vault_loss"}\n')
        ok, _ = accountant.validate_evm_math(log)
        self.assertTrue(ok)

    def test_math_gate_skips_legacy_chain_id_amount_line(self):
        log = ('RPC_VALUE {"method": "eth_chainId", "kind": "chain_id", '
               '"value": 1}\n'
               'SIM_VALUE {"kind": "raw_uint256", "value": 42, "decimals": 18, '
               '"computed_from": "withdraw(42)", "role": "attacker_gain"}\n'
               'SIM_VALUE {"kind": "raw_uint256", "value": 42, "decimals": 18, '
               '"computed_from": "vault.withdraw", "role": "vault_loss"}\n')
        ok, _ = accountant.validate_evm_math(log)
        self.assertTrue(ok)

    def test_every_emitted_kind_is_accepted(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        kinds = set()
        for name in os.listdir(os.path.join(root, "agents")):
            if name.endswith(".py"):
                text = open(os.path.join(root, "agents", name)).read()
                kinds.update(re.findall(r'"kind":\s*"([a-z0-9_]+)"', text))
                kinds.update(re.findall(r"'kind':\s*'([a-z0-9_]+)'", text))
        accepted = accountant._TYPED_KINDS | accountant._NON_AMOUNT_KINDS
        self.assertTrue(kinds <= accepted, f"unaccepted kinds: {kinds - accepted}")


class ScannerSolvability(unittest.TestCase):
    def _bounty(self, **kw):
        raw = scanner._raw(
            program_name=kw.pop("name", "Prog"),
            platform_url=kw.pop("url", "https://example.com/prog"),
            reward=kw.pop("reward", 0),
            vulnerability_type=kw.pop("vtype", "smart_contract_audit"),
            repo_url=kw.pop("repo", ""),
            tier_name="Tier 4",
            bounty_id=kw.pop("bid", "immunefi:prog"),
            **kw)
        return scanner.normalize_bounty(raw, "immunefi", raw["platform_url"])

    def test_address_only_million_not_attemptable(self):
        b = self._bounty(reward=1_000_000, has_scope=True,
                         has_onchain_target=True,
                         scope=[f"smart_contract: {ADDR}"])
        self.assertFalse(b["attemptable"])
        self.assertFalse(b["picked"])
        self.assertIn("no resolvable repo", b["attemptable_reason"])

    def test_repo_program_outranks_address_only_million(self):
        rich = self._bounty(reward=1_000_000, has_scope=True,
                            has_onchain_target=True)
        solvable = self._bounty(
            name="Small", reward=25_000,
            repo="https://github.com/acme/contracts",
            has_scope=True, has_onchain_target=True, bid="immunefi:small")
        self.assertFalse(solvable["attemptable"])  # unverified tree
        verify_source(solvable)
        self.assertTrue(solvable["attemptable"])
        self.assertGreater(solvable["priority_score"], rich["priority_score"])
        ordered = scanner.order_attemptable_pool([rich, solvable])
        self.assertEqual(ordered[0]["bounty_id"], "immunefi:small")

    def test_payout_is_tiebreak_not_double_counted(self):
        # Same solvability: payout decides, but by < 1 solvability point.
        low = scanner.compute_priority_score(25_000, "HIGH", 1.0, solvability=95)
        high = scanner.compute_priority_score(1_000_000, "CRITICAL", 1.0,
                                              solvability=95)
        self.assertGreater(high, low)
        self.assertLess(high - low, 100)
        # Tier term gone: severity label alone changes nothing.
        self.assertEqual(
            scanner.compute_priority_score(1000, "CRITICAL", 0.5, solvability=50),
            scanner.compute_priority_score(1000, "LOW", 0.5, solvability=50))

    def test_unpublished_payout_is_none_with_reason(self):
        b = self._bounty(repo="https://github.com/acme/contracts", reward=0)
        self.assertIsNone(b["program_max_payout_usd"])
        self.assertTrue(b["program_max_payout_unknown_reason"])
        self.assertIsNone(b["estimated_payout"])
        verify_source(b)
        self.assertTrue(b["attemptable"])  # verified source+URL is enough

    def test_diversity_reserves_non_immunefi_slots(self):
        bounties = []
        for i in range(8):
            bounties.append(self._bounty(
                name=f"Imm{i}", reward=500_000 - i,
                repo=f"https://github.com/acme{i}/contracts",
                has_scope=True, bid=f"immunefi:imm{i}"))
        for i in range(2):
            raw = scanner._raw(
                program_name=f"Bug{i}", platform_url="https://bugcrowd.com/x",
                reward=1_000, vulnerability_type="unknown",
                repo_url=f"https://github.com/bug{i}/repo",
                tier_name="Tier 2", bounty_id=f"bugcrowd:bug{i}",
                has_scope=True, scope=["smart_contract: Vault"])  # Fix14: specialist-matched scope
            bounties.append(scanner.normalize_bounty(raw, "bugcrowd", raw["platform_url"]))
        for b in bounties:
            verify_source(b)
        ordered = scanner.order_attemptable_pool(bounties)
        self.assertEqual(ordered[3]["platform"], "bugcrowd")
        self.assertEqual(ordered[7]["platform"], "bugcrowd")


class ScannerExtraction(unittest.TestCase):
    def test_disclose_repo_from_policy_fields(self):
        data = [{"program_name": "Acme", "policy_url": "https://github.com/acme/contracts",
                 "offers_bounty": "yes", "policy_url_status": "alive"}]
        session = FakeSession([("program-list.json", (data, True))])
        raws = run(scanner._fetch_disclose(session, "https://x/program-list.json",
                                           "Tier 1", "", "disclose"))
        self.assertEqual(raws[0]["repo_url"], "https://github.com/acme/contracts")

    def test_disclose_detail_page_extraction(self):
        data = [{"program_name": "Acme Protocol",
                 "policy_url": "https://acme.example/security",
                 "offers_bounty": "yes", "policy_url_status": "alive"}]
        detail = ('<html><body><h1>Acme</h1><p>In scope: contracts in '
                  '<a href="https://github.com/acme/acme-contracts">repo</a></p>'
                  '<p>Maximum reward $50,000</p></body></html>')
        session = FakeSession([("program-list.json", (data, True)),
                               ("acme.example/security", (detail, False))])
        raws = run(scanner._fetch_disclose(session, "https://x/program-list.json",
                                           "Tier 1", "", "disclose"))
        self.assertEqual(raws[0]["repo_url"], "https://github.com/acme/acme-contracts")
        self.assertEqual(raws[0]["reward_info"], 50000)
        self.assertTrue(raws[0]["has_scope"])

    def test_bountiesalert_detail_extraction(self):
        card = ('<a href="/program/acme" class="program-card" data-name="Acme">'
                '<span class="program-badge">Active</span>'
                '<h3 class="program-card-name">Acme</h3>'
                '<span class="program-reward">$100&ndash;$5,000</span></a>')
        detail = ('<html><body>In scope: https://github.com/acme/acme-repo '
                  f'contract {ADDR}</body></html>')
        session = FakeSession([("bountiesalert.com/programs", (card, False)),
                               ("bountiesalert.com/program/acme", (detail, False))])
        raws = run(scanner._fetch_bountiesalert(
            session, "https://bountiesalert.com/programs", "Tier 1", "",
            "bountiesalert"))
        self.assertEqual(raws[0]["repo_url"], "https://github.com/acme/acme-repo")
        self.assertEqual(raws[0]["reward_info"], 5000)
        self.assertTrue(raws[0]["has_onchain_target"])

    def test_bugcrowd_scope_and_detail_repo(self):
        listing = {"engagements": [{
            "name": "Acme", "accessStatus": "open",
            "briefUrl": "/engagements/acme",
            "rewardSummary": {"maxReward": 10000},
            "targets": [{"name": "api.acme.example"}]}]}
        detail = ('<html><body>Targets in scope. Source: '
                  'https://github.com/acme/acme-contracts</body></html>')
        session = FakeSession([("engagement_listings", (listing, True)),
                               ("bugcrowd.com/engagements/acme", (detail, False))])
        raws = run(scanner._fetch_bugcrowd(
            session, "https://bugcrowd.com/engagement_listings", "Tier 2",
            "", "bugcrowd"))
        self.assertEqual(raws[0]["repo_url"], "https://github.com/acme/acme-contracts")
        self.assertTrue(raws[0]["scope"])
        self.assertEqual(raws[0]["platform_url"],
                         "https://bugcrowd.com/engagements/acme")

    def test_immunefi_org_resolution_matches_asset(self):
        data = [{
            "slug": "originprotocol", "project": "Origin Protocol",
            "maxBounty": 1000000, "isPaused": False, "inviteOnly": False,
            "githubUrl": "https://github.com/OriginProtocol",
            "assets": [{"type": "smart_contract",
                        "url": f"https://etherscan.io/address/{ADDR}",
                        "description": "Origin Dollar"}]}]
        repos = [{"name": "origin-dollar", "full_name": "OriginProtocol/origin-dollar",
                  "html_url": "https://github.com/OriginProtocol/origin-dollar",
                  "language": "Solidity", "archived": False, "fork": False},
                 {"name": "website", "full_name": "OriginProtocol/website",
                  "html_url": "https://github.com/OriginProtocol/website",
                  "language": "TypeScript", "archived": False, "fork": False}]
        session = FakeSession([("bounties.json", (data, True)),
                               ("api.github.com/orgs/OriginProtocol/repos",
                                (repos, True))])
        raws = run(scanner._fetch_immunefi(
            session, "https://immunefi.com/public-api/bounties.json",
            "Tier 4", "", "immunefi"))
        self.assertEqual(raws[0]["repo_url"],
                         "https://github.com/OriginProtocol/origin-dollar")
        self.assertEqual(raws[0]["repo_resolution"], "org_matched")
        self.assertEqual(raws[0]["asset_names"], ["Origin Dollar"])

    def test_immunefi_org_ambiguous_unmatched(self):
        data = [{
            "slug": "acme", "project": "Acme", "maxBounty": 100000,
            "githubUrl": "https://github.com/AcmeOrg",
            "assets": [{"type": "smart_contract",
                        "url": f"https://etherscan.io/address/{ADDR}",
                        "description": "Acme Dollar"}]}]
        repos = [{"name": "acme-dollar", "full_name": "AcmeOrg/acme-dollar",
                  "html_url": "https://github.com/AcmeOrg/acme-dollar",
                  "language": "Solidity"},
                 {"name": "acme-dollar-v2", "full_name": "AcmeOrg/acme-dollar-v2",
                  "html_url": "https://github.com/AcmeOrg/acme-dollar-v2",
                  "language": "Solidity"}]
        # acme-dollar exact-concat beats acme-dollar-v2 subset: unique.
        url, _ = ti.match_org_repo(repos, ["Acme Dollar"], "Acme")
        self.assertEqual(url, "https://github.com/AcmeOrg/acme-dollar")
        tied = [dict(r, name="acme-dollar-contracts",
                     full_name="AcmeOrg/acme-dollar-contracts",
                     html_url="https://github.com/AcmeOrg/acme-dollar-contracts")
                for r in repos]
        tied[1] = dict(tied[1], name="acme-dollar-protocol",
                       full_name="AcmeOrg/acme-dollar-protocol",
                       html_url="https://github.com/AcmeOrg/acme-dollar-protocol")
        url, reason = ti.match_org_repo(tied, ["Acme Dollar"], "Acme")
        self.assertEqual(url, "")
        self.assertIn("ambiguous", reason)

    def test_code4rena_and_sherlock_extraction(self):
        tile = ('<a class="audit-tile__link" href="/audits/acme">'
                '<div class="audit-tile__header__status">live<!-- -->'
                '<div class="audit-tile__project__name">Acme<div>'
                '<div class="audit-tile__footer__right">$80,000 in USDC</div></a>')
        detail = '<html>https://github.com/code-423n4/2026-acme In scope: contracts/</html>'
        session = FakeSession([("code4rena.com/audits/acme", (detail, False)),
                               ("code4rena.com/audits", (tile, False))])
        raws = run(scanner._fetch_code4rena(
            session, "https://code4rena.com/audits", "Tier 4", "", "code4rena"))
        self.assertEqual(raws[0]["repo_url"],
                         "https://github.com/code-423n4/2026-acme")
        self.assertEqual(raws[0]["reward_info"], 80000)

        listing = {"items": [{"id": 7, "title": "Acme Contest",
                              "status": "RUNNING", "rewards": 60000}],
                   "has_next": False}
        sdetail = {"template_repo_name": "sherlock-audit/2026-acme",
                   "scope": ["contracts/Vault.sol"]}
        session = FakeSession([("contests/7", (sdetail, True)),
                               ("contests", (listing, True))])
        raws = run(scanner._fetch_sherlock(
            session, "https://mainnet-contest.sherlock.xyz/contests",
            "Tier 4", "", "sherlock"))
        self.assertEqual(raws[0]["repo_url"],
                         "https://github.com/sherlock-audit/2026-acme")
        self.assertEqual(raws[0]["reward_info"], 60000)
        self.assertTrue(raws[0]["scope"])


class ScopeNormalization(unittest.TestCase):
    def test_string_scope_never_char_split(self):
        self.assertEqual(scanner.normalize_str_list("Flash loan; strict equality"),
                         ["Flash loan", "strict equality"])
        self.assertEqual(scanner.normalize_str_list("contracts/Vault.sol"),
                         ["contracts/Vault.sol"])
        from core.practice_arena_fleet2 import _str_list
        joined = ", ".join(_str_list("Flash loan pool invariant; strict equality DoS"))
        self.assertNotIn("F, l, a, s, h", joined)

    def test_fields_preserved_scanner_to_runner(self):
        raw = scanner._raw(
            program_name="Origin Protocol",
            platform_url="https://immunefi.com/bug-bounty/originprotocol/",
            reward=1000000, vulnerability_type="smart_contract_audit",
            repo_url="https://github.com/OriginProtocol/origin-dollar",
            tier_name="Tier 4", bounty_id="immunefi:originprotocol",
            has_scope=True, scope="smart_contract: " + ADDR)
        normalized = scanner.normalize_bounty(raw, "immunefi", raw["platform_url"])
        verify_source(normalized)
        out = runner.normalize_scanner_output([normalized])[0]
        self.assertEqual(out["platform_url"], raw["platform_url"])
        self.assertEqual(out["program_url"], raw["platform_url"])
        self.assertEqual(out["repo_url"], raw["repo_url"])
        self.assertEqual(out["program_max_payout_usd"], 1000000)
        self.assertEqual(out["scope"], ["smart_contract: " + ADDR])
        self.assertTrue(out["attemptable"])


class OrgMatch(unittest.TestCase):
    def test_program_name_alone_never_adopts(self):
        repos = [{"name": "originprotocol-website",
                  "full_name": "OriginProtocol/originprotocol-website",
                  "html_url": "https://github.com/OriginProtocol/originprotocol-website"}]
        url, reason = ti.match_org_repo(repos, ["OUSD Vault"], "Origin Protocol")
        self.assertEqual(url, "")
        self.assertIn("org_unmatched", reason)

    def test_archived_excluded(self):
        repos = [{"name": "acme-dollar", "full_name": "Acme/acme-dollar",
                  "html_url": "https://github.com/Acme/acme-dollar",
                  "archived": True}]
        url, _ = ti.match_org_repo(repos, ["Acme Dollar"], "Acme")
        self.assertEqual(url, "")

    def test_intake_org_resolution(self):
        entry = {"slug": "originprotocol",
                 "githubUrl": "https://github.com/OriginProtocol",
                 "assets": [{"type": "smart_contract",
                             "url": f"https://etherscan.io/address/{ADDR}",
                             "description": "Origin Dollar"}],
                 "impacts": "x"}
        repos = [{"name": "origin-dollar",
                  "full_name": "OriginProtocol/origin-dollar",
                  "html_url": "https://github.com/OriginProtocol/origin-dollar",
                  "language": "Solidity"}]
        bounty = {"platform": "immunefi",
                  "bounty_id": "immunefi:originprotocol",
                  "bounty_title": "Origin Protocol Bug Bounty Program",
                  "repo_url": ""}
        with patch.object(ti, "_get_immunefi_entry", return_value=entry), \
             patch.object(ti, "_http_get_json", return_value=repos), \
             patch.object(ti, "_fetch_repo_source_files",
                          return_value=(SOURCE, "abc123",
                                        {"status": "fetched", "reason": "",
                                         "extensions": {".sol": 1}})), \
             patch.object(ti, "_eth_get_code_present", return_value=True):
            target = ti.resolve_target(bounty)
        self.assertEqual(target["repo_url"],
                         "https://github.com/OriginProtocol/origin-dollar")
        self.assertEqual(target["repo_source"], "github_org_match")
        self.assertEqual(target["repo_resolution"], "org_matched")
        self.assertIn("first in-scope asset",
                      target["target_address_provenance"])


class SpecialistGate(unittest.TestCase):
    def _ctx(self, analysis):
        return {"bounty_title": "Acme", "repo_url": "https://github.com/acme/c",
                "target": {"contract_address": ADDR, "chain": "ethereum",
                           "asset_class": "smart_contract",
                           "source_files": SOURCE, "analysis": analysis},
                "analysis": analysis}

    def test_ungrounded_is_no_real_poc_not_template(self):
        analysis = {"grounded": False, "confidence": 0.0,
                    "validation_notes": ["confidence too low"]}
        res = run(minter.run(None, self._ctx(analysis)))
        self.assertIn("NO REAL POC", res["poc_code"])
        self.assertEqual(res["outcome_kind"], "no_real_poc")
        self.assertTrue(res["what_tried"])
        for marker in ("eth_getStorageAt", "owner()", "TargetVerificationTest",
                       "forge-std", "STRUCTURAL_PROBE"):
            self.assertNotIn(marker, res["poc_code"])

    def test_grounded_simulation_is_the_poc(self):
        analysis = {"grounded": True, "confidence": 0.9,
                    "target_file": "contracts/Vault.sol",
                    "target_function": "withdraw", "line_start": 2,
                    "line_end": 4, "vulnerability_class": "logic_error",
                    "hypothesis": "withdraw double-counts",
                    "impact": "funds drained", "simulation_poc": SIM_POC}
        res = run(minter.run(None, self._ctx(analysis)))
        self.assertEqual(res["poc_code"].strip(), SIM_POC.strip())
        self.assertNotIn("error", res)

    def test_generate_functions_retired(self):
        poc = bridge.generate_bridge_poc(ADDR, "Acme")
        self.assertIn("NO REAL POC", poc)


class AnalysisYield(unittest.TestCase):
    def _target(self):
        return {"source_files": SOURCE, "repo_url": "https://github.com/acme/c",
                "chain": "ethereum", "executable_chain": "ethereum",
                "in_scope_addresses": [ADDR],
                "contract_addresses": [ADDR], "asset_class": "smart_contract",
                "function_inventory": [{"file": "contracts/Vault.sol",
                                        "name": "withdraw", "line": 2}],
                "code_on_chain": {ADDR: True}}

    def _valid_json(self):
        return json.dumps({
            "vulnerability_class": "logic_error",
            "hypothesis": "withdraw credits twice",
            "impact": "vault drained",
            "target_file": "contracts/Vault.sol",
            "target_function": "withdraw",
            "line_start": 2, "line_end": 4,
            "function_selector": "", "function_signature": "",
            "target_address": ADDR, "poc_plan": "call withdraw twice",
            "simulation_poc": SIM_POC, "confidence": 0.9})

    def test_retry_on_empty_then_grounded_with_provider(self):
        calls = []

        async def fake_llm(prompt, **kw):
            calls.append(prompt)
            from core import llm_client
            llm_client.LAST_USAGE = {"provider": "nvidia",
                                     "model": "z-ai/glm-5.3-flash"}
            return "" if len(calls) == 1 else self._valid_json()

        result = run(sa.analyze_source(self._target(), {}, query_llm=fake_llm,
                                       attempt_count=1))
        self.assertEqual(len(calls), 2)
        self.assertIn("REPAIR", calls[1])
        self.assertTrue(result["grounded"])
        self.assertEqual(result["simulation_poc"], SIM_POC)
        self.assertEqual(result["llm_provider"], "nvidia")
        self.assertEqual(len(result["llm_attempts"]), 2)

    def test_retry_on_unparseable(self):
        calls = []

        async def fake_llm(prompt, **kw):
            calls.append(prompt)
            return "not json at all" if len(calls) == 1 else self._valid_json()

        result = run(sa.analyze_source(self._target(), {}, query_llm=fake_llm))
        self.assertEqual(len(calls), 2)
        self.assertTrue(result["grounded"])

    def test_cap_none_never_retries(self):
        calls = []

        async def fake_llm(prompt, **kw):
            calls.append(prompt)
            return None

        result = run(sa.analyze_source(self._target(), {}, query_llm=fake_llm))
        self.assertEqual(len(calls), 1)
        self.assertFalse(result["grounded"])

    def test_prior_attempts_force_fresh_angle(self):
        prior = [{"attempt_count": 1, "reason": "boss denied: weak impact",
                  "poc_hash": "d447dc" + "0" * 58,
                  "target_function": "withdraw",
                  "vulnerability_class": "logic_error"}]
        prompt = sa._build_prompt(self._target(), {}, prior_attempts=prior,
                                  attempt_count=2)
        self.assertIn("withdraw", prompt)
        self.assertIn("d447dc", prompt)
        self.assertRegex(prompt.lower(), r"different|fresh|not repeat|do not repeat")

    def test_excerpt_window_rotates_per_attempt(self):
        files = [{"path": f"contracts/F{i}.sol",
                  "content": f"contract F{i} {{ function f{i}() external {{}} }}"}
                 for i in range(8)]
        target = dict(self._target(), source_files=files)
        p1 = sa._build_prompt(target, {}, attempt_count=1)
        p2 = sa._build_prompt(target, {}, attempt_count=2)
        self.assertNotEqual(p1, p2)
        self.assertIn("--- contracts/F0.sol ---", p1)
        self.assertIn("--- contracts/F1.sol ---", p2)


class FakeComms:
    def __init__(self, prior=None, count=0):
        self.saved = []
        self._prior = prior or []
        self._count = count

    async def save_to_handoff(self, submission):
        self.saved.append(submission)

    async def save_pipeline_log(self, *a, **k):
        pass

    async def get_attempt_count(self, bounty_id):
        return self._count

    async def get_prior_attempts(self, bounty_id):
        return list(self._prior)


class OutcomePayload(unittest.TestCase):
    # Fix25: Fleet 2 never denies — NO REAL POC stages UNSURE.
    def test_complete_outcome_payload_and_render(self):
        comms = FakeComms()
        bounty = {"bounty_id": "immunefi:acme", "bounty_title": "Acme",
                  "bounty_platform": "immunefi",
                  "platform_url": "https://immunefi.com/bug-bounty/acme/",
                  "repo_url": "https://github.com/acme/contracts",
                  "program_max_payout_usd": 100000,
                  "vulnerability_type": "smart_contract_audit"}
        target = {"repo_url": bounty["repo_url"],
                  "contract_address": ADDR,
                  "target_address_provenance":
                      "first in-scope asset (program order), no hypothesis attached",
                  "chain": "ethereum", "chain_id": 1,
                  "asset_class": "smart_contract",
                  "source_fetch_status": "fetched",
                  "source_files": SOURCE}
        outcome = run(runner._stage_outcome(
            comms, bounty, target, "NO REAL POC: ungrounded",
            poc_code="# NO REAL POC artifact\n",
            attempt_count=2,
            specialist={"agent_id": 7, "agent_name": "B2 Minter",
                        "target_function": "withdraw"},
            attempt_started_at="2026-12-17T06:00:00+00:00",
            outcome_kind="no_real_poc",
            what_tried=["fetched source: 1 file", "analysis ungrounded"],
            trial_results=[],
            trial_results_reason="no trials ran: NO REAL POC"))
        payload = comms.saved[0]["submission_payload"]
        for key in ("specialist", "agent_name", "attempt_started_at",
                    "denied_at", "program_url", "repo_url",
                    "target_address", "target_address_provenance",
                    "trial_results", "poc_hash", "hash_status",
                    "estimated_payout", "estimated_payout_reason",
                    "program_max_payout_usd", "what_tried"):
            self.assertIn(key, payload)
        # No trials ran: sandbox hashes do not exist — omitted from
        # the payload (not null/MISSING), reason in hash_status.
        self.assertNotIn("sandbox_build_hash", payload)
        self.assertNotIn("sandbox_destruction_hash", payload)
        self.assertIn("not_applicable",
                      payload["hash_status"]["sandbox_build_hash"])
        self.assertIsNone(payload["estimated_payout"])
        self.assertIsNone(comms.saved[0]["estimated_payout"])
        self.assertEqual(payload["agent_name"], "B2 Minter")
        self.assertEqual(payload["date"], "2026-12-17T06:00:00+00:00")
        self.assertNotIn("content", json.dumps(payload["target"]))
        formatted = comms.saved[0]["formatted_submission"]
        for text in ("Agent/specialist:** B2 Minter", "Attempt:** 2/5",
                     "Repo:** https://github.com/acme/contracts",
                     "first in-scope asset",
                     "Program maximum payout:** $100,000.00",
                     "Estimated payout (finding-level):** None",
                     "What was tried"):
            self.assertIn(text, formatted)
        self.assertEqual(outcome["agent_name"], "B2 Minter")

    def test_comms_payout_none_and_prior_attempts(self):
        # Fix25: no Agent 99 — Closer (11) submits to Neon.
        comms = comms_mod.AgentComms(11, "B2 Closer")
        captured = {}

        async def fake_execute(query, *args):
            captured["query"] = query
            captured["args"] = args

        comms._pg_execute = fake_execute
        run(comms.save_to_handoff({
            "review_id": "REV-x", "bounty_id": "immunefi:acme",
            "status": "FLEET2_UNSURE", "record_type": "REAL_RUN",
            "poc_code": "# NO REAL POC\n", "estimated_payout": None,
            "submission_payload": {}}))
        # payout_val is the 10th bound arg (see INSERT column order)
        self.assertIsNone(captured["args"][9])

        async def fake_fetch(query, *args):
            captured["fetch_query"] = query
            return [{"attempt_count": 1, "status": "FLEET2_UNSURE",
                     "poc_code": SIM_POC,
                     "payload": json.dumps({
                         "outcome_reason": "unsure",
                         "specialist": {"target_function": "withdraw"},
                         "does_not_count_toward_attempt_cap": False,
                         "outcome_kind": "no_real_poc"}),
                     "created_at": None}]

        comms._pg_fetch = fake_fetch
        prior = run(comms.get_prior_attempts("immunefi:acme"))
        self.assertEqual(prior[0]["poc_hash"],
                         hashlib.sha256(SIM_POC.encode()).hexdigest())
        self.assertEqual(prior[0]["target_function"], "withdraw")


class RunnerFlow(unittest.TestCase):
    def _bounty(self):
        return {"bounty_id": "immunefi:acme", "bounty_title": "Acme",
                "bounty_platform": "immunefi",
                "platform_url": "https://immunefi.com/bug-bounty/acme/",
                "repo_url": "https://github.com/acme/contracts",
                "program_max_payout_usd": 100000,
                "vulnerability_type": "smart_contract_audit"}

    def test_na_no_source_short_circuits_no_try_burned(self):
        comms = FakeComms()
        target = {"resolvable": True, "repo_url": "",
                  "github_org_url": "https://github.com/AcmeOrg",
                  "repo_resolution": "org_unmatched",
                  "source_files": [], "source_fetch_status": "no_repo",
                  "source_fetch_reason": "no repo resolved (org_unmatched)",
                  "contract_address": ADDR, "contract_addresses": [ADDR],
                  "in_scope_addresses": [ADDR], "chain": "ethereum",
                  "chain_id": 1, "chain_status": "resolved",
                  "asset_class": "smart_contract", "notes": [],
                  "asset_names": ["Acme Dollar"], "scope": []}

        async def boom(*a, **k):
            raise AssertionError("analysis must not run with no source")

        with patch.object(runner, "resolve_target", return_value=target), \
             patch("core.source_analysis.analyze_source", boom), \
             patch.object(runner, "validate_evm_math",
                          side_effect=AssertionError("math gate on NA")):
            outcome = run(runner.process_single_bounty(
                comms, self._bounty(), 1, attempt_count=1, prior_attempts=[]))
        self.assertTrue(outcome["does_not_count_toward_attempt_cap"])
        self.assertEqual(outcome["outcome_kind"], "not_applicable_no_source")
        self.assertEqual(outcome["trial_results"], [])
        self.assertIn("NO REAL POC", outcome["poc_code"])
        payload = comms.saved[0]["submission_payload"]
        self.assertTrue(payload["does_not_count_toward_attempt_cap"])
        self.assertTrue(payload["what_tried"])

    def test_na_repeat_same_state_not_restaged(self):
        comms = FakeComms()
        target = {"resolvable": True, "repo_url": "", "source_files": [],
                  "source_fetch_status": "no_repo",
                  "source_fetch_reason": "no repo resolved",
                  "contract_address": ADDR, "chain": "ethereum",
                  "asset_class": "smart_contract", "notes": []}
        prior = [{"attempt_count": 1,
                  "does_not_count_toward_attempt_cap": True,
                  "outcome_kind": "not_applicable_no_source",
                  "repo_url": "", "source_fetch_status": "no_repo"}]
        with patch.object(runner, "resolve_target", return_value=target):
            outcome = run(runner.process_single_bounty(
                comms, self._bounty(), 1, attempt_count=1,
                prior_attempts=prior))
        self.assertFalse(outcome["staged"])
        self.assertEqual(comms.saved, [])

    def test_ungrounded_no_real_poc_counts_as_try(self):
        comms = FakeComms()
        target = {"resolvable": True,
                  "repo_url": "https://github.com/acme/contracts",
                  "source_files": SOURCE, "source_fetch_status": "fetched",
                  "contract_address": ADDR, "in_scope_addresses": [ADDR],
                  "chain": "ethereum", "chain_id": 1,
                  "chain_status": "resolved",
                  "asset_class": "smart_contract", "notes": [],
                  "function_inventory": []}

        async def fake_analysis(*a, **k):
            return {"grounded": False, "confidence": 0.0,
                    "validation_notes": ["confidence too low"],
                    "llm_provider": "nvidia", "llm_model": "glm",
                    "excerpt_files": ["contracts/Vault.sol"]}

        with patch.object(runner, "resolve_target", return_value=target), \
             patch("core.source_analysis.analyze_source", fake_analysis):
            outcome = run(runner.process_single_bounty(
                comms, self._bounty(), 1, attempt_count=1, prior_attempts=[]))
        self.assertEqual(outcome["outcome_kind"], "no_real_poc")
        self.assertFalse(outcome["does_not_count_toward_attempt_cap"])
        self.assertIn("NO REAL POC", outcome["poc_code"])
        self.assertIn("What was tried",
                      comms.saved[0]["formatted_submission"])

    def test_repeat_identical_poc_no_stage_no_burn(self):
        comms = FakeComms()
        target = {"resolvable": True,
                  "repo_url": "https://github.com/acme/contracts",
                  "source_files": SOURCE, "source_fetch_status": "fetched",
                  "contract_address": ADDR, "in_scope_addresses": [ADDR],
                  "chain": "ethereum", "chain_id": 1,
                  "chain_status": "resolved",
                  "asset_class": "smart_contract", "notes": [],
                  "function_inventory": []}

        async def fake_analysis(*a, **k):
            return {"grounded": True, "confidence": 0.9,
                    "target_file": "contracts/Vault.sol",
                    "target_function": "withdraw", "line_start": 2,
                    "line_end": 4, "vulnerability_class": "logic_error",
                    "hypothesis": "h", "impact": "i",
                    "simulation_poc": SIM_POC, "target_address": ADDR,
                    "validation_notes": []}

        prior = [{"attempt_count": 2, "outcome": "denied",
                  "reason": "boss denied",
                  "poc_hash": hashlib.sha256(SIM_POC.encode()).hexdigest()}]
        with patch.object(runner, "resolve_target", return_value=target), \
             patch("core.source_analysis.analyze_source", fake_analysis):
            outcome = run(runner.process_single_bounty(
                comms, self._bounty(), 3, attempt_count=3,
                prior_attempts=prior))
        self.assertEqual(outcome["repeat_of_try"], 2)
        self.assertTrue(outcome["does_not_count_toward_attempt_cap"])
        self.assertFalse(outcome["staged"])
        self.assertEqual(comms.saved, [])

    def test_attempt_with_retries_seeds_ledger_and_restores_count(self):
        prior = [{"attempt_count": 2, "outcome": "denied", "reason": "x",
                  "poc_hash": "ab" * 32}]
        comms = FakeComms(prior=prior, count=2)
        seen = {}

        async def fake_process(comms_, bounty, n, attempt_count=1,
                               prior_attempts=None):
            seen["prior"] = prior_attempts
            seen["n"] = n
            return {"outcome": "denied", "reason": "NA",
                    "outcome_kind": "not_applicable_no_source",
                    "does_not_count_toward_attempt_cap": True,
                    "attempt_count": n, "poc_code": "# NO REAL POC\n"}

        attempts = {}
        result = run(runner._attempt_with_retries(
            comms, self._bounty(), attempts, fake_process))
        self.assertEqual(seen["n"], 3)
        self.assertEqual(seen["prior"][0]["poc_hash"], "ab" * 32)
        self.assertEqual(attempts["immunefi:acme"], 2)  # restored, no burn
        self.assertFalse(result["attempt_ran"])


if __name__ == "__main__":
    unittest.main()
