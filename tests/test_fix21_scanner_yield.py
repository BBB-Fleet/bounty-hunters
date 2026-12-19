"""Fix21 (Blade Dec 19 log): scanner yield blockers.

- org matching adopted website repos (origin-website score 150)
- verify cap 64 left 42 candidates unverified, no backfill
- non-Immunefi attemptable zero (Bugcrowd 72/0 repo, disclose)
- GitHub API failures swallowed (rate limit == 404 == DNS)
"""
import asyncio
import unittest

from agents import b2_1_scanner as scanner
from core import target_intake as ti


def repo(name, owner="AcmeOrg", language=""):
    return {"name": name, "full_name": f"{owner}/{name}",
            "html_url": f"https://github.com/{owner}/{name}",
            "language": language}


class OrgMatchCodePreference(unittest.TestCase):
    def test_website_asset_never_adopts_website_repo(self):
        repos = [repo("origin-website", "OriginProtocol", "TypeScript"),
                 repo("origin-dollar", "OriginProtocol", "Solidity")]
        url, _ = ti.match_org_repo(
            repos, ["Origin Governance", "Origin Website",
                    "Origin Dollar"], "Origin Protocol")
        self.assertEqual(
            url, "https://github.com/OriginProtocol/origin-dollar")

    def test_only_website_match_adopts_nothing(self):
        repos = [repo("synthetix-website", "Synthetixio", "JavaScript")]
        url, reason = ti.match_org_repo(
            repos, ["Synthetix", "Governance website",
                    "Exchange website"], "Synthetix")
        self.assertEqual(url, "")
        self.assertIn("website/docs/audit", reason)

    def test_contracts_repo_beats_plain_name_repo(self):
        repos = [repo("acme-dollar", language="JavaScript"),
                 repo("acme-dollar-contracts", language="Solidity")]
        url, _ = ti.match_org_repo(repos, ["Acme Dollar"], "Acme")
        self.assertEqual(
            url, "https://github.com/AcmeOrg/acme-dollar-contracts")

    def test_audit_reports_repo_ineligible(self):
        repos = [repo("usdt0-audit-reports", "Everdawn-Labs")]
        url, reason = ti.match_org_repo(repos, ["USDT0"], "USDT0")
        self.assertEqual(url, "")
        self.assertIn("org_unmatched", reason)

    def test_asset_stacking_capped(self):
        # Brand-token assets must not inflate a repo to 150.
        repos = [repo("origin-dollar", "OriginProtocol", "Solidity")]
        _url, reason = ti.match_org_repo(
            repos, ["Origin Governance", "Origin Dollar",
                    "Origin Token"], "Origin Protocol")
        score = int(reason.rsplit("score ", 1)[1].rstrip(")"))
        self.assertLess(score, 150)


class PickGithubRepo(unittest.TestCase):
    def test_website_and_audit_repos_rejected(self):
        self.assertEqual(scanner._pick_github_repo(
            ["https://github.com/OriginProtocol/origin-website"],
            "Origin Protocol"), "")
        self.assertEqual(scanner._pick_github_repo(
            ["https://github.com/Everdawn-Labs/usdt0-audit-reports"],
            "USDT0"), "")

    def test_policy_repo_still_adoptable(self):
        self.assertEqual(scanner._pick_github_repo(
            ["https://github.com/grafana/bugbounty"], "Grafana"),
            "https://github.com/grafana/bugbounty")

    def test_escaped_json_github_urls_extracted(self):
        html = r'{"repo":"https:\/\/github.com\/acme\/acme-contracts"}'
        self.assertEqual(scanner._extract_github_repos(html),
                         ["https://github.com/acme/acme-contracts"])


def bounty(platform, name, priority=100.0):
    raw = scanner._raw(
        program_name=name, platform_url=f"https://{platform}.example/{name}",
        reward=1000, vulnerability_type="smart_contract_audit",
        repo_url=f"https://github.com/{name}/{name}-contracts",
        tier_name="Tier 4", bounty_id=f"{platform}:{name}",
        has_scope=True, scope=["smart_contract: 0x" + "1" * 40])
    b = scanner.normalize_bounty(raw, platform, raw["platform_url"])
    b["priority_score"] = priority
    return b


def verified(url):
    return {"status": "verified_source", "repo_url": url,
            "reason": "ok", "supported_file_count": 3,
            "supported_files": ["contracts/Vault.sol"],
            "tree_file_count": 10, "extensions": {".sol": 3},
            "docs_only": False, "policy_docs_repo": False}


def docs_only(url):
    return {"status": "no_supported_source", "repo_url": url,
            "reason": "docs only", "supported_file_count": 0,
            "supported_files": [], "tree_file_count": 4,
            "extensions": {".md": 4}, "docs_only": True,
            "policy_docs_repo": False}


class VerifyBackfill(unittest.TestCase):
    def test_backfills_past_docs_only_demotions(self):
        # 40 docs-only first (priority), then 40 real: old flat
        # cap would strand the real ones unverified.
        bounties = ([bounty("immunefi", f"docs{i}", 200 - i)
                     for i in range(40)]
                    + [bounty("immunefi", f"real{i}", 100 - i)
                       for i in range(40)])
        calls = []

        def fake(url):
            calls.append(url)
            return docs_only(url) if "docs" in url else verified(url)

        asyncio.run(scanner._verify_attemptable_repos(
            bounties, verify_fn=fake))
        attemptable = [b for b in bounties if b.get("attemptable")]
        self.assertGreaterEqual(
            len(attemptable), scanner.SOURCE_VERIFY_ATTEMPTABLE_TARGET)

    def test_non_immunefi_verified_first_and_early_stop(self):
        bounties = ([bounty("immunefi", f"imm{i}", 500 - i)
                     for i in range(60)]
                    + [bounty("bugcrowd", f"bc{i}", 10 - i)
                       for i in range(4)])
        calls = []

        def fake(url):
            calls.append(url)
            return verified(url)

        asyncio.run(scanner._verify_attemptable_repos(
            bounties, verify_fn=fake))
        bc = [b for b in bounties if b["platform"] == "bugcrowd"]
        self.assertTrue(all(b.get("attemptable") for b in bc))
        # Early stop: target met without verifying all 64.
        self.assertLess(len(calls), 64)


class GithubFailureReason(unittest.TestCase):
    def test_rate_limit_reason_names_status_and_token(self):
        ti._http_local.status = 403
        reason = ti._github_failure_reason("sparkdotfi", "spark-dev-docs")
        self.assertIn("rate-limited (403", reason)
        self.assertIn("token", reason.lower())

    def test_404_reason(self):
        ti._http_local.status = 404
        self.assertIn("404", ti._github_failure_reason("a", "b"))


if __name__ == "__main__":
    unittest.main()
