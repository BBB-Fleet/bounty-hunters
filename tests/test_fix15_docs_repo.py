"""Grafana gate (Dec 17 2026): policy/docs-only repos.

grafana/bugbounty (4 markdown files) was assigned to the Minter
and staged a wasted denied report: no_supported_source, 0 trials,
hashes MISSING. Now: repo tree is verified for supported source
BEFORE specialist assignment/attempt; docs-only repos resolve to
a real code repo named in program scope or stay not picked
(no denied report, no attempt slot); no-trial rows omit sandbox
hashes honestly with hash_status instead of null/MISSING.
"""
import asyncio
import hashlib
import os
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _stub_missing():
    for name in ("aiohttp", "asyncpg", "dotenv", "fpdf"):
        try:
            __import__(name)
        except ImportError:
            sys.modules[name] = types.ModuleType(name)
    aiohttp = sys.modules["aiohttp"]
    if not hasattr(aiohttp, "ClientTimeout"):
        aiohttp.ClientTimeout = lambda total=None: None
        aiohttp.ClientSession = object
    dotenv = sys.modules["dotenv"]
    if not hasattr(dotenv, "load_dotenv"):
        dotenv.load_dotenv = lambda *a, **k: None
    fpdf = sys.modules["fpdf"]
    if not hasattr(fpdf, "FPDF"):
        fpdf.FPDF = object
        enums = types.ModuleType("fpdf.enums")
        enums.XPos = enums.YPos = object
        sys.modules["fpdf.enums"] = enums


_stub_missing()

from agents import b2_1_scanner as scanner          # noqa: E402
from core import target_intake as ti                # noqa: E402
from core.report_text import hash_lines, hash_status  # noqa: E402
import run_bounty_16_cycles as runner               # noqa: E402

GRAFANA_MD_TREE = [
    {"type": "blob", "path": "README.md", "size": 1200},
    {"type": "blob", "path": "SECURITY.md", "size": 800},
    {"type": "blob", "path": "scope.md", "size": 600},
    {"type": "blob", "path": "rewards.md", "size": 400},
]
CODE_TREE = [
    {"type": "blob", "path": "README.md", "size": 100},
    {"type": "blob", "path": "pkg/api/api.go", "size": 5000},
    {"type": "blob", "path": "public/app/index.ts", "size": 3000},
]


def fake_github(trees):
    """fetch_json stub: trees maps owner/repo -> tree entries."""
    def fetch(url):
        for slug, entries in trees.items():
            if f"/repos/{slug}/git/trees/" in url:
                return {"tree": entries, "truncated": False}
            if url.endswith(f"/repos/{slug}"):
                return {"full_name": slug, "default_branch": "main"}
        return None
    return fetch


def grafana_bounty(scope=None):
    raw = scanner._raw(
        program_name="Grafana",
        platform_url="https://grafana.com/security/bug-bounty/",
        reward=0, vulnerability_type="smart_contract_audit",
        repo_url="https://github.com/grafana/bugbounty",
        tier_name="Tier 1", bounty_id="disclose:grafana",
        has_scope=bool(scope), scope=scope or [])
    return scanner.normalize_bounty(raw, "disclose", raw["platform_url"])


class TreeClassification(unittest.TestCase):
    def test_grafana_md_only_is_docs_only(self):
        c = ti.classify_repo_tree(GRAFANA_MD_TREE)
        self.assertFalse(c["has_supported_source"])
        self.assertTrue(c["docs_only"])
        self.assertEqual(c["tree_file_count"], 4)
        self.assertEqual(c["extensions"], {".md": 4})

    def test_code_tree_has_supported_source(self):
        c = ti.classify_repo_tree(CODE_TREE)
        self.assertTrue(c["has_supported_source"])
        self.assertEqual(c["supported_file_count"], 2)

    def test_github_automation_script_is_not_program_source(self):
        c = ti.classify_repo_tree([
            {"type": "blob", "path": ".github/scripts/check.py",
             "size": 500},
            {"type": "blob", "path": "docs/example.py", "size": 500},
            {"type": "blob", "path": "README.md", "size": 100},
        ])
        self.assertFalse(c["has_supported_source"])
        self.assertTrue(c["docs_only"])

    def test_verify_repo_source_docs_only(self):
        v = ti.verify_repo_source(
            "https://github.com/grafana/bugbounty",
            fetch_json=fake_github({"grafana/bugbounty": GRAFANA_MD_TREE}))
        self.assertEqual(v["status"], "no_supported_source")
        self.assertTrue(v["docs_only"])
        self.assertTrue(v["policy_docs_repo"])
        self.assertIn("policy/docs-only", v["reason"])
        self.assertIn(".md×4", v["reason"])

    def test_verify_repo_source_code_repo(self):
        v = ti.verify_repo_source(
            "https://github.com/grafana/grafana",
            fetch_json=fake_github({"grafana/grafana": CODE_TREE}))
        self.assertEqual(v["status"], "verified_source")
        self.assertEqual(v["supported_file_count"], 2)

    def test_verify_truncated_tree_is_inconclusive(self):
        def fetch(url):
            if "/git/trees/" in url:
                return {"tree": GRAFANA_MD_TREE, "truncated": True}
            return {"full_name": "acme/big", "default_branch": "main"}
        v = ti.verify_repo_source("https://github.com/acme/big",
                                  fetch_json=fetch)
        self.assertEqual(v["status"], "fetch_failed")
        self.assertIn("truncated", v["reason"])

    def test_verify_unreadable_repo_is_fetch_failed(self):
        v = ti.verify_repo_source("https://github.com/acme/gone",
                                  fetch_json=lambda url: None)
        self.assertEqual(v["status"], "fetch_failed")

    def test_scope_candidates_exclude_policy_and_current(self):
        urls = ti.scope_repo_candidates(
            ["in scope: https://github.com/grafana/grafana and "
             "https://github.com/grafana/bugbounty and "
             "https://github.com/grafana/security"],
            exclude=["https://github.com/grafana/bugbounty"])
        self.assertEqual(urls, ["https://github.com/grafana/grafana"])


class ScannerGate(unittest.TestCase):
    def test_normalize_assigns_nobody_before_verification(self):
        b = grafana_bounty()
        self.assertFalse(b["attemptable"])
        self.assertFalse(b["picked"])
        self.assertIsNone(b["assigned_agent_id"])
        self.assertIsNone(b["assigned_specialist"])
        self.assertIn("not yet tree-verified", b["attemptable_reason"])

    def test_docs_only_verdict_discovery_unassigned(self):
        b = grafana_bounty()
        scanner.apply_source_verification(b, ti.verify_repo_source(
            b["repo_url"],
            fetch_json=fake_github(
                {"grafana/bugbounty": GRAFANA_MD_TREE})))
        self.assertFalse(b["attemptable"])
        self.assertFalse(b["picked"])
        self.assertIsNone(b["assigned_agent_id"])
        self.assertIn("not picked", b["attemptable_reason"])
        self.assertIn("policy/docs-only", b["attemptable_reason"])
        self.assertFalse(scanner.is_attemptable(b))

    def test_verify_pass_grafana_no_scope_stays_discovery(self):
        b = grafana_bounty()
        fetch = fake_github({"grafana/bugbounty": GRAFANA_MD_TREE})
        asyncio.run(scanner._verify_attemptable_repos(
            [b], verify_fn=lambda url: ti.verify_repo_source(
                url, fetch_json=fetch)))
        self.assertFalse(b["attemptable"])
        self.assertIsNone(b["assigned_agent_id"])
        self.assertEqual(b["rejected_repos"][0]["repo_url"],
                         "https://github.com/grafana/bugbounty")

    def test_verify_pass_resolves_scope_code_repo(self):
        b = grafana_bounty(
            scope=["in scope: https://github.com/grafana/grafana"])
        fetch = fake_github({"grafana/bugbounty": GRAFANA_MD_TREE,
                             "grafana/grafana": CODE_TREE})
        asyncio.run(scanner._verify_attemptable_repos(
            [b], verify_fn=lambda url: ti.verify_repo_source(
                url, fetch_json=fetch)))
        self.assertEqual(b["repo_url"],
                         "https://github.com/grafana/grafana")
        self.assertEqual(b["repo_source"],
                         "program_scope_after_docs_only")
        self.assertTrue(b["repo_source_verified"])
        # Fix20: scope repo resolved + verified, but Go/TS source with
        # no contract scope = no specialist can do it. The old
        # platform-stamped smart_contract_audit made it attemptable
        # and assigned the Minter to a web app.
        self.assertFalse(b["attemptable"])
        self.assertIsNone(b["assigned_agent_id"])
        self.assertEqual(b["rejected_repos"][0]["status"],
                         "no_supported_source")

    def test_verify_pass_good_repo_assigned(self):
        raw = scanner._raw(
            program_name="Acme",
            platform_url="https://immunefi.com/bug-bounty/acme/",
            reward=1000, vulnerability_type="smart_contract_audit",
            repo_url="https://github.com/acme/contracts",
            tier_name="Tier 4", bounty_id="immunefi:acme",
            has_scope=True, scope=["smart_contract: Token"])
        b = scanner.normalize_bounty(raw, "immunefi", raw["platform_url"])
        fetch = fake_github({"acme/contracts": [
            {"type": "blob", "path": "contracts/Vault.sol",
             "size": 900}]})
        asyncio.run(scanner._verify_attemptable_repos(
            [b], verify_fn=lambda url: ti.verify_repo_source(
                url, fetch_json=fetch)))
        self.assertTrue(b["attemptable"])
        self.assertEqual(b["assigned_agent_id"], 7)  # Minter, verified


class IntakeGate(unittest.TestCase):
    def _bounty(self, scope):
        return {"platform": "disclose", "bounty_id": "disclose:grafana",
                "bounty_title": "Grafana Bug Bounty Program",
                "platform_url": "https://grafana.com/security/",
                "repo_url": "https://github.com/grafana/bugbounty",
                "scope": scope, "asset_names": []}

    def test_docs_only_no_scope_is_not_picked(self):
        def fake_fetch(repo_url, notes, *args, **kwargs):
            notes.append("docs only")
            return [], "abc123", {
                "status": "no_supported_source",
                "reason": "repo grafana/bugbounty is policy/docs-only: "
                          "tree has 4 file(s) (.md×4) and no supported "
                          "source files",
                "extensions": {".md": 4}}
        with mock.patch.object(ti, "_fetch_repo_source_files",
                               side_effect=fake_fetch):
            target = ti.resolve_target(self._bounty([]))
        self.assertTrue(target["not_picked"])
        self.assertIn("not picked", target["not_picked_reason"])
        self.assertFalse(target["resolvable"])
        self.assertFalse(target["source_verified"])
        self.assertEqual(target["availability"], "UNAVAILABLE")
        self.assertEqual(target["rejected_repos"][0]["repo_url"],
                         "https://github.com/grafana/bugbounty")

    def test_docs_only_resolves_scope_code_repo(self):
        def fake_fetch(repo_url, notes, *args, **kwargs):
            if repo_url.endswith("/bugbounty"):
                return [], "abc123", {
                    "status": "no_supported_source",
                    "reason": "policy/docs-only", "extensions": {".md": 4}}
            return ([{"path": "pkg/api/api.go",
                      "content": "package api\n"}], "def456",
                    {"status": "fetched", "reason": "",
                     "extensions": {".go": 1}})
        with mock.patch.object(ti, "_fetch_repo_source_files",
                               side_effect=fake_fetch):
            target = ti.resolve_target(self._bounty(
                ["in scope: https://github.com/grafana/grafana"]))
        self.assertFalse(target["not_picked"])
        self.assertTrue(target["source_verified"])
        self.assertEqual(target["repo_url"],
                         "https://github.com/grafana/grafana")
        self.assertEqual(target["repo_source"],
                         "program_scope_after_docs_only")
        self.assertEqual(len(target["source_files"]), 1)


class FakeComms:
    def __init__(self):
        self.saved = []

    async def save_to_handoff(self, submission):
        self.saved.append(submission)


class RunnerGate(unittest.TestCase):
    def test_docs_only_skip_no_report_no_slot_no_specialist(self):
        comms = FakeComms()
        bounty = {"bounty_id": "disclose:grafana",
                  "bounty_title": "Grafana Bug Bounty Program",
                  "bounty_platform": "disclose",
                  "platform_url": "https://grafana.com/security/",
                  "repo_url": "https://github.com/grafana/bugbounty",
                  "vulnerability_type": "smart_contract_audit",
                  "assigned_agent_id": 7,
                  "assigned_specialist": "minter"}
        target = {"repo_url": bounty["repo_url"], "source_files": [],
                  "source_fetch_status": "no_supported_source",
                  "source_fetch_reason": "repo grafana/bugbounty is "
                                         "policy/docs-only",
                  "not_picked": True,
                  "not_picked_reason": "not picked: repo "
                                      "grafana/bugbounty is "
                                      "policy/docs-only; no specialist "
                                      "assigned, no attempt slot consumed",
                  "rejected_repos": [{
                      "repo_url": bounty["repo_url"],
                      "status": "no_supported_source",
                      "reason": "policy/docs-only"}],
                  "asset_class": "unknown", "notes": [],
                  "asset_names": [], "scope": []}
        analyze = mock.AsyncMock(side_effect=AssertionError(
            "analysis must not run for docs-only repo"))
        with mock.patch.object(runner, "resolve_target",
                               return_value=target), \
                mock.patch("core.source_analysis.analyze_source", analyze):
            out = asyncio.run(runner.process_single_bounty(
                comms, bounty, 1, attempt_count=1, prior_attempts=[]))
        analyze.assert_not_called()
        self.assertEqual(comms.saved, [])  # NO denied report staged
        self.assertEqual(out["outcome"], "not_picked")
        self.assertEqual(out["outcome_kind"],
                         "not_picked_no_supported_source")
        self.assertTrue(out["does_not_count_toward_attempt_cap"])
        self.assertFalse(out["staged"])
        self.assertIsNone(out["agent_id"])
        self.assertEqual(out["agent_name"], "not run")
        self.assertIsNone(bounty["assigned_agent_id"])
        self.assertIsNone(bounty["assigned_specialist"])
        self.assertEqual(out["trial_results"], [])
        self.assertIn("not_applicable",
                      out["hash_status"]["sandbox_build_hash"])

    def test_na_no_source_records_no_specialist(self):
        comms = FakeComms()
        bounty = {"bounty_id": "immunefi:acme", "bounty_title": "Acme",
                  "bounty_platform": "immunefi",
                  "platform_url": "https://immunefi.com/bug-bounty/acme/",
                  "repo_url": "https://github.com/acme/contracts",
                  "vulnerability_type": "smart_contract_audit",
                  "assigned_agent_id": 7,
                  "assigned_specialist": "minter"}
        target = {"repo_url": bounty["repo_url"], "source_files": [],
                  "source_fetch_status": "fetch_failed",
                  "source_fetch_reason": "GitHub API could not read repo",
                  "asset_class": "smart_contract", "notes": [],
                  "asset_names": [], "scope": []}
        with mock.patch.object(runner, "resolve_target",
                               return_value=target):
            out = asyncio.run(runner.process_single_bounty(
                comms, bounty, 1, attempt_count=1, prior_attempts=[]))
        self.assertEqual(out["outcome_kind"],
                         "not_applicable_no_source")
        self.assertEqual(out["agent_name"], "not run")
        payload = comms.saved[0]["submission_payload"]
        self.assertIsNone(payload["agent_id"])
        self.assertNotIn("Minter",
                         comms.saved[0]["formatted_submission"])


class HashHonesty(unittest.TestCase):
    def _stage(self, **kw):
        comms = FakeComms()
        bounty = {"bounty_id": "immunefi:acme", "bounty_title": "Acme",
                  "bounty_platform": "immunefi",
                  "platform_url": "https://immunefi.com/bug-bounty/acme/",
                  "repo_url": "https://github.com/acme/contracts",
                  "vulnerability_type": "smart_contract_audit"}
        target = {"repo_url": bounty["repo_url"],
                  "source_fetch_status": "fetched",
                  "asset_class": "smart_contract",
                  "source_files": [{"path": "contracts/Vault.sol",
                                    "content": "contract Vault {}"}]}
        out = asyncio.run(runner._stage_outcome(
            comms, bounty, target, "NO REAL POC: ungrounded",
            poc_code="# NO REAL POC artifact\n", attempt_count=1, **kw))
        return comms, out

    def test_no_trial_payload_omits_sandbox_hashes(self):
        comms, _out = self._stage(
            trial_results=[],
            trial_results_reason="no trials ran: NO REAL POC")
        payload = comms.saved[0]["submission_payload"]
        self.assertNotIn("sandbox_build_hash", payload)
        self.assertNotIn("sandbox_destruction_hash", payload)
        self.assertEqual(
            payload["poc_hash"],
            hashlib.sha256(b"# NO REAL POC artifact\n").hexdigest())
        self.assertIn("not_applicable",
                      payload["hash_status"]["verified_hash"])
        formatted = comms.saved[0]["formatted_submission"]
        self.assertIn("## Hashes", formatted)
        self.assertIn(payload["poc_hash"], formatted)
        self.assertIn("no sandbox hash exists", formatted)
        self.assertNotIn("MISSING", formatted)

    def test_real_sandbox_hashes_emitted(self):
        build, destroy = "ab" * 32, "cd" * 32
        comms, _out = self._stage(
            trial_results=[{"trial": 1, "exit_code": 1,
                            "passed": False}],
            sandbox_build_hash=build,
            sandbox_destruction_hash=destroy)
        payload = comms.saved[0]["submission_payload"]
        self.assertEqual(payload["sandbox_build_hash"], build)
        self.assertEqual(payload["sandbox_destruction_hash"], destroy)
        self.assertIn("present",
                      payload["hash_status"]["sandbox_build_hash"])
        formatted = comms.saved[0]["formatted_submission"]
        self.assertIn(build, formatted)
        self.assertIn(destroy, formatted)

    def test_hash_lines_never_missing(self):
        lines = "\n".join(hash_lines("ef" * 32, None, None, 0))
        self.assertNotIn("MISSING", lines)
        self.assertIn("not_applicable", lines)
        status = hash_status(None, None, None, trials_run=3)
        self.assertIn("absent", status["sandbox_build_hash"])


if __name__ == "__main__":
    unittest.main()
