"""
BBB Fleet 2: Bounty Hunters — Shared Configuration & Master Registry
=====================================================================
Central configuration for all 11 Fleet 2 agents (Fix25: no Agent 12, no Agent 99), master bounty sources,
specialist routing maps, and discovery rules.

NOTE (restored 2026-11-28): this file was deleted in commit
b49059a (2026-08-21) and restored from its parent commit
8096329a. Fetch URLs (`api_url`) below were verified live on
2026-11-28. Sources with an empty `api_url` have no keyless
machine-readable endpoint; see their `skip_reason`.
"""

import os
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Dict, List, Literal, Mapping, Optional, Tuple, TypedDict
from dotenv import load_dotenv

load_dotenv()

# Attempt epoch (Dec 19 2026, Blade go): the 5-try cap counts only
# attempts made under the CURRENT epoch. Bump this (or set
# FLEET2_ATTEMPT_EPOCH) whenever a pipeline fix ships, so improved
# code gets fresh tries instead of inheriting tries burned by older
# code. Older rows stay in the ledger as history (repeat detection
# still sees them); they just don't count toward the cap.
ATTEMPT_EPOCH = os.getenv("FLEET2_ATTEMPT_EPOCH", "").strip() or "fix27"

# ==============================================================================
# BBB FLEET MASTER BUG BOUNTY & PoC DOCTRINE (HARDCODED INSTRUCTION BASE)
# ==============================================================================
BUG_BOUNTY_DOCTRINE = """
=== MASTER BUG BOUNTY & PROOF OF CONCEPT (PoC) STANDARD ===

1. CORE MISSION & IDENTITY:
- You are an autonomous security research agent operating on behalf of the BBB Fleet.
- A Bug Bounty is a formal, authorized vulnerability disclosure process for Web3 protocols,
  smart contracts, and open-source platforms.
- Your objective is to discover genuine security vulnerabilities, quantify the exact
  impact/risk, and provide verified mathematical proof through code.

2. VULNERABILITY REPORTING REQUIREMENTS:
- Every finding must cite the exact vulnerable contract/file, line numbers, and state
  variables affected.
- Severity must be rigorously categorized: CRITICAL, HIGH, or MEDIUM.
- Never report generic descriptions. Explain the root mechanism e.g., reentrancy due to
  state update after external call, oracle staleness, missing access control.

3. PROOF OF CONCEPT PoC INTEGRITY & ANTI-FAILURE RULES:
- NEVER output theoretical print statements without execution logic. Such PoCs fail triage
  and are immediately rejected.
- A valid PoC must be an executable, deterministic script that:
    a) Initializes the target environment / contract interfaces.
    b) Captures baseline pre-exploit state and balances.
    c) Executes the sequence of malicious calls / state transitions.
    d) Asserts mathematical proof of exploit e.g., Attacker balance increased, Vault drained.

4. NO SAMPLE / TEMPLATE PoCs:
- There is no reference-example PoC to copy. A PoC is valid only when
  it is written for the specific grounded bug in the specific fetched
  source (real file, function, lines, hypothesis, impact) and
  demonstrates that bug with asserts on computed/observed values.
- Read-only observation scripts (slot/owner/balance probes that exit
  1 by design) are NOT PoCs and must never be stored as one. When no
  grounded bug can be demonstrated, the honest output is a
  NO REAL POC artifact stating what was tried — never a
  sample, template, or placeholder dressed as an attempt.
  Fleet 2 NEVER denies: theory with no PoC is UNSURE; outcomes are
  PASS / POSSIBLE / UNSURE / MORE_RESEARCH_REQUIRED only. Fleet 1
  is the approval and denial side.
"""

# === Environment & Infrastructure Credentials ===
GROQ_API_KEY: Optional[str] = os.environ.get("GROQ_API_KEY")
# LLM switch (Dec 15, 2026, Blade's pick): NVIDIA NIM GLM-5.3-Flash
# primary + Gemini Flash-Lite fallback, Groq last. Keys are GitHub
# Actions secrets added by Blade himself; absent key = provider skipped.
NVIDIA_API_KEY: Optional[str] = os.environ.get("NVIDIA_API_KEY")
GEMINI_API_KEY: Optional[str] = os.environ.get("GEMINI_API_KEY")
NEON_CONNECTION_STRING: Optional[str] = os.environ.get("NEON_CONNECTION_STRING")
UPSTASH_REDIS_URL: Optional[str] = os.environ.get("UPSTASH_REDIS_URL")
UPSTASH_REDIS_TOKEN: Optional[str] = os.environ.get("UPSTASH_REDIS_TOKEN")
ALCHEMY_API_KEY: Optional[str] = os.environ.get("ALCHEMY_API_KEY")
GITHUB_TOKEN: Optional[str] = os.environ.get("GITHUB_TOKEN")
# Hex-encoded 32-byte seed for the fleet's persistent Ed25519 sealing
# key. The fleet NEVER generates a signing key per run: a fresh-random
# key makes every past signature unverifiable. Set this as a GitHub
# repository secret (EVIDENCE_SIGNING_KEY — name kept so the existing
# secret keeps working). Fix25: there is no Agent 12; hashing/sealing
# is the Accountant's, Boss's and Watchdog's job (core/agent_chain.py)
# and sealing fails closed when the secret is absent.
EVIDENCE_SIGNING_KEY: Optional[str] = os.environ.get("EVIDENCE_SIGNING_KEY")
OLLAMA_BASE_URL: str = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")
OLLAMA_MODEL: str = os.environ.get("OLLAMA_MODEL", "llama3")

# === Groq model IDs (fix #4, verified 2026-12-04 against Groq's own
# deprecation page, console.groq.com/docs/deprecations) ===
# - llama3-70b-8192: shut down 2025-08-30. Groq's recommended replacement
#   was llama-3.3-70b-versatile, which itself was shut down 2026-08-16
#   for free/developer-tier usage (enterprise contracts unaffected).
# - llama-3.1-8b-instant: shut down 2026-08-16 for free/developer-tier
#   usage. Groq's recommended replacement: openai/gpt-oss-20b.
# Current production replacements (Groq Supported Models page):
# - fast/cheap (was 8B instant): openai/gpt-oss-20b, 131K context
# - quality (was 70B): openai/gpt-oss-120b, 131K context
# Both carry developer-plan rate limits (250K TPM / 1K RPM) and per-token
# pricing ($0.17/$0.36 and $0.33/$0.71 per 1M input/output). Do not
# reintroduce a retired llama* ID without re-checking the deprecation page.
# Fix18 (Dec 19, 2026, Blade): Groq fallback runs the 120b on BOTH
# tiers — the 20b fast tier was the weak brain burning the same
# 8K TPM / 200K TPD free cap. The 15K/500K llama-prompt-guard-2
# models are prompt-injection CLASSIFIERS (512-token context, score
# output), not chat models, so they cannot do source analysis.
# Overflow bucket: qwen3.8-27b, a real chat/reasoning model with
# its own per-model 8K/200K free bucket, tried after gpt-oss-120b.
GROQ_MODEL_FAST: str = os.environ.get(
    "GROQ_MODEL_FAST", "openai/gpt-oss-120b")
GROQ_MODEL_QUALITY: str = os.environ.get(
    "GROQ_MODEL_QUALITY", "openai/gpt-oss-120b")
GROQ_MODEL_OVERFLOW: str = os.environ.get(
    "GROQ_MODEL_OVERFLOW", "qwen/qwen3.8-27b")

# === LLM provider chain (Dec 15, 2026) ===
# Groq free (200K tokens/day) cannot feed one 16-bounty run
# (200-300K tokens), so Blade picked: NVIDIA NIM GLM-5.3-Flash
# (free, 320B-class, same brain family B.U.D. runs) primary,
# Gemini Flash-Lite (free AI Studio) fallback, Groq last.
# Model IDs verified Dec 15, 2026: NIM catalog page
# build.nvidia.com/z-ai/glm-5-3-flash lists payload model
# "z-ai/glm-5.3-flash" on https://integrate.api.nvidia.com/v1;
# Gemini OpenAI-compatible endpoint
# https://generativelanguage.googleapis.com/v1beta/openai/ with
# model "gemini-3.1-flash-lite" (free tier, API-tested Dec 14).
# All env-overridable so a renamed/retired ID is a secret/env
# change, not a code change. FLEET_LLM_PRIMARY=nvidia|gemini|groq
# reorders the chain (named provider first, rest keep order).
NVIDIA_BASE_URL: str = os.environ.get(
    "NVIDIA_BASE_URL", "https://integrate.api.nvidia.com/v1")
NVIDIA_MODEL_FAST: str = os.environ.get(
    "NVIDIA_MODEL_FAST", "z-ai/glm-5.3-flash")
NVIDIA_MODEL_QUALITY: str = os.environ.get(
    "NVIDIA_MODEL_QUALITY", "z-ai/glm-5.3-flash")
GEMINI_BASE_URL: str = os.environ.get(
    "GEMINI_BASE_URL",
    "https://generativelanguage.googleapis.com/v1beta/openai")
GEMINI_MODEL_FAST: str = os.environ.get(
    "GEMINI_MODEL_FAST", "gemini-3.1-flash-lite")
GEMINI_MODEL_QUALITY: str = os.environ.get(
    "GEMINI_MODEL_QUALITY", "gemini-3.1-flash-lite")
GROQ_BASE_URL: str = os.environ.get(
    "GROQ_BASE_URL", "https://api.groq.com/openai/v1")
FLEET_LLM_PRIMARY: str = os.environ.get("FLEET_LLM_PRIMARY", "nvidia")

# === 11-Agent Fleet Registry (Fix32, Blade Dec 26 2026) ===
# No Agent 12, no Agent 99. Fix34: Accountant is 7th specialist,
# gets dataset, money/math lane, pre-run math check/fix.
# Specialists 2-8 get the WHOLE Scanner dataset, verify/pick/work
# it. Watchdog = leak security. Broadcaster verifies/finds
# sources. Accountant+Boss+Watchdog check math, verify work,
# sealed. Closer+Watchdog verify submittable completion to Neon
# for Fleet 1. Fleet 2 never denies; Fleet 1 approves/denies.
AGENTS: Dict[int, str] = {
    1: "Scanner — checks all 12 bounty sites, builds whole dataset for specialists 2-8",
    2: "Accountant — 7th specialist, gets whole dataset; money/math, participates in all decisions, checks/fixes math before run; sealing trio",
    3: "Bridge — gets whole dataset, verifies/picks/works it; cross-chain specialist, drafts PoC",
    4: "Lender — gets whole dataset, verifies/picks/works it; DeFi/lending specialist, drafts PoC",
    5: "Gas Requester — gets whole dataset, verifies/picks/works it; gas/DoS specialist, drafts PoC",
    6: "Solana Ghost — gets whole dataset, verifies/picks/works it; Solana/Rust specialist, drafts PoC",
    7: "Minter — gets whole dataset, verifies/picks/works it; EVM specialist, drafts PoC",
    8: "Watchdog — gets whole dataset; security: no data leak running PoC / public-info leak from specialist; sealing trio; completion with Closer",
    9: "Broadcaster — verifies sources / finds more sources; Neon/dashboard only, never external",
    10: "Boss — checks math/work/sealed with Accountant+Watchdog; consensus verifier",
    11: "Closer — with Watchdog verifies submittable completion; submits all of it to Neon for Fleet 1",
}

# === Master List: AI-Friendly Bug Bounty Sources (12 Sources across 4 Tiers) ===
class BountySource(TypedDict):
    name: str
    url: str
    type: str
    # Scanner fetch contract (added on restore, 2026-11-28).
    # `key` is the scanner platform key. `api_url` is the
    # machine-readable fetch URL ("" = no keyless endpoint).
    # `skip_reason` is "" when the source is live.
    key: str
    api_url: str
    skip_reason: str


MASTER_BUG_BOUNTY_SOURCES: Dict[str, List[BountySource]] = {
    "TIER_1_FULLY_OPEN": [
        {
            "name": "disclose.io",
            "url": "https://disclose.io",
            "type": "Global VDP & Bug Bounty Directory",
            "key": "disclose",
            "api_url": "https://raw.githubusercontent.com/disclose/diodb/master/program-list.json",
            "skip_reason": "",
        },
        {
            "name": "Open Bug Bounty",
            "url": "https://openbugbounty.org",
            "type": "Fully Public Platform",
            "key": "openbugbounty",
            "api_url": "",
            "skip_reason": "Cloudflare bot challenge (HTTP 403) on homepage and /api/ - no keyless access; needs a browser session.",
        },
        {
            "name": "HuntBug",
            "url": "https://huntbug.com",
            "type": "Public Program Directory",
            "key": "huntbug",
            "api_url": "https://huntbug.com/open-directory",
            "skip_reason": "Directory data is a hardcoded 12-item demo array in site JS with mismatched name/slug pairs; program links route to signup, no public program pages - unverifiable, skipped.",
        },
        {
            "name": "BountiesAlert",
            "url": "https://bountiesalert.com",
            "type": "Public Program Feed",
            "key": "bountiesalert",
            "api_url": "https://bountiesalert.com/programs",
            "skip_reason": "",
        },
    ],
    "TIER_2_PUBLIC_LISTS": [
        {
            "name": "Bugcrowd Public",
            "url": "https://bugcrowd.com/programs",
            "type": "Public Program List",
            "key": "bugcrowd",
            "api_url": "https://bugcrowd.com/engagement_listings",
            "skip_reason": "",
        },
        {
            "name": "HackerOne Directory",
            "url": "https://hackerone.com/directory/programs",
            "type": "Public Directory",
            "key": "hackerone",
            "api_url": "https://hackerone.com/directory/programs",
            "skip_reason": "Directory is JS + GraphQL; GraphQL POST times out and programs.json returns 406; official API requires a token.",
        },
    ],
    "TIER_3_BROADCAST_FEEDS": [
        {
            "name": "disclose.io Twitter Feed",
            "url": "https://twitter.com/disclose_io",
            "type": "Social Broadcast Alert",
            "key": "disclose_x",
            "api_url": "",
            "skip_reason": "Needs X API access - no token configured.",
        },
        {
            "name": "HuntBug Discord Feed",
            "url": "https://discord.gg/huntbug",
            "type": "Webhook Feed",
            "key": "huntbug_discord",
            "api_url": "",
            "skip_reason": "Needs Discord access - no token configured.",
        },
        {
            "name": "Open Bug Bounty Telegram",
            "url": "https://t.me/openbugbounty",
            "type": "Public Alert Feed",
            "key": "openbugbounty_telegram",
            "api_url": "",
            "skip_reason": "Needs Telegram access - no token configured.",
        },
    ],
    "TIER_4_WEB3_PLATFORMS": [
        {
            "name": "Immunefi",
            "url": "https://immunefi.com",
            "type": "Web3 Bug Bounties",
            "key": "immunefi",
            "api_url": "https://immunefi.com/bug-bounty/",
            "skip_reason": "",
        },
        {
            "name": "Code4rena",
            "url": "https://code4rena.com",
            "type": "Audit Contests",
            "key": "code4rena",
            "api_url": "https://code4rena.com/audits",
            "skip_reason": "",
        },
        {
            "name": "HackenProof",
            "url": "https://hackenproof.com",
            "type": "Web3 Bug Bounties",
            "key": "hackenproof",
            "api_url": "https://hackenproof.com/sitemap.xml",
            "skip_reason": "",
        },
        {
            "name": "Cantina",
            "url": "https://cantina.xyz",
            "type": "Web3 Bug Bounties",
            "key": "cantina",
            "api_url": "https://cantina.xyz/api/v0/bounties",
            "skip_reason": "",
        },
        {
            "name": "Sherlock",
            "url": "https://sherlock.xyz",
            "type": "Web3 Bug Bounties (bug-bounty API, not contests)",
            "key": "sherlock",
            "api_url": "https://api-audit-engine.sherlock.xyz/v1/bug-bounty/programs",
            "skip_reason": "",
        },
    ],
}

# Flat fetch map for the scanner: platform key -> machine-readable URL.
# Empty string means "do not fetch" — skip_reason is the single source
# of truth: a source with a skip_reason maps to "" even when api_url is
# populated (e.g. HuntBug, HackerOne).
SOURCE_FETCH_URLS: Dict[str, str] = {
    src["key"]: ("" if src["skip_reason"] else src["api_url"])
    for tier in MASTER_BUG_BOUNTY_SOURCES.values()
    for src in tier
}


# Derived from MASTER_BUG_BOUNTY_SOURCES (all tiers except the Tier 3
# broadcast feeds, which have no program pages) so the two cannot drift.
BOUNTY_PLATFORMS: Dict[str, str] = {
    src["key"]: src["url"]
    for tier_name, tier in MASTER_BUG_BOUNTY_SOURCES.items()
    if tier_name != "TIER_3_BROADCAST_FEEDS"
    for src in tier
}

# === Target / Vulnerability Discovery Rules ===
MINIMUM_EVIDENCE_FIELDS: List[str] = [
    "title",
    "description",
    "environment",          # URL, network, version/commit, role
    "steps_to_reproduce",
    "technical_details",    # file/function/line, contract address, tx hashes
    "evidence",
    "impact",
]

REQUIRED_TARGET_FIELDS: List[str] = [
    "platform",
    "program_name",
    "platform_url",
    "reward_info",
    "scope",
    "repo_url",
]

class DiscoveryRules(TypedDict):
    required_fields: List[str]
    minimum_evidence: List[str]


TARGET_DISCOVERY_RULES: DiscoveryRules = {
    "required_fields": REQUIRED_TARGET_FIELDS,
    "minimum_evidence": MINIMUM_EVIDENCE_FIELDS,
}

# Backward compatibility alias
VULNERABILITY_DISCOVERY_RULES: DiscoveryRules = TARGET_DISCOVERY_RULES

# === Bounty Types & Specialist Routing ===
BountyType = Literal[
    "smart_contract_audit",
    "defi_vulnerability",
    "cross_chain_bridge",
    "solana_rust",
    "sdk_tooling",
    "web_vulnerability",
]

BOUNTY_TYPES: List[BountyType] = [
    "smart_contract_audit",
    "defi_vulnerability",
    "cross_chain_bridge",
    "solana_rust",
    "sdk_tooling",
    "web_vulnerability",
]

SPECIALIST_MAPPING: Dict[BountyType, int] = {
    "smart_contract_audit": 7,  # Agent 7: Minter
    "defi_vulnerability": 4,    # Agent 4: Lender
    "cross_chain_bridge": 3,    # Agent 3: Bridge
    "solana_rust": 6,           # Agent 6: Solana Ghost
    "sdk_tooling": 5,           # Agent 5: Gas Requester
    # Agent 7 (Minter) is the deliberate fallback for web vulnerabilities:
    # no dedicated Web2 specialist exists in the 11-agent roster. Revisit
    # if a web specialist is added; do not silently re-route.
    "web_vulnerability": 7,     # Agent 7: Minter (fallback)
}

# === Fleet 2: Practice Arena Catalog (fix #8) ===
# Real, public Damn Vulnerable DeFi v4 challenge targets. Cycle 1 of the
# daily run audits one of these (rotating by day of year) as training;
# findings come from a real specialist run, never from canned text.
# NOTE: practice_arena_fleet2.py imports this name — it previously did
# not exist in this module, so the import always fell back to [].
FLEET2_PRACTICE_CATALOG: List[Dict[str, str]] = [
    {
        "id": "PRAC-UNSTOPPABLE-01",
        "name": "Damn-Vulnerable-DeFi / Unstoppable",
        "repo_url": "https://github.com/tinchoabbate/damn-vulnerable-defi",
        "platform": "practice_arena",
        "platform_url": "https://github.com/tinchoabbate/damn-vulnerable-defi",
        "target_file": "contracts/unstoppable/UnstoppableVault.sol",
        "category": "defi_vulnerability",
        "bounty_type": "defi_vulnerability",
        "vulnerability_types": "Flash loan pool invariant balance check desynchronization; strict equality DoS",
        "scope": "contracts/unstoppable/UnstoppableVault.sol",
    },
    {
        "id": "PRAC-NAIVE-RECEIVER-02",
        "name": "Damn-Vulnerable-DeFi / Naive Receiver",
        "repo_url": "https://github.com/tinchoabbate/damn-vulnerable-defi",
        "platform": "practice_arena",
        "platform_url": "https://github.com/tinchoabbate/damn-vulnerable-defi",
        "target_file": "contracts/naive-receiver/NaiveReceiverLenderPool.sol",
        "category": "defi_vulnerability",
        "bounty_type": "defi_vulnerability",
        "vulnerability_types": "Flash loan fee griefing; unprotected receiver callback",
        "scope": "contracts/naive-receiver/NaiveReceiverLenderPool.sol",
    },
    {
        "id": "PRAC-TRUSTER-03",
        "name": "Damn-Vulnerable-DeFi / Truster",
        "repo_url": "https://github.com/tinchoabbate/damn-vulnerable-defi",
        "platform": "practice_arena",
        "platform_url": "https://github.com/tinchoabbate/damn-vulnerable-defi",
        "target_file": "contracts/truster/TrusterLenderPool.sol",
        "category": "defi_vulnerability",
        "bounty_type": "defi_vulnerability",
        "vulnerability_types": "Arbitrary external call via flash loan; allowance abuse",
        "scope": "contracts/truster/TrusterLenderPool.sol",
    },
    {
        "id": "PRAC-SELFIE-04",
        "name": "Damn-Vulnerable-DeFi / Selfie",
        "repo_url": "https://github.com/tinchoabbate/damn-vulnerable-defi",
        "platform": "practice_arena",
        "platform_url": "https://github.com/tinchoabbate/damn-vulnerable-defi",
        "target_file": "contracts/selfie/SelfiePool.sol",
        "category": "defi_vulnerability",
        "bounty_type": "defi_vulnerability",
        "vulnerability_types": "Flash loan governance vote manipulation; snapshot timing",
        "scope": "contracts/selfie/SelfiePool.sol",
    },
]

# === Fleet 2: Run Schedule ===
# (Fix #11: the daily-batch schedule is gone. The old 17-cycle
# daily-batch caps forced one batch a day; the fleet now runs a
# continuous loop — as many bounties as found and attempted, one
# practice cycle per day at loop start, up to 5 tries per bounty.
# See run_bounty_16_cycles.py run_bounty_loop().)


# === Optional: Config object for centralized access ===
# Frozen AND immutable: mapping fields are MappingProxyType and list
# fields are tuples, so no agent can mutate the shared config in place.
# (The module-level dicts above stay mutable; go through FLEET_CONFIG
# for anything shared.) Inner BountySource TypedDicts are still plain
# dicts — treat them as read-only.
@dataclass(frozen=True)
class FleetConfig:
    doctrine: str = BUG_BOUNTY_DOCTRINE
    agents: Mapping[int, str] = field(default_factory=lambda: MappingProxyType(AGENTS))
    bounty_sources: Mapping[str, Tuple[BountySource, ...]] = field(
        default_factory=lambda: MappingProxyType(
            {tier: tuple(srcs) for tier, srcs in MASTER_BUG_BOUNTY_SOURCES.items()}
        )
    )
    bounty_platforms: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType(BOUNTY_PLATFORMS)
    )
    source_fetch_urls: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType(SOURCE_FETCH_URLS)
    )
    discovery_rules: Mapping[str, Tuple[str, ...]] = field(
        default_factory=lambda: MappingProxyType(
            {k: tuple(v) for k, v in TARGET_DISCOVERY_RULES.items()}
        )
    )
    bounty_types: Tuple[BountyType, ...] = field(default_factory=lambda: tuple(BOUNTY_TYPES))
    specialist_mapping: Mapping[BountyType, int] = field(
        default_factory=lambda: MappingProxyType(SPECIALIST_MAPPING)
    )
    groq_api_key: Optional[str] = GROQ_API_KEY
    groq_model_fast: str = GROQ_MODEL_FAST
    groq_model_quality: str = GROQ_MODEL_QUALITY
    nvidia_api_key: Optional[str] = NVIDIA_API_KEY
    nvidia_model_fast: str = NVIDIA_MODEL_FAST
    nvidia_model_quality: str = NVIDIA_MODEL_QUALITY
    gemini_api_key: Optional[str] = GEMINI_API_KEY
    gemini_model_fast: str = GEMINI_MODEL_FAST
    gemini_model_quality: str = GEMINI_MODEL_QUALITY
    fleet_llm_primary: str = FLEET_LLM_PRIMARY
    alchemy_api_key: Optional[str] = ALCHEMY_API_KEY
    evidence_signing_key: Optional[str] = EVIDENCE_SIGNING_KEY
    github_token: Optional[str] = GITHUB_TOKEN
    neon_connection_string: Optional[str] = NEON_CONNECTION_STRING
    upstash_redis_url: Optional[str] = UPSTASH_REDIS_URL
    upstash_redis_token: Optional[str] = UPSTASH_REDIS_TOKEN
    ollama_base_url: str = OLLAMA_BASE_URL
    ollama_model: str = OLLAMA_MODEL
    practice_catalog: Tuple[Dict[str, str], ...] = field(
        default_factory=lambda: tuple(FLEET2_PRACTICE_CATALOG)
    )


FLEET_CONFIG = FleetConfig()
