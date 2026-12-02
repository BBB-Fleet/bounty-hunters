"""
BBB Fleet 2: Bounty Hunters — Shared Configuration & Master Registry
=====================================================================
Central configuration for all 12 Fleet 2 agents, master bounty sources,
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

4. VALID PoC REFERENCE EXAMPLES (one language per example — never mix
   Solidity and Python syntax in a single snippet):

[FOUNDRY / SOLIDITY]:
  1. State Setup: deploy/attach target contract & attacker contract
  2. Invariant Check: uint256 initialVaultBalance = vault.balance();
  3. Execution: attacker.triggerAttack{value: 1 ether}();
  4. Final Proof: assert(vault.balance() == 0);
     assert(attacker.balance() > initialAttackerBalance);

[PYTHON / WEB3]:
  1. State Setup: attach to target + attacker contracts via w3.eth.contract
  2. Invariant Check: initial_vault_balance = vault.functions.balance().call()
  3. Execution: attacker.functions.triggerAttack().transact({"value": w3.to_wei(1, "ether")})
  4. Final Proof: assert vault.functions.balance().call() == 0
     assert attacker_balance > initial_attacker_balance
"""

# === Environment & Infrastructure Credentials ===
GROQ_API_KEY: Optional[str] = os.environ.get("GROQ_API_KEY")
NEON_CONNECTION_STRING: Optional[str] = os.environ.get("NEON_CONNECTION_STRING")
UPSTASH_REDIS_URL: Optional[str] = os.environ.get("UPSTASH_REDIS_URL")
UPSTASH_REDIS_TOKEN: Optional[str] = os.environ.get("UPSTASH_REDIS_TOKEN")
OLLAMA_BASE_URL: str = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")
OLLAMA_MODEL: str = os.environ.get("OLLAMA_MODEL", "llama3")

# === 12-Agent Fleet Registry ===
AGENTS: Dict[int, str] = {
    1: "Bounty Intel Scraper (Scanner)",
    2: "Bounty ROI Evaluator & Invoice Submitter (Accountant)",
    3: "Cross-Chain Bounty Specialist (Bridge)",
    4: "DeFi Bounty Specialist (Lender)",
    5: "Gas Cost Estimator & SDK Dev (Gas Requester)",
    6: "Solana/Rust Bounty Specialist (Solana Ghost)",
    7: "Smart Contract Bounty Specialist (Minter)",
    8: "Sandbox Security Auditor & Firewall (Watchdog)",
    9: "Platform Submission Formatter (Broadcaster)",
    10: "Bounty Pipeline Orchestrator (Boss)",
    11: "Bounty Platform Scout (Closer)",
    12: "Forensics Evidence Collector (Evidence)",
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
            "api_url": "https://immunefi.com/public-api/bounties.json",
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
            "name": "Sherlock",
            "url": "https://sherlock.xyz",
            "type": "Web3 Security Contests",
            "key": "sherlock",
            "api_url": "https://mainnet-contest.sherlock.xyz/contests",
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
    # no dedicated Web2 specialist exists in the 12-agent roster. Revisit
    # if a web specialist is added; do not silently re-route.
    "web_vulnerability": 7,     # Agent 7: Minter (fallback)
}

# === Fleet 2: Run Schedule ===
# 17 runs x 84 min = 1,428 min, inside a 1,440-minute day. (85 min/run
# drifted to 1,445 min, spilling the 17th run into the next day.)
TOTAL_DAILY_RUNS: int = 17
REAL_BOUNTY_RUNS_PER_DAY: int = TOTAL_DAILY_RUNS
CYCLE_INTERVAL_MINUTES: int = 84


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
    neon_connection_string: Optional[str] = NEON_CONNECTION_STRING
    upstash_redis_url: Optional[str] = UPSTASH_REDIS_URL
    upstash_redis_token: Optional[str] = UPSTASH_REDIS_TOKEN
    ollama_base_url: str = OLLAMA_BASE_URL
    ollama_model: str = OLLAMA_MODEL
    total_daily_runs: int = TOTAL_DAILY_RUNS
    real_bounty_runs_per_day: int = REAL_BOUNTY_RUNS_PER_DAY
    cycle_interval_minutes: int = CYCLE_INTERVAL_MINUTES


FLEET_CONFIG = FleetConfig()
