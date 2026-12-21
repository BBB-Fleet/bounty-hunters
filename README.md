# BBB Fleet 2: The Bounty Hunters (Mercenary Squad)

> **LEGAL NOTICE**: This repository and all code, architectures, agent outputs, and consensus workflows contained herein are the exclusive intellectual property of **Blade Yerby** and are governed under the [Master Creator License Stack v2 (MCLS v2)](./MCLS_v2_LICENSE.md). By accessing this repository you agree to all terms including Section 11 Clickwrap Assent.

---

**Architect**: Blade Yerby  
**Fleet Model**: BBB-Fleet (2) -- 11 Autonomous Mercenary Units (no Agent 12, no Agent 99)  
**Governing License**: [MCLS v2 & Nine Doctrines](./MCLS_v2_LICENSE.md)  
**Mercenary Vault**: `0xc87c3e8CB21e5A630Baf8D38b2060aCBb047afCb` ([Splits.org](https://splits.org))  

---

## Architectural Overview

BBB Fleet 2 operates purely on logic, zero capital, and strict peer consensus. The fleet is a cloud-based autonomous bounty hunting system that discovers, analyzes, and verifies real bounties across open AI-friendly bug bounty platforms — and stages results in Neon for Fleet 1 review. **Fleet 2 never denies and never submits to any bounty platform**: its outcomes are PASS / POSSIBLE / UNSURE / MORE_RESEARCH_REQUIRED, Fleet 1 is the approval/denial side, and platform submission is always Blade's, by hand. Each agent does its own SHA-256 after each move (chained); hashing/sealing is the Accountant's, Boss's and Watchdog's job; the package is verified 3 times by Boss, Accountant and Closer, and the Closer submits the final result to Neon.

### Hourly Run Schedule

Bounded hourly runs, driven by `.github/workflows/deploy-v3.yml`:
- **When**: **hourly**. Each run is one bounded pool pass (`FLEET2_MAX_POOLS=1`) and then exits cleanly; the next hourly run picks up where the ledger left off (5-try cap per bounty, tracked in Neon).
- **Practice Run**: at most one curated Daily Target Arena audit per UTC day (ledger-guarded, so hourly runs never stage it twice in a day), with findings from a real specialist run — never canned text. Practice never blocks the real run.
- **Real Vulnerability Runs**: the scanner runs **once** per run; up to 16 bounties are attempted per run by default (`FLEET2_MAX_BOUNTIES_PER_RUN=16`). On LLM cap exhaustion the run ends immediately and the next hourly run retries.
- **Manual hunts**: `.github/workflows/manual_hunt.yml` (`workflow_dispatch`) runs the same runner for one program URL via `TARGET_BOUNTY_URL`, plus the practice cycle.

---

### Master List of Bug Bounty Sources (12 Sources across 4 Tiers)

| Tier | Category | Approved Sources | AI Friendliness |
|------|----------|------------------|-----------------|
| **Tier 1** | Fully Open & Scrape-Friendly | `disclose.io`, `Open Bug Bounty`, `HuntBug`, `BountiesAlert` | ⭐⭐⭐⭐⭐ |
| **Tier 2** | Public Directories | `Bugcrowd Public`, `HackerOne Directory` | ⭐⭐⭐ |
| **Tier 3** | Broadcast Feeds | `disclose.io Twitter/X`, `HuntBug Discord`, `Open Bug Bounty Telegram` | ⭐⭐⭐⭐ |
| **Tier 4** | Web3 Platforms | `Immunefi`, `Code4rena`, `Sherlock` | ⭐⭐⭐⭐⭐ |

---

### Bounty Pipeline (Fix25)

| Phase | Name | Lead Agent | Description |
|-------|------|-----------|-------------|
| 1 | **The Hunt** | Agent 1 (Scanner) + Agent 9 (Broadcaster) + Agent 11 (Closer) | Scanner checks all 12 bounty sites, ranks with Fleet 1 real-world market data from Neon; Broadcaster enriches, Closer scope-hints |
| 2 | **Handout** | Agent 2 (Accountant) | Verifies math; hands out/assigns bounties to agents 3-8 |
| 3 | **Decide, run, draft** | Agents 3-7 specialists | Decide which bounty to do, vet source, draft a real PoC or honest NO REAL POC (UNSURE) |
| 4 | **Asset security + sandbox** | Agent 8 (Watchdog) | Hardcore asset/fleet-wallet security: no keys/network in sim, scope containment fail-closed (address scope, or repo scope at a pinned commit with in-scope paths — no addresses required), security-validates drafts, runs PoC x3. On EVM source Foundry is the primary gate; a verified Foundry proof makes the Python simulation optional |
| 5 | **Math + consensus** | Agent 2 (Accountant) + Agent 10 (Boss) | Math verified on real trial logs; 3-trial deterministic consensus (PASS/POSSIBLE/UNSURE) |
| 6 | **Format + status** | Agent 9 (Broadcaster) | Formats PASS package; posts Fleet 2 status/findings summaries to Neon/dashboard only, never external platforms |
| 7 | **Verify x3 + Neon** | Boss (10), Accountant (2), Closer (11) | Three distinct chained-hash verifications; Closer submits final result to Neon for Fleet 1 approval/denial |

---

### The 11 Mercenary Agents

| ID | Codename | Specialty & Architectural Role |
|----|----------|--------------------------------|
| 1 | Scanner | Checks all 12 bounty sites; ranks with Fleet 1 real-world market data |
| 2 | Accountant | Verifies math, hands out bounties to agents 3-8, seals hashes, 2nd verification |
| 3 | Bridge | Cross-chain specialist — decides, runs, drafts PoC |
| 4 | Lender | DeFi/lending specialist — decides, runs, drafts PoC |
| 5 | Gas Requester | Gas/DoS specialist — decides, runs, drafts PoC |
| 6 | Solana Ghost | Solana/Rust specialist — decides, runs, drafts PoC |
| 7 | Minter | EVM specialist — decides, runs, drafts PoC |
| 8 | Watchdog | Hardcore asset/fleet-wallet security + sandbox/scope containment; security-validates drafts; seals hashes |
| 9 | Broadcaster | Helps Scanner discover/enrich; posts status/findings summaries to Neon/dashboard only |
| 10 | Boss | Consensus verifier; seals hashes; 1st of 3 verifications |
| 11 | Closer | Helps Scanner verify scope; 3rd verification; submits final result to Neon |

There is no Agent 12 and no Agent 99. Fleet 2 outcomes: PASS / POSSIBLE / UNSURE / MORE_RESEARCH_REQUIRED — never denied. Fleet 1 approves/denies.

---

## Infrastructure

- **Compute**: GitHub Actions / Cloud Runner
- **LLM**: NVIDIA NIM (GLM) primary, Groq overflow (Gemini skipped)
- **Database**: Neon Postgres (`bbb_bounty_master_ledger` handoff table); no external cache — Fleet 2 state/handoff is Neon
- **Payout**: Splits.org Mercenary Vault (`0xc87c3e8CB21e5A630Baf8D38b2060aCBb047afCb`)

---

## Legal Protection

This codebase is protected under the **Master Creator License Stack v2 (MCLS v2)**:

- **Doctrine 5 (Anti-Dilution)**: No third party may claim co-ownership through fork or contribution.
- **Doctrine 6 (Blueprint Intent)**: Architect retains 100% IP and vault revenue ownership.
- **Doctrine 7 (Bioprinter Organism)**: Fleet acts as a living digital organism; underlying LLMs are computational tools, not co-creators.
- **Section 11 (Clickwrap Assent)**: Access to this repository constitutes acceptance of all license terms.

See [MCLS_v2_LICENSE.md](./MCLS_v2_LICENSE.md) for full terms.

---

*Copyright (c) 2026 Blade Yerby. All Rights Reserved.*

