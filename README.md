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

### Bounty Pipeline (Fix34, Blade Dec 27 2026)

Accountant is the 7th specialist and gets the dataset (money/math
lane, participates in all decisions, checks/fixes math BEFORE the
specialist run — three-part check). Specialists 2-8 get the
**whole** Scanner dataset; specialists verify, pick, and work it.
Specialist source-fetch consumes Scanner verified-source records
(Sourcify/Routescan/Blockscout), not just GitHub repos.

| Phase | Name | Lead Agent | Description |
|-------|------|-----------|-------------|
| 1 | **The Hunt** | Agent 1 (Scanner) | Checks all bounty sites, builds whole dataset |
| 1b | **Verify sources** | Agent 9 (Broadcaster) | Verifies sources / finds more sources |
| 2 | **Verify + pick** | Agents 2-8 specialists (7) | Receive whole dataset, verify every program, pick own work (repo OR verified source) |
| 3 | **Work dataset** | Agents 3-7 specialists | Find bugs, draft real PoC or honest NO REAL POC (UNSURE) |
| 4 | **Leak security + sandbox** | Agent 8 (Watchdog) | No data leak running PoC, no public-info leak from specialist; scope containment, runs PoC x3 |
| 5 | **Math/work/sealed** | Accountant (2) + Boss (10) + Watchdog (8) | Check math, verify work, make sure sealed |
| 6 | **Format + status** | Agent 9 (Broadcaster) | Formats PASS package; Neon/dashboard only, never external |
| 7 | **Completion + Neon** | Closer (11) + Watchdog (8) | Verify submittable-info completion; all of it to Neon console for Fleet 1 |

---

### The 11 Mercenary Agents

| ID | Codename | Specialty & Architectural Role |
|----|----------|--------------------------------|
| 1 | Scanner | Checks all 12 bounty sites; ranks with Fleet 1 real-world market data |
| 2 | Accountant | 7th specialist: whole dataset, money/math, pre-run math check/fix; sealing trio |
| 3 | Bridge | Whole dataset: verify/pick/work; cross-chain specialist, drafts PoC |
| 4 | Lender | Whole dataset: verify/pick/work; DeFi/lending specialist, drafts PoC |
| 5 | Gas Requester | Whole dataset: verify/pick/work; gas/DoS specialist, drafts PoC |
| 6 | Solana Ghost | Whole dataset: verify/pick/work; Solana/Rust specialist, drafts PoC |
| 7 | Minter | Whole dataset: verify/pick/work; EVM specialist, drafts PoC |
| 8 | Watchdog | Whole dataset for security; no data/public-info leak; sealing trio; completion with Closer |
| 9 | Broadcaster | Verifies sources / finds more sources; Neon/dashboard only |
| 10 | Boss | Checks math/work/sealed with Accountant+Watchdog; consensus verifier |
| 11 | Closer | With Watchdog verifies submittable completion; submits all to Neon for Fleet 1 |

There is no Agent 12 and no Agent 99. Fleet 2 outcomes: PASS / POSSIBLE / UNSURE / MORE_RESEARCH_REQUIRED — never denied. Fleet 1 approves/denies.

### Correction loop / Neon returns (Fix35/Fix36, Blade Dec 27-28 2026)

Fleet 1 verifies only — passed + everything needed for the platform
-> approve to Blade. Fleet 1 returns **only** missing/incomplete
work; a package complete per platform rules/needs (Fleet 2 shows its
per-platform completeness checklist in the payload/report) does not
need to be returned. Failed validation is never a denial: finding
status, evidence validation, and approval are separate fields, and
POSSIBLE / MORE_RESEARCH_REQUIRED / incomplete outcomes render
`RETURNED_FOR_CORRECTION` for any program/platform/chain (UNSURE /
NO REAL POC unchanged).

Dedicated Neon returns columns on `bbb_bounty_master_ledger`
(additive migration in comms init; this is the shared Fleet 1 /
Fleet 2 contract):

| Column | Meaning |
|--------|---------|
| `submitting_agent_id` / `submitting_agent_name` | Bounty hunter who submitted the files to Neon (every row) |
| `return_status` | `NONE` \| `RETURNED_FOR_CORRECTION` \| `FLEET2_CORRECTION_RESUBMITTED` |
| `return_owner_agent` | TEXT `agent_id:name` (e.g. `4:B2 Lender Specialist`; backfilled bare names also parse) — submitting specialist responsible for pulling the return back |
| `return_reason` | Exact missing/incomplete items (Fleet 1 writes) |
| `returned_at` / `resubmitted_at` | TIMESTAMPTZ return / corrected-resubmission timestamps (`returned_at` preserved on resubmit) |

Fleet 1 returns a row by setting `return_status` +
`return_reason` + `returned_at` (legacy `status =
RETURNED_FOR_CORRECTION` rows are still picked up). Fleet 2 pickup
reads all returned rows oldest-first, dedupes by bounty keeping
every review_id/note, caps corrections per run (max 5 or 1/3 of run
slots, whichever smaller, at least 1; remainder stay queued), routes
each return to the submitting specialist first (then domain
specialist, then any), and marks every original row resubmitted in
`return_status` after the corrected row is staged. Nothing is ever
submitted to a platform by the fleet; Blade submits by hand.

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

