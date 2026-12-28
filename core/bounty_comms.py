import hashlib
import os
import json
import asyncio
import aiohttp
import asyncpg
import ssl
from datetime import datetime, timezone
from core.bounty_shared_config import UPSTASH_REDIS_URL, UPSTASH_REDIS_TOKEN, NEON_CONNECTION_STRING, ATTEMPT_EPOCH

MAX_RETRIES = 3
RETRY_DELAY = 2

# Statuses Fleet 1 writes on its side of the bridge. Fleet 2 upserts must
# NEVER overwrite these (fix #7): a re-stage must not resurrect a row
# Fleet 1 already approved, rejected, or put on hold.
FLEET1_STATUSES = ("FLEET1_APPROVED", "FLEET1_REJECTED", "FLEET1_REVIEW_HOLD")

# Hashes that are placeholders, not proof. Any of these in a hash field
# means "no real verification happened" and must fail closed.
_FAKE_HASHES = {
    "",
    "none",
    "no-hash",
    "unknown",
    "unknown-bounty",
    "sandbox-verified",
    "build-verified",
    "destroy-verified",
    "lifecycle-verified-proof",
    "head",
    # SHA-256 of the empty string — the old broadcaster defaulted the
    # evidence hash to this.
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
}


def _is_real_hash(value) -> bool:
    """True only for a real 64-hex-char SHA-256 digest (fix #5/#6).

    Rejects empty values, known placeholder strings, and anything that
    is not exactly 64 lowercase/uppercase hex characters. Used to gate
    PENDING_FLEET1_REVIEW handoffs: no real hash, no handoff.
    """
    if not isinstance(value, str):
        return False
    v = value.strip().lower()
    if v in _FAKE_HASHES:
        return False
    if len(v) != 64:
        return False
    return all(c in "0123456789abcdef" for c in v)

class AgentComms:
    def __init__(self, agent_id: int, agent_name: str):
        # Fix25 (Blade Dec 20): Fleet 2 is agents 1-11 only. There
        # is no Agent 12 and no Agent 99 pipeline identity — every
        # log/Neon write is attributed to the actual agent doing it
        # (the Closer, 11, submits final results to Neon).
        if agent_id not in range(1, 12):
            raise ValueError(
                f"Fleet 2 has agents 1-11 only; agent {agent_id!r} "
                "does not exist (no Agent 12, no Agent 99)")
        self.agent_id = agent_id
        self.agent_name = agent_name
        self.redis_url = UPSTASH_REDIS_URL
        self.redis_token = UPSTASH_REDIS_TOKEN
        self.neon_conn = NEON_CONNECTION_STRING
        self._pg_conn = None

    def for_agent(self, agent_id: int, agent_name: str):
        """Same Neon connection, attributed to the actual agent
        making the move (Fix25: no Agent 99 pipeline identity)."""
        import copy
        view = copy.copy(self)
        if agent_id not in range(1, 12):
            raise ValueError(
                f"Fleet 2 has agents 1-11 only; agent {agent_id!r} "
                "does not exist (no Agent 12, no Agent 99)")
        view.agent_id = agent_id
        view.agent_name = agent_name
        return view

    async def _get_pg(self):
        """Creates or returns an active Neon Postgres connection with SSL."""
        if self._pg_conn is None or self._pg_conn.is_closed():
            if not self.neon_conn:
                raise ValueError("NEON_CONNECTION_STRING is not configured.")
            
            # Sanitize URL: Strip ?sslmode=require so asyncpg connects cleanly
            clean_conn_str = self.neon_conn.split('?')[0] if '?' in self.neon_conn else self.neon_conn
            
            ssl_ctx = ssl.create_default_context()
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE
            
            self._pg_conn = await asyncpg.connect(clean_conn_str, ssl=ssl_ctx)
        return self._pg_conn

    async def _pg_execute(self, query, *args, retries=MAX_RETRIES):
        for attempt in range(retries):
            try:
                conn = await self._get_pg()
                return await conn.execute(query, *args)
            except Exception as e:
                if attempt == retries - 1:
                    print(f"[{self.agent_name}] ❌ Neon DB Execute Error: {e}")
                    raise e
                await asyncio.sleep(RETRY_DELAY)
                self._pg_conn = None

    async def _pg_fetchrow(self, query, *args, retries=MAX_RETRIES):
        for attempt in range(retries):
            try:
                conn = await self._get_pg()
                return await conn.fetchrow(query, *args)
            except Exception as e:
                if attempt == retries - 1:
                    raise e
                await asyncio.sleep(RETRY_DELAY)
                self._pg_conn = None

    async def _pg_fetch(self, query, *args, retries=MAX_RETRIES):
        for attempt in range(retries):
            try:
                conn = await self._get_pg()
                return await conn.fetch(query, *args)
            except Exception as e:
                if attempt == retries - 1:
                    raise e
                await asyncio.sleep(RETRY_DELAY)
                self._pg_conn = None

    async def init_db(self):
        """Ensures all master ledger tables exist."""
        await self._pg_execute("""
            CREATE TABLE IF NOT EXISTS bbb_commercial_services_log (
                id SERIAL PRIMARY KEY,
                category TEXT NOT NULL,
                item_key TEXT,
                item_name TEXT,
                masked_value TEXT,
                details JSONB,
                created_at TIMESTAMP DEFAULT NOW()
            );
        """)
        await self._pg_execute("""
            CREATE TABLE IF NOT EXISTS bbb_bounty_master_ledger (
                id SERIAL PRIMARY KEY,
                review_id TEXT UNIQUE NOT NULL,
                source_fleet TEXT DEFAULT 'fleet2',
                record_type TEXT DEFAULT 'REAL_RUN',
                bounty_platform TEXT,
                bounty_id TEXT,
                bounty_title TEXT,
                platform_url TEXT,
                repo_url TEXT,
                severity TEXT DEFAULT 'UNKNOWN',
                vulnerability_type TEXT,
                estimated_payout DECIMAL(12,2),
                program_max_payout_usd DECIMAL(12,2),
                consensus_trials INT DEFAULT 0,
                attempt_count INT DEFAULT 0,
                poc_code TEXT,
                trial_results JSONB,
                source_analysis JSONB,
                formatted_submission TEXT,
                pipeline_standards TEXT,
                evidence_chain_hash TEXT,
                sandbox_build_hash TEXT,
                sandbox_destruction_hash TEXT,
                verified_hash TEXT,
                proof_hash TEXT,
                status TEXT DEFAULT 'FLEET2_UNSURE',
                fleet1_review_notes TEXT,
                payload JSONB,
                created_at TIMESTAMP DEFAULT NOW(),
                reviewed_at TIMESTAMP
            );
        """)
        # Fix #10: severity defaults to UNKNOWN, never CRITICAL — a row
        # must not claim a severity no finding established. The
        # program's published maximum lives in its own column so it is
        # never read as the finding's estimated payout. The ALTER is
        # for ledgers created before this column existed.
        await self._pg_execute("""
            ALTER TABLE bbb_bounty_master_ledger
            ADD COLUMN IF NOT EXISTS program_max_payout_usd DECIMAL(12,2);
        """)
        # Fix #11, item 13: per-bounty attempt ledger for the
        # continuous loop (5 tries per bounty, then move on). The
        # ALTER is for ledgers created before this column existed.
        await self._pg_execute("""
            ALTER TABLE bbb_bounty_master_ledger
            ADD COLUMN IF NOT EXISTS attempt_count INT DEFAULT 0;
        """)
        # Fix #12: structured per-trial results + the source analysis
        # (including a failed analysis) are first-class columns, not
        # buried in payload - non-PASS attempts carry them too. ALTERs
        # are for ledgers created before these columns existed.
        await self._pg_execute("""
            ALTER TABLE bbb_bounty_master_ledger
            ADD COLUMN IF NOT EXISTS trial_results JSONB;
        """)
        await self._pg_execute("""
            ALTER TABLE bbb_bounty_master_ledger
            ADD COLUMN IF NOT EXISTS source_analysis JSONB;
        """)
        # No estimate is NULL, never 0.00 (a real $0 estimate and
        # "none established" must not be indistinguishable).
        await self._pg_execute("""
            ALTER TABLE bbb_bounty_master_ledger
            ALTER COLUMN estimated_payout DROP DEFAULT;
        """)
        # Fix36 (Blade Dec 28): dedicated Neon returns columns,
        # shared Fleet 1 / Fleet 2 contract. Additive only.
        await self._ensure_return_columns()
        await self._pg_execute("""
            CREATE TABLE IF NOT EXISTS bbb_daily_summaries (
                id SERIAL PRIMARY KEY,
                summary TEXT,
                created_at TIMESTAMP DEFAULT NOW()
            );
        """)
        await self._pg_execute("""
            CREATE TABLE IF NOT EXISTS bbb_notifications (
                id SERIAL PRIMARY KEY,
                review_id TEXT NOT NULL,
                channel TEXT DEFAULT 'neon',
                message TEXT,
                payload JSONB,
                delivered BOOLEAN DEFAULT FALSE,
                created_at TIMESTAMP DEFAULT NOW()
            );
        """)

    # Fix36 returns columns (additive, IF NOT EXISTS): Fleet 1
    # returns only missing/incomplete rows by setting
    # return_status='RETURNED_FOR_CORRECTION' + return_reason +
    # returned_at; the submitting specialist (return_owner_agent)
    # pulls the return back; Fleet 2 marks
    # return_status='FLEET2_CORRECTION_RESUBMITTED' +
    # resubmitted_at after staging the corrected row.
    _RETURN_COLUMNS = (
        ("submitting_agent_id", "INT"),
        ("submitting_agent_name", "TEXT"),
        ("return_status", "TEXT DEFAULT 'NONE'"),
        # Live Neon contract: return_owner_agent TEXT
        # ('agent_id:name'; backfilled bare names), timestamps
        # TIMESTAMPTZ. IF NOT EXISTS matches, no type conflict.
        ("return_owner_agent", "TEXT"),
        ("return_reason", "TEXT"),
        ("returned_at", "TIMESTAMPTZ"),
        ("resubmitted_at", "TIMESTAMPTZ"),
    )

    async def _ensure_return_columns(self):
        if getattr(self, "_return_columns_ready", False):
            return
        for name, ddl in self._RETURN_COLUMNS:
            await self._pg_execute(
                f"ALTER TABLE bbb_bounty_master_ledger "
                f"ADD COLUMN IF NOT EXISTS {name} {ddl};")
        self._return_columns_ready = True

    def _submitting_agent(self, submission, payload_obj):
        """Submitting specialist/agent for a Neon row: whoever
        authored/submitted the files owns pulling a return back.
        Falls back to this comms agent (Closer) so every row has
        an owner recorded."""
        for src in (submission, payload_obj):
            if not isinstance(src, dict):
                continue
            for key in ("submitting_agent_id", "return_owner_agent_id",
                        "return_owner_agent",
                        "poc_author_agent_id", "author_agent_id",
                        "assigned_agent_id", "agent_id"):
                from core.correction_loop import parse_return_owner
                agent_id = parse_return_owner(src.get(key))
                if agent_id is None:
                    continue
                if 1 <= agent_id <= 11:
                    name = (src.get("submitting_agent_name")
                            or src.get("poc_author")
                            or src.get("agent_name") or "")
                    return agent_id, str(name)
        return self.agent_id, self.agent_name

    async def save_state(self, key, value):
        state_json = json.dumps({key: value})
        await self._pg_execute("""
            INSERT INTO bbb_commercial_services_log (category, item_key, item_name, details, created_at)
            VALUES ($1, $2, $3, $4, NOW())
        """, "AGENT_STATE", f"agent_{self.agent_id}", self.agent_name, state_json)

    async def save_summary(self, summary):
        await self._pg_execute("""
            INSERT INTO bbb_daily_summaries (summary, created_at)
            VALUES ($1, NOW())
        """, summary)

    async def save_pipeline_log(self, phase: str, message: str):
        print(f"[Agent {self.agent_id} ({self.agent_name})] [{phase}] {message}")
        log_meta = {"agent_id": self.agent_id, "agent_name": self.agent_name, "phase": phase, "message": message}
        item_key = f"log_{self.agent_id}_{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S%f')}"
        await self._pg_execute("""
            INSERT INTO bbb_commercial_services_log (
                category, item_key, item_name, details, created_at
            ) VALUES ('PIPELINE_LOG', $1, $2, $3, NOW())
        """, item_key, f"[{phase}] {self.agent_name}", json.dumps(log_meta))

    async def startup(self):
        await self.init_db()

    async def shutdown(self, *args, **kwargs):
        if self._pg_conn and not self._pg_conn.is_closed():
            try:
                await self._pg_conn.close()
            except Exception:
                pass

    async def save_to_handoff(self, submission: dict):
        """Commits verified Fleet 2 bounty findings to the master ledger for Fleet 1.

        Fail-closed (fix #5/#7): a row staged as PENDING_FLEET1_REVIEW
        MUST carry a real verified/proof hash (64-hex SHA-256). Rows
        without one are refused here — the old code staged them anyway
        with a NULL/placeholder hash and the Fleet 1 bridge then had
        nothing to verify against. Fix25: Fleet 2 NEVER denies, so a
        FLEET2_DENIED status is refused outright; non-PASS rows stage
        as FLEET2_POSSIBLE / FLEET2_UNSURE /
        FLEET2_MORE_RESEARCH_REQUIRED and need no verified hash.
        Fleet 1 is the approval/denial side.

        Fix #12: every REAL_RUN attempt row MUST carry a non-empty
        poc_code (the real PoC, or the runner's honest no-PoC
        artifact) - an empty-PoC attempt row is refused here,
        fail-closed. Practice AUDIT_RUN rows are exempt so the daily
        practice cycle is never blocked by this gate.
        trial_results / source_analysis are stored in their own JSONB
        columns, read from the submission keys or its payload.
        """
        rev_id = submission.get('review_id') or f"REV-B2-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"
        if rev_id.startswith("SUB-"):
            rev_id = rev_id.replace("SUB-", "REV-")

        _payload_obj = submission.get('submission_payload', submission)
        if isinstance(_payload_obj, dict) and not _payload_obj.get('attempt_epoch'):
            # Tag every row with the attempt epoch so the 5-try cap
            # counts only tries made by the current pipeline version.
            _payload_obj = {**_payload_obj, 'attempt_epoch': ATTEMPT_EPOCH}
        payload_meta = json.dumps(_payload_obj)
        # Fix #10: `estimated_payout` is a FINDING-level estimate. The
        # pipeline never produces one, so this is normally None and is
        # stored as NULL with the reason in the payload — never 0.00,
        # which is indistinguishable from a real $0 estimate, and
        # never the program maximum (its own column).
        _payout_raw = submission.get('estimated_payout')
        payout_val = float(_payout_raw) if _payout_raw is not None else None
        # Fix #11, B-LOW-8: the old `bounty_size_usd` compat alias
        # is deleted; the program maximum is read from
        # `program_max_payout_usd` only.
        program_max_raw = submission.get('program_max_payout_usd')
        program_max_val = (float(program_max_raw)
                           if program_max_raw is not None else None)
        # Fix #11, B-LOW-1/2: no trial count is claimed unless
        # trials actually ran — a missing count is 0, never 3.
        consensus_val = int(submission.get('consensus_trials') or 0)
        # Fix #11, item 13: which attempt of this bounty this row is
        # (1-based). Missing means first attempt.
        attempt_val = int(submission.get('attempt_count') or 1)
        rec_type = submission.get('record_type', 'REAL_RUN')
        status_val = submission.get('status', 'PENDING_FLEET1_REVIEW')

        if status_val == 'FLEET2_DENIED':
            raise ValueError(
                "Fleet 2 never denies (Fix25): stage POSSIBLE / "
                "UNSURE / MORE_RESEARCH_REQUIRED; Fleet 1 denies.")
        # Canonical hash keys (fix #5): the Boss returns
        # verified_consensus_hash / verified_hash. Fix #11, item 10:
        # ONLY a Boss-derived hash counts as verified/proof here. The
        # agent hash-chain seal (evidence_chain_hash column, legacy
        # name) is stored in its own column and must never stand in
        # as the verified hash.
        proof_hash_val = (
            submission.get('proof_hash')
            or submission.get('verified_consensus_hash')
            or submission.get('verified_hash')
        )
        verified_hash_val = (
            submission.get('verified_hash')
            or submission.get('verified_consensus_hash')
        )

        payload_obj = submission.get('submission_payload')
        if not isinstance(payload_obj, dict):
            payload_obj = {}
        # Fix36: submitting specialist + returns fields on EVERY
        # Neon row (payload and dedicated columns).
        submitting_id, submitting_name = self._submitting_agent(
            submission, payload_obj)
        from core.correction_loop import format_return_owner
        _owner_text = format_return_owner(submitting_id,
                                          submitting_name)
        _enriched = {**payload_obj,
                     "submitting_agent_id": submitting_id,
                     "submitting_agent_name": submitting_name,
                     "return_owner_agent": _owner_text,
                     "return_owner_agent_id": submitting_id,
                     "return_status": payload_obj.get(
                         "return_status") or "NONE",
                     "return_reason": payload_obj.get(
                         "return_reason") or ""}
        payload_meta = json.dumps(
            {**_enriched, 'attempt_epoch': ATTEMPT_EPOCH}
            if not _enriched.get('attempt_epoch') else _enriched)
        payload_obj = _enriched
        poc_val = submission.get('poc_code')
        if rec_type == 'REAL_RUN' and not (poc_val and str(poc_val).strip()):
            raise ValueError(
                f"Refusing handoff for {rev_id}: REAL_RUN attempt rows "
                f"must carry a non-empty poc_code (fix #12 - every "
                f"attempt stores a PoC, or an honest artifact "
                f"explaining why none was produced); got "
                f"poc_code={poc_val!r}."
            )
        trial_results_val = submission.get('trial_results')
        if trial_results_val is None:
            trial_results_val = payload_obj.get('trial_results')
        source_analysis_val = submission.get('source_analysis')
        if source_analysis_val is None:
            source_analysis_val = (payload_obj.get('source_analysis')
                                   or payload_obj.get('analysis'))
        trial_results_json = (trial_results_val if isinstance(trial_results_val, str)
                              else json.dumps(trial_results_val)
                              if trial_results_val is not None else None)
        source_analysis_json = (source_analysis_val if isinstance(source_analysis_val, str)
                                else json.dumps(source_analysis_val)
                                if source_analysis_val is not None else None)

        if status_val == 'PENDING_FLEET1_REVIEW' and not (
            _is_real_hash(proof_hash_val) or _is_real_hash(verified_hash_val)
        ):
            raise ValueError(
                f"Refusing handoff for {rev_id}: PENDING_FLEET1_REVIEW requires a real "
                f"verified/proof hash (64-hex SHA-256); got proof_hash={proof_hash_val!r}, "
                f"verified_hash={verified_hash_val!r}. Stage it UNSURE/POSSIBLE instead (Fleet 2 never denies)."
            )

        await self._ensure_return_columns()
        await self._pg_execute("""
            INSERT INTO bbb_bounty_master_ledger (
                review_id, source_fleet, record_type, bounty_platform, bounty_id, bounty_title,
                platform_url, repo_url, severity, vulnerability_type, estimated_payout,
                program_max_payout_usd,
                consensus_trials, attempt_count, poc_code, formatted_submission, pipeline_standards,
                evidence_chain_hash, sandbox_build_hash, sandbox_destruction_hash,
                verified_hash, proof_hash, status, payload,
                trial_results, source_analysis,
                submitting_agent_id, submitting_agent_name,
                return_status, return_owner_agent, return_reason,
                created_at
            ) VALUES (
                $1, 'fleet2', $2, $3, $4, $5,
                $6, $7, $8, $9, $10,
                $11,
                $12, $13, $14, $15,
                $16, $17, $18,
                $19, $20, $21, $22, $23, $24, $25,
                $26, $27, 'NONE', $28, NULL, NOW()
            )
            ON CONFLICT (review_id) DO UPDATE SET
                payload = EXCLUDED.payload,
                verified_hash = EXCLUDED.verified_hash,
                proof_hash = EXCLUDED.proof_hash,
                program_max_payout_usd = EXCLUDED.program_max_payout_usd,
                estimated_payout = EXCLUDED.estimated_payout,
                attempt_count = EXCLUDED.attempt_count,
                poc_code = EXCLUDED.poc_code,
                trial_results = EXCLUDED.trial_results,
                source_analysis = EXCLUDED.source_analysis,
                consensus_trials = EXCLUDED.consensus_trials,
                formatted_submission = EXCLUDED.formatted_submission,
                -- Never overwrite a Fleet 1-side decision (fix #7): a
                -- re-stage must not reset APPROVED/REJECTED/HOLD.
                status = CASE
                    WHEN bbb_bounty_master_ledger.status IN ('FLEET1_APPROVED', 'FLEET1_REJECTED', 'FLEET1_REVIEW_HOLD', 'RETURNED_FOR_CORRECTION', 'FLEET2_CORRECTION_RESUBMITTED')
                    THEN bbb_bounty_master_ledger.status
                    ELSE EXCLUDED.status
                END,
                -- Fix36: a re-stage never resets a Fleet 1 return
                -- (return_status/reason/timestamps preserved);
                -- ownership is recorded and only filled if absent.
                submitting_agent_id = COALESCE(
                    bbb_bounty_master_ledger.submitting_agent_id,
                    EXCLUDED.submitting_agent_id),
                submitting_agent_name = COALESCE(
                    bbb_bounty_master_ledger.submitting_agent_name,
                    EXCLUDED.submitting_agent_name),
                return_owner_agent = COALESCE(
                    bbb_bounty_master_ledger.return_owner_agent,
                    EXCLUDED.return_owner_agent),
                -- Fix #11, B-LOW-10: a re-stage must NOT rewrite
                -- created_at (it means "first staged"); reviewed_at
                -- records the re-stage time.
                reviewed_at = NOW()
        """, rev_id, rec_type, submission.get('bounty_platform'), submission.get('bounty_id'),
             submission.get('bounty_title'), submission.get('bounty_url') or submission.get('platform_url'),
             submission.get('repo_url'), submission.get('severity', 'UNKNOWN'),
             submission.get('vulnerability_type', 'unknown'), payout_val,
             program_max_val,
             consensus_val, attempt_val, submission.get('poc_code'), submission.get('formatted_submission'),
             submission.get('pipeline_standards'), submission.get('evidence_chain_hash'),
             submission.get('sandbox_build_hash'), submission.get('sandbox_destruction_hash'),
             verified_hash_val, proof_hash_val,
             status_val, payload_meta,
             trial_results_json, source_analysis_json,
             submitting_id, submitting_name, _owner_text)

        proof_display = (proof_hash_val or verified_hash_val or "none")[:16]
        print(f"[{self.agent_name}] ✅ Successfully committed {rev_id} with Proof Hash: {proof_display}...")

    async def notify_ready_for_review(self, review_id: str, bounty_title: str = None,
                                      platform_url: str = None, verified_hash: str = None,
                                      bounty_id: str = None) -> dict:
        """Records a notification for Blade that a PoC is ready for Fleet 1 review (fix #7).

        Fleet 2 cannot reach Blade directly from GitHub Actions, so the
        notification lands in the bbb_notifications table in Neon, where
        the Fleet 1 side (local XPS) can surface it. The runner also
        echoes it to $GITHUB_STEP_SUMMARY. Submission stays manual —
        this only says "ready for your review", never "submitted".
        """
        message = (
            f"Fleet 2: PoC ready for Fleet 1 review — {bounty_title or bounty_id or review_id} "
            f"({review_id}). Verified hash: {(verified_hash or 'n/a')[:16]}... "
            f"Program: {platform_url or 'n/a'}. Awaiting Fleet 1 review; submission is manual only."
        )
        payload = json.dumps({
            "review_id": review_id,
            "bounty_id": bounty_id,
            "bounty_title": bounty_title,
            "platform_url": platform_url,
            "verified_hash": verified_hash,
            "notified_at": datetime.now(timezone.utc).isoformat(),
        })
        await self._pg_execute("""
            INSERT INTO bbb_notifications (review_id, channel, message, payload, delivered, created_at)
            VALUES ($1, 'neon', $2, $3, FALSE, NOW())
        """, review_id, message, payload)
        print(f"[{self.agent_name}] 🔔 Notification queued for {review_id}: {message}")
        return {"review_id": review_id, "message": message, "channel": "neon"}

    async def has_practice_row_today(self) -> bool:
        """True when a practice (AUDIT_RUN) row was already staged
        today (UTC) — the bounded-run guard (Dec 9 2026): hourly runs
        must not stage 24 practice rows a day. One practice row per
        UTC day, ever. Returns False on lookup failure (fail-open: a
        duplicate practice row is harmless; skipping practice on a
        failed lookup is not).

        Note: `created_at` is a plain TIMESTAMP and Neon stores
        NOW() in UTC, so the bound is a naive UTC midnight.
        """
        try:
            midnight = datetime.now(timezone.utc).replace(
                hour=0, minute=0, second=0, microsecond=0)
            row = await self._pg_fetchrow(
                "SELECT 1 AS one FROM bbb_bounty_master_ledger "
                "WHERE record_type = 'AUDIT_RUN' AND created_at >= $1 "
                "LIMIT 1",
                midnight.replace(tzinfo=None),
            )
            return row is not None
        except Exception as e:
            print(f"[{self.agent_name}] ⚠️ has_practice_row_today failed: {e}")
            return False

    async def get_returned_for_correction(self, limit=None) -> list:
        """Fix35/Fix36 correction pickup: rows Fleet 1 returned to
        the Neon console for Fleet 2 to correct (Blade Dec 27-28).
        ALL returned rows are considered (no silent 20-row cutoff
        starving newer returns), oldest first; the per-run cap and
        dedupe live in core.correction_loop.plan_correction_pickup.
        Original evidence/history untouched. `limit` only when a
        caller explicitly asks for one."""
        # Dedicated returns column first; old rows Fleet 1
        # returned via status alone are still picked up, and a
        # resubmitted row is never re-picked.
        sql = ("SELECT review_id, bounty_id, bounty_title, "
               "bounty_platform, platform_url, repo_url, status, "
               "fleet1_review_notes, payload, attempt_count, "
               "submitting_agent_id, submitting_agent_name, "
               "return_status, return_owner_agent, return_reason, "
               "returned_at, created_at "
               "FROM bbb_bounty_master_ledger "
               "WHERE return_status = 'RETURNED_FOR_CORRECTION' "
               "OR (status = 'RETURNED_FOR_CORRECTION' AND "
               "COALESCE(return_status, 'NONE') <> "
               "'FLEET2_CORRECTION_RESUBMITTED') "
               "ORDER BY COALESCE(returned_at, created_at) ASC, "
               "id ASC")
        try:
            await self._ensure_return_columns()
            if limit is not None and int(limit) > 0:
                rows = await self._pg_fetch(sql + " LIMIT $1",
                                            int(limit))
            else:
                rows = await self._pg_fetch(sql)
        except Exception as e:
            print(f"[{self.agent_name}] ⚠️ correction pickup failed: {e}")
            return []
        from core.correction_loop import parse_return_owner as _parse_owner
        out = []
        for row in rows or []:
            payload = row["payload"]
            if isinstance(payload, str):
                try: payload = json.loads(payload)
                except Exception: payload = {}
            out.append({
                "review_id": row["review_id"],
                "bounty_id": row["bounty_id"],
                "bounty_title": row["bounty_title"],
                "bounty_platform": row["bounty_platform"],
                "platform_url": row["platform_url"],
                "repo_url": row["repo_url"] or "",
                "status": row["status"],
                "correction_notes": (row["return_reason"]
                                     or row["fleet1_review_notes"]
                                     or ""),
                "return_status": row["return_status"],
                "return_owner_agent": _parse_owner(
                    row["return_owner_agent"]),
                "return_owner_agent_text": row["return_owner_agent"],
                "return_reason": row["return_reason"] or "",
                "returned_at": (row["returned_at"].isoformat()
                                if hasattr(row["returned_at"],
                                           "isoformat")
                                else row["returned_at"]),
                "submitting_agent_id": row["submitting_agent_id"],
                "submitting_agent_name": row["submitting_agent_name"],
                "payload": payload if isinstance(payload, dict) else {},
                "attempt_count": int(row["attempt_count"] or 0),
                "created_at": (row["created_at"].isoformat()
                               if hasattr(row["created_at"], "isoformat")
                               else row["created_at"]),
            })
        return out

    async def mark_correction_resubmitted(self, original_review_id,
                                          new_review_id=None):
        """Close the loop on the original row after Fleet 2 stages
        a corrected row: status moves on (no re-pickup spam), the
        correction notes/history stay on the row."""
        try:
            await self._ensure_return_columns()
            await self._pg_execute(
                "UPDATE bbb_bounty_master_ledger SET "
                "status = 'FLEET2_CORRECTION_RESUBMITTED', "
                "return_status = 'FLEET2_CORRECTION_RESUBMITTED', "
                "resubmitted_at = NOW(), "
                "fleet1_review_notes = COALESCE(fleet1_review_notes,'') "
                "|| $2, reviewed_at = NOW() "
                "WHERE review_id = $1 AND "
                "(return_status = 'RETURNED_FOR_CORRECTION' OR "
                "status = 'RETURNED_FOR_CORRECTION')",
                original_review_id,
                f" | Fleet 2 corrected and resubmitted as "
                f"{new_review_id or 'new row'} for Fleet 1 re-review.")
            return True
        except Exception as e:
            print(f"[{self.agent_name}] ⚠️ mark resubmitted failed: {e}")
            return False

    async def mark_corrections_resubmitted(self, original_review_ids,
                                           new_review_id=None):
        """Mark EVERY original returned row for a bounty after the
        corrected row is staged (Fix36 dedupe: several returned
        rows, one rework, all originals closed, history kept)."""
        marked = []
        for review_id in original_review_ids or []:
            if review_id and await self.mark_correction_resubmitted(
                    review_id, new_review_id):
                marked.append(review_id)
        return marked

    async def get_attempt_count(self, bounty_id: str) -> int:
        """Highest attempt_count recorded for `bounty_id` (fix #11, item 13).

        The continuous loop reads this before attempting a bounty so
        the 5-try cap survives loop restarts: a bounty attempted 5
        times in a previous process is never retried again. Returns 0
        when no rows exist or the lookup fails (fail-open to 0 only
        for the count itself — a lookup failure is logged, and the
        loop still enforces the cap from its in-memory count).
        """
        if not bounty_id:
            return 0
        try:
            row = await self._pg_fetchrow(
                "SELECT COALESCE(MAX(attempt_count), 0) AS n "
                "FROM bbb_bounty_master_ledger WHERE bounty_id = $1 "
                # NA/no-source and repeat rows are auditable but do
                # not burn one of the 5 tries.
                "AND COALESCE(payload->>'does_not_count_toward_attempt_cap', '') <> 'true' "
                # Only tries made under the current attempt epoch count.
                "AND COALESCE(payload->>'attempt_epoch', '') = $2",
                bounty_id, ATTEMPT_EPOCH,
            )
            return int(row["n"]) if row is not None else 0
        except Exception as e:
            print(f"[{self.agent_name}] ⚠️ get_attempt_count failed for "
                  f"{bounty_id}: {e}")
            return 0

    async def get_prior_attempts(self, bounty_id: str, limit: int = 20) -> list:
        """Prior attempts for a bounty, seeded from the ledger.

        Returns [{attempt_count, outcome, reason, poc_hash,
        target_function, vulnerability_class, repeat_of_try,
        does_not_count_toward_attempt_cap, outcome_kind, repo_url,
        source_fetch_status}] oldest first. poc_hash is the SHA-256
        of the stored poc_code, so repeat detection works across
        runs/processes — deterministic output identical to a prior
        run's PoC is caught before trials re-run. The PoC text
        itself is not returned (hash + reason are what fresh
        attempts need; payloads stay lean).
        """
        if not bounty_id:
            return []
        try:
            rows = await self._pg_fetch(
                "SELECT attempt_count, status, poc_code, payload, "
                "created_at FROM bbb_bounty_master_ledger "
                "WHERE bounty_id = $1 "
                "ORDER BY attempt_count ASC, created_at ASC, id ASC "
                "LIMIT $2",
                bounty_id, int(limit),
            )
        except Exception as e:
            print(f"[{self.agent_name}] ⚠️ get_prior_attempts failed for "
                  f"{bounty_id}: {e}")
            return []
        attempts = []
        for row in rows or []:
            payload = row["payload"]
            if isinstance(payload, str):
                try:
                    payload = json.loads(payload)
                except (json.JSONDecodeError, ValueError):
                    payload = {}
            if not isinstance(payload, dict):
                payload = {}
            poc_code = row["poc_code"] or ""
            specialist = payload.get("specialist") or {}
            analysis = payload.get("source_analysis") or payload.get("analysis") or {}
            attempts.append({
                "attempt_count": int(row["attempt_count"] or 0),
                "attempt_epoch": payload.get("attempt_epoch") or "",
                # Fix25: Fleet 2 outcome, never "denied". Legacy
                # FLEET2_DENIED rows read back as UNSURE history.
                "outcome": (payload.get("fleet2_outcome")
                            or ("PASS" if row["status"] == "PENDING_FLEET1_REVIEW"
                                else str(row["status"] or "").replace(
                                    "FLEET2_", "") or "UNSURE")
                            ).replace("DENIED", "UNSURE"),
                "fleet2_outcome": (payload.get("fleet2_outcome")
                                   or "UNSURE"),
                "status": row["status"],
                "reason": (payload.get("outcome_reason")
                           or payload.get("denial_reason")
                           or payload.get("gate_reason") or ""),
                "poc_hash": (hashlib.sha256(poc_code.encode("utf-8")).hexdigest()
                             if poc_code.strip() else None),
                "target_function": (
                    specialist.get("target_function")
                    or analysis.get("target_function") or ""),
                "vulnerability_class": analysis.get("vulnerability_class") or "",
                "repeat_of_try": payload.get("repeat_of_try"),
                "does_not_count_toward_attempt_cap": bool(
                    payload.get("does_not_count_toward_attempt_cap")),
                "outcome_kind": payload.get("outcome_kind") or "",
                "repo_url": payload.get("repo_url") or "",
                "source_fetch_status": payload.get("source_fetch_status") or "",
                "source_state": payload.get("source_state") or "",
                "source_state_key": payload.get("source_state_key") or "",
                "verified_source_records":
                    payload.get("verified_source_records") or [],
                # Fix26: files a clean NO_FINDING review cleared, and
                # the commit they were cleared at.
                "cleared_files": list(payload.get("cleared_files") or []),
                "repo_commit": str((payload.get("target") or {}).get("repo_commit")
                                   or payload.get("repo_commit") or ""),
                # Fix33: Foundry/gate failure feeds next try.
                "gate_feedback": str(payload.get("gate_feedback") or payload.get("foundry_feedback") or payload.get("boss_feedback") or payload.get("denial_reason") or payload.get("gate_reason") or "")[:900],
            })
        return attempts

BountyComms = AgentComms
