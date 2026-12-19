"""Attempt epoch: only current-epoch tries count toward the 5-try cap."""
import asyncio
import run_bounty_16_cycles as r
from core.bounty_shared_config import ATTEMPT_EPOCH


class FakeComms:
    def __init__(self, prior):
        self._prior = prior

    async def get_attempt_count(self, bounty_id):
        return 0

    async def get_prior_attempts(self, bounty_id, limit=20):
        return self._prior


def _run(prior):
    """Returns how many fresh attempts the runner actually made."""
    calls = []

    async def process_fn(comms, bounty, n, attempt_count=None):
        calls.append(n)
        return {"outcome": "denied", "reason": "x", "bounty_id": "b",
                "attempt_count": n}

    asyncio.run(r._attempt_with_retries(
        FakeComms(prior), {"bounty_id": "b"}, {}, process_fn))
    return len(calls)


def test_old_epoch_tries_do_not_count():
    old = [{"attempt_count": 5, "attempt_epoch": "", "does_not_count_toward_attempt_cap": False}]
    seeded = [int(p.get("attempt_count") or 0) for p in old
              if not p.get("does_not_count_toward_attempt_cap")
              and p.get("attempt_epoch", ATTEMPT_EPOCH) == ATTEMPT_EPOCH]
    assert seeded == []


def test_current_epoch_tries_count():
    cur = [{"attempt_count": 5, "attempt_epoch": ATTEMPT_EPOCH, "does_not_count_toward_attempt_cap": False}]
    seeded = [int(p.get("attempt_count") or 0) for p in cur
              if not p.get("does_not_count_toward_attempt_cap")
              and p.get("attempt_epoch", ATTEMPT_EPOCH) == ATTEMPT_EPOCH]
    assert seeded == [5]


def test_runner_skips_exhausted_current_epoch_only():
    cur = [{"attempt_count": 5, "attempt_epoch": ATTEMPT_EPOCH, "does_not_count_toward_attempt_cap": False}]
    old = [{"attempt_count": 5, "attempt_epoch": "", "does_not_count_toward_attempt_cap": False}]
    assert _run(cur) == 0      # current epoch exhausted -> skipped
    assert _run(old) > 0       # old epoch -> fresh tries
