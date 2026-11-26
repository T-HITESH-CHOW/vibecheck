"""Recovery pass for work abandoned by a crashed or restarted worker.

Every step is a database function with its own bounds, so this module only has to
call them at a sane interval. Nothing here retries work indefinitely:

* ``requeue_stale_*`` puts a job back on the queue only while ``attempts < 3``;
* ``fail_exhausted_scan_jobs`` fails the ones that used all three attempts;
* ``finalize_stale_scans`` closes a scan whose jobs are all terminal.

A deployment that has not applied ``20261128000000_worker_recovery.sql`` answers
-1 for the two newest functions rather than pretending it recovered anything.
"""

from __future__ import annotations

import time
from typing import Any

from app.db import SupabaseError, SupabaseRest

#: A job untouched for this long is treated as abandoned. It is longer than the
#: longest scanner timeout so a slow scan is not stolen from a live worker.
STALE_MINUTES = 15

#: The worker runs this at most once a minute: recovery is not a hot path.
RECOVERY_INTERVAL_SECONDS = 60.0

RPC_CALLS: tuple[str, ...] = (
    "requeue_stale_scan_jobs",
    "requeue_stale_ai_jobs",
    "requeue_stale_ai_security_assessments",
    "fail_exhausted_scan_jobs",
    "finalize_stale_scans",
)


def _count(value: Any) -> int:
    if isinstance(value, list):
        value = value[0] if value else 0
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return -1


def due_for_recovery(
    last_run: float, now: float, interval: float = RECOVERY_INTERVAL_SECONDS
) -> bool:
    """True when a recovery pass is due. Pure, so the loop's cadence is testable."""
    return now - last_run >= interval


class RecoveryScheduler:
    """Runs at most one recovery pass per interval, however fast the loop spins."""

    def __init__(
        self,
        interval: float = RECOVERY_INTERVAL_SECONDS,
        db: SupabaseRest | None = None,
    ) -> None:
        self._interval = interval
        self._db = db
        self._last = float("-inf")

    async def tick(
        self, *, now: float | None = None, force: bool = False
    ) -> dict[str, int] | None:
        """Return the counts when a pass ran, or None when it was not due."""
        current = time.monotonic() if now is None else now
        if not force and not due_for_recovery(self._last, current, self._interval):
            return None
        self._last = current
        return await recover_stale_work(self._db)


async def recover_stale_work(
    db: SupabaseRest | None = None, *, minutes: int = STALE_MINUTES
) -> dict[str, int]:
    """Run every recovery function and report how many rows each touched."""
    client = db or SupabaseRest(service=True)
    result: dict[str, int] = {}
    for name in RPC_CALLS:
        try:
            result[name] = _count(await client.rpc(name, {"p_minutes": minutes}))
        except SupabaseError:
            # Missing migration or table: reported, never fatal to the worker.
            result[name] = -1
        except Exception:  # noqa: BLE001 - recovery must not kill the loop
            result[name] = -1
    return result
