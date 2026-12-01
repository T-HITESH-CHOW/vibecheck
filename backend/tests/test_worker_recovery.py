"""Stuck-work recovery.

A worker that dies mid-job leaves `running` rows behind. These tests prove the
recovery pass calls every bounded database function, survives one of them being
missing, and runs at a cadence rather than on every loop iteration.
"""

from __future__ import annotations

from typing import Any

import pytest

from app.db import SupabaseError
from app.recovery import (
    RECOVERY_INTERVAL_SECONDS,
    RPC_CALLS,
    RecoveryScheduler,
    due_for_recovery,
    recover_stale_work,
)


class FakeDB:
    def __init__(self, counts: dict[str, Any] | None = None, fail: set[str] | None = None):
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.counts = counts or {}
        self.fail = fail or set()

    async def rpc(self, name: str, payload: dict[str, Any]) -> Any:
        self.calls.append((name, payload))
        if name in self.fail:
            raise SupabaseError(f"{name} is not available", status_code=404)
        return self.counts.get(name, 0)


@pytest.mark.asyncio
async def test_every_recovery_function_is_called_with_the_stale_window() -> None:
    db = FakeDB({"requeue_stale_scan_jobs": 2, "finalize_stale_scans": 1})
    counts = await recover_stale_work(db, minutes=15)

    assert [name for name, _ in db.calls] == list(RPC_CALLS)
    assert all(payload == {"p_minutes": 15} for _, payload in db.calls)
    assert counts["requeue_stale_scan_jobs"] == 2
    assert counts["finalize_stale_scans"] == 1


@pytest.mark.asyncio
async def test_a_missing_function_is_reported_not_fatal() -> None:
    db = FakeDB(fail={"fail_exhausted_scan_jobs"})
    counts = await recover_stale_work(db)

    assert counts["fail_exhausted_scan_jobs"] == -1
    # The rest still ran: one missing migration must not stop recovery.
    assert [name for name, _ in db.calls] == list(RPC_CALLS)


@pytest.mark.asyncio
async def test_an_unexpected_error_is_also_contained() -> None:
    class Broken(FakeDB):
        async def rpc(self, name: str, payload: dict[str, Any]) -> Any:
            self.calls.append((name, payload))
            raise RuntimeError("connection reset")

    counts = await recover_stale_work(Broken())
    assert set(counts.values()) == {-1}
    assert len(counts) == len(RPC_CALLS)


def test_cadence_is_pure_and_interval_based() -> None:
    assert due_for_recovery(0.0, 59.9) is False
    assert due_for_recovery(0.0, 60.0) is True
    assert due_for_recovery(100.0, 100.0 + RECOVERY_INTERVAL_SECONDS) is True


@pytest.mark.asyncio
async def test_scheduler_runs_once_per_interval_and_on_demand() -> None:
    db = FakeDB()
    scheduler = RecoveryScheduler(db=db)

    assert await scheduler.tick(now=0.0) is not None
    assert await scheduler.tick(now=10.0) is None
    assert await scheduler.tick(now=RECOVERY_INTERVAL_SECONDS + 1) is not None
    assert await scheduler.tick(now=RECOVERY_INTERVAL_SECONDS + 2, force=True) is not None
    assert len(db.calls) == 3 * len(RPC_CALLS)


@pytest.mark.asyncio
async def test_recovery_requeues_a_stale_running_job_once() -> None:
    """The counts the worker acts on come straight from the database functions."""

    class RequeueOnce(FakeDB):
        def __init__(self) -> None:
            super().__init__({"requeue_stale_scan_jobs": 1})
            self.requeued = False

        async def rpc(self, name: str, payload: dict[str, Any]) -> Any:
            value = await super().rpc(name, payload)
            if name == "requeue_stale_scan_jobs":
                if self.requeued:
                    return 0
                self.requeued = True
                return value
            return value

    counts = await recover_stale_work(RequeueOnce())
    assert counts["requeue_stale_scan_jobs"] == 1
