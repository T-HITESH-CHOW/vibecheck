"""Worker job completion is scoped to the worker that claimed the job.

A worker that stalls longer than the recovery window loses its job: recovery
requeues it and another worker claims it. The stale worker must not be able to
write a result afterwards. These tests pin the update filter that enforces it.
"""

from __future__ import annotations

from typing import Any

import pytest

from app.repository import ScanRepository


class RecordingDB:
    def __init__(self) -> None:
        self.updates: list[tuple[str, dict[str, Any], dict[str, str]]] = []

    async def update(
        self, table: str, values: dict[str, Any], *, params: dict[str, str]
    ) -> None:
        self.updates.append((table, values, params))


@pytest.mark.asyncio
async def test_finish_job_is_scoped_to_its_worker_and_running_status() -> None:
    db = RecordingDB()
    repo = ScanRepository(db=db, worker_id="worker-a")  # type: ignore[arg-type]

    await repo.finish_job("job-1", {"status": "completed"})

    assert db.updates == [
        (
            "scan_jobs",
            {"status": "completed"},
            {"id": "eq.job-1", "status": "eq.running", "locked_by": "eq.worker-a"},
        )
    ]


@pytest.mark.asyncio
async def test_a_second_worker_filters_on_its_own_lock_owner() -> None:
    db = RecordingDB()
    repo = ScanRepository(db=db, worker_id="worker-b")  # type: ignore[arg-type]

    await repo.finish_job("job-1", {"status": "failed"})

    _, _, params = db.updates[0]
    # A job claimed by worker-a no longer matches: id AND lock owner must agree.
    assert params["locked_by"] == "eq.worker-b"
    assert params["status"] == "eq.running"


@pytest.mark.asyncio
async def test_completion_cannot_resurrect_a_queued_job() -> None:
    db = RecordingDB()
    repo = ScanRepository(db=db, worker_id="worker-a")  # type: ignore[arg-type]

    await repo.finish_job("job-1", {"status": "completed"})

    _, _, params = db.updates[0]
    # Recovery sets a stale job back to `queued`; the update then matches nothing.
    assert params["status"] == "eq.running"
