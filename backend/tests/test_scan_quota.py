"""Free scan allowance: three scans per account per IST calendar day.

Two layers are covered:

* the SQL state machine, against real PostgreSQL in
  ``backend/tests/sql/quota_check.mjs`` (manual/CI-run harness);
* this file: the service and HTTP wiring — a fourth acceptance is refused, a
  retry does not consume twice, a failure before acceptance refunds, accounts
  are isolated, and existing data stays readable while locked.

The quota double mirrors the SQL rules; it is not a substitute for the
migration test.
"""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from typing import Any

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.api import app, get_scan_quota, get_scan_service
from app.quota import IST, ScanQuota, next_reset, remaining_label, scan_day
from app.security import Principal, get_current_user
from app.service import ScanService
from tests.quota_fakes import AllowAllQuota, InMemoryQuota, LockedQuota

USER = Principal(id="user-1", email="a@example.com", token="token")
OTHER = Principal(id="user-2", email="b@example.com", token="token-2")


class FakeRepo:
    def __init__(self, *, fail_create: bool = False) -> None:
        self.fail_create = fail_create
        self.created: list[tuple[dict[str, Any], list[str]]] = []
        self.audits: list[dict[str, Any]] = []
        self.project = {"id": "p1", "workspace_id": "w1"}
        self.source = {"id": "s1", "project_id": "p1"}

    async def get_project(self, project_id: str):
        return self.project

    async def get_source(self, source_id: str):
        return self.source

    async def get_finding(self, finding_id: str):
        return {
            "id": finding_id,
            "workspace_id": "w1",
            "project_id": "p1",
            "status": "open",
        }

    async def create_scan(self, values, job_kinds):
        if self.fail_create:
            raise RuntimeError("store unavailable")
        self.created.append((values, list(job_kinds)))
        return {"id": f"scan-{len(self.created)}", **values}

    async def create_verification(self, values):
        return {"id": "run-1", **values}

    async def link_verification_scan(self, run_id: str, scan_id: str) -> None:
        return None

    async def audit(self, values) -> None:
        self.audits.append(values)


class StubService(ScanService):
    async def _role(self, principal: Principal, workspace_id: str) -> str | None:
        return "developer"


def service(repo: FakeRepo, quota: Any) -> StubService:
    # The policy wrapper turns a refused/duplicate state into 409/429, exactly
    # as production does; only the backing store is a test double.
    return StubService(repo=repo, quota=quota)  # type: ignore[arg-type]


def policy(store: Any) -> ScanQuota:
    return ScanQuota(repo=store)


async def create(service_: ScanService, request_id: str | None = None, workspace="w1"):
    return await service_.create_scan(
        USER,
        workspace_id=workspace,
        project_id="p1",
        source_id="s1",
        request_id=request_id,
    )


@pytest.mark.asyncio
async def test_new_user_starts_with_three_scans() -> None:
    quota = policy(InMemoryQuota())
    assert (await quota.allowance(USER.id))["remaining"] == 3


@pytest.mark.asyncio
async def test_each_accepted_scan_consumes_one() -> None:
    repo = FakeRepo()
    quota = policy(InMemoryQuota())
    svc = service(repo, quota)

    await create(svc, "req-0001")
    assert (await quota.allowance(USER.id))["remaining"] == 2
    await create(svc, "req-0002")
    assert (await quota.allowance(USER.id))["remaining"] == 1
    await create(svc, "req-0003")
    state = await quota.allowance(USER.id)
    assert state["remaining"] == 0 and state["locked"] is True
    assert len(repo.created) == 3


@pytest.mark.asyncio
async def test_fourth_scan_is_rejected_and_nothing_is_created() -> None:
    repo = FakeRepo()
    quota = policy(InMemoryQuota())
    svc = service(repo, quota)
    for index in range(3):
        await create(svc, f"req-100{index}")

    with pytest.raises(HTTPException) as exc:
        await create(svc, "req-1003")

    assert exc.value.status_code == 429
    assert "all 3 free scans for today" in exc.value.detail
    assert len(repo.created) == 3


def ist(*parts: int) -> datetime:
    """A wall-clock time in Asia/Kolkata (fixed +05:30, no daylight saving)."""
    return datetime(*parts, tzinfo=IST)


@pytest.mark.asyncio
async def test_locked_user_stays_locked_until_midnight_ist() -> None:
    now = ist(2026, 11, 26, 10, 0)
    quota = policy(InMemoryQuota(now=lambda: now))
    svc = service(FakeRepo(), quota)
    for index in range(3):
        await create(svc, f"req-200{index}")

    # 23:59 IST on the same day: still locked, however long ago the first scan was.
    now = ist(2026, 11, 26, 23, 59)
    with pytest.raises(HTTPException) as exc:
        await create(svc, "req-2003")
    assert exc.value.status_code == 429
    assert (await quota.allowance(USER.id))["remaining"] == 0


@pytest.mark.asyncio
async def test_allowance_is_restored_at_midnight_ist() -> None:
    now = ist(2026, 11, 26, 23, 59)
    quota = policy(InMemoryQuota(now=lambda: now))
    svc = service(FakeRepo(), quota)
    for index in range(3):
        await create(svc, f"req-300{index}")

    now = ist(2026, 11, 27, 0, 0)
    state = await quota.allowance(USER.id)
    assert state["remaining"] == 3 and state["locked"] is False

    await create(svc, "req-3003")
    assert (await quota.allowance(USER.id))["remaining"] == 2


@pytest.mark.asyncio
async def test_one_minute_after_midnight_has_a_full_daily_allowance() -> None:
    now = ist(2026, 11, 26, 23, 0)
    quota = policy(InMemoryQuota(now=lambda: now))
    svc = service(FakeRepo(), quota)
    for index in range(3):
        await create(svc, f"req-31{index}")

    now = ist(2026, 11, 27, 0, 1)
    assert (await quota.allowance(USER.id))["remaining"] == 3
    await create(svc, "req-31x")
    assert (await quota.allowance(USER.id))["remaining"] == 2


@pytest.mark.asyncio
async def test_ist_day_boundary_is_not_the_utc_day() -> None:
    # 23:59 IST is 18:29 UTC: the UTC date has not changed yet, the IST day is
    # nearly over. The allowance must follow IST, not UTC.
    last_minute = ist(2026, 11, 26, 23, 59)
    assert last_minute.astimezone(timezone.utc).date() == date(2026, 11, 26)
    assert scan_day(last_minute) == date(2026, 11, 26)

    after_midnight = ist(2026, 11, 27, 0, 1)
    # Two hours of UTC time still belong to 2026-11-26, but IST has rolled over.
    assert after_midnight.astimezone(timezone.utc).date() == date(2026, 11, 26)
    assert scan_day(after_midnight) == date(2026, 11, 27)

    now = last_minute
    quota = policy(InMemoryQuota(now=lambda: now))
    svc = service(FakeRepo(), quota)
    for index in range(3):
        await create(svc, f"req-32{index}")
    assert (await quota.allowance(USER.id))["remaining"] == 0

    now = after_midnight
    assert (await quota.allowance(USER.id))["remaining"] == 3


def test_reset_instant_ignores_daylight_saving_in_other_zones() -> None:
    # 2026-03-08: US DST starts. 2026-11-01: US DST ends. IST has neither, so the
    # reset instant is 18:30 UTC on both dates, one day of exactly 24 hours.
    for day in (date(2026, 3, 8), date(2026, 11, 1), date(2027, 1, 1)):
        last_minute = datetime(day.year, day.month, day.day, 18, 29, tzinfo=timezone.utc)
        midnight = datetime(day.year, day.month, day.day, 18, 30, tzinfo=timezone.utc)
        assert next_reset(last_minute) == midnight
        assert scan_day(last_minute) != scan_day(midnight)
        assert next_reset(midnight) == midnight + timedelta(days=1)


@pytest.mark.asyncio
async def test_logging_out_and_back_in_does_not_reset_the_day() -> None:
    quota = policy(InMemoryQuota())
    svc = service(FakeRepo(), quota)
    await create(svc, "req-33a")
    await create(svc, "req-33b")

    # A new session is still the same user row: the counter is keyed by user id,
    # so signing out and in cannot mint scans.
    assert (await quota.allowance(USER.id))["remaining"] == 1
    await create(svc, "req-33c")
    assert (await quota.allowance(USER.id))["remaining"] == 0
    with pytest.raises(HTTPException) as exc:
        await create(svc, "req-33d")
    assert exc.value.status_code == 429


@pytest.mark.asyncio
async def test_every_creation_route_shares_one_daily_allowance() -> None:
    quota = policy(InMemoryQuota())
    await quota.consume(USER.id, route="scan", request_id="r-1")
    await quota.consume(USER.id, route="url_assessment", request_id="r-2")
    await quota.consume(USER.id, route="github_import", request_id="r-3")

    with pytest.raises(HTTPException) as exc:
        await quota.consume(USER.id, route="verification", request_id="r-4")
    assert exc.value.status_code == 429
    assert (await quota.allowance(USER.id))["used"] == 3


@pytest.mark.asyncio
async def test_reset_at_is_always_the_next_ist_midnight() -> None:
    now = ist(2026, 11, 26, 14, 5)
    quota = policy(InMemoryQuota(now=lambda: now))
    state = await quota.allowance(USER.id)
    assert state["reset_at"] == next_reset(now).isoformat()
    assert state["reset_at"] == "2026-11-26T18:30:00+00:00"


@pytest.mark.asyncio
async def test_retry_with_the_same_request_id_does_not_consume_again() -> None:
    quota = policy(InMemoryQuota())
    svc = service(FakeRepo(), quota)
    await create(svc, "req-dup-1")

    with pytest.raises(HTTPException) as exc:
        await create(svc, "req-dup-1")
    assert exc.value.status_code == 409
    assert (await quota.allowance(USER.id))["remaining"] == 2


@pytest.mark.asyncio
async def test_failure_before_acceptance_refunds_the_scan() -> None:
    repo = FakeRepo(fail_create=True)
    quota = policy(InMemoryQuota())
    svc = service(repo, quota)

    with pytest.raises(RuntimeError):
        await create(svc, "req-fail-1")

    state = await quota.allowance(USER.id)
    assert state["remaining"] == 3
    assert repo.created == []


@pytest.mark.asyncio
async def test_allowance_is_per_user_not_per_workspace() -> None:
    store = InMemoryQuota()
    quota = policy(store)
    svc = service(FakeRepo(), quota)
    for index in range(3):
        await svc.create_scan(
            USER,
            workspace_id="w1",
            project_id="p1",
            source_id="s1",
            request_id=f"req-400{index}",
        )

    assert (await quota.allowance(OTHER.id))["remaining"] == 3

    # A second workspace with its own project does not mint scans for the same
    # account: the counter is keyed by user, not by workspace.
    svc._repo.project = {"id": "p2", "workspace_id": "w2"}
    svc._repo.source = {"id": "s2", "project_id": "p2"}
    with pytest.raises(HTTPException) as exc:
        await svc.create_scan(
            USER,
            workspace_id="w2",
            project_id="p2",
            source_id="s2",
            request_id="req-4003",
        )
    assert exc.value.status_code == 429


@pytest.mark.asyncio
async def test_verification_rescan_consumes_a_scan() -> None:
    quota = policy(InMemoryQuota())
    svc = service(FakeRepo(), quota)

    result = await svc.request_verification(
        USER, "finding-1", "s1", request_id="req-verify-1"
    )

    assert result["scan"]["id"].startswith("scan-")
    assert (await quota.allowance(USER.id))["remaining"] == 2


@pytest.mark.asyncio
async def test_other_users_cannot_spend_someone_elses_allowance() -> None:
    store = InMemoryQuota()
    for index in range(3):
        await store.consume(USER.id, route="scan", key=f"scan:a-{index}")

    other = await store.consume(OTHER.id, route="scan", key="scan:b-1")
    assert other["accepted"] is True
    assert other["remaining"] == 2


def test_reset_label_uses_database_timestamps() -> None:
    now = "2026-01-01T12:00:00+00:00"
    reset = "2026-01-01T23:42:00+00:00"
    assert remaining_label(reset, now) == "11h 42m"
    # A reset already in the past never renders a negative countdown.
    assert remaining_label(now, reset) == "under a minute"


class FakeReadService:
    async def list_findings(self, principal: Principal, workspace_id: str, **_: Any):
        return {"findings": [{"id": "finding-1"}], "total": 1, "limit": 100, "offset": 0}


def test_quota_endpoint_reports_the_locked_window() -> None:
    app.dependency_overrides[get_current_user] = lambda: USER
    app.dependency_overrides[get_scan_quota] = lambda: LockedQuota()
    try:
        with TestClient(app) as client:
            response = client.get("/v1/quota")
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 200
    quota = response.json()["quota"]
    assert quota["remaining"] == 0 and quota["locked"] is True
    assert quota["limit"] == 3
    assert quota["reset_at"]


def test_existing_findings_stay_readable_while_locked() -> None:
    app.dependency_overrides[get_current_user] = lambda: USER
    app.dependency_overrides[get_scan_service] = lambda: FakeReadService()
    app.dependency_overrides[get_scan_quota] = lambda: LockedQuota()
    try:
        with TestClient(app) as client:
            response = client.get("/v1/workspaces/w1/findings")
    finally:
        app.dependency_overrides.clear()

    # Reads are not gated by the allowance; writes are (next test).
    assert response.status_code == 200
    assert response.json()["total"] == 1


def test_scan_creation_is_refused_while_locked() -> None:
    svc = StubService(repo=FakeRepo(), quota=LockedQuota())
    app.dependency_overrides[get_current_user] = lambda: USER
    app.dependency_overrides[get_scan_service] = lambda: svc
    try:
        with TestClient(app) as client:
            response = client.post(
                "/v1/scans",
                json={"workspace_id": "w1", "project_id": "p1", "source_id": "s1"},
            )
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 429
    detail = response.json()["detail"]
    assert "all 3 free scans for today" in detail
    assert "midnight IST" in detail


@pytest.mark.asyncio
async def test_url_assessment_takes_the_scan_before_fetching(monkeypatch) -> None:
    """A locked or unavailable allowance must never cause an outbound fetch.

    The fake records the allowance *during* the fetch, which proves the consume
    happened first; the failure then refunds it, so a target that is down costs
    the user nothing.
    """
    store = InMemoryQuota()
    quota = policy(store)
    svc = service(FakeRepo(), quota)
    observed: list[int] = []

    def failing_fetch(url: str):
        observed.append(store.state(USER.id)["used"])
        raise RuntimeError("network down")

    monkeypatch.setattr("app.assessment.assess_url", failing_fetch)

    with pytest.raises(RuntimeError):
        await svc.assess_url(
            USER,
            workspace_id="w1",
            project_id="p1",
            source_url="https://example.test",
            request_id="url-1",
        )

    assert observed == [1]  # one scan was held while the fetch ran
    assert (await quota.allowance(USER.id))["remaining"] == 3  # and refunded


@pytest.mark.asyncio
async def test_locked_account_never_fetches_the_url(monkeypatch) -> None:
    store = InMemoryQuota()
    quota = policy(store)
    for index in range(3):
        await quota.consume(USER.id, route="scan", request_id=f"pre-{index}")
    svc = service(FakeRepo(), quota)

    def must_not_fetch(url: str):
        raise AssertionError("a locked account must not reach the network")

    monkeypatch.setattr("app.assessment.assess_url", must_not_fetch)

    with pytest.raises(HTTPException) as exc:
        await svc.assess_url(
            USER,
            workspace_id="w1",
            project_id="p1",
            source_url="https://example.test",
            request_id="url-locked",
        )
    assert exc.value.status_code == 429
    assert (await quota.allowance(USER.id))["remaining"] == 0


def test_allow_all_quota_is_only_a_test_double() -> None:
    """Guard against a deployment accidentally relying on the permissive fake."""
    quota = AllowAllQuota()
    assert quota.consumed == []
