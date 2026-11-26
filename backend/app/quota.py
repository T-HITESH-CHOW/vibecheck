"""Free scan allowance: 3 scans per account per calendar day in Asia/Kolkata.

The counter is owned by PostgreSQL (see
``supabase/migrations/20261124000000_scan_allowance.sql``), not by this module
and certainly not by the browser. This module is the only place the backend
talks to those functions, so every scan-creation route consumes through one
code path.

Why the database does the counting:

* ``consume_scan_quota`` takes a row lock (``select ... for update``), so two
  concurrent requests cannot both take the last scan;
* the day boundary is the Asia/Kolkata calendar date computed by PostgreSQL
  from ``now()``, so a wrong browser clock, a changed session timezone or a
  daylight-saving rule elsewhere cannot unlock scans early — and there is no
  12-hour or rolling window to explain;
* the allowance is keyed by ``auth.users.id``, so a new workspace or project
  cannot mint scans, and one account cannot read another's counter;
* a dedupe key makes a retried request idempotent.
"""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from fastapi import HTTPException, status

from app.db import SupabaseError, SupabaseRest

FREE_SCAN_LIMIT = 3
RESET_TIMEZONE = "Asia/Kolkata"

#: IST is a fixed UTC+05:30 offset with no daylight saving, so the reset instant
#: is always 18:30 UTC on the previous UTC date. No DST transition can move it.
IST = timezone(timedelta(hours=5, minutes=30), RESET_TIMEZONE)

MIGRATION_HINT = (
    "The free scan allowance is not provisioned on this deployment. Apply "
    "supabase/migrations/20261124000000_scan_allowance.sql and "
    "supabase/migrations/20261127000000_scan_quota_daily_ist.sql, then retry."
)


def scan_day(at: datetime | None = None) -> date:
    """The Asia/Kolkata calendar date of an instant.

    Mirrors ``scan_quota_ist_date`` in SQL. Used by the test doubles and as the
    reference for the next reset; production arithmetic happens in PostgreSQL.
    """
    return (at or datetime.now(timezone.utc)).astimezone(IST).date()


def next_reset(at: datetime | None = None) -> datetime:
    """The first instant of the next IST day, as a UTC timestamp.

    Exactly 00:00 in Asia/Kolkata regardless of the UTC date, and identical on
    the days other zones change their clocks.
    """
    local = (at or datetime.now(timezone.utc)).astimezone(IST)
    midnight = (local + timedelta(days=1)).replace(
        hour=0, minute=0, second=0, microsecond=0
    )
    return midnight.astimezone(timezone.utc)


def _payload(value: Any) -> dict[str, Any]:
    """PostgREST may return the jsonb object directly or wrapped in a list."""
    if isinstance(value, list):
        value = value[0] if value else {}
    return value if isinstance(value, dict) else {}


def _is_missing_function(error: SupabaseError) -> bool:
    message = (error.message or "").lower()
    return any(
        token in message
        for token in (
            "could not find the function",
            "does not exist",
            "schema cache",
            "pgrst202",
            "42883",
        )
    )


def _as_datetime(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def remaining_label(reset_at: Any, server_time: Any) -> str:
    """Human window between two database timestamps, e.g. ``11h 42m``.

    Both values come from the database, so the label does not depend on the
    client clock. A negative delta means the window has already elapsed.
    """
    reset = _as_datetime(reset_at)
    now = _as_datetime(server_time) or datetime.now(timezone.utc)
    if reset is None:
        return "a few minutes"
    seconds = int((reset - now).total_seconds())
    if seconds <= 0:
        return "under a minute"
    hours, remainder = divmod(seconds, 3600)
    minutes = remainder // 60
    if hours and minutes:
        return f"{hours}h {minutes}m"
    if hours:
        return f"{hours}h"
    if minutes:
        return f"{minutes}m"
    return "under a minute"


def locked_message(state: dict[str, Any]) -> str:
    window = remaining_label(state.get("reset_at"), state.get("server_time"))
    return (
        f"You've used all {FREE_SCAN_LIMIT} free scans for today. "
        f"Your next {FREE_SCAN_LIMIT} scans become available at midnight IST "
        f"(in {window})."
    )


class ScanQuotaLocked(HTTPException):
    """429 with the database's own reset window, never a client estimate."""

    def __init__(self, state: dict[str, Any]) -> None:
        self.state = state
        super().__init__(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=locked_message(state),
            headers={"Retry-After": str(_retry_after_seconds(state))},
        )


def _retry_after_seconds(state: dict[str, Any]) -> int:
    reset = _as_datetime(state.get("reset_at"))
    now = _as_datetime(state.get("server_time")) or datetime.now(timezone.utc)
    if reset is None:
        # The next IST midnight, from the database-agnostic clock helper: this is
        # only a Retry-After fallback, never the source of truth.
        return max(int((next_reset() - datetime.now(timezone.utc)).total_seconds()), 0)
    return max(int((reset - now).total_seconds()), 0)


class QuotaRepository:
    """Thin wrapper over the three SQL functions (service role)."""

    def __init__(self, db: SupabaseRest | None = None) -> None:
        self._db = db or SupabaseRest(service=True)

    async def allowance(self, user_id: str) -> dict[str, Any]:
        return _payload(
            await self._db.rpc("scan_allowance", {"p_user": user_id})
        )

    async def consume(
        self,
        user_id: str,
        *,
        key: str,
        route: str,
        workspace_id: str | None = None,
    ) -> dict[str, Any]:
        return _payload(
            await self._db.rpc(
                "consume_scan_quota",
                {
                    "p_user": user_id,
                    "p_dedupe_key": key,
                    "p_route": route,
                    "p_workspace_id": workspace_id,
                },
            )
        )

    async def refund(self, user_id: str, key: str) -> dict[str, Any]:
        return _payload(
            await self._db.rpc(
                "refund_scan_quota", {"p_user": user_id, "p_dedupe_key": key}
            )
        )


def normalise(state: dict[str, Any]) -> dict[str, Any]:
    """A stable response shape for the API and the dashboard."""
    used = int(state.get("used") or 0)
    return {
        "limit": int(state.get("limit") or FREE_SCAN_LIMIT),
        "used": max(used, 0),
        "remaining": max(int(state.get("remaining") or 0), 0),
        "locked": bool(state.get("locked")),
        "reset_at": state.get("reset_at"),
        "server_time": state.get("server_time"),
    }


class ScanQuota:
    """Policy-facing service: consume before acceptance, refund on failure."""

    def __init__(self, repo: QuotaRepository | None = None) -> None:
        self._repo = repo or QuotaRepository()

    async def allowance(self, user_id: str) -> dict[str, Any]:
        try:
            return normalise(await self._repo.allowance(user_id))
        except SupabaseError as exc:
            raise HTTPException(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                MIGRATION_HINT if _is_missing_function(exc) else exc.message,
            ) from exc

    async def consume(
        self,
        user_id: str,
        *,
        route: str,
        request_id: str | None = None,
        workspace_id: str | None = None,
    ) -> dict[str, Any]:
        """Take one scan, or raise.

        The returned dict has ``key`` (for a later refund) and the resulting
        allowance. Raises 409 for a duplicate request id and 429 when locked.
        """
        key = f"{route}:{request_id}" if request_id else f"{route}:{uuid4()}"
        try:
            state = await self._repo.consume(
                user_id, key=key, route=route, workspace_id=workspace_id
            )
        except SupabaseError as exc:
            raise HTTPException(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                MIGRATION_HINT if _is_missing_function(exc) else exc.message,
            ) from exc

        if state.get("duplicate"):
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                "This assessment request was already accepted. Open the existing "
                "assessment instead of submitting it again.",
            )

        if not state.get("accepted"):
            raise ScanQuotaLocked(normalise(state))

        return {**normalise(state), "key": key}

    async def refund(self, user_id: str, key: str) -> None:
        """Best-effort: a refund failure must not mask the original error."""
        try:
            await self._repo.refund(user_id, key)
        except SupabaseError:
            return
