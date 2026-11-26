"""Quota test doubles.

The SQL state machine itself is exercised against PostgreSQL in
``backend/tests/sql/quota_check.mjs``. These doubles are for the service and
HTTP wiring tests: they record consumption, can be locked, and can fail.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import HTTPException, status


class AllowAllQuota:
    """Consumes without a limit; records every call for assertions."""

    def __init__(self) -> None:
        self.consumed: list[dict[str, Any]] = []
        self.refunded: list[str] = []
        self._counter = 0

    async def consume(
        self,
        user_id: str,
        *,
        route: str,
        request_id: str | None = None,
        workspace_id: str | None = None,
    ) -> dict[str, Any]:
        self._counter += 1
        self.consumed.append(
            {
                "user_id": user_id,
                "route": route,
                "request_id": request_id,
                "workspace_id": workspace_id,
            }
        )
        return {
            "limit": 3,
            "used": 0,
            "remaining": 3,
            "locked": False,
            "reset_at": None,
            "server_time": datetime.now(timezone.utc).isoformat(),
            "key": f"test:{self._counter}",
        }

    async def refund(self, user_id: str, key: str) -> None:
        self.refunded.append(key)

    async def allowance(self, user_id: str) -> dict[str, Any]:
        return {
            "limit": 3,
            "used": 0,
            "remaining": 3,
            "locked": False,
            "reset_at": None,
            "server_time": datetime.now(timezone.utc).isoformat(),
        }


class InMemoryQuota:
    """Mirror of the SQL rules for wiring tests, with an injectable clock.

    Not a substitute for the migration test: this exists so service tests can
    assert that a fourth acceptance is refused, that a duplicate key is refused,
    and that a refund restores the count.
    """

    LIMIT = 3
    WINDOW = timedelta(hours=12)

    def __init__(self, now=None) -> None:
        self.now = now or (lambda: datetime.now(timezone.utc))
        self._rows: dict[str, dict[str, Any]] = {}
        self._keys: dict[str, set[str]] = {}
        self.refunded: list[str] = []

    def _row(self, user_id: str) -> dict[str, Any]:
        row = self._rows.setdefault(
            user_id,
            {"used": 0, "exhausted_at": None, "reset_at": None},
        )
        if row["used"] >= self.LIMIT:
            exhausted = row["exhausted_at"] or self.now()
            row["exhausted_at"] = exhausted
            row["reset_at"] = exhausted + self.WINDOW
            if self.now() >= row["reset_at"]:
                row.update(used=0, exhausted_at=None, reset_at=None)
        return row

    def state(self, user_id: str) -> dict[str, Any]:
        row = self._row(user_id)
        return {
            "limit": self.LIMIT,
            "used": row["used"],
            "remaining": max(self.LIMIT - row["used"], 0),
            "locked": row["used"] >= self.LIMIT,
            "reset_at": row["reset_at"].isoformat() if row["reset_at"] else None,
            "server_time": self.now().isoformat(),
        }

    async def allowance(self, user_id: str) -> dict[str, Any]:
        return self.state(user_id)

    async def consume(
        self,
        user_id: str,
        *,
        key: str,
        route: str,
        workspace_id: str | None = None,
    ) -> dict[str, Any]:
        row = self._row(user_id)
        if key in self._keys.setdefault(user_id, set()):
            return {**self.state(user_id), "accepted": False, "duplicate": True}

        if row["used"] >= self.LIMIT:
            return {**self.state(user_id), "accepted": False, "duplicate": False}

        row["used"] += 1
        row["exhausted_at"] = self.now() if row["used"] >= self.LIMIT else None
        row["reset_at"] = (
            self.now() + self.WINDOW if row["used"] >= self.LIMIT else None
        )
        self._keys.setdefault(user_id, set()).add(key)
        return {
            **self.state(user_id),
            "accepted": True,
            "duplicate": False,
            "key": key,
        }

    async def refund(self, user_id: str, key: str) -> None:
        self.refunded.append(key)
        keys = self._keys.get(user_id, set())
        if key not in keys:
            return
        keys.discard(key)
        row = self._rows[user_id]
        row["used"] = max(row["used"] - 1, 0)
        row["exhausted_at"] = None if row["used"] < self.LIMIT else row["exhausted_at"]
        row["reset_at"] = None if row["used"] < self.LIMIT else row["reset_at"]


class LockedQuota:
    """A user whose three scans are used and whose window has not elapsed."""

    def __init__(self) -> None:
        self.reset_at = datetime.now(timezone.utc) + timedelta(hours=11, minutes=42)

    def state(self) -> dict[str, Any]:
        return {
            "limit": 3,
            "used": 3,
            "remaining": 0,
            "locked": True,
            "reset_at": self.reset_at.isoformat(),
            "server_time": datetime.now(timezone.utc).isoformat(),
        }

    async def allowance(self, user_id: str) -> dict[str, Any]:
        return self.state()

    async def consume(self, user_id: str, **_: Any) -> dict[str, Any]:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Your free scans are used. Your next 3 scans will be available in 11h 42m.",
        )

    async def refund(self, user_id: str, key: str) -> None:
        return


class FailingAfterConsumeQuota(AllowAllQuota):
    """Records the consume, lets the caller fail, and reports the refund."""

    pass
