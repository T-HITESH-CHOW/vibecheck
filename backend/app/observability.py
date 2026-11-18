"""Request timing.

Every response carries `X-Request-ID` and a `Server-Timing` header, and one log
line records the method, path, status and duration. The browser API client sends
the same id back, so a slow click and its backend work can be correlated without
logging payloads, tokens or source code.
"""

from __future__ import annotations

import logging
import time
import uuid

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

logger = logging.getLogger("vibecheck.http")

SLOW_REQUEST_SECONDS = 1.0

# The client may supply its own id so a single click maps to one backend call.
# Anything that is not a short, safe token is replaced rather than trusted.
_SAFE_ID = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")


def _request_id(request: Request) -> str:
    supplied = request.headers.get("x-request-id", "")
    if supplied and 8 <= len(supplied) <= 64 and set(supplied) <= _SAFE_ID:
        return supplied
    return uuid.uuid4().hex


class TimingMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):  # type: ignore[no-untyped-def]
        request_id = _request_id(request)
        request.state.request_id = request_id
        started = time.perf_counter()
        try:
            response: Response = await call_next(request)
        except Exception:
            elapsed_ms = (time.perf_counter() - started) * 1000
            logger.exception(
                "request failed method=%s path=%s request_id=%s duration_ms=%.1f",
                request.method,
                request.url.path,
                request_id,
                elapsed_ms,
            )
            raise

        elapsed = time.perf_counter() - started
        response.headers["X-Request-ID"] = request_id
        response.headers["Server-Timing"] = f"app;dur={elapsed * 1000:.1f}"

        log = logger.warning if elapsed >= SLOW_REQUEST_SECONDS else logger.info
        log(
            "request method=%s path=%s status=%s duration_ms=%.1f request_id=%s",
            request.method,
            request.url.path,
            response.status_code,
            elapsed * 1000,
            request_id,
        )
        return response
