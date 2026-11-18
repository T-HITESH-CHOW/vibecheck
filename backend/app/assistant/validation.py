"""Authorised, non-destructive validation requests.

This is the only place in the assistant that sends a request to a target, and it
is deliberately narrow:

* the caller must record explicit authorisation before an assessment is queued;
* a human must approve validation separately before any request is sent;
* only GET/HEAD, no body, no query string, no cookies, no credentials;
* targets must be on the assessment's allowlist and paths inside the allowed
  prefixes, after the same SSRF/DNS guard the URL scanner uses;
* a hard request budget and per-request timeout apply, and cancellation is
  checked between requests.

Every attempt — allowed or refused — is returned so it can be written to the
audit table.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Iterable, Mapping
from urllib.parse import urlsplit

from app.assessment.urlguard import URLGuardError, guard_url

SAFE_METHODS: tuple[str, ...] = ("GET", "HEAD")
MAX_TARGETS = 5
MAX_REQUESTS_LIMIT = 25
MAX_TIMEOUT_SECONDS = 10.0
DEFAULT_MAX_REQUESTS = 6
DEFAULT_TIMEOUT_SECONDS = 5.0
MAX_ALLOWED_PATHS = 10
HEADER_INTEREST = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "server",
    "x-powered-by",
)


class ScopeError(Exception):
    """A request falls outside the authorised scope, or the scope is malformed."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


@dataclass(frozen=True)
class Scope:
    targets: tuple[str, ...]
    allowed_paths: tuple[str, ...]
    max_requests: int
    timeout_seconds: float
    approved: bool = False

    def public(self) -> dict[str, Any]:
        return {
            "targets": list(self.targets),
            "allowed_paths": list(self.allowed_paths),
            "max_requests": self.max_requests,
            "timeout_seconds": self.timeout_seconds,
            "approved": self.approved,
        }


def parse_scope(raw: Mapping[str, Any] | None) -> Scope:
    """Validate a scope object from the API. Raises ScopeError with a usable message."""
    data = dict(raw or {})
    raw_targets = data.get("targets")
    if not isinstance(raw_targets, list) or not raw_targets:
        raise ScopeError(
            "Add at least one authorised target URL (scheme and host) to the scope."
        )
    if len(raw_targets) > MAX_TARGETS:
        raise ScopeError(f"At most {MAX_TARGETS} targets can be validated in one assessment.")

    targets: list[str] = []
    for entry in raw_targets:
        candidate = str(entry).strip()
        parts = urlsplit(candidate if "://" in candidate else f"https://{candidate}")
        if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
            raise ScopeError(f"{candidate!r} is not an http(s) URL with a hostname.")
        if parts.path not in {"", "/"} or parts.query or parts.fragment:
            raise ScopeError("Allowlist a scheme and host only, for example https://app.example.com.")
        origin = f"{parts.scheme.lower()}://{parts.netloc.lower()}"
        if origin not in targets:
            targets.append(origin)

    raw_paths = data.get("allowed_paths") or ["/"]
    if not isinstance(raw_paths, list):
        raise ScopeError("allowed_paths must be a list of path prefixes.")
    paths: list[str] = []
    for entry in raw_paths[:MAX_ALLOWED_PATHS]:
        path = str(entry).strip() or "/"
        if not path.startswith("/"):
            path = "/" + path
        if "?" in path or "#" in path or ".." in path:
            raise ScopeError("Allowed paths must be plain prefixes without queries or '..'.")
        if path not in paths:
            paths.append(path)
    if not paths:
        paths = ["/"]

    try:
        max_requests = int(data.get("max_requests", DEFAULT_MAX_REQUESTS))
    except (TypeError, ValueError) as exc:
        raise ScopeError("max_requests must be a number.") from exc
    if not 1 <= max_requests <= MAX_REQUESTS_LIMIT:
        raise ScopeError(f"max_requests must be between 1 and {MAX_REQUESTS_LIMIT}.")

    try:
        timeout = float(data.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS))
    except (TypeError, ValueError) as exc:
        raise ScopeError("timeout_seconds must be a number.") from exc
    if not 1.0 <= timeout <= MAX_TIMEOUT_SECONDS:
        raise ScopeError(f"timeout_seconds must be between 1 and {MAX_TIMEOUT_SECONDS}.")

    return Scope(
        targets=tuple(targets),
        allowed_paths=tuple(paths),
        max_requests=max_requests,
        timeout_seconds=timeout,
        approved=bool(data.get("approved", False)),
    )


def authorization_problem(authorization: Mapping[str, Any] | None) -> str | None:
    """Explicit ownership/authorisation is a precondition, not a checkbox in the UI only."""
    data = dict(authorization or {})
    statement = str(data.get("statement") or "").strip()
    if len(statement) < 20:
        return (
            "Record a written authorisation statement (at least 20 characters) naming who owns "
            "the target before an assessment can be queued."
        )
    if data.get("confirmed") is not True:
        return "The authorisation must be confirmed explicitly by the caller."
    if not data.get("confirmed_by"):
        return "The authorisation must record who confirmed it."
    return None


def plan_checks(scope: Scope) -> list[dict[str, str]]:
    """Build the request plan once, so the budget is visible before anything is sent."""
    plan: list[dict[str, str]] = []
    for target in scope.targets:
        for path in scope.allowed_paths:
            if len(plan) >= scope.max_requests:
                return plan
            plan.append(
                {
                    "method": "GET",
                    "url": f"{target}{path}",
                    "purpose": "Read response headers and status for a deterministic check.",
                }
            )
    return plan[: scope.max_requests]


def check_target(url: str, scope: Scope) -> str:
    """Return the guarded URL, or raise ScopeError explaining the refusal."""
    try:
        guarded = guard_url(url)
    except URLGuardError as exc:
        raise ScopeError(exc.message) from exc

    origin = f"{guarded.scheme}://{guarded.host}" + (
        "" if guarded.port in (80, 443) else f":{guarded.port}"
    )
    if origin not in scope.targets:
        raise ScopeError(f"{origin} is not on this assessment's allowlist.")
    path = urlsplit(guarded.normalized).path or "/"
    if not any(path.startswith(prefix) for prefix in scope.allowed_paths):
        raise ScopeError(f"{path} is outside the allowed path prefixes.")
    if "?" in guarded.normalized:
        raise ScopeError("Validation requests must not carry query parameters.")
    return guarded.normalized


def headers_of_interest(headers: Mapping[str, str]) -> dict[str, str]:
    lowered = {key.lower(): value for key, value in headers.items()}
    return {name: lowered[name] for name in HEADER_INTEREST if name in lowered}


async def run(
    scope: Scope,
    authorization: Mapping[str, Any] | None,
    *,
    is_cancelled: Callable[[], Awaitable[bool]] | None = None,
    transport: Any = None,
) -> dict[str, Any]:
    """Send at most ``scope.max_requests`` safe requests and record every attempt."""
    problem = authorization_problem(authorization)
    if problem:
        return {"status": "refused", "reason": problem, "requests": [], "refused": []}
    if not scope.approved:
        return {
            "status": "awaiting_approval",
            "reason": (
                "A human must approve validation requests for this assessment before anything is sent."
            ),
            "requests": [],
            "refused": [],
        }

    import httpx

    plan = plan_checks(scope)
    results: list[dict[str, Any]] = []
    refused: list[dict[str, Any]] = []
    deadline = time.monotonic() + max(1.0, scope.timeout_seconds * max(1, len(plan)))

    async with httpx.AsyncClient(
        timeout=httpx.Timeout(scope.timeout_seconds),
        follow_redirects=False,
        trust_env=False,
        transport=transport,
    ) as client:
        for entry in plan:
            if is_cancelled is not None and await is_cancelled():
                return {
                    "status": "cancelled",
                    "reason": "Validation stopped because the assessment was cancelled.",
                    "requests": results,
                    "refused": refused,
                }
            if time.monotonic() > deadline:
                refused.append(
                    {"url": entry["url"], "reason": "Validation time budget exhausted."}
                )
                break
            try:
                url = check_target(entry["url"], scope)
            except ScopeError as exc:
                refused.append({"url": entry["url"], "reason": exc.message})
                continue

            started = time.perf_counter()
            try:
                response = await client.request(
                    entry["method"],
                    url,
                    # No cookies, no credentials, no body, no custom parameters.
                    headers={"User-Agent": "VibeCheck-Validation/1.0"},
                )
            except Exception as exc:  # noqa: BLE001 - transport failures are data
                results.append(
                    {
                        "url": url,
                        "method": entry["method"],
                        "status": None,
                        "error": type(exc).__name__,
                        "elapsed_ms": round((time.perf_counter() - started) * 1000, 1),
                    }
                )
                continue

            results.append(
                {
                    "url": url,
                    "method": entry["method"],
                    "status": response.status_code,
                    "headers": headers_of_interest(response.headers),
                    "elapsed_ms": round((time.perf_counter() - started) * 1000, 1),
                    "body_bytes": len(response.content),
                }
            )

    return {"status": "completed", "reason": None, "requests": results, "refused": refused}


def observations(
    results: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Deterministic header observations from validated responses.

    These are computed from a response we actually received, so they are
    ``independently_verified`` — still not a scanner finding, and never an
    exploit claim.
    """
    from app.assessment.web import evaluate

    items: list[dict[str, Any]] = []
    for result in results:
        status = result.get("status")
        if not isinstance(status, int):
            continue
        url = str(result.get("url") or "")
        headers = result.get("headers") or {}
        try:
            found = evaluate(url, status, headers, urlsplit(url).scheme)
        except Exception:  # noqa: BLE001 - analysis must not break the assessment
            continue
        for finding in found:
            items.append(
                {
                    "category": "api_security",
                    "kind": "live_observation",
                    "classification": "independently_verified",
                    "title": finding.title,
                    "detail": finding.description,
                    "confidence": "high",
                    "severity": finding.severity,
                    "evidence_refs": [url],
                    "file_refs": [],
                    "remediation": finding.remediation,
                }
            )
    return items


__all__ = [
    "MAX_REQUESTS_LIMIT",
    "SAFE_METHODS",
    "Scope",
    "ScopeError",
    "authorization_problem",
    "check_target",
    "observations",
    "parse_scope",
    "plan_checks",
    "run",
]
