"""OpenAI-compatible chat transport with bounded retries and fallback.

Only headers carry credentials; nothing here logs a request body, a key or a
prompt. Failures are typed so the caller can tell "the key is wrong" (do not
retry, surface it) from "the provider is busy" (try the next candidate).
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from app.ai.registry import ModelSpec, ProviderSpec
from app.ai.routing import Candidate

RETRYABLE_STATUS = {408, 409, 425, 429, 500, 502, 503, 504}
MAX_BACKOFF_SECONDS = 4.0


class ProviderError(Exception):
    """A single provider call failed. The message never contains a credential."""

    def __init__(self, kind: str, message: str, *, status: int | None = None) -> None:
        super().__init__(message)
        self.kind = kind
        self.message = message
        self.status = status

    @property
    def retryable(self) -> bool:
        return self.kind in {"timeout", "network", "rate_limit", "server", "shape"}


@dataclass
class Completion:
    text: str
    model: str
    provider: str
    usage: dict[str, int] = field(default_factory=dict)
    latency_ms: int = 0


@dataclass
class Attempt:
    provider: str
    model: str
    ok: bool
    latency_ms: int
    status: int | None = None
    error_kind: str | None = None
    detail: str | None = None

    def as_public(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "model": self.model,
            "ok": self.ok,
            "latency_ms": self.latency_ms,
            "status": self.status,
            "error_kind": self.error_kind,
            "detail": self.detail,
        }


@dataclass
class Outcome:
    completion: Completion | None = None
    attempts: list[Attempt] = field(default_factory=list)
    degraded_reason: str | None = None

    @property
    def ok(self) -> bool:
        return self.completion is not None

    def as_public(self) -> dict[str, Any]:
        return {
            "used": (
                {
                    "provider": self.completion.provider,
                    "model": self.completion.model,
                    "latency_ms": self.completion.latency_ms,
                }
                if self.completion
                else None
            ),
            "attempts": [attempt.as_public() for attempt in self.attempts],
            "degraded_reason": self.degraded_reason,
        }


_CLIENT: httpx.AsyncClient | None = None


def _client(transport: httpx.AsyncBaseTransport | None = None) -> httpx.AsyncClient:
    global _CLIENT
    if transport is not None:
        return httpx.AsyncClient(transport=transport)
    if _CLIENT is None or _CLIENT.is_closed:
        _CLIENT = httpx.AsyncClient(limits=httpx.Limits(max_keepalive_connections=10))
    return _CLIENT


async def close_client() -> None:
    global _CLIENT
    if _CLIENT is not None and not _CLIENT.is_closed:
        await _CLIENT.aclose()
    _CLIENT = None


def _endpoint(base_url: str, path: str) -> str:
    """Accept both a gateway root and an OpenAI-style `/v1` base."""
    base = base_url.rstrip("/")
    if base.endswith("/v1"):
        return f"{base}{path}"
    return f"{base}/v1{path}"


def _shape_error(payload: Any) -> ProviderError:
    return ProviderError("shape", "The provider response did not match the chat-completions shape.")


async def list_models(
    provider: ProviderSpec,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Ask the provider what it serves. Discovery only; no capability guesses."""
    try:
        response = await _client(transport).get(
            _endpoint(provider.base_url, "/models"),
            headers={"Authorization": f"Bearer {provider.api_key}"},
            timeout=min(provider.timeout_seconds, 15.0),
        )
    except httpx.TimeoutException:
        return {"reachable": False, "detail": "The models request timed out.", "models": []}
    except httpx.HTTPError as exc:
        return {
            "reachable": False,
            "detail": f"The models request failed ({type(exc).__name__}).",
            "models": [],
        }

    if response.status_code in {401, 403}:
        return {
            "reachable": True,
            "detail": "The provider rejected the stored credential.",
            "status": response.status_code,
            "models": [],
        }
    if response.status_code >= 400:
        return {
            "reachable": False,
            "detail": f"The provider answered {response.status_code}.",
            "status": response.status_code,
            "models": [],
        }

    try:
        payload = response.json()
    except ValueError:
        return {"reachable": True, "detail": "The models response was not JSON.", "models": []}

    entries = payload.get("data") if isinstance(payload, dict) else None
    models = [
        str(item.get("id"))
        for item in (entries or [])
        if isinstance(item, dict) and item.get("id")
    ][:200]
    return {
        "reachable": True,
        "status": response.status_code,
        "models": models,
        "detail": f"{len(models)} model(s) reported by the provider.",
    }


async def chat(
    provider: ProviderSpec,
    model: ModelSpec,
    *,
    system: str,
    user: str,
    max_tokens: int,
    expect_json: bool = True,
    transport: httpx.AsyncBaseTransport | None = None,
) -> Completion:
    """One chat completion, retried only for transient failures."""
    body: dict[str, Any] = {
        "model": model.id,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "temperature": 0.2,
        "max_tokens": max_tokens,
    }
    if expect_json:
        body["response_format"] = {"type": "json_object"}

    headers = {
        "Authorization": f"Bearer {provider.api_key}",
        "Content-Type": "application/json",
    }
    url = _endpoint(provider.base_url, "/chat/completions")

    last: ProviderError | None = None
    for attempt in range(provider.max_retries + 1):
        started = time.perf_counter()
        try:
            response = await _client(transport).post(
                url, headers=headers, json=body, timeout=provider.timeout_seconds
            )
        except httpx.TimeoutException:
            last = ProviderError("timeout", f"{provider.name} did not answer in time.")
        except httpx.HTTPError as exc:
            last = ProviderError(
                "network", f"{provider.name} request failed ({type(exc).__name__})."
            )
        else:
            if response.status_code in {401, 403}:
                # Wrong credential: retrying cannot help and would delay the user.
                raise ProviderError(
                    "auth",
                    f"{provider.name} rejected the stored credential.",
                    status=response.status_code,
                )
            if response.status_code in RETRYABLE_STATUS:
                last = ProviderError(
                    "rate_limit" if response.status_code == 429 else "server",
                    f"{provider.name} answered {response.status_code}.",
                    status=response.status_code,
                )
            elif response.status_code >= 400:
                raise ProviderError(
                    "request",
                    f"{provider.name} rejected the request with {response.status_code}.",
                    status=response.status_code,
                )
            else:
                return _parse_completion(response, provider, model, started)

        if attempt < provider.max_retries:
            await asyncio.sleep(min(0.5 * (2**attempt), MAX_BACKOFF_SECONDS))

    raise last or ProviderError("network", f"{provider.name} could not be reached.")


def _parse_completion(
    response: httpx.Response,
    provider: ProviderSpec,
    model: ModelSpec,
    started: float,
) -> Completion:
    try:
        payload = response.json()
    except ValueError as exc:
        raise _shape_error(None) from exc

    if not isinstance(payload, dict):
        raise _shape_error(payload)

    choices = payload.get("choices")
    if not isinstance(choices, list) or not choices:
        raise _shape_error(payload)
    first = choices[0]
    if not isinstance(first, dict):
        raise _shape_error(payload)

    message = first.get("message")
    text = message.get("content") if isinstance(message, dict) else None
    if not isinstance(text, str) or not text.strip():
        raise ProviderError("shape", "The provider returned an empty completion.")

    usage_raw = payload.get("usage")
    usage: dict[str, int] = {}
    if isinstance(usage_raw, dict):
        for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
            value = usage_raw.get(key)
            if isinstance(value, int) and value >= 0:
                usage[key] = value

    return Completion(
        text=text,
        model=str(payload.get("model") or model.id),
        provider=provider.name,
        usage=usage,
        latency_ms=int((time.perf_counter() - started) * 1000),
    )


async def route_and_complete(
    plan: Any,
    reg: Any,
    *,
    system: str,
    user: str,
    max_tokens: int,
    transport: httpx.AsyncBaseTransport | None = None,
) -> Outcome:
    """Try each candidate of a routing plan in order; first usable answer wins."""
    outcome = Outcome()
    if not plan.available:
        outcome.degraded_reason = "No model is routed for this task."
        return outcome

    for candidate in plan.candidates:
        provider = reg.provider(candidate.model.provider)
        if provider is None or not provider.configured:
            outcome.attempts.append(
                Attempt(
                    provider=candidate.model.provider,
                    model=candidate.model.id,
                    ok=False,
                    latency_ms=0,
                    error_kind="unconfigured",
                    detail="Provider is no longer configured.",
                )
            )
            continue

        started = time.perf_counter()
        try:
            completion = await chat(
                provider,
                candidate.model,
                system=system,
                user=user,
                max_tokens=max_tokens,
                transport=transport,
            )
        except ProviderError as exc:
            outcome.attempts.append(
                Attempt(
                    provider=provider.name,
                    model=candidate.model.id,
                    ok=False,
                    latency_ms=int((time.perf_counter() - started) * 1000),
                    status=exc.status,
                    error_kind=exc.kind,
                    detail=exc.message,
                )
            )
            if exc.kind == "auth":
                # A bad key is a configuration problem: stop instead of burning
                # the fallback chain on the same mistake.
                outcome.degraded_reason = exc.message
                return outcome
            outcome.degraded_reason = exc.message
            continue

        outcome.attempts.append(
            Attempt(
                provider=provider.name,
                model=candidate.model.id,
                ok=True,
                latency_ms=completion.latency_ms,
            )
        )
        outcome.completion = completion
        outcome.degraded_reason = None
        return outcome

    return outcome


__all__ = [
    "Attempt",
    "Completion",
    "Outcome",
    "ProviderError",
    "chat",
    "close_client",
    "list_models",
    "route_and_complete",
]
