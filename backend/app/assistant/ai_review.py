"""Model-assisted design review, routed through OmniRoute.

One call per security category, so a single failure or a badly behaved model
cannot damage the whole assessment. Every answer is:

* grounded — cited file paths must exist in the snapshot or they are dropped;
* labelled — ``ai_hypothesis`` / ``needs_human_verification``, never confirmed;
* bounded — payload size, token budget and a per-call deadline;
* non-fatal — a missing provider, timeout or invalid JSON leaves the
  deterministic review untouched.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any, Callable

from app.ai import gateway
from app.ai.analysis import system_prompt, validate_output
from app.ai.registry import Registry, registry as default_registry
from app.ai.routing import parse_overrides, plan_task
from app.assistant.review import (
    AI_HYPOTHESIS,
    NEEDS_VERIFICATION,
    ArchitectureProfile,
    build_design_payload,
)
from app.autofix.context import redact_code
from app.config import settings

TASK = "architecture_review"
MAX_CATEGORIES = 8


async def review_category(
    profile: ArchitectureProfile,
    category: dict[str, Any],
    read_file: Callable[[str], str | None],
    *,
    reg: Registry | None = None,
    transport: Any = None,
) -> dict[str, Any]:
    """Run one design question. Returns a result envelope; never raises."""
    reg = reg or default_registry()
    overrides, problems = parse_overrides()
    plan = plan_task(TASK, reg=reg, overrides=overrides, problems=problems)
    if not plan.available:
        return {
            "status": "skipped",
            "category": category["key"],
            "reason": "; ".join(plan.problems) or "No model is routed for design review.",
            "items": [],
            "routing": plan.as_public(),
        }

    payload = build_design_payload(profile, category, read_file, redact=redact_code)
    allowed_paths = set(payload.get("allowed_evidence_refs") or [])

    try:
        outcome = await asyncio.wait_for(
            gateway.route_and_complete(
                plan,
                reg,
                system=system_prompt(TASK),
                user=json.dumps({key: value for key, value in payload.items() if key != "allowed_evidence_refs"}),
                max_tokens=min(settings.ai_max_tokens, 900),
                transport=transport,
            ),
            timeout=settings.ai_job_timeout_seconds,
        )
    except asyncio.TimeoutError:
        return {
            "status": "failed",
            "category": category["key"],
            "reason": "The provider did not answer before the design-review deadline.",
            "items": [],
        }

    if not outcome.ok or outcome.completion is None:
        return {
            "status": "failed",
            "category": category["key"],
            "reason": outcome.degraded_reason or "No provider produced an answer.",
            "items": [],
            "attempts": [attempt.as_public() for attempt in outcome.attempts],
        }

    completion = outcome.completion
    try:
        result = validate_output(
            TASK,
            completion.text,
            evidence_ids=allowed_paths,
            finding_ids=set(),
        )
    except ValueError as exc:
        return {
            "status": "failed",
            "category": category["key"],
            "reason": f"The model answer was rejected: {exc}",
            "items": [],
            "provider": completion.provider,
            "model": completion.model,
        }

    items: list[dict[str, Any]] = []
    questions = [str(entry) for entry in result.get("review_questions") or []][:8]
    for observation in result.get("observations") or []:
        items.append(
            {
                "category": category["key"],
                "kind": "ai_observation",
                "classification": AI_HYPOTHESIS,
                "verification": NEEDS_VERIFICATION,
                "title": _title(observation),
                "detail": (
                    f"{observation}\n\nThis is a hypothesis from a model reading redacted file "
                    "excerpts. It requires human verification before it is treated as a "
                    "vulnerability."
                ),
                "confidence": result.get("confidence"),
                "evidence_refs": list(result.get("evidence_refs") or []),
                "file_refs": list(result.get("evidence_refs") or []),
            }
        )
    if questions:
        items.append(
            {
                "category": category["key"],
                "kind": "review_question",
                "classification": NEEDS_VERIFICATION,
                "verification": NEEDS_VERIFICATION,
                "title": f"Questions for {category['title'].lower()}",
                "detail": "\n".join(f"- {question}" for question in questions),
                "confidence": result.get("confidence"),
                "evidence_refs": list(result.get("evidence_refs") or []),
                "file_refs": list(result.get("evidence_refs") or []),
            }
        )

    usage = completion.usage or {}
    return {
        "status": "completed",
        "category": category["key"],
        "items": items,
        "summary": result.get("summary"),
        "provider": completion.provider,
        "model": completion.model,
        "latency_ms": completion.latency_ms,
        "usage": {
            "prompt_tokens": usage.get("prompt_tokens"),
            "completion_tokens": usage.get("completion_tokens"),
        },
        "labels": result.get("labels"),
        "unsupported_refs": result.get("unsupported_refs") or [],
    }


def _title(text: str, limit: int = 140) -> str:
    first = str(text).strip().splitlines()[0] if str(text).strip() else "Design observation"
    clean = first.rstrip(".")
    return clean[:limit] + ("…" if len(clean) > limit else "")


async def review(
    profile: ArchitectureProfile,
    categories: list[dict[str, Any]],
    read_file: Callable[[str], str | None],
    *,
    reg: Registry | None = None,
    transport: Any = None,
    is_cancelled: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    """Sequential, budget-bounded set of design reviews."""
    results: list[dict[str, Any]] = []
    for category in categories[:MAX_CATEGORIES]:
        if is_cancelled is not None and await is_cancelled():
            results.append(
                {"status": "cancelled", "category": category["key"], "items": []}
            )
            break
        results.append(
            await review_category(
                profile, category, read_file, reg=reg, transport=transport
            )
        )
    return {
        "results": results,
        "items": [item for result in results for item in result.get("items", [])],
        "completed": sum(1 for result in results if result["status"] == "completed"),
        "skipped": sum(1 for result in results if result["status"] == "skipped"),
        "failed": sum(1 for result in results if result["status"] == "failed"),
    }


__all__ = ["MAX_CATEGORIES", "TASK", "review", "review_category"]
