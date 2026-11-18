"""Task routing.

The router answers: for this task, which declared models may run, in which
order, and why did the others not qualify? It selects only from the registry —
a model id that no provider declared can never be chosen, and a model that did
not declare the task is skipped rather than assumed capable.

Ordering is deterministic: an explicit operator preference wins; otherwise
declared latency tier, then known cost, then the model key. Nothing here spends
money on its own.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from app.ai.registry import (
    LATENCY_TIERS,
    TASKS,
    ModelSpec,
    Registry,
    registry as default_registry,
)
from app.config import settings

STRATEGY_EXPLICIT = "explicit-override"
STRATEGY_DECLARED = "declared-capability"

_TIER_RANK = {name: index for index, name in enumerate(LATENCY_TIERS)}


@dataclass(frozen=True)
class Candidate:
    model: ModelSpec
    reason: str

    def as_public(self) -> dict[str, Any]:
        return {
            "provider": self.model.provider,
            "model": self.model.id,
            "key": self.model.key,
            "reason": self.reason,
            "latency": self.model.latency,
            "pricing_known": self.model.input_cost_per_mtok is not None
            or self.model.output_cost_per_mtok is not None,
        }


@dataclass
class RoutingPlan:
    task: str
    strategy: str
    candidates: list[Candidate] = field(default_factory=list)
    skipped: list[dict[str, str]] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    @property
    def available(self) -> bool:
        return bool(self.candidates)

    def as_public(self) -> dict[str, Any]:
        return {
            "task": self.task,
            "strategy": self.strategy,
            "available": self.available,
            "candidates": [candidate.as_public() for candidate in self.candidates],
            "skipped": self.skipped,
            "problems": self.problems,
        }


def _sort_key(model: ModelSpec) -> tuple[int, int, float, str]:
    """Latency tier, then known pricing, then cheapest known input cost, then key."""
    rank = _TIER_RANK.get(model.latency, _TIER_RANK["standard"])
    pricing_known = 0 if model.input_cost_per_mtok is not None else 1
    cost = model.input_cost_per_mtok if model.input_cost_per_mtok is not None else float("inf")
    return (rank, pricing_known, cost, model.key)


def parse_overrides(raw: str | None = None) -> tuple[dict[str, list[str]], list[str]]:
    """`AI_ROUTING` is a JSON object of task -> ordered ["provider/model"]."""
    payload = settings.ai_routing if raw is None else raw
    problems: list[str] = []
    if not payload.strip():
        return {}, problems

    try:
        parsed = json.loads(payload)
    except json.JSONDecodeError:
        return {}, ["AI_ROUTING is not valid JSON; declared capabilities are used"]

    if not isinstance(parsed, dict):
        return {}, ["AI_ROUTING must be a JSON object"]

    overrides: dict[str, list[str]] = {}
    for task, entries in parsed.items():
        if task not in TASKS:
            problems.append(f"AI_ROUTING: unknown task {task!r} ignored")
            continue
        if not isinstance(entries, list):
            problems.append(f"AI_ROUTING[{task}]: must be a list of provider/model keys")
            continue
        keys: list[str] = []
        for entry in entries:
            key = str(entry).strip()
            if not key:
                continue
            if "/" not in key:
                problems.append(f"AI_ROUTING[{task}]: {key!r} is not provider/model")
                continue
            if key not in keys:
                keys.append(key)
        if keys:
            overrides[task] = keys
    return overrides, problems


def plan_task(
    task: str,
    *,
    reg: Registry | None = None,
    overrides: dict[str, list[str]] | None = None,
    problems: list[str] | None = None,
) -> RoutingPlan:
    if task not in TASKS:
        return RoutingPlan(task=task, strategy=STRATEGY_DECLARED, problems=[f"Unknown task {task!r}."])

    reg = reg or default_registry()
    overrides = overrides if overrides is not None else {}
    plan = RoutingPlan(task=task, strategy=STRATEGY_DECLARED, problems=list(problems or []))
    if not reg.providers:
        plan.problems.append("No AI provider is configured.")
        return plan

    explicit = overrides.get(task)
    if explicit:
        plan.strategy = STRATEGY_EXPLICIT
        for key in explicit:
            model = reg.find(key)
            if model is None:
                plan.skipped.append({"model": key, "reason": "not declared by any provider"})
                continue
            provider = reg.provider(model.provider)
            if provider is None or not provider.configured:
                plan.skipped.append({"model": key, "reason": "provider is not configured"})
                continue
            plan.candidates.append(
                Candidate(model=model, reason="operator preference (AI_ROUTING)")
            )
        return plan

    for model in sorted(reg.models(), key=_sort_key):
        if task not in model.tasks:
            plan.skipped.append(
                {"model": model.key, "reason": f"did not declare {task}"}
            )
            continue
        provider = reg.provider(model.provider)
        if provider is None or not provider.configured:
            plan.skipped.append(
                {"model": model.key, "reason": "provider is not configured"}
            )
            continue
        plan.candidates.append(
            Candidate(model=model, reason=f"declared {task}; latency {model.latency}")
        )

    return plan


def routing_table(reg: Registry | None = None) -> dict[str, Any]:
    reg = reg or default_registry()
    overrides, problems = parse_overrides()
    return {
        "configured": reg.configured(),
        "tasks": [
            plan_task(task, reg=reg, overrides=overrides, problems=problems).as_public()
            for task in TASKS
        ],
        "problems": list(reg.problems) + problems,
    }


__all__ = [
    "Candidate",
    "STRATEGY_DECLARED",
    "STRATEGY_EXPLICIT",
    "RoutingPlan",
    "parse_overrides",
    "plan_task",
    "routing_table",
]
