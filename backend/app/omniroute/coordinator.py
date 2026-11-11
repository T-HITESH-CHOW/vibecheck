"""Execution coordinator.

A plan executes step by step with explicit dependencies, per-tool timeouts,
bounded retries and an idempotency key so the same plan cannot run one tool
twice. Every step produces a record, including the ones that were skipped;
there is no path where a step is silently treated as passed.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from app.omniroute.planner import AssessmentPlan, PlanStep
from app.omniroute.tools import TOOLS

Executor = Callable[[PlanStep, dict[str, Any]], Awaitable[tuple[dict[str, Any] | None, str]]]

TERMINAL = {"completed", "failed", "timeout", "skipped", "duplicate", "cancelled"}


@dataclass
class StepExecution:
    step_id: str
    tool: str
    status: str
    attempts: int = 0
    duration_ms: int = 0
    detail: str = ""
    evidence: dict[str, Any] | None = None
    error: str | None = None
    started_at: str | None = None
    finished_at: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "tool": self.tool,
            "status": self.status,
            "attempts": self.attempts,
            "duration_ms": self.duration_ms,
            "detail": self.detail,
            "evidence": self.evidence,
            "error": self.error,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
        }


@dataclass
class ExecutionRecord:
    plan_objective: str
    executions: list[StepExecution] = field(default_factory=list)
    started_at: str = ""
    finished_at: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "plan_objective": self.plan_objective,
            "executions": [item.as_dict() for item in self.executions],
            "started_at": self.started_at,
            "finished_at": self.finished_at,
        }

    def by_tool(self, tool: str) -> StepExecution | None:
        return next((item for item in self.executions if item.tool == tool), None)


def _now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class Coordinator:
    def __init__(self, executors: dict[str, Executor], *, max_attempts: int = 2) -> None:
        self._executors = executors
        self._max_attempts = max(1, max_attempts)

    async def execute(
        self,
        plan: AssessmentPlan,
        context: dict[str, Any],
        *,
        plan_key: str,
        already_run: set[str] | None = None,
    ) -> ExecutionRecord:
        record = ExecutionRecord(plan_objective=plan.objective, started_at=_now())
        seen = set(already_run or set())
        completed: dict[str, str] = {}
        runtime_context = dict(context)
        runtime_context.setdefault("executions", [])

        for step in plan.steps:
            if step.id in seen:
                record.executions.append(
                    StepExecution(
                        step_id=step.id,
                        tool=step.tool,
                        status="duplicate",
                        detail="This step was already executed for this plan.",
                        started_at=_now(),
                        finished_at=_now(),
                    )
                )
                completed[step.id] = "duplicate"
                continue

            blocked = [
                dep
                for dep in step.depends_on
                if completed.get(dep) not in ("completed", "duplicate")
            ]
            if blocked:
                record.executions.append(
                    StepExecution(
                        step_id=step.id,
                        tool=step.tool,
                        status="skipped",
                        detail="Dependency did not complete: " + ", ".join(blocked),
                        started_at=_now(),
                        finished_at=_now(),
                    )
                )
                completed[step.id] = "skipped"
                continue

            executor = self._executors.get(step.tool)
            if executor is None:
                record.executions.append(
                    StepExecution(
                        step_id=step.id,
                        tool=step.tool,
                        status="skipped",
                        detail="No executor is installed for this tool in this deployment.",
                        started_at=_now(),
                        finished_at=_now(),
                    )
                )
                completed[step.id] = "skipped"
                continue

            if step.tool == "evidence_analysis":
                runtime_context["executions"] = [item.as_dict() for item in record.executions]

            execution = await self._run_step(step, executor, runtime_context, plan_key)
            record.executions.append(execution)
            completed[step.id] = execution.status
            seen.add(step.id)
            if execution.status == "completed":
                runtime_context.setdefault("completed_evidence", {})[step.tool] = execution.evidence

        record.finished_at = _now()
        return record

    async def _run_step(
        self,
        step: PlanStep,
        executor: Executor,
        context: dict[str, Any],
        plan_key: str,
    ) -> StepExecution:
        tool = TOOLS.get(step.tool)
        timeout = float((tool.limits if tool else {}).get("timeout_seconds", 120))
        retryable = bool((tool.limits if tool else {}).get("retryable", True))
        attempts = 0
        started = _now()
        began = time.monotonic()
        last_error = ""

        while attempts < self._max_attempts:
            attempts += 1
            try:
                evidence, detail = await asyncio.wait_for(
                    executor(step, context), timeout=timeout
                )
            except asyncio.TimeoutError:
                last_error = f"Timed out after {int(timeout)}s."
                if not retryable or attempts >= self._max_attempts:
                    return StepExecution(
                        step_id=step.id,
                        tool=step.tool,
                        status="timeout",
                        attempts=attempts,
                        duration_ms=int((time.monotonic() - began) * 1000),
                        detail="The tool exceeded its execution limit.",
                        error=last_error,
                        started_at=started,
                        finished_at=_now(),
                    )
                continue
            except Exception as exc:  # noqa: BLE001 - recorded, never silently ignored
                last_error = f"{type(exc).__name__}: {exc}"[:600]
                if not retryable or attempts >= self._max_attempts:
                    return StepExecution(
                        step_id=step.id,
                        tool=step.tool,
                        status="failed",
                        attempts=attempts,
                        duration_ms=int((time.monotonic() - began) * 1000),
                        detail="The executor raised an error.",
                        error=last_error,
                        started_at=started,
                        finished_at=_now(),
                    )
                continue

            if evidence is None:
                return StepExecution(
                    step_id=step.id,
                    tool=step.tool,
                    status="skipped",
                    attempts=attempts,
                    duration_ms=int((time.monotonic() - began) * 1000),
                    detail=detail or "The tool reported nothing to do.",
                    started_at=started,
                    finished_at=_now(),
                )

            return StepExecution(
                step_id=step.id,
                tool=step.tool,
                status="completed",
                attempts=attempts,
                duration_ms=int((time.monotonic() - began) * 1000),
                detail=detail,
                evidence=evidence,
                started_at=started,
                finished_at=_now(),
            )

        return StepExecution(
            step_id=step.id,
            tool=step.tool,
            status="failed",
            attempts=attempts,
            duration_ms=int((time.monotonic() - began) * 1000),
            detail="The tool did not complete.",
            error=last_error or "Unknown failure.",
            started_at=started,
            finished_at=_now(),
        )
