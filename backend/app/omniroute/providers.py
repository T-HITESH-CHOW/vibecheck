"""AI provider abstraction.

Nothing in OmniRoute requires a model. `NullProvider` is the default and the
deterministic planner runs on its own. `OmniRouteProvider` sends only project
metadata — technologies, tool ids, requirement titles and changed file paths —
never file contents. Callers must opt in per request.
"""

from __future__ import annotations

import json
from typing import Any, Protocol

from app.ai.omniroute import OmniRoute, OmniRouteError

PLAN_PROMPT_VERSION = "omniroute-plan-v2"

SYSTEM_PROMPT = """You refine a security assessment plan.
Reply with JSON only: {"order": ["<tool id>", ...], "notes": ["<short note>"]}.
Rules:
- Use only the tool ids supplied. Never invent a tool.
- Keep every tool id you are given, at most once.
- Never claim a check has run, and never state a finding.
- A note must explain a selection using the supplied metadata only."""


class AIProvider(Protocol):
    name: str

    @property
    def configured(self) -> bool:  # pragma: no cover - protocol attribute
        ...

    async def refine_plan(
        self, candidates: list[str], context: dict[str, Any]
    ) -> tuple[list[str], list[str], str]:  # pragma: no cover - protocol method
        ...


class NullProvider:
    """Deterministic default: no model is consulted."""

    name = "deterministic"

    @property
    def configured(self) -> bool:
        return False

    async def refine_plan(
        self, candidates: list[str], context: dict[str, Any]
    ) -> tuple[list[str], list[str], str]:
        return [], [], "No model was consulted; the deterministic plan was used."


class OmniRouteProvider:
    """OmniRoute-backed provider with strict output validation."""

    name = "omniroute"

    def __init__(self, client: OmniRoute | None = None) -> None:
        self._client = client or OmniRoute()

    @property
    def configured(self) -> bool:
        return self._client.configured

    async def refine_plan(
        self, candidates: list[str], context: dict[str, Any]
    ) -> tuple[list[str], list[str], str]:
        if not self.configured or not candidates:
            return [], [], "OmniRoute is not configured; the deterministic plan was used."

        payload = {
            "tools": candidates,
            "technologies": context.get("technologies", []),
            "frameworks": context.get("frameworks", []),
            "requirement_titles": context.get("requirement_titles", []),
            "changed_files": context.get("changed_files", [])[:40],
            "has_source": bool(context.get("has_source")),
        }

        try:
            completion = await self._client.complete(SYSTEM_PROMPT, json.dumps(payload), max_tokens=500)
            body = json.loads(completion.text)
        except (OmniRouteError, json.JSONDecodeError) as exc:
            return [], [], f"Model plan unavailable ({exc}); the deterministic plan was used."

        if not isinstance(body, dict):
            return [], [], "Model plan was not an object; the deterministic plan was used."

        order_input = body.get("order")
        order: list[str] = []
        rejected: list[str] = []
        if isinstance(order_input, list):
            for entry in order_input:
                if not isinstance(entry, str) or entry not in candidates:
                    rejected.append(str(entry)[:40])
                    continue
                if entry in order:
                    rejected.append(f"duplicate:{entry}")
                    continue
                order.append(entry)

        notes = [
            str(note)[:240]
            for note in (body.get("notes") or [])
            if isinstance(note, str) and note.strip()
        ][:6]

        # Any candidate the model dropped is appended in deterministic order, so
        # the model can reorder but never remove a permitted check.
        missing = [tool for tool in candidates if tool not in order]
        order.extend(missing)

        detail = f"model={completion.model}; prompt_version={PLAN_PROMPT_VERSION}"
        if rejected:
            detail += "; rejected=" + ",".join(rejected)
        return order, notes, detail


def provider_for(*, allow_model: bool) -> AIProvider:
    if allow_model:
        return OmniRouteProvider()
    return NullProvider()
