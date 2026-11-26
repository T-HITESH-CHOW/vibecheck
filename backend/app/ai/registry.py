"""Provider and model registry for the AI layer.

Everything here is declarative: the deployment says which providers exist, which
model ids they serve, what each model is allowed to do, and — only when the
operator knows it — what it costs. Nothing is inferred about a model. If a
capability or a price is not declared, it is reported as unknown rather than
guessed.

Credentials live in this process only. `public()` is the only view that ever
reaches the browser, and it carries a boolean `api_key_set`, never a key.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Iterable

from app.config import settings

#: Task types the orchestration layer can route. A model must declare one of
#: these before it can be selected for that task.
TASKS: tuple[str, ...] = (
    "finding_explanation",
    "finding_correlation",
    "code_review",
    "remediation",
    "report_generation",
    "executive_summary",
    "plan_refinement",
    "architecture_review",
    "deception_review",
    "detection_coverage",
)

TASK_TITLES = {
    "finding_explanation": "Finding explanation",
    "finding_correlation": "Finding correlation",
    "code_review": "Code review assistance",
    "remediation": "Remediation recommendation",
    "report_generation": "Security report section",
    "executive_summary": "Executive summary",
    "plan_refinement": "Assessment plan refinement",
    "architecture_review": "Application security design review",
    "deception_review": "Deception configuration review",
    "detection_coverage": "Detection coverage analysis",
}

LATENCY_TIERS = ("fast", "standard", "deep")


@dataclass(frozen=True)
class ModelSpec:
    provider: str
    id: str
    tasks: tuple[str, ...] = ()
    context_chars: int | None = None
    input_cost_per_mtok: float | None = None
    output_cost_per_mtok: float | None = None
    latency: str = "standard"
    declared: bool = True

    @property
    def key(self) -> str:
        return f"{self.provider}/{self.id}"

    def cost_usd(self, prompt_tokens: int, completion_tokens: int) -> float | None:
        """Cost of one call, or None when the deployment did not supply prices."""
        if self.input_cost_per_mtok is None and self.output_cost_per_mtok is None:
            return None
        prompt = (prompt_tokens or 0) / 1_000_000 * (self.input_cost_per_mtok or 0.0)
        completion = (completion_tokens or 0) / 1_000_000 * (self.output_cost_per_mtok or 0.0)
        return round(prompt + completion, 6)

    def as_public(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "model": self.id,
            "key": self.key,
            "tasks": list(self.tasks),
            "context_chars": self.context_chars,
            "pricing_known": self.input_cost_per_mtok is not None
            or self.output_cost_per_mtok is not None,
            "latency": self.latency,
        }


@dataclass(frozen=True)
class ProviderSpec:
    name: str
    base_url: str
    api_key: str
    models: tuple[ModelSpec, ...] = ()
    timeout_seconds: float = 30.0
    max_retries: int = 1
    source: str = "config"

    @property
    def configured(self) -> bool:
        return bool(self.base_url and self.api_key)

    def as_public(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "base_url": self.base_url,
            "api_key_set": bool(self.api_key),
            "timeout_seconds": self.timeout_seconds,
            "max_retries": self.max_retries,
            "source": self.source,
            "models": [model.as_public() for model in self.models],
        }


@dataclass
class Registry:
    providers: tuple[ProviderSpec, ...] = ()
    problems: list[str] = field(default_factory=list)

    def provider(self, name: str) -> ProviderSpec | None:
        return next((p for p in self.providers if p.name == name), None)

    def models(self) -> list[ModelSpec]:
        return [model for provider in self.providers for model in provider.models]

    def find(self, key: str) -> ModelSpec | None:
        return next((model for model in self.models() if model.key == key), None)

    def configured(self) -> bool:
        return any(provider.configured for provider in self.providers)

    def as_public(self) -> dict[str, Any]:
        return {
            "configured": self.configured(),
            "providers": [provider.as_public() for provider in self.providers],
            "models": [model.as_public() for model in self.models()],
            "tasks": [
                {"id": task, "title": TASK_TITLES.get(task, task)} for task in TASKS
            ],
            "problems": list(self.problems),
        }


def _as_float(value: Any) -> float | None:
    if value is None or value == "":
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if number >= 0 else None


def _slug(value: str) -> bool:
    return bool(value) and all(ch.isalnum() or ch in "-_." for ch in value) and len(value) <= 64


def _parse_model(raw: Any, provider: str, problems: list[str]) -> ModelSpec | None:
    if not isinstance(raw, dict):
        problems.append(f"{provider}: model entry is not an object")
        return None
    model_id = str(raw.get("id") or "").strip()
    if not model_id or len(model_id) > 160:
        problems.append(f"{provider}: model entry without a usable id")
        return None

    tasks_raw = raw.get("tasks")
    tasks: list[str] = []
    if isinstance(tasks_raw, list):
        for entry in tasks_raw:
            name = str(entry)
            if name not in TASKS:
                problems.append(f"{provider}/{model_id}: unknown task {name!r} ignored")
                continue
            if name not in tasks:
                tasks.append(name)
    elif tasks_raw is not None:
        problems.append(f"{provider}/{model_id}: tasks must be a list")

    latency = str(raw.get("latency") or "standard")
    if latency not in LATENCY_TIERS:
        problems.append(f"{provider}/{model_id}: unknown latency {latency!r}, using standard")
        latency = "standard"

    context = raw.get("context_chars")
    context_chars = int(context) if isinstance(context, (int, float)) and context > 0 else None

    return ModelSpec(
        provider=provider,
        id=model_id,
        tasks=tuple(tasks),
        context_chars=context_chars,
        input_cost_per_mtok=_as_float(raw.get("input_cost_per_mtok")),
        output_cost_per_mtok=_as_float(raw.get("output_cost_per_mtok")),
        latency=latency,
        declared=bool(tasks),
    )


def _parse_provider(raw: Any, problems: list[str], *, source: str) -> ProviderSpec | None:
    if not isinstance(raw, dict):
        problems.append("AI_PROVIDERS: entry is not an object")
        return None
    name = str(raw.get("name") or "").strip()
    if not _slug(name):
        problems.append("AI_PROVIDERS: provider name must be a short slug")
        return None

    base_url = str(raw.get("base_url") or "").strip().rstrip("/")
    if not base_url.startswith(("https://", "http://")):
        problems.append(f"{name}: base_url must be http(s)")
        return None

    api_key = str(raw.get("api_key") or "").strip()
    if not api_key:
        problems.append(f"{name}: api_key is empty")
        return None

    timeout = _as_float(raw.get("timeout_seconds")) or 30.0
    retries_raw = raw.get("max_retries", 1)
    try:
        retries = max(0, min(int(retries_raw), 3))
    except (TypeError, ValueError):
        retries = 1

    raw_models = raw.get("models")
    models: list[ModelSpec] = []
    if isinstance(raw_models, list):
        for entry in raw_models:
            model = _parse_model(entry, name, problems)
            if model:
                models.append(model)
    elif raw_models is not None:
        problems.append(f"{name}: models must be a list")

    return ProviderSpec(
        name=name,
        base_url=base_url,
        api_key=api_key,
        models=tuple(models),
        timeout_seconds=min(timeout, 120.0),
        max_retries=retries,
        source=source,
    )


def _legacy_omniroute(problems: list[str]) -> ProviderSpec | None:
    """The single-gateway deployment that predates the provider registry.

    Its task list is *not* guessed: it reproduces exactly what the application
    already did with this gateway (plan refinement and finding explanations).
    An operator can widen it with OMNIROUTE_TASKS.
    """
    base_url = settings.omniroute_base_url.rstrip("/")
    api_key = settings.omniroute_api_key
    if not base_url or not api_key:
        return None

    declared = settings.omniroute_tasks
    tasks = [task for task in declared if task in TASKS]
    for task in declared:
        if task not in tasks:
            problems.append(f"OMNIROUTE_TASKS: unknown task {task!r} ignored")

    model_id = settings.omniroute_default_model or "omniroute/auto"
    return ProviderSpec(
        name="omniroute",
        base_url=base_url,
        api_key=api_key,
        models=(
            ModelSpec(
                provider="omniroute",
                id=model_id,
                tasks=tuple(tasks),
                declared=bool(tasks),
            ),
        ),
        timeout_seconds=45.0,
        max_retries=1,
        source="omniroute",
    )


def load_registry(raw: str | None = None) -> Registry:
    """Build the registry from the deployment's configuration."""
    problems: list[str] = []
    providers: list[ProviderSpec] = []

    legacy = _legacy_omniroute(problems)
    if legacy:
        providers.append(legacy)

    payload = settings.ai_providers if raw is None else raw
    if payload.strip():
        try:
            parsed = json.loads(payload)
        except json.JSONDecodeError:
            problems.append("AI_PROVIDERS is not valid JSON; no extra provider was loaded")
            parsed = []
        if isinstance(parsed, list):
            for entry in parsed:
                provider = _parse_provider(entry, problems, source="config")
                if provider and not any(p.name == provider.name for p in providers):
                    providers.append(provider)
                elif provider:
                    problems.append(f"{provider.name}: duplicate provider name ignored")
        elif parsed:
            problems.append("AI_PROVIDERS must be a JSON array")

    return Registry(providers=tuple(providers), problems=problems)


def registry() -> Registry:
    """Registry for this process, rebuilt only when the process restarts."""
    global _REGISTRY
    if _REGISTRY is None:
        _REGISTRY = load_registry()
    return _REGISTRY


def reset_registry() -> None:
    global _REGISTRY
    _REGISTRY = None


_REGISTRY: Registry | None = None


def models_for(task: str, reg: Registry | None = None) -> list[ModelSpec]:
    reg = reg or registry()
    return [model for model in reg.models() if task in model.tasks]


def provider_names(models: Iterable[ModelSpec]) -> list[str]:
    return sorted({model.provider for model in models})


__all__ = [
    "LATENCY_TIERS",
    "TASKS",
    "TASK_TITLES",
    "ModelSpec",
    "ProviderSpec",
    "Registry",
    "load_registry",
    "models_for",
    "provider_names",
    "registry",
    "reset_registry",
]
