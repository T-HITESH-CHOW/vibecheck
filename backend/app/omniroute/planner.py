"""Assessment planning.

The deterministic plan is the product default: framework detection, contract
mapping, then every check the router considers compatible and permitted.
A model may only *reorder* those tool steps and add short reasons — it can
never introduce a tool, remove a required check, or claim a result.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from app.omniroute.providers import AIProvider, provider_for
from app.omniroute.router import CATEGORY_TOOLS, route
from app.omniroute.tools import TOOLS


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


@dataclass
class AssessmentRequest:
    objective: str = "Assess the approved security contract."
    project_id: str | None = None
    contract_version_id: str | None = None
    technologies: list[str] = field(default_factory=list)
    frameworks: list[str] = field(default_factory=list)
    file_count: int = 0
    has_lockfiles: bool = False
    changed_files: list[str] = field(default_factory=list)
    requirements: list[dict[str, Any]] = field(default_factory=list)
    has_source: bool = True
    has_target_url: bool = False
    permitted_permissions: set[str] = field(default_factory=set)
    allow_model: bool = False

    @property
    def categories(self) -> list[str]:
        seen: list[str] = []
        for requirement in self.requirements:
            category = str(requirement.get("category") or "")
            if category and category not in seen:
                seen.append(category)
        return seen


@dataclass
class PlanStep:
    id: str
    tool: str
    category: str
    reason: str
    required: bool = True
    depends_on: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tool": self.tool,
            "category": self.category,
            "reason": self.reason,
            "required": self.required,
            "depends_on": self.depends_on,
            "available": TOOLS[self.tool].available()[0] if self.tool in TOOLS else False,
        }


@dataclass
class AssessmentPlan:
    objective: str
    steps: list[PlanStep]
    source: str = "deterministic"
    notes: list[str] = field(default_factory=list)
    rejected: list[str] = field(default_factory=list)
    unsupported: list[dict[str, str]] = field(default_factory=list)
    skipped: list[dict[str, str]] = field(default_factory=list)
    requirement_keys: list[str] = field(default_factory=list)
    changed_files: list[str] = field(default_factory=list)
    generated_at: str = field(default_factory=_now)
    model_detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "objective": self.objective,
            "steps": [step.as_dict() for step in self.steps],
            "source": self.source,
            "notes": self.notes,
            "rejected": self.rejected,
            "unsupported": self.unsupported,
            "skipped": self.skipped,
            "requirement_keys": self.requirement_keys,
            "changed_files": self.changed_files,
            "generated_at": self.generated_at,
            "model_detail": self.model_detail,
        }


def _requirement_reason(tool_id: str, requirements: list[dict[str, Any]]) -> str:
    keys = [
        str(requirement.get("key") or requirement.get("title") or "requirement")
        for requirement in requirements
        if tool_id in CATEGORY_TOOLS.get(str(requirement.get("category") or ""), ())
    ]
    if keys:
        return f"Covers {', '.join(sorted(set(keys))[:4])} from the approved contract."
    return TOOLS[tool_id].purpose


def deterministic_steps(request: AssessmentRequest) -> tuple[list[PlanStep], dict[str, Any]]:
    available = {tool_id: tool.available()[0] for tool_id, tool in TOOLS.items()}
    categories = request.categories

    routing = route(
        categories=categories,
        frameworks=request.frameworks,
        available=available,
        permitted=set(request.permitted_permissions),
        has_source=request.has_source,
        has_target_url=request.has_target_url,
    )

    steps: list[PlanStep] = []

    detection_id = "step-framework_detection"
    steps.append(
        PlanStep(
            id=detection_id,
            tool="framework_detection",
            category="framework_detection",
            reason="Identify the stack before selecting checks; detection never executes project code.",
        )
    )

    mapping_id = "step-contract_mapping"
    if request.requirements:
        steps.append(
            PlanStep(
                id=mapping_id,
                tool="contract_mapping",
                category="contract_mapping",
                reason="Map each approved requirement to the files and components it governs.",
                depends_on=[detection_id],
            )
        )

    seen_tools: set[str] = set()
    for tool_id in routing.selected:
        if tool_id in seen_tools:
            continue
        seen_tools.add(tool_id)
        steps.append(
            PlanStep(
                id=f"step-{tool_id}",
                tool=tool_id,
                category=next(
                    (
                        str(requirement.get("category"))
                        for requirement in request.requirements
                        if tool_id in CATEGORY_TOOLS.get(str(requirement.get("category") or ""), ())
                    ),
                    "general",
                ),
                reason=_requirement_reason(tool_id, request.requirements),
                depends_on=[mapping_id] if request.requirements else [detection_id],
            )
        )

    if "osv" not in seen_tools and request.has_lockfiles and available.get("osv"):
        steps.append(
            PlanStep(
                id="step-osv",
                tool="osv",
                category="dependencies",
                reason="A lockfile is present, so declared dependencies can be checked.",
                depends_on=[detection_id],
            )
        )
        seen_tools.add("osv")

    steps.append(
        PlanStep(
            id="step-evidence_analysis",
            tool="evidence_analysis",
            category="evidence_analysis",
            reason="Correlate stored evidence, list contradictions and name what did not run.",
            # The analyst runs last but must not be blocked by a skipped check: its
            # job is to report exactly that gap.
            depends_on=[],
        )
    )

    unsupported = [
        {"category": category, "reason": "No registered tool can verify this category."}
        for category in routing.unsupported_categories
    ]
    return steps, {
        "skipped": routing.skipped,
        "unsupported": unsupported,
        "edges": [step.id for step in steps],
    }


async def build_plan(
    request: AssessmentRequest, provider: AIProvider | None = None
) -> AssessmentPlan:
    steps, meta = deterministic_steps(request)
    plan = AssessmentPlan(
        objective=request.objective,
        steps=steps,
        source="deterministic",
        skipped=list(meta["skipped"]),
        unsupported=list(meta["unsupported"]),
        requirement_keys=[str(item.get("key")) for item in request.requirements if item.get("key")],
        changed_files=list(request.changed_files)[:200],
    )
    if not request.requirements:
        plan.notes.append("No approved contract version was supplied; baseline checks only.")
    if not request.has_source:
        plan.notes.append("No stored source snapshot: source checks are omitted, not assumed clean.")
    if request.changed_files:
        plan.notes.append(f"{len(request.changed_files)} changed file(s) considered for this plan.")
    if meta["skipped"]:
        plan.notes.append(
            "Skipped: " + ", ".join(f"{item['tool']} ({item['reason']})" for item in meta["skipped"][:6])
        )

    chosen_provider = provider or provider_for(allow_model=request.allow_model)
    tool_steps = [
        step
        for step in steps
        if step.tool not in ("framework_detection", "contract_mapping", "evidence_analysis")
    ]
    if chosen_provider.configured and tool_steps:
        candidates = [step.tool for step in tool_steps]
        order, notes, detail = await chosen_provider.refine_plan(
            candidates,
            {
                "technologies": request.technologies,
                "frameworks": request.frameworks,
                "requirement_titles": [
                    str(item.get("title")) for item in request.requirements
                ][:20],
                "changed_files": request.changed_files,
                "has_source": request.has_source,
            },
        )
        plan.model_detail = detail
        if order:
            rank = {tool: index for index, tool in enumerate(order)}
            ordered = sorted(
                tool_steps, key=lambda step: rank.get(step.tool, len(rank))
            )
            head = [step for step in steps if step.tool in ("framework_detection", "contract_mapping")]
            tail = [step for step in steps if step.tool == "evidence_analysis"]
            plan.steps = head + ordered + tail
            plan.source = "model_assisted"
            plan.notes.extend(notes)
        else:
            plan.notes.append(detail)
    elif not chosen_provider.configured and request.allow_model:
        plan.notes.append("Model assistance was requested but no provider is configured.")

    return plan


def plan_from_dict(raw: dict[str, Any]) -> AssessmentPlan:
    """Rebuild a persisted plan without trusting any tool outside the registry."""
    steps: list[PlanStep] = []
    for item in raw.get("steps") or []:
        tool_id = str(item.get("tool") or "")
        if tool_id not in TOOLS:
            continue
        steps.append(
            PlanStep(
                id=str(item.get("id") or f"step-{tool_id}"),
                tool=tool_id,
                category=str(item.get("category") or "general"),
                reason=str(item.get("reason") or TOOLS[tool_id].purpose)[:400],
                required=bool(item.get("required", True)),
                depends_on=[str(dep) for dep in (item.get("depends_on") or [])],
            )
        )
    return AssessmentPlan(
        objective=str(raw.get("objective") or ""),
        steps=steps,
        source=str(raw.get("source") or "deterministic"),
        notes=[str(note) for note in (raw.get("notes") or [])],
        rejected=[str(item) for item in (raw.get("rejected") or [])],
        unsupported=[item for item in (raw.get("unsupported") or []) if isinstance(item, dict)],
        skipped=[item for item in (raw.get("skipped") or []) if isinstance(item, dict)],
        requirement_keys=[str(item) for item in (raw.get("requirement_keys") or [])],
        changed_files=[str(item) for item in (raw.get("changed_files") or [])],
        generated_at=str(raw.get("generated_at") or _now()),
        model_detail=str(raw.get("model_detail") or ""),
    )
