"""OmniRoute V2: registry, adapters, planner, router, coordinator, evidence."""

from __future__ import annotations

import asyncio

import pytest

from app.omniroute.adapters import detect
from app.omniroute.coordinator import Coordinator
from app.omniroute.decision import decide_requirement, overall_decision
from app.omniroute.evidence import analyse_evidence
from app.omniroute.planner import AssessmentRequest, build_plan
from app.omniroute.router import route
from app.omniroute.tools import TOOLS, catalogue


REQUIREMENTS = [
    {
        "key": "tenant.records.isolated",
        "category": "tenant_isolation",
        "title": "Records are isolated per tenant",
        "statement": "A member of one workspace cannot read another workspace's records.",
        "severity": "critical",
        "component_globs": ["app/api/records/*.ts"],
    },
    {
        "key": "api.input.validated",
        "category": "input_validation",
        "title": "API input is validated",
        "statement": "Every API handler validates its input.",
        "severity": "high",
        "component_globs": ["app/api/**/*.ts"],
    },
    {
        "key": "custom.business.rule",
        "category": "business_logic",
        "title": "Pricing logic is correct",
        "statement": "Discounts cannot be stacked beyond policy.",
        "severity": "medium",
    },
]


def test_registry_declares_every_required_field() -> None:
    rows = catalogue()
    assert {row["id"] for row in rows} >= {
        "framework_detection",
        "contract_mapping",
        "tenant_isolation_proof",
        "static_checks",
        "native_secrets",
        "semgrep",
        "gitleaks",
        "osv",
        "http_headers",
        "evidence_analysis",
    }
    for row in rows:
        assert row["purpose"]
        assert isinstance(row["available"], bool)
        assert row["execution_status"] in ("available", "unavailable")
        assert row["input_schema"] and row["output_schema"]


def test_adapters_detect_nextjs_and_version() -> None:
    profiles = detect(
        ["next.config.mjs", "app/page.tsx", "package.json"],
        {"package.json": '{"dependencies":{"next":"15.1.0","react":"19.0.0"}}'},
    )
    ids = {profile.id for profile in profiles}
    assert "nextjs" in ids
    next_profile = next(profile for profile in profiles if profile.id == "nextjs")
    assert next_profile.version == "15.1.0"
    assert next_profile.supported_checks
    assert next_profile.unsupported  # detection is not full support


def test_adapters_detect_fastapi_and_django() -> None:
    fastapi = detect(["requirements.txt", "app/main.py"], {"requirements.txt": "fastapi==0.115.0\n"})
    assert any(profile.id == "fastapi" for profile in fastapi)

    django = detect(["manage.py", "requirements.txt"], {"requirements.txt": "django==5.0\n"})
    assert any(profile.id == "django" for profile in django)


def test_adapters_do_not_claim_frameworks_from_nothing() -> None:
    assert detect([]) == []


def test_router_skips_tools_without_source() -> None:
    decision = route(
        categories=["input_validation"],
        frameworks=["nextjs"],
        has_source=False,
        has_target_url=False,
    )
    assert decision.selected == []
    assert any("source" in item["reason"] for item in decision.skipped)


def test_router_reports_unsupported_categories() -> None:
    decision = route(categories=["business_logic"], frameworks=["nextjs"])
    assert decision.unsupported_categories == ["business_logic"]
    assert decision.selected == []


@pytest.mark.asyncio
async def test_planner_is_deterministic_and_contract_aware() -> None:
    plan = await build_plan(
        AssessmentRequest(
            objective="Verify the contract.",
            requirements=REQUIREMENTS,
            frameworks=["nextjs"],
            has_source=True,
            has_target_url=False,
        )
    )
    tools = [step.tool for step in plan.steps]
    assert plan.source == "deterministic"
    assert tools[0] == "framework_detection"
    assert "contract_mapping" in tools
    assert "tenant_isolation_proof" in tools
    assert tools[-1] == "evidence_analysis"
    assert any(item["category"] == "business_logic" for item in plan.unsupported)
    # A model was not configured, so no model claim appears.
    assert "model=" not in plan.model_detail


@pytest.mark.asyncio
async def test_planner_omits_source_tools_without_a_snapshot() -> None:
    plan = await build_plan(
        AssessmentRequest(
            requirements=REQUIREMENTS,
            frameworks=["nextjs"],
            has_source=False,
        )
    )
    tools = [step.tool for step in plan.steps]
    assert "static_checks" not in tools
    assert any("source" in note.lower() for note in plan.notes)


@pytest.mark.asyncio
async def test_coordinator_retries_then_records_failure() -> None:
    calls = {"count": 0}

    async def boom(step, context):
        calls["count"] += 1
        raise RuntimeError("executor exploded")

    plan = await build_plan(AssessmentRequest(requirements=[], frameworks=["nextjs"], has_source=False))
    # Replace the plan with a single step that uses a registered tool.
    from app.omniroute.planner import PlanStep

    plan.steps = [PlanStep(id="step-static", tool="static_checks", category="source_static", reason="test")]

    coordinator = Coordinator({"static_checks": boom}, max_attempts=3)
    record = await coordinator.execute(plan, {}, plan_key="plan-1")
    execution = record.executions[0]
    assert execution.status == "failed"
    assert execution.attempts == 3
    assert calls["count"] == 3
    assert "exploded" in (execution.error or "")


@pytest.mark.asyncio
async def test_coordinator_skips_dependents_and_existing_steps() -> None:
    async def ok(step, context):
        return {"detail": "ran"}, "completed"

    async def fail(step, context):
        raise RuntimeError("no")

    from app.omniroute.planner import PlanStep

    plan = await build_plan(AssessmentRequest(requirements=[], frameworks=["nextjs"], has_source=False))
    plan.steps = [
        PlanStep(id="a", tool="framework_detection", category="framework_detection", reason="x"),
        PlanStep(id="b", tool="static_checks", category="source_static", reason="x", depends_on=["a"]),
        PlanStep(id="c", tool="tenant_isolation_proof", category="authorization", reason="x", depends_on=["b"]),
    ]

    coordinator = Coordinator(
        {"framework_detection": fail, "static_checks": ok, "tenant_isolation_proof": okay_evidence},
        max_attempts=1,
    )
    record = await coordinator.execute(plan, {}, plan_key="plan-2")
    statuses = {item.step_id: item.status for item in record.executions}
    assert statuses["a"] == "failed"
    assert statuses["b"] == "skipped"
    assert statuses["c"] == "skipped"

    record = await coordinator.execute(plan, {}, plan_key="plan-3", already_run={"a", "b", "c"})
    assert all(item.status == "duplicate" for item in record.executions)


async def okay_evidence(step, context):
    return {"results": []}, "ok"


def test_decision_states_are_explicit() -> None:
    no_results = decide_requirement(requirement_key="r", results=[], has_tool=True)
    assert no_results["state"] == "unverified"

    unsupported = decide_requirement(requirement_key="r", results=[], has_tool=False, supported=False)
    assert unsupported["state"] == "unsupported"

    passed = decide_requirement(
        requirement_key="r",
        results=[{"requirement_key": "r", "status": "passed", "evidence": {"detail": "proof"}}],
    )
    assert passed["state"] == "passed"

    without_evidence = decide_requirement(
        requirement_key="r",
        results=[{"requirement_key": "r", "status": "passed", "evidence": None}],
    )
    assert without_evidence["state"] == "needs_manual_review"

    failed = decide_requirement(
        requirement_key="r",
        results=[{"requirement_key": "r", "status": "failed", "evidence": {"detail": "x"}}],
    )
    assert failed["state"] == "failed"

    contradiction = decide_requirement(
        requirement_key="r",
        results=[
            {"requirement_key": "r", "status": "passed", "evidence": {"detail": "a"}},
            {"requirement_key": "r", "status": "failed", "evidence": {"detail": "b"}},
        ],
    )
    assert contradiction["state"] == "needs_manual_review"

    overall = overall_decision([passed])
    assert overall["state"] == "passed"
    assert overall_decision([])["state"] == "unverified"


def test_evidence_analyst_correlates_without_inventing() -> None:
    executions = [
        {
            "tool": "tenant_isolation_proof",
            "status": "completed",
            "evidence": {
                "results": [
                    {
                        "scenario_key": "isolation.a_denied_b_data",
                        "status": "failed",
                        "requirement_keys": ["tenant.records.isolated"],
                        "expected": "denied",
                        "actual": "allowed",
                        "evidence": {"detail": "cross-tenant read succeeded"},
                    }
                ]
            },
        },
        {"tool": "static_checks", "status": "skipped", "detail": "no stored source snapshot"},
        {"tool": "semgrep", "status": "failed", "error": "not installed"},
    ]
    report = analyse_evidence(executions, REQUIREMENTS)
    assert report["decisions"]
    decisions = {item["requirement_key"]: item["state"] for item in report["decisions"]}
    assert decisions["tenant.records.isolated"] == "failed"
    assert decisions["custom.business.rule"] == "unsupported"
    assert report["missing_evidence"]
    assert report["potential"]
    assert "honesty" in report


def test_planning_never_requires_a_model(monkeypatch) -> None:
    async def run() -> None:
        plan = await build_plan(
            AssessmentRequest(requirements=REQUIREMENTS, frameworks=["nextjs"], allow_model=True)
        )
        assert plan.source == "deterministic"
        assert any("no provider" in note.lower() for note in plan.notes)

    asyncio.run(run())
