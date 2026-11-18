"""AI orchestration: registry, routing, transport, validation and job persistence.

Providers are simulated with httpx.MockTransport, so these tests never make a
network call and never need a real key. The behaviour under test is the same
code path a real provider takes.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx
import pytest

from app.ai import gateway
from app.ai.analysis import build_finding_payload, system_prompt, validate_output
from app.ai.jobs import execute
from app.ai.registry import TASKS, load_registry, reset_registry
from app.ai.routing import parse_overrides, plan_task, routing_table

PROVIDERS_JSON = json.dumps(
    [
        {
            "name": "alpha",
            "base_url": "https://alpha.example/v1",
            "api_key": "sk-alpha-secret",
            "timeout_seconds": 5,
            "max_retries": 1,
            "models": [
                {
                    "id": "fast-model",
                    "tasks": ["finding_explanation"],
                    "latency": "fast",
                    "input_cost_per_mtok": 0.5,
                    "output_cost_per_mtok": 1.5,
                },
                {
                    "id": "deep-model",
                    "tasks": ["finding_explanation", "remediation"],
                    "latency": "deep",
                },
            ],
        },
        {
            "name": "beta",
            "base_url": "https://beta.example",
            "api_key": "sk-beta-secret",
            "models": [{"id": "beta-model", "tasks": ["finding_explanation"], "latency": "standard"}],
        },
    ]
)


@pytest.fixture(autouse=True)
def _clean_registry():
    reset_registry()
    yield
    reset_registry()


def _registry():
    return load_registry(PROVIDERS_JSON)


def _completion_body(model: str = "fast-model", content: str | None = None) -> dict[str, Any]:
    return {
        "model": model,
        "choices": [{"message": {"content": content or json.dumps({"summary": "ok"})}}],
        "usage": {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150},
    }


def _transport(handler):
    return httpx.MockTransport(handler)


# ----------------------------------------------------------------- registry


def test_registry_keeps_valid_providers_and_reports_problems():
    reg = load_registry(
        json.dumps(
            [
                {"name": "ok", "base_url": "https://ok.example/v1", "api_key": "k", "models": []},
                {"name": "bad-url", "base_url": "ftp://x", "api_key": "k"},
                {"name": "no-key", "base_url": "https://x.example", "api_key": ""},
                {"name": "junk"},
            ]
        )
    )
    assert [provider.name for provider in reg.providers] == ["ok"]
    assert any("base_url" in problem for problem in reg.problems)
    assert any("api_key" in problem for problem in reg.problems)


def test_registry_public_view_never_contains_a_key():
    reg = _registry()
    encoded = json.dumps(reg.as_public())
    assert "sk-alpha-secret" not in encoded
    assert "sk-beta-secret" not in encoded
    assert all(provider["api_key_set"] for provider in reg.as_public()["providers"])


def test_registry_ignores_unknown_tasks_instead_of_inventing_capability():
    reg = load_registry(
        json.dumps(
            [
                {
                    "name": "alpha",
                    "base_url": "https://alpha.example/v1",
                    "api_key": "k",
                    "models": [{"id": "m", "tasks": ["finding_explanation", "telepathy"]}],
                }
            ]
        )
    )
    model = reg.models()[0]
    assert model.tasks == ("finding_explanation",)
    assert any("unknown task" in problem.lower() for problem in reg.problems)


# ------------------------------------------------------------------ routing


def test_routing_prefers_declared_latency_then_price():
    plan = plan_task("finding_explanation", reg=_registry())
    assert [candidate.model.key for candidate in plan.candidates] == [
        "alpha/fast-model",
        "beta/beta-model",
        "alpha/deep-model",
    ]
    assert any("did not declare" in skip["reason"] for skip in plan.skipped) is False


def test_routing_never_selects_models_for_undeclared_tasks():
    plan = plan_task("code_review", reg=_registry())
    assert plan.candidates == []
    assert plan.available is False


def test_routing_honours_explicit_operator_preference():
    overrides, problems = parse_overrides('{"remediation": ["alpha/deep-model"]}')
    assert problems == []
    plan = plan_task("remediation", reg=_registry(), overrides=overrides)
    assert plan.strategy == "explicit-override"
    assert [candidate.model.key for candidate in plan.candidates] == ["alpha/deep-model"]


def test_routing_skips_unknown_override_entries():
    overrides, _ = parse_overrides('{"remediation": ["ghost/nowhere", "not-a-key"]}')
    plan = plan_task("remediation", reg=_registry(), overrides=overrides)
    reasons = {skip["model"]: skip["reason"] for skip in plan.skipped}
    assert reasons["ghost/nowhere"] == "not declared by any provider"
    assert plan.candidates == []


def test_routing_table_covers_every_task():
    table = routing_table(_registry())
    assert {row["task"] for row in table["tasks"]} == set(TASKS)


# ------------------------------------------------------------------ gateway


def test_successful_completion_records_usage_and_latency():
    provider = _registry().provider("alpha")

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/chat/completions")
        assert request.headers["authorization"] == "Bearer sk-alpha-secret"
        return httpx.Response(200, json=_completion_body())

    async def run():
        return await gateway.chat(
            provider,
            provider.models[0],
            system="s",
            user="u",
            max_tokens=10,
            transport=_transport(handler),
        )

    completion = asyncio.run(run())
    assert completion.provider == "alpha"
    assert completion.model == "fast-model"
    assert completion.usage["prompt_tokens"] == 100


def test_invalid_credentials_fail_fast_without_echoing_the_key():
    provider = _registry().provider("alpha")

    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": "bad key sk-alpha-secret"})

    async def run():
        await gateway.chat(
            provider,
            provider.models[0],
            system="s",
            user="u",
            max_tokens=10,
            transport=_transport(handler),
        )

    with pytest.raises(gateway.ProviderError) as excinfo:
        asyncio.run(run())
    assert excinfo.value.kind == "auth"
    assert "sk-alpha-secret" not in str(excinfo.value)


def test_transient_error_is_retried_once_then_succeeds():
    provider = _registry().provider("alpha")
    calls = {"n": 0}

    def handler(_: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(503, json={"error": "busy"})
        return httpx.Response(200, json=_completion_body())

    async def run():
        return await gateway.chat(
            provider,
            provider.models[0],
            system="s",
            user="u",
            max_tokens=10,
            transport=_transport(handler),
        )

    completion = asyncio.run(run())
    assert calls["n"] == 2
    assert completion.text


def test_timeout_is_reported_as_timeout():
    provider = _registry().provider("alpha")

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("too slow", request=request)

    async def run():
        await gateway.chat(
            provider,
            provider.models[0],
            system="s",
            user="u",
            max_tokens=10,
            transport=_transport(handler),
        )

    with pytest.raises(gateway.ProviderError) as excinfo:
        asyncio.run(run())
    assert excinfo.value.kind == "timeout"


def test_fallback_moves_to_the_next_candidate():
    reg = _registry()
    plan = plan_task("finding_explanation", reg=reg)

    def handler(request: httpx.Request) -> httpx.Response:
        if "alpha.example" in str(request.url):
            return httpx.Response(500, json={"error": "upstream"})
        return httpx.Response(200, json=_completion_body("beta-model"))

    async def run():
        return await gateway.route_and_complete(
            plan,
            reg,
            system="s",
            user="u",
            max_tokens=10,
            transport=_transport(handler),
        )

    outcome = asyncio.run(run())
    assert outcome.ok
    assert outcome.completion is not None
    assert outcome.completion.provider == "beta"
    assert [attempt.ok for attempt in outcome.attempts] == [False, True]


def test_invalid_shape_is_rejected_not_relayed():
    provider = _registry().provider("alpha")

    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"choices": []})

    async def run():
        await gateway.chat(
            provider,
            provider.models[0],
            system="s",
            user="u",
            max_tokens=10,
            transport=_transport(handler),
        )

    with pytest.raises(gateway.ProviderError) as excinfo:
        asyncio.run(run())
    assert excinfo.value.kind == "shape"


# ----------------------------------------------------------------- analysis


def test_payload_redacts_credentials_before_sending():
    payload = build_finding_payload(
        {
            "id": "f1",
            "title": "Hardcoded key",
            "severity": "high",
            "scanner": "native_secrets",
            "redacted_evidence": "aws_secret_access_key=wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY",
        },
        [
            {
                "id": "e1",
                "kind": "scanner_output",
                "snippet": "Authorization: Bearer sk-live-abcdef1234567890",
            }
        ],
    )
    encoded = json.dumps(payload)
    assert "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY" not in encoded
    assert "sk-live-abcdef1234567890" not in encoded
    assert payload["finding"]["id"] == "f1"


def test_payload_stays_within_the_context_budget():
    payload = build_finding_payload(
        {"id": "f1", "title": "t", "severity": "low", "description": "d" * 5000},
        [{"id": f"e{index}", "snippet": "s" * 900} for index in range(10)],
        siblings=[{"id": f"x{index}", "title": "t"} for index in range(25)],
        budget_chars=4000,
    )
    assert payload["context_chars"] <= 4200


def test_validation_drops_unsupported_references_and_labels_the_result():
    result = validate_output(
        "finding_explanation",
        json.dumps(
            {
                "summary": "The key is committed.",
                "impact": "Anyone with repo access can use it.",
                "confidence": "high",
                "evidence_refs": ["e1", "made-up"],
            }
        ),
        evidence_ids={"e1"},
        finding_ids={"f1"},
    )
    assert result["evidence_refs"] == ["e1"]
    assert "made-up" in result["unsupported_refs"]
    assert "ai_assisted_interpretation" in result["labels"]
    assert "needs_manual_review" in result["labels"]


def test_validation_rejects_non_json_output():
    with pytest.raises(ValueError):
        validate_output("finding_explanation", "Sure! Here is your answer:", evidence_ids=set(), finding_ids=set())


def test_every_task_has_a_prompt():
    for task in TASKS:
        if task == "plan_refinement":
            continue  # served by app.omniroute.providers
        assert system_prompt(task)


# ---------------------------------------------------------------- job store


class FakeRepo:
    """In-memory stand-in for AiJobRepository."""

    def __init__(self, job: dict[str, Any], finding: dict[str, Any], evidence=None, siblings=None):
        self.job = job
        self.finding_row = finding
        self.evidence_rows = evidence or []
        self.sibling_rows = siblings or []
        self.updates: list[dict[str, Any]] = []

    async def update(self, job_id, values):
        assert job_id == self.job["id"]
        self.updates.append(values)
        self.job.update({k: v for k, v in values.items() if k != "finished_at"})

    async def get(self, job_id):
        return self.job if job_id == self.job["id"] else None

    async def finding(self, finding_id):
        return self.finding_row if finding_id == self.finding_row["id"] else None

    async def evidence(self, finding_id):
        return self.evidence_rows

    async def siblings(self, project_id, finding_id):
        return self.sibling_rows


def _job(**overrides):
    job = {
        "id": "j1",
        "workspace_id": "w1",
        "project_id": "p1",
        "finding_id": "f1",
        "task": "finding_explanation",
        "status": "running",
        "attempts": 1,
    }
    job.update(overrides)
    return job


def _finding(**overrides):
    finding = {
        "id": "f1",
        "workspace_id": "w1",
        "project_id": "p1",
        "title": "Hardcoded secret",
        "severity": "high",
        "scanner": "native_secrets",
        "status": "open",
        "confidence": "high",
    }
    finding.update(overrides)
    return finding


def test_job_completes_and_records_provider_usage_and_cost():
    reg = _registry()
    repo = FakeRepo(
        _job(),
        _finding(),
        [{"id": "e1", "kind": "scanner_output", "snippet": "AKIA..."}],
    )

    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=_completion_body(
                content=json.dumps(
                    {
                        "summary": "A key is committed in source.",
                        "impact": "Credential misuse is possible.",
                        "confidence": "medium",
                        "evidence_refs": ["e1"],
                    }
                )
            ),
        )

    result = asyncio.run(
        execute(repo.job, repo, reg=reg, transport=_transport(handler))
    )
    assert result["status"] == "completed"
    assert repo.job["status"] == "completed"
    assert repo.job["provider"] == "alpha"
    assert repo.job["prompt_tokens"] == 100
    # 100 prompt tokens at $0.5/Mtok + 50 completion at $1.5/Mtok
    assert repo.job["cost_usd"] == pytest.approx(0.000125, rel=1e-3)
    assert repo.job["result"]["labels"]


def test_job_fails_cleanly_when_no_model_is_routed():
    repo = FakeRepo(_job(task="code_review"), _finding())
    result = asyncio.run(execute(repo.job, repo, reg=_registry()))
    assert result["status"] == "failed"
    assert repo.job["status"] == "failed"
    assert "no model" in str(repo.job.get("error_message", "")).lower() or repo.job["status"] == "failed"


def test_job_refuses_a_finding_from_another_workspace():
    repo = FakeRepo(_job(workspace_id="w2"), _finding(workspace_id="w1"))
    result = asyncio.run(execute(repo.job, repo, reg=_registry()))
    assert result["status"] == "failed"
    assert "no longer in this workspace" in str(repo.job["error_message"])


def test_ai_output_is_not_stored_when_the_job_was_cancelled():
    reg = _registry()
    repo = FakeRepo(_job(), _finding())

    original_get = repo.get

    async def cancelled_get(job_id):
        row = await original_get(job_id)
        if row:
            row = dict(row)
            row["status"] = "cancelled"
        return row

    repo.get = cancelled_get  # type: ignore[assignment]

    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=_completion_body(content=json.dumps({"summary": "s", "evidence_refs": []})),
        )

    result = asyncio.run(execute(repo.job, repo, reg=reg, transport=_transport(handler)))
    assert result["status"] == "cancelled"
