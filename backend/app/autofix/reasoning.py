"""Evidence-grounded security reasoning through OmniRoute.

Two hard rules:

* a model output only becomes a labelled interpretation — never a finding;
* every claim must point at an evidence id that exists. Refs that do not exist
  are dropped and recorded as unsupported, and the result is marked as needing
  manual review.

When OmniRoute is not configured or fails, the deterministic summary is returned
with `ai_available = False`; nothing is invented to fill the gap.
"""

from __future__ import annotations

import json
from typing import Any

from app.ai.omniroute import OmniRoute, OmniRouteError

REASONING_PROMPT_VERSION = "finding-reasoning-v1"
PROJECT_PROMPT_VERSION = "project-reasoning-v1"

REASONING_SYSTEM = """You are a security analyst writing an evidence-grounded explanation of one
stored scanner finding. Reply with JSON only:
{
 "plain": "...", "technical": "...", "root_cause": "...", "affected_component": "...",
 "impact": "...", "confidence": "low|medium|high", "uncertainty": "...",
 "remediation": "...", "verification": "...", "evidence_refs": ["<evidence id>", ...],
 "related_finding_refs": ["<finding id>", ...]
}
Rules:
- Use only the supplied finding, evidence and source files. Never invent code, endpoints,
  dependencies, CVEs or exploitability. If something is not in the payload, say it is unknown.
- Every substantive statement must be supported by at least one evidence_ref id.
- Do not claim the issue is fixed, verified or exploitable. This is analysis, not verification.
- Keep each field under 120 words."""

PROJECT_SYSTEM = """You answer questions about one project's stored security data. Reply with JSON only:
{"answer": "...", "highlights": ["..."], "finding_refs": ["<finding id>"], "limitations": ["..."]}
Rules:
- Only use the supplied rows: findings, evidence counts, proposals, scans and verification runs.
- Cite finding ids you used in finding_refs. Never invent a finding, dependency, CVE or exploit.
- If the data cannot answer the question, say so in limitations and keep the answer short.
- Never state that an issue is fixed unless a verification row says so."""

SAFE_LABELS = (
    "scanner_confirmed",
    "ai_assisted_interpretation",
    "needs_manual_review",
    "insufficient_evidence",
)


def _label_state(ai_available: bool, refs: list[str], supported: list[str]) -> list[str]:
    labels = ["scanner_confirmed"]
    if ai_available:
        labels.append("ai_assisted_interpretation")
    if not supported:
        labels.append("insufficient_evidence")
    if supported and (not ai_available or refs != supported):
        labels.append("needs_manual_review")
    return labels


def deterministic_reasoning(context: Any) -> dict[str, Any]:
    """A factual summary that makes no claim beyond the stored rows."""
    finding = context.finding
    evidence = context.evidence
    location = finding.get("file_path") or "no stored file location"
    if finding.get("line_start"):
        location = f"{location}:{finding['line_start']}"

    plain = (
        f"{finding.get('scanner')} reported “{finding.get('title')}” ({finding.get('severity')} severity) "
        f"at {location}. This explanation was produced from the stored record without a model."
    )
    detail = (
        f"Rule {finding.get('rule_id') or 'unknown'}; confidence {finding.get('confidence')}; "
        f"{len(evidence)} evidence row(s) stored."
    )
    refs = [str(row.get("id")) for row in evidence if row.get("id")]
    return {
        "status": "deterministic",
        "ai_available": False,
        "model": None,
        "prompt_version": REASONING_PROMPT_VERSION,
        "labels": _label_state(False, refs, refs),
        "sections": {
            "plain": plain,
            "technical": finding.get("description") or detail,
            "root_cause": finding.get("remediation") or "",
            "affected_component": finding.get("affected_component") or location,
            "impact": "",
            "confidence": finding.get("confidence") or "unknown",
            "uncertainty": "No model analysis is available on this deployment; this is a record summary.",
            "remediation": finding.get("remediation") or "",
            "verification": (
                "Re-run an assessment against the same target and compare the finding fingerprint."
            ),
        },
        "evidence_refs": refs,
        "unsupported_refs": [],
        "limitations": [
            "OmniRoute is not configured, so no AI interpretation was generated.",
            *context.limitations,
        ],
    }


def _clean_text(value: Any, limit: int = 1600) -> str:
    if not isinstance(value, str):
        return ""
    return value.strip()[:limit]


def parse_reasoning(
    raw: str,
    *,
    evidence_ids: set[str],
    finding_ids: set[str],
    model: str,
    context: Any,
) -> dict[str, Any]:
    """Validate the model's JSON. Unsupported references are recorded, not trusted."""
    try:
        body = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise OmniRouteError("The reasoning response was not valid JSON.") from exc
    if not isinstance(body, dict):
        raise OmniRouteError("The reasoning response was not a JSON object.")

    claimed = body.get("evidence_refs")
    refs = [str(item) for item in claimed] if isinstance(claimed, list) else []
    supported = [ref for ref in refs if ref in evidence_ids]
    unsupported = [ref for ref in refs if ref not in evidence_ids]

    related_claimed = body.get("related_finding_refs")
    related = [str(item) for item in related_claimed] if isinstance(related_claimed, list) else []
    related_supported = [ref for ref in related if ref in finding_ids]

    confidence = body.get("confidence")
    if confidence not in {"low", "medium", "high"}:
        confidence = "low" if unsupported else "medium"

    return {
        "status": "model",
        "ai_available": True,
        "model": model,
        "prompt_version": REASONING_PROMPT_VERSION,
        "labels": _label_state(True, refs, supported),
        "sections": {
            "plain": _clean_text(body.get("plain")),
            "technical": _clean_text(body.get("technical")),
            "root_cause": _clean_text(body.get("root_cause")),
            "affected_component": _clean_text(body.get("affected_component")),
            "impact": _clean_text(body.get("impact")),
            "confidence": confidence,
            "uncertainty": _clean_text(body.get("uncertainty")),
            "remediation": _clean_text(body.get("remediation")),
            "verification": _clean_text(body.get("verification")),
        },
        "evidence_refs": supported,
        "related_finding_refs": related_supported,
        "unsupported_refs": unsupported + [ref for ref in related if ref not in finding_ids],
        "limitations": list(context.limitations),
    }


async def explain_finding(context: Any, *, allow_model: bool = True, client: OmniRoute | None = None) -> dict[str, Any]:
    """Reason about one finding. Falls back to the deterministic record summary."""
    if not allow_model:
        result = deterministic_reasoning(context)
        result["limitations"].append("Model use was not requested for this run.")
        return result

    gateway = client or OmniRoute()
    if not gateway.configured:
        return deterministic_reasoning(context)

    payload = context.as_prompt_payload()
    try:
        completion = await gateway.complete(
            REASONING_SYSTEM, json.dumps(payload), max_tokens=1400
        )
        evidence_ids = {str(row.get("id")) for row in context.evidence if row.get("id")}
        finding_ids = {str(context.finding.get("id"))} if context.finding.get("id") else set()
        return parse_reasoning(
            completion.text,
            evidence_ids=evidence_ids,
            finding_ids=finding_ids,
            model=completion.model,
            context=context,
        )
    except OmniRouteError as exc:
        result = deterministic_reasoning(context)
        result["limitations"].insert(0, f"AI reasoning was unavailable: {exc.message}")
        return result


def deterministic_project_answer(question: str, facts: dict[str, Any]) -> dict[str, Any]:
    rows = facts.get("findings", [])
    proposals = facts.get("proposals", [])
    answer_parts = [
        f"{facts.get('project_name') or 'This project'} has {len(rows)} stored finding(s)"
        + (
            " (" + ", ".join(f"{key} {value}" for key, value in sorted(facts.get("by_severity", {}).items())) + ")"
            if facts.get("by_severity")
            else ""
        )
        + "."
    ]
    if proposals:
        awaiting = [p for p in proposals if p.get("status") in {"proposed", "awaiting_approval", "pr_created"}]
        answer_parts.append(f"{len(proposals)} AutoFix proposal(s) exist, {len(awaiting)} still open.")
    if facts.get("latest_scan"):
        scan = facts["latest_scan"]
        answer_parts.append(
            f"The latest assessment is {scan.get('status')} ({scan.get('findings_total', 0)} findings)."
        )
    if not rows:
        answer_parts.append("No finding has been stored, so no risk ranking can be produced from data.")
    return {
        "status": "deterministic",
        "ai_available": False,
        "answer": " ".join(answer_parts),
        "highlights": [],
        "finding_refs": [str(row.get("id")) for row in rows[:8] if row.get("id")],
        "limitations": [
            "OmniRoute is not configured, so this answer was generated from stored counts only.",
            f"Question received: {question[:200]}",
        ],
        "model": None,
        "prompt_version": PROJECT_PROMPT_VERSION,
        "labels": ["scanner_confirmed", "insufficient_evidence"],
    }


async def answer_project_question(
    question: str,
    facts: dict[str, Any],
    *,
    allow_model: bool = True,
    client: OmniRoute | None = None,
) -> dict[str, Any]:
    """Answer using only the supplied project rows."""
    if not allow_model:
        return deterministic_project_answer(question, facts)

    gateway = client or OmniRoute()
    if not gateway.configured:
        return deterministic_project_answer(question, facts)

    finding_ids = {str(row.get("id")) for row in facts.get("findings", []) if row.get("id")}
    payload = {
        "question": question[:500],
        "project": {"name": facts.get("project_name")},
        "findings": [
            {
                "id": row.get("id"),
                "title": row.get("title"),
                "severity": row.get("severity"),
                "status": row.get("status"),
                "file_path": row.get("file_path"),
                "rule_id": row.get("rule_id"),
                "scanner": row.get("scanner"),
                "evidence_count": row.get("evidence_count", 0),
            }
            for row in facts.get("findings", [])[:60]
        ],
        "proposals": [
            {"id": row.get("id"), "status": row.get("status"), "finding_id": row.get("finding_id")}
            for row in facts.get("proposals", [])[:20]
        ],
        "scans": [
            {"id": row.get("id"), "status": row.get("status"), "findings_total": row.get("findings_total")}
            for row in facts.get("scans", [])[:10]
        ],
        "verification_runs": facts.get("verification_runs", [])[:10],
    }

    try:
        completion = await gateway.complete(PROJECT_SYSTEM, json.dumps(payload), max_tokens=900)
        body = json.loads(completion.text)
    except (OmniRouteError, json.JSONDecodeError) as exc:
        result = deterministic_project_answer(question, facts)
        result["limitations"].insert(0, f"AI reasoning was unavailable: {exc}")
        return result

    if not isinstance(body, dict):
        result = deterministic_project_answer(question, facts)
        result["limitations"].insert(0, "The AI response was not a JSON object.")
        return result

    claimed = body.get("finding_refs")
    refs = [str(item) for item in claimed] if isinstance(claimed, list) else []
    supported = [ref for ref in refs if ref in finding_ids]
    unsupported = [ref for ref in refs if ref not in finding_ids]

    limitations = [
        str(item)[:300] for item in (body.get("limitations") or []) if isinstance(item, str)
    ][:6]
    if unsupported:
        limitations.append(
            "The model referenced findings that are not in this project; those references were dropped."
        )

    return {
        "status": "model",
        "ai_available": True,
        "answer": _clean_text(body.get("answer"), 4000),
        "highlights": [
            str(item)[:300] for item in (body.get("highlights") or []) if isinstance(item, str)
        ][:6],
        "finding_refs": supported,
        "unsupported_refs": unsupported,
        "limitations": limitations,
        "model": completion.model,
        "prompt_version": PROJECT_PROMPT_VERSION,
        "labels": ["scanner_confirmed", "ai_assisted_interpretation"]
        + (["needs_manual_review"] if unsupported else []),
    }


__all__ = [
    "PROJECT_PROMPT_VERSION",
    "REASONING_PROMPT_VERSION",
    "answer_project_question",
    "deterministic_project_answer",
    "deterministic_reasoning",
    "explain_finding",
    "parse_reasoning",
]
