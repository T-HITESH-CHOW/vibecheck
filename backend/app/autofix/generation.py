"""Patch generation through OmniRoute.

The model returns a unified diff, not free-form code. The diff is parsed and
checked against the files that were actually supplied before it is stored, so a
hallucinated path or a rewrite of an unrelated file never reaches review.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from app.ai.omniroute import OmniRoute, OmniRouteError
from app.autofix.patch import PatchError, parse_unified_diff

GENERATION_PROMPT_VERSION = "autofix-patch-v1"

GENERATION_SYSTEM = """You propose the smallest safe code change that removes one confirmed security
finding. Reply with JSON only:
{
 "diff": "--- a/<path>\\n+++ b/<path>\\n@@ -<start>,<count> +<start>,<count> @@\\n context\\n-removed\\n+added",
 "summary": "...", "root_cause": "...", "why_it_fixes": "...",
 "tests": ["..."], "regressions": ["..."], "confidence": "low|medium|high"
}
Rules:
- Modify only files supplied in the payload. Use their exact relative paths.
- Produce a valid unified diff with 3 lines of context and correct hunk counts.
- Change as little as possible; keep formatting and coding conventions.
- Never add a secret, never remove authentication, authorization, escaping, validation or
  rate limiting to make a check pass, and never widen a trust boundary.
- Do not upgrade dependencies or refactor unrelated code.
- If the finding cannot be fixed safely from the supplied files, set "diff" to "" and explain
  in "summary". An empty diff is an acceptable answer."""


class GenerationUnavailable(Exception):
    def __init__(self, message: str, reason: str = "generation_unavailable") -> None:
        super().__init__(message)
        self.message = message
        self.reason = reason


@dataclass
class GeneratedPatch:
    diff: str
    summary: str
    root_cause: str
    why_it_fixes: str
    tests: list[str] = field(default_factory=list)
    regressions: list[str] = field(default_factory=list)
    confidence: str = "low"
    model: str | None = None
    prompt_version: str = GENERATION_PROMPT_VERSION


def validate_generated_diff(diff: str, allowed_paths: set[str]) -> None:
    if not diff.strip():
        raise GenerationUnavailable(
            "The model did not propose a patch for this finding.", "no_patch"
        )
    try:
        files = parse_unified_diff(diff)
    except PatchError as exc:
        raise GenerationUnavailable(
            f"The generated patch is not a valid unified diff: {exc.message}", "invalid_diff"
        ) from exc
    outside = [file.path for file in files if file.path not in allowed_paths]
    if outside:
        raise GenerationUnavailable(
            "The generated patch touches files that were not supplied: " + ", ".join(outside[:5]),
            "out_of_scope",
        )


async def generate_patch(
    context: Any, *, client: OmniRoute | None = None, max_tokens: int = 2600
) -> GeneratedPatch:
    gateway = client or OmniRoute()
    if not gateway.configured:
        raise GenerationUnavailable(
            "OmniRoute is not configured on this deployment, so no patch can be generated.",
            "omniroute_unconfigured",
        )

    payload = context.as_prompt_payload()
    try:
        completion = await gateway.complete(
            GENERATION_SYSTEM, json.dumps(payload), max_tokens=max_tokens
        )
        body = json.loads(completion.text)
    except OmniRouteError as exc:
        raise GenerationUnavailable(f"OmniRoute refused the request: {exc.message}") from exc
    except json.JSONDecodeError as exc:
        raise GenerationUnavailable("The patch response was not valid JSON.") from exc

    if not isinstance(body, dict):
        raise GenerationUnavailable("The patch response was not a JSON object.")

    diff = body.get("diff") if isinstance(body.get("diff"), str) else ""
    validate_generated_diff(diff, {item.path for item in context.files})

    tests = body.get("tests") if isinstance(body.get("tests"), list) else []
    regressions = body.get("regressions") if isinstance(body.get("regressions"), list) else []
    confidence = body.get("confidence")
    if confidence not in {"low", "medium", "high"}:
        confidence = "low"

    return GeneratedPatch(
        diff=diff,
        summary=str(body.get("summary") or "")[:2000],
        root_cause=str(body.get("root_cause") or "")[:2000],
        why_it_fixes=str(body.get("why_it_fixes") or "")[:2000],
        tests=[str(item)[:300] for item in tests][:8],
        regressions=[str(item)[:300] for item in regressions][:8],
        confidence=confidence,
        model=completion.model,
    )


__all__ = [
    "GENERATION_PROMPT_VERSION",
    "GeneratedPatch",
    "GenerationUnavailable",
    "generate_patch",
    "validate_generated_diff",
]
