"""Security Receipt.

A receipt is an immutable snapshot assembled from persisted rows: the contract
version that was tested, the checks that executed, the outcomes, the evidence
references and the limitations. It never adds a finding or claims a check that
did not run.
"""

from __future__ import annotations

import html
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

RECEIPT_VERSION = "security-receipt-v1"


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value))


@dataclass
class SecurityReceipt:
    workspace: dict[str, Any]
    project: dict[str, Any]
    contract: dict[str, Any]
    run: dict[str, Any]
    results: list[dict[str, Any]] = field(default_factory=list)
    executions: list[dict[str, Any]] = field(default_factory=list)
    decisions: list[dict[str, Any]] = field(default_factory=list)
    overall: dict[str, Any] = field(default_factory=dict)
    comparison: dict[str, Any] | None = None
    limitations: list[str] = field(default_factory=list)
    generated_at: str = field(default_factory=_now)

    def as_dict(self) -> dict[str, Any]:
        executed = [item for item in self.executions if item.get("status") == "completed"]
        skipped = [item for item in self.executions if item.get("status") not in ("completed",)]
        return {
            "receipt_version": RECEIPT_VERSION,
            "generated_at": self.generated_at,
            "workspace": {"id": self.workspace.get("id"), "name": self.workspace.get("name")},
            "project": {
                "id": self.project.get("id"),
                "name": self.project.get("name"),
                "repository_url": self.project.get("repository_url"),
                "website_url": self.project.get("website_url"),
            },
            "repository": self.run.get("repository"),
            "commit_ref": self.run.get("commit_ref"),
            "assessment_at": self.run.get("completed_at") or self.run.get("created_at"),
            "contract": {
                "id": self.contract.get("contract_id") or self.contract.get("id"),
                "version": self.contract.get("version"),
                "approved_at": self.contract.get("approved_at"),
                "requirements": self.contract.get("requirements") or [],
            },
            "executed_checks": [
                {
                    "tool": item.get("tool"),
                    "status": item.get("status"),
                    "attempts": item.get("attempts"),
                    "duration_ms": item.get("duration_ms"),
                    "detail": item.get("detail"),
                }
                for item in executed
            ],
            "not_executed_checks": [
                {"tool": item.get("tool"), "status": item.get("status"), "detail": item.get("detail")}
                for item in skipped
            ],
            "decisions": self.decisions,
            "overall": self.overall,
            "evidence": [
                {
                    "scenario_key": item.get("scenario_key"),
                    "status": item.get("status"),
                    "expected": item.get("expected"),
                    "actual": item.get("actual"),
                    "evidence": item.get("evidence"),
                }
                for item in self.results
            ],
            "previous_assessment": self.comparison,
            "limitations": self.limitations,
            "honesty": (
                "Only executed checks with stored evidence can pass a requirement. "
                "Skipped, failed and unsupported checks are listed rather than treated as clean."
            ),
        }


def build_receipt(
    *,
    workspace: dict[str, Any],
    project: dict[str, Any],
    contract: dict[str, Any],
    run: dict[str, Any],
    results: list[dict[str, Any]],
    executions: list[dict[str, Any]],
    decisions: list[dict[str, Any]],
    overall: dict[str, Any],
    comparison: dict[str, Any] | None = None,
    limitations: list[str] | None = None,
) -> SecurityReceipt:
    defaults = [
        "This receipt describes the checks listed here and nothing more.",
        "Static analysis describes patterns; it does not prove exploitability.",
    ]
    return SecurityReceipt(
        workspace=workspace or {},
        project=project or {},
        contract=contract or {},
        run=run or {},
        results=results or [],
        executions=executions or [],
        decisions=decisions or [],
        overall=overall or {},
        comparison=comparison,
        limitations=defaults + list(limitations or []),
    )


def render_json(receipt: SecurityReceipt) -> str:
    return json.dumps(receipt.as_dict(), indent=2, default=str)


def render_html(receipt: SecurityReceipt) -> str:
    data = receipt.as_dict()
    decisions = "".join(
        f"<tr><td>{_e(item.get('requirement_key'))}</td><td class=\"state {_e(item.get('state'))}\">"
        f"{_e(item.get('state'))}</td><td>{_e(item.get('reason'))}</td></tr>"
        for item in data["decisions"]
    )
    checks = "".join(
        f"<tr><td>{_e(item.get('tool'))}</td><td>{_e(item.get('status'))}</td>"
        f"<td>{_e(item.get('detail'))}</td></tr>"
        for item in data["executed_checks"]
    )
    skipped = "".join(
        f"<li><strong>{_e(item.get('tool'))}</strong> — {_e(item.get('status'))}: {_e(item.get('detail'))}</li>"
        for item in data["not_executed_checks"]
    )
    limitations = "".join(f"<li>{_e(item)}</li>" for item in data["limitations"])
    evidence = "".join(
        f"<tr><td>{_e(item.get('scenario_key'))}</td><td>{_e(item.get('status'))}</td>"
        f"<td>{_e(item.get('expected'))} / {_e(item.get('actual'))}</td></tr>"
        for item in data["evidence"]
    )

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>Security Receipt — {_e(data['project'].get('name'))}</title>
<style>
 body {{ font-family: Inter, system-ui, sans-serif; max-width: 900px; margin: 0 auto; padding: 48px 24px; color: #14121c; }}
 .brand {{ letter-spacing:.22em; font-size:11px; color:#702bff; text-transform:uppercase; }}
 h1 {{ font-size:28px; margin:6px 0; }}
 h2 {{ font-size:17px; margin-top:34px; border-bottom:1px solid #e5e1f2; padding-bottom:8px; }}
 table {{ width:100%; border-collapse:collapse; }}
 td, th {{ text-align:left; border-bottom:1px solid #eee; padding:7px 8px; font-size:13px; }}
 .meta {{ color:#6b6580; font-size:12px; }}
 .state.passed {{ color:#166534; }} .state.failed {{ color:#991b1b; }}
 .state.unverified, .state.needs_manual_review {{ color:#92400e; }}
 .state.unsupported {{ color:#475569; }}
 footer {{ margin-top:40px; color:#6b6580; font-size:11px; }}
</style></head><body>
<p class="brand">VibeCheck · Security Receipt</p>
<h1>{_e(data['project'].get('name'))}</h1>
<p class="meta">Workspace {_e(data['workspace'].get('name'))} · commit {_e(data['commit_ref'] or 'not recorded')}
 · assessment {_e(data['assessment_at'] or 'not recorded')}</p>
<p class="meta">Contract v{_e(data['contract'].get('version'))} · overall
 <strong>{_e(data['overall'].get('state'))}</strong> — {_e(data['overall'].get('reason'))}</p>

<h2>Requirement decisions</h2>
<table><thead><tr><th>Requirement</th><th>State</th><th>Reason</th></tr></thead>
<tbody>{decisions or '<tr><td colspan="3">No requirement was evaluated.</td></tr>'}</tbody></table>

<h2>Executed checks</h2>
<table><thead><tr><th>Tool</th><th>Status</th><th>Detail</th></tr></thead>
<tbody>{checks or '<tr><td colspan="3">No check executed.</td></tr>'}</tbody></table>

<h2>Not executed</h2>
<ul>{skipped or '<li>None recorded.</li>'}</ul>

<h2>Evidence</h2>
<table><thead><tr><th>Scenario</th><th>Status</th><th>Expected / actual</th></tr></thead>
<tbody>{evidence or '<tr><td colspan="3">No evidence rows.</td></tr>'}</tbody></table>

<h2>Limitations</h2>
<ul>{limitations}</ul>

<footer>{_e(data['honesty'])}<br>Receipt {_e(data['receipt_version'])} · generated {_e(data['generated_at'])}</footer>
</body></html>"""


def _pdf_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap(text: str, width: int) -> list[str]:
    words, lines, current = str(text).split(), [], ""
    for word in words:
        if len(current) + len(word) + 1 > width:
            lines.append(current)
            current = word
        else:
            current = f"{current} {word}".strip()
    if current:
        lines.append(current)
    return lines or [""]


def render_pdf(receipt: SecurityReceipt) -> bytes:
    data = receipt.as_dict()
    lines: list[str] = [
        "VibeCheck - Security Receipt",
        f"Project: {data['project'].get('name')}",
        f"Workspace: {data['workspace'].get('name')}",
        f"Commit: {data['commit_ref'] or 'not recorded'}",
        f"Contract version: {data['contract'].get('version')}",
        f"Overall: {data['overall'].get('state')} - {data['overall'].get('reason')}",
        "",
        "Requirement decisions",
    ]
    for item in data["decisions"]:
        lines.extend(_wrap(f"[{item.get('state')}] {item.get('requirement_key')}: {item.get('reason')}", 92))
    lines.extend(["", "Executed checks"])
    for item in data["executed_checks"]:
        lines.extend(_wrap(f"- {item.get('tool')} ({item.get('status')}): {item.get('detail')}", 92))
    if not data["executed_checks"]:
        lines.append("- none")
    lines.extend(["", "Not executed"])
    for item in data["not_executed_checks"]:
        lines.extend(_wrap(f"- {item.get('tool')}: {item.get('status')} - {item.get('detail')}", 92))
    if not data["not_executed_checks"]:
        lines.append("- none recorded")
    lines.extend(["", "Evidence"])
    for item in data["evidence"]:
        lines.extend(
            _wrap(
                f"- {item.get('scenario_key')}: {item.get('status')} (expected {item.get('expected')}, actual {item.get('actual')})",
                92,
            )
        )
    lines.extend(["", "Limitations"])
    for item in data["limitations"]:
        lines.extend(_wrap(f"- {item}", 92))
    lines.extend(["", "Only executed checks with stored evidence can pass a requirement."])

    pages = [lines[index : index + 52] for index in range(0, len(lines), 52)] or [[""]]
    objects: list[bytes] = [b"<< /Type /Catalog /Pages 2 0 R >>"]
    kids = " ".join(f"{3 + index * 2} 0 R" for index in range(len(pages)))
    objects.append(f"<< /Type /Pages /Kids [{kids}] /Count {len(pages)} >>".encode())
    font_obj = 3 + len(pages) * 2

    for index, page_lines in enumerate(pages):
        page_obj = 3 + index * 2
        objects.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            f"/Resources << /Font << /F1 {font_obj} 0 R >> >> /Contents {page_obj + 1} 0 R >>".encode()
        )
        stream_parts = ["BT", "/F1 11 Tf", "14 TL", "48 794 Td"]
        stream_parts += [f"({_pdf_escape(line[:110])}) Tj T*" for line in page_lines]
        stream_parts.append("ET")
        stream = "\n".join(stream_parts).encode("latin-1", "replace")
        objects.append(b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream")

    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")

    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for number, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{number} 0 obj\n".encode() + body + b"\nendobj\n"

    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode() + b"0000000000 65535 f \n"
    for offset in offsets[1:]:
        out += f"{offset:010d} 00000 n \n".encode()
    out += f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return bytes(out)
