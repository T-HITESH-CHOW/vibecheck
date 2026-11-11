"""OmniRoute V2 — the assessment orchestration engine.

Modules:
  tools       declarative tool registry (what may be selected)
  adapters    framework detection and capability reporting
  providers   AI provider abstraction, with a deterministic null provider
  planner     contract-aware plan construction (model-assisted, never required)
  router      compatibility-based tool selection
  coordinator lifecycle, dependencies, timeouts, retries, idempotency
  evidence    correlation and coverage-gap analysis over execution records
  decision    verification decision states
"""

from app.omniroute.decision import DECISION_STATES, decide_requirement, overall_decision
from app.omniroute.evidence import analyse_evidence
from app.omniroute.planner import AssessmentPlan, AssessmentRequest, build_plan
from app.omniroute.tools import TOOLS, catalogue, get_tool

__all__ = [
    "AssessmentPlan",
    "AssessmentRequest",
    "DECISION_STATES",
    "TOOLS",
    "analyse_evidence",
    "build_plan",
    "catalogue",
    "decide_requirement",
    "get_tool",
    "overall_decision",
]
