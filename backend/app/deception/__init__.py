"""AI Deception Security.

Review authorised honeypot and decoy deployments, measure whether the monitoring
around them has evidence behind it, and let a model explain and prioritise the
gaps. The AI layer never rewrites what the deterministic checker observed.
"""

from app.deception.review import (
    AUTOMATED_KINDS,
    CONTROL_KINDS,
    DeceptionConfiguration,
    analyse,
    build_payload,
    coverage,
    deterministic_review,
    normalize_configuration,
)

__all__ = [
    "AUTOMATED_KINDS",
    "CONTROL_KINDS",
    "DeceptionConfiguration",
    "analyse",
    "build_payload",
    "coverage",
    "deterministic_review",
    "normalize_configuration",
]
