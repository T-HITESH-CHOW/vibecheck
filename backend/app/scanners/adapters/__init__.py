"""Scanner adapters.

Adding a scanner means implementing ScannerAdapter and registering it in
app.scanners.health.ADAPTERS. The worker, the API and the UI read the same
contract, so no orchestration code changes per tool.
"""

from app.scanners.adapters.base import (
    DEPTHS,
    ScannerAdapter,
    ScannerRun,
    ScannerStatus,
    ScanOptions,
)
from app.scanners.adapters.semgrep import SemgrepAdapter

__all__ = [
    "DEPTHS",
    "ScannerAdapter",
    "ScannerRun",
    "ScannerStatus",
    "ScanOptions",
    "SemgrepAdapter",
]
