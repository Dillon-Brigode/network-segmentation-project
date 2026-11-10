"""Read-only reuse of the repository's existing topology and lifecycle helpers."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
for directory in (ROOT / "scanner_1.0", ROOT / "batch config"):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))

from budget_v2 import ProbeBudget
from lab import _link_kwargs, _load_dependencies
from lab_v2 import cleanup_lab, configure_ports, preflight
from runtime_v2 import BuildGuard, graceful_signals

__all__ = ["ROOT", "ProbeBudget", "BuildGuard", "graceful_signals", "cleanup_lab",
           "configure_ports", "preflight", "_link_kwargs", "_load_dependencies"]
