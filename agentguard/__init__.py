"""agentguard-ci: Zero-dependency static security scanner for AI coding-agent configs and CI workflows."""

from .engine import scan_repository
from .formatters import (
    format_html,
    format_json,
    format_markdown,
    format_sarif,
    format_text,
)
from .models import Finding, RuleSpec, ScanResult, Severity

__version__ = "0.1.0"
__all__ = [
    "Finding",
    "RuleSpec",
    "ScanResult",
    "Severity",
    "__version__",
    "format_html",
    "format_json",
    "format_markdown",
    "format_sarif",
    "format_text",
    "scan_repository",
]
