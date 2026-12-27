"""Core data models, severity ranking, fingerprinting, and scoring logic."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]

    @property
    def weight(self) -> int:
        return {
            Severity.INFO: 0,
            Severity.LOW: 2,
            Severity.MEDIUM: 6,
            Severity.HIGH: 14,
            Severity.CRITICAL: 25,
        }[self]

    @property
    def sarif_level(self) -> str:
        return {
            Severity.INFO: "note",
            Severity.LOW: "note",
            Severity.MEDIUM: "warning",
            Severity.HIGH: "error",
            Severity.CRITICAL: "error",
        }[self]


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    title: str
    severity: Severity
    category: str
    owasp: str
    description: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "category": self.category,
            "owasp": self.owasp,
            "description": self.description,
            "remediation": self.remediation,
        }


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: Severity
    category: str
    owasp: str
    file: str  # POSIX relative path inside scanned root
    line: int
    excerpt: str
    message: str
    remediation: str

    @property
    def fingerprint(self) -> str:
        raw = f"{self.rule_id}|{self.file}|{self.line}|{self.excerpt[:80]}"
        return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "fingerprint": self.fingerprint,
            "title": self.title,
            "severity": self.severity.value,
            "category": self.category,
            "owasp": self.owasp,
            "file": self.file,
            "line": self.line,
            "excerpt": self.excerpt,
            "message": self.message,
            "remediation": self.remediation,
        }


def compute_score_and_grade(findings: list[Finding]) -> tuple[int, str]:
    """Compute a deterministic 0-100 posture score and A-F letter grade."""
    penalty = sum(f.severity.weight for f in findings)
    score = max(0, 100 - min(100, penalty))
    if score >= 90 and not any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in findings):
        grade = "A"
    elif score >= 80 and not any(f.severity == Severity.CRITICAL for f in findings):
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"
    return score, grade


@dataclass
class ScanResult:
    root: str
    files_scanned: int
    scanned_paths: list[str]
    findings: list[Finding] = field(default_factory=list)
    suppressed_count: int = 0
    baselined_count: int = 0
    warnings: list[str] = field(default_factory=list)

    @property
    def score(self) -> int:
        return compute_score_and_grade(self.findings)[0]

    @property
    def grade(self) -> str:
        return compute_score_and_grade(self.findings)[1]

    @property
    def counts_by_severity(self) -> dict[str, int]:
        counts = {s.value: 0 for s in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    def has_at_or_above(self, threshold: Severity) -> bool:
        return any(f.severity.rank >= threshold.rank for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "root": self.root,
            "files_scanned": self.files_scanned,
            "score": self.score,
            "grade": self.grade,
            "counts": self.counts_by_severity,
            "suppressed_inline": self.suppressed_count,
            "suppressed_baseline": self.baselined_count,
            "scanned_paths": self.scanned_paths,
            "findings": [f.to_dict() for f in self.findings],
            "warnings": self.warnings,
        }
