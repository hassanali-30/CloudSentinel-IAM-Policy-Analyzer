"""Data models used by CloudSentinel."""

from __future__ import annotations

from dataclasses import asdict, dataclass


SEVERITY_WEIGHTS = {"critical": 40, "high": 20, "medium": 8, "low": 3}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    title: str
    description: str
    remediation: str
    statement_index: int
    evidence: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class ScanResult:
    findings: tuple[Finding, ...]
    statement_count: int

    @property
    def score(self) -> int:
        return min(100, sum(SEVERITY_WEIGHTS[item.severity] for item in self.findings))

    @property
    def rating(self) -> str:
        if not self.findings:
            return "none"
        return min(self.findings, key=lambda item: SEVERITY_ORDER[item.severity]).severity

    def to_dict(self) -> dict:
        counts = {severity: 0 for severity in SEVERITY_WEIGHTS}
        for finding in self.findings:
            counts[finding.severity] += 1
        return {
            "summary": {
                "score": self.score,
                "rating": self.rating,
                "statement_count": self.statement_count,
                "finding_count": len(self.findings),
                "severity_counts": counts,
            },
            "findings": [finding.to_dict() for finding in self.findings],
        }
