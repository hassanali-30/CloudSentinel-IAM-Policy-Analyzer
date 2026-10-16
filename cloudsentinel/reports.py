"""Output formatters for CloudSentinel scan results."""

from __future__ import annotations

import json

from .models import ScanResult


def render_text(result: ScanResult) -> str:
    lines = [
        "CloudSentinel IAM Policy Report",
        f"Risk: {result.rating.upper()} ({result.score}/100)",
        f"Statements: {result.statement_count} | Findings: {len(result.findings)}",
    ]
    if not result.findings:
        lines.append("\nNo risky patterns detected by the current ruleset.")
        return "\n".join(lines) + "\n"

    for finding in result.findings:
        lines.extend([
            "",
            f"[{finding.severity.upper()}] {finding.rule_id}: {finding.title}",
            f"  Statement: {finding.statement_index}",
            f"  Evidence: {finding.evidence}",
            f"  Why: {finding.description}",
            f"  Fix: {finding.remediation}",
        ])
    return "\n".join(lines) + "\n"


def render_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2, sort_keys=True) + "\n"


def render_sarif(result: ScanResult, artifact: str) -> str:
    rule_map = {}
    sarif_results = []
    levels = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    for finding in result.findings:
        rule_map[finding.rule_id] = {
            "id": finding.rule_id,
            "name": finding.title.replace(" ", ""),
            "shortDescription": {"text": finding.title},
            "help": {"text": finding.remediation},
            "properties": {"security-severity": str({"critical": 9.5, "high": 8.0, "medium": 5.0, "low": 2.0}[finding.severity])},
        }
        sarif_results.append({
            "ruleId": finding.rule_id,
            "level": levels[finding.severity],
            "message": {"text": f"{finding.description} {finding.remediation}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": artifact},
                    "region": {"startLine": 1},
                }
            }],
            "properties": {
                "statementIndex": finding.statement_index,
                "evidence": finding.evidence,
            },
        })

    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "CloudSentinel",
                    "informationUri": "https://github.com/hassanali-30/CloudSentinel-IAM-Policy-Analyzer",
                    "rules": list(rule_map.values()),
                }
            },
            "results": sarif_results,
        }],
    }
    return json.dumps(document, indent=2, sort_keys=True) + "\n"
