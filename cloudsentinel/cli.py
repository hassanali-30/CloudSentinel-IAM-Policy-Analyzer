"""Command-line interface for CloudSentinel."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .analyzer import PolicyValidationError, analyze_policy
from .models import SEVERITY_ORDER
from .reports import render_json, render_sarif, render_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cloudsentinel",
        description="Analyze AWS IAM policy JSON files for dangerous permission patterns.",
    )
    parser.add_argument("policy", type=Path, help="path to an IAM policy JSON file")
    parser.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    parser.add_argument("--output", type=Path, help="write the report to this file")
    parser.add_argument(
        "--fail-on",
        choices=("none", "low", "medium", "high", "critical"),
        default="none",
        help="exit with status 1 when a finding at or above this severity exists",
    )
    return parser


def _threshold_failed(result, threshold: str) -> bool:
    if threshold == "none":
        return False
    limit = SEVERITY_ORDER[threshold]
    return any(SEVERITY_ORDER[finding.severity] <= limit for finding in result.findings)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        with args.policy.open(encoding="utf-8") as handle:
            policy = json.load(handle)
        result = analyze_policy(policy)
    except (OSError, json.JSONDecodeError, PolicyValidationError) as exc:
        print(f"cloudsentinel: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        report = render_json(result)
    elif args.format == "sarif":
        report = render_sarif(result, args.policy.as_posix())
    else:
        report = render_text(result)

    if args.output:
        try:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(report, encoding="utf-8")
        except OSError as exc:
            print(f"cloudsentinel: {exc}", file=sys.stderr)
            return 2
    else:
        print(report, end="")
    return 1 if _threshold_failed(result, args.fail_on) else 0
