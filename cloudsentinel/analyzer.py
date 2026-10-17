"""Offline AWS IAM policy analysis engine."""

from __future__ import annotations

from fnmatch import fnmatchcase
from typing import Any

from .models import Finding, SEVERITY_ORDER, ScanResult


class PolicyValidationError(ValueError):
    """Raised when input is not a structurally valid IAM policy document."""


PRIVILEGE_ESCALATION_ACTIONS = {
    "iam:attachgrouppolicy",
    "iam:attachrolepolicy",
    "iam:attachuserpolicy",
    "iam:createaccesskey",
    "iam:createpolicyversion",
    "iam:putgrouppolicy",
    "iam:putrolepolicy",
    "iam:putuserpolicy",
    "iam:setdefaultpolicyversion",
    "iam:updateassumerolepolicy",
    "lambda:createfunction",
    "lambda:updatefunctioncode",
}

SENSITIVE_WRITE_PATTERNS = (
    "ec2:*",
    "ec2:runinstances",
    "kms:decrypt",
    "kms:encrypt",
    "kms:generatedatakey*",
    "lambda:*",
    "s3:delete*",
    "s3:put*",
    "secretsmanager:getsecretvalue",
    "ssm:getparameter*",
)

RESTRICTIVE_CONDITION_KEYS = {
    "aws:principalarn",
    "aws:principalorgid",
    "aws:sourceaccount",
    "aws:sourcearn",
    "aws:sourceip",
    "aws:sourcevpc",
    "aws:sourcevpce",
}


def _string_list(value: Any, field: str, statement_index: int) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and value and all(isinstance(item, str) for item in value):
        return value
    raise PolicyValidationError(
        f"Statement {statement_index}: {field} must be a string or non-empty list of strings"
    )


def _has_star_principal(principal: Any) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        return any(value == "*" or (isinstance(value, list) and "*" in value)
                   for value in principal.values())
    return False


def _has_restrictive_condition(condition: Any) -> bool:
    """Return whether a condition narrows access to a recognized boundary.

    Negated IAM operators describe principals outside a boundary, so merely
    finding a known key under them must not make a public principal look safe.
    The Null operator only checks key presence and likewise does not constrain
    the key's value.
    """
    if not isinstance(condition, dict):
        return False
    for operator, values in condition.items():
        base_operator = str(operator).rsplit(":", 1)[-1].lower()
        if (
            base_operator == "null"
            or base_operator.startswith("not")
            or "notequals" in base_operator
            or base_operator.endswith("notlike")
        ):
            continue
        if isinstance(values, dict):
            keys = {str(key).lower() for key in values}
            if keys & RESTRICTIVE_CONDITION_KEYS:
                return True
    return False


def _matches_any(action: str, patterns: tuple[str, ...]) -> bool:
    action = action.lower()
    return any(fnmatchcase(action, pattern) or fnmatchcase(pattern, action) for pattern in patterns)


def _finding(rule_id: str, severity: str, title: str, description: str,
             remediation: str, index: int, evidence: str) -> Finding:
    return Finding(rule_id, severity, title, description, remediation, index, evidence)


def validate_policy(policy: Any) -> list[dict[str, Any]]:
    if not isinstance(policy, dict):
        raise PolicyValidationError("Policy document must be a JSON object")
    if "Statement" not in policy:
        raise PolicyValidationError("Policy document is missing Statement")
    statements = policy["Statement"]
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list) or not statements:
        raise PolicyValidationError("Statement must be an object or non-empty list")
    if not all(isinstance(statement, dict) for statement in statements):
        raise PolicyValidationError("Every Statement entry must be an object")
    return statements


def analyze_policy(policy: Any) -> ScanResult:
    """Analyze one IAM identity, resource, or trust policy."""
    statements = validate_policy(policy)
    findings: list[Finding] = []

    for index, statement in enumerate(statements):
        effect = statement.get("Effect")
        if effect not in {"Allow", "Deny"}:
            raise PolicyValidationError(f"Statement {index}: Effect must be Allow or Deny")
        if effect == "Deny":
            continue

        has_action = "Action" in statement
        has_not_action = "NotAction" in statement
        if has_action == has_not_action:
            raise PolicyValidationError(
                f"Statement {index}: specify exactly one of Action or NotAction"
            )

        resources = _string_list(statement.get("Resource", "*"), "Resource", index)
        broad_resource = "*" in resources
        condition = statement.get("Condition", {})

        if has_not_action:
            excluded = _string_list(statement["NotAction"], "NotAction", index)
            if broad_resource:
                findings.append(_finding(
                    "CS002", "high", "Broad Allow with NotAction",
                    "Allow with NotAction and Resource '*' grants every action except the exclusions.",
                    "Replace NotAction with an explicit allowlist of required actions and resources.",
                    index, f"NotAction={excluded!r}, Resource='*'",
                ))
            actions: list[str] = []
        else:
            actions = _string_list(statement["Action"], "Action", index)

        normalized = [action.lower() for action in actions]
        is_full_admin = "*" in normalized and broad_resource
        if is_full_admin:
            findings.append(_finding(
                "CS001", "critical", "Unrestricted administrator access",
                "The statement allows every AWS action against every resource.",
                "Replace wildcards with the smallest required action and resource allowlists.",
                index, "Action='*', Resource='*'",
            ))

        if not is_full_admin:
            service_wildcards = sorted(action for action in actions if action.endswith(":*"))
            if service_wildcards:
                findings.append(_finding(
                    "CS003", "high", "Service-wide permissions",
                    "The statement grants every action for one or more AWS services.",
                    "Allow only the API operations required by the workload.",
                    index, f"Action={service_wildcards!r}",
                ))

        pass_role = any(action == "iam:passrole" for action in normalized)
        if pass_role and broad_resource:
            findings.append(_finding(
                "CS004", "critical", "Unrestricted iam:PassRole",
                "The principal can pass any IAM role, which can enable privilege escalation.",
                "Scope iam:PassRole to named role ARNs and restrict iam:PassedToService.",
                index, "Action includes iam:PassRole, Resource='*'",
            ))

        escalation = sorted(set(normalized) & PRIVILEGE_ESCALATION_ACTIONS)
        if escalation and broad_resource:
            findings.append(_finding(
                "CS005", "critical", "Privilege-escalation capability",
                "Sensitive IAM or compute mutation actions are allowed without resource scoping.",
                "Remove the actions or scope them to approved resources and deployment roles.",
                index, f"Action={escalation!r}, Resource='*'",
            ))

        if (_has_star_principal(statement.get("Principal")) and
                not _has_restrictive_condition(condition)):
            findings.append(_finding(
                "CS006", "critical", "Unrestricted public principal",
                "The resource or trust policy allows every principal without a recognized boundary condition.",
                "Specify trusted principal ARNs or add source account, organization, VPC, or IP conditions.",
                index, "Principal='*' without a restrictive condition",
            ))

        sensitive = sorted(action for action in actions if _matches_any(action, SENSITIVE_WRITE_PATTERNS))
        covered_by_specific_rule = pass_role or bool(escalation) or bool(
            [action for action in actions if action.endswith(":*")]
        )
        if broad_resource and sensitive and not is_full_admin and not covered_by_specific_rule:
            findings.append(_finding(
                "CS007", "high", "Sensitive action uses a wildcard resource",
                "A sensitive data or mutation action is not restricted to named resources.",
                "Replace Resource '*' with the exact ARNs required by the workload.",
                index, f"Action={sensitive!r}, Resource='*'",
            ))

        if statement.get("Condition") is not None and not isinstance(condition, dict):
            raise PolicyValidationError(f"Statement {index}: Condition must be an object")

    findings.sort(key=lambda item: (SEVERITY_ORDER[item.severity], item.statement_index, item.rule_id))
    return ScanResult(tuple(findings), len(statements))
