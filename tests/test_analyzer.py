import unittest

from cloudsentinel import PolicyValidationError, analyze_policy


def policy(statement):
    return {"Version": "2012-10-17", "Statement": statement}


class AnalyzerTests(unittest.TestCase):
    def test_least_privilege_policy_is_clean(self):
        result = analyze_policy(policy({
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:ListBucket"],
            "Resource": [
                "arn:aws:s3:::company-reports",
                "arn:aws:s3:::company-reports/*",
            ],
        }))
        self.assertEqual(result.score, 0)
        self.assertEqual(result.rating, "none")
        self.assertEqual(result.findings, ())

    def test_full_administrator_access_is_critical(self):
        result = analyze_policy(policy({"Effect": "Allow", "Action": "*", "Resource": "*"}))
        self.assertEqual([item.rule_id for item in result.findings], ["CS001"])
        self.assertEqual(result.findings[0].severity, "critical")
        self.assertEqual(result.rating, "critical")

    def test_deny_statement_is_not_reported_as_a_grant(self):
        result = analyze_policy(policy({"Effect": "Deny", "Action": "*", "Resource": "*"}))
        self.assertFalse(result.findings)

    def test_not_action_allow_is_high_risk(self):
        result = analyze_policy(policy({
            "Effect": "Allow", "NotAction": ["iam:*"], "Resource": "*"
        }))
        self.assertEqual(result.findings[0].rule_id, "CS002")

    def test_service_wildcard_is_detected(self):
        result = analyze_policy(policy({
            "Effect": "Allow", "Action": ["logs:*"], "Resource": "*"
        }))
        self.assertIn("CS003", {item.rule_id for item in result.findings})

    def test_unrestricted_pass_role_is_critical(self):
        result = analyze_policy(policy({
            "Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"
        }))
        self.assertEqual(result.findings[0].rule_id, "CS004")

    def test_policy_mutation_is_privilege_escalation(self):
        result = analyze_policy(policy({
            "Effect": "Allow",
            "Action": ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"],
            "Resource": "*",
        }))
        self.assertEqual(result.findings[0].rule_id, "CS005")

    def test_public_principal_is_detected_in_dictionary_form(self):
        result = analyze_policy(policy({
            "Effect": "Allow",
            "Principal": {"AWS": "*"},
            "Action": "sts:AssumeRole",
            "Resource": "*",
        }))
        self.assertIn("CS006", {item.rule_id for item in result.findings})

    def test_public_principal_with_org_boundary_is_not_flagged(self):
        result = analyze_policy(policy({
            "Effect": "Allow",
            "Principal": "*",
            "Action": "sts:AssumeRole",
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-example"}},
        }))
        self.assertNotIn("CS006", {item.rule_id for item in result.findings})

    def test_public_principal_with_negated_boundary_is_flagged(self):
        result = analyze_policy(policy({
            "Effect": "Allow",
            "Principal": "*",
            "Action": "sts:AssumeRole",
            "Resource": "*",
            "Condition": {
                "StringNotEquals": {"aws:PrincipalOrgID": "o-example"},
                "NotIpAddress": {"aws:SourceIp": "192.0.2.0/24"},
            },
        }))
        self.assertIn("CS006", {item.rule_id for item in result.findings})

    def test_sensitive_action_with_wildcard_resource_is_high_risk(self):
        result = analyze_policy(policy({
            "Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": "*"
        }))
        self.assertEqual(result.findings[0].rule_id, "CS007")

    def test_statement_object_is_normalized(self):
        result = analyze_policy(policy({
            "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::bucket/*"
        }))
        self.assertEqual(result.statement_count, 1)

    def test_findings_are_sorted_by_severity(self):
        result = analyze_policy(policy([
            {"Effect": "Allow", "Action": "logs:*", "Resource": "*"},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"},
        ]))
        self.assertEqual(result.findings[0].severity, "critical")

    def test_risk_score_is_capped_at_100(self):
        statements = [
            {"Effect": "Allow", "Action": "*", "Resource": "*"}
            for _ in range(4)
        ]
        self.assertEqual(analyze_policy(policy(statements)).score, 100)

    def test_missing_statement_is_rejected(self):
        with self.assertRaisesRegex(PolicyValidationError, "missing Statement"):
            analyze_policy({"Version": "2012-10-17"})

    def test_invalid_action_type_is_rejected(self):
        with self.assertRaisesRegex(PolicyValidationError, "Action"):
            analyze_policy(policy({"Effect": "Allow", "Action": 42, "Resource": "*"}))

    def test_action_and_not_action_cannot_be_combined(self):
        with self.assertRaisesRegex(PolicyValidationError, "exactly one"):
            analyze_policy(policy({
                "Effect": "Allow", "Action": "s3:GetObject", "NotAction": "iam:*", "Resource": "*"
            }))

    def test_invalid_condition_type_is_rejected(self):
        with self.assertRaisesRegex(PolicyValidationError, "Condition"):
            analyze_policy(policy({
                "Effect": "Allow", "Action": "s3:GetObject", "Resource": "*", "Condition": []
            }))


if __name__ == "__main__":
    unittest.main()


def test_action_wildcard_does_not_match_a_broader_action_expression():
    from cloudsentinel.analyzer import _matches_any

    assert _matches_any("s3:GetObject", ("s3:GetObject*",))
    assert not _matches_any("s3:GetObject*", ("s3:GetObject",))
