import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

from cloudsentinel.cli import main
from cloudsentinel.reports import render_sarif
from cloudsentinel import analyze_policy


class CliTests(unittest.TestCase):
    def write_policy(self, directory, statement):
        path = Path(directory) / "policy.json"
        path.write_text(json.dumps({"Version": "2012-10-17", "Statement": statement}))
        return path

    def test_text_scan_succeeds_for_safe_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_policy(directory, {
                "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::reports/*"
            })
            output = StringIO()
            with redirect_stdout(output):
                status = main([str(path)])
        self.assertEqual(status, 0)
        self.assertIn("Risk: NONE", output.getvalue())

    def test_fail_on_threshold_returns_one(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_policy(directory, {"Effect": "Allow", "Action": "*", "Resource": "*"})
            with redirect_stdout(StringIO()):
                status = main([str(path), "--fail-on", "high"])
        self.assertEqual(status, 1)

    def test_json_report_can_be_written(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_policy(directory, {"Effect": "Allow", "Action": "*", "Resource": "*"})
            report = Path(directory) / "reports" / "scan.json"
            status = main([str(path), "--format", "json", "--output", str(report)])
            document = json.loads(report.read_text())
        self.assertEqual(status, 0)
        self.assertEqual(document["summary"]["rating"], "critical")

    def test_invalid_json_returns_two(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "broken.json"
            path.write_text("{")
            error = StringIO()
            with redirect_stderr(error):
                status = main([str(path)])
        self.assertEqual(status, 2)
        self.assertIn("cloudsentinel:", error.getvalue())

    def test_sarif_is_version_2_1(self):
        result = analyze_policy({
            "Version": "2012-10-17",
            "Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"},
        })
        document = json.loads(render_sarif(result, "policy.json"))
        self.assertEqual(document["version"], "2.1.0")
        self.assertEqual(document["runs"][0]["results"][0]["ruleId"], "CS001")


if __name__ == "__main__":
    unittest.main()
