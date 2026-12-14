"""
Tests for redaction of secret and client-data findings.
A file holding a fake key is scanned, and neither the finding nor the PR comment may contain the value.
The rule, file and line must still appear, and other rules must keep their code snippet.
"""

import os
import sys
import tempfile
import unittest
from dataclasses import asdict

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))

from redaction import REDACTED_MARKER, redact_finding  # noqa: E402
from report_to_pr import _format_finding  # noqa: E402
from security_audit import scan_file  # noqa: E402

FAKE_SECRET = "Zq9" + "RealLookingValue42"


class TestSecretRedaction(unittest.TestCase):
    def _secret_findings(self) -> list:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as handle:
            handle.write(f'api_key = "{FAKE_SECRET}"\n')
            path = handle.name
        try:
            return [f for f in scan_file(path) if f.rule_id == "SEC-001"]
        finally:
            os.unlink(path)

    def test_report_snippet_has_no_secret(self) -> None:
        findings = self._secret_findings()
        self.assertTrue(findings)
        for finding in findings:
            self.assertNotIn(FAKE_SECRET, finding.code_snippet)
            self.assertIn(REDACTED_MARKER, finding.code_snippet)
            self.assertEqual(finding.line_number, 1)

    def test_pr_comment_masks_old_unredacted_reports(self) -> None:
        old = {"rule_id": "SEC-001", "rule_name": "Hardcoded secret: Hardcoded API key",
               "file_path": "app.py", "line_number": 7, "code_snippet": f'api_key = "{FAKE_SECRET}"',
               "description": "d", "remediation": "r"}
        lines: list[str] = []
        _format_finding(lines, old)
        comment = "\n".join(lines)
        self.assertNotIn(FAKE_SECRET, comment)
        self.assertIn("`app.py` (line 7)", comment)
        self.assertIn("Hardcoded secret", comment)

    def test_client_data_is_masked(self) -> None:
        finding = {"rule_id": "GOV-007", "rule_name": "Possible client data: Email", "code_snippet": "a@b.example"}
        self.assertNotIn("a@b.example", redact_finding(finding)["code_snippet"])

    def test_connection_string_password_never_appears(self) -> None:
        password = "hunt" + "er2pass"
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as handle:
            handle.write(f'DB = "postgresql://admin:{password}@db.internal:5432/app"\n')
            path = handle.name
        try:
            findings = [f for f in scan_file(path) if f.rule_id == "SEC-006"]
        finally:
            os.unlink(path)
        self.assertTrue(findings)
        for finding in findings:
            self.assertNotIn(password, finding.code_snippet)
            lines: list[str] = []
            _format_finding(lines, asdict(finding))
            self.assertNotIn(password, "\n".join(lines))

    def test_old_connection_string_reports_are_masked(self) -> None:
        password = "hunt" + "er2pass"
        old = {"rule_id": "SEC-006", "rule_name": "Exposed connection string: PostgreSQL",
               "code_snippet": f'DB = "postgresql://admin:{password}@db...[REDACTED]'}
        self.assertNotIn(password, redact_finding(old)["code_snippet"])

    def test_other_rules_keep_their_snippet(self) -> None:
        finding = {"rule_id": "SEC-003", "rule_name": "Dangerous pattern: eval()", "code_snippet": "eval(x)"}
        self.assertEqual(redact_finding(finding)["code_snippet"], "eval(x)")


if __name__ == "__main__":
    unittest.main()
