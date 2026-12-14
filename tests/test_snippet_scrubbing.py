"""
Tests that no finding snippet can carry a credential or personal value, whatever rule produced it.
Each proven leak is scanned from a temporary file and checked in the JSON report and the rendered PR comment,
and a mixed fixture is scanned end to end without knowing which rules fire.
Ordinary snippets must stay readable and scrubbing must be stable when applied to already scrubbed text.
"""

import json
import os
import shutil
import sys
import tempfile
import unittest
from dataclasses import asdict
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))

import security_audit  # noqa: E402
from redaction import line_snippet, redact_finding, scrub_snippet  # noqa: E402
from report_to_pr import format_comment  # noqa: E402

MARKER = "<!-- test -->"
# Values are split so that this file does not itself look like it holds credentials.
SQL_PW = "sqlSecret" + "Pw1"
BEARER = "bearerTok" + "99887766"
SHELL_PW = "shellPw" + "12345"
QUERY_TOKEN = "xssTok" + "998877"
JS_PW = "jsWrite" + "Pw123"
C_PW = "cPassw0rd" + "Literal"
JAVA_PW = "javaPw" + "12345"
CUSTOM_PW = "customRule" + "Pw42"
YAML_TOKEN = "yamlTok" + "554433"
EVAL_SECRET = "evalSecret" + "987"
C_SYS_PW = "cSysPw" + "1234"

LEAK_CASES = {
    "sql.py": (f"q = \"SELECT * FROM users WHERE password='{SQL_PW}' AND id=\" + uid\n", SQL_PW),
    "bearer.py": (f"os.system(\"curl -H 'Authorization: Bearer {BEARER}' http://x \" + y)\n", BEARER),
    "shell.py": (f"subprocess.call(\"mysql -p{SHELL_PW} \" + y, shell=True)\n", SHELL_PW),
    "query.js": (f"el.innerHTML = \"<a href='?token={QUERY_TOKEN}'>\" + x;\n", QUERY_TOKEN),
    "write.js": (f"document.write(\"pw={JS_PW}\" + y);\n", JS_PW),
    "c.c": (f"void f(){{ strcpy(buf, \"{C_PW}\"); }}\n", C_PW),
    "A.java": (f"class A {{ void f(){{ stmt.executeQuery(\"SELECT * FROM u WHERE pw='{JAVA_PW}' \" + x); }} }}\n",
               JAVA_PW),
    "yaml_load.py": (f"cfg = yaml.load(fetch(\"https://h/c?token={YAML_TOKEN}\"))\n", YAML_TOKEN),
}

FIXTURE_FILES = {
    "app.py": (
        f"q = \"SELECT * FROM users WHERE password='{SQL_PW}' AND id=\" + uid\n"
        f"os.system(\"curl -H 'Authorization: Bearer {BEARER}' http://x \" + y)\n"
        f"subprocess.call(\"mysql -p{SHELL_PW} \" + y, shell=True)\n"
        f"eval(\"x='{EVAL_SECRET}'\" + y)\n"
        "try:\n    pass\nexcept:\n    pass\n"
    ),
    "p.js": LEAK_CASES["query.js"][0] + LEAK_CASES["write.js"][0],
    "c.c": f"void f(){{ strcpy(buf, \"{C_PW}\"); system(\"login -p {C_SYS_PW}\"); }}\n",
    "A.java": LEAK_CASES["A.java"][0],
}
FIXTURE_SECRETS = (SQL_PW, BEARER, SHELL_PW, EVAL_SECRET, QUERY_TOKEN, JS_PW, C_PW, JAVA_PW, C_SYS_PW)


class _TempDirCase(unittest.TestCase):
    def setUp(self) -> None:
        self.root = tempfile.mkdtemp()

    def tearDown(self) -> None:
        shutil.rmtree(self.root)

    def _write(self, name: str, content: str) -> str:
        path = os.path.join(self.root, name)
        with open(path, "w") as handle:
            handle.write(content)
        return path

    def _scan(self, files: dict) -> dict:
        paths = [self._write(name, content) for name, content in files.items()]
        return asdict(security_audit.run_scan(paths, self.root))

    def assert_absent(self, secret: str, report: dict) -> None:
        self.assertTrue(report["findings"], "the leak case produced no finding")
        self.assertNotIn(secret, json.dumps(report))
        self.assertNotIn(secret, format_comment(report, MARKER))


class TestProvenLeaks(_TempDirCase):
    def test_each_proven_leak_is_masked(self) -> None:
        for name, (content, secret) in LEAK_CASES.items():
            with self.subTest(case=name):
                self.assert_absent(secret, self._scan({name: content}))

    def test_line_matching_sec001_and_sec002_is_masked_on_both(self) -> None:
        report = self._scan({"both.py": LEAK_CASES["sql.py"][0]})
        rules = {f["rule_id"] for f in report["findings"]}
        self.assertTrue({"SEC-001", "SEC-002"} <= rules)
        self.assert_absent(SQL_PW, report)

    def test_custom_rule_snippet_is_masked(self) -> None:
        rule = {"rule_id": "CUSTOM-001", "rule_name": "Legacy login call", "scanner": "security",
                "pattern": r"legacy_login\("}
        with mock.patch.dict(security_audit._CFG, {"custom_rules": [rule]}):
            report = self._scan({"custom.py": f"legacy_login(user, '{CUSTOM_PW}')\n"})
        self.assertIn("CUSTOM-001", {f["rule_id"] for f in report["findings"]})
        self.assert_absent(CUSTOM_PW, report)

    def test_bare_except_snippet_stays_readable(self) -> None:
        report = self._scan({"exc.py": "try:\n    pass\nexcept:\n    pass\n"})
        snippets = [f["code_snippet"] for f in report["findings"] if f["rule_id"] == "SEC-007"]
        self.assertEqual(snippets, ["except:"])


class TestFixtureIsRuleAgnostic(_TempDirCase):
    def test_no_fixture_secret_reaches_report_or_comment(self) -> None:
        report = self._scan(FIXTURE_FILES)
        self.assertGreaterEqual(len({f["rule_id"] for f in report["findings"]}), 5)
        rendered = json.dumps(report) + format_comment(report, MARKER)
        for secret in FIXTURE_SECRETS:
            with self.subTest(secret=secret):
                self.assertNotIn(secret, rendered)


class TestOldReportsAreMasked(unittest.TestCase):
    def test_comment_from_old_report_is_scrubbed(self) -> None:
        old = {"files_scanned": 1, "total_findings": 2, "critical_count": 1, "high_count": 1,
               "medium_count": 0, "low_count": 0, "blocks_merge": True, "findings": [
                   {"rule_id": "SEC-002", "rule_name": "SQL injection risk: concat", "severity": "critical",
                    "file_path": "a.py", "line_number": 3, "code_snippet": LEAK_CASES["sql.py"][0].strip(),
                    "description": "d", "remediation": "r"},
                   {"rule_id": "CUSTOM-9", "rule_name": "Custom", "severity": "high", "file_path": "b.py",
                    "line_number": 1, "code_snippet": f"login --password {CUSTOM_PW}",
                    "description": "d", "remediation": "r"}]}
        comment = format_comment(old, MARKER)
        self.assertNotIn(SQL_PW, comment)
        self.assertNotIn(CUSTOM_PW, comment)
        self.assertIn("`a.py` (line 3)", comment)


class TestScrubSnippet(unittest.TestCase):
    def test_literal_keeps_shape_hint(self) -> None:
        self.assertEqual(scrub_snippet(f'strcpy(buf, "{C_PW}");'), 'strcpy(buf, "<redacted 16 chars>");')

    def test_unterminated_literal_is_masked(self) -> None:
        self.assertNotIn(SQL_PW, scrub_snippet(f'q = "SELECT x WHERE pw={SQL_PW}'))

    def test_secret_key_values(self) -> None:
        cases = {f"password={SQL_PW} && run": SQL_PW, f"DB_PASSWORD: {SQL_PW}": SQL_PW,
                 f"export API_KEY={SQL_PW}": SQL_PW, f"auth={SQL_PW}": SQL_PW,
                 f"mysql -p{SHELL_PW} db": SHELL_PW, f"tool --password {SHELL_PW}": SHELL_PW,
                 f"tool --token={SHELL_PW}": SHELL_PW, f"Authorization: Bearer {BEARER}": BEARER,
                 f"https://h/x?token={QUERY_TOKEN}&b=1": QUERY_TOKEN,
                 f"https://admin:{SQL_PW}@db.example:5432/app": SQL_PW}
        for text, secret in cases.items():
            with self.subTest(text=text):
                self.assertNotIn(secret, scrub_snippet(text))

    def test_token_formats(self) -> None:
        tokens = ["AKIA" + "IOSFODNN7ZQRTUVW", "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789",
                  "xoxb-" + "1234567890-abcdefghij", "eyJhbGciOi" + ".eyJzdWIiOiIx.c2lnbmF0dXJl",
                  "sk_live_" + "9f8e7d6c5b4a39281716", "-----BEGIN RSA " + "PRIVATE KEY-----MIIEow"]
        for token in tokens:
            with self.subTest(token=token[:6]):
                self.assertNotIn(token, scrub_snippet(f"x = {token}"))

    def test_personal_values(self) -> None:
        for value in ("john.smith" + "@clientcorp.com", "+1 415 555 " + "0132", "123-45-" + "6789"):
            with self.subTest(value=value[:4]):
                self.assertNotIn(value, scrub_snippet(f"contact {value} today"))

    def test_ordinary_snippets_stay_readable(self) -> None:
        for text in ("eval(user_input)", "except:", "yaml.load(stream)", "cursor.execute(query % params)",
                     "for key in keys:", "if key == other:", "self.api_key = load_key(path)",
                     "count = 1000000", "os.system(cmd)", "el.innerHTML = html + x;", "def build_report():"):
            with self.subTest(text=text):
                self.assertEqual(scrub_snippet(text), text)

    def test_masked_line_keeps_identifiers_and_operators(self) -> None:
        masked = scrub_snippet(LEAK_CASES["sql.py"][0].strip())
        self.assertTrue(masked.startswith('q = "<redacted'))
        self.assertTrue(masked.endswith('" + uid'))

    def test_scrubbing_is_idempotent(self) -> None:
        for content, _ in LEAK_CASES.values():
            once = line_snippet(content)
            self.assertEqual(scrub_snippet(once), once)

    def test_redact_finding_keeps_other_fields(self) -> None:
        finding = {"rule_id": "SEC-004", "rule_name": "XSS", "file_path": "p.js", "line_number": 2,
                   "code_snippet": LEAK_CASES["write.js"][0].strip()}
        redacted = redact_finding(finding)
        self.assertNotIn(JS_PW, redacted["code_snippet"])
        self.assertEqual({k: v for k, v in redacted.items() if k != "code_snippet"},
                         {k: v for k, v in finding.items() if k != "code_snippet"})


if __name__ == "__main__":
    unittest.main()
