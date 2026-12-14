"""
Adversarial leak probes for snippet scrubbing found during QA of PR 11.
Each case writes a credential or personal value on a flagged line and asserts it is absent after scrub_snippet.
Failing cases document gaps in scripts/redaction.py.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
from redaction import scrub_snippet  # noqa: E402

LEAKS = {
    "shell_db_pass": ("DB_PASS=abc123xyz", "abc123xyz"),
    "bare_pass_key": ("pass=abc123xyz", "abc123xyz"),
    "passphrase": ("passphrase = hunter2", "hunter2"),
    "curl_user_pass": ("curl -u admin:s3cretpass http://x", "s3cretpass"),
    "json_numeric_value": ('{"secret": 98765432}', "98765432"),
    "json_unquoted_value": ('{"token": abcdefgh}', "abcdefgh"),
    "marker_prefix_bypass_quoted": ("pw = \"<redactedSECRET99\"", "SECRET99"),
    "marker_prefix_bypass_bare": ("pw = <redactedSECRET99", "SECRET99"),
    "marker_then_tail": ("x = '<redacted>SECRETTAIL'", "SECRETTAIL"),
    "marker_then_tail_bare": ("password=<redacted>SECRET", "SECRET"),
    "yaml_multiword_password": ("password: my pass phrase here", "phrase"),
    "iban_compact": ("x = DE89370400440532013000", "370400440532"),
    "list_secret": ("secrets = [a1b2c3d4e5, f6]", "a1b2c3d4e5"),
}


class AdversarialLeakTests(unittest.TestCase):
    def test_no_leaks(self) -> None:
        for name, (text, secret) in LEAKS.items():
            with self.subTest(name):
                self.assertNotIn(secret, scrub_snippet(text))


if __name__ == "__main__":
    unittest.main()
