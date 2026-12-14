"""
Tests for the auto-fix policy module and the auto-fix step.
They check that auto-fix refuses push events, forks, the default branch and merge-commit checkouts.
They also check that a bare except is the only code rewrite and that eval and os.system stay untouched.
"""

import os
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))

import auto_fix  # noqa: E402
from auto_fix_policy import (  # noqa: E402
    BOT_EMAIL,
    BOT_NAME,
    CommitContext,
    fix_bare_except_line,
    refusal_reason,
)

ALLOWED = CommitContext(
    event_name="pull_request",
    head_ref="feature/x",
    head_repo="org/repo",
    base_repo="org/repo",
    default_branch="main",
    current_branch="feature/x",
)


class TestRefusalReason(unittest.TestCase):
    def test_same_repo_pull_request_head_is_allowed(self) -> None:
        self.assertIsNone(refusal_reason(ALLOWED))

    def test_push_event_is_refused(self) -> None:
        self.assertIn("pull_request", refusal_reason(replace(ALLOWED, event_name="push")))

    def test_pull_request_target_is_refused(self) -> None:
        self.assertIsNotNone(refusal_reason(replace(ALLOWED, event_name="pull_request_target")))

    def test_fork_is_refused(self) -> None:
        self.assertIn("fork", refusal_reason(replace(ALLOWED, head_repo="someone/repo")))

    def test_default_branch_head_is_refused(self) -> None:
        ctx = replace(ALLOWED, head_ref="main", current_branch="main")
        self.assertIn("default branch", refusal_reason(ctx))

    def test_default_branch_checkout_is_refused(self) -> None:
        self.assertIsNotNone(refusal_reason(replace(ALLOWED, current_branch="main")))

    def test_detached_merge_checkout_is_refused(self) -> None:
        self.assertIn("head_ref", refusal_reason(replace(ALLOWED, current_branch="")))

    def test_missing_head_is_refused(self) -> None:
        self.assertIsNotNone(refusal_reason(replace(ALLOWED, head_ref="", head_repo="")))

    def test_bot_identity(self) -> None:
        self.assertEqual(BOT_NAME, "github-actions[bot]")
        self.assertEqual(BOT_EMAIL, "41898282+github-actions[bot]@users.noreply.github.com")


class TestFixBareExceptLine(unittest.TestCase):
    def test_bare_except_keeps_indent(self) -> None:
        self.assertEqual(fix_bare_except_line("    except:\n"), "    except Exception:\n")

    def test_typed_except_is_left_alone(self) -> None:
        self.assertIsNone(fix_bare_except_line("    except ValueError:\n"))

    def test_other_lines_are_left_alone(self) -> None:
        self.assertIsNone(fix_bare_except_line("x = eval(data)\n"))


class TestApplyFixes(unittest.TestCase):
    def _run(self, source: str, findings: list[dict]) -> tuple[str, list[str]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(source)
            applied, _ = auto_fix.apply_fixes({"findings": findings}, root)
            return (root / "app.py").read_text(), applied

    def test_bare_except_is_fixed_without_injected_code(self) -> None:
        source = "try:\n    run()\nexcept:\n    pass\n"
        finding = {"auto_fixable": True, "auto_fix_type": "fix_bare_except",
                   "file_path": "app.py", "line_number": 3, "rule_name": "Bare except"}
        text, applied = self._run(source, [finding])
        self.assertEqual(text, "try:\n    run()\nexcept Exception:\n    pass\n")
        self.assertNotIn("import logging", text)
        self.assertEqual(len(applied), 1)

    def test_eval_and_os_system_are_not_rewritten(self) -> None:
        source = "import os\nx = eval(data)\nos.system(cmd)\n"
        findings = [
            {"auto_fixable": True, "auto_fix_type": "replace_eval", "file_path": "app.py", "line_number": 2},
            {"auto_fixable": True, "auto_fix_type": "replace_os_system", "file_path": "app.py", "line_number": 3},
        ]
        text, applied = self._run(source, findings)
        self.assertEqual(text, source)
        self.assertEqual(applied, [])

    def test_path_outside_root_is_ignored(self) -> None:
        finding = {"auto_fixable": True, "auto_fix_type": "fix_bare_except",
                   "file_path": "../outside.py", "line_number": 1}
        _, applied = self._run("except:\n", [finding])
        self.assertEqual(applied, [])

    def test_gitignore_entries_are_added_once(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".gitignore").write_text(".env\n")
            finding = {"auto_fixable": True, "auto_fix_type": "update_gitignore"}
            auto_fix.apply_fixes({"findings": [finding]}, root)
            auto_fix.apply_fixes({"findings": [finding]}, root)
            lines = (root / ".gitignore").read_text().splitlines()
            self.assertEqual(lines.count(".env"), 1)
            self.assertEqual(lines.count("*.pem"), 1)


class TestCommitScope(unittest.TestCase):
    def test_commit_excludes_files_staged_by_someone_else(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:

            def run(*args: str) -> subprocess.CompletedProcess:
                return subprocess.run(["git", *args], cwd=tmp, capture_output=True, text=True, check=True)

            run("init", "-q")
            run("-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "--allow-empty", "-m", "base")
            Path(tmp, "a.py").write_text("x = 1\n")
            Path(tmp, "b.txt").write_text("staged by someone else\n")
            run("add", "b.txt")
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                auto_fix.commit_and_push(["Fixed a.py"], [Path("a.py")], "feature/x")
            finally:
                os.chdir(cwd)
            committed = run("show", "--name-only", "--format=", "HEAD").stdout.split()
            self.assertEqual(committed, ["a.py"])
            self.assertIn("b.txt", run("diff", "--cached", "--name-only").stdout)


if __name__ == "__main__":
    unittest.main()
