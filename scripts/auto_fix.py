"""
Auto-fix step for the security audit: applies safe fixes and commits them to the PR.
It refuses to run unless auto_fix_policy allows it (a same-repository pull_request
head branch that is checked out and is not the default branch), then stages only
the files it changed and pushes them as github-actions[bot] to that branch.
The decisions and line transforms live in auto_fix_policy; this module does the I/O.
"""

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Final

from auto_fix_policy import (
    BOT_EMAIL,
    BOT_NAME,
    CommitContext,
    fix_bare_except_line,
    refusal_reason,
)

REPORT_PATH: Final[str] = os.environ.get("REPORT_OUTPUT", "security-report.json")
SCAN_ROOT: Final[str] = os.environ.get("SCAN_ROOT", ".")
AUTO_COMMIT: Final[bool] = os.environ.get("AUTO_COMMIT", "false").lower() == "true"
EVENT_NAME: Final[str] = os.environ.get("GITHUB_EVENT_NAME", "")
EVENT_PATH: Final[str] = os.environ.get("GITHUB_EVENT_PATH", "")
REPOSITORY: Final[str] = os.environ.get("GITHUB_REPOSITORY", "")

GITIGNORE_FIX_TYPES: Final[frozenset[str]] = frozenset(
    {"create_gitignore", "update_gitignore", "add_to_gitignore"}
)
GITIGNORE_ENTRIES: Final[tuple[str, ...]] = (
    ".env", ".env.*", ".env.local", ".env.production", ".env.staging",
    "credentials.json", "credentials.yaml", "*.pem", "*.key", "*.p12", "*.pfx",
    "secrets/", "credentials/",
)
COMMIT_SUBJECT: Final[str] = "fix(security-agent): auto-fix security issues"


def load_json(path: str) -> dict:
    """Load a JSON file; an unreadable or missing file is an empty dict."""
    try:
        with open(path, "r") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


def _git(*args: str) -> subprocess.CompletedProcess:
    """Run a git command, capturing output, without raising."""
    return subprocess.run(["git", *args], capture_output=True, text=True)


def build_context() -> CommitContext:
    """Collect the event, repository and checkout facts the policy needs."""
    event = load_json(EVENT_PATH) if EVENT_PATH else {}
    pr = event.get("pull_request") or {}
    head = pr.get("head") or {}
    base = pr.get("base") or {}
    branch = _git("symbolic-ref", "--short", "-q", "HEAD").stdout.strip()
    return CommitContext(
        event_name=EVENT_NAME,
        head_ref=str(head.get("ref") or ""),
        head_repo=str((head.get("repo") or {}).get("full_name") or ""),
        base_repo=str((base.get("repo") or {}).get("full_name") or REPOSITORY),
        default_branch=str((event.get("repository") or {}).get("default_branch") or ""),
        current_branch=branch,
    )


def fix_bare_except(path: Path, line_number: int) -> bool:
    """Rewrite one bare `except:` line in place; return whether it changed."""
    try:
        lines = path.read_text().splitlines(keepends=True)
    except OSError:
        return False
    idx = line_number - 1
    if not 0 <= idx < len(lines):
        return False
    fixed = fix_bare_except_line(lines[idx])
    if fixed is None:
        return False
    lines[idx] = fixed
    path.write_text("".join(lines))
    return True


def fix_gitignore(root: Path) -> bool:
    """Append missing credential patterns to .gitignore; return whether it changed."""
    path = root / ".gitignore"
    existing = path.read_text() if path.exists() else ""
    present = {line.strip() for line in existing.splitlines()}
    missing = [entry for entry in GITIGNORE_ENTRIES if entry not in present]
    if not missing:
        return False
    with path.open("a") as handle:
        handle.write("\n# Added by security-audit agent\n")
        handle.writelines(f"{entry}\n" for entry in missing)
    return True


def _inside(root: Path, candidate: Path) -> bool:
    """True when candidate resolves to a path inside root."""
    try:
        candidate.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def apply_fixes(report: dict, root: Path) -> tuple[list[str], list[Path]]:
    """Apply every supported fix; return descriptions and the files changed."""
    applied: list[str] = []
    changed: list[Path] = []
    for finding in report.get("findings", []):
        if not finding.get("auto_fixable"):
            continue
        fix_type = finding.get("auto_fix_type")
        if fix_type in GITIGNORE_FIX_TYPES:
            if fix_gitignore(root):
                applied.append("Updated .gitignore with security entries")
                changed.append(root / ".gitignore")
            continue
        if fix_type != "fix_bare_except":
            continue
        path = Path(finding.get("file_path", ""))
        path = path if path.is_absolute() else root / path
        if _inside(root, path) and fix_bare_except(path, int(finding.get("line_number", 0))):
            applied.append(f"Fixed {finding.get('rule_name', 'bare except')} in {finding['file_path']}:{finding['line_number']}")
            changed.append(path)
    return applied, changed


def commit_and_push(descriptions: list[str], files: list[Path], head_ref: str) -> None:
    """Stage only the changed files, commit as github-actions[bot] and push to head_ref."""
    unique = sorted({str(p) for p in files})
    if _git("add", "--", *unique).returncode != 0:
        print("::warning::auto-fix could not stage its changes", file=sys.stderr)
        return
    if _git("diff", "--cached", "--quiet", "--", *unique).returncode == 0:
        print("No changes to commit after auto-fixes.")
        return
    message = COMMIT_SUBJECT + "\n\n" + "\n".join(f"- {d}" for d in descriptions)
    identity = ["-c", f"user.name={BOT_NAME}", "-c", f"user.email={BOT_EMAIL}"]
    # The pathspec limits the commit to these files, so anything else already staged stays out.
    commit = _git(*identity, "commit", "-m", message, "--", *unique)
    if commit.returncode != 0:
        print(f"::warning::auto-fix commit failed: {commit.stderr.strip()}", file=sys.stderr)
        return
    push = _git("push", "origin", f"HEAD:refs/heads/{head_ref}")
    if push.returncode != 0:
        print(f"::warning::auto-fix push failed: {push.stderr.strip()}", file=sys.stderr)
        return
    print(f"Committed and pushed {len(descriptions)} auto-fixes to {head_ref}.")


def main() -> int:
    """Entry point: check the policy, apply fixes, and commit when allowed."""
    ctx = build_context()
    if AUTO_COMMIT:
        reason = refusal_reason(ctx)
        if reason is not None:
            print(f"::warning::auto-fix skipped: {reason}")
            return 0
    report = load_json(REPORT_PATH)
    applied, changed = apply_fixes(report, Path(SCAN_ROOT))
    if not applied:
        print("No auto-fixable issues found.")
        return 0
    print(f"Applied {len(applied)} fixes:")
    for desc in applied:
        print(f"  - {desc}")
    if AUTO_COMMIT:
        commit_and_push(applied, changed, ctx.head_ref)
    else:
        print("AUTO_COMMIT is not enabled. Fixes applied locally but not committed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
