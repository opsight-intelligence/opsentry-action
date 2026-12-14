"""
Pure decisions for the auto-fix step: when it may commit, and how lines change.
Auto-fix pushes to a branch, so it only runs for pull_request events whose head
branch lives in the same repository, is not the default branch, and is the branch
checked out. The only code transform is bare `except:` to `except Exception:`.
"""

import re
from dataclasses import dataclass
from typing import Final, Optional

ALLOWED_EVENT: Final[str] = "pull_request"
BARE_EXCEPT_RE: Final[re.Pattern[str]] = re.compile(r"^(?P<indent>\s*)except\s*:\s*$")
FIXED_EXCEPT: Final[str] = "except Exception:"
BOT_NAME: Final[str] = "github-actions[bot]"
BOT_EMAIL: Final[str] = "41898282+github-actions[bot]@users.noreply.github.com"


@dataclass(frozen=True)
class CommitContext:
    """What the auto-fix step knows about the run it is in."""

    event_name: str
    head_ref: str
    head_repo: str
    base_repo: str
    default_branch: str
    current_branch: str


def refusal_reason(ctx: CommitContext) -> Optional[str]:
    """Return why auto-fix must not run in this context, or None if it may."""
    if ctx.event_name != ALLOWED_EVENT:
        return f"auto-fix only runs on pull_request events, not '{ctx.event_name or 'unknown'}'"
    if not ctx.head_ref or not ctx.head_repo:
        return "the pull request head branch could not be determined"
    if ctx.head_repo != ctx.base_repo:
        return "the pull request comes from a fork; its branch cannot be pushed to"
    if ctx.head_ref == ctx.default_branch or ctx.current_branch == ctx.default_branch:
        return f"auto-fix never commits to the default branch '{ctx.default_branch}'"
    if ctx.current_branch != ctx.head_ref:
        return (
            "the checkout is not the pull request head branch; use actions/checkout "
            "with `ref: ${{ github.head_ref }}` to enable auto-fix"
        )
    return None


def fix_bare_except_line(line: str) -> Optional[str]:
    """Return the line with a bare `except:` made `except Exception:`, or None."""
    match = BARE_EXCEPT_RE.match(line.rstrip("\n"))
    if match is None:
        return None
    newline = "\n" if line.endswith("\n") else ""
    return f"{match.group('indent')}{FIXED_EXCEPT}{newline}"
