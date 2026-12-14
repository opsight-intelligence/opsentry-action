# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.3.0] - 2026-12-14

### Security
- No finding snippet can carry a credential or personal value any more, for any rule. Every snippet (SQL
  injection, dangerous calls, XSS, Java and C patterns, bare except, unsafe YAML, code health and custom rules)
  is scrubbed by `scrub_snippet` in `scripts/redaction.py`: string literals are replaced by a length hint, values
  of secret-like keys, `-p`/`--password` flags, URL query parameters and URL credentials are masked, and AWS,
  GitHub, Slack and JWT tokens, private keys, high-entropy strings, emails and phone numbers are removed. This
  closes the leak where a line matching both SEC-001 and SEC-002 was masked on SEC-001 but shown on SEC-002.
- Scanners scrub when a finding is created, and the PR comment scrubs every finding again, so reports written by
  older versions are masked too. Findings returned by LLM enrichment are scrubbed as well.

### Removed
- The README "Known limitation" note about unmasked snippets; the limitation is fixed.

## [1.2.0] - 2026-12-14

### Known issues

- Rules other than SEC-001, SEC-006 and GOV-007 still show the start of the source line as their snippet,
  so a credential on that line can reach the report and PR comment. Documented in the README; a fix is planned.

### Security
- SEC-006 connection-string findings no longer show the credential: the snippet is masked like SEC-001,
  and PR comments re-mask SEC-006 findings from older reports.
- Auto-fix commits only the files it changed; files someone else already staged stay out of its commit.
- Hardcoded-secret findings (SEC-001) no longer copy the first 120 characters of the line, secret included, into
  the JSON report and the PR comment. The snippet is a fixed "value redacted" marker; rule, file and line are kept.
  Client-data findings (GOV-007) are masked the same way, and the PR comment masks both even for reports written
  by older versions (`scripts/redaction.py`).
- `auto-fix` now defaults to `'false'`. When enabled it only runs on `pull_request` events from a branch in the
  same repository that is checked out and is not the default branch; on push events, forks, the default branch or
  a merge-commit checkout it logs a warning and changes nothing. It stages only the files it changed (no more
  `git add -A`), pushes to the pull request head branch explicitly, and commits as `github-actions[bot]`.

### Removed
- The unsafe auto-fix transforms: `eval(` to `ast.literal_eval(` (changed behaviour), `os.system(` to
  `subprocess.run(..., shell=True)` (kept the shell injection), and the injected `import logging; ...` one-liner
  after a fixed `except:`. A bare `except:` now becomes `except Exception:` and nothing else. The scanner still
  reports `eval()` and `os.system()`, as not auto-fixable.

### Added
- Tests for the auto-fix policy and transforms and for finding redaction. `SECURITY.md`. `.claude/harness.json`.

### Fixed
- CHANGELOG compare links include 1.1.0.

## [1.1.0] - 2026-11-02

### Fixed
- The action works for any repository. It used to check out `opsight-intelligence/opsentry` and run
  `.opsentry/ai-ci-agents/scripts/*.py`, a directory that repository has never contained, so every scan step
  failed. The scanners now ship inside the action under `scripts/`, with their defaults in `config/default.json`.
- `fail-on` is applied: a final step adds up the reports and fails the check when any finding is at or above the
  chosen severity; `none` never fails. A scanner that crashes without writing its report fails the check as a
  scan error instead of passing.
- The declared outputs `findings-count`, `critical-count`, `high-count` and `report-path` are set.
- Reports go to the runner's temporary directory instead of the repository, so auto-fix no longer commits them.
- `scan-mode: changed` fetches the pull request's base branch first, so it scans the PR's files instead of
  silently falling back to every file.
- `config-path` is passed to the scanners; a path that does not exist fails the run with a clear error.

### Added
- `scripts/summarize.py` with unit tests, the scanners' own tests, a CI workflow that runs them and runs the
  action against this repository (outputs, reports, a strict `fail-on`), and a job summary table.
- `LICENSE`: Apache License 2.0, the same as OpSentry.

### Changed
- `config-path` now names a scanner config JSON (the shape of `config/default.json`), not `guardrails.yaml`.
- Python 3.12 on the runner (was 3.11).

## [1.0.1] - 2026-09-30

### Added
- `VERSION` file, `CHANGELOG.md`, and `CONTRIBUTING.md` establishing the Git Flow,
  semantic versioning, changelog, and documentation policy for this repository.
- `develop` integration branch. Feature work now branches from `develop` and reaches
  `main` through a `release/*` branch.

### Changed
- Release tagging is now two-tier: an immutable `vX.Y.Z` tag per release plus the
  floating `v1` major tag that workflow consumers pin to.
- README now documents the `config-path` input and adds an Outputs table.
- README states plainly that `fail-on` is not implemented yet and that the declared
  outputs are never populated, so nobody relies on either as a merge gate or in a
  later step.
- The "Full scan with LLM docstrings" example now actually sets `scan-mode: full`,
  and README explains how to pass provider credentials through `env:` from secrets.

## [1.0.0] - 2026-06-11

### Added
- Initial release of the OpSentry composite GitHub Action.
- Three scan types selectable via `scan-type`: `security`, `code-health`, `governance`,
  or `all`.
- `scan-mode` input to scan only PR-changed files (`changed`) or the whole tree (`full`).
- `fail-on` severity threshold input (`critical`, `high`, `medium`, `low`, `none`).
- `auto-fix` input that applies safe fixes and commits them to the PR branch.
- `post-comment` input that publishes scan results as a PR comment.
- `llm-provider` input for docstring generation (`bedrock`, `anthropic`, `openai`,
  `local`, `none`).
- Outputs: `findings-count`, `critical-count`, `high-count`, `report-path`.

[Unreleased]: https://github.com/opsight-intelligence/opsentry-action/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/opsight-intelligence/opsentry-action/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/opsight-intelligence/opsentry-action/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/opsight-intelligence/opsentry-action/releases/tag/v1.0.0
