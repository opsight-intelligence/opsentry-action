# Security Policy

## Reporting a vulnerability

Do not open a public issue for a security problem. Email **utku@opsightintel.com**
with a description, steps to reproduce, the affected input or script, and the
impact. We acknowledge reports within 48 hours and aim to fix critical issues
within 14 days.

## Supported versions

| Version | Supported |
|---------|-----------|
| 1.x (the floating `v1` tag and the newest `v1.x.y`) | Yes |
| < 1.0   | No        |

## Security properties of the action

- The default run is read-only: it needs `contents: read`, plus
  `pull-requests: write` only to post the comment.
- `auto-fix` is opt-in. It only commits on `pull_request` events from a branch
  in the same repository that is checked out and is not the default branch, and
  it stages only the files it changed.
- Hardcoded-secret (SEC-001) and client-data (GOV-007) findings never include
  the matched value in reports, PR comments or the job summary.
- API keys for `llm-provider` are read from the step's `env:`, never from inputs.
