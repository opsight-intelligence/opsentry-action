"""
Redaction of credentials and personal values in scanner findings.
SEC-001, SEC-006 and GOV-007 snippets are replaced by a fixed marker; every other snippet goes through
scrub_snippet, which masks string literals, values of secret-like keys, token formats, emails and phone numbers.
Scanners scrub when a finding is created and redact_finding scrubs again, so reports written by older versions
are masked before they reach a PR comment.
"""

import math
import re
from collections import Counter
from typing import Final, Match, Pattern

REDACTED_RULE_IDS: Final[frozenset] = frozenset({"SEC-001", "SEC-006", "GOV-007"})
REDACTED_MARKER: Final[str] = "value redacted"
REDACTED_VALUE: Final[str] = "<redacted>"
REDACTED_PREFIX: Final[str] = "<redacted"
SNIPPET_MAX_CHARS: Final[int] = 120

# A quoted literal: escaped characters allowed, and a literal cut off at the end of the line counts too.
QUOTED_LITERAL: Final[Pattern[str]] = re.compile(
    r"""(?P<q>["'`])(?P<body>(?:\\.|(?!(?P=q)).)*)(?:(?P=q)|$)""", re.DOTALL
)
PRIVATE_KEY_HEADER: Final[Pattern[str]] = re.compile(r"-----BEGIN[A-Z ]*PRIVATE KEY-----.*", re.DOTALL)
URL_USERINFO: Final[Pattern[str]] = re.compile(r"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*://)[^/\s@]+@")
URL_QUERY_VALUE: Final[Pattern[str]] = re.compile(r"(?P<key>[?&][\w.\-\[\]]+=)[^&#\s]+")
SECRET_KEY_WORDS: Final[str] = (
    r"password|passwd|pwd|pw|secret|token|api[_-]?key|apikey|auth|bearer|credentials?|key"
)
SECRET_ASSIGNMENT: Final[Pattern[str]] = re.compile(
    rf"(?P<key>(?<![A-Za-z0-9])[\w.-]*?(?:{SECRET_KEY_WORDS})(?![A-Za-z])[\w-]*\s*(?::|=(?!=))\s*)"
    r"(?P<value>[^\s,;&)\]}(\[<\"'`]+)",
    re.IGNORECASE,
)
SECRET_CLI_FLAG: Final[Pattern[str]] = re.compile(
    rf"(?P<key>--?[\w-]*(?:{SECRET_KEY_WORDS})[\w-]*\s+)(?P<value>[^\s\"'`<-][^\s\"'`<]*)", re.IGNORECASE
)
SHORT_PASSWORD_FLAG: Final[Pattern[str]] = re.compile(r"(?P<key>(?<!\S)-p)(?P<value>[^\s<\"'`]+)")
AUTH_SCHEME_VALUE: Final[Pattern[str]] = re.compile(r"(?P<key>\b(?:bearer|basic)\s+)(?P<value>[^\s<\"'`]+)", re.IGNORECASE)
TOKEN_FORMATS: Final[tuple] = (
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_\w{20,}\b"),
    re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\beyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*"),
)
EMAIL: Final[Pattern[str]] = re.compile(r"[\w.+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
PHONE_CANDIDATE: Final[Pattern[str]] = re.compile(r"(?<![\w.])\+?\d[\d ().-]{6,}\d(?![\w.])")
PHONE_MIN_DIGITS: Final[int] = 9
HIGH_ENTROPY_CANDIDATE: Final[Pattern[str]] = re.compile(r"[A-Za-z0-9_+/=-]{20,}")
HIGH_ENTROPY_MIN_DIGITS: Final[int] = 3
HIGH_ENTROPY_MIN_LETTERS: Final[int] = 3
HIGH_ENTROPY_MIN_BITS: Final[float] = 3.5


def redacted_snippet(match_name: str) -> str:
    """Snippet text for a finding whose matched value must not be shown."""
    return f"{match_name} ({REDACTED_MARKER})"


def _literal_shape(match: Match[str]) -> str:
    """Replace a quoted literal by a length hint, leaving empty and already masked literals alone."""
    quote, body = match.group("q"), match.group("body")
    if not body or body.startswith(REDACTED_PREFIX):
        return match.group(0)
    return f"{quote}{REDACTED_PREFIX} {len(body)} chars>{quote}"


def _keep_key(match: Match[str]) -> str:
    """Keep the key part of a key/value match and mask the value, unless the value is a call or index."""
    end = match.end()
    following = match.string[end:end + 1]
    if following in ("(", "[") or match.group("value").startswith(REDACTED_PREFIX):
        return match.group(0)
    return f"{match.group('key')}{REDACTED_VALUE}"


def _shannon_bits(text: str) -> float:
    """Shannon entropy of a string in bits per character."""
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def _mask_high_entropy(match: Match[str]) -> str:
    """Mask a long run of letters and digits that looks random enough to be a key."""
    run = match.group(0)
    digits = sum(ch.isdigit() for ch in run)
    letters = sum(ch.isalpha() for ch in run)
    if (digits >= HIGH_ENTROPY_MIN_DIGITS and letters >= HIGH_ENTROPY_MIN_LETTERS
            and _shannon_bits(run) >= HIGH_ENTROPY_MIN_BITS):
        return "<redacted token>"
    return run


def _mask_phone(match: Match[str]) -> str:
    """Mask a digit run that is long enough to be a phone or identity number."""
    candidate = match.group(0)
    if sum(ch.isdigit() for ch in candidate) >= PHONE_MIN_DIGITS:
        return "<redacted number>"
    return candidate


def _mask_unquoted(text: str) -> str:
    """Mask secrets and personal values that are not inside a string literal."""
    text = PRIVATE_KEY_HEADER.sub("<redacted private key>", text)
    text = URL_USERINFO.sub(lambda m: f"{m.group('scheme')}{REDACTED_VALUE}@", text)
    text = URL_QUERY_VALUE.sub(lambda m: f"{m.group('key')}{REDACTED_VALUE}", text)
    for pattern in TOKEN_FORMATS:
        text = pattern.sub("<redacted token>", text)
    text = EMAIL.sub("<redacted email>", text)
    for pattern in (AUTH_SCHEME_VALUE, SHORT_PASSWORD_FLAG, SECRET_CLI_FLAG, SECRET_ASSIGNMENT):
        text = pattern.sub(_keep_key, text)
    text = HIGH_ENTROPY_CANDIDATE.sub(_mask_high_entropy, text)
    return PHONE_CANDIDATE.sub(_mask_phone, text)


def scrub_snippet(text: str) -> str:
    """Return a code snippet with credentials and personal values masked; calling it twice changes nothing."""
    if not text:
        return text
    return _mask_unquoted(QUOTED_LITERAL.sub(_literal_shape, text))


def line_snippet(line: str) -> str:
    """Snippet for a finding on a source line: the stripped line, scrubbed, then shortened."""
    return scrub_snippet(line.strip())[:SNIPPET_MAX_CHARS]


def redact_finding(finding: dict) -> dict:
    """Return a copy of a finding dict whose snippet is masked for its rule and scrubbed of secrets."""
    if finding.get("rule_id") in REDACTED_RULE_IDS:
        name = str(finding.get("rule_name", "")).split(":", 1)[-1].strip() or "match"
        return {**finding, "code_snippet": redacted_snippet(name)}
    snippet = finding.get("code_snippet")
    if not isinstance(snippet, str) or not snippet:
        return finding
    return {**finding, "code_snippet": scrub_snippet(snippet)}
