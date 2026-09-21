"""Redaction helpers.

Evidence is third-party data. Before any request, response, header set or
note is written to disk or into a finding, credential material and unrelated
personal data are scrubbed here. Redaction is deliberately conservative about
*what* it removes (secrets and, on request, PII) and deliberately blunt about
*how* -- it replaces, it never "masks" a prefix, because a masked token is
still a leaked token.

Two things this module does not do, on purpose:

* It is not a guarantee. A novel secret format will slip past a regex. Treat
  the ``evidence/`` tree as sensitive regardless, and review drafts by eye.
* It does not redact the actual proof. If a finding *is* a leaked token, the
  operator records that deliberately; automatic redaction is for the
  incidental secrets and bystander data that ride along in a capture.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

REDACTED = "<redacted>"

# Header names whose value is credential-bearing and never wanted in evidence.
SENSITIVE_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-amz-security-token",
        "x-goog-api-key",
    }
)

# JSON / form / query keys whose *value* is a secret.
SECRET_KEY_NAMES: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "pass",
        "secret",
        "client_secret",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "session_token",
        "api_key",
        "apikey",
        "api_token",
        "auth",
        "authorization",
        "session",
        "sessionid",
        "session_id",
        "sessid",
        "csrf",
        "csrf_token",
        "xsrf_token",
        "private_key",
        "client_id",
        "otp",
        "code",
    }
)

_MIN_LITERAL_LENGTH = 3

# --- patterns, applied in order --------------------------------------------

_HEADER_LINE_RE = re.compile(
    r"(?im)^([ \t]*(?:"
    + "|".join(re.escape(name) for name in sorted(SENSITIVE_HEADERS))
    + r")[ \t]*:[ \t]*).*$"
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b")
_AWS_ACCESS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{12,}\b")
_BEARER_RE = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}")
_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:"
    + "|".join(re.escape(name) for name in sorted(SECRET_KEY_NAMES))
    + r")=)[^&#\s]+"
)
_JSON_SECRET_RE = re.compile(
    r'(?i)("(?:'
    + "|".join(re.escape(name) for name in sorted(SECRET_KEY_NAMES))
    + r')"\s*:\s*)"[^"]*"'
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")


def redact_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Copy a header mapping with credential-bearing values replaced."""
    return {
        key: (REDACTED if key.lower() in SENSITIVE_HEADERS else value)
        for key, value in headers.items()
    }


def redact_text(
    text: str,
    *,
    redact_pii: bool = False,
    extra: Iterable[str] = (),
) -> str:
    """Scrub secrets (and optionally PII) out of free text.

    Args:
        text: raw text, e.g. a captured request or response.
        redact_pii: also replace things that look like personal data
            (currently email addresses). Off by default so a PoC that turns
            on an email is not silently gutted.
        extra: literal strings to remove verbatim -- the operator's list of
            unrelated personal data seen in a capture (names, account ids).
            Literals shorter than three characters are ignored.
    """
    if not text:
        return text
    result = _HEADER_LINE_RE.sub(lambda m: m.group(1) + REDACTED, text)
    result = _JWT_RE.sub("<redacted-jwt>", result)
    result = _AWS_ACCESS_KEY_RE.sub("<redacted-key>", result)
    result = _JSON_SECRET_RE.sub(lambda m: m.group(1) + f'"{REDACTED}"', result)
    result = _QUERY_SECRET_RE.sub(lambda m: m.group(1) + REDACTED, result)
    result = _BEARER_RE.sub("Bearer <redacted>", result)

    for literal in extra:
        cleaned = literal.strip()
        if len(cleaned) >= _MIN_LITERAL_LENGTH:
            result = result.replace(cleaned, REDACTED)

    if redact_pii:
        result = _EMAIL_RE.sub("<redacted-email>", result)
    return result


def redact_json(
    value: Any,
    *,
    redact_pii: bool = False,
    extra: Iterable[str] = (),
) -> Any:
    """Recursively redact a parsed JSON structure.

    A value under a secret-named key is replaced outright; every other string
    is run through :func:`redact_text`.
    """
    extra = tuple(extra)
    if isinstance(value, Mapping):
        out: dict[Any, Any] = {}
        for key, item in value.items():
            if isinstance(key, str) and key.lower() in SECRET_KEY_NAMES:
                out[key] = REDACTED
            else:
                out[key] = redact_json(item, redact_pii=redact_pii, extra=extra)
        return out
    if isinstance(value, list):
        return [redact_json(item, redact_pii=redact_pii, extra=extra) for item in value]
    if isinstance(value, str):
        return redact_text(value, redact_pii=redact_pii, extra=extra)
    return value


@dataclass(frozen=True, slots=True)
class Redactor:
    """A reusable redaction policy.

    Bundle the ``redact_pii`` switch and the operator's list of unrelated
    personal-data literals once, then apply it to text, headers or JSON.
    """

    redact_pii: bool = False
    extra: tuple[str, ...] = field(default_factory=tuple)

    def text(self, text: str) -> str:
        return redact_text(text, redact_pii=self.redact_pii, extra=self.extra)

    def headers(self, headers: Mapping[str, str]) -> dict[str, str]:
        return redact_headers(headers)

    def json(self, value: Any) -> Any:
        return redact_json(value, redact_pii=self.redact_pii, extra=self.extra)

    def with_extra(self, *literals: str) -> Redactor:
        return Redactor(redact_pii=self.redact_pii, extra=(*self.extra, *literals))
