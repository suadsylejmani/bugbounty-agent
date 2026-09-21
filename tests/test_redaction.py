"""Redaction helpers."""

from __future__ import annotations

from bugbounty_agent.core.redaction import (
    REDACTED,
    Redactor,
    redact_headers,
    redact_json,
    redact_text,
)


def test_sensitive_headers_are_redacted() -> None:
    out = redact_headers(
        {"Authorization": "Bearer abc", "Cookie": "s=1", "Accept": "*/*", "X-Api-Key": "k"}
    )
    assert out["Authorization"] == REDACTED
    assert out["Cookie"] == REDACTED
    assert out["X-Api-Key"] == REDACTED
    assert out["Accept"] == "*/*"


def test_header_lines_in_raw_text_are_redacted() -> None:
    raw = "GET / HTTP/1.1\nAuthorization: Bearer secrettoken\nCookie: session=deadbeef\nAccept: */*"
    out = redact_text(raw)
    assert "secrettoken" not in out
    assert "deadbeef" not in out
    assert "Accept: */*" in out


def test_jwt_and_aws_keys_are_redacted() -> None:
    jwt = "eyJhbGciOiJIUzI1NiIs.eyJzdWIiOiIxMjM0NTY.SflKxwRJSMeKKF2QT4"
    out = redact_text(f"token={jwt} key=AKIAIOSFODNN7EXAMPLE")
    assert jwt not in out
    assert "AKIAIOSFODNN7EXAMPLE" not in out
    assert "<redacted-jwt>" in out


def test_query_and_json_secrets_are_redacted() -> None:
    assert "SEKRIT" not in redact_text("/cb?access_token=SEKRIT&page=1")
    assert "page=1" in redact_text("/cb?access_token=SEKRIT&page=1")
    body = '{"password": "hunter2", "user": "alice"}'
    out = redact_text(body)
    assert "hunter2" not in out
    assert "alice" in out  # not a secret key


def test_password_field_survives_case_and_spacing() -> None:
    assert "hunter2" not in redact_text('{"Password" : "hunter2"}')


def test_pii_is_only_redacted_when_asked() -> None:
    text = "contact victim@example.com"
    assert "victim@example.com" in redact_text(text)               # off by default
    assert "victim@example.com" not in redact_text(text, redact_pii=True)


def test_extra_literals_are_scrubbed() -> None:
    out = redact_text("account holder Jane Roe id 55", extra=["Jane Roe"])
    assert "Jane Roe" not in out
    # too-short literals are ignored, to avoid nuking the whole document
    assert redact_text("a b c", extra=["a"]) == "a b c"


def test_redact_json_recurses_and_redacts_secret_keys() -> None:
    out = redact_json(
        {"password": "x", "nested": {"token": "y", "note": "hi bob@e.com"}, "ok": 1},
        redact_pii=True,
    )
    assert out["password"] == REDACTED
    assert out["nested"]["token"] == REDACTED
    assert out["nested"]["note"] == "hi <redacted-email>"
    assert out["ok"] == 1


def test_redactor_bundles_policy() -> None:
    redactor = Redactor(redact_pii=True, extra=("acme-internal",))
    assert "acme-internal" not in redactor.text("host acme-internal leaked")
    assert redactor.headers({"Cookie": "s"})["Cookie"] == REDACTED
    assert redactor.with_extra("second").extra == ("acme-internal", "second")
