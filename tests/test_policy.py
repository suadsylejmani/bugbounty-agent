"""Policy engine."""

from __future__ import annotations

import pytest

from bugbounty_agent.core.policy import (
    PolicyConfig,
    PolicyEngine,
    ProgramStatus,
    RequestSpec,
)


def engine(**kwargs: object) -> PolicyEngine:
    return PolicyEngine(PolicyConfig(**kwargs))  # type: ignore[arg-type]


def spec(method: str = "GET", url: str = "https://example.com/", **kwargs: object) -> RequestSpec:
    return RequestSpec(method=method, url=url, **kwargs)  # type: ignore[arg-type]


def test_defaults_are_read_only_and_https_only() -> None:
    policy = PolicyConfig()
    assert policy.allowed_methods == ("GET", "HEAD", "OPTIONS")
    assert policy.allowed_schemes == ("https",)
    assert policy.max_request_body_bytes == 0
    assert policy.block_private_networks is True
    assert policy.follow_redirects is False


def test_allowed_request_passes() -> None:
    assert engine().evaluate(spec()).allowed is True


@pytest.mark.parametrize(
    ("request_spec", "fragment"),
    [
        (spec(method="DELETE"), "method"),
        (spec(url="http://example.com/"), "scheme"),
        (spec(url="https://example.com:8443/"), "port"),
        (spec(url="https://127.0.0.1/"), "private"),
        (spec(body_bytes=10), "body"),
    ],
)
def test_violations_are_reported(request_spec: RequestSpec, fragment: str) -> None:
    verdict = engine().evaluate(request_spec)
    assert verdict.allowed is False
    assert any(fragment in violation for violation in verdict.violations)


def test_all_violations_are_collected_not_just_the_first() -> None:
    verdict = engine().evaluate(spec(method="PUT", url="http://127.0.0.1:8080/x"))
    assert verdict.allowed is False
    assert len(verdict.violations) >= 3


def test_blocked_path_patterns() -> None:
    policy = engine(blocked_path_patterns=("(?i)/logout", "(?i)/delete"))
    assert policy.evaluate(spec(url="https://example.com/account/LOGOUT")).allowed is False
    assert policy.evaluate(spec(url="https://example.com/account")).allowed is True


def test_allowed_path_prefixes_act_as_an_allowlist() -> None:
    policy = engine(allowed_path_prefixes=("/api/",))
    assert policy.evaluate(spec(url="https://example.com/api/v1")).allowed is True
    assert policy.evaluate(spec(url="https://example.com/other")).allowed is False


def test_denied_query_parameters() -> None:
    policy = engine(denied_query_params=("token",))
    assert policy.evaluate(spec(url="https://example.com/x?token=abc")).allowed is False
    assert policy.evaluate(spec(url="https://example.com/x?page=1")).allowed is True


def test_non_active_program_is_refused() -> None:
    for status in (ProgramStatus.PAUSED, ProgramStatus.ARCHIVED):
        policy = PolicyEngine(PolicyConfig(), program_status=status)
        verdict = policy.evaluate(spec())
        assert verdict.allowed is False
        assert any(status.value in violation for violation in verdict.violations)


def test_dns_resolution_check_blocks_internal_rebinds() -> None:
    """A public name that resolves internally is refused when resolve_dns is on."""
    policy = PolicyEngine(
        PolicyConfig(block_private_networks=True, resolve_dns=True),
        resolver=lambda host: ["192.168.1.10"],
    )
    verdict = policy.evaluate(spec(url="https://public-looking.example/"))
    assert verdict.allowed is False
    assert any("resolves to private" in violation for violation in verdict.violations)

    permissive = PolicyEngine(
        PolicyConfig(block_private_networks=True, resolve_dns=True),
        resolver=lambda host: ["93.184.216.34"],
    )
    assert permissive.evaluate(spec(url="https://public-looking.example/")).allowed is True


def test_unsupported_scheme_is_rejected_in_config() -> None:
    with pytest.raises(Exception):
        PolicyConfig(allowed_schemes=("ftp",))
