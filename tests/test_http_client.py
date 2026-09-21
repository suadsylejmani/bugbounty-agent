"""The controlled client: scope -> policy -> rate limit -> request -> audit."""

from __future__ import annotations

from collections.abc import Callable

import pytest

from bugbounty_agent.core.audit import AuditDecision, AuditLog
from bugbounty_agent.core.errors import (
    PolicyViolationError,
    RateLimitExceededError,
    ScopeViolationError,
)
from bugbounty_agent.core.policy import PolicyConfig, ProgramStatus
from bugbounty_agent.core.program import Program
from bugbounty_agent.core.ratelimit import RateLimitConfig, RateLimiter
from bugbounty_agent.core.scope import ScopeConfig
from bugbounty_agent.tools.http_client import ControlledHTTPClient

from .conftest import ExplodingTransport, FakeClock, RecordingTransport

Factory = Callable[..., ControlledHTTPClient]


# --------------------------------------------------------------------------
# Scope gate -- nothing leaves the machine
# --------------------------------------------------------------------------

@pytest.mark.parametrize(
    "url",
    ["https://unlisted.test/", "https://example.org/", "https://example.com.evil.test/"],
)
async def test_unknown_targets_never_reach_the_transport(
    make_client: Factory, audit: AuditLog, url: str
) -> None:
    client = make_client(transport=ExplodingTransport())
    async with client:
        with pytest.raises(ScopeViolationError) as excinfo:
            await client.get(url, actor="test")

    assert "UNKNOWN" in str(excinfo.value)
    row = audit.recent(1)[0]
    assert row["decision"] == AuditDecision.BLOCKED_UNKNOWN
    assert row["details"]["stage"] == "scope"
    assert row["target"] == url


@pytest.mark.parametrize(
    "url",
    [
        "https://status.example.com/",
        "https://vpn.corp.example.com/",
        "https://www.example.com/admin/users",
    ],
)
async def test_out_of_scope_targets_never_reach_the_transport(
    make_client: Factory, audit: AuditLog, url: str
) -> None:
    client = make_client(transport=ExplodingTransport())
    async with client:
        with pytest.raises(ScopeViolationError):
            await client.get(url, actor="test")

    row = audit.recent(1)[0]
    assert row["decision"] == AuditDecision.BLOCKED_OUT_OF_SCOPE
    assert row["details"]["stage"] == "scope"
    assert row["details"]["matched_rule"]


async def test_in_scope_target_is_sent_and_audited(
    make_client: Factory, audit: AuditLog
) -> None:
    transport = RecordingTransport(status_code=200, body=b"hello")
    client = make_client(transport=transport)
    async with client:
        result = await client.get("https://api.example.com/v1/users", actor="test")

    assert transport.call_count == 1
    assert result.status_code == 200
    assert result.text == "hello"
    assert result.size == 5

    row = audit.recent(1)[0]
    assert row["decision"] == AuditDecision.ALLOWED
    assert row["event"] == "http.response"
    assert row["status_code"] == 200
    assert row["request_id"] == result.request_id


async def test_blocked_and_allowed_requests_share_one_audit_trail(
    make_client: Factory, audit: AuditLog
) -> None:
    client = make_client(transport=RecordingTransport())
    async with client:
        await client.get("https://api.example.com/v1/a", actor="test")
        with pytest.raises(ScopeViolationError):
            await client.get("https://status.example.com/", actor="test")
        with pytest.raises(ScopeViolationError):
            await client.get("https://unlisted.test/", actor="test")

    counts = audit.count_by_decision()
    assert counts[AuditDecision.ALLOWED] == 1
    assert counts[AuditDecision.BLOCKED_OUT_OF_SCOPE] == 1
    assert counts[AuditDecision.BLOCKED_UNKNOWN] == 1


# --------------------------------------------------------------------------
# Policy gate
# --------------------------------------------------------------------------

async def test_disallowed_method_is_blocked_by_policy(
    make_client: Factory, audit: AuditLog
) -> None:
    client = make_client(transport=ExplodingTransport())
    async with client:
        with pytest.raises(PolicyViolationError) as excinfo:
            await client.request("POST", "https://api.example.com/v1/users", actor="test")

    assert "POST" in str(excinfo.value)
    row = audit.recent(1)[0]
    assert row["decision"] == AuditDecision.BLOCKED_POLICY
    assert row["details"]["stage"] == "policy"


async def test_plaintext_scheme_and_blocked_path_are_refused(
    make_client: Factory
) -> None:
    client = make_client(transport=ExplodingTransport())
    async with client:
        with pytest.raises(PolicyViolationError):
            await client.get("http://api.example.com/v1/users", actor="test")
        with pytest.raises(PolicyViolationError):
            await client.get("https://www.example.com/logout", actor="test")


async def test_paused_program_refuses_every_request(
    make_client: Factory, program: Program
) -> None:
    paused = program.model_copy(update={"status": ProgramStatus.PAUSED})
    client = make_client(transport=ExplodingTransport(), program_override=paused)
    async with client:
        with pytest.raises(PolicyViolationError) as excinfo:
            await client.get("https://api.example.com/v1/users", actor="test")
    assert "paused" in str(excinfo.value)


async def test_private_address_is_refused_even_when_in_scope(
    make_client: Factory, program: Program
) -> None:
    """Scope can list an internal range by mistake; policy still says no."""
    internal = program.model_copy(
        update={
            "scope": ScopeConfig(in_scope=({"type": "cidr", "value": "10.0.0.0/8"},)),
            "policy": PolicyConfig(allowed_ports=(443,), block_private_networks=True),
        }
    )
    client = make_client(transport=ExplodingTransport(), program_override=internal)
    async with client:
        with pytest.raises(PolicyViolationError) as excinfo:
            await client.get("https://10.1.2.3/", actor="test")
    assert "private" in str(excinfo.value)


async def test_required_headers_are_always_applied(
    make_client: Factory, program: Program
) -> None:
    identified = program.model_copy(
        update={
            "policy": program.policy.model_copy(
                update={"required_headers": {"X-Bug-Bounty": "researcher-1"}}
            )
        }
    )
    transport = RecordingTransport()
    client = make_client(transport=transport, program_override=identified)
    async with client:
        # Even a caller trying to override it loses: required headers win.
        await client.get(
            "https://api.example.com/v1/x",
            actor="test",
            headers={"X-Bug-Bounty": "spoofed"},
        )

    sent = transport.requests[0]
    assert sent.headers["x-bug-bounty"] == "researcher-1"
    assert sent.headers["user-agent"] == "bugbounty-agent/test"


# --------------------------------------------------------------------------
# Rate limit gate
# --------------------------------------------------------------------------

async def test_client_paces_requests_through_the_limiter(make_client: Factory) -> None:
    clock = FakeClock()
    limiter = RateLimiter(
        RateLimitConfig(requests_per_second=2.0, burst=1), clock=clock, sleep=clock.sleep
    )
    transport = RecordingTransport()
    client = make_client(transport=transport, limiter=limiter)

    async with client:
        first = await client.get("https://api.example.com/v1/a", actor="test")
        second = await client.get("https://api.example.com/v1/b", actor="test")
        third = await client.get("https://api.example.com/v1/c", actor="test")

    assert transport.call_count == 3
    assert first.waited_ms == pytest.approx(0.0)
    assert second.waited_ms == pytest.approx(500.0)
    assert third.waited_ms == pytest.approx(500.0)
    assert clock.now == pytest.approx(1_001.0)


async def test_rate_limit_rejection_is_audited_and_not_sent(
    make_client: Factory, audit: AuditLog
) -> None:
    clock = FakeClock()
    limiter = RateLimiter(
        RateLimitConfig(requests_per_second=0.1, burst=1, max_wait_seconds=1.0),
        clock=clock,
        sleep=clock.sleep,
    )
    transport = RecordingTransport()
    client = make_client(transport=transport, limiter=limiter)

    async with client:
        await client.get("https://api.example.com/v1/a", actor="test")
        with pytest.raises(RateLimitExceededError):
            await client.get("https://api.example.com/v1/b", actor="test")

    assert transport.call_count == 1          # second request never left
    row = audit.recent(1)[0]
    assert row["decision"] == AuditDecision.BLOCKED_RATE_LIMIT
    assert row["details"]["stage"] == "rate_limit"


async def test_gate_order_scope_is_checked_before_the_rate_limit(
    make_client: Factory
) -> None:
    """A blocked target must not consume the traffic budget."""
    clock = FakeClock()
    limiter = RateLimiter(
        RateLimitConfig(requests_per_second=1.0, burst=1), clock=clock, sleep=clock.sleep
    )
    client = make_client(transport=RecordingTransport(), limiter=limiter)

    async with client:
        for _ in range(5):
            with pytest.raises(ScopeViolationError):
                await client.get("https://unlisted.test/", actor="test")
        assert limiter.stats.acquired == 0
        result = await client.get("https://api.example.com/v1/a", actor="test")

    assert result.waited_ms == pytest.approx(0.0)   # full burst still available


# --------------------------------------------------------------------------
# Evidence
# --------------------------------------------------------------------------

async def test_evidence_is_written_for_allowed_requests(
    make_client: Factory, app_config: object
) -> None:
    from bugbounty_agent.core.evidence import EvidenceStore

    transport = RecordingTransport(body=b"body-bytes")
    client = make_client(transport=transport, store_evidence=True)
    async with client:
        result = await client.get(
            "https://api.example.com/v1/x",
            actor="test",
            headers={"Authorization": "Bearer secret-token"},
        )

    assert result.evidence_ref is not None
    store = EvidenceStore(app_config.evidence_dir)  # type: ignore[attr-defined]
    record = store.load(result.evidence_ref)
    assert record["status_code"] == 200
    assert record["request_headers"]["Authorization"] == "<redacted>"
    assert record["body_bytes"] == len(b"body-bytes")
