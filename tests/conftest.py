"""Shared fixtures.

Every test in this suite runs offline: HTTP goes through
``httpx.MockTransport`` and the rate limiter is driven by a fake clock.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path

import httpx
import pytest

from bugbounty_agent.core.audit import AuditLog
from bugbounty_agent.core.config import AppConfig
from bugbounty_agent.core.evidence import EvidenceStore
from bugbounty_agent.core.policy import PolicyConfig, PolicyEngine
from bugbounty_agent.core.program import Program
from bugbounty_agent.core.ratelimit import RateLimitConfig, RateLimiter
from bugbounty_agent.core.scope import ScopeConfig, ScopeEngine
from bugbounty_agent.tools.http_client import ControlledHTTPClient


class FakeClock:
    """A monotonic clock the test advances by hand."""

    def __init__(self, start: float = 1_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds

    async def sleep(self, seconds: float) -> None:
        """Drop-in for ``asyncio.sleep`` that just moves the clock."""
        self.advance(seconds)


class RecordingTransport(httpx.AsyncBaseTransport):
    """Mock transport that records every request it is handed."""

    def __init__(self, status_code: int = 200, body: bytes = b"ok") -> None:
        self.status_code = status_code
        self.body = body
        self.requests: list[httpx.Request] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return httpx.Response(
            self.status_code,
            content=self.body,
            headers={"content-type": "text/plain"},
            request=request,
        )

    @property
    def call_count(self) -> int:
        return len(self.requests)


class ExplodingTransport(httpx.AsyncBaseTransport):
    """Fails the test if the pipeline ever reaches the network."""

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        raise AssertionError(
            f"a blocked request reached the transport: {request.method} {request.url}"
        )


SCOPE = ScopeConfig(
    in_scope=(
        {"type": "domain", "value": "example.com"},
        {"type": "wildcard", "value": "*.example.com"},
        {"type": "url", "value": "https://api.example.com/v1/"},
        {"type": "cidr", "value": "198.51.100.0/24"},
    ),
    out_of_scope=(
        {"type": "wildcard", "value": "*.corp.example.com"},
        {"type": "domain", "value": "status.example.com"},
        {"type": "url", "value": "https://www.example.com/admin/"},
    ),
)


@pytest.fixture
def scope_config() -> ScopeConfig:
    return SCOPE


@pytest.fixture
def scope_engine(scope_config: ScopeConfig) -> ScopeEngine:
    return ScopeEngine(scope_config)


@pytest.fixture
def program(scope_config: ScopeConfig) -> Program:
    return Program(
        slug="testco",
        name="Test Co",
        platform="other",
        scope=scope_config,
        policy=PolicyConfig(
            allowed_methods=("GET", "HEAD"),
            allowed_schemes=("https",),
            allowed_ports=(443,),
            blocked_path_patterns=("(?i)/logout",),
        ),
        rate_limit=RateLimitConfig(requests_per_second=1000.0, burst=1000),
    )


@pytest.fixture
def app_config(tmp_path: Path) -> AppConfig:
    return AppConfig.model_validate(
        {
            "root": tmp_path,
            "store_evidence": True,
            "enforce_network_guard": False,
            "user_agent": "bugbounty-agent/test",
        }
    )


@pytest.fixture
def audit(app_config: AppConfig) -> Iterator[AuditLog]:
    app_config.ensure_directories()
    log = AuditLog(app_config.database_path, jsonl_path=app_config.audit_jsonl_path)
    try:
        yield log
    finally:
        log.close()


@pytest.fixture
def make_client(
    program: Program, audit: AuditLog, app_config: AppConfig
) -> Callable[..., ControlledHTTPClient]:
    """Build a controlled client with injectable transport and limiter."""

    def factory(
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        limiter: RateLimiter | None = None,
        program_override: Program | None = None,
        store_evidence: bool = False,
    ) -> ControlledHTTPClient:
        active = program_override or program
        return ControlledHTTPClient(
            program=active,
            scope_engine=ScopeEngine(active.scope),
            policy_engine=PolicyEngine(active.policy, program_status=active.status),
            rate_limiter=limiter or RateLimiter(active.rate_limit),
            audit=audit,
            evidence=EvidenceStore(app_config.evidence_dir) if store_evidence else None,
            transport=transport or RecordingTransport(),
            user_agent=app_config.user_agent,
            store_evidence=store_evidence,
        )

    return factory
