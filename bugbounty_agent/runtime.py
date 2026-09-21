"""Composition root.

A :class:`Session` binds one program to one scope engine, one policy engine,
one rate limiter, one audit log and one controlled HTTP client. Agents and
workflows are handed a session; they never build these parts themselves.
"""

from __future__ import annotations

from dataclasses import dataclass

import httpx

from .core.audit import AuditLog
from .core.config import AppConfig
from .core.evidence import EvidenceStore
from .core.approvals import ApprovalGate, ApprovalStore
from .core.halt import SessionHalt
from .core.netguard import install_network_guard
from .core.policy import PolicyEngine, Resolver
from .core.program import Program, ProgramRegistry
from .core.ratelimit import RateLimiter
from .core.scope import ScopeEngine
from .tools.http_client import ControlledHTTPClient


@dataclass(frozen=True, slots=True)
class Session:
    """Everything one engagement needs, wired together and ready to use."""

    config: AppConfig
    program: Program
    scope: ScopeEngine
    policy: PolicyEngine
    limiter: RateLimiter
    audit: AuditLog
    evidence: EvidenceStore | None
    halt: SessionHalt
    approvals: ApprovalStore
    http: ControlledHTTPClient

    @classmethod
    def create(
        cls,
        config: AppConfig,
        program: Program,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        resolver: Resolver | None = None,
        install_guard: bool | None = None,
    ) -> Session:
        config.ensure_directories()

        should_guard = config.enforce_network_guard if install_guard is None else install_guard
        if should_guard:
            install_network_guard()

        scope = ScopeEngine(program.scope)
        policy = PolicyEngine(
            program.policy, program_status=program.status, resolver=resolver
        )
        limiter = RateLimiter(program.rate_limit)
        audit = AuditLog(config.database_path, jsonl_path=config.audit_jsonl_path)
        evidence = (
            EvidenceStore(config.evidence_dir, max_body_bytes=config.max_evidence_body_bytes)
            if config.store_evidence
            else None
        )
        halt = SessionHalt(program.slug, directory=config.halts_dir)
        approvals = ApprovalStore(config.approvals_path)
        approval_gate = ApprovalGate(
            program_slug=program.slug,
            store=approvals,
            sensitive_path_patterns=program.policy.sensitive_path_patterns,
        )
        http = ControlledHTTPClient(
            program=program,
            scope_engine=scope,
            policy_engine=policy,
            rate_limiter=limiter,
            audit=audit,
            evidence=evidence,
            halt=halt,
            approval_gate=approval_gate,
            transport=transport,
            timeout=config.default_timeout_seconds,
            user_agent=config.user_agent,
            store_evidence=config.store_evidence,
        )
        audit.log(
            "session.open",
            actor="runtime",
            program=program.slug,
            reason=f"session opened for {program.name}",
            details={
                "status": program.status.value,
                "in_scope_rules": len(program.scope.in_scope),
                "out_of_scope_rules": len(program.scope.out_of_scope),
                "network_guard": should_guard,
                "halted": halt.tripped,
            },
        )
        return cls(
            config=config,
            program=program,
            scope=scope,
            policy=policy,
            limiter=limiter,
            audit=audit,
            evidence=evidence,
            halt=halt,
            approvals=approvals,
            http=http,
        )

    @classmethod
    def for_slug(
        cls,
        slug: str,
        *,
        config: AppConfig | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> Session:
        resolved = config or AppConfig.load()
        registry = ProgramRegistry.load(resolved.programs_dir)
        return cls.create(resolved, registry.get(slug), transport=transport)

    async def aclose(self) -> None:
        self.audit.log(
            "session.close",
            actor="runtime",
            program=self.program.slug,
            reason="session closed",
            details={
                "requests_allowed": self.limiter.stats.acquired,
                "requests_rejected": self.limiter.stats.rejected,
            },
        )
        await self.http.aclose()
        self.audit.close()

    async def __aenter__(self) -> Session:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()
