"""The only component in this framework allowed to touch the network.

Pipeline for every single request::

    scope check -> policy check -> rate limit -> HTTP request -> audit logging

A failure at any gate raises a
:class:`~bugbounty_agent.core.errors.RequestBlockedError` subclass *before* a
socket is opened, and is written to the audit log with the reason. Agents are
handed an instance of this client and nothing else that can reach the network.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Mapping
from typing import Any, Final

import httpx
from pydantic import BaseModel, ConfigDict, Field

from ..core.audit import AuditDecision, AuditLog
from ..core.approvals import ApprovalGate, ApprovalRequiredError
from ..core.errors import (
    HttpTransportError,
    PolicyViolationError,
    RateLimitExceededError,
    ScopeViolationError,
)
from ..core.evidence import EvidenceRecord, EvidenceStore
from ..core.halt import SessionHalt, SessionHaltedError
from ..core.netguard import sanctioned_network
from ..core.policy import PolicyEngine, RequestSpec
from ..core.program import Program
from ..core.ratelimit import RateLimiter
from ..core.scope import ScopeDecision, ScopeEngine
from ..core.targets import parse_target

_MAX_REDIRECT_HOPS: Final[int] = 5
_REDACTED: Final[str] = "<redacted>"
_SENSITIVE_HEADERS: Final[frozenset[str]] = frozenset(
    {"authorization", "cookie", "proxy-authorization", "x-api-key", "set-cookie"}
)

_SCOPE_DECISION_TO_AUDIT: Final[dict[ScopeDecision, AuditDecision]] = {
    ScopeDecision.OUT_OF_SCOPE: AuditDecision.BLOCKED_OUT_OF_SCOPE,
    ScopeDecision.UNKNOWN: AuditDecision.BLOCKED_UNKNOWN,
}


def redact(headers: Mapping[str, str]) -> dict[str, str]:
    """Copy headers with credential-bearing values replaced."""
    return {
        key: (_REDACTED if key.lower() in _SENSITIVE_HEADERS else value)
        for key, value in headers.items()
    }


class HttpResult(BaseModel):
    """What an agent gets back. Deliberately inert: no transport attached."""

    model_config = ConfigDict(extra="forbid", frozen=True, arbitrary_types_allowed=True)

    request_id: str
    method: str
    url: str
    status_code: int
    headers: dict[str, str] = Field(default_factory=dict)
    content: bytes = b""
    elapsed_ms: float = 0.0
    waited_ms: float = 0.0
    evidence_ref: str | None = None
    redirected_from: tuple[str, ...] = ()

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")

    @property
    def size(self) -> int:
        return len(self.content)


class ControlledHTTPClient:
    """Scope-, policy- and rate-limit-enforcing HTTP client."""

    def __init__(
        self,
        *,
        program: Program,
        scope_engine: ScopeEngine,
        policy_engine: PolicyEngine,
        rate_limiter: RateLimiter,
        audit: AuditLog,
        evidence: EvidenceStore | None = None,
        halt: SessionHalt | None = None,
        approval_gate: ApprovalGate | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 20.0,
        user_agent: str = "bugbounty-agent/0.1.0",
        store_evidence: bool = True,
    ) -> None:
        self._program = program
        self._scope = scope_engine
        self._policy = policy_engine
        self._limiter = rate_limiter
        self._audit = audit
        self._evidence = evidence
        self._halt = halt
        self._approval_gate = approval_gate
        self._store_evidence = store_evidence and evidence is not None
        self._client = httpx.AsyncClient(
            transport=transport,
            timeout=timeout,
            # Redirects are never followed by the transport: each hop must go
            # back through the scope gate. See _follow_redirect below.
            follow_redirects=False,
            headers={"User-Agent": user_agent},
        )

    @property
    def program(self) -> Program:
        return self._program

    @property
    def rate_limiter(self) -> RateLimiter:
        return self._limiter

    @property
    def halt(self) -> SessionHalt | None:
        return self._halt

    async def request(
        self,
        method: str,
        url: str,
        *,
        actor: str,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, Any] | None = None,
        content: bytes | None = None,
        note: str | None = None,
        _hop: int = 0,
        _chain: tuple[str, ...] = (),
    ) -> HttpResult:
        """Run the full pipeline and, if every gate passes, send the request."""
        request_id = uuid.uuid4().hex
        method = method.strip().upper()
        target = str(url)
        body = content or b""
        merged_headers = dict(headers or {}) | dict(self._policy.config.required_headers)

        # ---- 0. halt check --------------------------------------------------
        # Sticky: once testing has stopped it stays stopped, across restarts,
        # until someone clears it on purpose.
        if self._halt is not None and self._halt.tripped:
            try:
                self._halt.check(target)
            except SessionHaltedError as exc:
                self._audit.log(
                    "http.blocked",
                    actor,
                    program=self._program.slug,
                    action=method,
                    target=target,
                    decision=AuditDecision.BLOCKED_HALTED,
                    reason=exc.reason,
                    request_id=request_id,
                    details={"stage": "halt", "note": note} | exc.details,
                )
                raise

        # ---- 1. scope check -------------------------------------------------
        evaluation = self._scope.evaluate(target)
        if not evaluation.is_allowed:
            decision = _SCOPE_DECISION_TO_AUDIT[evaluation.decision]
            self._audit.log(
                "http.blocked",
                actor,
                program=self._program.slug,
                action=method,
                target=target,
                host=evaluation.host,
                decision=decision,
                reason=evaluation.reason,
                request_id=request_id,
                details={
                    "stage": "scope",
                    "scope_decision": evaluation.decision.value,
                    "matched_rule": evaluation.matched_rule,
                    "note": note,
                },
            )
            raise ScopeViolationError(
                f"{evaluation.decision.value} target refused: {target} ({evaluation.reason})",
                target=target,
                reason=evaluation.reason,
                details={"scope_decision": evaluation.decision.value},
            )

        host = evaluation.host or parse_target(target).host

        # ---- 2. policy check ------------------------------------------------
        spec = RequestSpec(
            method=method, url=target, headers=merged_headers, body_bytes=len(body)
        )
        verdict = self._policy.evaluate(spec)
        if not verdict.allowed:
            self._audit.log(
                "http.blocked",
                actor,
                program=self._program.slug,
                action=method,
                target=target,
                host=host,
                decision=AuditDecision.BLOCKED_POLICY,
                reason=verdict.reason,
                request_id=request_id,
                details={
                    "stage": "policy",
                    "violations": list(verdict.violations),
                    "note": note,
                },
            )
            raise PolicyViolationError(
                f"policy refused {method} {target}: {'; '.join(verdict.violations)}",
                target=target,
                reason=verdict.reason,
                violations=verdict.violations,
            )

        # ---- 2b. approval gate ----------------------------------------------
        # Actions inside scope and policy that still need a human yes
        # (sensitive data, destructive/availability risk, ambiguous scope)
        # stop here until a matching approval has been granted.
        if self._approval_gate is not None:
            try:
                granted = self._approval_gate.check(
                    method=method,
                    host=host,
                    path=parse_target(target).path,
                    scope_is_in_scope=evaluation.is_allowed,
                    target=target,
                )
            except ApprovalRequiredError as exc:
                self._audit.log(
                    "http.blocked",
                    actor,
                    program=self._program.slug,
                    action=method,
                    target=target,
                    host=host,
                    decision=AuditDecision.BLOCKED_APPROVAL,
                    reason=exc.reason,
                    request_id=request_id,
                    details={"stage": "approval", "note": note} | exc.details,
                )
                raise
            if granted:
                self._audit.log(
                    "approval.consumed",
                    actor,
                    program=self._program.slug,
                    action=method,
                    target=target,
                    host=host,
                    decision=AuditDecision.INFO,
                    reason="approval(s) satisfied and consumed",
                    request_id=request_id,
                    details={"categories": [c.value for c in granted], "note": note},
                )

        # ---- 3. rate limit --------------------------------------------------
        try:
            waited = await self._limiter.acquire(host, target=target)
        except RateLimitExceededError as exc:
            self._audit.log(
                "http.blocked",
                actor,
                program=self._program.slug,
                action=method,
                target=target,
                host=host,
                decision=AuditDecision.BLOCKED_RATE_LIMIT,
                reason=exc.reason,
                request_id=request_id,
                details={"stage": "rate_limit", "note": note} | exc.details,
            )
            raise

        # ---- 4. HTTP request ------------------------------------------------
        started = time.perf_counter()
        try:
            async with self._limiter.concurrency:
                with sanctioned_network():
                    response = await self._client.request(
                        method,
                        target,
                        headers=merged_headers,
                        params=dict(params) if params else None,
                        content=body or None,
                    )
        except httpx.HTTPError as exc:
            elapsed_ms = (time.perf_counter() - started) * 1000
            self._audit.log(
                "http.error",
                actor,
                program=self._program.slug,
                action=method,
                target=target,
                host=host,
                decision=AuditDecision.ERROR,
                reason=f"{type(exc).__name__}: {exc}",
                duration_ms=elapsed_ms,
                waited_ms=waited * 1000,
                request_id=request_id,
                details={"stage": "transport", "note": note},
            )
            raise HttpTransportError(f"{method} {target} failed: {exc}") from exc

        elapsed_ms = (time.perf_counter() - started) * 1000

        # ---- 5. audit logging (+ evidence) ----------------------------------
        ceiling = self._policy.config.max_response_bytes
        oversized = ceiling is not None and len(response.content) > ceiling
        if oversized:
            self._audit.log(
                "policy.data_minimization",
                actor,
                program=self._program.slug,
                action=method,
                target=target,
                host=host,
                decision=AuditDecision.INFO,
                reason=(
                    f"response of {len(response.content)} bytes exceeds "
                    f"max_response_bytes={ceiling}"
                ),
                request_id=request_id,
                details={"stage": "response", "max_response_bytes": ceiling},
            )

        evidence_ref = self._save_evidence(
            request_id=request_id,
            actor=actor,
            method=method,
            target=target,
            request_headers=merged_headers,
            response=response,
            elapsed_ms=elapsed_ms,
        )
        self._audit.log(
            "http.response",
            actor,
            program=self._program.slug,
            action=method,
            target=target,
            host=host,
            decision=AuditDecision.ALLOWED,
            reason="request completed",
            status_code=response.status_code,
            duration_ms=elapsed_ms,
            waited_ms=waited * 1000,
            request_id=request_id,
            evidence_ref=evidence_ref,
            details={
                "stage": "response",
                "matched_rule": evaluation.matched_rule,
                "response_bytes": len(response.content),
                "oversized_response": oversized,
                "note": note,
            },
        )

        result = HttpResult(
            request_id=request_id,
            method=method,
            url=str(response.request.url),
            status_code=response.status_code,
            headers=dict(response.headers),
            content=response.content,
            elapsed_ms=elapsed_ms,
            waited_ms=waited * 1000,
            evidence_ref=evidence_ref,
            redirected_from=_chain,
        )

        redirect = self._next_redirect(response, hop=_hop)
        if redirect is not None:
            # Each hop re-enters the pipeline: a redirect cannot walk us out of
            # scope or past the rate limit.
            return await self.request(
                "GET",
                redirect,
                actor=actor,
                headers=headers,
                note=note,
                _hop=_hop + 1,
                _chain=(*_chain, target),
            )
        return result

    def _next_redirect(self, response: httpx.Response, *, hop: int) -> str | None:
        if not self._policy.config.follow_redirects:
            return None
        if response.status_code not in (301, 302, 303, 307, 308):
            return None
        if hop >= _MAX_REDIRECT_HOPS:
            return None
        location = response.headers.get("location")
        if not location:
            return None
        return str(response.request.url.join(location))

    def _save_evidence(
        self,
        *,
        request_id: str,
        actor: str,
        method: str,
        target: str,
        request_headers: Mapping[str, str],
        response: httpx.Response,
        elapsed_ms: float,
    ) -> str | None:
        if not self._store_evidence or self._evidence is None:
            return None
        record = EvidenceRecord(
            request_id=request_id,
            program=self._program.slug,
            actor=actor,
            method=method,
            url=target,
            request_headers=redact(request_headers),
            status_code=response.status_code,
            response_headers=redact(dict(response.headers)),
            duration_ms=elapsed_ms,
        )
        return self._evidence.save(record, response.content)

    async def get(self, url: str, *, actor: str, **kwargs: Any) -> HttpResult:
        return await self.request("GET", url, actor=actor, **kwargs)

    async def head(self, url: str, *, actor: str, **kwargs: Any) -> HttpResult:
        return await self.request("HEAD", url, actor=actor, **kwargs)

    async def options(self, url: str, *, actor: str, **kwargs: Any) -> HttpResult:
        return await self.request("OPTIONS", url, actor=actor, **kwargs)

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> ControlledHTTPClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()
