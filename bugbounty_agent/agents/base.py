"""Agent base class.

Hard rule: **an agent never performs network I/O itself.** It receives an
:class:`AgentContext` holding a
:class:`~bugbounty_agent.tools.http_client.ControlledHTTPClient` and must route
every request through it, so scope, policy, rate limiting and auditing always
apply. Nothing under ``agents/`` imports ``httpx``, ``socket``, ``requests`` or
``urllib.request`` -- and ``tests/test_no_direct_network.py`` enforces that.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, ClassVar

from pydantic import BaseModel, ConfigDict, Field

from ..core.audit import AuditDecision, AuditLog
from ..core.program import Program
from ..tools.http_client import ControlledHTTPClient


@dataclass(frozen=True, slots=True)
class AgentContext:
    """The only handles an agent gets."""

    program: Program
    http: ControlledHTTPClient
    audit: AuditLog


class Finding(BaseModel):
    """A single observation. Reporting/triage is out of scope for v0.1."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    title: str
    severity: str = "info"
    target: str | None = None
    detail: str | None = None
    evidence_ref: str | None = None


class AgentResult(BaseModel):
    """What an agent returns to its caller."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    agent: str
    program: str
    ok: bool = True
    summary: str = ""
    findings: tuple[Finding, ...] = ()
    requests_made: int = 0
    data: dict[str, Any] = Field(default_factory=dict)


class BaseAgent(ABC):
    """Subclass this, set ``name``, implement :meth:`run`."""

    name: ClassVar[str] = "agent"
    description: ClassVar[str] = ""

    def __init__(self, context: AgentContext) -> None:
        self.context = context

    @property
    def program(self) -> Program:
        return self.context.program

    @property
    def http(self) -> ControlledHTTPClient:
        """The controlled client -- the agent's only route to the network."""
        return self.context.http

    def log(
        self,
        event: str,
        *,
        reason: str | None = None,
        decision: AuditDecision = AuditDecision.INFO,
        **details: Any,
    ) -> int:
        """Write an audit entry attributed to this agent."""
        return self.context.audit.log(
            event,
            self.name,
            program=self.program.slug,
            decision=decision,
            reason=reason,
            details=details,
        )

    @abstractmethod
    async def run(self, **kwargs: Any) -> AgentResult:
        """Do the work. Must be idempotent and safe to cancel."""

    def result(self, **kwargs: Any) -> AgentResult:
        """Build an :class:`AgentResult` pre-filled with agent/program."""
        return AgentResult(agent=self.name, program=self.program.slug, **kwargs)
