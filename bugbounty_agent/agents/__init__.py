"""Agents.

Agents plan and interpret; they do not open sockets. Every agent receives an
:class:`~bugbounty_agent.agents.base.AgentContext` and uses
``context.http`` -- the controlled client -- for all traffic.
"""

from .base import AgentContext, AgentResult, BaseAgent, Finding
from .probe import ProbeAgent

__all__ = ["AgentContext", "AgentResult", "BaseAgent", "Finding", "ProbeAgent"]
