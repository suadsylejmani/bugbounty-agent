"""Exception hierarchy for bugbounty-agent.

Every refusal that stops a request carries a machine-readable ``decision`` so
the audit trail and the CLI can report *why* something was blocked.
"""

from __future__ import annotations

from typing import Any


class BugBountyAgentError(Exception):
    """Base class for every error raised by this package."""


class ConfigError(BugBountyAgentError):
    """Raised when application or program configuration is invalid."""


class ProgramNotFoundError(ConfigError):
    """Raised when a program slug cannot be resolved."""


class InvalidTargetError(BugBountyAgentError):
    """Raised when a target string cannot be parsed into a host/URL."""


class RequestBlockedError(BugBountyAgentError):
    """Base class for a request that the harness refused to send.

    A ``RequestBlockedError`` always means *no packet left the machine*.
    """

    decision: str = "blocked"

    def __init__(
        self,
        message: str,
        *,
        target: str,
        reason: str,
        violations: tuple[str, ...] = (),
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.target = target
        self.reason = reason
        self.violations = violations
        self.details = details or {}


class ScopeViolationError(RequestBlockedError):
    """Target was not resolved to IN_SCOPE (i.e. OUT_OF_SCOPE or UNKNOWN)."""

    decision = "blocked_scope"


class PolicyViolationError(RequestBlockedError):
    """Target is in scope but the request violates the program policy."""

    decision = "blocked_policy"


class RateLimitExceededError(RequestBlockedError):
    """The request would need to wait longer than the configured ceiling."""

    decision = "blocked_rate_limit"


class NetworkAccessDeniedError(BugBountyAgentError):
    """Raised by the socket guard when code bypasses the controlled client."""


class HttpTransportError(BugBountyAgentError):
    """The request was authorized but the transport failed."""
