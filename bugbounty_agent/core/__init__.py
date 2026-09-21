"""Core: configuration, scope, policy, rate limiting, auditing, evidence.

Nothing in this package opens a socket. The controlled HTTP client that does
lives in :mod:`bugbounty_agent.tools.http_client`.
"""

from .audit import AuditDecision, AuditEvent, AuditLog
from .config import AppConfig
from .errors import (
    BugBountyAgentError,
    ConfigError,
    HttpTransportError,
    InvalidTargetError,
    NetworkAccessDeniedError,
    PolicyViolationError,
    ProgramNotFoundError,
    RateLimitExceededError,
    RequestBlockedError,
    ScopeViolationError,
)
from .evidence import EvidenceRecord, EvidenceStore
from .netguard import (
    install_network_guard,
    network_is_sanctioned,
    sanctioned_network,
    uninstall_network_guard,
)
from .policy import PolicyConfig, PolicyEngine, PolicyEvaluation, ProgramStatus, RequestSpec
from .program import Program, ProgramRegistry, load_program_file
from .ratelimit import RateLimitConfig, RateLimiter
from .scope import ScopeConfig, ScopeDecision, ScopeEngine, ScopeEvaluation
from .targets import TargetRef, parse_target

__all__ = [
    "AppConfig",
    "AuditDecision",
    "AuditEvent",
    "AuditLog",
    "BugBountyAgentError",
    "ConfigError",
    "EvidenceRecord",
    "EvidenceStore",
    "HttpTransportError",
    "InvalidTargetError",
    "NetworkAccessDeniedError",
    "PolicyConfig",
    "PolicyEngine",
    "PolicyEvaluation",
    "PolicyViolationError",
    "Program",
    "ProgramNotFoundError",
    "ProgramRegistry",
    "ProgramStatus",
    "RateLimitConfig",
    "RateLimitExceededError",
    "RateLimiter",
    "RequestBlockedError",
    "RequestSpec",
    "ScopeConfig",
    "ScopeDecision",
    "ScopeEngine",
    "ScopeEvaluation",
    "ScopeViolationError",
    "TargetRef",
    "install_network_guard",
    "load_program_file",
    "network_is_sanctioned",
    "parse_target",
    "sanctioned_network",
    "uninstall_network_guard",
]
