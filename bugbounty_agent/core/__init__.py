"""Core: configuration, scope, policy, rate limiting, auditing, evidence.

Nothing in this package opens a socket. The controlled HTTP client that does
lives in :mod:`bugbounty_agent.tools.http_client`.
"""

from .approvals import (
    ApprovalCategory,
    ApprovalGate,
    ApprovalRequiredError,
    ApprovalStore,
)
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
from .engagement import (
    EngagementState,
    Hypothesis,
    HypothesisBook,
    HypothesisState,
    SessionLog,
    WorkflowStage,
)
from .evidence import EvidenceRecord, EvidenceStore
from .findings import (
    Finding,
    FindingBook,
    FindingState,
    Severity,
    ValidationRecord,
)
from .netguard import (
    install_network_guard,
    network_is_sanctioned,
    sanctioned_network,
    uninstall_network_guard,
)
from .policy import PolicyConfig, PolicyEngine, PolicyEvaluation, ProgramStatus, RequestSpec
from .program import Program, ProgramRegistry, load_program, load_program_file
from .redaction import Redactor, redact_headers, redact_json, redact_text
from .reporting import generate_report_draft, render_report
from .ratelimit import RateLimitConfig, RateLimiter
from .scope import ScopeConfig, ScopeDecision, ScopeEngine, ScopeEvaluation
from .store import EngagementStore, StateError
from .targets import TargetRef, parse_target

__all__ = [
    "AppConfig",
    "ApprovalStore",
    "ApprovalRequiredError",
    "ApprovalGate",
    "ApprovalCategory",
    "render_report",
    "redact_text",
    "redact_json",
    "redact_headers",
    "load_program",
    "generate_report_draft",
    "WorkflowStage",
    "ValidationRecord",
    "StateError",
    "Severity",
    "SessionLog",
    "Redactor",
    "HypothesisState",
    "HypothesisBook",
    "Hypothesis",
    "FindingState",
    "FindingBook",
    "Finding",
    "EngagementStore",
    "EngagementState",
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
