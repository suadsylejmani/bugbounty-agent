"""Policy engine.

Scope answers "may I touch this host at all?". Policy answers "is *this
specific request* one the program permits?" -- method, scheme, port, path,
body size, and whether the host resolves somewhere it should not.
"""

from __future__ import annotations

import re
import socket
from collections.abc import Callable, Mapping, Sequence
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .errors import InvalidTargetError
from .targets import as_ip, is_private_ip, parse_target

Resolver = Callable[[str], Sequence[str]]

SAFE_METHODS: tuple[str, ...] = ("GET", "HEAD", "OPTIONS")


class ProgramStatus(StrEnum):
    """Lifecycle state of a program. Only ACTIVE programs may be touched."""

    ACTIVE = "active"
    PAUSED = "paused"
    ARCHIVED = "archived"


def default_resolver(host: str) -> Sequence[str]:
    """Resolve a hostname to IP strings via the system resolver."""
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    return [info[4][0] for info in infos]


class PolicyConfig(BaseModel):
    """Per-program request policy. Defaults are deliberately read-only."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    allowed_methods: tuple[str, ...] = SAFE_METHODS
    allowed_schemes: tuple[str, ...] = ("https",)
    allowed_ports: tuple[int, ...] = (443,)
    blocked_path_patterns: tuple[str, ...] = ()
    sensitive_path_patterns: tuple[str, ...] = ()
    allowed_path_prefixes: tuple[str, ...] = ()
    denied_query_params: tuple[str, ...] = ()
    block_private_networks: bool = True
    resolve_dns: bool = False
    max_request_body_bytes: int = Field(default=0, ge=0)
    max_response_bytes: int | None = Field(default=None, ge=0)
    required_headers: dict[str, str] = Field(default_factory=dict)
    follow_redirects: bool = False

    @field_validator("allowed_methods")
    @classmethod
    def _upper_methods(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if not value:
            raise ValueError("allowed_methods must not be empty")
        return tuple(dict.fromkeys(method.strip().upper() for method in value))

    @field_validator("allowed_schemes")
    @classmethod
    def _lower_schemes(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        schemes = tuple(dict.fromkeys(scheme.strip().lower() for scheme in value))
        unsupported = set(schemes) - {"http", "https"}
        if unsupported:
            raise ValueError(f"unsupported scheme(s): {sorted(unsupported)}")
        return schemes

    @field_validator("blocked_path_patterns", "sensitive_path_patterns")
    @classmethod
    def _valid_patterns(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for pattern in value:
            re.compile(pattern)
        return value


class RequestSpec(BaseModel):
    """The request a caller wants to make, before anything is sent."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    method: str
    url: str
    headers: Mapping[str, str] = Field(default_factory=dict)
    body_bytes: int = Field(default=0, ge=0)

    @field_validator("method")
    @classmethod
    def _upper(cls, value: str) -> str:
        return value.strip().upper()


class PolicyEvaluation(BaseModel):
    """Outcome of a policy check."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    allowed: bool
    reason: str
    violations: tuple[str, ...] = ()


class PolicyEngine:
    """Applies a :class:`PolicyConfig` to a :class:`RequestSpec`.

    Collects *all* violations rather than short-circuiting, so the audit log
    records every reason a request was refused.
    """

    def __init__(
        self,
        config: PolicyConfig,
        *,
        program_status: ProgramStatus = ProgramStatus.ACTIVE,
        resolver: Resolver | None = None,
    ) -> None:
        self._config = config
        self._status = program_status
        self._resolver = resolver or default_resolver

    @property
    def config(self) -> PolicyConfig:
        return self._config

    def evaluate(self, request: RequestSpec) -> PolicyEvaluation:
        cfg = self._config
        violations: list[str] = []

        if self._status is not ProgramStatus.ACTIVE:
            violations.append(f"program status is {self._status.value}, not active")

        try:
            ref = parse_target(request.url)
        except InvalidTargetError as exc:
            return PolicyEvaluation(
                allowed=False,
                reason="request URL could not be parsed",
                violations=(str(exc),),
            )

        if ref.scheme is None:
            violations.append("request URL has no scheme")
        elif ref.scheme not in cfg.allowed_schemes:
            violations.append(
                f"scheme {ref.scheme!r} not in allowed_schemes {list(cfg.allowed_schemes)}"
            )

        port = ref.effective_port
        if cfg.allowed_ports and port is not None and port not in cfg.allowed_ports:
            violations.append(f"port {port} not in allowed_ports {list(cfg.allowed_ports)}")

        if request.method not in cfg.allowed_methods:
            violations.append(
                f"method {request.method!r} not in allowed_methods {list(cfg.allowed_methods)}"
            )

        for pattern in cfg.blocked_path_patterns:
            if re.search(pattern, ref.path):
                violations.append(f"path {ref.path!r} matches blocked pattern {pattern!r}")

        if cfg.allowed_path_prefixes and not any(
            ref.path.startswith(prefix) for prefix in cfg.allowed_path_prefixes
        ):
            violations.append(
                f"path {ref.path!r} is outside allowed_path_prefixes "
                f"{list(cfg.allowed_path_prefixes)}"
            )

        if cfg.denied_query_params and ref.query:
            present = {
                item.split("=", 1)[0] for item in ref.query.split("&") if item
            }
            for denied in cfg.denied_query_params:
                if denied in present:
                    violations.append(f"query parameter {denied!r} is denied by policy")

        if request.body_bytes > cfg.max_request_body_bytes:
            violations.append(
                f"request body of {request.body_bytes} bytes exceeds "
                f"max_request_body_bytes={cfg.max_request_body_bytes}"
            )

        violations.extend(self._check_addresses(ref.host))

        if violations:
            return PolicyEvaluation(
                allowed=False,
                reason="request violates program policy",
                violations=tuple(violations),
            )
        return PolicyEvaluation(allowed=True, reason="request satisfies program policy")

    def _check_addresses(self, host: str) -> list[str]:
        cfg = self._config
        if not cfg.block_private_networks:
            return []

        violations: list[str] = []
        literal = as_ip(host)
        if literal is not None:
            if is_private_ip(literal):
                violations.append(f"{host} is a private/reserved address")
            return violations

        if not cfg.resolve_dns:
            return violations

        try:
            addresses = self._resolver(host)
        except OSError as exc:
            return [f"could not resolve {host}: {exc}"]

        for address in addresses:
            parsed = as_ip(address)
            if parsed is not None and is_private_ip(parsed):
                violations.append(f"{host} resolves to private/reserved address {address}")
        return violations
