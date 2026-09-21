"""Scope engine.

Three-valued decision: ``IN_SCOPE``, ``OUT_OF_SCOPE``, ``UNKNOWN``.

The only decision that permits traffic is ``IN_SCOPE``. ``UNKNOWN`` is the
default for anything no rule covers, and it is blocked exactly as hard as an
explicit ``OUT_OF_SCOPE``. There is no "probably fine" state.
"""

from __future__ import annotations

import ipaddress
import re
from enum import StrEnum
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .errors import InvalidTargetError
from .targets import (
    TargetRef,
    host_matches_domain,
    host_matches_wildcard,
    normalize_host,
    parse_target,
)


class ScopeDecision(StrEnum):
    """Result of a scope evaluation."""

    IN_SCOPE = "IN_SCOPE"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    UNKNOWN = "UNKNOWN"

    @property
    def is_allowed(self) -> bool:
        """Only IN_SCOPE permits traffic."""
        return self is ScopeDecision.IN_SCOPE


class _BaseRule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    note: str | None = None

    def matches(self, target: TargetRef) -> bool:  # pragma: no cover - abstract
        raise NotImplementedError

    def describe(self) -> str:  # pragma: no cover - trivial
        return f"{self.type}:{self.value}"  # type: ignore[attr-defined]


class DomainRule(_BaseRule):
    """Exact hostname, e.g. ``example.com``."""

    type: Literal["domain"]
    value: str

    @field_validator("value")
    @classmethod
    def _normalize(cls, value: str) -> str:
        host = normalize_host(value)
        if "*" in host:
            raise ValueError("use type=wildcard for patterns containing '*'")
        return host

    def matches(self, target: TargetRef) -> bool:
        return host_matches_domain(target.host, self.value)


class WildcardRule(_BaseRule):
    """Sub-domain wildcard, e.g. ``*.example.com`` (does not match the apex)."""

    type: Literal["wildcard"]
    value: str

    @field_validator("value")
    @classmethod
    def _normalize(cls, value: str) -> str:
        raw = value.strip().lower()
        if not raw.startswith("*."):
            raise ValueError("wildcard rules must start with '*.' (e.g. '*.example.com')")
        suffix = normalize_host(raw[2:])
        if "*" in suffix:
            raise ValueError("only a single leading '*.' is supported")
        return f"*.{suffix}"

    @property
    def suffix(self) -> str:
        return self.value[2:]

    def matches(self, target: TargetRef) -> bool:
        return host_matches_wildcard(target.host, self.suffix)


class UrlRule(_BaseRule):
    """Scheme + host + path-prefix, e.g. ``https://api.example.com/v1/``."""

    type: Literal["url"]
    value: str

    @field_validator("value")
    @classmethod
    def _normalize(cls, value: str) -> str:
        ref = parse_target(value)
        if ref.scheme is None:
            raise ValueError("url rules must include a scheme (http:// or https://)")
        port = f":{ref.port}" if ref.port is not None else ""
        return f"{ref.scheme}://{ref.host}{port}{ref.path}"

    def matches(self, target: TargetRef) -> bool:
        rule = parse_target(self.value)
        if target.host != rule.host:
            return False
        if target.scheme is not None and target.scheme != rule.scheme:
            return False
        if rule.port is not None and target.effective_port != rule.effective_port:
            return False
        return target.path.startswith(rule.path)


class IpRule(_BaseRule):
    """A single IP literal, e.g. ``198.51.100.7``."""

    type: Literal["ip"]
    value: str

    @field_validator("value")
    @classmethod
    def _normalize(cls, value: str) -> str:
        return str(ipaddress.ip_address(value.strip()))

    def matches(self, target: TargetRef) -> bool:
        return target.ip is not None and target.ip == ipaddress.ip_address(self.value)


class CidrRule(_BaseRule):
    """An IP network, e.g. ``198.51.100.0/24``."""

    type: Literal["cidr"]
    value: str

    @field_validator("value")
    @classmethod
    def _normalize(cls, value: str) -> str:
        return str(ipaddress.ip_network(value.strip(), strict=False))

    def matches(self, target: TargetRef) -> bool:
        if target.ip is None:
            return False
        network = ipaddress.ip_network(self.value, strict=False)
        return target.ip.version == network.version and target.ip in network


class RegexRule(_BaseRule):
    """Full-host regular expression. Use sparingly; easy to get wrong."""

    type: Literal["regex"]
    value: str

    @field_validator("value")
    @classmethod
    def _validate(cls, value: str) -> str:
        re.compile(value)
        return value

    def matches(self, target: TargetRef) -> bool:
        return re.fullmatch(self.value, target.host) is not None


ScopeRule = Annotated[
    DomainRule | WildcardRule | UrlRule | IpRule | CidrRule | RegexRule,
    Field(discriminator="type"),
]


class ScopeConfig(BaseModel):
    """Declared scope for one program."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    in_scope: tuple[ScopeRule, ...] = ()
    out_of_scope: tuple[ScopeRule, ...] = ()


class ScopeEvaluation(BaseModel):
    """Why the scope engine decided what it decided."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    target: str
    host: str | None
    decision: ScopeDecision
    reason: str
    matched_rule: str | None = None

    @property
    def is_allowed(self) -> bool:
        return self.decision.is_allowed


class ScopeEngine:
    """Evaluates targets against a program's declared scope.

    Evaluation order (deny wins):

    1. any ``out_of_scope`` rule matches -> ``OUT_OF_SCOPE``
    2. any ``in_scope`` rule matches     -> ``IN_SCOPE``
    3. otherwise                         -> ``UNKNOWN``

    An unparseable target is ``UNKNOWN``, never an error the caller can ignore.
    """

    def __init__(self, scope: ScopeConfig) -> None:
        self._scope = scope

    @property
    def config(self) -> ScopeConfig:
        return self._scope

    def evaluate(self, target: str) -> ScopeEvaluation:
        raw = str(target)
        try:
            ref = parse_target(raw)
        except InvalidTargetError as exc:
            return ScopeEvaluation(
                target=raw,
                host=None,
                decision=ScopeDecision.UNKNOWN,
                reason=f"target could not be parsed ({exc})",
            )

        for rule in self._scope.out_of_scope:
            if rule.matches(ref):
                return ScopeEvaluation(
                    target=raw,
                    host=ref.host,
                    decision=ScopeDecision.OUT_OF_SCOPE,
                    reason="matched an explicit out-of-scope rule",
                    matched_rule=rule.describe(),
                )

        for rule in self._scope.in_scope:
            if rule.matches(ref):
                return ScopeEvaluation(
                    target=raw,
                    host=ref.host,
                    decision=ScopeDecision.IN_SCOPE,
                    reason="matched an in-scope rule",
                    matched_rule=rule.describe(),
                )

        return ScopeEvaluation(
            target=raw,
            host=ref.host,
            decision=ScopeDecision.UNKNOWN,
            reason="no scope rule matched; unknown targets are blocked by default",
        )

    def is_allowed(self, target: str) -> bool:
        """Convenience wrapper -- True only for IN_SCOPE."""
        return self.evaluate(target).is_allowed
