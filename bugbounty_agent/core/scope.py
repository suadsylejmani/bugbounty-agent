"""Scope engine.

Three-valued decision: ``IN_SCOPE``, ``OUT_OF_SCOPE``, ``UNKNOWN``.

The only decision that permits traffic is ``IN_SCOPE``. ``UNKNOWN`` is the
default for anything no rule covers, and it is blocked exactly as hard as an
explicit ``OUT_OF_SCOPE``. There is no "probably fine" state.

Host rules (``hostname`` and ``wildcard``) carry optional protocol, port and
path restrictions. A rule with no restriction on a dimension does not
constrain it; a target that does not specify a dimension (a bare hostname has
no scheme and no port) is not judged on it here -- the policy engine applies
the scheme/port floor to real requests.
"""

from __future__ import annotations

import ipaddress
import re
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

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


def _normalize_schemes(value: tuple[str, ...]) -> tuple[str, ...]:
    schemes = tuple(dict.fromkeys(scheme.strip().lower() for scheme in value if scheme.strip()))
    unsupported = set(schemes) - {"http", "https"}
    if unsupported:
        raise ValueError(f"unsupported scheme(s): {sorted(unsupported)}")
    return schemes


def _normalize_paths(value: tuple[str, ...]) -> tuple[str, ...]:
    paths = []
    for path in value:
        cleaned = path.strip()
        if not cleaned:
            continue
        paths.append(cleaned if cleaned.startswith("/") else "/" + cleaned)
    return tuple(dict.fromkeys(paths))


class HostConstraints(BaseModel):
    """Protocol / port / path restrictions applied to a host rule."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schemes: tuple[str, ...] = ()
    ports: tuple[int, ...] = ()
    paths: tuple[str, ...] = ()

    _norm_schemes = field_validator("schemes")(classmethod(lambda cls, v: _normalize_schemes(v)))
    _norm_paths = field_validator("paths")(classmethod(lambda cls, v: _normalize_paths(v)))

    @property
    def is_empty(self) -> bool:
        return not (self.schemes or self.ports or self.paths)


class _BaseRule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    note: str | None = None

    def matches(self, target: TargetRef) -> bool:  # pragma: no cover - abstract
        raise NotImplementedError

    def describe(self) -> str:  # pragma: no cover - trivial
        return f"{self.type}:{self.value}"  # type: ignore[attr-defined]


class _HostRule(_BaseRule):
    """Shared behaviour for hostname-shaped rules."""

    value: str
    schemes: tuple[str, ...] = ()
    ports: tuple[int, ...] = ()
    paths: tuple[str, ...] = ()

    _norm_schemes = field_validator("schemes")(classmethod(lambda cls, v: _normalize_schemes(v)))
    _norm_paths = field_validator("paths")(classmethod(lambda cls, v: _normalize_paths(v)))

    def host_matches(self, target: TargetRef) -> bool:  # pragma: no cover - abstract
        raise NotImplementedError

    def constraints_match(self, target: TargetRef) -> bool:
        """Apply protocol / port / path restrictions.

        A dimension the target leaves unspecified (a bare hostname has no
        scheme and no port) is not judged here. Paths always have a value --
        ``/`` when none was given -- so a path restriction always applies.
        """
        if self.schemes and target.scheme is not None and target.scheme not in self.schemes:
            return False
        if self.ports:
            port = target.effective_port
            if port is not None and port not in self.ports:
                return False
        if self.paths and not any(target.path.startswith(prefix) for prefix in self.paths):
            return False
        return True

    def matches(self, target: TargetRef) -> bool:
        return self.host_matches(target) and self.constraints_match(target)

    def describe(self) -> str:
        parts: list[str] = []
        if self.schemes:
            parts.append("/".join(self.schemes))
        if self.ports:
            parts.append(":" + ",".join(str(port) for port in self.ports))
        if self.paths:
            parts.append(" ".join(self.paths))
        suffix = f" [{' '.join(parts)}]" if parts else ""
        return f"{self.type}:{self.value}{suffix}"  # type: ignore[attr-defined]


class HostnameRule(_HostRule):
    """Exact hostname, e.g. ``www.example.com``.

    ``domain`` is accepted as a synonym of ``hostname``.
    """

    type: Literal["hostname", "domain"] = "hostname"

    @field_validator("value")
    @classmethod
    def _normalize(cls, value: str) -> str:
        host = normalize_host(value)
        if "*" in host:
            raise ValueError("use type=wildcard for patterns containing '*'")
        return host

    def host_matches(self, target: TargetRef) -> bool:
        return host_matches_domain(target.host, self.value)


class WildcardRule(_HostRule):
    """Sub-domain wildcard, e.g. ``*.example.com`` (does not match the apex)."""

    type: Literal["wildcard"]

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

    def host_matches(self, target: TargetRef) -> bool:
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
    HostnameRule | WildcardRule | UrlRule | IpRule | CidrRule | RegexRule,
    Field(discriminator="type"),
]

_CONSTRAINT_KEYS = ("schemes", "ports", "paths")
_HOST_RULE_TYPES = frozenset({"hostname", "domain", "wildcard"})


def coerce_rule(value: Any) -> Any:
    """Expand the string shorthand for a scope rule.

    A long asset list reads far better as bare strings than as a wall of
    ``{type: hostname, value: ...}`` mappings, so a plain string is expanded
    by shape::

        "*.example.com"              -> wildcard
        "https://example.com/v1/"    -> url
        "198.51.100.0/24"        -> cidr
        "198.51.100.7"           -> ip
        "www.example.com"            -> hostname

    Anything already shaped as a mapping or a model is passed through.
    """
    if not isinstance(value, str):
        return value
    raw = value.strip()
    if not raw:
        raise ValueError("empty scope rule")
    if "://" in raw:
        return {"type": "url", "value": raw}
    if raw.startswith("*."):
        return {"type": "wildcard", "value": raw}
    if "/" in raw:
        try:
            ipaddress.ip_network(raw, strict=False)
        except ValueError as exc:
            raise ValueError(
                f"scope rule {raw!r} looks like a path or network but is neither a "
                "valid CIDR nor a URL; give it a scheme or use an explicit type"
            ) from exc
        return {"type": "cidr", "value": raw}
    try:
        ipaddress.ip_address(raw)
    except ValueError:
        return {"type": "hostname", "value": raw}
    return {"type": "ip", "value": raw}


class ScopeConfig(BaseModel):
    """Declared scope for one program.

    ``defaults`` supplies protocol/port/path restrictions to every host rule
    that does not state its own -- the difference between writing
    ``schemes: [https]`` once and repeating it on four hundred assets.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    defaults: HostConstraints = HostConstraints()
    in_scope: tuple[ScopeRule, ...] = ()
    out_of_scope: tuple[ScopeRule, ...] = ()

    @model_validator(mode="before")
    @classmethod
    def _apply_defaults(cls, data: Any) -> Any:
        """Push ``defaults`` into dict-shaped host rules before validation.

        Rules passed as constructed models are left alone: building one
        explicitly is an explicit statement of its constraints.
        """
        if not isinstance(data, dict):
            return data
        raw_defaults = data.get("defaults")
        defaults = HostConstraints.model_validate(raw_defaults) if raw_defaults else None

        values = dict(data)
        for field in ("in_scope", "out_of_scope"):
            rules = values.get(field)
            if not rules:
                continue
            updated = []
            for rule in rules:
                rule = coerce_rule(rule)
                if (
                    defaults is not None
                    and not defaults.is_empty
                    and isinstance(rule, dict)
                    and rule.get("type", "hostname") in _HOST_RULE_TYPES
                ):
                    merged = dict(rule)
                    for key in _CONSTRAINT_KEYS:
                        if key not in merged:
                            inherited = getattr(defaults, key)
                            if inherited:
                                merged[key] = inherited
                    rule = merged
                updated.append(rule)
            values[field] = tuple(updated)
        return values

    @property
    def rule_counts(self) -> tuple[int, int]:
        return len(self.in_scope), len(self.out_of_scope)

    def merge(self, other: ScopeConfig) -> ScopeConfig:
        """Combine two scope configs (used to fold exclusions into scope)."""
        return ScopeConfig(
            defaults=self.defaults if not self.defaults.is_empty else other.defaults,
            in_scope=(*self.in_scope, *other.in_scope),
            out_of_scope=(*self.out_of_scope, *other.out_of_scope),
        )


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
        self._exact_in: dict[str, HostnameRule] = {
            rule.value: rule
            for rule in scope.in_scope
            if isinstance(rule, HostnameRule) and not (rule.schemes or rule.ports or rule.paths)
        }
        self._exact_out: dict[str, HostnameRule] = {
            rule.value: rule
            for rule in scope.out_of_scope
            if isinstance(rule, HostnameRule) and not (rule.schemes or rule.ports or rule.paths)
        }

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

        exact_out = self._exact_out.get(ref.host)
        if exact_out is not None:
            return self._out(raw, ref, exact_out)
        for rule in self._scope.out_of_scope:
            if rule.matches(ref):
                return self._out(raw, ref, rule)

        exact_in = self._exact_in.get(ref.host)
        if exact_in is not None:
            return self._in(raw, ref, exact_in)
        for rule in self._scope.in_scope:
            if rule.matches(ref):
                return self._in(raw, ref, rule)

        return ScopeEvaluation(
            target=raw,
            host=ref.host,
            decision=ScopeDecision.UNKNOWN,
            reason="no scope rule matched; unknown targets are blocked by default",
        )

    @staticmethod
    def _out(raw: str, ref: TargetRef, rule: Any) -> ScopeEvaluation:
        return ScopeEvaluation(
            target=raw,
            host=ref.host,
            decision=ScopeDecision.OUT_OF_SCOPE,
            reason="matched an explicit out-of-scope rule",
            matched_rule=rule.describe(),
        )

    @staticmethod
    def _in(raw: str, ref: TargetRef, rule: Any) -> ScopeEvaluation:
        return ScopeEvaluation(
            target=raw,
            host=ref.host,
            decision=ScopeDecision.IN_SCOPE,
            reason="matched an in-scope rule",
            matched_rule=rule.describe(),
        )

    def is_allowed(self, target: str) -> bool:
        """Convenience wrapper -- True only for IN_SCOPE."""
        return self.evaluate(target).is_allowed


DomainRule = HostnameRule
"""Backwards-compatible alias: ``domain`` was the original rule name."""
