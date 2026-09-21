"""Target parsing and normalization.

Everything that decides *what host are we talking about* funnels through
:func:`parse_target`, so the scope engine, the policy engine and the audit log
can never disagree about how a target string was interpreted.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlsplit

from .errors import InvalidTargetError

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}


@dataclass(frozen=True, slots=True)
class TargetRef:
    """A normalized view of a target string (bare host, or full URL)."""

    raw: str
    host: str
    scheme: str | None = None
    port: int | None = None
    path: str = "/"
    query: str = ""
    ip: IPAddress | None = None

    @property
    def effective_port(self) -> int | None:
        if self.port is not None:
            return self.port
        if self.scheme is not None:
            return DEFAULT_PORTS.get(self.scheme)
        return None

    @property
    def is_ip_literal(self) -> bool:
        return self.ip is not None

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.raw


def normalize_host(host: str) -> str:
    """Lowercase, strip the root dot, and IDNA-encode a hostname."""
    cleaned = host.strip().strip(".").lower()
    if not cleaned:
        raise InvalidTargetError("empty hostname")
    if not cleaned.isascii():
        try:
            cleaned = cleaned.encode("idna").decode("ascii")
        except UnicodeError as exc:  # pragma: no cover - rare
            raise InvalidTargetError(f"cannot IDNA-encode host {host!r}: {exc}") from exc
    return cleaned


def as_ip(host: str) -> IPAddress | None:
    """Return the parsed IP address if ``host`` is an IP literal, else None."""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def parse_target(value: str) -> TargetRef:
    """Parse a bare host, ``host:port``, or a full URL into a :class:`TargetRef`.

    Raises:
        InvalidTargetError: if no hostname can be extracted.
    """
    raw = (value or "").strip()
    if not raw:
        raise InvalidTargetError("empty target")

    candidate = raw if "://" in raw else f"//{raw}"
    try:
        parts = urlsplit(candidate)
        hostname = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise InvalidTargetError(f"cannot parse target {raw!r}: {exc}") from exc

    if not hostname:
        raise InvalidTargetError(f"no hostname in target {raw!r}")

    scheme = parts.scheme.lower() or None
    host = normalize_host(hostname)
    path = parts.path or "/"
    if not path.startswith("/"):
        path = "/" + path

    return TargetRef(
        raw=raw,
        host=host,
        scheme=scheme,
        port=port,
        path=path,
        query=parts.query,
        ip=as_ip(host),
    )


def host_matches_domain(host: str, domain: str) -> bool:
    """Exact hostname match."""
    return host == domain


def host_matches_wildcard(host: str, suffix: str) -> bool:
    """Match ``*.suffix``.

    Sub-domains only: ``*.example.com`` matches ``a.example.com`` and
    ``a.b.example.com`` but **not** the apex ``example.com``. List the apex
    explicitly when a program includes it -- guessing here would silently widen
    scope, which is exactly the mistake this framework exists to prevent.
    """
    return host.endswith("." + suffix) and host != suffix


def is_private_ip(ip: IPAddress) -> bool:
    """True for anything that is not a globally routable public address."""
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )
