"""Structural guarantee: agents cannot reach the network directly.

Two layers back this up:

* this module, which reads the source tree and fails if anything under
  ``agents/`` or ``workflows/`` imports a networking library at all; and
* the runtime socket guard, covered in ``test_netguard.py``.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

import bugbounty_agent

PACKAGE_ROOT = Path(bugbounty_agent.__file__).resolve().parent

NETWORK_MODULES = frozenset(
    {
        "httpx",
        "socket",
        "requests",
        "aiohttp",
        "urllib",
        "urllib.request",
        "http.client",
        "ssl",
        "asyncio.streams",
    }
)

# The only modules permitted to import a networking library, and why.
NETWORK_IMPORT_ALLOWLIST: dict[str, frozenset[str]] = {
    "tools/http_client.py": frozenset({"httpx"}),   # the single egress point
    "runtime.py": frozenset({"httpx"}),             # transport type for injection
    "core/netguard.py": frozenset({"socket"}),      # patches the socket layer
    "core/policy.py": frozenset({"socket"}),        # getaddrinfo, resolution only
}


def imported_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            found.add(node.module)
    return found


def package_sources() -> list[Path]:
    return sorted(PACKAGE_ROOT.rglob("*.py"))


AGENT_SOURCES = sorted(
    path
    for path in package_sources()
    if path.relative_to(PACKAGE_ROOT).parts[0] in {"agents", "workflows"}
)


def test_there_are_agent_sources_to_check() -> None:
    assert AGENT_SOURCES, "expected modules under agents/ and workflows/"


@pytest.mark.parametrize("path", AGENT_SOURCES, ids=lambda p: p.name)
def test_agents_and_workflows_import_no_networking_library(path: Path) -> None:
    offending = imported_modules(path) & NETWORK_MODULES
    assert not offending, (
        f"{path.relative_to(PACKAGE_ROOT)} imports {sorted(offending)}; "
        "agents must use ControlledHTTPClient via AgentContext.http"
    )


def test_network_imports_are_confined_to_the_allowlisted_modules() -> None:
    """Make any new networking import in the package an explicit decision."""
    actual: dict[str, set[str]] = {}
    for path in package_sources():
        offending = imported_modules(path) & NETWORK_MODULES
        if offending:
            actual[path.relative_to(PACKAGE_ROOT).as_posix()] = offending

    expected = {key: set(value) for key, value in NETWORK_IMPORT_ALLOWLIST.items()}
    assert actual == expected
