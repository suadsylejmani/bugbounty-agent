"""The tools/ scripts must not offer a way around the pipeline."""

from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
TOOLS = REPO / "tools"

# Networking libraries a tool must not import — that would be a way to reach a
# target outside the controlled client. Playwright is allowed only in
# browser.py, which gates every navigation before it opens anything.
FORBIDDEN = {"httpx", "requests", "aiohttp", "urllib.request", "http.client", "socket", "pycurl"}
PLAYWRIGHT_OK = {"browser.py"}


def tool_files() -> list[Path]:
    return sorted(p for p in TOOLS.glob("*.py") if p.name != "_common.py")


def imported(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names.add(node.module)
    return names


def test_there_are_tool_scripts() -> None:
    assert tool_files(), "expected scripts under tools/"


@pytest.mark.parametrize("path", tool_files(), ids=lambda p: p.name)
def test_tools_import_no_networking_library(path: Path) -> None:
    offending = imported(path) & FORBIDDEN
    assert not offending, (
        f"{path.name} imports {sorted(offending)}; tools must reach the network only "
        "through ControlledHTTPClient (via runtime.Session)"
    )


@pytest.mark.parametrize("path", tool_files(), ids=lambda p: p.name)
def test_only_browser_may_use_playwright(path: Path) -> None:
    uses = any(name.startswith("playwright") for name in imported(path))
    if uses:
        assert path.name in PLAYWRIGHT_OK, f"{path.name} must not drive a browser"


def _run(script: str, *args: str, cwd: Path):
    return subprocess.run(
        [sys.executable, str(TOOLS / script), *args],
        capture_output=True, text=True, cwd=cwd,
    )


def test_scope_check_tool_exit_codes(tmp_path: Path) -> None:
    (tmp_path / "programs").mkdir()
    (tmp_path / "programs" / "acme.yaml").write_text(
        "name: Acme\nscope:\n  in_scope: [api.acme.test]\n  out_of_scope: [legacy.acme.test]\n",
        encoding="utf-8",
    )
    (tmp_path / "bugbounty.yaml").write_text("enforce_network_guard: false\n", encoding="utf-8")
    cfg = str(tmp_path / "bugbounty.yaml")

    ok = _run("scope_check.py", "--config", cfg, "acme", "api.acme.test", cwd=REPO)
    assert ok.returncode == 0 and '"IN_SCOPE"' in ok.stdout

    bad = _run("scope_check.py", "--config", cfg, "acme", "api.acme.test", "legacy.acme.test", cwd=REPO)
    assert bad.returncode == 1  # one OUT_OF_SCOPE -> non-zero


def test_curl_wrapper_refuses_out_of_scope(tmp_path: Path) -> None:
    (tmp_path / "programs").mkdir()
    (tmp_path / "programs" / "acme.yaml").write_text(
        "name: Acme\nscope:\n  in_scope: [api.acme.test]\n"
        "policy:\n  allowed_schemes: [https]\n  allowed_ports: [443]\n",
        encoding="utf-8",
    )
    (tmp_path / "bugbounty.yaml").write_text("enforce_network_guard: false\n", encoding="utf-8")
    cfg = str(tmp_path / "bugbounty.yaml")

    refused = _run("curl_wrapper.py", "--config", cfg, "acme", "https://evil.test/", cwd=REPO)
    assert refused.returncode != 0
    assert "refusing to emit curl" in refused.stderr

    ok = _run("curl_wrapper.py", "--config", cfg, "acme", "https://api.acme.test/health", cwd=REPO)
    assert ok.returncode == 0 and "curl" in ok.stdout


def test_js_extract_is_offline_and_finds_endpoints(tmp_path: Path) -> None:
    js = tmp_path / "app.js"
    js.write_text(
        'const u="https://api.acme.test/v1/orders?id=1";fetch("/api/users/5?token=x");',
        encoding="utf-8",
    )
    result = _run("js_extract.py", str(js), cwd=REPO)
    assert result.returncode == 0
    assert "api.acme.test" in result.stdout
    assert "/api/users/5" in result.stdout
