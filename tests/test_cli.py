"""CLI smoke tests: the exit codes a script would branch on."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from bugbounty_agent.cli import app

runner = CliRunner()

PROGRAM = """
name: Test Co
scope:
  in_scope:
    - type: wildcard
      value: "*.example.com"
  out_of_scope:
    - type: domain
      value: status.example.com
"""


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    (tmp_path / "programs").mkdir()
    (tmp_path / "programs" / "testco.yaml").write_text(PROGRAM, encoding="utf-8")
    (tmp_path / "bugbounty.yaml").write_text(
        "enforce_network_guard: false\n", encoding="utf-8"
    )
    return tmp_path


def run(workspace: Path, *args: str):
    return runner.invoke(app, ["--config", str(workspace / "bugbounty.yaml"), *args])


def test_version() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert "bugbounty-agent" in result.stdout


def test_init_creates_the_workspace(workspace: Path) -> None:
    result = run(workspace, "init")
    assert result.exit_code == 0
    assert (workspace / "state" / "bugbounty.db").is_file()
    assert (workspace / "evidence").is_dir()
    assert (workspace / "reports").is_dir()


def test_programs_list_and_show(workspace: Path) -> None:
    assert run(workspace, "programs", "list").exit_code == 0
    result = run(workspace, "programs", "show", "testco")
    assert result.exit_code == 0
    assert "testco" in result.stdout


def test_scope_check_exit_codes(workspace: Path) -> None:
    def check(*targets: str) -> int:
        return run(workspace, "scope", "check", "-p", "testco", *targets).exit_code

    assert check("https://a.example.com/") == 0
    # Out of scope and unknown both fail the check.
    assert check("https://status.example.com/") == 1
    assert check("https://unlisted.test/") == 1
    # Mixed batch fails if any single target is not IN_SCOPE.
    assert check("https://a.example.com/", "https://unlisted.test/") == 1


def test_scope_check_without_a_program_uses_every_program(workspace: Path) -> None:
    """`bb scope check <target>` needs no slug: it asks every program."""
    assert run(workspace, "scope", "check", "https://a.example.com/").exit_code == 0
    assert run(workspace, "scope", "check", "https://status.example.com/").exit_code == 1
    assert run(workspace, "scope", "check", "https://unlisted.test/").exit_code == 1


def test_scope_check_honours_default_program(workspace: Path) -> None:
    (workspace / "bugbounty.yaml").write_text(
        "enforce_network_guard: false\ndefault_program: testco\n", encoding="utf-8"
    )
    result = run(workspace, "scope", "check", "https://a.example.com/")
    assert result.exit_code == 0
    assert "testco" in result.stdout


def test_program_show_singular_and_plural_both_work(workspace: Path) -> None:
    assert run(workspace, "program", "show", "testco").exit_code == 0
    assert run(workspace, "programs", "show", "testco").exit_code == 0


def test_unknown_program_exits_with_a_config_error(workspace: Path) -> None:
    assert run(workspace, "programs", "show", "nope").exit_code == 2


def test_fetch_of_a_blocked_target_exits_nonzero(workspace: Path) -> None:
    """No network needed: the request is refused before the transport."""
    result = run(workspace, "fetch", "testco", "https://unlisted.test/")
    assert result.exit_code == 1
