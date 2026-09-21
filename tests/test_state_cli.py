"""CLI-level tests for the engagement/finding/report commands.

The exit codes here are the ones Claude Code (or a script) branches on.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from bugbounty_agent.cli import app

runner = CliRunner()

PROGRAM = """
name: Acme
scope:
  defaults: {schemes: [https], ports: [443]}
  in_scope: [api.acme.test]
  out_of_scope: [legacy.acme.test]
"""


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    (tmp_path / "programs").mkdir()
    (tmp_path / "programs" / "acme.yaml").write_text(PROGRAM, encoding="utf-8")
    (tmp_path / "bugbounty.yaml").write_text(
        "enforce_network_guard: false\ndefault_program: acme\n", encoding="utf-8"
    )
    return tmp_path


def run(workspace: Path, *args: str):
    return runner.invoke(
        app, ["--config", str(workspace / "bugbounty.yaml"), *args], env={"COLUMNS": "200"}
    )


def test_engagement_start_and_resume(workspace: Path) -> None:
    assert run(workspace, "engagement", "start", "acme", "-t", "api.acme.test").exit_code == 0
    assert (workspace / "state" / "engagement.json").is_file()
    resume = run(workspace, "engagement", "resume")
    assert resume.exit_code == 0
    assert "acme" in resume.stdout


def test_resume_without_engagement_exits_one(workspace: Path) -> None:
    assert run(workspace, "engagement", "resume").exit_code == 1


def test_full_flow_candidate_to_report(workspace: Path) -> None:
    run(workspace, "engagement", "start", "acme")
    assert run(workspace, "hypothesis", "create", "IDOR on orders", "--endpoint",
               "/v1/orders/{id}", "--target", "api.acme.test").exit_code == 0
    assert run(workspace, "finding", "create", "IDOR in orders", "--target",
               "api.acme.test", "--endpoint", "/v1/orders/8840",
               "--severity", "high").exit_code == 0

    # Not validatable yet.
    run(workspace, "finding", "state", "FINDING-001", "VALIDATING")
    blocked = run(workspace, "finding", "state", "FINDING-001", "VALIDATED")
    assert blocked.exit_code == 1

    # A report cannot be drafted from a non-validated finding.
    assert run(workspace, "report", "draft", "FINDING-001").exit_code == 1

    # Attach evidence and fill the gate.
    req = workspace / "req.txt"
    req.write_text("GET /v1/orders/8840 HTTP/1.1\nAuthorization: Bearer secret\n", encoding="utf-8")
    assert run(workspace, "evidence", "attach", "FINDING-001",
               "--request", str(req)).exit_code == 0
    # secret must be redacted in the stored copy
    stored = (workspace / "evidence" / "FINDING-001" / "request.txt").read_text()
    assert "secret" not in stored

    run(workspace, "finding", "update", "FINDING-001",
        "--demonstrated-impact", "read another user's order",
        "--alternatives", "ruled out caching and public objects",
        "--boundary-demonstrated", "--exclusions-checked", "--reproduced", "--reproduced")
    # one more independent reproduction (a repeated flag counts once)
    run(workspace, "finding", "update", "FINDING-001", "--reproduced")

    validated = run(workspace, "finding", "state", "FINDING-001", "VALIDATED")
    assert validated.exit_code == 0

    draft = run(workspace, "report", "draft", "FINDING-001")
    assert draft.exit_code == 0
    assert (workspace / "reports" / "drafts" / "FINDING-001.md").is_file()

    shown = run(workspace, "finding", "show", "FINDING-001")
    assert "READY_FOR_MANUAL_REVIEW" in shown.stdout


def test_out_of_scope_finding_cannot_validate(workspace: Path) -> None:
    run(workspace, "engagement", "start", "acme")
    run(workspace, "finding", "create", "thing", "--target", "legacy.acme.test")
    listing = run(workspace, "finding", "list")
    assert "OUT_OF_SCOPE" in listing.stdout
    run(workspace, "finding", "state", "FINDING-001", "VALIDATING")
    assert run(workspace, "finding", "state", "FINDING-001", "VALIDATED").exit_code == 1
