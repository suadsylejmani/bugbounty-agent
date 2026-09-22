"""The agent instruction files stay consistent and agent-neutral.

The repo is operated by more than one agent (Claude Code, Codex). AGENTS.md is
the single canonical contract; CLAUDE.md points to it. These tests fail if
that setup drifts.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
AGENTS = REPO / "AGENTS.md"
CLAUDE = REPO / "CLAUDE.md"
ROLE_DIR = REPO / "agents"


def test_agents_md_is_the_canonical_contract() -> None:
    assert AGENTS.is_file(), "AGENTS.md must exist for Codex and other agents"
    text = AGENTS.read_text()
    # It carries the real contract, not a pointer.
    for marker in ("## Absolute rules", "## Workflow", "## Commands", "approval gate"):
        assert marker in text, f"AGENTS.md missing {marker!r}"


def test_claude_md_points_to_agents_md() -> None:
    assert CLAUDE.is_file()
    text = CLAUDE.read_text()
    assert "AGENTS.md" in text, "CLAUDE.md must direct the agent to AGENTS.md"
    # It is a pointer, not a second full copy of the contract.
    assert len(text.splitlines()) < 60, "CLAUDE.md should be a short pointer, not a fork"


def test_role_files_reference_the_canonical_contract() -> None:
    for role in sorted(ROLE_DIR.glob("*.md")):
        text = role.read_text()
        assert "AGENTS.md" in text, f"{role.name} should point at AGENTS.md"
        assert "CLAUDE.md" not in text, (
            f"{role.name} still references CLAUDE.md; use AGENTS.md so both agents share it"
        )


def test_contract_is_agent_neutral() -> None:
    """AGENTS.md must not bind the contract to one specific agent."""
    text = AGENTS.read_text().lower()
    # It may *name* agents in the 'which file loads this' note, but the rules
    # must not say "you (claude code) are the runtime" — that was the old framing.
    assert "you (claude code) are the agent runtime" not in text


def test_no_program_specifics_in_the_contract() -> None:
    """The contract is generic; program detail lives in programs/<slug>/."""
    pattern = re.compile(r"\bw?nba\b|gleague|hackerone\.com/nba", re.IGNORECASE)
    for doc in (AGENTS, CLAUDE):
        offenders = [line for line in doc.read_text().splitlines() if pattern.search(line)]
        assert offenders == [], f"{doc.name} leaks program specifics: {offenders}"


@pytest.mark.parametrize(
    "command",
    [
        "bb programs list", "bb program show", "bb scope check", "bb scope list",
        "bb scope show", "bb rules show", "bb fetch", "bb halt show",
        "bb approve grant", "bb engagement resume", "bb engagement start",
        "bb hypothesis create", "bb hypotheses list", "bb finding create",
        "bb findings validate", "bb evidence attach", "bb report",
    ],
)
def test_commands_named_in_the_contract_exist(command: str) -> None:
    """Every bb command AGENTS.md tells the agent to run must be real."""
    from typer.testing import CliRunner

    from bugbounty_agent.cli import app

    assert command in AGENTS.read_text(), f"{command} not documented in AGENTS.md"
    parts = command.split()[1:]  # drop 'bb'
    result = CliRunner().invoke(app, [*parts, "--help"])
    assert result.exit_code == 0, f"{command} is documented but not a real command"
