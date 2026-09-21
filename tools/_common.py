"""Shared helpers for the tools/ scripts.

Every tool loads configuration the same way and, crucially, reaches the
network only through :class:`~bugbounty_agent.runtime.Session`, so scope,
program rules, the approval gate, the rate limiter, evidence capture and the
audit log all apply. A tool that wanted to skip them would have to import a
networking library directly.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from bugbounty_agent.core.config import AppConfig
from bugbounty_agent.core.errors import BugBountyAgentError
from bugbounty_agent.core.program import Program, ProgramRegistry


def add_config_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--config", type=Path, default=None, help="Path to bugbounty.yaml."
    )


def load_config(args: argparse.Namespace) -> AppConfig:
    try:
        config = AppConfig.load(getattr(args, "config", None))
        config.ensure_directories()
        return config
    except BugBountyAgentError as exc:
        fail(f"config error: {exc}")


def load_program(config: AppConfig, slug: str) -> Program:
    try:
        return ProgramRegistry.load(config.programs_dir).get(slug)
    except BugBountyAgentError as exc:
        fail(str(exc))


def emit(payload: dict[str, Any]) -> None:
    """Print a JSON result — easy for Claude Code to read back."""
    print(json.dumps(payload, indent=2, default=str))


def fail(message: str, *, code: int = 2) -> Any:
    print(json.dumps({"ok": False, "error": message}, indent=2), file=sys.stderr)
    raise SystemExit(code)
