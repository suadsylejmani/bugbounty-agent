"""The bundled demo must run green, entirely locally."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def test_demo_engagement_runs_end_to_end() -> None:
    result = subprocess.run(
        [sys.executable, str(REPO / "examples" / "demo_engagement.py")],
        capture_output=True, text=True, cwd=REPO, timeout=120,
    )
    assert result.returncode == 0, result.stderr
    out = result.stdout
    for marker in (
        "[1] Start engagement",
        "[3] Check scope",
        "[5] Perform controlled local request",
        "FINDING-001  VALIDATED",
        "READY_FOR_MANUAL_REVIEW",
    ):
        assert marker in out, f"missing demo step: {marker}\n{out}"
    assert "Nothing was submitted" in out
