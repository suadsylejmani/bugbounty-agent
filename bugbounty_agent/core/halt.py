"""Stop-testing switch.

Some findings mean you stop and report rather than keep poking: you reached
sensitive data, you are holding someone else's account, or you have arbitrary
command execution. This module makes that a mechanical control rather than a
note in a policy document.

Once tripped, the halt is **sticky**: it is written to ``state/halts/`` and
reloaded on the next run, so restarting the process does not quietly resume
testing. Clearing it is an explicit, audited act.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from .errors import RequestBlockedError


class HaltCondition(StrEnum):
    """Why testing stopped."""

    SENSITIVE_DATA = "sensitive_data"
    COMPROMISED_ACCOUNT = "compromised_account"
    COMMAND_EXECUTION = "command_execution"
    OPERATOR = "operator"

    @property
    def label(self) -> str:
        return self.value.replace("_", " ")


class SessionHaltedError(RequestBlockedError):
    """Raised for every request attempted after a halt was tripped."""

    decision = "blocked_halted"


class HaltRecord(BaseModel):
    """The persisted halt state for one program."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    program: str
    condition: HaltCondition
    detail: str
    actor: str
    target: str | None = None
    tripped_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class SessionHalt:
    """Per-program kill switch, persisted under ``state/halts/<program>.json``."""

    def __init__(self, program: str, directory: Path | None = None) -> None:
        self.program = program
        self.directory = Path(directory) if directory is not None else None
        self._record: HaltRecord | None = None
        if self.directory is not None:
            self.directory.mkdir(parents=True, exist_ok=True)
            self._record = self._read()

    @property
    def path(self) -> Path | None:
        if self.directory is None:
            return None
        return self.directory / f"{self.program}.json"

    def _read(self) -> HaltRecord | None:
        path = self.path
        if path is None or not path.is_file():
            return None
        try:
            return HaltRecord.model_validate_json(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            # A halt file we cannot parse is still a halt: fail closed.
            return HaltRecord(
                program=self.program,
                condition=HaltCondition.OPERATOR,
                detail=f"unreadable halt file at {path}; refusing to resume",
                actor="system",
            )

    @property
    def tripped(self) -> bool:
        return self._record is not None

    @property
    def record(self) -> HaltRecord | None:
        return self._record

    def trip(
        self,
        condition: HaltCondition,
        *,
        detail: str,
        actor: str,
        target: str | None = None,
    ) -> HaltRecord:
        """Stop testing. The first trip wins; later ones do not overwrite it."""
        if self._record is not None:
            return self._record
        record = HaltRecord(
            program=self.program,
            condition=condition,
            detail=detail,
            actor=actor,
            target=target,
        )
        self._record = record
        path = self.path
        if path is not None:
            path.write_text(
                json.dumps(record.model_dump(mode="json"), indent=2, sort_keys=True),
                encoding="utf-8",
            )
        return record

    def check(self, target: str) -> None:
        """Raise if testing has been halted."""
        record = self._record
        if record is None:
            return
        raise SessionHaltedError(
            f"testing halted for {self.program} "
            f"({record.condition.label}): {record.detail}",
            target=target,
            reason=f"halted:{record.condition.value}",
            details={
                "condition": record.condition.value,
                "tripped_at": record.tripped_at.isoformat(),
                "tripped_by": record.actor,
            },
        )

    def clear(self) -> HaltRecord | None:
        """Lift the halt. Deliberately explicit -- the caller audits it."""
        previous = self._record
        self._record = None
        path = self.path
        if path is not None and path.is_file():
            path.unlink()
        return previous
