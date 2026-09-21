"""Append-only audit log backed by SQLite.

Every decision the harness makes -- allowed, blocked, rate-limited, failed --
lands here before anything else happens. The table carries triggers that abort
UPDATE and DELETE, so the log cannot be quietly rewritten from inside the
application. An optional JSONL mirror makes tailing and shipping easy.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_events (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts            TEXT    NOT NULL,
    event         TEXT    NOT NULL,
    actor         TEXT    NOT NULL,
    program       TEXT,
    action        TEXT,
    target        TEXT,
    host          TEXT,
    decision      TEXT,
    reason        TEXT,
    status_code   INTEGER,
    duration_ms   REAL,
    waited_ms     REAL,
    request_id    TEXT,
    evidence_ref  TEXT,
    details       TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_audit_ts       ON audit_events (ts);
CREATE INDEX IF NOT EXISTS idx_audit_program  ON audit_events (program);
CREATE INDEX IF NOT EXISTS idx_audit_decision ON audit_events (decision);
CREATE INDEX IF NOT EXISTS idx_audit_request  ON audit_events (request_id);

CREATE TRIGGER IF NOT EXISTS audit_events_no_update
BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;

CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;
"""


class AuditDecision(StrEnum):
    """Normalized decision vocabulary used across the audit trail."""

    ALLOWED = "allowed"
    BLOCKED_OUT_OF_SCOPE = "blocked_out_of_scope"
    BLOCKED_UNKNOWN = "blocked_unknown"
    BLOCKED_POLICY = "blocked_policy"
    BLOCKED_RATE_LIMIT = "blocked_rate_limit"
    BLOCKED_HALTED = "blocked_halted"
    BLOCKED_APPROVAL = "blocked_approval"
    ERROR = "error"
    INFO = "info"


def _utcnow() -> datetime:
    return datetime.now(UTC)


class AuditEvent(BaseModel):
    """One immutable audit record."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event: str
    actor: str
    program: str | None = None
    action: str | None = None
    target: str | None = None
    host: str | None = None
    decision: AuditDecision | None = None
    reason: str | None = None
    status_code: int | None = None
    duration_ms: float | None = None
    waited_ms: float | None = None
    request_id: str | None = None
    evidence_ref: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)
    ts: datetime = Field(default_factory=_utcnow)

    def as_row(self) -> dict[str, Any]:
        row = self.model_dump(mode="json")
        row["details"] = json.dumps(self.details, default=str, sort_keys=True)
        return row


class AuditLog:
    """Thread-safe writer over the ``audit_events`` table."""

    def __init__(self, database_path: Path, *, jsonl_path: Path | None = None) -> None:
        self.database_path = Path(database_path)
        self.jsonl_path = Path(jsonl_path) if jsonl_path else None
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        if self.jsonl_path is not None:
            self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)

        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.database_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        with self._conn:
            self._conn.executescript(_SCHEMA)

    def record(self, event: AuditEvent) -> int:
        """Append one event. Returns its row id."""
        row = event.as_row()
        columns = (
            "ts", "event", "actor", "program", "action", "target", "host",
            "decision", "reason", "status_code", "duration_ms", "waited_ms",
            "request_id", "evidence_ref", "details",
        )
        placeholders = ", ".join(f":{name}" for name in columns)
        sql = f"INSERT INTO audit_events ({', '.join(columns)}) VALUES ({placeholders})"
        with self._lock:
            with self._conn:
                cursor = self._conn.execute(sql, {key: row.get(key) for key in columns})
            row_id = int(cursor.lastrowid or 0)
            if self.jsonl_path is not None:
                payload = event.model_dump(mode="json") | {"id": row_id}
                with self.jsonl_path.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(payload, sort_keys=True) + "\n")
        return row_id

    def log(self, event: str, actor: str, **fields: Any) -> int:
        """Shorthand for ``record(AuditEvent(...))``."""
        return self.record(AuditEvent(event=event, actor=actor, **fields))

    def recent(
        self,
        limit: int = 50,
        *,
        program: str | None = None,
        decision: AuditDecision | str | None = None,
    ) -> list[dict[str, Any]]:
        """Most recent events first."""
        clauses: list[str] = []
        params: list[Any] = []
        if program:
            clauses.append("program = ?")
            params.append(program)
        if decision:
            clauses.append("decision = ?")
            params.append(str(decision))
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM audit_events {where} ORDER BY id DESC LIMIT ?", params
            ).fetchall()
        return [self._to_dict(row) for row in rows]

    def count_by_decision(self, *, program: str | None = None) -> dict[str, int]:
        sql = "SELECT decision, COUNT(*) AS n FROM audit_events"
        params: list[Any] = []
        if program:
            sql += " WHERE program = ?"
            params.append(program)
        sql += " GROUP BY decision"
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return {(row["decision"] or "none"): int(row["n"]) for row in rows}

    def count(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS n FROM audit_events").fetchone()
        return int(row["n"])

    @staticmethod
    def _to_dict(row: sqlite3.Row) -> dict[str, Any]:
        record = dict(row)
        try:
            record["details"] = json.loads(record.get("details") or "{}")
        except json.JSONDecodeError:  # pragma: no cover - defensive
            record["details"] = {}
        return record

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> AuditLog:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


@contextmanager
def open_audit_log(database_path: Path, *, jsonl_path: Path | None = None) -> Iterator[AuditLog]:
    log = AuditLog(database_path, jsonl_path=jsonl_path)
    try:
        yield log
    finally:
        log.close()
