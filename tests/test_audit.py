"""Audit log: append-only, queryable, mirrored to JSONL."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from bugbounty_agent.core.audit import AuditDecision, AuditEvent, AuditLog


def test_records_round_trip(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.db", jsonl_path=tmp_path / "audit.jsonl")
    try:
        row_id = log.record(
            AuditEvent(
                event="http.response",
                actor="probe",
                program="testco",
                target="https://api.example.com/v1/x",
                host="api.example.com",
                decision=AuditDecision.ALLOWED,
                reason="request completed",
                status_code=200,
                details={"stage": "response"},
            )
        )
        assert row_id > 0

        rows = log.recent(10)
        assert len(rows) == 1
        assert rows[0]["decision"] == "allowed"
        assert rows[0]["details"] == {"stage": "response"}

        mirrored = json.loads((tmp_path / "audit.jsonl").read_text().strip())
        assert mirrored["id"] == row_id
        assert mirrored["event"] == "http.response"
    finally:
        log.close()


def test_log_is_append_only(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.db")
    try:
        log.log("http.blocked", "probe", program="testco", decision=AuditDecision.BLOCKED_UNKNOWN)
        connection = sqlite3.connect(tmp_path / "audit.db")
        try:
            with pytest.raises(sqlite3.DatabaseError, match="append-only"):
                connection.execute("UPDATE audit_events SET reason = 'tampered'")
            with pytest.raises(sqlite3.DatabaseError, match="append-only"):
                connection.execute("DELETE FROM audit_events")
        finally:
            connection.close()
        assert log.count() == 1
    finally:
        log.close()


def test_filtering_and_counting(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.db")
    try:
        log.log("http.response", "a", program="one", decision=AuditDecision.ALLOWED)
        log.log("http.blocked", "a", program="one", decision=AuditDecision.BLOCKED_UNKNOWN)
        log.log("http.blocked", "b", program="two", decision=AuditDecision.BLOCKED_POLICY)

        assert log.count() == 3
        assert len(log.recent(10, program="one")) == 2
        assert len(log.recent(10, decision=AuditDecision.BLOCKED_UNKNOWN)) == 1
        assert log.count_by_decision(program="one") == {"allowed": 1, "blocked_unknown": 1}
        assert log.recent(1)[0]["actor"] == "b"   # newest first
    finally:
        log.close()
