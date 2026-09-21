"""Evidence store.

Allowed requests and their responses are written to ``evidence/`` as JSON so a
report can be reconstructed later without re-sending traffic. The audit log
keeps only the relative reference.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class EvidenceRecord(BaseModel):
    """What gets persisted for one request/response pair."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str
    program: str
    actor: str
    method: str
    url: str
    request_headers: dict[str, str] = Field(default_factory=dict)
    status_code: int | None = None
    response_headers: dict[str, str] = Field(default_factory=dict)
    body_path: str | None = None
    body_bytes: int = 0
    body_truncated: bool = False
    duration_ms: float | None = None
    recorded_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    extra: dict[str, Any] = Field(default_factory=dict)


class EvidenceStore:
    """Writes evidence under ``<root>/<program>/<YYYYMMDD>/<request_id>.*``."""

    def __init__(self, root: Path, *, max_body_bytes: int = 1_048_576) -> None:
        self.root = Path(root)
        self.max_body_bytes = max_body_bytes

    def _directory(self, program: str) -> Path:
        day = datetime.now(UTC).strftime("%Y%m%d")
        path = self.root / program / day
        path.mkdir(parents=True, exist_ok=True)
        return path

    def save(self, record: EvidenceRecord, body: bytes | None = None) -> str:
        """Persist one record. Returns the store-relative reference."""
        directory = self._directory(record.program)
        body_ref: str | None = None
        truncated = False
        size = 0

        if body:
            size = len(body)
            payload = body
            if size > self.max_body_bytes:
                payload = body[: self.max_body_bytes]
                truncated = True
            body_file = directory / f"{record.request_id}.body"
            body_file.write_bytes(payload)
            body_ref = str(body_file.relative_to(self.root))

        finalized = record.model_copy(
            update={
                "body_path": body_ref,
                "body_bytes": size,
                "body_truncated": truncated,
            }
        )
        meta_file = directory / f"{record.request_id}.json"
        meta_file.write_text(
            json.dumps(finalized.model_dump(mode="json"), indent=2, sort_keys=True),
            encoding="utf-8",
        )
        return str(meta_file.relative_to(self.root))

    def load(self, reference: str) -> dict[str, Any]:
        """Read back a stored evidence record by its reference."""
        return json.loads((self.root / reference).read_text(encoding="utf-8"))
