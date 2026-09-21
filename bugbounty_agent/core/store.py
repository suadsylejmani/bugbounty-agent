"""Persistence for engagement, hypotheses, findings and evidence.

All state is plain JSON under ``state/`` plus a per-finding evidence tree
under ``evidence/<finding-id>/``. Writes are atomic (temp file + rename) so an
interrupted session never leaves a half-written state file. Every mutating
call bumps ``last_activity``, which is what makes resume meaningful.

The store also owns the two decisions that must not be left to prose:

* the **scope status** stamped on a finding comes from the real scope engine,
  not from whatever the caller typed; and
* a finding may enter **VALIDATED** only when
  :meth:`Finding.validation_blockers` (with evidence checked on disk) is empty.
"""

from __future__ import annotations

import json
import os
import shutil
import uuid
from datetime import UTC, datetime
from pathlib import Path

from .config import AppConfig
from .engagement import (
    EngagementState,
    Hypothesis,
    HypothesisBook,
    SessionLog,
    WorkflowStage,
)
from .errors import BugBountyAgentError
from .findings import Finding, FindingBook, FindingState, finding_transition_allowed
from .program import ProgramRegistry
from .redaction import Redactor
from .scope import ScopeDecision, ScopeEngine

EVIDENCE_METADATA = "metadata.json"
EVIDENCE_REQUEST = "request.txt"
EVIDENCE_RESPONSE = "response.txt"
EVIDENCE_REPRODUCTION = "reproduction.md"
EVIDENCE_SCREENSHOTS = "screenshots"


class StateError(BugBountyAgentError):
    """Raised for invalid state operations (bad transitions, missing items)."""


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


class EngagementStore:
    """Read/write the workspace's persistent state."""

    def __init__(self, config: AppConfig, *, redactor: Redactor | None = None) -> None:
        self.config = config
        self.redactor = redactor or Redactor()

    # -- engagement --------------------------------------------------------

    def load_engagement(self) -> EngagementState | None:
        path = self.config.engagement_path
        if not path.is_file():
            return None
        return EngagementState.model_validate_json(path.read_text(encoding="utf-8"))

    def save_engagement(self, state: EngagementState) -> None:
        state.touch()
        _atomic_write(self.config.engagement_path, state.model_dump_json(indent=2))

    def require_engagement(self) -> EngagementState:
        state = self.load_engagement()
        if state is None:
            raise StateError(
                "no active engagement; start one with `bb engagement start <slug>`"
            )
        return state

    # -- sessions ----------------------------------------------------------

    def start_session(self, state: EngagementState) -> SessionLog:
        session = SessionLog(
            id=f"S-{datetime.now(UTC).strftime('%Y%m%d-%H%M%S')}",
            program=state.active_program,
            stage_at_start=state.stage,
        )
        session.record("session started")
        self.save_session(session)
        state.current_session = session.id
        self.save_engagement(state)
        return session

    def save_session(self, session: SessionLog) -> None:
        path = self.config.sessions_dir / f"{session.id}.json"
        _atomic_write(path, session.model_dump_json(indent=2))

    def load_session(self, session_id: str) -> SessionLog | None:
        path = self.config.sessions_dir / f"{session_id}.json"
        if not path.is_file():
            return None
        return SessionLog.model_validate_json(path.read_text(encoding="utf-8"))

    def latest_session(self) -> SessionLog | None:
        directory = self.config.sessions_dir
        if not directory.is_dir():
            return None
        files = sorted(directory.glob("S-*.json"))
        if not files:
            return None
        return SessionLog.model_validate_json(files[-1].read_text(encoding="utf-8"))

    # -- hypotheses --------------------------------------------------------

    def load_hypotheses(self) -> HypothesisBook:
        path = self.config.hypotheses_path
        if not path.is_file():
            return HypothesisBook()
        return HypothesisBook.model_validate_json(path.read_text(encoding="utf-8"))

    def save_hypotheses(self, book: HypothesisBook) -> None:
        _atomic_write(self.config.hypotheses_path, book.model_dump_json(indent=2))

    # -- findings ----------------------------------------------------------

    def load_findings(self) -> FindingBook:
        path = self.config.findings_path
        if not path.is_file():
            return FindingBook()
        return FindingBook.model_validate_json(path.read_text(encoding="utf-8"))

    def save_findings(self, book: FindingBook) -> None:
        _atomic_write(self.config.findings_path, book.model_dump_json(indent=2))

    # -- scope stamping ----------------------------------------------------

    def classify(self, program_slug: str, target: str) -> ScopeDecision:
        """Ask the real scope engine how a target classifies for a program."""
        registry = ProgramRegistry.load(self.config.programs_dir)
        program = registry.get(program_slug)
        return ScopeEngine(program.scope).evaluate(target).decision

    def scope_target(self, finding: Finding) -> str | None:
        """Best target string to classify: a full URL where one can be formed.

        ``endpoint`` is usually a bare path (``/api/v1/orders/8840``), which
        has no host to classify. Join it onto ``target`` so the scope engine
        sees a real host (and any path restriction can apply); fall back to
        whichever of the two carries a host.
        """
        target = finding.target
        endpoint = finding.endpoint
        if endpoint and "://" in endpoint:
            return endpoint
        if endpoint and endpoint.startswith("/") and target:
            host = target.split("://", 1)[-1].rstrip("/")
            scheme = target.split("://", 1)[0] if "://" in target else "https"
            return f"{scheme}://{host}{endpoint}"
        return target or endpoint

    def stamp_scope(self, finding: Finding) -> ScopeDecision:
        """Set ``finding.scope_status`` from the scope engine. Never trust input."""
        target = self.scope_target(finding)
        if not target:
            finding.scope_status = ScopeDecision.UNKNOWN
            return finding.scope_status
        finding.scope_status = self.classify(finding.program, target)
        return finding.scope_status

    # -- evidence ----------------------------------------------------------

    def evidence_dir(self, finding_id: str) -> Path:
        return self.config.finding_evidence_dir(finding_id)

    def ensure_evidence_dir(self, finding_id: str) -> Path:
        directory = self.evidence_dir(finding_id)
        (directory / EVIDENCE_SCREENSHOTS).mkdir(parents=True, exist_ok=True)
        return directory

    def evidence_present(self, finding_id: str) -> bool:
        """True if the finding's evidence dir holds any capture (not just dirs)."""
        directory = self.evidence_dir(finding_id)
        if not directory.is_dir():
            return False
        for path in directory.rglob("*"):
            if path.is_file() and path.name != EVIDENCE_METADATA:
                return True
        return False

    def write_evidence_text(
        self, finding_id: str, name: str, text: str, *, redact: bool = True
    ) -> str:
        """Write a text capture into the finding's evidence dir, redacted.

        Returns the store-relative reference (``<finding-id>/<name>``).
        """
        directory = self.ensure_evidence_dir(finding_id)
        payload = self.redactor.text(text) if redact else text
        (directory / name).write_text(payload, encoding="utf-8")
        return f"{finding_id}/{name}"

    def attach_evidence_file(
        self, finding_id: str, source: Path, *, subdir: str | None = None
    ) -> str:
        """Copy a binary artifact (e.g. a screenshot) into the evidence dir.

        Binary files are copied verbatim -- redaction runs on text only, so
        the operator is responsible for not capturing bystander data in an
        image. The reproduction note flags this.
        """
        directory = self.ensure_evidence_dir(finding_id)
        target_dir = directory / subdir if subdir else directory
        target_dir.mkdir(parents=True, exist_ok=True)
        destination = target_dir / source.name
        shutil.copy2(source, destination)
        rel = destination.relative_to(self.config.evidence_dir)
        return str(rel)

    def write_evidence_metadata(self, finding: Finding) -> str:
        directory = self.ensure_evidence_dir(finding.id)
        metadata = {
            "finding_id": finding.id,
            "program": finding.program,
            "target": finding.target,
            "endpoint": finding.endpoint,
            "scope_status": finding.scope_status.value,
            "state": finding.state.value,
            "severity": finding.severity.value,
            "created_at": finding.created_at.isoformat(),
            "updated_at": finding.updated_at.isoformat(),
            "evidence_refs": finding.evidence_refs,
        }
        _atomic_write(
            directory / EVIDENCE_METADATA, json.dumps(metadata, indent=2, sort_keys=True)
        )
        return f"{finding.id}/{EVIDENCE_METADATA}"

    def add_evidence_ref(self, finding: Finding, ref: str) -> None:
        if ref not in finding.evidence_refs:
            finding.evidence_refs.append(ref)

    # -- finding state transitions ----------------------------------------

    def set_finding_state(self, finding: Finding, target: FindingState) -> Finding:
        """Transition a finding, enforcing the validation gate into VALIDATED."""
        if not finding_transition_allowed(finding.state, target):
            raise StateError(
                f"illegal finding transition {finding.state.value} -> {target.value}"
            )
        if target is FindingState.VALIDATED:
            self.stamp_scope(finding)
            blockers = finding.validation_blockers(
                evidence_present=self.evidence_present(finding.id)
            )
            if blockers:
                raise StateError(
                    "cannot validate "
                    + finding.id
                    + ":\n"
                    + "\n".join(f"  - {reason}" for reason in blockers)
                )
            finding.validation.validated_at = datetime.now(UTC)
        finding.state = target
        finding.touch()
        return finding
