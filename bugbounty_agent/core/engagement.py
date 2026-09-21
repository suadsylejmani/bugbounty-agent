"""Engagement and hypothesis state.

The engagement is what lets Claude Code stop and resume: one JSON file
records the active program, the current target and workflow stage, what is
done, what is pending, the open hypotheses, when work last happened, and the
running session notes. Per-session logs live beside it.

Hypotheses move through a fixed lifecycle. The transitions are validated so a
hypothesis cannot skip from an idea to validated without passing through the
states that mean something.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator

STATE_VERSION = 1


def _utcnow() -> datetime:
    return datetime.now(UTC)


class WorkflowStage(StrEnum):
    """The stages from CLAUDE.md, in order."""

    PROGRAM = "PROGRAM"
    SCOPE = "SCOPE"
    RESEARCH = "RESEARCH"
    RECON = "RECON"
    HYPOTHESES = "HYPOTHESES"
    TESTING = "TESTING"
    CANDIDATE = "CANDIDATE"
    VALIDATION = "VALIDATION"
    REPORT_DRAFT = "REPORT_DRAFT"
    HUMAN_REVIEW = "HUMAN_REVIEW"

    @property
    def order(self) -> int:
        return _STAGE_ORDER[self]


_STAGE_ORDER: dict[WorkflowStage, int] = {stage: i for i, stage in enumerate(WorkflowStage)}


class HypothesisState(StrEnum):
    """Lifecycle of a hypothesis."""

    IDEA = "IDEA"
    INVESTIGATING = "INVESTIGATING"
    CANDIDATE = "CANDIDATE"
    VALIDATING = "VALIDATING"
    VALIDATED = "VALIDATED"
    REJECTED = "REJECTED"
    READY_FOR_REPORT = "READY_FOR_REPORT"

    @property
    def is_terminal(self) -> bool:
        return self in (HypothesisState.REJECTED, HypothesisState.READY_FOR_REPORT)


# Allowed transitions. Anything not listed is refused, so state moves forward
# through the lifecycle (or to REJECTED) rather than jumping around.
HYPOTHESIS_TRANSITIONS: dict[HypothesisState, frozenset[HypothesisState]] = {
    HypothesisState.IDEA: frozenset(
        {HypothesisState.INVESTIGATING, HypothesisState.REJECTED}
    ),
    HypothesisState.INVESTIGATING: frozenset(
        {HypothesisState.CANDIDATE, HypothesisState.REJECTED, HypothesisState.IDEA}
    ),
    HypothesisState.CANDIDATE: frozenset(
        {HypothesisState.VALIDATING, HypothesisState.REJECTED}
    ),
    HypothesisState.VALIDATING: frozenset(
        {
            HypothesisState.VALIDATED,
            HypothesisState.REJECTED,
            HypothesisState.INVESTIGATING,
        }
    ),
    HypothesisState.VALIDATED: frozenset(
        {HypothesisState.READY_FOR_REPORT, HypothesisState.REJECTED}
    ),
    HypothesisState.REJECTED: frozenset(),
    HypothesisState.READY_FOR_REPORT: frozenset(),
}


def hypothesis_transition_allowed(
    current: HypothesisState, target: HypothesisState
) -> bool:
    if current is target:
        return True
    return target in HYPOTHESIS_TRANSITIONS[current]


class Hypothesis(BaseModel):
    """A falsifiable claim under investigation."""

    model_config = ConfigDict(extra="forbid")

    id: str
    program: str
    state: HypothesisState = HypothesisState.IDEA
    statement: str
    target: str | None = None
    endpoint: str | None = None
    rationale: str | None = None
    test_plan: str | None = None
    refuted_if: str | None = None
    finding_id: str | None = None
    notes: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=_utcnow)
    updated_at: datetime = Field(default_factory=_utcnow)

    @field_validator("statement")
    @classmethod
    def _non_empty(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("a hypothesis needs a statement")
        return value.strip()

    def touch(self) -> None:
        self.updated_at = _utcnow()


class SessionLog(BaseModel):
    """One working session, for the resume briefing."""

    model_config = ConfigDict(extra="forbid")

    id: str
    program: str | None = None
    started_at: datetime = Field(default_factory=_utcnow)
    last_activity: datetime = Field(default_factory=_utcnow)
    stage_at_start: WorkflowStage | None = None
    notes: list[str] = Field(default_factory=list)
    events: list[str] = Field(default_factory=list)

    def record(self, message: str) -> None:
        self.events.append(f"{_utcnow().isoformat(timespec='seconds')}  {message}")
        self.last_activity = _utcnow()


class EngagementState(BaseModel):
    """The single active-engagement record."""

    model_config = ConfigDict(extra="forbid")

    version: int = STATE_VERSION
    active_program: str | None = None
    current_target: str | None = None
    stage: WorkflowStage = WorkflowStage.PROGRAM
    completed_work: list[str] = Field(default_factory=list)
    current_hypotheses: list[str] = Field(default_factory=list)
    pending_tasks: list[str] = Field(default_factory=list)
    session_notes: list[str] = Field(default_factory=list)
    current_session: str | None = None
    last_activity: datetime = Field(default_factory=_utcnow)
    created_at: datetime = Field(default_factory=_utcnow)

    def touch(self) -> None:
        self.last_activity = _utcnow()

    def advance_to(self, stage: WorkflowStage) -> None:
        """Move the workflow stage, logging the prior one as completed work."""
        if stage is not self.stage:
            self.completed_work.append(
                f"{_utcnow().isoformat(timespec='seconds')}  left {self.stage.value}"
            )
        self.stage = stage
        self.touch()


class HypothesisBook(BaseModel):
    """The full set of hypotheses on disk."""

    model_config = ConfigDict(extra="forbid")

    version: int = STATE_VERSION
    hypotheses: list[Hypothesis] = Field(default_factory=list)

    def get(self, hypothesis_id: str) -> Hypothesis:
        for item in self.hypotheses:
            if item.id == hypothesis_id:
                return item
        raise KeyError(f"unknown hypothesis {hypothesis_id!r}")

    def upsert(self, hypothesis: Hypothesis) -> None:
        for index, item in enumerate(self.hypotheses):
            if item.id == hypothesis.id:
                self.hypotheses[index] = hypothesis
                return
        self.hypotheses.append(hypothesis)

    def next_id(self) -> str:
        return f"HYP-{_next_number(item.id for item in self.hypotheses):03d}"

    def __iter__(self) -> Iterator[Hypothesis]:  # type: ignore[override]
        return iter(self.hypotheses)

    def __len__(self) -> int:
        return len(self.hypotheses)


def _next_number(ids: Iterator[str]) -> int:
    highest = 0
    for identifier in ids:
        _, _, tail = identifier.rpartition("-")
        if tail.isdigit():
            highest = max(highest, int(tail))
    return highest + 1
