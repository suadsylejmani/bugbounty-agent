"""Findings: the tier that turns into a report.

A finding carries everything a triager needs to reproduce and judge an issue,
and it carries its own validation record. The point of interest is
:meth:`Finding.validation_blockers`: a finding cannot enter ``VALIDATED``
until every one of the program's validation requirements is met, and the ones
that can be checked mechanically (scope, reproduction count, evidence on disk)
are checked, not attested.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .engagement import STATE_VERSION, _next_number
from .scope import ScopeDecision

# A finding must be reproduced at least this many times to count as
# reproducible: the original demonstration plus one independent reproduction
# during validation.
REPRODUCTIONS_REQUIRED = 2


def _utcnow() -> datetime:
    return datetime.now(UTC)


class Severity(StrEnum):
    UNTRIAGED = "untriaged"
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FindingState(StrEnum):
    """Finding lifecycle.

    ``CANDIDATE`` -> ``VALIDATING`` -> ``VALIDATED`` -> ``READY_FOR_MANUAL_REVIEW``
    (the last set only when a report draft has been generated), with
    ``REJECTED`` as a terminal side exit.
    """

    CANDIDATE = "CANDIDATE"
    VALIDATING = "VALIDATING"
    VALIDATED = "VALIDATED"
    REJECTED = "REJECTED"
    READY_FOR_MANUAL_REVIEW = "READY_FOR_MANUAL_REVIEW"

    @property
    def is_terminal(self) -> bool:
        return self in (FindingState.REJECTED, FindingState.READY_FOR_MANUAL_REVIEW)


FINDING_TRANSITIONS: dict[FindingState, frozenset[FindingState]] = {
    FindingState.CANDIDATE: frozenset(
        {FindingState.VALIDATING, FindingState.REJECTED}
    ),
    FindingState.VALIDATING: frozenset(
        {FindingState.VALIDATED, FindingState.REJECTED, FindingState.CANDIDATE}
    ),
    FindingState.VALIDATED: frozenset(
        {FindingState.READY_FOR_MANUAL_REVIEW, FindingState.REJECTED}
    ),
    FindingState.REJECTED: frozenset(),
    FindingState.READY_FOR_MANUAL_REVIEW: frozenset({FindingState.VALIDATED}),
}


def finding_transition_allowed(current: FindingState, target: FindingState) -> bool:
    if current is target:
        return True
    return target in FINDING_TRANSITIONS[current]


class ValidationRecord(BaseModel):
    """The validator's attestations.

    The mechanical checks (scope, reproduction count, evidence present) are
    computed at validation time from live state, not stored here -- these are
    the judgements a human or a validation pass has to make and record.
    """

    model_config = ConfigDict(extra="forbid")

    boundary_or_impact_demonstrated: bool = False
    alternatives_considered: str = ""
    exclusions_checked: bool = False
    independent: bool = False
    validated_by: str | None = None
    validated_at: datetime | None = None
    notes: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    """One potential issue, from candidate through validated to drafted."""

    model_config = ConfigDict(extra="forbid")

    id: str
    program: str
    state: FindingState = FindingState.CANDIDATE
    scope_status: ScopeDecision = ScopeDecision.UNKNOWN

    # what and where
    title: str | None = None
    target: str | None = None
    endpoint: str | None = None
    weakness_cwe: str | None = None
    severity: Severity = Severity.UNTRIAGED

    # provenance
    hypothesis_id: str | None = None
    account_role: str | None = None
    prerequisites: list[str] = Field(default_factory=list)

    # the demonstration (short inline copies; full captures live in evidence/)
    request: str | None = None
    response: str | None = None
    payload: str | None = None
    reproduction_steps: list[str] = Field(default_factory=list)
    observed_result: str | None = None
    expected_result: str | None = None

    # impact and reproducibility
    reproduction_count: int = Field(default=0, ge=0)
    demonstrated_impact: str | None = None
    theoretical_impact: str | None = None

    # write-up
    summary: str | None = None
    remediation: str | None = None

    # bookkeeping
    evidence_refs: list[str] = Field(default_factory=list)
    validation: ValidationRecord = Field(default_factory=ValidationRecord)
    report_path: str | None = None
    notes: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=_utcnow)
    updated_at: datetime = Field(default_factory=_utcnow)

    @field_validator("id")
    @classmethod
    def _valid_id(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("finding id must not be empty")
        return value.strip()

    def touch(self) -> None:
        self.updated_at = _utcnow()

    @property
    def is_reproducible(self) -> bool:
        return self.reproduction_count >= REPRODUCTIONS_REQUIRED

    def validation_blockers(self, *, evidence_present: bool) -> list[str]:
        """Return the reasons this finding may not be VALIDATED, or ``[]``.

        Six requirements, matching the program's validation policy:

        1. target is in scope
        2. issue is reproducible
        3. evidence exists
        4. an actual security boundary or impact is demonstrated
        5. alternative explanations were considered
        6. program exclusions were checked

        Args:
            evidence_present: whether the evidence directory holds captures.
                Computed by the store from disk, not trusted from the model.
        """
        blockers: list[str] = []

        if self.scope_status is not ScopeDecision.IN_SCOPE:
            blockers.append(
                f"target is not in scope (scope_status={self.scope_status.value}); "
                "re-run scope check and confirm IN_SCOPE"
            )
        if not self.is_reproducible:
            blockers.append(
                f"not reproducible: reproduction_count={self.reproduction_count}, "
                f"need >= {REPRODUCTIONS_REQUIRED} (one independent reproduction)"
            )
        if not (evidence_present or self.evidence_refs):
            blockers.append(
                "no evidence: attach at least a request/response under "
                "evidence/<finding-id>/"
            )
        if not (self.demonstrated_impact and self.validation.boundary_or_impact_demonstrated):
            blockers.append(
                "no demonstrated boundary/impact: record demonstrated_impact and set "
                "boundary_or_impact_demonstrated once a real boundary is shown"
            )
        if not self.validation.alternatives_considered.strip():
            blockers.append(
                "alternative explanations not considered: record what benign causes "
                "were ruled out"
            )
        if not self.validation.exclusions_checked:
            blockers.append(
                "program exclusions not checked: confirm the target is not excluded "
                "and set exclusions_checked"
            )
        return blockers

    def can_validate(self, *, evidence_present: bool) -> bool:
        return not self.validation_blockers(evidence_present=evidence_present)


class FindingBook(BaseModel):
    """The full set of findings on disk."""

    model_config = ConfigDict(extra="forbid")

    version: int = STATE_VERSION
    findings: list[Finding] = Field(default_factory=list)

    def get(self, finding_id: str) -> Finding:
        for item in self.findings:
            if item.id == finding_id:
                return item
        raise KeyError(f"unknown finding {finding_id!r}")

    def upsert(self, finding: Finding) -> None:
        for index, item in enumerate(self.findings):
            if item.id == finding.id:
                self.findings[index] = finding
                return
        self.findings.append(finding)

    def next_id(self) -> str:
        return f"FINDING-{_next_number(item.id for item in self.findings):03d}"

    def by_state(self, state: FindingState) -> list[Finding]:
        return [item for item in self.findings if item.state is state]

    def __iter__(self) -> Iterator[Finding]:  # type: ignore[override]
        return iter(self.findings)

    def __len__(self) -> int:
        return len(self.findings)
