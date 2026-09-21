"""Manual approval gates.

Some actions are inside scope and inside policy yet still should not happen on
a machine's say-so alone. This module is the mechanism for a human "yes": an
action that triggers a gated category is refused until a matching approval has
been granted and recorded, and the refusal tells the operator exactly how to
grant it.

The gated categories:

* ``ambiguous_scope`` — the target did not classify cleanly as in scope
* ``destructive`` — a state-changing / non-read-only request
* ``availability_risk`` — anything that could affect availability
* ``user_data_access`` — a request to an endpoint that returns real user data
* ``unclear_credentials`` — authentication material of uncertain provenance
* ``report_submission`` — sending a report to the program
* ``public_disclosure`` — publishing anything about the finding

The last two have no automated path in this repository at all — there is no
submit or publish command. They are represented here so the whole list is
visible in one place, and so a human decision about them can be recorded.

Scope is *not* an approval: an ``UNKNOWN`` or ``OUT_OF_SCOPE`` target under a
closed-scope program stays blocked by the scope gate, and no approval here can
unblock it. Widening scope comes from re-importing it, which is the operator's
decision, not a runtime grant.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from .errors import RequestBlockedError

SAFE_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "OPTIONS"})


class ApprovalCategory(StrEnum):
    AMBIGUOUS_SCOPE = "ambiguous_scope"
    DESTRUCTIVE = "destructive"
    AVAILABILITY_RISK = "availability_risk"
    USER_DATA_ACCESS = "user_data_access"
    UNCLEAR_CREDENTIALS = "unclear_credentials"
    REPORT_SUBMISSION = "report_submission"
    PUBLIC_DISCLOSURE = "public_disclosure"

    @property
    def label(self) -> str:
        return self.value.replace("_", " ")


class ApprovalRequiredError(RequestBlockedError):
    """Raised when an action needs a manual approval that is not on record."""

    decision = "blocked_approval"


class ApprovalRecord(BaseModel):
    """One granted approval."""

    model_config = ConfigDict(extra="forbid")

    id: str
    program: str
    category: ApprovalCategory
    target: str = "*"          # a host, or "*" for any host in the program
    reason: str
    granted_by: str = "operator"
    granted_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    expires_at: datetime | None = None
    one_shot: bool = True
    consumed: bool = False

    def matches(self, program: str, category: ApprovalCategory, host: str) -> bool:
        if self.consumed:
            return False
        if self.program != program or self.category is not category:
            return False
        if self.expires_at is not None and datetime.now(UTC) >= self.expires_at:
            return False
        return self.target in ("*", host)


class ApprovalBook(BaseModel):
    """All granted approvals on disk."""

    model_config = ConfigDict(extra="forbid")

    version: int = 1
    approvals: list[ApprovalRecord] = Field(default_factory=list)


class ApprovalStore:
    """Persistence for approvals, at ``state/approvals.json``."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def load(self) -> ApprovalBook:
        if not self.path.is_file():
            return ApprovalBook()
        return ApprovalBook.model_validate_json(self.path.read_text(encoding="utf-8"))

    def save(self, book: ApprovalBook) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(f".{self.path.name}.{uuid.uuid4().hex}.tmp")
        tmp.write_text(book.model_dump_json(indent=2), encoding="utf-8")
        tmp.replace(self.path)

    def grant(
        self,
        program: str,
        category: ApprovalCategory,
        *,
        target: str = "*",
        reason: str,
        granted_by: str = "operator",
        one_shot: bool = True,
        expires_minutes: int | None = None,
    ) -> ApprovalRecord:
        book = self.load()
        record = ApprovalRecord(
            id=f"APR-{uuid.uuid4().hex[:8]}",
            program=program,
            category=category,
            target=target,
            reason=reason,
            granted_by=granted_by,
            one_shot=one_shot,
            expires_at=(
                datetime.now(UTC) + timedelta(minutes=expires_minutes)
                if expires_minutes
                else None
            ),
        )
        book.approvals.append(record)
        self.save(book)
        return record

    def revoke(self, approval_id: str) -> bool:
        book = self.load()
        before = len(book.approvals)
        book.approvals = [a for a in book.approvals if a.id != approval_id]
        self.save(book)
        return len(book.approvals) < before

    def active(self, program: str | None = None) -> list[ApprovalRecord]:
        now = datetime.now(UTC)
        out = []
        for record in self.load().approvals:
            if record.consumed:
                continue
            if record.expires_at is not None and now >= record.expires_at:
                continue
            if program is None or record.program == program:
                out.append(record)
        return out

    def find(
        self, program: str, category: ApprovalCategory, host: str
    ) -> ApprovalRecord | None:
        for record in self.load().approvals:
            if record.matches(program, category, host):
                return record
        return None

    def consume(self, approval_id: str) -> None:
        book = self.load()
        for record in book.approvals:
            if record.id == approval_id and record.one_shot:
                record.consumed = True
        self.save(book)


def assess_categories(
    method: str,
    path: str,
    *,
    scope_is_in_scope: bool,
    sensitive_path_patterns: Iterable[str] = (),
) -> set[ApprovalCategory]:
    """Which approval categories a proposed request triggers.

    Kept deliberately small and mechanical: method safety, sensitive-path
    match, and scope ambiguity. Availability, credential and disclosure
    judgements are operator-driven and not inferred from a bare request.
    """
    import re

    categories: set[ApprovalCategory] = set()
    if method.upper() not in SAFE_METHODS:
        categories.add(ApprovalCategory.DESTRUCTIVE)
    if not scope_is_in_scope:
        categories.add(ApprovalCategory.AMBIGUOUS_SCOPE)
    for pattern in sensitive_path_patterns:
        if re.search(pattern, path):
            categories.add(ApprovalCategory.USER_DATA_ACCESS)
            break
    return categories


class ApprovalGate:
    """Checks a request against required approvals, consuming one-shots.

    Constructed per session with the program and the shared store. The
    controlled HTTP client calls :meth:`check` after policy and before the
    rate limiter -- so a request that needs a human yes never even counts
    against the rate budget until the yes exists.
    """

    def __init__(
        self,
        *,
        program_slug: str,
        store: ApprovalStore,
        sensitive_path_patterns: Iterable[str] = (),
    ) -> None:
        self.program_slug = program_slug
        self.store = store
        self.sensitive_path_patterns = tuple(sensitive_path_patterns)

    def required(
        self, method: str, path: str, *, scope_is_in_scope: bool
    ) -> set[ApprovalCategory]:
        return assess_categories(
            method,
            path,
            scope_is_in_scope=scope_is_in_scope,
            sensitive_path_patterns=self.sensitive_path_patterns,
        )

    def check(
        self, *, method: str, host: str, path: str, scope_is_in_scope: bool, target: str
    ) -> tuple[ApprovalCategory, ...]:
        """Raise if any required approval is missing; else consume and return.

        Returns the categories that were satisfied by a recorded approval, for
        the audit trail.
        """
        required = self.required(method, path, scope_is_in_scope=scope_is_in_scope)
        if not required:
            return ()

        missing: list[ApprovalCategory] = []
        satisfied: list[tuple[ApprovalCategory, str]] = []
        for category in sorted(required, key=lambda c: c.value):
            record = self.store.find(self.program_slug, category, host)
            if record is None:
                missing.append(category)
            else:
                satisfied.append((category, record.id))

        if missing:
            names = ", ".join(c.value for c in missing)
            hint = "; ".join(
                f"bb approve grant {self.program_slug} --category {c.value} "
                f"--target {host} --reason '<why>'"
                for c in missing
            )
            raise ApprovalRequiredError(
                f"manual approval required for {target}: {names}. Grant with: {hint}",
                target=target,
                reason=f"approval_required:{names}",
                details={"missing_approvals": [c.value for c in missing], "host": host},
            )

        for _category, approval_id in satisfied:
            self.store.consume(approval_id)
        return tuple(category for category, _ in satisfied)
