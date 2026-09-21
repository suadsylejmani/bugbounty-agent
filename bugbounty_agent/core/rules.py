"""Rules of engagement.

A generic container for the behavioural rules a program imposes. The
framework does not know what any particular rule *means*; it knows how each
one is enforced, which is the part that matters for honesty:

``automatic``
    The harness blocks it mechanically. ``enforced_by`` names the mechanism.
``halt``
    Reaching this condition trips the stop-testing switch.
``advisory``
    Recorded and surfaced, but compliance is the operator's responsibility.
    An HTTP client cannot prevent someone phoning a help desk.

Program-specific rules live in ``programs/<slug>/rules.yaml``. No rule text
belongs in this package.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .halt import HaltCondition

RULE_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]*$")


class RuleEnforcement(StrEnum):
    """How a rule is actually held to."""

    AUTOMATIC = "automatic"
    HALT = "halt"
    ADVISORY = "advisory"

    @property
    def is_mechanical(self) -> bool:
        """True when code, not a human, holds the line."""
        return self in (RuleEnforcement.AUTOMATIC, RuleEnforcement.HALT)


class Rule(BaseModel):
    """One rule of engagement."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    title: str
    enforcement: RuleEnforcement
    category: str = "general"
    description: str = ""
    enforced_by: tuple[str, ...] = ()
    reference: str | None = None

    @field_validator("id")
    @classmethod
    def _valid_id(cls, value: str) -> str:
        rule_id = value.strip().lower()
        if not RULE_ID_PATTERN.match(rule_id):
            raise ValueError("rule id must be lowercase alphanumeric with '.', '_' or '-'")
        return rule_id

    @field_validator("enforced_by")
    @classmethod
    def _clean(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(item.strip() for item in value if item.strip())


class RuleSet(BaseModel):
    """The rules for one program, plus the conditions that stop testing."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    rules: tuple[Rule, ...] = ()
    halt_conditions: tuple[HaltCondition, ...] = ()
    summary: str | None = None

    @field_validator("rules")
    @classmethod
    def _unique_ids(cls, value: tuple[Rule, ...]) -> tuple[Rule, ...]:
        seen: set[str] = set()
        for rule in value:
            if rule.id in seen:
                raise ValueError(f"duplicate rule id {rule.id!r}")
            seen.add(rule.id)
        return value

    def get(self, rule_id: str) -> Rule:
        for rule in self.rules:
            if rule.id == rule_id.strip().lower():
                return rule
        known = ", ".join(rule.id for rule in self.rules) or "<none>"
        raise KeyError(f"unknown rule {rule_id!r}; known rules: {known}")

    def by_enforcement(self, enforcement: RuleEnforcement) -> tuple[Rule, ...]:
        return tuple(rule for rule in self.rules if rule.enforcement is enforcement)

    @property
    def categories(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(rule.category for rule in self.rules))

    @property
    def mechanical(self) -> tuple[Rule, ...]:
        return tuple(rule for rule in self.rules if rule.enforcement.is_mechanical)

    @property
    def advisory(self) -> tuple[Rule, ...]:
        return self.by_enforcement(RuleEnforcement.ADVISORY)

    def __iter__(self) -> Iterator[Rule]:  # type: ignore[override]
        return iter(self.rules)

    def __len__(self) -> int:
        return len(self.rules)


class RateBudget(BaseModel):
    """Human-readable statement of the pace a program permits.

    Mirrors the numbers in ``RateLimitConfig`` for display and for the
    consistency check the loader runs, so the documented rate and the
    enforced rate cannot drift apart.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    operational_requests_per_second: float = Field(gt=0)
    hard_max_requests_per_second: float = Field(gt=0)

    @field_validator("hard_max_requests_per_second")
    @classmethod
    def _positive(cls, value: float) -> float:
        return value
