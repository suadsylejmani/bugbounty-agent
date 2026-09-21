"""Program configuration models and loader.

A "program" is one authorized engagement: its scope, its request policy, its
rate budget, its rules of engagement, and the contact/authorization metadata
that proves the work is sanctioned.

Two on-disk shapes are supported:

``programs/<slug>.yaml``
    A single file. Fine for small programs.

``programs/<slug>/``
    A profile directory, which is what a real platform export wants::

        program.yaml      identity, authorization, non-HTTP assets
        scope.yaml        in-scope assets (+ shared protocol/port/path defaults)
        exclusions.yaml   explicitly out-of-scope assets
        rules.yaml        rules of engagement, rate budget, request constraints
        policy.md         the human-readable policy

Either way the result is one validated :class:`Program`. An invalid program
is a hard error, not a warning, because a half-parsed scope is a dangerous
scope.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from enum import StrEnum
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from .errors import ConfigError, ProgramNotFoundError
from .policy import PolicyConfig, ProgramStatus
from .ratelimit import RateLimitConfig
from .rules import RateBudget, RuleSet
from .scope import ScopeConfig

SLUG_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]*$")

PROFILE_MANIFEST = "program.yaml"
PROFILE_SCOPE = "scope.yaml"
PROFILE_EXCLUSIONS = "exclusions.yaml"
PROFILE_RULES = "rules.yaml"
PROFILE_POLICY = "policy.md"


class ScopeModel(StrEnum):
    """How a program's scope is drawn."""

    CLOSED = "closed"
    OPEN = "open"


class ExternalAsset(BaseModel):
    """An in-scope asset the HTTP scope engine cannot evaluate.

    Mobile app IDs, binaries, source repositories. Recorded so the profile
    stays faithful to the platform export, and deliberately *not* turned into
    a scope rule -- this harness only speaks HTTP.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    type: str
    identifier: str
    note: str | None = None
    eligible: bool = True


class Program(BaseModel):
    """One authorized bug bounty engagement."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    slug: str
    name: str
    platform: str = "other"
    handle: str | None = None
    status: ProgramStatus = ProgramStatus.ACTIVE
    scope_model: ScopeModel = ScopeModel.CLOSED

    researcher_handle: str | None = None
    contact: str | None = None
    policy_url: str | None = None
    notes: str | None = None
    scope_source: str | None = None

    scope: ScopeConfig = Field(default_factory=ScopeConfig)
    policy: PolicyConfig = Field(default_factory=PolicyConfig)
    rate_limit: RateLimitConfig = Field(default_factory=RateLimitConfig)
    rules: RuleSet = Field(default_factory=RuleSet)
    rate_budget: RateBudget | None = None
    external_assets: tuple[ExternalAsset, ...] = ()

    source_path: Path | None = None
    policy_document: Path | None = None

    @field_validator("slug")
    @classmethod
    def _valid_slug(cls, value: str) -> str:
        slug = value.strip().lower()
        if not SLUG_PATTERN.match(slug):
            raise ValueError(
                "slug must be lowercase alphanumeric with '.', '_' or '-' separators"
            )
        return slug

    @field_validator("scope_model")
    @classmethod
    def _closed_scope_only(cls, value: ScopeModel) -> ScopeModel:
        if value is not ScopeModel.CLOSED:
            raise ValueError(
                "only closed scope is implemented: unlisted assets must stay UNKNOWN "
                "and blocked, which an open scope model would contradict"
            )
        return value

    @model_validator(mode="after")
    def _documented_rate_matches_enforced_rate(self) -> Program:
        """The stated budget and the enforced limiter cannot drift apart."""
        budget = self.rate_budget
        if budget is None:
            return self
        if self.rate_limit.requests_per_second != budget.operational_requests_per_second:
            raise ValueError(
                f"rate_budget says {budget.operational_requests_per_second} req/s "
                f"operational but rate_limit enforces {self.rate_limit.requests_per_second}"
            )
        if self.rate_limit.hard_max_requests_per_second != budget.hard_max_requests_per_second:
            raise ValueError(
                f"rate_budget says {budget.hard_max_requests_per_second} req/s hard max "
                f"but rate_limit enforces {self.rate_limit.hard_max_requests_per_second}"
            )
        return self

    @property
    def is_active(self) -> bool:
        return self.status is ProgramStatus.ACTIVE

    @property
    def rule_count(self) -> tuple[int, int]:
        """(in-scope rules, out-of-scope rules)."""
        return self.scope.rule_counts


def _read_yaml_mapping(path: Path, *, required: bool) -> dict[str, Any]:
    if not path.is_file():
        if required:
            raise ConfigError(f"missing required profile file: {path}")
        return {}
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path}: invalid YAML: {exc}") from exc
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ConfigError(f"{path}: top level must be a mapping, got {type(raw).__name__}")
    return raw


def _validate(data: dict[str, Any], source: Path) -> Program:
    try:
        return Program.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(f"{source}: invalid program configuration:\n{exc}") from exc


def load_program_file(path: Path) -> Program:
    """Load and validate a single-file program definition."""
    path = Path(path)
    if not path.is_file():
        raise ProgramNotFoundError(f"no program file at {path}")
    data = _read_yaml_mapping(path, required=True)
    if not data:
        raise ConfigError(f"{path}: file is empty")
    data.setdefault("slug", path.stem)
    data["source_path"] = path
    return _validate(data, path)


def load_program_dir(directory: Path) -> Program:
    """Load and validate a multi-file program profile directory."""
    directory = Path(directory)
    manifest_path = directory / PROFILE_MANIFEST
    data = _read_yaml_mapping(manifest_path, required=True)
    data.setdefault("slug", directory.name)
    data["source_path"] = directory

    scope_path = directory / PROFILE_SCOPE
    exclusions_path = directory / PROFILE_EXCLUSIONS
    rules_path = directory / PROFILE_RULES
    policy_path = directory / PROFILE_POLICY

    if "scope" in data and (scope_path.is_file() or exclusions_path.is_file()):
        raise ConfigError(
            f"{manifest_path}: defines 'scope' while {PROFILE_SCOPE}/"
            f"{PROFILE_EXCLUSIONS} also exist; keep scope in one place"
        )

    scope_doc = _read_yaml_mapping(scope_path, required=False)
    exclusions_doc = _read_yaml_mapping(exclusions_path, required=False)
    if scope_doc or exclusions_doc:
        out_of_scope = [
            *scope_doc.get("out_of_scope", []),
            *exclusions_doc.get("out_of_scope", []),
        ]
        scope: dict[str, Any] = {
            "in_scope": tuple(scope_doc.get("in_scope", [])),
            "out_of_scope": tuple(out_of_scope),
        }
        defaults = scope_doc.get("defaults") or exclusions_doc.get("defaults")
        if defaults:
            scope["defaults"] = defaults
        data["scope"] = scope

    rules_doc = _read_yaml_mapping(rules_path, required=False)
    if rules_doc:
        for key, target in (
            ("rate_limit", "rate_limit"),
            ("rate_budget", "rate_budget"),
            ("request_constraints", "policy"),
        ):
            if key in rules_doc:
                if target in data:
                    raise ConfigError(
                        f"{rules_path}: '{key}' is also set in {PROFILE_MANIFEST}"
                    )
                data[target] = rules_doc[key]
        ruleset = {
            key: rules_doc[key]
            for key in ("rules", "halt_conditions", "summary")
            if key in rules_doc
        }
        if ruleset:
            data["rules"] = ruleset

    if policy_path.is_file():
        data["policy_document"] = policy_path

    return _validate(data, manifest_path)


def load_program(path: Path) -> Program:
    """Load a program from either on-disk shape."""
    path = Path(path)
    if path.is_dir():
        return load_program_dir(path)
    return load_program_file(path)


class ProgramRegistry:
    """All programs discovered under a directory, keyed by slug."""

    def __init__(self, programs: dict[str, Program], *, directory: Path | None = None) -> None:
        self._programs = programs
        self.directory = directory

    @classmethod
    def load(cls, directory: Path) -> ProgramRegistry:
        """Load every ``*.yaml`` file and every profile directory."""
        directory = Path(directory)
        if not directory.is_dir():
            raise ConfigError(f"programs directory not found: {directory}")

        sources: list[Path] = [*directory.glob("*.yaml"), *directory.glob("*.yml")]
        sources.extend(
            child
            for child in directory.iterdir()
            if child.is_dir() and (child / PROFILE_MANIFEST).is_file()
        )

        programs: dict[str, Program] = {}
        for source in sorted(sources):
            program = load_program(source)
            if program.slug in programs:
                previous = programs[program.slug].source_path
                raise ConfigError(
                    f"duplicate program slug {program.slug!r} in {source} "
                    f"(already defined in {previous})"
                )
            programs[program.slug] = program
        return cls(programs, directory=directory)

    def get(self, slug: str) -> Program:
        try:
            return self._programs[slug.strip().lower()]
        except KeyError:
            known = ", ".join(sorted(self._programs)) or "<none>"
            raise ProgramNotFoundError(
                f"unknown program {slug!r}; known programs: {known}"
            ) from None

    def __contains__(self, slug: object) -> bool:
        return isinstance(slug, str) and slug.strip().lower() in self._programs

    def __iter__(self) -> Iterator[Program]:
        return iter(self._programs.values())

    def __len__(self) -> int:
        return len(self._programs)

    @property
    def slugs(self) -> list[str]:
        return sorted(self._programs)
