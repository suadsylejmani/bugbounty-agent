"""Program configuration models and loader.

A "program" is one authorized engagement: its scope, its request policy, its
rate budget, and the contact/authorization metadata that proves the work is
sanctioned. Programs are declared as YAML under ``programs/`` and validated
into strongly-typed Pydantic models -- an invalid program is a hard error, not
a warning, because a half-parsed scope is a dangerous scope.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from .errors import ConfigError, ProgramNotFoundError
from .policy import PolicyConfig, ProgramStatus
from .ratelimit import RateLimitConfig
from .scope import ScopeConfig

SLUG_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]*$")


class Program(BaseModel):
    """One authorized bug bounty engagement."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    slug: str
    name: str
    platform: str = "other"
    handle: str | None = None
    status: ProgramStatus = ProgramStatus.ACTIVE
    researcher_handle: str | None = None
    contact: str | None = None
    policy_url: str | None = None
    notes: str | None = None

    scope: ScopeConfig = Field(default_factory=ScopeConfig)
    policy: PolicyConfig = Field(default_factory=PolicyConfig)
    rate_limit: RateLimitConfig = Field(default_factory=RateLimitConfig)

    source_path: Path | None = None

    @field_validator("slug")
    @classmethod
    def _valid_slug(cls, value: str) -> str:
        slug = value.strip().lower()
        if not SLUG_PATTERN.match(slug):
            raise ValueError(
                "slug must be lowercase alphanumeric with '.', '_' or '-' separators"
            )
        return slug

    @property
    def is_active(self) -> bool:
        return self.status is ProgramStatus.ACTIVE

    @property
    def rule_count(self) -> tuple[int, int]:
        """(in-scope rules, out-of-scope rules)."""
        return len(self.scope.in_scope), len(self.scope.out_of_scope)


def load_program_file(path: Path) -> Program:
    """Load and validate a single program YAML file."""
    path = Path(path)
    try:
        raw: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ProgramNotFoundError(f"no program file at {path}") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path}: invalid YAML: {exc}") from exc

    if raw is None:
        raise ConfigError(f"{path}: file is empty")
    if not isinstance(raw, dict):
        raise ConfigError(f"{path}: top level must be a mapping, got {type(raw).__name__}")

    data = dict(raw)
    data.setdefault("slug", path.stem)
    data["source_path"] = path

    try:
        return Program.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(f"{path}: invalid program configuration:\n{exc}") from exc


class ProgramRegistry:
    """All programs discovered under a directory, keyed by slug."""

    def __init__(self, programs: dict[str, Program], *, directory: Path | None = None) -> None:
        self._programs = programs
        self.directory = directory

    @classmethod
    def load(cls, directory: Path) -> ProgramRegistry:
        """Load every ``*.yaml`` / ``*.yml`` file in ``directory``."""
        directory = Path(directory)
        if not directory.is_dir():
            raise ConfigError(f"programs directory not found: {directory}")

        programs: dict[str, Program] = {}
        for path in sorted(
            [*directory.glob("*.yaml"), *directory.glob("*.yml")]
        ):
            program = load_program_file(path)
            if program.slug in programs:
                previous = programs[program.slug].source_path
                raise ConfigError(
                    f"duplicate program slug {program.slug!r} in {path} "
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
