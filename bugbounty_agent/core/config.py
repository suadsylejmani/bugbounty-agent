"""Application configuration.

Filesystem layout and process-wide safety switches, loaded from
``bugbounty.yaml`` at the project root (override with ``BBA_CONFIG`` or
``BBA_ROOT``).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from .errors import ConfigError

DEFAULT_CONFIG_FILENAME = "bugbounty.yaml"
ENV_ROOT = "BBA_ROOT"
ENV_CONFIG = "BBA_CONFIG"

_DIR_DEFAULTS: dict[str, str] = {
    "programs_dir": "programs",
    "state_dir": "state",
    "evidence_dir": "evidence",
    "reports_dir": "reports",
}


class AppConfig(BaseModel):
    """Where things live and which global guards are on."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    root: Path = Path(".")
    programs_dir: Path = Path("programs")
    state_dir: Path = Path("state")
    evidence_dir: Path = Path("evidence")
    reports_dir: Path = Path("reports")
    database_path: Path = Path("state/bugbounty.db")
    audit_jsonl_path: Path | None = Path("state/audit.jsonl")

    default_program: str | None = None
    store_evidence: bool = True
    max_evidence_body_bytes: int = Field(default=1_048_576, ge=0)
    enforce_network_guard: bool = True
    default_timeout_seconds: float = Field(default=20.0, gt=0)
    user_agent: str = "bugbounty-agent/0.1.0 (authorized research harness)"

    @model_validator(mode="before")
    @classmethod
    def _resolve_paths(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        values = dict(data)
        root = Path(values.get("root") or ".").expanduser().resolve()
        values["root"] = root

        for key, default in _DIR_DEFAULTS.items():
            raw = values.get(key)
            path = Path(raw).expanduser() if raw else Path(default)
            values[key] = path if path.is_absolute() else root / path

        db = values.get("database_path")
        values["database_path"] = (
            Path(db).expanduser() if db else values["state_dir"] / "bugbounty.db"
        )
        if not values["database_path"].is_absolute():
            values["database_path"] = root / values["database_path"]

        if "audit_jsonl_path" in values and values["audit_jsonl_path"] is None:
            pass
        else:
            jsonl = values.get("audit_jsonl_path")
            path = Path(jsonl).expanduser() if jsonl else values["state_dir"] / "audit.jsonl"
            values["audit_jsonl_path"] = path if path.is_absolute() else root / path
        return values

    @classmethod
    def load(cls, config_path: Path | None = None, *, root: Path | None = None) -> AppConfig:
        """Load configuration from YAML, environment, or built-in defaults."""
        if config_path is None:
            env_config = os.environ.get(ENV_CONFIG)
            if env_config:
                config_path = Path(env_config)
            else:
                base = root or Path(os.environ.get(ENV_ROOT) or Path.cwd())
                candidate = Path(base) / DEFAULT_CONFIG_FILENAME
                config_path = candidate if candidate.is_file() else None

        data: dict[str, Any] = {}
        if config_path is not None:
            config_path = Path(config_path)
            if not config_path.is_file():
                raise ConfigError(f"config file not found: {config_path}")
            loaded = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
            if not isinstance(loaded, dict):
                raise ConfigError(f"{config_path}: top level must be a mapping")
            data = dict(loaded)
            data.setdefault("root", config_path.parent)

        if root is not None:
            data["root"] = root
        elif "root" not in data:
            data["root"] = os.environ.get(ENV_ROOT) or Path.cwd()

        try:
            return cls.model_validate(data)
        except ValidationError as exc:
            raise ConfigError(f"invalid application configuration:\n{exc}") from exc

    @property
    def halts_dir(self) -> Path:
        """Where sticky stop-testing records live."""
        return self.state_dir / "halts"

    @property
    def sessions_dir(self) -> Path:
        """Per-session logs, one file each."""
        return self.state_dir / "sessions"

    @property
    def reports_drafts_dir(self) -> Path:
        """Generated report drafts, awaiting human review."""
        return self.reports_dir / "drafts"

    @property
    def engagement_path(self) -> Path:
        """The single active-engagement state file."""
        return self.state_dir / "engagement.json"

    @property
    def hypotheses_path(self) -> Path:
        return self.state_dir / "hypotheses.json"

    @property
    def findings_path(self) -> Path:
        return self.state_dir / "findings.json"

    @property
    def approvals_path(self) -> Path:
        return self.state_dir / "approvals.json"

    def finding_evidence_dir(self, finding_id: str) -> Path:
        """Evidence directory for one finding: ``evidence/<finding-id>/``."""
        return self.evidence_dir / finding_id

    def ensure_directories(self) -> None:
        """Create the runtime directories if they do not exist."""
        for path in (
            self.programs_dir,
            self.state_dir,
            self.evidence_dir,
            self.reports_dir,
            self.reports_drafts_dir,
            self.halts_dir,
            self.sessions_dir,
            self.database_path.parent,
        ):
            path.mkdir(parents=True, exist_ok=True)
