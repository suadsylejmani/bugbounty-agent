"""Program configuration loading and validation."""

from __future__ import annotations

from pathlib import Path

import pytest

from bugbounty_agent.core.config import AppConfig
from bugbounty_agent.core.errors import ConfigError, ProgramNotFoundError
from bugbounty_agent.core.policy import ProgramStatus
from bugbounty_agent.core.program import ProgramRegistry, load_program_file
from bugbounty_agent.core.scope import ScopeDecision, ScopeEngine

MINIMAL = """
name: Minimal Program
scope:
  in_scope:
    - type: domain
      value: example.com
"""


def write(directory: Path, name: str, body: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(body, encoding="utf-8")
    return path


def test_slug_defaults_to_the_filename(tmp_path: Path) -> None:
    path = write(tmp_path, "acme-corp.yaml", MINIMAL)
    program = load_program_file(path)
    assert program.slug == "acme-corp"
    assert program.name == "Minimal Program"
    assert program.status is ProgramStatus.ACTIVE
    assert program.source_path == path


def test_defaults_are_conservative(tmp_path: Path) -> None:
    program = load_program_file(write(tmp_path, "p.yaml", MINIMAL))
    assert program.policy.allowed_methods == ("GET", "HEAD", "OPTIONS")
    assert program.policy.allowed_schemes == ("https",)
    assert program.rate_limit.requests_per_second == 1.0
    assert program.scope.out_of_scope == ()


def test_unknown_keys_are_rejected(tmp_path: Path) -> None:
    path = write(tmp_path, "p.yaml", MINIMAL + "\nunexpected_key: true\n")
    with pytest.raises(ConfigError, match="invalid program configuration"):
        load_program_file(path)


def test_invalid_scope_rule_is_a_hard_error(tmp_path: Path) -> None:
    body = """
name: Broken
scope:
  in_scope:
    - type: wildcard
      value: example.com
"""
    with pytest.raises(ConfigError):
        load_program_file(write(tmp_path, "broken.yaml", body))


def test_registry_loads_and_rejects_duplicate_slugs(tmp_path: Path) -> None:
    write(tmp_path, "one.yaml", MINIMAL)
    write(tmp_path, "two.yaml", MINIMAL)
    registry = ProgramRegistry.load(tmp_path)
    assert registry.slugs == ["one", "two"]
    assert len(registry) == 2
    assert "one" in registry

    write(tmp_path, "three.yaml", "slug: one\nname: Clash\n")
    with pytest.raises(ConfigError, match="duplicate program slug"):
        ProgramRegistry.load(tmp_path)


def test_unknown_slug_raises(tmp_path: Path) -> None:
    write(tmp_path, "one.yaml", MINIMAL)
    registry = ProgramRegistry.load(tmp_path)
    with pytest.raises(ProgramNotFoundError, match="unknown program"):
        registry.get("nope")


def test_the_shipped_example_program_is_valid() -> None:
    """programs/example.yaml must always parse -- it is the template."""
    path = Path(__file__).resolve().parents[1] / "programs" / "example.yaml"
    program = load_program_file(path)
    engine = ScopeEngine(program.scope)

    assert program.slug == "example"
    assert engine.evaluate("https://www.example.com/").decision is ScopeDecision.IN_SCOPE
    assert (
        engine.evaluate("https://status.example.com/").decision is ScopeDecision.OUT_OF_SCOPE
    )
    assert engine.evaluate("https://unrelated.test/").decision is ScopeDecision.UNKNOWN


def test_app_config_resolves_paths_relative_to_root(tmp_path: Path) -> None:
    config = AppConfig.model_validate({"root": tmp_path})
    assert config.programs_dir == tmp_path / "programs"
    assert config.database_path == tmp_path / "state" / "bugbounty.db"

    config.ensure_directories()
    assert (tmp_path / "evidence").is_dir()
    assert (tmp_path / "reports").is_dir()


def test_app_config_loads_from_yaml(tmp_path: Path) -> None:
    (tmp_path / "bugbounty.yaml").write_text(
        "store_evidence: false\nuser_agent: custom-agent/1.0\n", encoding="utf-8"
    )
    config = AppConfig.load(tmp_path / "bugbounty.yaml")
    assert config.root == tmp_path.resolve()
    assert config.store_evidence is False
    assert config.user_agent == "custom-agent/1.0"
