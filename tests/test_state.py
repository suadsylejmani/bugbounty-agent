"""Engagement, hypothesis and finding persistence, and the validation gate."""

from __future__ import annotations

from pathlib import Path

import pytest

from bugbounty_agent.core.config import AppConfig
from bugbounty_agent.core.engagement import (
    EngagementState,
    Hypothesis,
    HypothesisState,
    WorkflowStage,
    hypothesis_transition_allowed,
)
from bugbounty_agent.core.findings import (
    REPRODUCTIONS_REQUIRED,
    Finding,
    FindingState,
    Severity,
    finding_transition_allowed,
)
from bugbounty_agent.core.scope import ScopeConfig, ScopeDecision
from bugbounty_agent.core.store import EngagementStore, StateError


@pytest.fixture
def config(tmp_path: Path) -> AppConfig:
    (tmp_path / "programs").mkdir()
    # A tiny closed-scope program so scope stamping has something to resolve.
    (tmp_path / "programs" / "acme.yaml").write_text(
        "name: Acme\n"
        "scope:\n"
        "  defaults: {schemes: [https], ports: [443]}\n"
        "  in_scope: [api.acme.test]\n"
        "  out_of_scope: [legacy.acme.test]\n",
        encoding="utf-8",
    )
    config = AppConfig.model_validate({"root": tmp_path, "enforce_network_guard": False})
    config.ensure_directories()
    return config


@pytest.fixture
def store(config: AppConfig) -> EngagementStore:
    return EngagementStore(config)


# -- directory layout -------------------------------------------------------

def test_ensure_directories_creates_the_requested_layout(config: AppConfig) -> None:
    assert config.sessions_dir.is_dir()
    assert config.reports_drafts_dir.is_dir()
    assert config.state_dir.is_dir()


# -- engagement round trip --------------------------------------------------

def test_engagement_round_trips(store: EngagementStore) -> None:
    assert store.load_engagement() is None
    state = EngagementState(active_program="acme", current_target="api.acme.test")
    state.pending_tasks.append("map the API")
    store.save_engagement(state)

    reloaded = store.require_engagement()
    assert reloaded.active_program == "acme"
    assert reloaded.current_target == "api.acme.test"
    assert reloaded.pending_tasks == ["map the API"]


def test_sessions_persist_and_latest_is_found(store: EngagementStore) -> None:
    state = EngagementState(active_program="acme")
    store.save_engagement(state)
    first = store.start_session(state)
    first.record("did a thing")
    store.save_session(first)

    latest = store.latest_session()
    assert latest is not None
    assert latest.id == first.id
    assert any("did a thing" in event for event in latest.events)


# -- hypothesis lifecycle ---------------------------------------------------

def test_hypothesis_ids_increment(store: EngagementStore) -> None:
    book = store.load_hypotheses()
    a = Hypothesis(id=book.next_id(), program="acme", statement="one")
    book.upsert(a)
    b = Hypothesis(id=book.next_id(), program="acme", statement="two")
    book.upsert(b)
    assert [h.id for h in book] == ["HYP-001", "HYP-002"]


@pytest.mark.parametrize(
    ("current", "target", "allowed"),
    [
        (HypothesisState.IDEA, HypothesisState.INVESTIGATING, True),
        (HypothesisState.IDEA, HypothesisState.VALIDATED, False),
        (HypothesisState.INVESTIGATING, HypothesisState.CANDIDATE, True),
        (HypothesisState.CANDIDATE, HypothesisState.VALIDATING, True),
        (HypothesisState.VALIDATING, HypothesisState.VALIDATED, True),
        (HypothesisState.VALIDATED, HypothesisState.READY_FOR_REPORT, True),
        (HypothesisState.REJECTED, HypothesisState.IDEA, False),
        (HypothesisState.CANDIDATE, HypothesisState.VALIDATED, False),
    ],
)
def test_hypothesis_transitions(
    current: HypothesisState, target: HypothesisState, allowed: bool
) -> None:
    assert hypothesis_transition_allowed(current, target) is allowed


# -- finding scope stamping -------------------------------------------------

def test_scope_is_stamped_from_the_engine_not_the_input(store: EngagementStore) -> None:
    finding = Finding(id="FINDING-001", program="acme", target="api.acme.test")
    # Even if someone hand-sets IN_SCOPE, stamping recomputes it.
    finding.scope_status = ScopeDecision.IN_SCOPE
    store.stamp_scope(
        Finding(id="F", program="acme", target="evil.test", scope_status=ScopeDecision.IN_SCOPE)
    )
    assert store.stamp_scope(finding) is ScopeDecision.IN_SCOPE

    off = Finding(id="F2", program="acme", target="evil.test")
    assert store.stamp_scope(off) is ScopeDecision.UNKNOWN

    excluded = Finding(id="F3", program="acme", target="legacy.acme.test")
    assert store.stamp_scope(excluded) is ScopeDecision.OUT_OF_SCOPE


def test_endpoint_path_is_classified_against_the_host(store: EngagementStore) -> None:
    """A bare path must not resolve to UNKNOWN just for lacking a host."""
    finding = Finding(
        id="F", program="acme", target="api.acme.test", endpoint="/v1/orders/8840"
    )
    assert store.stamp_scope(finding) is ScopeDecision.IN_SCOPE


# -- the validation gate ----------------------------------------------------

def _ready_finding(store: EngagementStore) -> Finding:
    finding = Finding(
        id="FINDING-001",
        program="acme",
        target="api.acme.test",
        endpoint="/v1/orders/8840",
        severity=Severity.HIGH,
    )
    store.stamp_scope(finding)
    finding.reproduction_count = REPRODUCTIONS_REQUIRED
    finding.demonstrated_impact = "read another user's order"
    finding.validation.boundary_or_impact_demonstrated = True
    finding.validation.alternatives_considered = "ruled out caching and public objects"
    finding.validation.exclusions_checked = True
    ref = store.write_evidence_text(finding.id, "request.txt", "GET /v1/orders/8840 HTTP/1.1")
    store.add_evidence_ref(finding, ref)
    return finding


def test_a_fully_prepared_finding_can_validate(store: EngagementStore) -> None:
    finding = _ready_finding(store)
    assert finding.can_validate(evidence_present=True)
    store.set_finding_state(finding, FindingState.VALIDATING)
    store.set_finding_state(finding, FindingState.VALIDATED)
    assert finding.state is FindingState.VALIDATED
    assert finding.validation.validated_at is not None


@pytest.mark.parametrize(
    "break_it",
    [
        # scope is re-stamped from the engine, so break it via the target
        lambda f: (setattr(f, "target", "evil.test"), setattr(f, "endpoint", None)),
        lambda f: setattr(f, "reproduction_count", 1),
        lambda f: setattr(f, "demonstrated_impact", None),
        lambda f: setattr(f.validation, "boundary_or_impact_demonstrated", False),
        lambda f: setattr(f.validation, "alternatives_considered", ""),
        lambda f: setattr(f.validation, "exclusions_checked", False),
    ],
)
def test_each_missing_requirement_blocks_validation(store, break_it) -> None:
    finding = _ready_finding(store)
    break_it(finding)
    finding.state = FindingState.VALIDATING
    with pytest.raises(StateError, match="cannot validate"):
        store.set_finding_state(finding, FindingState.VALIDATED)


def test_evidence_presence_is_read_from_disk(store: EngagementStore) -> None:
    finding = _ready_finding(store)
    finding.id = "FINDING-777"          # a finding with no evidence on disk yet
    finding.evidence_refs = []
    assert not store.evidence_present(finding.id)
    assert not finding.can_validate(evidence_present=False)

    store.write_evidence_text(finding.id, "request.txt", "GET / HTTP/1.1")
    assert store.evidence_present(finding.id)
    assert finding.can_validate(evidence_present=True)


def test_illegal_finding_transition_is_refused(store: EngagementStore) -> None:
    finding = Finding(id="F", program="acme", state=FindingState.CANDIDATE)
    with pytest.raises(StateError, match="illegal finding transition"):
        store.set_finding_state(finding, FindingState.READY_FOR_MANUAL_REVIEW)


@pytest.mark.parametrize(
    ("current", "target", "allowed"),
    [
        (FindingState.CANDIDATE, FindingState.VALIDATING, True),
        (FindingState.CANDIDATE, FindingState.VALIDATED, False),
        (FindingState.VALIDATING, FindingState.VALIDATED, True),
        (FindingState.VALIDATED, FindingState.READY_FOR_MANUAL_REVIEW, True),
        (FindingState.CANDIDATE, FindingState.READY_FOR_MANUAL_REVIEW, False),
        (FindingState.REJECTED, FindingState.VALIDATING, False),
    ],
)
def test_finding_transitions(current, target, allowed) -> None:
    assert finding_transition_allowed(current, target) is allowed


# -- evidence layout --------------------------------------------------------

def test_evidence_text_is_redacted_on_write(store: EngagementStore) -> None:
    ref = store.write_evidence_text(
        "FINDING-001", "request.txt", "Authorization: Bearer supersecret\nAccept: */*"
    )
    assert ref == "FINDING-001/request.txt"
    written = (store.evidence_dir("FINDING-001") / "request.txt").read_text()
    assert "supersecret" not in written
    assert "Accept: */*" in written


def test_evidence_dir_has_screenshots_subdir(store: EngagementStore) -> None:
    directory = store.ensure_evidence_dir("FINDING-009")
    assert (directory / "screenshots").is_dir()
