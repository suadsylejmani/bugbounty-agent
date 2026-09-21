"""Report-draft generation: only from validated findings, never invented."""

from __future__ import annotations

from pathlib import Path

import pytest

from bugbounty_agent.core.config import AppConfig
from bugbounty_agent.core.findings import Finding, FindingState, Severity
from bugbounty_agent.core.reporting import MISSING, generate_report_draft, render_report
from bugbounty_agent.core.scope import ScopeDecision
from bugbounty_agent.core.store import EngagementStore, StateError


@pytest.fixture
def store(tmp_path: Path) -> EngagementStore:
    (tmp_path / "programs").mkdir()
    (tmp_path / "programs" / "acme.yaml").write_text(
        "name: Acme\nscope: {in_scope: [api.acme.test]}\n", encoding="utf-8"
    )
    config = AppConfig.model_validate({"root": tmp_path, "enforce_network_guard": False})
    config.ensure_directories()
    return EngagementStore(config)


def _validated() -> Finding:
    return Finding(
        id="FINDING-001",
        program="acme",
        state=FindingState.VALIDATED,
        scope_status=ScopeDecision.IN_SCOPE,
        title="IDOR in order API",
        target="api.acme.test",
        endpoint="/v1/orders/{id}",
        weakness_cwe="CWE-639",
        severity=Severity.HIGH,
        summary="Authorizes by authentication, not ownership.",
        reproduction_steps=["Log in as A", "GET /v1/orders/8840", "See A-foreign data"],
        observed_result="200 with another account's order",
        expected_result="403 or 404",
        demonstrated_impact="Read another user's order",
        evidence_refs=["FINDING-001/request.txt", "FINDING-001/response.txt"],
    )


def test_report_has_every_required_section() -> None:
    report = render_report(_validated())
    for heading in (
        "# IDOR in order API",
        "## Asset",
        "## Weakness / CWE",
        "## Severity",
        "## Summary",
        "## Prerequisites",
        "## Steps to Reproduce",
        "## PoC",
        "## Observed Result",
        "## Expected Result",
        "## Impact",
        "## Evidence",
        "## Optional Remediation",
    ):
        assert heading in report


def test_missing_fields_are_marked_not_invented() -> None:
    report = render_report(_validated())
    # CWE present, remediation and prerequisites absent -> explicit gaps.
    assert "CWE-639" in report
    assert report.count(MISSING) >= 2
    assert "## Optional Remediation\n" + MISSING in report


def test_report_states_it_is_for_manual_review_and_not_submitted() -> None:
    report = render_report(_validated())
    assert "READY_FOR_MANUAL_REVIEW" in report
    assert "Do not submit automatically" in report


def test_draft_only_from_validated_findings(store: EngagementStore) -> None:
    candidate = _validated()
    candidate.state = FindingState.CANDIDATE
    with pytest.raises(StateError, match="only from VALIDATED"):
        generate_report_draft(store, candidate)


def test_generating_a_draft_moves_the_finding_to_manual_review(store: EngagementStore) -> None:
    finding = _validated()
    path, markdown = generate_report_draft(store, finding)
    assert path.endswith("reports/drafts/FINDING-001.md")
    assert finding.state is FindingState.READY_FOR_MANUAL_REVIEW
    assert (store.config.reports_drafts_dir / "FINDING-001.md").is_file()
    assert markdown.startswith("# IDOR in order API")


def test_theoretical_impact_is_labelled_as_not_demonstrated() -> None:
    finding = _validated()
    finding.theoretical_impact = "account takeover if chained"
    report = render_report(finding)
    assert "Theoretical (not demonstrated)" in report
