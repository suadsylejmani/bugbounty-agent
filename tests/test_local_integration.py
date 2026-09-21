"""Local end-to-end integration: the full workflow against a loopback app.

Everything here is local — the fixture app binds 127.0.0.1 on an ephemeral
port and nothing leaves the machine. This proves the nine-step workflow
(start -> load -> scope -> hypothesis -> controlled request -> candidate ->
validate -> report -> READY_FOR_MANUAL_REVIEW) end to end, through the real
engines, store, approval gate, evidence capture and report generator.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from bugbounty_agent.core.approvals import ApprovalCategory, ApprovalStore
from bugbounty_agent.core.config import AppConfig
from bugbounty_agent.core.engagement import (
    EngagementState,
    Hypothesis,
    HypothesisState,
    WorkflowStage,
)
from bugbounty_agent.core.errors import ScopeViolationError
from bugbounty_agent.core.findings import Finding, FindingState, Severity
from bugbounty_agent.core.approvals import ApprovalRequiredError
from bugbounty_agent.core.program import load_program_file
from bugbounty_agent.core.reporting import generate_report_draft
from bugbounty_agent.core.scope import ScopeDecision
from bugbounty_agent.core.store import EngagementStore
from bugbounty_agent.runtime import Session

from .fixtures.local_app import demo_program_yaml, serve


@pytest.fixture
def workspace(tmp_path: Path):
    """A temp workspace with a demo program pinned to the running fixture."""
    with serve() as (host, port):
        (tmp_path / "programs").mkdir()
        (tmp_path / "programs" / "demo-local.yaml").write_text(
            demo_program_yaml(port), encoding="utf-8"
        )
        (tmp_path / "bugbounty.yaml").write_text(
            "enforce_network_guard: false\ndefault_program: demo-local\n", encoding="utf-8"
        )
        config = AppConfig.model_validate({"root": tmp_path, "enforce_network_guard": False})
        config.ensure_directories()
        yield config, host, port


def test_full_local_workflow(workspace) -> None:
    config, host, port = workspace
    base = f"http://{host}:{port}"
    store = EngagementStore(config)
    program = load_program_file(config.programs_dir / "demo-local.yaml")

    # 1. Start engagement.
    state = EngagementState(active_program="demo-local", current_target=host)
    state.advance_to(WorkflowStage.SCOPE)
    store.save_engagement(state)
    store.start_session(state)
    assert store.require_engagement().active_program == "demo-local"

    # 2. Load program (validated on load).
    assert program.slug == "demo-local"
    assert program.scope_model.value == "closed"

    # 3. Check scope — the loopback host is in scope; an unlisted one is not.
    assert store.classify("demo-local", host) is ScopeDecision.IN_SCOPE
    assert store.classify("demo-local", "evil.test") is ScopeDecision.UNKNOWN

    # 4. Create a hypothesis.
    hbook = store.load_hypotheses()
    hyp = Hypothesis(
        id=hbook.next_id(),
        program="demo-local",
        state=HypothesisState.INVESTIGATING,
        statement="Orders endpoint returns any order regardless of ownership (IDOR)",
        target=host,
        endpoint="/api/orders/{id}",
        test_plan="request our own order then another id; compare owners",
        refuted_if="a foreign id returns 403/404",
    )
    hbook.upsert(hyp)
    store.save_hypotheses(hbook)

    async def drive() -> Finding:
        async with Session.create(config, program) as session:
            # 5. Perform controlled local requests (own order, then a foreign one).
            own = await session.http.get(f"{base}/api/orders/1001", actor="web-api")
            other = await session.http.get(f"{base}/api/orders/1002", actor="web-api")
            assert own.status_code == 200 and other.status_code == 200
            assert b"user-b" in other.content  # a different owner came back

            # An out-of-scope target is refused before the socket.
            with pytest.raises(ScopeViolationError):
                await session.http.get("http://evil.test/", actor="web-api")

            # A sensitive path is gated until approved.
            with pytest.raises(ApprovalRequiredError):
                await session.http.get(f"{base}/api/users/1001", actor="web-api")
            ApprovalStore(config.approvals_path).grant(
                "demo-local", ApprovalCategory.USER_DATA_ACCESS, target=host,
                reason="confirm the record belongs to another user",
            )
            sensitive = await session.http.get(f"{base}/api/users/1001", actor="web-api")
            assert sensitive.status_code == 200

            # 6. Create a candidate finding.
            fbook = store.load_findings()
            finding = Finding(
                id=fbook.next_id(),
                program="demo-local",
                title="IDOR: orders endpoint ignores ownership",
                target=host,
                endpoint="/api/orders/1002",
                hypothesis_id=hyp.id,
                severity=Severity.HIGH,
                observed_result="200 returning order 1002 owned by user-b",
                expected_result="403 or 404 for an order we do not own",
                demonstrated_impact="Read another user's order via a guessable id",
            )
            store.stamp_scope(finding)
            fbook.upsert(finding)
            store.save_findings(fbook)

            # Capture evidence from the real responses (redacted on write).
            store.write_evidence_text(finding.id, "request.txt", "GET /api/orders/1002 HTTP/1.1")
            ref = store.write_evidence_text(finding.id, "response.txt", other.text)
            store.add_evidence_ref(finding, ref)

            # Two reproductions (original + independent).
            finding.reproduction_count = 2
            finding.validation.boundary_or_impact_demonstrated = True
            finding.validation.alternatives_considered = (
                "ruled out: not our own order (owner=user-b), not public (id required), "
                "not cached (distinct ids)"
            )
            finding.validation.exclusions_checked = True
            fbook.upsert(finding)
            store.save_findings(fbook)
            return finding

    finding = asyncio.run(drive())

    # 7. Validate the candidate — the gate must pass now.
    finding.state = FindingState.VALIDATING
    assert finding.can_validate(evidence_present=store.evidence_present(finding.id))
    store.set_finding_state(finding, FindingState.VALIDATED)
    fbook = store.load_findings()
    fbook.upsert(finding)
    store.save_findings(fbook)
    assert finding.state is FindingState.VALIDATED

    # 8. Generate a report draft (only possible from VALIDATED).
    path, markdown = generate_report_draft(store, finding)
    assert (config.reports_drafts_dir / f"{finding.id}.md").is_file()
    assert "## Steps to Reproduce" in markdown

    # 9. Finding ends READY_FOR_MANUAL_REVIEW; nothing was submitted.
    assert finding.state is FindingState.READY_FOR_MANUAL_REVIEW
    assert "READY_FOR_MANUAL_REVIEW" in markdown

    # The audit trail recorded allowed requests, a scope block and an approval block.
    from bugbounty_agent.core.audit import AuditDecision, AuditLog

    log = AuditLog(config.database_path, jsonl_path=None)
    try:
        counts = log.count_by_decision(program="demo-local")
    finally:
        log.close()
    assert counts.get(AuditDecision.ALLOWED, 0) >= 3
    assert counts.get(AuditDecision.BLOCKED_UNKNOWN, 0) >= 1  # evil.test is UNKNOWN
    assert counts.get(AuditDecision.BLOCKED_APPROVAL, 0) >= 1


def test_out_of_scope_request_is_never_sent(workspace) -> None:
    """Belt and braces: the fixture never sees an out-of-scope request."""
    config, host, port = workspace
    program = load_program_file(config.programs_dir / "demo-local.yaml")

    async def drive() -> None:
        async with Session.create(config, program) as session:
            with pytest.raises(ScopeViolationError):
                await session.http.get(f"http://127.0.0.2:{port}/", actor="test")

    asyncio.run(drive())
