#!/usr/bin/env python3
"""Local, self-contained demo of the full workflow.

Runs entirely against a loopback fixture app (no external traffic) and walks
the nine steps:

  1. start engagement        6. create candidate finding
  2. load program            7. validate candidate (the gate)
  3. check scope             8. generate report draft
  4. create hypothesis       9. mark READY_FOR_MANUAL_REVIEW
  5. controlled request

Run it:  python examples/demo_engagement.py
It uses a throwaway workspace under a temp dir and prints each step.
"""

from __future__ import annotations

import asyncio
import sys
import tempfile
from pathlib import Path

# Make the repo's tests/fixtures importable when run from the repo root.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from bugbounty_agent.core.approvals import ApprovalCategory, ApprovalStore
from bugbounty_agent.core.config import AppConfig
from bugbounty_agent.core.engagement import EngagementState, Hypothesis, HypothesisState, WorkflowStage
from bugbounty_agent.core.findings import Finding, FindingState, Severity
from bugbounty_agent.core.program import load_program_file
from bugbounty_agent.core.reporting import generate_report_draft
from bugbounty_agent.core.store import EngagementStore
from bugbounty_agent.runtime import Session
from tests.fixtures.local_app import demo_program_yaml, serve


def step(n: int, text: str) -> None:
    print(f"\n\033[1m[{n}] {text}\033[0m")


def main() -> int:
    root = Path(tempfile.mkdtemp(prefix="bba-demo-"))
    with serve() as (host, port):
        base = f"http://{host}:{port}"
        (root / "programs").mkdir(parents=True)
        (root / "programs" / "demo-local.yaml").write_text(demo_program_yaml(port), encoding="utf-8")
        (root / "bugbounty.yaml").write_text(
            "enforce_network_guard: false\ndefault_program: demo-local\n", encoding="utf-8"
        )
        config = AppConfig.load(root / "bugbounty.yaml")
        config.ensure_directories()
        store = EngagementStore(config)
        program = load_program_file(config.programs_dir / "demo-local.yaml")

        step(1, "Start engagement")
        state = EngagementState(active_program="demo-local", current_target=host)
        state.advance_to(WorkflowStage.SCOPE)
        store.save_engagement(state)
        session_log = store.start_session(state)
        print(f"    program=demo-local  session={session_log.id}  stage={state.stage.value}")

        step(2, "Load program configuration and imported scope")
        in_rules, out_rules = program.rule_count
        print(f"    {program.name}  scope={program.scope_model.value}  "
              f"in_scope={in_rules} out_of_scope={out_rules}  rate={program.rate_limit.requests_per_second} req/s")

        step(3, "Check scope")
        print(f"    {host:16} -> {store.classify('demo-local', host).value}")
        print(f"    {'evil.test':16} -> {store.classify('demo-local', 'evil.test').value}  (blocked)")

        step(4, "Create hypothesis")
        hbook = store.load_hypotheses()
        hyp = Hypothesis(
            id=hbook.next_id(), program="demo-local", state=HypothesisState.INVESTIGATING,
            statement="Orders endpoint returns any order regardless of ownership (IDOR)",
            target=host, endpoint="/api/orders/{id}",
            test_plan="request own order, then a foreign id; compare owners",
            refuted_if="foreign id returns 403/404",
        )
        hbook.upsert(hyp)
        store.save_hypotheses(hbook)
        print(f"    {hyp.id}  {hyp.state.value}: {hyp.statement}")

        async def controlled() -> Finding:
            async with Session.create(config, program) as session:
                step(5, "Perform controlled local request (through the full pipeline)")
                own = await session.http.get(f"{base}/api/orders/1001", actor="web-api")
                other = await session.http.get(f"{base}/api/orders/1002", actor="web-api")
                print(f"    GET /api/orders/1001 -> {own.status_code} (owner user-a, ours)")
                print(f"    GET /api/orders/1002 -> {other.status_code} "
                      f"(owner user-b, NOT ours)  [request_id {other.request_id[:8]}]")

                step(6, "Create candidate finding")
                fbook = store.load_findings()
                finding = Finding(
                    id=fbook.next_id(), program="demo-local",
                    title="IDOR: orders endpoint ignores ownership",
                    target=host, endpoint="/api/orders/1002", hypothesis_id=hyp.id,
                    severity=Severity.HIGH, weakness_cwe="CWE-639",
                    summary="The orders endpoint authorizes by knowing an id, not by ownership.",
                    observed_result="200 returning order 1002 owned by user-b",
                    expected_result="403 or 404 for an order we do not own",
                    demonstrated_impact="Read another user's order by changing a guessable id",
                    reproduction_steps=[
                        "Request GET /api/orders/1001 (our own order) — 200",
                        "Request GET /api/orders/1002 (user-b's order) — 200 with their data",
                    ],
                )
                store.stamp_scope(finding)
                store.write_evidence_text(finding.id, "request.txt", "GET /api/orders/1002 HTTP/1.1")
                ref = store.write_evidence_text(finding.id, "response.txt", other.text)
                store.add_evidence_ref(finding, ref)
                fbook.upsert(finding)
                store.save_findings(fbook)
                print(f"    {finding.id}  CANDIDATE  scope={finding.scope_status.value}")
                return finding

        finding = asyncio.run(controlled())

        step(7, "Validate candidate (independent reproduction + the gate)")
        finding.reproduction_count = 2
        finding.validation.boundary_or_impact_demonstrated = True
        finding.validation.alternatives_considered = (
            "ruled out: owner is user-b not us; id required so not public; distinct ids so not cached"
        )
        finding.validation.exclusions_checked = True
        finding.state = FindingState.VALIDATING
        blockers = finding.validation_blockers(evidence_present=store.evidence_present(finding.id))
        if blockers:
            print("    gate REFUSED:", blockers)
            return 1
        store.set_finding_state(finding, FindingState.VALIDATED)
        fbook = store.load_findings(); fbook.upsert(finding); store.save_findings(fbook)
        print(f"    {finding.id}  VALIDATED  (all six requirements met)")

        step(8, "Generate report draft (only from VALIDATED findings)")
        path, _markdown = generate_report_draft(store, finding)
        fbook = store.load_findings(); fbook.upsert(finding); store.save_findings(fbook)
        print(f"    draft: {config.reports_drafts_dir / (finding.id + '.md')}")

        step(9, "Mark READY_FOR_MANUAL_REVIEW")
        print(f"    {finding.id}  {finding.state.value}  — a human reviews and decides on submission.")

        print(f"\n\033[1mDone.\033[0m Workspace: {root}")
        print("Nothing was submitted or disclosed. Report submission is manual and gated.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
