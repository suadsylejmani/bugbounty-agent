"""CLI commands for engagement state, hypotheses, findings and reports.

Registered onto the main ``bb`` app in :mod:`bugbounty_agent.cli`. Everything
here goes through :class:`~bugbounty_agent.core.store.EngagementStore`, so
scope stamping and the validation gate are enforced no matter how a value was
typed on the command line.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from .core.approvals import ApprovalCategory, ApprovalStore
from .core.config import AppConfig
from .core.engagement import (
    EngagementState,
    Hypothesis,
    HypothesisState,
    WorkflowStage,
    hypothesis_transition_allowed,
)
from .core.errors import BugBountyAgentError
from .core.findings import Finding, FindingState, Severity
from .core.redaction import Redactor
from .core.reporting import generate_report_draft
from .core.scope import ScopeDecision
from .core.store import (
    EVIDENCE_REPRODUCTION,
    EVIDENCE_REQUEST,
    EVIDENCE_RESPONSE,
    EngagementStore,
    StateError,
)

console = Console()
err_console = Console(stderr=True)

engagement_app = typer.Typer(help="Persistent engagement state (stop/resume).", no_args_is_help=True)
hypothesis_app = typer.Typer(help="Hypotheses (IDEA … READY_FOR_REPORT).", no_args_is_help=True)
finding_app = typer.Typer(help="Findings (CANDIDATE … READY_FOR_MANUAL_REVIEW).", no_args_is_help=True)
evidence_app = typer.Typer(help="Attach evidence to a finding.", no_args_is_help=True)

# Filled in by cli.py so these commands honour --config.
_CONFIG_STATE: dict[str, Any] = {"config_path": None}

_SCOPE_STYLE = {
    ScopeDecision.IN_SCOPE: "green",
    ScopeDecision.OUT_OF_SCOPE: "red",
    ScopeDecision.UNKNOWN: "yellow",
}
_FINDING_STYLE = {
    FindingState.CANDIDATE: "cyan",
    FindingState.VALIDATING: "yellow",
    FindingState.VALIDATED: "green",
    FindingState.REJECTED: "red",
    FindingState.READY_FOR_MANUAL_REVIEW: "bold green",
}
_HYP_STYLE = {
    HypothesisState.IDEA: "dim",
    HypothesisState.INVESTIGATING: "cyan",
    HypothesisState.CANDIDATE: "yellow",
    HypothesisState.VALIDATING: "yellow",
    HypothesisState.VALIDATED: "green",
    HypothesisState.REJECTED: "red",
    HypothesisState.READY_FOR_REPORT: "bold green",
}


def _config() -> AppConfig:
    try:
        config = AppConfig.load(_CONFIG_STATE.get("config_path"))
        config.ensure_directories()
        return config
    except BugBountyAgentError as exc:
        err_console.print(f"[bold red]config error:[/] {exc}")
        raise typer.Exit(code=2) from exc


def _store() -> EngagementStore:
    return EngagementStore(_config())


def _fail(message: str) -> None:
    err_console.print(f"[bold red]{escape(message)}[/]")
    raise typer.Exit(code=2)


def _note_engagement(store: EngagementStore, message: str) -> None:
    """Record activity against the current session, if one is open."""
    state = store.load_engagement()
    if state is None:
        return
    state.touch()
    store.save_engagement(state)
    if state.current_session:
        session = store.load_session(state.current_session)
        if session is not None:
            session.record(message)
            store.save_session(session)


# ============================================================ engagement

@engagement_app.command("start")
def engagement_start(
    program: Annotated[str, typer.Argument(help="Program slug to work.")],
    target: Annotated[str | None, typer.Option("--target", "-t")] = None,
) -> None:
    """Begin (or re-point) the active engagement and open a session."""
    store = _store()
    state = store.load_engagement() or EngagementState()
    state.active_program = program
    if target:
        state.current_target = target
    if state.stage is WorkflowStage.PROGRAM:
        state.advance_to(WorkflowStage.SCOPE)
    store.save_engagement(state)
    session = store.start_session(state)
    console.print(
        Panel(
            f"program: [bold]{escape(program)}[/]\n"
            f"target:  {escape(target or state.current_target or '-')}\n"
            f"stage:   {state.stage.value}\n"
            f"session: {session.id}",
            title="[green]engagement started[/]",
        )
    )


@engagement_app.command("show")
@engagement_app.command("status")
def engagement_show() -> None:
    """Show the active engagement state (alias: status)."""
    store = _store()
    state = store.load_engagement()
    if state is None:
        console.print("[yellow]no active engagement[/] — `bb engagement start <slug>`")
        return
    _print_engagement(store, state)


@engagement_app.command("stage")
def engagement_stage(
    stage: Annotated[WorkflowStage, typer.Argument(help="New workflow stage.")],
) -> None:
    """Set the current workflow stage."""
    store = _store()
    state = store.require_engagement()
    state.advance_to(stage)
    store.save_engagement(state)
    _note_engagement(store, f"stage -> {stage.value}")
    console.print(f"stage: [bold]{stage.value}[/]")


@engagement_app.command("note")
def engagement_note(text: Annotated[str, typer.Argument(help="A session note.")]) -> None:
    """Append a session note."""
    store = _store()
    state = store.require_engagement()
    stamp = f"{state.stage.value}: {text}"
    state.session_notes.append(stamp)
    store.save_engagement(state)
    _note_engagement(store, f"note: {text}")
    console.print("[green]noted[/]")


@engagement_app.command("task")
def engagement_task(
    text: Annotated[str, typer.Argument(help="Task description.")],
    done: Annotated[bool, typer.Option("--done", help="Mark a matching task complete.")] = False,
) -> None:
    """Add a pending task, or mark one done with --done."""
    store = _store()
    state = store.require_engagement()
    if done:
        remaining = [t for t in state.pending_tasks if text.lower() not in t.lower()]
        moved = len(state.pending_tasks) - len(remaining)
        state.pending_tasks = remaining
        if moved:
            state.completed_work.append(f"task done: {text}")
        store.save_engagement(state)
        console.print(f"[green]closed {moved} task(s)[/]")
    else:
        state.pending_tasks.append(text)
        store.save_engagement(state)
        console.print("[green]task added[/]")
    _note_engagement(store, f"task {'done' if done else 'add'}: {text}")


@engagement_app.command("resume")
def engagement_resume() -> None:
    """Resume: print a briefing and open a fresh session.

    This is what Claude Code runs at the start of a session to recover where
    it left off — active program, stage, open hypotheses, findings by state,
    pending tasks and the last session's trail.
    """
    store = _store()
    state = store.load_engagement()
    if state is None:
        console.print(
            "[yellow]no active engagement to resume[/] — `bb engagement start <slug>`"
        )
        raise typer.Exit(code=1)

    _print_engagement(store, state)

    previous = store.latest_session()
    if previous is not None and previous.events:
        trail = Table(title=f"last session: {previous.id}", show_header=False)
        for event in previous.events[-8:]:
            trail.add_row(escape(event))
        console.print(trail)

    session = store.start_session(state)
    console.print(f"[green]resumed[/] — new session {session.id}")
    console.print(
        "[dim]next: verify scope before any active testing "
        "(`bb scope check`), then continue the stage above.[/]"
    )


def _print_engagement(store: EngagementStore, state: EngagementState) -> None:
    findings = store.load_findings()
    hypotheses = store.load_hypotheses()
    by_state: dict[str, int] = {}
    for finding in findings:
        by_state[finding.state.value] = by_state.get(finding.state.value, 0) + 1

    body = (
        f"program:      [bold]{escape(state.active_program or '-')}[/]\n"
        f"target:       {escape(state.current_target or '-')}\n"
        f"stage:        [bold]{state.stage.value}[/]\n"
        f"last activity:{state.last_activity.isoformat(timespec='seconds')}\n"
        f"session:      {state.current_session or '-'}"
    )
    console.print(Panel(body, title="engagement"))

    open_hyps = [h for h in hypotheses if not h.state.is_terminal]
    if open_hyps:
        table = Table(title="open hypotheses")
        table.add_column("id", style="bold")
        table.add_column("state")
        table.add_column("statement")
        for hyp in open_hyps:
            style = _HYP_STYLE[hyp.state]
            table.add_row(hyp.id, f"[{style}]{hyp.state.value}[/]", escape(hyp.statement[:70]))
        console.print(table)

    if len(findings):
        summary = ", ".join(f"{state_}={n}" for state_, n in sorted(by_state.items()))
        console.print(f"findings: {summary}")

    if state.pending_tasks:
        table = Table(title="pending tasks", show_header=False)
        for task in state.pending_tasks:
            table.add_row(escape(task))
        console.print(table)

    if state.session_notes:
        recent = state.session_notes[-5:]
        console.print(Panel("\n".join(f"- {escape(n)}" for n in recent), title="recent notes"))


# ============================================================ hypotheses

@hypothesis_app.command("create")
def hypothesis_create(
    statement: Annotated[str, typer.Argument(help="The falsifiable claim.")],
    program: Annotated[str | None, typer.Option("--program", "-p")] = None,
    target: Annotated[str | None, typer.Option("--target", "-t")] = None,
    endpoint: Annotated[str | None, typer.Option("--endpoint", "-e")] = None,
    test_plan: Annotated[str | None, typer.Option("--test", help="Least-invasive test.")] = None,
    refuted_if: Annotated[str | None, typer.Option("--refuted-if")] = None,
    rationale: Annotated[str | None, typer.Option("--rationale")] = None,
) -> None:
    """Create a hypothesis in state IDEA."""
    store = _store()
    program = program or _active_program(store)
    book = store.load_hypotheses()
    hyp = Hypothesis(
        id=book.next_id(),
        program=program,
        statement=statement,
        target=target,
        endpoint=endpoint,
        test_plan=test_plan,
        refuted_if=refuted_if,
        rationale=rationale,
    )
    book.upsert(hyp)
    store.save_hypotheses(book)
    _link_hypothesis(store, hyp.id, add=True)
    _note_engagement(store, f"hypothesis {hyp.id} created")
    console.print(f"[green]created[/] {hyp.id} [dim](IDEA)[/]")


@hypothesis_app.command("update")
def hypothesis_update(
    hypothesis_id: Annotated[str, typer.Argument()],
    statement: Annotated[str | None, typer.Option("--statement")] = None,
    target: Annotated[str | None, typer.Option("--target", "-t")] = None,
    endpoint: Annotated[str | None, typer.Option("--endpoint", "-e")] = None,
    test_plan: Annotated[str | None, typer.Option("--test")] = None,
    refuted_if: Annotated[str | None, typer.Option("--refuted-if")] = None,
    rationale: Annotated[str | None, typer.Option("--rationale")] = None,
    state: Annotated[HypothesisState | None, typer.Option("--state", help="Transition state.")] = None,
    note: Annotated[str | None, typer.Option("--note")] = None,
) -> None:
    """Update fields and/or transition a hypothesis."""
    store = _store()
    book = store.load_hypotheses()
    try:
        hyp = book.get(hypothesis_id)
    except KeyError as exc:
        _fail(str(exc))
    if statement is not None:
        hyp.statement = statement
    if target is not None:
        hyp.target = target
    if endpoint is not None:
        hyp.endpoint = endpoint
    if test_plan is not None:
        hyp.test_plan = test_plan
    if refuted_if is not None:
        hyp.refuted_if = refuted_if
    if rationale is not None:
        hyp.rationale = rationale
    if note:
        hyp.notes.append(note)
    if state is not None:
        if not hypothesis_transition_allowed(hyp.state, state):
            _fail(f"illegal transition {hyp.state.value} -> {state.value}")
        hyp.state = state
        if state.is_terminal:
            _link_hypothesis(store, hyp.id, add=False)
    hyp.touch()
    book.upsert(hyp)
    store.save_hypotheses(book)
    _note_engagement(store, f"hypothesis {hyp.id} updated ({hyp.state.value})")
    console.print(f"[green]updated[/] {hyp.id} [dim]({hyp.state.value})[/]")


@hypothesis_app.command("list")
def hypothesis_list(
    program: Annotated[str | None, typer.Option("--program", "-p")] = None,
    state: Annotated[HypothesisState | None, typer.Option("--state")] = None,
) -> None:
    """List hypotheses."""
    store = _store()
    book = store.load_hypotheses()
    rows = [
        h for h in book
        if (program is None or h.program == program) and (state is None or h.state is state)
    ]
    if not rows:
        console.print("[yellow]no hypotheses[/]")
        return
    table = Table(title="hypotheses")
    table.add_column("id", style="bold")
    table.add_column("program")
    table.add_column("state")
    table.add_column("statement")
    for hyp in rows:
        style = _HYP_STYLE[hyp.state]
        table.add_row(hyp.id, hyp.program, f"[{style}]{hyp.state.value}[/]", escape(hyp.statement[:70]))
    console.print(table)


@hypothesis_app.command("show")
def hypothesis_show(hypothesis_id: Annotated[str, typer.Argument()]) -> None:
    """Show a hypothesis in full."""
    store = _store()
    book = store.load_hypotheses()
    try:
        hyp = book.get(hypothesis_id)
    except KeyError as exc:
        _fail(str(exc))
    style = _HYP_STYLE[hyp.state]
    body = (
        f"[bold]{escape(hyp.statement)}[/]\n\n"
        f"program:    {escape(hyp.program)}\n"
        f"state:      [{style}]{hyp.state.value}[/]\n"
        f"target:     {escape(hyp.target or '-')}\n"
        f"endpoint:   {escape(hyp.endpoint or '-')}\n"
        f"test plan:  {escape(hyp.test_plan or '-')}\n"
        f"refuted if: {escape(hyp.refuted_if or '-')}\n"
        f"finding:    {hyp.finding_id or '-'}\n"
        f"updated:    {hyp.updated_at.isoformat(timespec='seconds')}"
    )
    console.print(Panel(body, title=hyp.id))
    if hyp.notes:
        console.print(Panel("\n".join(f"- {escape(n)}" for n in hyp.notes), title="notes"))


def _link_hypothesis(store: EngagementStore, hyp_id: str, *, add: bool) -> None:
    state = store.load_engagement()
    if state is None:
        return
    if add and hyp_id not in state.current_hypotheses:
        state.current_hypotheses.append(hyp_id)
    if not add and hyp_id in state.current_hypotheses:
        state.current_hypotheses.remove(hyp_id)
    store.save_engagement(state)


def _active_program(store: EngagementStore) -> str:
    state = store.load_engagement()
    if state is None or not state.active_program:
        _fail("no --program given and no active engagement; start one first")
    return state.active_program  # type: ignore[return-value]


# ============================================================ findings

@finding_app.command("create")
def finding_create(
    title: Annotated[str, typer.Argument(help="Short factual title.")],
    program: Annotated[str | None, typer.Option("--program", "-p")] = None,
    target: Annotated[str | None, typer.Option("--target", "-t")] = None,
    endpoint: Annotated[str | None, typer.Option("--endpoint", "-e")] = None,
    hypothesis: Annotated[str | None, typer.Option("--hypothesis", help="Hypothesis id.")] = None,
    severity: Annotated[Severity, typer.Option("--severity")] = Severity.UNTRIAGED,
    account_role: Annotated[str | None, typer.Option("--role")] = None,
    summary: Annotated[str | None, typer.Option("--summary")] = None,
) -> None:
    """Create a finding in state CANDIDATE. Scope is stamped by the engine."""
    store = _store()
    program = program or _active_program(store)
    book = store.load_findings()
    finding = Finding(
        id=book.next_id(),
        program=program,
        title=title,
        target=target,
        endpoint=endpoint,
        hypothesis_id=hypothesis,
        severity=severity,
        account_role=account_role,
        summary=summary,
    )
    store.stamp_scope(finding)
    store.ensure_evidence_dir(finding.id)
    store.write_evidence_metadata(finding)
    book.upsert(finding)
    store.save_findings(book)

    if hypothesis:
        hbook = store.load_hypotheses()
        try:
            hyp = hbook.get(hypothesis)
            hyp.finding_id = finding.id
            hyp.touch()
            hbook.upsert(hyp)
            store.save_hypotheses(hbook)
        except KeyError:
            console.print(f"[yellow]note: hypothesis {hypothesis} not found; left unlinked[/]")

    _note_engagement(store, f"finding {finding.id} created")
    style = _SCOPE_STYLE[finding.scope_status]
    console.print(
        f"[green]created[/] {finding.id} [dim](CANDIDATE)[/] "
        f"scope=[{style}]{finding.scope_status.value}[/]"
    )
    if finding.scope_status is not ScopeDecision.IN_SCOPE:
        console.print(
            f"[yellow]warning:[/] target is {finding.scope_status.value}; "
            "this finding cannot be validated until it is IN_SCOPE"
        )


@finding_app.command("update")
def finding_update(
    finding_id: Annotated[str, typer.Argument()],
    title: Annotated[str | None, typer.Option("--title")] = None,
    target: Annotated[str | None, typer.Option("--target", "-t")] = None,
    endpoint: Annotated[str | None, typer.Option("--endpoint", "-e")] = None,
    severity: Annotated[Severity | None, typer.Option("--severity")] = None,
    cwe: Annotated[str | None, typer.Option("--cwe")] = None,
    summary: Annotated[str | None, typer.Option("--summary")] = None,
    payload: Annotated[str | None, typer.Option("--payload")] = None,
    observed: Annotated[str | None, typer.Option("--observed")] = None,
    expected: Annotated[str | None, typer.Option("--expected")] = None,
    demonstrated_impact: Annotated[str | None, typer.Option("--demonstrated-impact")] = None,
    theoretical_impact: Annotated[str | None, typer.Option("--theoretical-impact")] = None,
    remediation: Annotated[str | None, typer.Option("--remediation")] = None,
    role: Annotated[str | None, typer.Option("--role")] = None,
    prerequisite: Annotated[list[str] | None, typer.Option("--prerequisite", help="Repeatable.")] = None,
    step: Annotated[list[str] | None, typer.Option("--step", help="Reproduction step; repeatable.")] = None,
    note: Annotated[str | None, typer.Option("--note")] = None,
    reproduced: Annotated[bool, typer.Option("--reproduced", help="Increment reproduction count.")] = False,
    # validation attestations
    alternatives: Annotated[str | None, typer.Option("--alternatives", help="Alternative explanations considered.")] = None,
    boundary_demonstrated: Annotated[bool | None, typer.Option("--boundary-demonstrated/--no-boundary-demonstrated")] = None,
    exclusions_checked: Annotated[bool | None, typer.Option("--exclusions-checked/--no-exclusions-checked")] = None,
    independent: Annotated[bool | None, typer.Option("--independent/--not-independent")] = None,
    rescope: Annotated[bool, typer.Option("--rescope", help="Re-stamp scope from the engine.")] = False,
) -> None:
    """Update a finding's fields, impact, reproduction count and validation record."""
    store = _store()
    book = store.load_findings()
    try:
        finding = book.get(finding_id)
    except KeyError as exc:
        _fail(str(exc))

    redactor = Redactor()
    if title is not None:
        finding.title = title
    if target is not None:
        finding.target = target
    if endpoint is not None:
        finding.endpoint = endpoint
    if severity is not None:
        finding.severity = severity
    if cwe is not None:
        finding.weakness_cwe = cwe
    if summary is not None:
        finding.summary = summary
    if payload is not None:
        finding.payload = redactor.text(payload)
    if observed is not None:
        finding.observed_result = observed
    if expected is not None:
        finding.expected_result = expected
    if demonstrated_impact is not None:
        finding.demonstrated_impact = demonstrated_impact
    if theoretical_impact is not None:
        finding.theoretical_impact = theoretical_impact
    if remediation is not None:
        finding.remediation = remediation
    if role is not None:
        finding.account_role = role
    if prerequisite:
        finding.prerequisites.extend(prerequisite)
    if step:
        finding.reproduction_steps.extend(step)
    if note:
        finding.notes.append(note)
    if reproduced:
        finding.reproduction_count += 1
    if alternatives is not None:
        finding.validation.alternatives_considered = alternatives
    if boundary_demonstrated is not None:
        finding.validation.boundary_or_impact_demonstrated = boundary_demonstrated
    if exclusions_checked is not None:
        finding.validation.exclusions_checked = exclusions_checked
    if independent is not None:
        finding.validation.independent = independent
    if rescope or target is not None or endpoint is not None:
        store.stamp_scope(finding)

    finding.touch()
    book.upsert(finding)
    store.save_findings(book)
    store.write_evidence_metadata(finding)
    _note_engagement(store, f"finding {finding.id} updated")
    console.print(f"[green]updated[/] {finding.id}")


@finding_app.command("state")
def finding_state(
    finding_id: Annotated[str, typer.Argument()],
    target_state: Annotated[FindingState, typer.Argument(help="New state.")],
    by: Annotated[str | None, typer.Option("--by", help="Who is validating.")] = None,
) -> None:
    """Transition a finding. VALIDATED enforces the validation gate."""
    store = _store()
    book = store.load_findings()
    try:
        finding = book.get(finding_id)
    except KeyError as exc:
        _fail(str(exc))
    if target_state is FindingState.VALIDATED and by:
        finding.validation.validated_by = by
    try:
        store.set_finding_state(finding, target_state)
    except StateError as exc:
        err_console.print(Panel(escape(str(exc)), title="[bold red]blocked[/]", border_style="red"))
        raise typer.Exit(code=1) from exc
    book.upsert(finding)
    store.save_findings(book)
    store.write_evidence_metadata(finding)
    _note_engagement(store, f"finding {finding.id} -> {target_state.value}")
    style = _FINDING_STYLE[finding.state]
    console.print(f"{finding.id}: [{style}]{finding.state.value}[/]")


@finding_app.command("list")
def finding_list(
    program: Annotated[str | None, typer.Option("--program", "-p")] = None,
    state: Annotated[FindingState | None, typer.Option("--state")] = None,
) -> None:
    """List findings."""
    store = _store()
    book = store.load_findings()
    rows = [
        f for f in book
        if (program is None or f.program == program) and (state is None or f.state is state)
    ]
    if not rows:
        console.print("[yellow]no findings[/]")
        return
    table = Table(title="findings")
    table.add_column("id", style="bold")
    table.add_column("program")
    table.add_column("severity")
    table.add_column("scope")
    table.add_column("state")
    table.add_column("title")
    for f in rows:
        sstyle = _SCOPE_STYLE[f.scope_status]
        fstyle = _FINDING_STYLE[f.state]
        table.add_row(
            f.id, f.program, f.severity.value,
            f"[{sstyle}]{f.scope_status.value}[/]",
            f"[{fstyle}]{f.state.value}[/]",
            escape((f.title or "-")[:50]),
        )
    console.print(table)


@finding_app.command("show")
def finding_show(finding_id: Annotated[str, typer.Argument()]) -> None:
    """Show a finding in full, including its validation gate."""
    store = _store()
    book = store.load_findings()
    try:
        finding = book.get(finding_id)
    except KeyError as exc:
        _fail(str(exc))

    sstyle = _SCOPE_STYLE[finding.scope_status]
    fstyle = _FINDING_STYLE[finding.state]
    body = (
        f"[bold]{escape(finding.title or '(untitled)')}[/]\n\n"
        f"program:   {escape(finding.program)}\n"
        f"state:     [{fstyle}]{finding.state.value}[/]\n"
        f"severity:  {finding.severity.value}\n"
        f"scope:     [{sstyle}]{finding.scope_status.value}[/]\n"
        f"target:    {escape(finding.target or '-')}\n"
        f"endpoint:  {escape(finding.endpoint or '-')}\n"
        f"role:      {escape(finding.account_role or '-')}\n"
        f"hypothesis:{finding.hypothesis_id or '-'}\n"
        f"reproduced:{finding.reproduction_count}x\n"
        f"evidence:  {len(finding.evidence_refs)} ref(s)\n"
        f"report:    {finding.report_path or '-'}"
    )
    console.print(Panel(body, title=finding.id))

    for label, value in (
        ("summary", finding.summary),
        ("observed", finding.observed_result),
        ("expected", finding.expected_result),
        ("demonstrated impact", finding.demonstrated_impact),
        ("theoretical impact", finding.theoretical_impact),
    ):
        if value:
            console.print(f"[dim]{label}:[/] {escape(value)}")

    blockers = finding.validation_blockers(evidence_present=store.evidence_present(finding.id))
    if finding.state in (FindingState.VALIDATED, FindingState.READY_FOR_MANUAL_REVIEW):
        console.print("[green]validation gate: passed[/]")
    elif blockers:
        table = Table(title="validation gate — blockers", border_style="yellow")
        table.add_column("must be satisfied before VALIDATED")
        for reason in blockers:
            table.add_row(escape(reason))
        console.print(table)
    else:
        console.print("[green]validation gate: all requirements met — may move to VALIDATED[/]")


# ============================================================ evidence

@evidence_app.command("attach")
def evidence_attach(
    finding_id: Annotated[str, typer.Argument()],
    request: Annotated[Path | None, typer.Option("--request", help="Request capture file.")] = None,
    response: Annotated[Path | None, typer.Option("--response", help="Response capture file.")] = None,
    reproduction: Annotated[Path | None, typer.Option("--reproduction", help="reproduction.md.")] = None,
    screenshot: Annotated[list[Path] | None, typer.Option("--screenshot", help="Image; repeatable.")] = None,
    file: Annotated[list[Path] | None, typer.Option("--file", help="Other artifact; repeatable.")] = None,
    request_text: Annotated[str | None, typer.Option("--request-text", help="Inline request text.")] = None,
    response_text: Annotated[str | None, typer.Option("--response-text", help="Inline response text.")] = None,
    redact_pii: Annotated[bool, typer.Option("--redact-pii", help="Also redact emails/PII in text.")] = False,
    extra: Annotated[list[str] | None, typer.Option("--redact", help="Extra literal to scrub; repeatable.")] = None,
) -> None:
    """Attach evidence to a finding under evidence/<finding-id>/.

    Text captures are redacted (Authorization, cookies, tokens, keys,
    passwords, and — with --redact-pii — emails). Binary artifacts are copied
    verbatim; the operator is responsible for what an image captures.
    """
    store = EngagementStore(_config(), redactor=Redactor(redact_pii=redact_pii, extra=tuple(extra or ())))
    book = store.load_findings()
    try:
        finding = book.get(finding_id)
    except KeyError as exc:
        _fail(str(exc))

    added: list[str] = []

    def _text_from(path: Path | None, inline: str | None) -> str | None:
        if inline is not None:
            return inline
        if path is not None:
            if not path.is_file():
                _fail(f"file not found: {path}")
            return path.read_text(encoding="utf-8", errors="replace")
        return None

    request_body = _text_from(request, request_text)
    if request_body is not None:
        ref = store.write_evidence_text(finding.id, EVIDENCE_REQUEST, request_body)
        store.add_evidence_ref(finding, ref)
        finding.request = store.redactor.text(request_body)[:4000]
        added.append(ref)

    response_body = _text_from(response, response_text)
    if response_body is not None:
        ref = store.write_evidence_text(finding.id, EVIDENCE_RESPONSE, response_body)
        store.add_evidence_ref(finding, ref)
        finding.response = store.redactor.text(response_body)[:4000]
        added.append(ref)

    if reproduction is not None:
        body = _text_from(reproduction, None)
        assert body is not None
        ref = store.write_evidence_text(finding.id, EVIDENCE_REPRODUCTION, body)
        store.add_evidence_ref(finding, ref)
        added.append(ref)

    for image in screenshot or []:
        if not image.is_file():
            _fail(f"file not found: {image}")
        ref = store.attach_evidence_file(finding.id, image, subdir="screenshots")
        store.add_evidence_ref(finding, ref)
        added.append(ref)

    for artifact in file or []:
        if not artifact.is_file():
            _fail(f"file not found: {artifact}")
        ref = store.attach_evidence_file(finding.id, artifact)
        store.add_evidence_ref(finding, ref)
        added.append(ref)

    if not added:
        _fail("nothing to attach; pass --request/--response/--reproduction/--screenshot/--file")

    finding.touch()
    book.upsert(finding)
    store.save_findings(book)
    store.write_evidence_metadata(finding)
    _note_engagement(store, f"evidence attached to {finding.id}: {', '.join(added)}")
    console.print(f"[green]attached[/] {len(added)} item(s) to {finding.id}:")
    for ref in added:
        console.print(f"  evidence/{escape(ref)}")


# ============================================================ approvals

approve_app = typer.Typer(help="Manual approval gates.", no_args_is_help=True)


@approve_app.command("grant")
def approve_grant(
    program: Annotated[str, typer.Argument(help="Program slug.")],
    category: Annotated[ApprovalCategory, typer.Option("--category", help="What is being approved.")],
    reason: Annotated[str, typer.Option("--reason", help="Why it is safe to proceed.")],
    target: Annotated[str, typer.Option("--target", help="Host, or * for any.")] = "*",
    by: Annotated[str, typer.Option("--by")] = "operator",
    expires_min: Annotated[int | None, typer.Option("--expires-min", help="Expiry in minutes.")] = None,
    session: Annotated[bool, typer.Option("--session", help="Reusable for the session (not one-shot).")] = False,
) -> None:
    """Grant a manual approval so a gated action may proceed."""
    store = ApprovalStore(_config().approvals_path)
    record = store.grant(
        program, category, target=target, reason=reason, granted_by=by,
        one_shot=not session, expires_minutes=expires_min,
    )
    _note_engagement(EngagementStore(_config()), f"approval granted {record.id} ({category.value})")
    console.print(
        Panel(
            f"id:       {record.id}\n"
            f"program:  {escape(program)}\n"
            f"category: [bold]{category.value}[/]\n"
            f"target:   {escape(target)}\n"
            f"scope:    {'session (reusable)' if session else 'one-shot'}"
            + (f", expires in {expires_min}m" if expires_min else ""),
            title="[green]approval granted[/]",
        )
    )


@approve_app.command("list")
def approve_list(
    program: Annotated[str | None, typer.Option("--program", "-p")] = None,
) -> None:
    """List active approvals."""
    store = ApprovalStore(_config().approvals_path)
    active = store.active(program)
    if not active:
        console.print("[yellow]no active approvals[/]")
        return
    table = Table(title="active approvals")
    table.add_column("id", style="bold")
    table.add_column("program")
    table.add_column("category")
    table.add_column("target")
    table.add_column("kind")
    table.add_column("reason", style="dim")
    for record in active:
        kind = "one-shot" if record.one_shot else "session"
        table.add_row(
            record.id, record.program, record.category.value,
            escape(record.target), kind, escape(record.reason[:40]),
        )
    console.print(table)


@approve_app.command("revoke")
def approve_revoke(approval_id: Annotated[str, typer.Argument()]) -> None:
    """Revoke an approval by id."""
    store = ApprovalStore(_config().approvals_path)
    if store.revoke(approval_id):
        console.print(f"[green]revoked[/] {approval_id}")
    else:
        _fail(f"no approval {approval_id}")


# ============================================================ finding validate

def finding_validate(
    finding_id: Annotated[str, typer.Argument()],
    by: Annotated[str, typer.Option("--by")] = "validation",
) -> None:
    """Attempt to validate a finding, stepping through VALIDATING as needed.

    A convenience over ``finding state``: it moves a CANDIDATE to VALIDATING
    first, then to VALIDATED, and prints the gate's blockers if it refuses.
    """
    store = _store()
    book = store.load_findings()
    try:
        finding = book.get(finding_id)
    except KeyError as exc:
        _fail(str(exc))
    if finding.state is FindingState.CANDIDATE:
        store.set_finding_state(finding, FindingState.VALIDATING)
    if finding.state is not FindingState.VALIDATING:
        _fail(f"{finding.id} is {finding.state.value}; cannot validate from here")
    finding.validation.validated_by = by
    try:
        store.set_finding_state(finding, FindingState.VALIDATED)
    except StateError as exc:
        book.upsert(finding)
        store.save_findings(book)
        err_console.print(Panel(escape(str(exc)), title="[bold red]not validated[/]", border_style="red"))
        raise typer.Exit(code=1) from exc
    book.upsert(finding)
    store.save_findings(book)
    store.write_evidence_metadata(finding)
    _note_engagement(store, f"finding {finding.id} VALIDATED")
    console.print(f"{finding.id}: [green]VALIDATED[/]")


# ============================================================ report command

def report_command(
    finding_id: Annotated[str, typer.Argument()],
    show: Annotated[bool, typer.Option("--show", help="Print the draft after writing.")] = False,
) -> None:
    """Generate a report draft from a VALIDATED finding (never before)."""
    store = _store()
    book = store.load_findings()
    try:
        finding = book.get(finding_id)
    except KeyError as exc:
        _fail(str(exc))
    try:
        path, markdown = generate_report_draft(store, finding)
    except StateError as exc:
        err_console.print(Panel(escape(str(exc)), title="[bold red]blocked[/]", border_style="red"))
        raise typer.Exit(code=1) from exc
    book.upsert(finding)
    store.save_findings(book)
    store.write_evidence_metadata(finding)
    _note_engagement(store, f"report draft generated for {finding.id}")
    console.print(
        Panel(
            f"draft:  {escape(path)}\n"
            f"state:  [bold green]{finding.state.value}[/]\n\n"
            "A human reviews and decides whether to submit. Report submission and\n"
            "public disclosure are manual and gated — nothing was submitted.",
            title="[green]report draft ready[/]",
        )
    )
    if show:
        console.print(markdown)


# ============================================================ plural groups

# `findings` / `hypotheses` mirror the singular groups for the read commands,
# and add `findings validate`. Same functions, no duplicated logic.
findings_app = typer.Typer(help="Findings (list/show/validate).", no_args_is_help=True)
findings_app.command("list")(finding_list)
findings_app.command("show")(finding_show)
findings_app.command("validate")(finding_validate)

hypotheses_app = typer.Typer(help="Hypotheses (list/show).", no_args_is_help=True)
hypotheses_app.command("list")(hypothesis_list)
hypotheses_app.command("show")(hypothesis_show)
