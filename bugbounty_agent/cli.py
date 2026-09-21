"""Typer CLI for bugbounty-agent.

Entry point: ``bb`` (``bba`` is kept as an alias). Everything the CLI does
goes through the same engines the agents use -- there is no privileged back
door here, and no program-specific behaviour: a program's scope, rules and
rate budget live entirely in ``programs/<slug>/``, never in this file.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.markdown import Markdown
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from . import __version__
from .core.audit import AuditDecision, AuditLog
from .core.config import AppConfig
from .core.errors import BugBountyAgentError, RequestBlockedError
from .core.halt import HaltCondition, SessionHalt
from .core.program import Program, ProgramRegistry
from .core.rules import Rule, RuleEnforcement
from .core.scope import ScopeDecision, ScopeEngine
from .runtime import Session
from .statecli import (
    approve_app,
    engagement_app,
    evidence_app,
    finding_app,
    findings_app,
    hypothesis_app,
    hypotheses_app,
    report_command,
)
from . import statecli

console = Console()
err_console = Console(stderr=True)

app = typer.Typer(
    name="bb",
    help="Local, scope-enforced harness for authorized bug bounty research.",
    no_args_is_help=True,
    add_completion=False,
)
programs_app = typer.Typer(help="Inspect configured programs.", no_args_is_help=True)
program_app = typer.Typer(help="Inspect a single program.", no_args_is_help=True)
scope_app = typer.Typer(help="Evaluate targets against program scope.", no_args_is_help=True)
rules_app = typer.Typer(help="Inspect rules of engagement.", no_args_is_help=True)
halt_app = typer.Typer(help="Inspect and manage the stop-testing switch.", no_args_is_help=True)
audit_app = typer.Typer(help="Read the audit trail.", no_args_is_help=True)
app.add_typer(programs_app, name="programs")
app.add_typer(program_app, name="program")
app.add_typer(scope_app, name="scope")
app.add_typer(rules_app, name="rules")
app.add_typer(halt_app, name="halt")
app.add_typer(audit_app, name="audit")
app.add_typer(engagement_app, name="engagement")
app.add_typer(hypothesis_app, name="hypothesis")
app.add_typer(hypotheses_app, name="hypotheses")
app.add_typer(finding_app, name="finding")
app.add_typer(findings_app, name="findings")
app.add_typer(evidence_app, name="evidence")
app.add_typer(approve_app, name="approve")
# `report` is a single command (`bb report <id>`), not a group.
app.command("report")(report_command)

_DECISION_STYLE: dict[ScopeDecision, str] = {
    ScopeDecision.IN_SCOPE: "bold green",
    ScopeDecision.OUT_OF_SCOPE: "bold red",
    ScopeDecision.UNKNOWN: "bold yellow",
}
_ENFORCEMENT_STYLE: dict[RuleEnforcement, str] = {
    RuleEnforcement.AUTOMATIC: "green",
    RuleEnforcement.HALT: "magenta",
    RuleEnforcement.ADVISORY: "yellow",
}
_PLACEHOLDER = "REPLACE"

_STATE: dict[str, Any] = {"config_path": None}


# ---------------------------------------------------------------- helpers

def _config() -> AppConfig:
    try:
        return AppConfig.load(_STATE.get("config_path"))
    except BugBountyAgentError as exc:
        err_console.print(f"[bold red]config error:[/] {exc}")
        raise typer.Exit(code=2) from exc


def _registry(config: AppConfig) -> ProgramRegistry:
    try:
        return ProgramRegistry.load(config.programs_dir)
    except BugBountyAgentError as exc:
        err_console.print(f"[bold red]program error:[/] {exc}")
        raise typer.Exit(code=2) from exc


def _program(config: AppConfig, slug: str) -> Program:
    try:
        return _registry(config).get(slug)
    except BugBountyAgentError as exc:
        err_console.print(f"[bold red]{exc}[/]")
        raise typer.Exit(code=2) from exc


def _placeholder_warnings(program: Program) -> list[str]:
    """Unfilled TODOs that would send unattributable traffic."""
    warnings: list[str] = []
    handle = program.researcher_handle
    if not handle or _PLACEHOLDER in handle.upper():
        warnings.append("researcher_handle is not set in program.yaml")
    for key, value in program.policy.required_headers.items():
        if _PLACEHOLDER in value.upper():
            warnings.append(f"required header {key} still holds a placeholder value")
    return warnings


def _warn_placeholders(program: Program) -> None:
    warnings = _placeholder_warnings(program)
    if warnings:
        body = "\n".join(f"- {warning}" for warning in warnings)
        console.print(
            Panel(body, title="[bold yellow]unfinished configuration[/]", border_style="yellow")
        )


def _selected_programs(config: AppConfig, slug: str | None) -> list[Program]:
    """Explicit --program, else the configured default, else every program."""
    registry = _registry(config)
    if slug:
        return [_program(config, slug)]
    if config.default_program:
        return [_program(config, config.default_program)]
    return sorted(registry, key=lambda item: item.slug)


@app.callback()
def main(
    config: Annotated[
        Path | None, typer.Option("--config", "-c", help="Path to bugbounty.yaml.")
    ] = None,
) -> None:
    _STATE["config_path"] = config
    # The state/hypothesis/finding/report/evidence commands live in statecli
    # and read the same --config value from there.
    statecli._CONFIG_STATE["config_path"] = config


@app.command()
def version() -> None:
    """Print the version."""
    console.print(f"bugbounty-agent {__version__}")


@app.command()
def init() -> None:
    """Create the runtime directories and the SQLite audit database."""
    config = _config()
    config.ensure_directories()
    AuditLog(config.database_path, jsonl_path=config.audit_jsonl_path).close()
    table = Table(title="initialized", show_header=False, box=None)
    for label, path in (
        ("root", config.root),
        ("programs", config.programs_dir),
        ("state", config.state_dir),
        ("halts", config.halts_dir),
        ("evidence", config.evidence_dir),
        ("reports", config.reports_dir),
        ("database", config.database_path),
    ):
        table.add_row(f"[dim]{label}[/]", str(path))
    console.print(table)


# --------------------------------------------------------------- programs

@programs_app.command("list")
def programs_list() -> None:
    """List every configured program."""
    config = _config()
    registry = _registry(config)
    if not len(registry):
        console.print(f"[yellow]no programs found in {config.programs_dir}[/]")
        raise typer.Exit(code=0)

    table = Table(title=f"programs ({config.programs_dir})")
    table.add_column("slug", style="bold")
    table.add_column("name")
    table.add_column("platform")
    table.add_column("status")
    table.add_column("scope")
    table.add_column("in", justify="right")
    table.add_column("out", justify="right")
    table.add_column("req/s", justify="right")
    table.add_column("max", justify="right")
    table.add_column("rules", justify="right")
    for program in sorted(registry, key=lambda item: item.slug):
        in_rules, out_rules = program.rule_count
        limit = program.rate_limit
        ceiling = limit.hard_max_requests_per_second
        halted = SessionHalt(program.slug, directory=config.halts_dir).tripped
        status = program.status.value + (" · HALTED" if halted else "")
        status_style = "red" if halted else "green" if program.is_active else "yellow"
        table.add_row(
            program.slug,
            program.name,
            program.platform,
            f"[{status_style}]{status}[/]",
            program.scope_model.value,
            str(in_rules),
            str(out_rules),
            f"{limit.requests_per_second:g}",
            f"{ceiling:g}" if ceiling else "-",
            str(len(program.rules)),
        )
    console.print(table)


def _show_program(slug: str, assets: bool, limit: int) -> None:
    config = _config()
    program = _program(config, slug)
    in_rules, out_rules = program.rule_count

    console.print(
        Panel(
            f"[bold]{escape(program.name)}[/]\n"
            f"platform:   {escape(program.platform)}   status: {program.status.value}   "
            f"scope: {program.scope_model.value}\n"
            f"policy:     {program.policy_url or '-'}\n"
            f"researcher: {program.researcher_handle or '[yellow]not set[/]'}\n"
            f"source:     {program.source_path or '-'}",
            title=program.slug,
        )
    )
    _warn_placeholders(program)

    halt = SessionHalt(program.slug, directory=config.halts_dir)
    if halt.tripped and halt.record is not None:
        record = halt.record
        console.print(
            Panel(
                f"condition: [bold]{record.condition.label}[/]\n"
                f"detail:    {escape(record.detail)}\n"
                f"tripped:   {record.tripped_at.isoformat()} by {record.actor}\n\n"
                f"Every request is refused until this is cleared.",
                title="[bold red]TESTING HALTED[/]",
                border_style="red",
            )
        )

    summary = Table(title="scope", show_header=False)
    summary.add_row("[dim]model[/]", program.scope_model.value)
    summary.add_row("[dim]in-scope rules[/]", str(in_rules))
    summary.add_row("[dim]out-of-scope rules[/]", str(out_rules))
    defaults = program.scope.defaults
    if not defaults.is_empty:
        summary.add_row("[dim]default schemes[/]", ", ".join(defaults.schemes) or "-")
        summary.add_row(
            "[dim]default ports[/]", ", ".join(str(p) for p in defaults.ports) or "-"
        )
    summary.add_row("[dim]unlisted assets[/]", "[bold yellow]UNKNOWN -> blocked[/]")
    if program.scope_source:
        summary.add_row("[dim]source[/]", escape(program.scope_source.strip()))
    console.print(summary)

    if assets:
        table = Table(title=f"scope rules (showing up to {limit} of each)")
        table.add_column("decision")
        table.add_column("rule")
        for rule in program.scope.out_of_scope[:limit]:
            table.add_row("[bold red]OUT_OF_SCOPE[/]", escape(rule.describe()))
        if out_rules > limit:
            table.add_row("[dim]...[/]", f"[dim]{out_rules - limit} more[/]")
        for rule in program.scope.in_scope[:limit]:
            table.add_row("[bold green]IN_SCOPE[/]", escape(rule.describe()))
        if in_rules > limit:
            table.add_row("[dim]...[/]", f"[dim]{in_rules - limit} more[/]")
        console.print(table)

    if program.external_assets:
        table = Table(title="external assets (not testable by this harness)")
        table.add_column("type")
        table.add_column("identifier")
        table.add_column("note", style="dim")
        for asset in program.external_assets:
            table.add_row(escape(asset.type), escape(asset.identifier), escape(asset.note or ""))
        console.print(table)

    policy = program.policy
    policy_table = Table(title="request constraints", show_header=False)
    for label, value in (
        ("allowed_methods", ", ".join(policy.allowed_methods)),
        ("allowed_schemes", ", ".join(policy.allowed_schemes)),
        ("allowed_ports", ", ".join(str(port) for port in policy.allowed_ports)),
        ("max_request_body_bytes", str(policy.max_request_body_bytes)),
        ("max_response_bytes", str(policy.max_response_bytes or "-")),
        ("blocked_path_patterns", str(len(policy.blocked_path_patterns))),  # patterns are regex
        ("block_private_networks", str(policy.block_private_networks)),
        ("follow_redirects", str(policy.follow_redirects)),
        ("required_headers", escape(", ".join(policy.required_headers) or "-")),
    ):
        policy_table.add_row(f"[dim]{label}[/]", value)
    console.print(policy_table)

    limits = program.rate_limit
    limit_table = Table(title="rate limit", show_header=False)
    for label, value in (
        ("requests_per_second", f"{limits.requests_per_second:g}"),
        (
            "hard_max_requests_per_second",
            f"{limits.hard_max_requests_per_second:g}"
            if limits.hard_max_requests_per_second
            else "-",
        ),
        ("burst", str(limits.burst)),
        ("per_host_requests_per_second", str(limits.per_host_requests_per_second or "-")),
        ("max_concurrent_requests", str(limits.max_concurrent_requests)),
        ("max_requests_per_day", str(limits.max_requests_per_day or "-")),
        ("max_wait_seconds", f"{limits.max_wait_seconds:g}"),
    ):
        limit_table.add_row(f"[dim]{label}[/]", value)
    console.print(limit_table)

    if len(program.rules):
        counts = Table(title=f"rules of engagement ({len(program.rules)})", show_header=False)
        for enforcement in RuleEnforcement:
            matching = program.rules.by_enforcement(enforcement)
            if matching:
                style = _ENFORCEMENT_STYLE[enforcement]
                counts.add_row(f"[{style}]{enforcement.value}[/]", str(len(matching)))
        counts.add_row("[dim]detail[/]", f"bb rules show {program.slug}")
        console.print(counts)


@programs_app.command("show")
def programs_show(
    slug: Annotated[str, typer.Argument(help="Program slug.")],
    assets: Annotated[bool, typer.Option("--assets", "-a", help="List scope rules.")] = False,
    limit: Annotated[int, typer.Option("--limit", help="Max rules to list.")] = 25,
) -> None:
    """Show one program's scope, constraints and rate budget."""
    _show_program(slug, assets, limit)


@program_app.command("show")
def program_show(
    slug: Annotated[str, typer.Argument(help="Program slug.")],
    assets: Annotated[bool, typer.Option("--assets", "-a", help="List scope rules.")] = False,
    limit: Annotated[int, typer.Option("--limit", help="Max rules to list.")] = 25,
) -> None:
    """Show one program's scope, constraints and rate budget."""
    _show_program(slug, assets, limit)


# ------------------------------------------------------------------ scope

@scope_app.command("check")
def scope_check(
    args: Annotated[list[str], typer.Argument(help="[PROGRAM] TARGET... — see below.")],
    program: Annotated[
        str | None,
        typer.Option("--program", "-p", help="Program slug (default: all, or default_program)."),
    ] = None,
) -> None:
    """Evaluate targets against program scope.

    Two forms are accepted:

    * ``bb scope check <program> <target>...`` — the first argument is treated
      as the program when it is a known slug and at least one target follows.
    * ``bb scope check <target>...`` (optionally ``-p <program>``) — targets
      only; with no program selected they are checked against every
      configured program.

    Exits 0 only when every target is IN_SCOPE.
    """
    config = _config()
    registry = _registry(config)

    targets = list(args)
    if program is None and len(args) >= 2 and args[0] in registry:
        program = args[0]
        targets = args[1:]

    selected = _selected_programs(config, program)
    if not selected:
        err_console.print("[bold red]no programs configured[/]")
        raise typer.Exit(code=2)

    multi = len(selected) > 1
    title = "scope check" if multi else f"scope check: {selected[0].slug}"
    table = Table(title=title)
    if multi:
        table.add_column("program", style="bold")
    table.add_column("target")
    table.add_column("decision")
    table.add_column("rule")
    table.add_column("reason", style="dim")

    engines = [(item, ScopeEngine(item.scope)) for item in selected]
    all_allowed = True

    for target in targets:
        decisions: list[ScopeDecision] = []
        for item, engine in engines:
            evaluation = engine.evaluate(target)
            decisions.append(evaluation.decision)
            if multi and evaluation.decision is ScopeDecision.UNKNOWN:
                continue  # in multi-program mode, only show programs that know it
            style = _DECISION_STYLE[evaluation.decision]
            row = [
                escape(target),
                f"[{style}]{evaluation.decision.value}[/]",
                escape(evaluation.matched_rule or "-"),
                escape(evaluation.reason),
            ]
            table.add_row(*([item.slug, *row] if multi else row))

        allowed = (
            ScopeDecision.IN_SCOPE in decisions
            and ScopeDecision.OUT_OF_SCOPE not in decisions
        )
        if not allowed:
            all_allowed = False
            if multi and ScopeDecision.IN_SCOPE not in decisions:
                table.add_row(
                    "[dim]-[/]",
                    escape(target),
                    f"[{_DECISION_STYLE[ScopeDecision.UNKNOWN]}]UNKNOWN[/]",
                    "-",
                    "no configured program lists this target",
                )

    console.print(table)
    if not all_allowed:
        raise typer.Exit(code=1)


@scope_app.command("list")
def scope_list(
    program: Annotated[str, typer.Argument(help="Program slug.")],
    limit: Annotated[int, typer.Option("--limit", help="Max rules to show per side.")] = 100,
) -> None:
    """List a program's in-scope and out-of-scope rules."""
    prog = _program(_config(), program)
    in_rules, out_rules = prog.rule_count
    console.print(
        f"[bold]{prog.slug}[/] — scope model [bold]{prog.scope_model.value}[/]; "
        f"{in_rules} in scope, {out_rules} excluded. "
        "Anything not listed is [yellow]UNKNOWN[/] and blocked."
    )
    table = Table(title="scope rules")
    table.add_column("decision")
    table.add_column("rule")
    table.add_column("note", style="dim")
    for rule in prog.scope.out_of_scope[:limit]:
        table.add_row("[bold red]OUT_OF_SCOPE[/]", escape(rule.describe()), escape(rule.note or ""))
    if out_rules > limit:
        table.add_row("[dim]...[/]", f"[dim]{out_rules - limit} more excluded[/]", "")
    for rule in prog.scope.in_scope[:limit]:
        table.add_row("[bold green]IN_SCOPE[/]", escape(rule.describe()), escape(rule.note or ""))
    if in_rules > limit:
        table.add_row("[dim]...[/]", f"[dim]{in_rules - limit} more in scope[/]", "")
    console.print(table)


@scope_app.command("show")
def scope_show(
    program: Annotated[str, typer.Argument(help="Program slug.")],
    asset: Annotated[str, typer.Argument(help="A host or URL to classify.")],
) -> None:
    """Show how one asset classifies, and which rule decides it."""
    prog = _program(_config(), program)
    evaluation = ScopeEngine(prog.scope).evaluate(asset)
    style = _DECISION_STYLE[evaluation.decision]
    console.print(
        Panel(
            f"asset:    {escape(asset)}\n"
            f"host:     {escape(evaluation.host or '-')}\n"
            f"decision: [{style}]{evaluation.decision.value}[/]\n"
            f"rule:     {escape(evaluation.matched_rule or '-')}\n"
            f"reason:   {escape(evaluation.reason)}\n\n"
            + (
                "[green]Active testing is permitted for this asset.[/]"
                if evaluation.is_allowed
                else "[yellow]Active testing is blocked. Only IN_SCOPE assets may be tested.[/]"
            ),
            title=f"{prog.slug}: scope",
            border_style=style,
        )
    )


# ------------------------------------------------------------------ rules

def _rule_panel(rule: Rule) -> Panel:
    style = _ENFORCEMENT_STYLE[rule.enforcement]
    mechanisms = (
        "\n".join(f"  - {escape(item)}" for item in rule.enforced_by) or "  [yellow]none[/]"
    )
    return Panel(
        f"[bold]{escape(rule.title)}[/]\n"
        f"category: {escape(rule.category)}   "
        f"enforcement: [{style}]{rule.enforcement.value}[/]\n\n"
        f"{escape(rule.description.strip())}\n\n"
        f"[dim]enforced by:[/]\n{mechanisms}",
        title=escape(rule.id),
        border_style=style,
    )


@rules_app.command("show")
def rules_show(
    slug: Annotated[str, typer.Argument(help="Program slug.")],
    rule_id: Annotated[
        str | None, typer.Option("--rule", "-r", help="Show one rule in full.")
    ] = None,
    verbose: Annotated[
        bool, typer.Option("--verbose", "-v", help="Show every rule in full.")
    ] = False,
) -> None:
    """Show a program's rules of engagement and how each one is enforced."""
    program = _program(_config(), slug)
    ruleset = program.rules

    if not len(ruleset):
        console.print(f"[yellow]{program.slug} declares no rules of engagement[/]")
        raise typer.Exit(code=0)

    if rule_id:
        try:
            console.print(_rule_panel(ruleset.get(rule_id)))
        except KeyError as exc:
            err_console.print(f"[bold red]{exc}[/]")
            raise typer.Exit(code=2) from exc
        return

    if ruleset.summary:
        console.print(
            Panel(escape(ruleset.summary.strip()), title=f"{program.slug}: rules of engagement")
        )

    if verbose:
        for rule in ruleset:
            console.print(_rule_panel(rule))
    else:
        table = Table(title=f"rules of engagement ({len(ruleset)})")
        table.add_column("id", style="bold")
        table.add_column("rule")
        table.add_column("category")
        table.add_column("enforcement")
        table.add_column("enforced by", style="dim")
        for rule in ruleset:
            style = _ENFORCEMENT_STYLE[rule.enforcement]
            table.add_row(
                escape(rule.id),
                escape(rule.title),
                escape(rule.category),
                f"[{style}]{rule.enforcement.value}[/]",
                escape("\n".join(rule.enforced_by)) or "[yellow]nothing mechanical[/]",
            )
        console.print(table)

    advisory = ruleset.advisory
    if advisory:
        body = "\n".join(f"- {escape(rule.title)}" for rule in advisory)
        console.print(
            Panel(
                f"{body}\n\n"
                "No code path enforces these. They constrain the researcher, not\n"
                "the harness -- mechanical silence is not permission.",
                title="[bold yellow]advisory only[/]",
                border_style="yellow",
            )
        )

    if ruleset.halt_conditions:
        conditions = ", ".join(condition.label for condition in ruleset.halt_conditions)
        console.print(
            Panel(
                f"Stop testing on: {conditions}.\n\n"
                f"Trip with:  bb halt trip {program.slug} --condition <c> --detail '...'\n"
                f"Inspect:    bb halt show {program.slug}",
                title="[bold magenta]stop conditions[/]",
                border_style="magenta",
            )
        )

    if program.policy_document and program.policy_document.is_file():
        console.print(f"[dim]full policy: {program.policy_document}[/]")


@rules_app.command("policy")
def rules_policy(slug: Annotated[str, typer.Argument(help="Program slug.")]) -> None:
    """Render a program's policy.md."""
    program = _program(_config(), slug)
    document = program.policy_document
    if document is None or not document.is_file():
        console.print(f"[yellow]{program.slug} has no policy document[/]")
        raise typer.Exit(code=0)
    console.print(Markdown(document.read_text(encoding="utf-8")))


# ------------------------------------------------------------------- halt

@halt_app.command("show")
def halt_show(slug: Annotated[str, typer.Argument(help="Program slug.")]) -> None:
    """Show whether testing is halted. Exits 1 when it is."""
    config = _config()
    program = _program(config, slug)
    halt = SessionHalt(program.slug, directory=config.halts_dir)
    record = halt.record
    if record is None:
        console.print(f"[green]{program.slug}: testing is not halted[/]")
        return
    console.print(
        Panel(
            f"condition: [bold]{record.condition.value}[/] ({record.condition.label})\n"
            f"detail:    {escape(record.detail)}\n"
            f"target:    {record.target or '-'}\n"
            f"tripped:   {record.tripped_at.isoformat()} by {record.actor}\n"
            f"file:      {halt.path}",
            title=f"[bold red]{program.slug}: TESTING HALTED[/]",
            border_style="red",
        )
    )
    raise typer.Exit(code=1)


@halt_app.command("trip")
def halt_trip(
    slug: Annotated[str, typer.Argument(help="Program slug.")],
    condition: Annotated[HaltCondition, typer.Option("--condition", help="Why testing stops.")],
    detail: Annotated[str, typer.Option("--detail", help="What you found.")],
    actor: Annotated[str, typer.Option("--actor", help="Who is stopping.")] = "operator",
) -> None:
    """Stop testing for a program. Sticky across restarts."""
    config = _config()
    config.ensure_directories()
    program = _program(config, slug)
    halt = SessionHalt(program.slug, directory=config.halts_dir)
    record = halt.trip(condition, detail=detail, actor=actor)

    log = AuditLog(config.database_path, jsonl_path=config.audit_jsonl_path)
    try:
        log.log(
            "halt.tripped",
            actor,
            program=program.slug,
            decision=AuditDecision.BLOCKED_HALTED,
            reason=f"{record.condition.value}: {record.detail}",
            details={"condition": record.condition.value},
        )
    finally:
        log.close()

    console.print(
        Panel(
            f"condition: [bold]{record.condition.value}[/]\n"
            f"detail:    {escape(record.detail)}\n\n"
            f"Every request for {program.slug} is now refused.\n"
            f"Clear with: bb halt clear {program.slug} --reason '...'",
            title="[bold red]TESTING HALTED[/]",
            border_style="red",
        )
    )


@halt_app.command("clear")
def halt_clear(
    slug: Annotated[str, typer.Argument(help="Program slug.")],
    reason: Annotated[str, typer.Option("--reason", help="Why it is safe to resume.")],
    actor: Annotated[str, typer.Option("--actor", help="Who is resuming.")] = "operator",
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Skip the confirmation.")] = False,
) -> None:
    """Lift a halt and resume testing. Explicit and audited."""
    config = _config()
    program = _program(config, slug)
    halt = SessionHalt(program.slug, directory=config.halts_dir)
    if not halt.tripped:
        console.print(f"[green]{program.slug}: testing is not halted[/]")
        return

    record = halt.record
    assert record is not None
    if not yes:
        console.print(
            Panel(
                f"condition: [bold]{record.condition.label}[/]\n"
                f"detail:    {escape(record.detail)}\n"
                f"tripped:   {record.tripped_at.isoformat()} by {record.actor}",
                title="[bold red]about to resume testing[/]",
                border_style="red",
            )
        )
        typer.confirm(f"Resume testing {program.slug}?", abort=True)

    halt.clear()
    log = AuditLog(config.database_path, jsonl_path=config.audit_jsonl_path)
    try:
        log.log(
            "halt.cleared",
            actor,
            program=program.slug,
            decision=AuditDecision.INFO,
            reason=reason,
            details={
                "cleared_condition": record.condition.value,
                "original_detail": record.detail,
            },
        )
    finally:
        log.close()
    console.print(f"[green]{program.slug}: halt cleared[/] ({reason})")


# ------------------------------------------------------------------ fetch

@app.command()
def fetch(
    slug: Annotated[str, typer.Argument(help="Program slug.")],
    url: Annotated[str, typer.Argument(help="URL to fetch.")],
    method: Annotated[str, typer.Option("--method", "-X", help="HTTP method.")] = "GET",
    show_body: Annotated[
        bool, typer.Option("--show-body", help="Print the first 2000 bytes of the body.")
    ] = False,
) -> None:
    """Send one request through the full controlled pipeline."""
    config = _config()
    program = _program(config, slug)

    async def run() -> int:
        async with Session.create(config, program) as session:
            try:
                response = await session.http.request(method, url, actor="cli")
            except RequestBlockedError as exc:
                err_console.print(
                    Panel(
                        f"{exc}\n\n[dim]reason:[/] {exc.reason}",
                        title=f"[bold red]BLOCKED ({exc.decision})[/]",
                    )
                )
                return 1
            except BugBountyAgentError as exc:
                err_console.print(f"[bold red]request failed:[/] {exc}")
                return 1

            console.print(
                Panel(
                    f"[bold]{response.status_code}[/] {response.method} {response.url}\n"
                    f"bytes: {response.size}   "
                    f"elapsed: {response.elapsed_ms:.1f}ms   "
                    f"waited: {response.waited_ms:.1f}ms\n"
                    f"evidence: {response.evidence_ref or '-'}",
                    title="[bold green]ALLOWED[/]",
                )
            )
            if show_body:
                console.print(response.text[:2000])
            return 0

    raise typer.Exit(code=asyncio.run(run()))


# ------------------------------------------------------------------ audit

@audit_app.command("tail")
def audit_tail(
    limit: Annotated[int, typer.Option("--limit", "-n", help="Rows to show.")] = 20,
    program: Annotated[
        str | None, typer.Option("--program", "-p", help="Filter by program slug.")
    ] = None,
) -> None:
    """Show the most recent audit events."""
    config = _config()
    log = AuditLog(config.database_path, jsonl_path=None)
    try:
        rows = log.recent(limit, program=program)
    finally:
        log.close()

    if not rows:
        console.print("[yellow]audit log is empty[/]")
        return

    table = Table(title=f"audit tail ({config.database_path})")
    table.add_column("id", justify="right")
    table.add_column("ts", style="dim")
    table.add_column("event")
    table.add_column("actor")
    table.add_column("decision")
    table.add_column("target")
    for row in rows:
        decision = row.get("decision") or "-"
        style = "green" if decision == "allowed" else "red" if "blocked" in decision else "dim"
        table.add_row(
            str(row["id"]),
            str(row["ts"]).replace("T", " ")[:19],
            row["event"],
            row["actor"],
            f"[{style}]{decision}[/]",
            escape((row.get("target") or "-")[:60]),
        )
    console.print(table)


@audit_app.command("stats")
def audit_stats(
    program: Annotated[
        str | None, typer.Option("--program", "-p", help="Filter by program slug.")
    ] = None,
) -> None:
    """Count audit events by decision."""
    config = _config()
    log = AuditLog(config.database_path, jsonl_path=None)
    try:
        counts = log.count_by_decision(program=program)
        total = log.count()
    finally:
        log.close()

    table = Table(title="audit decisions")
    table.add_column("decision")
    table.add_column("count", justify="right")
    for decision, count in sorted(counts.items()):
        table.add_row(decision, str(count))
    table.add_row("[bold]total[/]", f"[bold]{total}[/]")
    console.print(table)


if __name__ == "__main__":  # pragma: no cover
    app()
