"""Typer CLI for bugbounty-agent.

Entry point: ``bba``. Everything the CLI does goes through the same engines
the agents use -- there is no privileged back door here.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from . import __version__
from .core.audit import AuditLog
from .core.config import AppConfig
from .core.errors import BugBountyAgentError, RequestBlockedError
from .core.program import Program, ProgramRegistry
from .core.scope import ScopeDecision
from .runtime import Session

console = Console()
err_console = Console(stderr=True)

app = typer.Typer(
    name="bba",
    help="Local, scope-enforced harness for authorized bug bounty research.",
    no_args_is_help=True,
    add_completion=False,
)
programs_app = typer.Typer(help="Inspect configured programs.", no_args_is_help=True)
scope_app = typer.Typer(help="Evaluate targets against a program's scope.", no_args_is_help=True)
audit_app = typer.Typer(help="Read the audit trail.", no_args_is_help=True)
app.add_typer(programs_app, name="programs")
app.add_typer(scope_app, name="scope")
app.add_typer(audit_app, name="audit")

_DECISION_STYLE: dict[ScopeDecision, str] = {
    ScopeDecision.IN_SCOPE: "bold green",
    ScopeDecision.OUT_OF_SCOPE: "bold red",
    ScopeDecision.UNKNOWN: "bold yellow",
}

_STATE: dict[str, Any] = {"config_path": None}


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


@app.callback()
def main(
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to bugbounty.yaml.", exists=False),
    ] = None,
) -> None:
    _STATE["config_path"] = config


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
        ("evidence", config.evidence_dir),
        ("reports", config.reports_dir),
        ("database", config.database_path),
    ):
        table.add_row(f"[dim]{label}[/]", str(path))
    console.print(table)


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
    table.add_column("in", justify="right")
    table.add_column("out", justify="right")
    table.add_column("rps", justify="right")
    for program in sorted(registry, key=lambda item: item.slug):
        in_rules, out_rules = program.rule_count
        status_style = "green" if program.is_active else "yellow"
        table.add_row(
            program.slug,
            program.name,
            program.platform,
            f"[{status_style}]{program.status.value}[/]",
            str(in_rules),
            str(out_rules),
            f"{program.rate_limit.requests_per_second:g}",
        )
    console.print(table)


@programs_app.command("show")
def programs_show(slug: Annotated[str, typer.Argument(help="Program slug.")]) -> None:
    """Show one program's scope, policy and rate budget."""
    program = _program(_config(), slug)

    console.print(
        Panel(
            f"[bold]{program.name}[/]\n"
            f"platform: {program.platform}   status: {program.status.value}\n"
            f"policy:   {program.policy_url or '-'}\n"
            f"contact:  {program.contact or '-'}",
            title=program.slug,
        )
    )

    scope_table = Table(title="scope")
    scope_table.add_column("decision")
    scope_table.add_column("rule")
    scope_table.add_column("note", style="dim")
    for rule in program.scope.out_of_scope:
        scope_table.add_row("[bold red]OUT_OF_SCOPE[/]", rule.describe(), rule.note or "")
    for rule in program.scope.in_scope:
        scope_table.add_row("[bold green]IN_SCOPE[/]", rule.describe(), rule.note or "")
    console.print(scope_table)

    policy_table = Table(title="policy", show_header=False)
    policy = program.policy
    for label, value in (
        ("allowed_methods", ", ".join(policy.allowed_methods)),
        ("allowed_schemes", ", ".join(policy.allowed_schemes)),
        ("allowed_ports", ", ".join(str(port) for port in policy.allowed_ports)),
        ("blocked_paths", ", ".join(policy.blocked_path_patterns) or "-"),
        ("block_private_networks", str(policy.block_private_networks)),
        ("resolve_dns", str(policy.resolve_dns)),
        ("max_request_body_bytes", str(policy.max_request_body_bytes)),
        ("follow_redirects", str(policy.follow_redirects)),
    ):
        policy_table.add_row(f"[dim]{label}[/]", value)
    console.print(policy_table)

    limit = program.rate_limit
    limit_table = Table(title="rate limit", show_header=False)
    for label, value in (
        ("requests_per_second", f"{limit.requests_per_second:g}"),
        ("burst", str(limit.burst)),
        ("per_host_requests_per_second", str(limit.per_host_requests_per_second or "-")),
        ("per_host_burst", str(limit.per_host_burst or "-")),
        ("min_interval_seconds", f"{limit.min_interval_seconds:g}"),
        ("max_requests_per_day", str(limit.max_requests_per_day or "-")),
        ("max_wait_seconds", f"{limit.max_wait_seconds:g}"),
    ):
        limit_table.add_row(f"[dim]{label}[/]", value)
    console.print(limit_table)


@scope_app.command("check")
def scope_check(
    slug: Annotated[str, typer.Argument(help="Program slug.")],
    targets: Annotated[list[str], typer.Argument(help="Hosts or URLs to evaluate.")],
) -> None:
    """Evaluate targets. Exit code 0 only if every target is IN_SCOPE."""
    from .core.scope import ScopeEngine

    program = _program(_config(), slug)
    engine = ScopeEngine(program.scope)

    table = Table(title=f"scope check: {program.slug}")
    table.add_column("target")
    table.add_column("decision")
    table.add_column("rule")
    table.add_column("reason", style="dim")

    all_allowed = True
    for target in targets:
        evaluation = engine.evaluate(target)
        all_allowed = all_allowed and evaluation.is_allowed
        style = _DECISION_STYLE[evaluation.decision]
        table.add_row(
            target,
            f"[{style}]{evaluation.decision.value}[/]",
            evaluation.matched_rule or "-",
            evaluation.reason,
        )
    console.print(table)
    if not all_allowed:
        raise typer.Exit(code=1)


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
            (row.get("target") or "-")[:60],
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
