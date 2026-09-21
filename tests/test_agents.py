"""Agents and workflows run only through the controlled client."""

from __future__ import annotations

from collections.abc import Callable

from bugbounty_agent.agents import AgentContext, ProbeAgent
from bugbounty_agent.core.audit import AuditDecision, AuditLog
from bugbounty_agent.tools.http_client import ControlledHTTPClient
from bugbounty_agent.workflows import SequentialWorkflow, WorkflowStep

from .conftest import ExplodingTransport, RecordingTransport

Factory = Callable[..., ControlledHTTPClient]


def context(client: ControlledHTTPClient, audit: AuditLog) -> AgentContext:
    return AgentContext(program=client.program, http=client, audit=audit)


async def test_probe_agent_fetches_an_in_scope_url(
    make_client: Factory, audit: AuditLog
) -> None:
    transport = RecordingTransport(body=b"hello world")
    client = make_client(transport=transport)
    async with client:
        result = await ProbeAgent(context(client, audit)).run(
            url="https://api.example.com/v1/status"
        )

    assert result.ok is True
    assert result.requests_made == 1
    assert result.data["status_code"] == 200
    assert result.data["bytes"] == len(b"hello world")
    assert transport.call_count == 1


async def test_probe_agent_cannot_escape_scope(
    make_client: Factory, audit: AuditLog
) -> None:
    client = make_client(transport=ExplodingTransport())
    async with client:
        result = await ProbeAgent(context(client, audit)).run(url="https://unlisted.test/")

    assert result.ok is False
    assert "blocked" in result.summary
    assert audit.recent(1)[0]["decision"] == AuditDecision.BLOCKED_UNKNOWN


async def test_sequential_workflow_runs_steps_and_audits_them(
    make_client: Factory, audit: AuditLog
) -> None:
    transport = RecordingTransport()
    client = make_client(transport=transport)
    workflow = SequentialWorkflow(
        context(client, audit),
        steps=[
            WorkflowStep(ProbeAgent, {"url": "https://api.example.com/v1/a"}, name="probe-a"),
            WorkflowStep(ProbeAgent, {"url": "https://status.example.com/"}, name="probe-blocked"),
        ],
    )
    async with client:
        result = await workflow.run()

    assert result.ok is False              # one step was blocked
    assert len(result.steps) == 2
    assert result.requests_made == 1
    assert transport.call_count == 1

    events = [row["event"] for row in audit.recent(20)]
    assert "workflow.start" in events
    assert "workflow.finish" in events
