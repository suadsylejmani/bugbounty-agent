"""Workflows: ordered compositions of agents.

A workflow owns sequencing and bookkeeping. It has no privileges of its own --
every step runs an agent, and every agent goes through the controlled client.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, ClassVar

from pydantic import BaseModel, ConfigDict, Field

from ..agents.base import AgentContext, AgentResult, BaseAgent


@dataclass(frozen=True, slots=True)
class WorkflowStep:
    """One agent invocation with its keyword arguments."""

    agent: type[BaseAgent]
    kwargs: dict[str, Any] = field(default_factory=dict)
    name: str | None = None

    @property
    def label(self) -> str:
        return self.name or self.agent.name


class WorkflowResult(BaseModel):
    """Aggregate outcome of a workflow run."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    workflow: str
    program: str
    ok: bool
    steps: tuple[AgentResult, ...] = ()
    data: dict[str, Any] = Field(default_factory=dict)

    @property
    def requests_made(self) -> int:
        return sum(step.requests_made for step in self.steps)


class Workflow(ABC):
    """Base class for workflows."""

    name: ClassVar[str] = "workflow"
    description: ClassVar[str] = ""

    def __init__(self, context: AgentContext) -> None:
        self.context = context

    @abstractmethod
    async def run(self, **kwargs: Any) -> WorkflowResult:
        """Execute the workflow."""


class SequentialWorkflow(Workflow):
    """Run a fixed list of steps in order, auditing each transition."""

    name = "sequential"

    def __init__(self, context: AgentContext, steps: Sequence[WorkflowStep]) -> None:
        super().__init__(context)
        self.steps = tuple(steps)

    async def run(self, *, stop_on_failure: bool = False, **kwargs: Any) -> WorkflowResult:
        program = self.context.program.slug
        audit = self.context.audit
        audit.log(
            "workflow.start",
            self.name,
            program=program,
            reason=f"{len(self.steps)} step(s)",
            details={"steps": [step.label for step in self.steps]},
        )

        results: list[AgentResult] = []
        ok = True
        for step in self.steps:
            agent = step.agent(self.context)
            audit.log(
                "workflow.step",
                self.name,
                program=program,
                action=step.label,
                reason="step starting",
            )
            result = await agent.run(**{**step.kwargs, **kwargs})
            results.append(result)
            ok = ok and result.ok
            if not result.ok and stop_on_failure:
                break

        audit.log(
            "workflow.finish",
            self.name,
            program=program,
            reason="ok" if ok else "completed with failures",
            details={"steps_run": len(results), "ok": ok},
        )
        return WorkflowResult(
            workflow=self.name, program=program, ok=ok, steps=tuple(results)
        )
