"""Tool registry.

Agents are given capabilities by name rather than importing modules directly,
so the set of things an agent can do is inspectable and auditable.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class Tool:
    """A named capability an agent may invoke."""

    name: str
    description: str
    handler: Callable[..., Any]
    network: bool = False

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        return self.handler(*args, **kwargs)


class ToolRegistry:
    """A small, explicit name -> :class:`Tool` mapping."""

    def __init__(self) -> None:
        self._tools: dict[str, Tool] = {}

    def register(self, tool: Tool) -> Tool:
        if tool.name in self._tools:
            raise ValueError(f"tool {tool.name!r} is already registered")
        self._tools[tool.name] = tool
        return tool

    def add(
        self,
        name: str,
        description: str,
        handler: Callable[..., Any],
        *,
        network: bool = False,
    ) -> Tool:
        return self.register(
            Tool(name=name, description=description, handler=handler, network=network)
        )

    def get(self, name: str) -> Tool:
        try:
            return self._tools[name]
        except KeyError:
            known = ", ".join(sorted(self._tools)) or "<none>"
            raise KeyError(f"unknown tool {name!r}; registered: {known}") from None

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and name in self._tools

    def __iter__(self) -> Iterator[Tool]:
        return iter(self._tools.values())

    def __len__(self) -> int:
        return len(self._tools)

    @property
    def names(self) -> list[str]:
        return sorted(self._tools)
