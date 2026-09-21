"""A minimal reference agent.

``ProbeAgent`` performs one ordinary GET through the controlled client and
reports what came back. It exists to exercise the pipeline end to end and to
show the shape a real agent takes. It performs no security testing.
"""

from __future__ import annotations

from typing import Any

from ..core.errors import RequestBlockedError
from .base import AgentResult, BaseAgent


class ProbeAgent(BaseAgent):
    """Fetch a single in-scope URL and summarize the response."""

    name = "probe"
    description = "Fetch one in-scope URL through the controlled HTTP client."

    async def run(self, url: str = "", **kwargs: Any) -> AgentResult:
        if not url:
            raise ValueError("ProbeAgent requires a 'url' argument")

        try:
            response = await self.http.get(url, actor=self.name, note="probe")
        except RequestBlockedError as exc:
            # The block is already in the audit log; surface it as a result
            # rather than an exception so workflows can keep going.
            return self.result(
                ok=False,
                summary=f"blocked: {exc}",
                data={"url": url, "blocked_reason": exc.reason, "decision": exc.decision},
            )

        return self.result(
            ok=True,
            summary=f"{response.status_code} {url} ({response.size} bytes)",
            requests_made=1,
            data={
                "url": url,
                "status_code": response.status_code,
                "bytes": response.size,
                "elapsed_ms": round(response.elapsed_ms, 2),
                "server": response.headers.get("server"),
                "content_type": response.headers.get("content-type"),
                "evidence_ref": response.evidence_ref,
            },
        )
