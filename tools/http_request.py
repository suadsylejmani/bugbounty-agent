#!/usr/bin/env python3
"""One controlled HTTP request through the full pipeline.

    python tools/http_request.py <program> <url> [-X METHOD] [--sensitive]
                                 [--attach FINDING-ID]

The request passes: halt -> scope -> policy -> approval gate -> rate limit ->
request -> evidence -> audit. A refusal at any gate means no packet left the
machine; the reason is printed and the exit code is non-zero.

This is the ONLY tool here that performs an HTTP request, and it does so via
ControlledHTTPClient — there is no raw path to the network.
"""

from __future__ import annotations

import argparse
import asyncio

from bugbounty_agent.core.errors import RequestBlockedError
from bugbounty_agent.core.redaction import redact_headers
from bugbounty_agent.runtime import Session

from _common import add_config_arg, emit, fail, load_config, load_program


async def _run(config, program, args) -> int:
    async with Session.create(config, program) as session:
        try:
            response = await session.http.request(
                args.method.upper(), args.url, actor=args.actor
            )
        except RequestBlockedError as exc:
            emit(
                {
                    "ok": False,
                    "blocked": True,
                    "decision": exc.decision,
                    "reason": exc.reason,
                    "message": str(exc),
                    "details": exc.details,
                }
            )
            return 1

        result = {
            "ok": True,
            "request_id": response.request_id,
            "status_code": response.status_code,
            "method": response.method,
            "url": response.url,
            "bytes": response.size,
            "elapsed_ms": round(response.elapsed_ms, 1),
            "waited_ms": round(response.waited_ms, 1),
            "headers": redact_headers(response.headers),
            "evidence_ref": response.evidence_ref,
        }
        if args.attach:
            store = session  # evidence already written under evidence/<program>/;
            # to attach to a finding, write request/response into its evidence dir
            from bugbounty_agent.core.store import EngagementStore

            estore = EngagementStore(config)
            estore.write_evidence_text(
                args.attach, "response.txt", response.text[:200_000]
            )
            result["attached_to"] = args.attach
        if args.show_body:
            result["body_preview"] = response.text[:2000]
        emit(result)
        return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    add_config_arg(parser)
    parser.add_argument("program", help="Program slug.")
    parser.add_argument("url", help="Absolute URL to request.")
    parser.add_argument("-X", "--method", default="GET", help="HTTP method.")
    parser.add_argument("--actor", default="tool:http_request", help="Audit actor label.")
    parser.add_argument("--attach", metavar="FINDING-ID", help="Save response as finding evidence.")
    parser.add_argument("--show-body", action="store_true", help="Include a body preview.")
    args = parser.parse_args()

    config = load_config(args)
    program = load_program(config, args.program)
    return asyncio.run(_run(config, program, args))


if __name__ == "__main__":
    raise SystemExit(main())
