#!/usr/bin/env python3
"""Emit a ready-to-run curl command — only for in-scope, gated requests.

    python tools/curl_wrapper.py <program> <url> [-X METHOD]

This tool NEVER executes anything. It runs the request through scope, policy
and the approval gate (dry), and if all pass it prints a curl command with the
program's required headers filled in, for a human to run deliberately. If any
gate refuses, it prints the refusal and emits nothing to run — so it cannot be
used to slip a request past the pipeline. Execution still goes through
`bb fetch` / `http_request.py`, which audit and capture evidence.
"""

from __future__ import annotations

import argparse
import shlex

from bugbounty_agent.core.approvals import ApprovalGate, ApprovalStore
from bugbounty_agent.core.policy import PolicyEngine, RequestSpec
from bugbounty_agent.core.scope import ScopeEngine
from bugbounty_agent.core.targets import parse_target

from _common import add_config_arg, emit, fail, load_config, load_program


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    add_config_arg(parser)
    parser.add_argument("program", help="Program slug.")
    parser.add_argument("url", help="Absolute URL.")
    parser.add_argument("-X", "--method", default="GET")
    args = parser.parse_args()

    config = load_config(args)
    program = load_program(config, args.program)
    method = args.method.upper()

    scope = ScopeEngine(program.scope).evaluate(args.url)
    if not scope.is_allowed:
        fail(
            f"refusing to emit curl: {args.url} is {scope.decision.value} "
            f"({scope.reason}). Only IN_SCOPE targets are eligible."
        )

    verdict = PolicyEngine(program.policy, program_status=program.status).evaluate(
        RequestSpec(method=method, url=args.url, headers=dict(program.policy.required_headers))
    )
    if not verdict.allowed:
        fail("refusing to emit curl: " + "; ".join(verdict.violations))

    ref = parse_target(args.url)
    gate = ApprovalGate(
        program_slug=program.slug,
        store=ApprovalStore(config.approvals_path),
        sensitive_path_patterns=program.policy.sensitive_path_patterns,
    )
    required = gate.required(method, ref.path, scope_is_in_scope=scope.is_allowed)
    if required:
        cats = ", ".join(c.value for c in sorted(required, key=lambda c: c.value))
        fail(
            "refusing to emit curl: this request needs manual approval "
            f"({cats}). Grant it, then run it through `bb fetch` so it is "
            "rate-limited and audited."
        )

    parts = ["curl", "-sS", "-X", method]
    for key, value in program.policy.required_headers.items():
        parts += ["-H", f"{key}: {value}"]
    parts.append(args.url)
    command = " ".join(shlex.quote(p) for p in parts)
    emit(
        {
            "ok": True,
            "program": program.slug,
            "scope": scope.decision.value,
            "curl": command,
            "note": (
                "Generated for manual use. It is NOT rate-limited or audited. "
                "Prefer `bb fetch` / tools/http_request.py, which are."
            ),
        }
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
