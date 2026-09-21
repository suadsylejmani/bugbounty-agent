#!/usr/bin/env python3
"""Classify targets against a program's imported scope. No network.

    python tools/scope_check.py <program> <target> [<target> ...]

Exit 0 only if every target is IN_SCOPE, so it composes with shell tests.
Reuses the scope engine and program configuration from Step 2 — this is a thin
front-end, not a second implementation.
"""

from __future__ import annotations

import argparse

from bugbounty_agent.core.scope import ScopeEngine

from _common import add_config_arg, emit, load_config, load_program


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    add_config_arg(parser)
    parser.add_argument("program", help="Program slug.")
    parser.add_argument("targets", nargs="+", help="Hosts or URLs to classify.")
    args = parser.parse_args()

    config = load_config(args)
    program = load_program(config, args.program)
    engine = ScopeEngine(program.scope)

    results = []
    all_in_scope = True
    for target in args.targets:
        ev = engine.evaluate(target)
        all_in_scope = all_in_scope and ev.is_allowed
        results.append(
            {
                "target": target,
                "host": ev.host,
                "decision": ev.decision.value,
                "matched_rule": ev.matched_rule,
                "reason": ev.reason,
                "active_testing_allowed": ev.is_allowed,
            }
        )

    emit({"ok": True, "program": program.slug, "all_in_scope": all_in_scope, "results": results})
    return 0 if all_in_scope else 1


if __name__ == "__main__":
    raise SystemExit(main())
