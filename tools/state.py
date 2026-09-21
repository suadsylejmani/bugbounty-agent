#!/usr/bin/env python3
"""Read and advance engagement state. No network.

    python tools/state.py resume
    python tools/state.py status
    python tools/state.py start <program> [--target T]
    python tools/state.py stage <STAGE>
    python tools/state.py hypotheses
    python tools/state.py findings

A thin front-end over EngagementStore. For richer output and every mutating
command, `bb engagement` / `bb hypothesis` / `bb finding` are preferred; this
tool gives Claude Code a compact JSON view for reading state back.
"""

from __future__ import annotations

import argparse

from bugbounty_agent.core.engagement import EngagementState, WorkflowStage
from bugbounty_agent.core.store import EngagementStore

from _common import add_config_arg, emit, fail, load_config


def _snapshot(store: EngagementStore) -> dict:
    state = store.load_engagement()
    findings = store.load_findings()
    hyps = store.load_hypotheses()
    by_state: dict[str, int] = {}
    for f in findings:
        by_state[f.state.value] = by_state.get(f.state.value, 0) + 1
    return {
        "engagement": state.model_dump(mode="json") if state else None,
        "open_hypotheses": [
            {"id": h.id, "state": h.state.value, "statement": h.statement}
            for h in hyps
            if not h.state.is_terminal
        ],
        "findings_by_state": by_state,
        "last_session": (store.latest_session().id if store.latest_session() else None),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    add_config_arg(parser)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("resume")
    sub.add_parser("status")
    sub.add_parser("hypotheses")
    sub.add_parser("findings")
    p_start = sub.add_parser("start")
    p_start.add_argument("program")
    p_start.add_argument("--target", default=None)
    p_stage = sub.add_parser("stage")
    p_stage.add_argument("stage", choices=[s.value for s in WorkflowStage])

    args = parser.parse_args()
    config = load_config(args)
    store = EngagementStore(config)

    if args.cmd in ("status", "resume"):
        snap = _snapshot(store)
        if args.cmd == "resume":
            state = store.load_engagement()
            if state is None:
                fail("no active engagement to resume; run: state.py start <program>")
            store.start_session(state)
            snap["resumed"] = True
            snap["reminder"] = "verify scope before active testing; continue from the stage above"
        emit({"ok": True, **snap})
        return 0

    if args.cmd == "hypotheses":
        emit({"ok": True, "hypotheses": [h.model_dump(mode="json") for h in store.load_hypotheses()]})
        return 0

    if args.cmd == "findings":
        emit({"ok": True, "findings": [
            {"id": f.id, "state": f.state.value, "scope": f.scope_status.value,
             "severity": f.severity.value, "title": f.title}
            for f in store.load_findings()
        ]})
        return 0

    if args.cmd == "start":
        state = store.load_engagement() or EngagementState()
        state.active_program = args.program
        if args.target:
            state.current_target = args.target
        if state.stage is WorkflowStage.PROGRAM:
            state.advance_to(WorkflowStage.SCOPE)
        store.save_engagement(state)
        store.start_session(state)
        emit({"ok": True, "started": args.program, "stage": state.stage.value})
        return 0

    if args.cmd == "stage":
        state = store.load_engagement()
        if state is None:
            fail("no active engagement")
        state.advance_to(WorkflowStage(args.stage))
        store.save_engagement(state)
        emit({"ok": True, "stage": state.stage.value})
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
