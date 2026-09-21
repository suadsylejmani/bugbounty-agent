#!/usr/bin/env python3
"""Attach or list finding evidence. No network. Text is redacted on write.

    python tools/evidence.py list <FINDING-ID>
    python tools/evidence.py attach <FINDING-ID> --request req.txt --response res.txt
                                    [--reproduction repro.md] [--screenshot shot.png]
                                    [--redact-pii] [--redact "<literal>" ...]

Thin front-end over EngagementStore's evidence handling — the same redaction
and layout the `bb evidence` command uses.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from bugbounty_agent.core.redaction import Redactor
from bugbounty_agent.core.store import (
    EVIDENCE_REPRODUCTION,
    EVIDENCE_REQUEST,
    EVIDENCE_RESPONSE,
    EngagementStore,
)

from _common import add_config_arg, emit, fail, load_config


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    add_config_arg(parser)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_list = sub.add_parser("list", help="List a finding's evidence.")
    p_list.add_argument("finding_id")

    p_att = sub.add_parser("attach", help="Attach evidence to a finding.")
    p_att.add_argument("finding_id")
    p_att.add_argument("--request", type=Path)
    p_att.add_argument("--response", type=Path)
    p_att.add_argument("--reproduction", type=Path)
    p_att.add_argument("--screenshot", type=Path, action="append", default=[])
    p_att.add_argument("--redact-pii", action="store_true")
    p_att.add_argument("--redact", action="append", default=[], metavar="LITERAL")

    args = parser.parse_args()
    config = load_config(args)

    if args.cmd == "list":
        store = EngagementStore(config)
        directory = store.evidence_dir(args.finding_id)
        files = (
            sorted(str(p.relative_to(config.evidence_dir)) for p in directory.rglob("*") if p.is_file())
            if directory.is_dir()
            else []
        )
        emit({"ok": True, "finding": args.finding_id, "present": store.evidence_present(args.finding_id), "files": files})
        return 0

    store = EngagementStore(config, redactor=Redactor(redact_pii=args.redact_pii, extra=tuple(args.redact)))
    book = store.load_findings()
    try:
        finding = book.get(args.finding_id)
    except KeyError as exc:
        fail(str(exc))

    added: list[str] = []
    for path, name in (
        (args.request, EVIDENCE_REQUEST),
        (args.response, EVIDENCE_RESPONSE),
        (args.reproduction, EVIDENCE_REPRODUCTION),
    ):
        if path is not None:
            if not path.is_file():
                fail(f"file not found: {path}")
            ref = store.write_evidence_text(finding.id, name, path.read_text(encoding="utf-8", errors="replace"))
            store.add_evidence_ref(finding, ref)
            added.append(ref)
    for shot in args.screenshot:
        if not shot.is_file():
            fail(f"file not found: {shot}")
        ref = store.attach_evidence_file(finding.id, shot, subdir="screenshots")
        store.add_evidence_ref(finding, ref)
        added.append(ref)

    if not added:
        fail("nothing to attach; pass --request/--response/--reproduction/--screenshot")

    finding.touch()
    book.upsert(finding)
    store.save_findings(book)
    store.write_evidence_metadata(finding)
    emit({"ok": True, "finding": finding.id, "attached": added})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
