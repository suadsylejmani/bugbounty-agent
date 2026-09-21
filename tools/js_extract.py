#!/usr/bin/env python3
"""Offline analysis of already-captured JavaScript. No network.

    python tools/js_extract.py <file.js> [<file2.js> ...] [--program <slug>]
    cat app.js | python tools/js_extract.py -

Extracts endpoints, absolute URLs, path-like strings and probable parameter
names from JS that was ALREADY fetched through the controlled client (e.g.
into evidence/). It never fetches anything itself — it reads files or stdin.
With --program, any hostnames found are classified against that program's
scope so you can see which discovered hosts are reachable and which are
UNKNOWN/out of scope.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from bugbounty_agent.core.scope import ScopeEngine
from bugbounty_agent.core.targets import parse_target

from _common import add_config_arg, emit, load_config, load_program

_URL_RE = re.compile(r"""https?://[^\s"'`<>()]+""")
_PATH_RE = re.compile(r"""["'`](/[A-Za-z0-9._~\-/]{2,}(?:\?[^"'`]*)?)["'`]""")
_FETCH_RE = re.compile(
    r"""(?:fetch|axios(?:\.\w+)?|\.(?:get|post|put|patch|delete|open))\s*\(\s*["'`]([^"'`]+)["'`]""",
    re.IGNORECASE,
)
_PARAM_RE = re.compile(r"""[?&]([A-Za-z_][A-Za-z0-9_\-]{1,40})=""")
_TEMPLATE_PARAM_RE = re.compile(r"""[?&]([A-Za-z_][A-Za-z0-9_\-]{1,40})=\$\{""")


def _read(source: str) -> str:
    if source == "-":
        return sys.stdin.read()
    path = Path(source)
    if not path.is_file():
        from _common import fail

        fail(f"file not found: {source}")
    return path.read_text(encoding="utf-8", errors="replace")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    add_config_arg(parser)
    parser.add_argument("files", nargs="+", help="JS files, or - for stdin.")
    parser.add_argument("--program", help="Classify discovered hosts against this program.")
    args = parser.parse_args()

    text = "\n".join(_read(source) for source in args.files)

    urls = sorted(set(_URL_RE.findall(text)))
    paths = sorted(set(_PATH_RE.findall(text)))
    endpoints = sorted(set(_FETCH_RE.findall(text)))
    params = sorted(set(_PARAM_RE.findall(text)) | set(_TEMPLATE_PARAM_RE.findall(text)))

    hosts: dict[str, str | None] = {}
    for url in urls:
        try:
            hosts[parse_target(url).host] = None
        except Exception:  # noqa: BLE001 - best-effort extraction
            continue

    classified = None
    if args.program:
        config = load_config(args)
        program = load_program(config, args.program)
        engine = ScopeEngine(program.scope)
        classified = {
            host: engine.evaluate(host).decision.value for host in sorted(hosts)
        }

    emit(
        {
            "ok": True,
            "counts": {
                "urls": len(urls),
                "paths": len(paths),
                "endpoints": len(endpoints),
                "params": len(params),
                "hosts": len(hosts),
            },
            "urls": urls,
            "paths": paths,
            "endpoints": endpoints,
            "params": params,
            "hosts": sorted(hosts),
            "host_scope": classified,
            "note": "Offline analysis of captured JS. Fetch new hosts only via bb fetch, "
            "and only if scope says IN_SCOPE.",
        }
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
