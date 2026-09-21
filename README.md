# bugbounty-agent

A local agent framework for **authorized** bug bounty research, built so that
the safety rails are structural rather than advisory.

One rule shapes the whole design:

> **No agent may make a network request directly.**

Every request goes through a single controlled client that runs the same
pipeline each time:

```
scope check -> policy check -> rate limit -> HTTP request -> audit logging
```

If any gate refuses, no packet leaves the machine and the refusal is written
to an append-only audit log.

> **Status:** v0.1 — foundations only. There is deliberately no autonomous
> security testing here: no scanners, no payloads, no exploitation. This
> release is the harness those things would eventually have to run inside.

---

## Scope model

Three decisions, one of which permits traffic:

| Decision       | Meaning                                | Result      |
| -------------- | -------------------------------------- | ----------- |
| `IN_SCOPE`     | matched an in-scope rule               | **allowed** |
| `OUT_OF_SCOPE` | matched an explicit exclusion          | **blocked** |
| `UNKNOWN`      | no rule matched, or target unparseable | **blocked** |

`UNKNOWN` is the default, and it is blocked exactly as hard as an explicit
exclusion. Forgetting to declare a host means you cannot touch it — the safe
failure mode.

Evaluation order is deny-first: an `out_of_scope` match wins over any
`in_scope` match, so exclusions can be carved out of a wildcard.

Rule types: `domain`, `wildcard`, `url`, `ip`, `cidr`, `regex`.

`*.example.com` matches sub-domains **only** — not the apex. List
`example.com` separately if the program includes it.

## Layout

```
.
├── bugbounty.yaml            # app config (paths, guards, timeouts)
├── pyproject.toml
├── bugbounty_agent/
│   ├── cli.py                # Typer + Rich CLI (`bba`)
│   ├── runtime.py            # Session: composition root
│   ├── core/
│   │   ├── config.py         # AppConfig
│   │   ├── program.py        # Program models + YAML loader
│   │   ├── scope.py          # ScopeEngine, ScopeDecision
│   │   ├── policy.py         # PolicyEngine (method/scheme/port/path/IP)
│   │   ├── ratelimit.py      # central token-bucket RateLimiter
│   │   ├── audit.py          # append-only SQLite audit log
│   │   ├── evidence.py       # request/response evidence store
│   │   ├── netguard.py       # process-wide socket guard
│   │   ├── targets.py        # target parsing/normalization
│   │   └── errors.py
│   ├── tools/
│   │   ├── http_client.py    # ControlledHTTPClient — the only egress point
│   │   └── registry.py
│   ├── agents/               # base agent + reference ProbeAgent
│   └── workflows/            # sequential agent composition
├── programs/                 # one YAML per authorized engagement
├── state/                    # SQLite DB + audit JSONL (gitignored)
├── evidence/                 # stored request/response pairs (gitignored)
├── reports/                  # report output (gitignored)
└── tests/
```

Code lives under the importable `bugbounty_agent` package; `programs/`,
`state/`, `evidence/` and `reports/` are data directories at the repo root.

## Install

Python 3.12+.

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

## Use

```bash
bba init                                             # create dirs + audit DB
bba programs list
bba programs show example
bba scope check example https://api.example.com/v1/  # exit 0 only if IN_SCOPE
bba fetch example https://api.example.com/v1/status  # one controlled request
bba audit tail -n 20
bba audit stats
```

`scope check` exits `0` only when every target is `IN_SCOPE`, so it composes
with shell conditionals.

### Adding a program

Copy `programs/example.yaml`, name it `<slug>.yaml`, and transcribe the
program's published policy — scope rules, allowed methods, and a rate budget
you are confident is under the program's stated ceiling. Set
`status: paused` to freeze a program without deleting it.

### Using it from code

```python
import asyncio
from bugbounty_agent import AppConfig, Session

async def main() -> None:
    config = AppConfig.load()
    async with Session.for_slug("example", config=config) as session:
        result = await session.http.get(
            "https://api.example.com/v1/status", actor="my-agent"
        )
        print(result.status_code, result.size)

asyncio.run(main())
```

## The safety rails

**Scope engine** (`core/scope.py`) — default deny; deny-first ordering;
unparseable targets are `UNKNOWN`; wildcards never cover the apex.

**Policy engine** (`core/policy.py`) — method, scheme, port, path pattern,
query parameter, body size, program status. Defaults are read-only
(`GET`/`HEAD`/`OPTIONS`, `https`, empty body). Private and reserved address
ranges are refused even if scope lists them; with `resolve_dns: true` a public
name that resolves internally is refused too. All violations are collected,
not just the first.

**Rate limiter** (`core/ratelimit.py`) — one central limiter per session, so
adding agents cannot multiply the traffic a program sees. Global and per-host
token buckets, optional minimum spacing, a rolling daily cap, and a ceiling
above which the request is rejected rather than slept off. The lock is held
across the wait, so concurrent agents queue instead of racing.

**Audit log** (`core/audit.py`) — every decision, allowed or blocked, lands in
SQLite before anything else. `UPDATE` and `DELETE` are blocked by triggers, so
the log cannot be rewritten from inside the app. Mirrored to JSONL.

**Network guard** (`core/netguard.py`) — patches `socket.connect`,
`connect_ex` and `create_connection` to raise unless the caller is inside the
controlled client's sanctioned context. Enabled via
`enforce_network_guard: true`.

**Structural check** (`tests/test_no_direct_network.py`) — parses the source
tree and fails if anything under `agents/` or `workflows/` imports a
networking library, and pins the exact set of modules allowed to import one.

Redirects are never followed by the transport. When a program opts into
`follow_redirects`, each hop re-enters the pipeline from the top, so a
redirect cannot walk the client out of scope.

## Tests

```bash
pytest
```

The suite runs fully offline — `httpx.MockTransport` for HTTP, a fake clock
for the limiter, a loopback socket for the guard. It proves:

- `UNKNOWN` targets are blocked (engine and client, transport never called)
- `OUT_OF_SCOPE` targets are blocked, and beat overlapping in-scope rules
- `IN_SCOPE` targets are allowed and audited
- rate limits are respected — pacing, burst, per-host isolation, daily cap,
  rejection above the ceiling, and under concurrency
- blocked requests do not consume the rate budget
- the audit log is append-only
- agents cannot import or reach the network directly

## Deliberately not here

No scanning, fuzzing, payload generation, exploitation, or autonomous
testing. Adding any of that means first deciding how it stays inside these
gates.

## Authorization

Only ever point this at programs you are authorized to test, and stay inside
the published policy — scope, rate limits, excluded paths, and testing
windows. The `notes` field in a program file is the place to record when you
read the policy and what it permits.
