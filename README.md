# bugbounty-agent

A local agent framework for **authorized** bug bounty research, built so that
the safety rails are structural rather than advisory.

One rule shapes the whole design:

> **No agent may make a network request directly.**

Every request goes through a single controlled client that runs the same
pipeline each time:

```
halt check -> scope check -> policy check -> rate limit -> HTTP request -> audit logging
```

If any gate refuses, no packet leaves the machine and the refusal is written
to an append-only audit log.

> **Status:** v0.1 — foundations plus program profiles. There is deliberately
> no autonomous security testing here: no scanners, no payloads, no
> exploitation. This is the harness those things would have to run inside.

---

## Scope model

Three decisions, one of which permits traffic:

| Decision       | Meaning                                | Result      |
| -------------- | -------------------------------------- | ----------- |
| `IN_SCOPE`     | matched an in-scope rule               | **allowed** |
| `OUT_OF_SCOPE` | matched an explicit exclusion          | **blocked** |
| `UNKNOWN`      | no rule matched, or target unparseable | **blocked** |

`UNKNOWN` is the default, and it is blocked exactly as hard as an explicit
exclusion. Forgetting to declare an asset means you cannot touch it.

Evaluation is deny-first: an `out_of_scope` match beats any `in_scope` match.

### Rule types

`hostname` (alias `domain`), `wildcard`, `url`, `ip`, `cidr`, `regex`.

Host rules take optional **protocol, port and path** restrictions, and
`defaults` applies them to every rule that does not state its own:

```yaml
defaults:
  schemes: [https]
  ports: [443]
in_scope:
  - www.example.com                    # string shorthand -> hostname
  - "*.api.example.com"                # -> wildcard
  - type: hostname
    value: legacy.example.com
    ports: [8443]                      # overrides the default
    paths: ["/v2/"]                    # only under this prefix
```

A plain string is expanded by shape, so a 400-asset allowlist stays readable.
`*.example.com` matches sub-domains only — never the apex.

## Program profiles

A program is one authorized engagement. Two on-disk shapes:

**Single file** — `programs/<slug>.yaml`, fine for small programs.

**Profile directory** — `programs/<slug>/`, which is what a platform export
wants:

```
programs/nba/
├── program.yaml       identity, authorization, non-HTTP assets
├── scope.yaml         in-scope assets + shared protocol/port/path defaults
├── exclusions.yaml    explicitly out-of-scope assets
├── rules.yaml         rules of engagement, rate budget, request constraints
├── policy.md          the human-readable policy
└── scopes_*.csv       the platform export the scope was generated from
```

Both load into the same validated `Program`. **Program-specific policy never
appears in framework code** — the engines know nothing about any particular
program, and `tests/test_nba_profile.py` fails the build if a program's
details leak into `bugbounty_agent/`.

### The bundled NBA profile

`programs/nba/` is transcribed from a HackerOne structured scope export
(2026-09-21): 426 in-scope hosts, 29 explicit exclusions, 2 mobile app IDs
recorded as untestable external assets. Closed scope, 2 req/s with a hard
ceiling of 3, read-only, with stop-testing conditions. See
[`programs/nba/policy.md`](programs/nba/policy.md).

The export itself is archived in the profile directory, and a test fails if
the YAML stops matching it — so the allowlist is reproducible and drift is
caught rather than discovered.

Before running it, set your HackerOne handle in `program.yaml`
(`researcher_handle`) and `rules.yaml`
(`request_constraints.required_headers.X-Bug-Bounty`). `bb program show nba`
warns until you do.

### Rules of engagement

`rules.yaml` declares rules at three enforcement levels, and the distinction
is the honest part:

| Level       | Meaning                                                    |
| ----------- | ---------------------------------------------------------- |
| `automatic` | the harness blocks it mechanically; `enforced_by` names how |
| `halt`      | reaching it trips the sticky stop-testing switch            |
| `advisory`  | recorded and surfaced, but a human has to comply            |

*No social engineering* is `advisory` because no HTTP client can enforce it.
A test asserts that every `automatic` rule names a real mechanism, so a rule
cannot claim enforcement it does not have.

## Layout

```
.
├── bugbounty.yaml            # app config (paths, guards, default program)
├── bugbounty_agent/
│   ├── cli.py                # Typer + Rich CLI (`bb`)
│   ├── runtime.py            # Session: composition root
│   ├── core/
│   │   ├── config.py         # AppConfig
│   │   ├── program.py        # Program models + single-file/directory loader
│   │   ├── scope.py          # ScopeEngine, ScopeDecision, rule types
│   │   ├── policy.py         # PolicyEngine (method/scheme/port/path/IP/size)
│   │   ├── ratelimit.py      # central limiter, operational + hard ceiling
│   │   ├── rules.py          # RuleSet, RuleEnforcement, RateBudget
│   │   ├── halt.py           # sticky stop-testing switch
│   │   ├── audit.py          # append-only SQLite audit log
│   │   ├── evidence.py       # request/response evidence store (per program)
│   │   ├── engagement.py     # engagement + hypothesis models (stop/resume)
│   │   ├── findings.py       # finding model + the validation gate
│   │   ├── store.py          # JSON persistence, scope stamping, evidence
│   │   ├── reporting.py      # report drafts from VALIDATED findings only
│   │   ├── redaction.py      # scrub tokens/cookies/keys/passwords/PII
│   │   ├── netguard.py       # process-wide socket guard
│   │   ├── targets.py        # target parsing/normalization
│   │   └── errors.py
│   ├── statecli.py           # engagement/hypothesis/finding/evidence/report commands
│   ├── tools/http_client.py  # ControlledHTTPClient — the only egress point
│   ├── agents/               # base agent + reference ProbeAgent
│   └── workflows/            # sequential agent composition
├── CLAUDE.md                 # how Claude Code operates this workspace
├── agents/                   # Claude Code role instructions (*.md)
├── programs/                 # one file or one directory per engagement
├── state/                    # engagement.json, hypotheses.json, findings.json,
│                             #   sessions/, halts/, SQLite DB (gitignored)
├── evidence/<finding-id>/    # metadata, request, response, reproduction, screenshots
├── reports/drafts/           # generated report drafts (gitignored)
└── tests/
```

## Persistent engagement state

Work stops and resumes across sessions. State is typed JSON managed through
`bb`, never hand-edited files:

- `state/engagement.json` — active program, target, stage, completed work,
  open hypotheses, pending tasks, last activity, session notes.
- `state/hypotheses.json` — hypotheses through `IDEA → INVESTIGATING →
  CANDIDATE → VALIDATING → VALIDATED → READY_FOR_REPORT` (or `REJECTED`).
- `state/findings.json` — findings through `CANDIDATE → VALIDATING →
  VALIDATED → READY_FOR_MANUAL_REVIEW` (or `REJECTED`), each with its
  validation record and evidence references.
- `evidence/<finding-id>/` — `metadata.json`, `request.txt`, `response.txt`,
  `reproduction.md`, `screenshots/`. Text is redacted on write.

Two things are enforced mechanically, not by convention:

- **Scope is stamped from the engine.** A finding's `scope_status` is
  computed by the real scope engine when it is created or its target changes
  — whatever the caller typed is ignored.
- **The validation gate.** `bb finding state <id> VALIDATED` refuses unless
  all six requirements hold: target IN_SCOPE, reproduced ≥ 2×, evidence on
  disk, a demonstrated boundary/impact, alternative explanations recorded,
  and exclusions checked. `bb finding show <id>` lists what is still missing.

**Report drafts are generated only from VALIDATED findings**, into
`reports/drafts/<finding-id>.md`, with a fixed section structure; missing
fields are marked as gaps, never invented. The draft's final state is
`READY_FOR_MANUAL_REVIEW`. Nothing here submits or discloses.

```bash
bb engagement start nba -t www.nba.com     # then: bb engagement resume
bb hypothesis create "Order API IDOR" -e /api/v1/orders/{id} --test "own vs adjacent id"
bb finding create "IDOR in order API" -t www.nba.com -e /api/v1/orders/8840 --severity high
bb evidence attach FINDING-001 --request req.txt --response res.txt
bb finding update FINDING-001 --demonstrated-impact "…" --alternatives "…" \
   --boundary-demonstrated --exclusions-checked --reproduced
bb finding state FINDING-001 VALIDATED
bb report draft FINDING-001                # -> reports/drafts/FINDING-001.md
```

## Install

Python 3.12+.

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

## Use

```bash
bb init                               # create dirs + audit DB
bb programs list                      # every configured program
bb program show nba                   # scope, constraints, rate budget
bb program show nba --assets          # ... and list the scope rules
bb scope check www.nba.com            # exit 0 only if IN_SCOPE
bb rules show nba                     # rules and how each is enforced
bb rules show nba -r no-brute-force   # one rule in full
bb rules policy nba                   # render policy.md
bb halt show nba                      # is testing stopped?
bb fetch nba https://www.nba.com/     # one controlled request
bb audit tail -n 20
```

`bba` still works as an alias for `bb`.

`bb scope check` takes targets, not a slug. With `-p/--program` it checks
that program; otherwise it uses `default_program` from `bugbounty.yaml`, and
failing that checks every program — a target passes only if some program
lists it and none excludes it. Exit code is 0 only when every target is
`IN_SCOPE`, so it composes with shell conditionals.

### Stopping

Reaching sensitive data, a compromised account, or command execution means
stop and report. That is a mechanical control, not a note:

```bash
bb halt trip nba --condition sensitive_data --detail "PII in an API response"
```

Every later request is refused with `SessionHaltedError`. The halt is written
to `state/halts/nba.json` and reloaded on the next run, so a restart cannot
quietly resume testing. Clearing it is explicit and audited:

```bash
bb halt clear nba --reason "reported as H1 #12345"
```

### From code

```python
import asyncio
from bugbounty_agent import AppConfig, Session

async def main() -> None:
    async with Session.for_slug("nba", config=AppConfig.load()) as session:
        result = await session.http.get("https://www.nba.com/", actor="my-agent")
        print(result.status_code, result.size)

asyncio.run(main())
```

## The safety rails

**Scope engine** — default deny; deny-first ordering; unparseable targets are
`UNKNOWN`; wildcards never cover the apex; protocol/port/path restrictions.

**Policy engine** — method, scheme, port, path pattern, query parameter,
request body size, response size, program status. Defaults are read-only.
Private and reserved address ranges are refused even if scope lists them;
with `resolve_dns: true` a public name that resolves internally is refused.
All violations are collected, not just the first.

**Rate limiter** — one central limiter per session, so adding agents cannot
multiply the traffic a program sees. Global and per-host token buckets, an
independent **hard ceiling** bucket, a concurrency cap, minimum spacing, a
rolling daily cap, and a wait ceiling above which requests are rejected
rather than slept off. A configuration whose operational rate exceeds the
hard maximum is rejected at load time. If a profile also states a
`rate_budget` in prose, the loader refuses to start when the two disagree.

**Halt switch** — sticky, persisted, audited.

**Audit log** — every decision, allowed or blocked, lands in SQLite first.
`UPDATE` and `DELETE` are blocked by triggers. Mirrored to JSONL.

**Network guard** — patches `socket.connect`, `connect_ex` and
`create_connection` to raise unless the caller is inside the controlled
client's sanctioned context.

**Structural checks** — one test fails if anything under `agents/` or
`workflows/` imports a networking library; another fails if program-specific
policy appears in framework code.

Redirects are never followed by the transport. When a program opts into
`follow_redirects`, each hop re-enters the pipeline from the top.

## Tests

```bash
pytest
```

284 tests, fully offline — `httpx.MockTransport` for HTTP, a fake clock for
the limiter, a loopback socket for the guard. They prove:

- `UNKNOWN` targets are blocked (engine and client, transport never called)
- `OUT_OF_SCOPE` targets are blocked, and beat overlapping in-scope rules
- `IN_SCOPE` targets are allowed and audited
- rate limits are respected — pacing, burst, per-host isolation, the hard
  ceiling binding independently of burst, daily cap, rejection above the wait
  ceiling, and under concurrency
- blocked requests do not consume the rate budget
- the audit log is append-only
- agents cannot import or reach the network directly
- redaction scrubs tokens, cookies, keys and passwords; the validation gate
  refuses to mark a finding VALIDATED until every requirement holds; report
  drafts come only from validated findings and never invent missing fields

and for the NBA profile specifically (129 tests):

- all 426 declared assets resolve `IN_SCOPE`, all 29 exclusions
  `OUT_OF_SCOPE` — checked exhaustively, not sampled
- unlisted NBA-shaped hosts stay `UNKNOWN`, including confusion attempts like
  `nba.com.attacker.test`
- the scope files still match the archived source export, exactly
- write methods and request bodies are refused, so credentials and forms
  cannot be submitted at all
- authentication, contact-form and bulk-export paths are blocked, with a
  pattern sweep that catches plural forms and checks ordinary content paths
  are not over-blocked
- every `automatic` rule names a real enforcement mechanism
- each halt condition stops testing, and a halt survives a restart

## Deliberately not here

No scanning, fuzzing, payload generation, exploitation, or autonomous
testing. Adding any of that means first deciding how it stays inside these
gates.

## Authorization

Only ever point this at programs you are authorized to test, and stay inside
the published policy. Scope in a profile is a snapshot: programs change
theirs without notice, so re-export and re-diff before each session.
