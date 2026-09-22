# bugbounty-agent

A local agent framework for **authorized** bug bounty research, built so that
the safety rails are structural rather than advisory.

One rule shapes the whole design:

> **No agent may make a network request directly.**

Every request goes through a single controlled client that runs the same
pipeline each time:

```
halt -> scope -> program policy -> approval gate -> rate limit
     -> request -> evidence capture -> audit log -> state update
```

If any gate refuses, no packet leaves the machine and the refusal is written
to an append-only audit log.

> **Status:** v0.1 — a Claude Code operated workspace. Claude Code is the
> intelligence; this repository provides the safe tools and the persistent
> state. There is deliberately no autonomous, API-driven agent and no
> automated scanning, exploitation, submission or disclosure. Those are
> human or human-approved acts.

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
├── AGENTS.md                 # operating contract (agent-neutral; Codex + Claude Code)
├── CLAUDE.md                 # pointer to AGENTS.md (Claude Code auto-loads this)
├── agents/                   # role instructions (*.md), shared by both agents
├── tools/                    # gated utilities: http_request, browser, curl,
│                             #   js_extract, scope_check, evidence, state
├── examples/demo_engagement.py  # runnable local demo of the full workflow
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

## Installation

Python 3.12+.

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
bb init                    # create state/, evidence/, reports/ and the audit DB
```

The scope-gated browser helper is optional:

```bash
pip install -e ".[browser]" && python -m playwright install chromium
```

Try the whole workflow locally, against a bundled loopback app (no external
traffic):

```bash
python examples/demo_engagement.py
```

## Starting an agent in the repo

This repository is meant to be *operated by a coding agent* — Claude Code or
Codex. The operating contract is [`AGENTS.md`](AGENTS.md): it is agent-neutral
and the single source of truth, so both agents behave identically here. The
agent reasons and decides; the `bb` CLI and the `tools/` scripts enforce
scope, the approval gate, rate limits, evidence capture and the audit log.

**Claude Code** — auto-loads `CLAUDE.md`, which points to `AGENTS.md`:

```bash
cd bugbounty-agent
claude          # or open the folder in the Claude Code desktop app
```

**Codex** — auto-loads `AGENTS.md`:

```bash
cd bugbounty-agent
codex           # OpenAI Codex CLI, or the Codex IDE/cloud with this repo
```

Either way, start with the prompt in
[Claude Code / Codex Session Workflow](#claude-code--codex-session-workflow)
below. The guardrails are the same for both because they live in the `bb`
tooling, not in the agent.

## Use

```bash
bb init                               # create dirs + audit DB
bb programs list                      # every configured program
bb program show nba                   # scope, constraints, rate budget
bb program show nba --assets          # ... and list the scope rules
bb scope list nba                     # every in/out-of-scope rule
bb scope show nba www.nba.com         # how one asset classifies, and why
bb scope check nba www.nba.com        # exit 0 only if IN_SCOPE
bb rules show nba                     # rules and how each is enforced
bb rules policy nba                   # render policy.md
bb halt show nba                      # is testing stopped?
bb approve list                       # active manual approvals
bb fetch nba https://www.nba.com/     # one controlled request
bb audit tail -n 20
```

`bba` still works as an alias for `bb`.

`bb scope check` accepts either `<program> <target>...` (first arg is the
program when it is a known slug) or just `<target>...` with `-p/--program` (or
`default_program`, else every program). Exit code is 0 only when every target
is `IN_SCOPE`, so it composes with shell conditionals.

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

## Beginning an engagement

An engagement is the persistent record of working one program. Start it, and a
session opens:

```bash
bb engagement start nba --target www.nba.com
bb engagement status              # program, stage, open hypotheses, findings, tasks
```

`start` sets the active program, moves the stage to `SCOPE`, and opens a
session log under `state/sessions/`. From here the workflow is
`SCOPE → RESEARCH → RECON → HYPOTHESES → TESTING → CANDIDATE → VALIDATION →
REPORT DRAFT → HUMAN REVIEW` (see `AGENTS.md`). Advance a stage with
`bb engagement stage <STAGE>`, and leave breadcrumbs with
`bb engagement note "…"` and `bb engagement task "…"`.

## Resuming an engagement

Because everything is persisted, a later session picks up exactly where the
last one stopped:

```bash
bb engagement resume
```

`resume` prints a briefing — active program, current stage, open hypotheses,
findings by state, pending tasks, and the last session's trail — then opens a
fresh session. It is the first thing to run when reopening the repo. If
testing was halted, `bb halt show <program>` exits non-zero and resume tells
you why; nothing is fetched until it is cleared.

## How scope checking works

Scope is imported per program (for the bundled NBA profile, from the archived
HackerOne export) into `programs/<slug>/scope.yaml` and `exclusions.yaml`. The
scope engine classifies any target as one of three values, and **only
`IN_SCOPE` permits traffic**:

```bash
bb scope check nba www.nba.com        # IN_SCOPE     → exit 0
bb scope check nba cms.nba.com        # OUT_OF_SCOPE → exit 1
bb scope check nba api.example.com    # UNKNOWN      → exit 1
bb scope show  nba www.nba.com        # the matched rule and the reason
```

Evaluation is deny-first (an exclusion beats any in-scope rule) and
default-deny (anything unlisted is `UNKNOWN`, blocked as hard as an explicit
exclusion). The classification is not advisory: when a request is made, the
controlled client re-runs it, and an `UNKNOWN`/`OUT_OF_SCOPE` target is
refused before a socket opens and logged to the audit trail. A finding is
stamped with its scope status by the engine, and it cannot be validated unless
that status is `IN_SCOPE`.

## How findings are stored

Findings live in `state/findings.json`, one record each, carrying: id,
program, target, endpoint, timestamps, account/role, hypothesis link,
prerequisites, request/response/payload, observed vs expected result,
reproduction count, demonstrated vs theoretical impact, scope status, evidence
references, severity, state, notes, and a validation record.

Evidence for a finding lives under `evidence/<finding-id>/`:

```
evidence/FINDING-001/
├── metadata.json
├── request.txt        # redacted on write
├── response.txt       # redacted on write
├── reproduction.md
└── screenshots/
```

Text captures are scrubbed of Authorization/Cookie headers, JWTs, keys, query
and JSON secrets, and — with `--redact-pii` — emails, as they are written.

A finding moves `CANDIDATE → VALIDATING → VALIDATED → READY_FOR_MANUAL_REVIEW`
(or `REJECTED`). The `VALIDATED` step is a gate, enforced mechanically:

```bash
bb findings validate FINDING-001      # runs the gate; prints blockers if any
```

It refuses unless the target is `IN_SCOPE`, the issue was reproduced at least
twice, evidence exists on disk, a real boundary/impact is demonstrated,
alternative explanations are recorded, and program exclusions were checked.

## How report drafts are generated

Drafts come **only** from `VALIDATED` findings:

```bash
bb report FINDING-001
```

This renders `reports/drafts/FINDING-001.md` with a fixed structure — Title,
Asset, Weakness/CWE, Severity, Summary, Prerequisites, Steps to Reproduce,
PoC, Observed Result, Expected Result, Impact, Evidence, Optional Remediation —
filled from the finding's recorded data. Anything not recorded is marked as a
gap, never invented. The finding then moves to `READY_FOR_MANUAL_REVIEW`.
There is no submit or disclose command: a human takes it from there.

## Claude Code / Codex Session Workflow

Open the repo with either agent and start with a prompt like this:

```text
Start the engagement for <program>.

Read AGENTS.md (the operating contract).
Load the program configuration and imported scope.
Load any existing engagement state.
Confirm the program profile and current scope before active testing.
Continue from the current workflow stage.
Maintain hypotheses, findings, evidence, and session state as you work.
Do not submit anything automatically.
```

The agent will then, per `AGENTS.md`:

1. read `AGENTS.md` (Claude Code via its `CLAUDE.md` pointer) and the role files under `agents/`;
2. run `bb program show <program>`, `bb rules show <program>`,
   `bb halt show <program>` and read `programs/<program>/policy.md`;
3. run `bb engagement resume` (or `bb engagement start <program>`) to recover
   or open engagement state;
4. verify scope with `bb scope check` before any active testing;
5. work the current stage — forming hypotheses, running the smallest
   controlled requests through `bb fetch` / `tools/http_request.py`, recording
   candidates, validating them independently through the gate;
6. capture evidence and keep `state/` current as it goes;
7. stop at a report draft for human review — it never submits or discloses,
   and it requests a manual approval (`bb approve grant`) for any action that
   needs one.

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

**Approval gate** — some actions are inside scope and policy yet still need a human yes: ambiguous scope, destructive or availability-risk requests, significant user-data access, unclear credentials. They are refused until a matching approval is granted with `bb approve grant` (recorded in `state/approvals.json`, one-shot by default). Report submission and public disclosure have no automated path at all.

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

305 tests, fully offline (a loopback fixture for the integration path) — `httpx.MockTransport` for HTTP, a fake clock for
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
- the approval gate blocks a gated request until a matching grant exists,
  then consumes it; the `tools/` scripts import no networking library (only
  `browser.py` may drive Playwright, and it gates first)
- a local loopback fixture drives the whole nine-step workflow end to end,
  and the bundled demo runs green — no external traffic in any test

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
