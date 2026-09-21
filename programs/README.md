# programs/

One program per authorized engagement, as either a single YAML file or a
profile directory.

## Single file

`programs/<slug>.yaml` — the filename stem is the default slug. See
[`example.yaml`](example.yaml).

## Profile directory

`programs/<slug>/`, which is what a platform export wants. See
[`nba/`](nba/).

| File              | Holds                                                    |
| ----------------- | -------------------------------------------------------- |
| `program.yaml`    | identity, authorization, status, non-HTTP assets          |
| `scope.yaml`      | in-scope assets, plus shared protocol/port/path `defaults`|
| `exclusions.yaml` | explicitly out-of-scope assets                            |
| `rules.yaml`      | rules of engagement, rate budget, request constraints     |
| `policy.md`       | the human-readable policy                                 |
| `scopes_*.csv`    | the platform export the scope was generated from          |

`program.yaml` is required; the rest are optional. Defining `scope` in
`program.yaml` *and* shipping `scope.yaml` is an error — keep it in one
place.

## Rules

- **Transcribe, do not infer.** Write down only what the published policy
  lists. Anything you leave out is `UNKNOWN`, and `UNKNOWN` is blocked — the
  safe failure mode.
- **`*.example.com` does not include `example.com`.** List the apex
  separately if the program includes it.
- **Out-of-scope wins.** An exclusion beats any in-scope rule, so you can
  carve exceptions out of a wildcard.
- **Closed scope only.** `scope_model` must be `closed`; an open model would
  contradict default-deny and is rejected at load time.
- **Set `status: paused`** to freeze a program without deleting its config.
- **Keep it data.** No Python in a profile directory. Program-specific policy
  belongs here, never in `bugbounty_agent/`.
- **Archive the export.** Keep the platform's scope export next to the YAML
  it produced, so the allowlist stays reproducible and drift is detectable
  without going back to the platform.

## Scope shorthand

A plain string is expanded by shape, so long asset lists stay readable:

| Written            | Becomes    |
| ------------------ | ---------- |
| `www.example.com`  | `hostname` |
| `*.example.com`    | `wildcard` |
| `https://x.test/v1/` | `url`    |
| `198.51.100.0/24`  | `cidr`     |
| `198.51.100.7`     | `ip`       |

Validate a profile with:

```bash
bb program show <slug>
bb rules show <slug>
```
