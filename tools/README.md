# tools/

Invocable utilities for Claude Code. **Every one of them routes through the
same controlled machinery** in `bugbounty_agent/` — none is a raw wrapper that
could reach a target outside the pipeline:

```
scope check -> program rules -> approval gate -> rate limit
            -> execution -> evidence capture -> audit log -> state update
```

If a tool refuses, that is the answer — read the reason; do not route around
it. The `bb` CLI is the primary interface; these scripts are direct,
scriptable entry points (and add capabilities `bb` does not: offline JS
analysis, a gated curl generator, and a scope-gated Playwright helper).

| Script | What it does | Reaches network? |
| ------ | ------------ | ---------------- |
| `http_request.py` | One controlled HTTP request; optional evidence capture | yes, via `ControlledHTTPClient` |
| `browser.py` | Scope-gated Playwright navigation; captures DOM + screenshot | yes, gated; needs `[browser]` extra |
| `curl_wrapper.py` | Emits a ready-to-run curl **only** for in-scope, gated requests | no — prints text, never executes |
| `js_extract.py` | Extracts endpoints/params from already-captured JS | no — offline analysis |
| `scope_check.py` | Classifies targets (IN/OUT/UNKNOWN) | no |
| `evidence.py` | Attaches / lists finding evidence (redacted on write) | no |
| `state.py` | Reads/advances engagement, hypotheses, findings | no |

Run any of them with `--help`. All accept `--config <path>` to point at a
`bugbounty.yaml`; otherwise the nearest one is used.
