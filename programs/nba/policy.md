# NBA — engagement policy

Human-readable companion to the machine-enforced profile in this directory.
Where the two disagree, **the published program policy wins** — fix the YAML
and re-read this file.

- Platform: HackerOne — <https://hackerone.com/nba>
- Program: NBA (public)
- Scope model: **closed**
- Profile snapshot: 2026-09-21

## Authorization

Public bug bounty program. Scope was transcribed from the HackerOne
structured export `scopes_for_nba-public_at_2026-09-21_20_55_38_UTC.csv`
(exported 2026-09-21T20:55:38Z), not inferred from observation. That export
is archived in this directory, and `tests/test_nba_profile.py` fails if
`scope.yaml` and `exclusions.yaml` stop matching it:

| Source rows | Disposition |
| ----------- | ----------- |
| 426 URL assets, `eligible_for_submission = true` | `scope.yaml` |
| 29 URL assets, `eligible_for_submission = false` | `exclusions.yaml` |
| 2 mobile app IDs | `program.yaml` → `external_assets` (not testable here) |

Programs change scope without notice. Re-export and re-diff before each
session; this profile is a snapshot, not a subscription. To widen or narrow
scope, drop the new export in beside this file, regenerate `scope.yaml` and
`exclusions.yaml` from it, and let the tests confirm they agree.

## Before you run anything

Set your HackerOne handle in two places, so traffic is attributable to you:

- `program.yaml` → `researcher_handle`
- `rules.yaml` → `request_constraints.required_headers.X-Bug-Bounty`

`bb program show nba` warns while the placeholder is still in place.

## What the harness will and will not do

**Read-only.** `GET`, `HEAD`, `OPTIONS`, over `https` on port 443, with a
zero-byte request body. No form can be submitted, no credential can be sent,
no state can be changed.

**Closed scope.** The 426 hosts in `scope.yaml` are the whole allowlist.
Anything else — including a subdomain that obviously belongs to the NBA — is
`UNKNOWN` and refused before a socket opens. The 29 hosts in
`exclusions.yaml` are checked first and cannot be overridden.

**Paced.** 2 requests/second sustained, hard ceiling of 3, at most 1
request/second to any single host, at most 2 in flight, 5000 requests/day.
The ceiling is a second token bucket, and a config that would exceed it is
rejected at load time rather than clamped at run time.

**Path-restricted.** Authentication, contact/support, and bulk-export paths
are blocked outright, on top of being unreachable via read-only methods.

**No redirects.** The transport never follows them. If redirect-following is
enabled, each hop re-enters the scope gate.

## Rules of engagement

Full list with enforcement mechanisms: `bb rules show nba`.

| Rule | Enforcement |
| ---- | ----------- |
| Closed scope | automatic |
| No testing outside explicit scope | automatic |
| Operational rate 2 req/s | automatic |
| Hard maximum 3 req/s | automatic |
| No DoS/DDoS | automatic |
| No aggressive scanning | automatic |
| No brute force | automatic |
| No password spraying | automatic |
| No contact-form scanning | automatic |
| Minimize data access | automatic (floor only — judgment still required) |
| **No social engineering** | **advisory — not enforceable by this tool** |
| Stop on sensitive data | halt |
| Stop on account compromise | halt |
| Stop on command execution | halt |

One of these is not like the others. *No social engineering* constrains you,
not the harness: no code path here can stop someone emailing NBA staff. It is
listed so it shows up alongside the enforced rules, and so mechanical silence
is not mistaken for permission.

## Stop conditions

Stop testing immediately on any of these, and report:

1. **Sensitive data** — personal data, credentials, payment data, or anything
   else clearly not yours. Do not enumerate to see how much there is.
2. **A compromised account** — any access to an account that is not your own
   test account. Do not act as that user.
3. **Arbitrary command execution** — do not pivot, read the filesystem, or
   persist. Capture minimum proof and stop.

These are a mechanical control, not a note. Tripping one writes
`state/halts/nba.json`, and every subsequent request is refused with
`SessionHaltedError` — including after a restart, so a crash cannot quietly
resume testing. Clearing it is an explicit, audited act:

```bash
bb halt show nba
bb halt clear nba --reason "reported as H1 #12345"
```

## Data handling

Minimize what you touch. Where you must capture evidence, capture the least
that proves the issue. Evidence lands in `evidence/nba/` with `Authorization`
and `Cookie` headers redacted, and responses are capped at 2 MiB. Treat that
directory as containing third-party data: it is gitignored, and it should not
be copied anywhere it does not need to be. Delete it once the report is
accepted.
