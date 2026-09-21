# programs/

One YAML file per authorized engagement. The filename stem is the default
slug.

Rules:

- **Transcribe, do not infer.** Write down only what the program's published
  policy actually lists. Anything you leave out is `UNKNOWN`, and `UNKNOWN` is
  blocked — that is the safe failure mode.
- **`*.example.com` does not include `example.com`.** List the apex separately
  if the program includes it.
- **Out-of-scope wins.** An out-of-scope rule beats any in-scope rule, so you
  can carve exclusions out of a wildcard.
- **Set `status: paused`** to freeze a program without deleting its config;
  the policy gate then refuses every request.

Validate a file with:

```bash
bba programs show <slug>
```
