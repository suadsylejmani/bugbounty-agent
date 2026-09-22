# bugbounty-agent — operating instructions (Claude Code)

**The operating contract for this repository is [`AGENTS.md`](AGENTS.md). Read
it in full and follow it.** It is agent-neutral and is the single source of
truth, so Claude Code and Codex (and any other agent) behave identically here.
Everything that used to live in this file now lives there — the absolute
rules, the workflow, the roles, the state model and the commands.

Do not skip it: nothing target-facing starts until you have read `AGENTS.md`,
loaded the selected program, and verified scope.

## Claude-Code-specific notes

- Claude Code loads this file automatically; it points you to `AGENTS.md`.
  Read that next.
- The role files under `agents/` say "Read `../AGENTS.md` first" — that is the
  same contract.
- For real isolation you may wire the `agents/*.md` roles as native Claude
  Code subagents under `.claude/agents/`. Optional; not set up today.

The one rule worth repeating here so it is never missed: **every target-facing
action goes through `bb` or the gated `tools/` scripts — never a raw shell,
`curl`, WebFetch, or a browser tool.** That is the only reason scope, the
approval gate, rate limiting and the audit trail apply.
