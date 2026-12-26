# Multi-PR runs move to the lanewright plugin

## What

The in-repo `bcstrip-waves` runner (skill, `waves.js`, its simulation, the `wave-*` agent types and
`wave_mail.py`) is replaced by the [lanewright](https://github.com/fatal10110/lanewright) plugin,
configured by `.lanewright/profile.json` (lanewright 0.6.10). The engine and the mailbox CLI now
live in the plugin; this repository keeps only what is specific to it: the profile, its prompt
texts, the agent tools and the `rfc-researcher` helper agent. turboHTTP's migration was the
template.

No library, strip pipeline or smoke-suite file changes.

## Files

- Added `.lanewright/`: `profile.json`, `prompts/` (`checks`, `env`, `brief`, `implement`,
  `review`, `merge`, `pr`), `README.md` (planning rules, hot groups, preflight, post-run checklist)
  and `plan.example.json` (moved from the skill, unchanged).
- Removed `.claude/skills/bcstrip-waves/` (`SKILL.md`, `waves.js`, `waves_sim.mjs`) and the agent
  types `wave-brief`, `wave-coord`, `wave-deliver`, `wave-impl`, `wave-merge`, `wave-review`,
  `wave-runner`, `wave-scout`. `wave-researcher` became `.claude/agents/rfc-researcher.md`.
- `tools/agent-tools/`: `wave_mail.py` and `test_wave_mail.py` removed. New `agent_env.py` holds what
  the other tools took from it: the primary checkout, the GitHub repository, the cache directory and
  `stop_banner`, which now asks `lw stopcheck`. `look.py`, `issue_slice.py`, `issue_search.py` and
  `pr_search.py` import it. `test_agent_tools.py` drops the `wave_mail` cases and gains `StopBanner`.
- `tools/ci/check.sh`, `.github/workflows/ci.yml`: the waves simulation step is gone (`--full` no
  longer uses node).
- `CLAUDE.md`, `strip/docs/agents/{tooling,testing,project-status}.md` and the three `bcstrip-*`
  skills: references to the old runner now name lanewright; thread listing goes through `gh`.

## Decisions

- **The prompt texts are a port, not a rewrite.** Test scope, environment rules, brief steps, the
  specialist rubrics and the thread policy of #70 come from `waves.js`. Parts lanewright's own
  prompts already state (worktrees, waiting, batching, checkpoints) were left out.
- **Gates `ci` and `threads`, `requiredChecks: ["ci"]`.** Same rule as before: the aggregate `ci`
  check green and 0 unresolved threads. The ruleset of `strip-v2` (read through the API on
  2026-12-26) requires `ci` and up-to-date branches and allows squash only; it does not require
  resolved conversations, so the `threads` gate is the only enforcement of #70 in a run.
- **Thread policy unchanged:** no optional findings, every unresolved thread is action required,
  the implementation agent settles and resolves each, and a CodeQL thread is closed only by a code
  fix or an alert dismissal with a written reason.
- **No `runner` helper.** lanewright's profile reference advises against one: lanes run their own
  checks and start a long one with `lw job`.
- **Lane agents use `gh api` (REST), not the GitHub MCP tools.** lanewright's agent types carry no
  MCP tools.
- **No model rules, no `pricing`.** Implementation and review stay on the session model; a plan sets
  `implModel` on a mechanical lane, as before.
- **The merge permission is not committed.** A run needs
  `Bash(gh api -X PUT repos/fatal10110/bc-csharp/pulls/*/merge *)` in the session's settings; adding
  a committed `.claude/settings.json` is the owner's decision (`.lanewright/README.md`).
  Later decided: the owner asked for the rule, see `2026-12-lanewright-merge-permission.md`.

## Behavior that differs from bcstrip-waves

- `threads_open` rounds count against `maxRounds` (8). The old runner counted them apart, at most 3
  per lane.
- `wave_mail.py threads --pr N` is gone. Threads are listed with `gh api graphql` (`reviewThreads`)
  or the REST route; a CodeQL alert number is read from the thread's `/security/code-scanning/<n>`
  link, where the old command printed it as `alert`.
- Run state and tool caches move from `bc-csharp-worktrees/.waves` to
  `bc-csharp-worktrees/.lanewright`. The tools' environment overrides are now `LW_STATE`,
  `AGENT_TOOLS_REPO`, `AGENT_TOOLS_CACHE` and `AGENT_TOOLS_GH` (were `WAVES_ROOT`, `WAVES_REPO`,
  `WAVES_GH`). A run started by the old runner cannot be resumed by lanewright.
- The runner is no longer tested here: the simulation and the mailbox tests left with the code they
  covered, and lanewright tests its engine and CLI in its own repository.

## Deferrals

None filed. One owner decision is open and listed in the PR: committing the merge permission.

## How verified

- `python3 -m unittest discover -s tools/agent-tools -p 'test_*.py'`: 13 tests pass. The three
  `StopBanner` tests fail on the old code (no `agent_env` module).
- `lw profile --write --file .lanewright/profile.json` resolves the profile; `lw validate
  .lanewright/plan.example.json` prints `"ok": true`.
- With the installed plugin: `lw engine` wrote an engine copy for the example plan and printed its
  merger and track launches; `lw worktree` created a lane worktree from `origin/strip-v2`; after
  `lw stop`, `look.py --root <that worktree>` printed `### STOP` and `lw stopcheck` exited 3. The
  test run, worktree and branch were removed afterwards.
- `gh api repos/fatal10110/bc-csharp/pulls/82/ccr/review_threads` answers in a cloud session, where
  GraphQL is refused.
- `./tools/ci/check.sh --full` in a cloud container: the format steps, the strip enforce run (smoke passed on
  `TurboBC.netfx`, `TurboBC.ns21` and `TurboBC.ns21-debug`), 126/126 turbo NUnit tests and the 13 agent-tools
  tests pass. It exits 1 there because 7 `strip/tool` tests fail with `rm: command not found`: the container
  wraps `rm`, and those tests build an isolated `PATH` from it. With `/usr/bin` first on `PATH` all 215
  `strip/tool` tests pass. `strip/tool` is untouched by this change. actionlint and shellcheck are not
  installed there; CI runs them.

## Not run

- No lanewright run was launched: no lane has been implemented, reviewed or merged through this
  profile yet. The first real run is the test of the prompt texts.
- Unity and device checks: not applicable, no shipped file changes.
