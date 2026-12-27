# lanewright profile for bc-csharp (strip-v2)

Multi-PR runs use the [lanewright](https://github.com/fatal10110/lanewright) plugin (this profile
targets lanewright 0.6.10; it replaced the in-repo `bcstrip-waves` runner). The profile is
`profile.json`; its prompt texts are in `prompts/`. `plan.example.json` is a waves-and-tracks plan
in lanewright's format (its issue numbers are historical).

```text
/plugin marketplace add fatal10110/lanewright
/plugin install lanewright@lanewright
```

Needs Node.js 22.13+ (the `lw` CLI) and an authenticated `gh`. Ask Claude to "plan" a set of issues
or to "run the lanes"; the `lanewright:plan` and `lanewright:run` skills do the rest. Resolve the
profile with `node <plugin>/cli/lw.mjs profile --write --file .lanewright/profile.json`.

- Run state: `<repo-parent>/bc-csharp-worktrees/.lanewright/<run>/`.
- Lane worktrees: `bc-csharp-worktrees/wf-<slug>` on branch `wf/<slug>` from `origin/strip-v2`;
  review worktrees: `bc-csharp-worktrees/review-<slug>` (detached).
- Single issues still go through `bcstrip-issue`, PR reviews through `bcstrip-pr-review`.

## What the profile sets

- **Base and landing:** lanes branch from `strip-v2` and squash-merge into it, one commit per lane,
  so the edge-cut series stays rebase-able.
- **Gates:** `ci` (the aggregate `ci` check must be present and green) and `threads` (0 unresolved
  review threads, CodeQL alerts included). The ruleset of `strip-v2` does not require resolved
  conversations, so the `threads` gate is what enforces that rule in a run.
- **Skills:** the lane agents follow `bcstrip-issue`, `bcstrip-pr-review` (with both specialist
  rubrics, applied by the review agent itself) and `bcstrip-pr-review-comments`.
- **Helpers:** `cs-scout` (the plugin's `lw-scout`) and `rfc-researcher`
  (`.claude/agents/rfc-researcher.md`, one request per lane). There is no test-runner helper: lanes
  run their own checks, a long one through `lw job`.
- **Models:** implementation and review agents run on the session model; the brief runs on
  `sonnet`, the mechanical roles on `haiku`. Set a lane's `implModel` only for mechanical lanes
  (docs, issue hygiene), never for TLS, crypto, edge-cut or strip-tooling lanes.
- **Lane agents have no MCP tools:** GitHub goes through `gh api` (REST).

## Before launching

- **No bump is in progress or planned during the run.** A bump rebases `strip-v2` onto a new
  upstream and the owner force-pushes it; every open lane branch and PR would then sit on a
  rewritten base. Finish or stop the run first, bump, then start a new run.
- `./tools/ci/check.sh` is green on a clean `origin/strip-v2` worktree, and CI on `strip-v2` is green
  (the ruleset requires the `ci` check; a red base holds every merge).
- The session's settings allow the merge call. `.claude/settings.json` commits the rule
  `Bash(gh api -X PUT repos/fatal10110/bc-csharp/pulls/*/merge *)`, so the merge agent's call runs
  without a permission prompt. Without the rule a lane ends `merge_blocked` after all its work, and
  its PR is merged by hand (`lw landed` records it). The rule removes a prompt and nothing else:
  outside a lanewright run, `CLAUDE.md` §7 still forbids a merge without the owner's authorization.
- No leftover `wf-<slug>` worktree or `wf/<slug>` branch uses a planned slug, and no open PR already
  covers a lane.

## Planning rules

- **Lane** = one PR. Combine issues that touch the same function or file for the same reason, or
  would conflict with each other. Keep a lane to one reviewable change; an edge cut stays one
  E-number (or one issue's E-range), so `strip-v2` keeps one commit per cut.
- **deps:** a lane that needs another lane's code waits until that lane has merged.
- **touches** and **hot** groups: lanes that share one never run together. Typical hot groups:
  `bctlscrypto` (`crypto/src/tls/crypto/impl/bc/BcTlsCrypto.cs`), `tls-client`
  (`crypto/src/tls/AbstractTlsClient.cs`, `DefaultTlsClient.cs`), `x509` (`crypto/src/x509/`),
  `turbo` (`crypto/src/turbo/`), `strip-tool` (`strip/tool/`, `strip/strip.sh`), `ci` (`.github/`,
  `tools/ci/`) and `claude-md` (lanes whose note lets them edit `CLAUDE.md`, `AGENTS.md` or the
  guides in `strip/docs/agents/`; no other lane edits them).
- Leave out (list under `exclusions`): issues that need an owner decision, wait on turboHTTP (label
  `blocked:external`), would post anything to bcgit/bc-csharp, belong to another session's
  uncommitted work, or are trackers (epic #3 and the parents #4, #12, #22, #28: never close or edit
  them).
- An audit-only lane (close already-done issues, file follow-ups) says so in `note`; it ends
  `no_change` with no PR.
- Concurrency: the Workflow tool caps concurrent agents per workflow at `min(16, CPUs - 2)`; a lane
  needs two, and lanewright's `slots` run arg defaults to 2 (one lane per worker). On an 8-CPU box
  pass `slots: 6` (three lanes per workflow). The local gate builds the strip once per define set,
  which is CPU-heavy: with more than about 4 lanes building at once pass `slots: 4`. `slots` is a
  run arg of the `lanewright:run` launch, not a profile field.

## Options left at their defaults

- `updateBranch` stays `always`: the ruleset of `strip-v2` requires branches to be up to date, so
  `required` would change nothing.
- `earlyGates` and `localGateSlots` act on `local` gates only, and the profile has none (`ci` and
  `threads`): agents run `check.sh` themselves, and CI runs `check.sh --full`.
- No `pricing`: `lw metrics` reports tokens and minutes, not cost. `metricsCommands` makes it count
  the calls and minutes of `check.sh`, `strip.sh` and `dotnet test`.

## After a run

- Each "Closes" issue is closed (the parents #4, #12, #22, #28 track them as GitHub sub-issues;
  there is nothing to tick), and no `wf-<slug>` or `review-<slug>` worktree remains for a merged
  lane.
- After a run that merged an edge cut, run `python3 strip/tool/upstream_tests.py` on the new
  `origin/strip-v2` (`testing.md`): a regression it reports is fixed or listed with its E-number.
- If the strip status changed, update `strip/docs/agents/project-status.md` in one follow-up PR
  (lanes never edit it).
- Behavior that only Unity or a device shows stays unverified until it is checked in Unity 2021.3
  (`testing.md`, "Unity validation").
