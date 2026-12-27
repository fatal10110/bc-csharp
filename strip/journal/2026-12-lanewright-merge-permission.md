# Commit the merge permission for lanewright runs (2026-12)

## What

`.claude/settings.json` now allows `Bash(gh api -X PUT repos/fatal10110/bc-csharp/pulls/*/merge *)`.
lanewright's merge agent merges a lane's PR with
`gh api -X PUT repos/<repo>/pulls/<pr>/merge -f merge_method=squash -f sha=<head>`; without an allow
rule for that call a lane ends `merge_blocked` after its review loop and the PR is merged by hand.
The migration (`2026-12-lanewright-migration.md`) left the rule out as the owner's decision. The
owner asked for it on 2026-12-26.

## Files

- `.claude/settings.json` (new): the one allow rule.
- `.lanewright/README.md`: "Before launching" says the rule is committed and what it does not change.
- `tools/agent-tools/test_agent_tools.py`: `MergePermission` checks that the settings allow the merge
  call for the repository `.lanewright/profile.json` names.
- `strip/journal/2026-12-lanewright-migration.md`: one line pointing here.

## Decisions

- **Rule text is lanewright's own** (plugin 0.6.10, `skills/run/SKILL.md`), with the profile's repo.
  It covers the merge call only: `update-branch` and every other `gh api` call keep their prompts.
- **The rule applies to every Claude Code session in this checkout,** not only to a lanewright run.
  It removes a permission prompt and grants no authorization: `CLAUDE.md` §7 ("Never merge without
  authorization. Starting a lanewright run authorizes the merges of its lanes.") is unchanged. The
  `strip-v2` ruleset still requires the `ci` check and a squash merge.

## Deferrals

None.

## How verified

- `python3 -m unittest discover -s tools/agent-tools -p 'test_*.py'`: the new test fails without
  `.claude/settings.json` and passes with it.
- `./tools/ci/check.sh --full`: see the PR's "Local gates" section.

## Not run

- No lanewright run was launched, so the merge agent's call has not been seen to pass the permission
  check with this rule. Unity and devices: not applicable (no library change).
