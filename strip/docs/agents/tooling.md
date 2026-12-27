# Tooling

Load when working on the local gate, CI, prerequisites, agent tools or a bump.

## Local gate (`tools/ci/check.sh`)

- **Fast mode** (before every push):
  - `dotnet format whitespace` on changed fork-owned C# (`crypto/src/turbo`, `strip`, `tools`);
  - a trailing-whitespace check on added lines only in changed upstream C# (upstream files are never reformatted);
  - `strip/strip.sh` in enforce mode.
  - The fast gate does not build the whole library: code outside the closure may stop compiling after a
    cut. `--full` builds it at net6.0 for the turbo NUnit tests, with the test sources listed in
    `strip/upstream-tests-exclude.txt` removed. Zero matching tests fails the step.
- **`--full`** (before opening a PR) adds actionlint, shellcheck, the turbo NUnit tests
  (`FullyQualifiedName~Org.BouncyCastle.Turbo`, net6.0 with roll-forward) and the Python tool tests.
- **`--fix`** applies the whitespace formatting.
- **`CHECK_BASE`** (default `origin/strip-v2`) is what "changed" is diffed against.

## CI

- `.github/workflows/ci.yml` runs `check.sh --full` on PRs to `strip-v2` and on pushes to it. The
  aggregate required check is `ci`.
- `.github/workflows/codeql.yml` analyses fork-owned code only (`crypto/src/turbo`, `strip`, `tools`,
  `.github`). It ignores `strip/roots/`, the mirrored turboHTTP code that must stay byte-identical.
- PRs are squash-merged; one commit per PR keeps the edge-cut series rebase-able.
- **A PR merges only with 0 unresolved review threads, CodeQL alerts included** (#70).
  - Every thread gets a reply and is resolved.
  - A CodeQL thread can be closed only by a code fix, or by dismissing the alert with a written
    reason (`won't fix` / `false positive` / `used in tests`).
  - The ruleset of `strip-v2` does not require resolved conversations: a lanewright run enforces this
    with its `threads` gate, and a PR merged by hand is checked by hand.
  - List the open threads with `gh api graphql` (`reviewThreads`), or with
    `gh api repos/fatal10110/bc-csharp/pulls/N/ccr/review_threads` where GraphQL is refused. A CodeQL
    thread's alert number is the one in its `/security/code-scanning/<n>` link.

## Prerequisites

- **Required:** .NET SDK 8, Python 3.8+, git, and OpenSSL 3.x for the smoke interop rows (system or Homebrew).
- **Optional:** actionlint, shellcheck.
- **Multi-PR runs:** Node.js 22.13+ for the lanewright `lw` CLI
  ([`.lanewright/README.md`](../../../.lanewright/README.md)); `look.py` asks it for the STOP signal of a
  stopping run.
- **Scoped upstream tests:** need the .NET 6 runtime or `DOTNET_ROLL_FORWARD=Major`, plus `../bc-test-data`.
- **`--refresh-roots`:** needs a turboHTTP checkout, read only.
- **Roots lag check:** `python3 strip/tool/refresh_roots.py --check --turbohttp <path> [--rev <rev>]` compares
  `strip/roots.sha256` with turboHTTP's consumer files at `--rev` (default `HEAD` of that checkout, so update it
  first). It takes a second, builds nothing and writes nothing. Exit 0: current; 1: refresh the roots; 2: error.
  Run it before a handover or a bump.
- **On WSL,** `dotnet` may live in `$HOME/.dotnet` and not be on a non-interactive `PATH`. Export it
  before running the gate.

## Agent tools (`tools/agent-tools/`, call by absolute path)

| Tool | Use |
| --- | --- |
| `look.py <spec>...` | ranges, C# declarations by name (`cs:PATH:Type.Member`), bounded rg; many lookups in one call |
| `issue_slice.py <n>` | an issue's body, newest comments, referenced issues and paths (cached) |
| `issue_search.py`, `pr_search.py` | search cached issues and closed PRs (dedupe follow-ups) |
| `agent_env.py` | shared by the tools above: the primary checkout, the GitHub repository, the cache directory (`<lanewright state>/.cache`) and the STOP signal (`lw stopcheck`) |

## Bumps (plan §6)

- **When:** at every upstream release or BC security advisory, and at least quarterly.
- **Fetch read-only:** `git fetch https://github.com/bcgit/bc-csharp.git master`. Never add a push remote for bcgit.
- **Steps:**
  1. Update `strip/BASE`.
  2. Rebase `strip-v2` with rerere (`git rebase --onto NEWBASE OLDBASE strip-v2`). The owner force-pushes.
  3. Run `strip.sh --old-base <OLDBASE>` and review the shadow diff in `STRIP_INFO.md`.
  4. Run `upstream_tests.py --update-base`, then hand over.
- **Never run lanes during a bump.**
