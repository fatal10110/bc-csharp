# 2026-12 — strip output integrity: smoke hook, line endings, strip commit, roots lag (#88, #90, #91)

## What

- `strip.sh` in enforce mode ended "clean" and packaged when `strip/smoke/run.sh` was missing or not
  executable. That is now a fail check: enforce exits 1, `--report` logs it and marks the package
  "Not for handover" (#88).
- `package.py` refuses a CR in any file it copies into `Lib/` (the `.cs` files and `LICENSE.md`), so a
  checkout with `core.autocrlf=true` cannot give a different package (#90).
- `STRIP_INFO.md` has a `Strip commit` line: `HEAD` of this repository, plus the number of changed or
  untracked paths when the tree was not clean (#91).
- `refresh_roots.py --check --turbohttp <path> [--rev <rev>]` reports whether `strip/roots` differs from
  turboHTTP's consumer files, and writes nothing (#91).

## Files

- `strip/strip.sh`, `strip/tool/package.py`, `strip/tool/refresh_roots.py`.
- `strip/tool/test_strip_sh.py`: the fake repository now always has a smoke hook; new cases for a missing and a
  non-executable hook, and for the mode bit of `strip/smoke/run.sh` in the index.
- `strip/tool/test_package.py`, `strip/tool/test_refresh_roots.py`: one case per behavior above.
- `strip/docs/agents/tooling.md`: the lag check.

## Decisions

- **Fail on CR, do not normalize.** The Lib copies stay byte-identical to the rewritten tree the builds and the
  smoke suite ran on. `.gitattributes` is upstream's and stays as it is. In `strip.sh` this is a tool error
  (exit 3) in both modes, like every other `package.py` refusal.
- **Untracked files make the tree "not clean", ignored ones do not.** `closure.py` reads the working tree, so
  an untracked source can end up in the package. `strip/work` and `strip/out` are ignored.
- **`package.py` asks git itself** (`--repo`, which it already had for the shadow diff); `strip.sh` passes
  nothing new.
- **The lag check is a mode of `refresh_roots.py`, not a `strip.sh --report` line.** `--report` runs the whole
  pipeline, and the check is meant to be cheap. It compares content, not commit ids: a turboHTTP commit that
  leaves the four consumer files alone is no lag.

## Deferred

- The `project-status.md` item of #91 has its own PR; #91 stays open for it.

## Verified

- Each new behavior test fails on the old scripts; the mode-bit test pins a bit that was already right.
- `./tools/ci/check.sh` (enforce, with the smoke suite); the result is in the PR.
- Not run: `--check` against a real turboHTTP checkout (none in the container; the test uses a fake
  repository), a real `core.autocrlf=true` checkout, Unity, devices. `Lib/` content is not changed.
