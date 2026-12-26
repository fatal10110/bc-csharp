# 2026-12 — gate on the symbols kept files test in #if (#84, second criterion)

## What

The strip output is the same for every define set as long as no set defines a symbol that a kept file tests in
`#if`. That was true of the two captured sets, but nothing checked it: a new Unity capture with, say,
`NET40_OR_GREATER` would have switched on other code paths, and the gate would have stayed clean if they compiled.
`closure.py` now fails (enforce) or logs (`--report`) one line per captured set and such symbol.

## Files

- `strip/tool/defines.py`: `tested_symbols` (symbol -> files, from `#if`/`#elif` conditions),
  `check_tested_symbols`, and the explicit list `EXPECTED_TESTED_SYMBOLS`, empty today.
- `strip/tool/closure.py`: reads the kept files after the sweep, prints the symbols they test, and has the new
  fail check `check_tested_symbols` in `CHECKS`.
- `strip/tool/test_define_symbols.py`: the scanner, the check, and `closure.main` on a fixture tree.

## Decisions

- **The symbols come from the kept files of the run**, not from a list. Today they are the 14 framework symbols
  of #84 plus `DEBUG`.
- **`DEBUG` is not on the expected list.** `closure.py` reads only the captured sets, and the DEBUG variant is
  derived in `build.py`, so the variant passes without an exception. A captured set with `DEBUG` in it fails:
  the captures are player builds. For it (any `LEAK_SUSPECTS` symbol) the failure line asks for a new capture, not
  for an entry on the expected list.
- **`strip/roots` is not scanned.** Those are turboHTTP's files. `TurboTlsAuthentication.cs` tests
  `UNITY_ANDROID`, which both captured sets define on purpose. `crypto/src/turbo/` is kept code and is scanned.
- **A fail check of `closure.py`, not a new `strip.sh` step.** It needs the kept list and the define file, which
  `closure.py` has, and it uses the enforce and report handling of the other checks.
- **Conditions are read from the raw text**, so one inside a block comment would count. That can only ask for a
  review too many. Today it makes no difference: raw and comment-blanked text give the same symbols for all
  2299 files under `crypto/src`.
- With `--set`, only the selected sets are checked, against the files kept for them.

## Deferred

#84 stays open for its other criteria: the capture from Unity 2022.3 and 6000.x, the non-Android consumer set,
and the Unity versions named in `CLAUDE.md` and the guides.

## Verified

- On the old scripts, 7 of the 9 new tests fail. The other two assert that a clean set passes.
- A real `closure.py` run on a copy of `unity-defines.txt` with `NET40_OR_GREATER` added to both sets: exit 1, with
  one line per set as the only failures. All other checks passed, so the old gate accepted that capture.
- `./tools/ci/check.sh` (enforce, with the smoke suite); the result is in the PR.
- Not run: Unity, devices. `Lib/` content is not changed.
