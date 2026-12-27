# 2026-12 — why the Android define sets are enough for the consumer files (#84, third criterion)

## What

Both captured sets in `strip/unity-defines.txt` are Android sets, so the closure sees only the consumer code that
Android compiles. Today that is all of it, and `closure.py` now fails (enforce) or logs (`--report`) when it stops
being true.

## Why the Android sets are enough

- **Consumer files.** The four turboHTTP files in `strip/roots` have one conditional block:
  `TurboTlsAuthentication.cs:77`, `#if UNITY_ANDROID && !UNITY_EDITOR`, with no `#elif` or `#else`. Both sets define
  `UNITY_ANDROID` and not `UNITY_EDITOR`, so both compile it. No consumer code is left that only another platform
  compiles, so a Linux standalone set would add no Bouncy Castle call to the closure. The hand-written roots have
  no conditional.
- **Library files.** The kept files test only the 14 framework symbols of #84 (`NET*_OR_GREATER`,
  `NETCOREAPP*_OR_GREATER`, `NETSTANDARD*_OR_GREATER`) and `DEBUG` in `#if`; `closure.py` prints them on every run.
  None is a `UNITY_*` or other platform symbol, so another platform cannot change the library code. Also, no
  captured set defines any of the 15, which `check_tested_symbols` checks (`2026-12-define-symbol-gate.md`). That
  check covers the captured sets only: a platform symbol in a kept file would show in the printed list, not fail.

A branch for another platform (`#if UNITY_STANDALONE_LINUX`, or an `#else` on the Android block) would end this: its
Bouncy Castle calls would be missing from the closure, and turboHTTP would fail to compile or link on that platform
only. The new check fails for such a branch, also when it arrives through `--refresh-roots`.

## Files

- `strip/tool/defines.py`: `evaluate_condition` (C# `#if` expressions), `uncompiled_branches` (one file against
  define sets), `check_root_branches` (the failure lines).
- `strip/tool/closure.py`: the fail check `check_root_branches` in `CHECKS`.
- `strip/tool/test_root_branches.py`: new tests. `test_define_symbols.py`: its `closure.main` fixture is a base class
  now, and its root also compiles without `UNITY_ANDROID`.

## Decisions

- **No Linux define set.** Sets are captured from Unity, not written by hand, and none was captured for Linux.
- **All files under `--roots` are checked**, not only the four copies: a hidden branch in a hand-written root is the
  same gap.
- **Each file is checked against the sets that compile it** (`roots_for_set`): a branch in `BouncyCastleTlsStream.cs`
  that only `[netframework]` would compile fails, because that set builds the stand-in.
- **Every captured set counts, also with `--set`.** The check is about the captures, not about one narrowed run.
- **`UNITY_EDITOR` and `DEBUG` branches fail too.** No captured set defines them, and the DEBUG variant is built by
  `build.py` only. There is no exception list: such a branch needs a capture or a decision when it first appears.
- **`#define`, `#undef` and directives that do not parse or balance fail** instead of being guessed. Directives are
  read from the raw text, as in `tested_symbols`.

## Deferred

#84 stays open for the capture from Unity 2022.3 and 6000.x and for the Unity versions named in `CLAUDE.md` and the
guides (both the owner's).

## Verified

- `strip/tool/test_root_branches.py`: a Linux-only root gives exit 1 with one `FAIL` line, or one `REPORT` line with
  `--report`; the committed roots pass against the committed sets.
- `./tools/ci/check.sh` (enforce, with the smoke suite); the result is in the PR.
- Not run: Unity, devices. `Lib/` content is not changed. That `AndroidTrustManagerVerifier.cs`, which is not a root,
  calls no Bouncy Castle code is taken from `refresh_roots.py`; it was not checked again in turboHTTP.
