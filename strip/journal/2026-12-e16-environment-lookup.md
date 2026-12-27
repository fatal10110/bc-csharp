# 2026-12 — E16: no library setting from the environment (#85)

## What

Upstream reads its properties from the thread first and from the process environment second. The namespace rewrite
renames the keys but keeps the lookup, so on desktop and Linux a variable such as
`TurboHTTP.SecureProtocol.Org.BouncyCastle.Rsa.AllowUnsafeModulus=true` changed how the vendored library treats peer
input. The owner decided to cut the environment and keep the thread properties. `Platform.GetEnvironmentVariable` now
returns `null`.

On the unchanged library, both DLLs (ns21, netfx), each of these held; with the cut none does:

| Variable (rewritten name) | Effect before |
| --- | --- |
| `...Pkcs1.NotStrict=True` | an oversized PKCS#1 v1.5 block is accepted |
| `...Rsa.AllowUnsafeModulus=True` | `RsaKeyParameters` accepts a modulus divisible by 3 |
| `...Asn1.AllowUnsafeInteger=True` | the INTEGER `00 01` (redundant leading octet) is accepted |
| `...Pkcs1.Strict=False` (legacy) | `Pkcs1Encoding.StrictLengthEnabled` starts as false |

The RSA bounds of `TurboKeyFactory` (2048 to 8192 bits, exponent up to 64 bits) are constants and never depended on a
property.

## Files

- `crypto/src/util/Platform.cs`: `GetEnvironmentVariable`, one hunk.
- `strip/smoke/rows/EnvironmentOverrideRows.cs`: `environment-overrides/*`, four rows.
- `strip/upstream-expected-failures.txt`: `StreamLimitTest.ConfigureMaxLimitViaEnvironment`.
- `STRIP_PLAN_V2.md`: §3 row E16 and the list of behavioural cuts.

## Decisions

- **One place.** `Platform.GetEnvironmentVariable` is the only environment read in the library. It has two callers:
  `Properties.GetProperty`, and the static constructor of `Pkcs1Encoding`, which reads its own legacy variable and
  which the issue does not name. `null` means "not set" to both, so each keeps its default.
- **Thread properties stay.** They are set by code in the process, not by whoever starts it. Each row also checks that
  the thread property still overrides, which shows that the probe can see the switch.
- **The legacy variable needs a fresh static constructor.** Earlier rows have already run the one of `Pkcs1Encoding`.
  The row loads a second copy of the DLL under test in its own `AssemblyLoadContext`; no child process is needed.
- **Doc comments in `Properties.cs` are left alone.** They still say that environment variables are read. Editing them
  would add a second upstream file to the rebase surface for text only.

## Deferred

Nothing. `CLAUDE.md` §4 and `strip/docs/agents/architecture.md` still say "E1–E15"; lanes do not edit them.

## How verified

- Rows run against the DLLs of the unchanged library (all four fail on both), then with the cut.
- `./tools/ci/check.sh` (enforce, smoke on both DLLs).
- `strip/tool/upstream_tests.py`, the whole kept-surface filter: 505 tests, 0 regressions, one E16 expected failure.
- `EnvironmentSetUp.cs` also sets a library property through the environment (`Pkcs12.StoreIterationCount`). Its only
  reader is under `pkcs/`, which the strip denies; the fixture `Pkcs12StoreTest` fails the same two tests with and
  without the cut (RSA modulus size, E8).
- Not run: Unity, device.
