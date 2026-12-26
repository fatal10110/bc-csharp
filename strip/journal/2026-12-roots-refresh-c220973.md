# 2026-12 — roots refreshed to turboHTTP c220973, root stubs for the new turboHTTP types

## What

- `strip.sh --refresh-roots` against turboHTTP `main` failed: since `c4f3eb8` all four consumer files
  changed and now name turboHTTP types and members that `RootStubs.cs` and the `[netframework]` stream
  stand-in did not have. Both sets stopped with unresolved turboHTTP names and the closure collapsed to
  186 files.
- The closure roots now mirror turboHTTP `main` `c220973d66294d2f0e897182f1364e263086133b` (`ROOTS_SHA`,
  was `c4f3eb8`).
- What the consumer changed on the Bouncy Castle side:
  - `TurboTlsClient` no longer overrides `GetHandshakeTimeoutMillis` (the provider owns the deadline) and
    overrides `ProcessServerExtensions` to reject an application protocol it did not offer. It reads
    `SecurityParameters.ApplicationProtocol` and uses `ProtocolName.AsUtf8Encoding`/`GetUtf8Decoding`.
  - `TurboTlsAuthentication` matches the host against subjectAltName only. It no longer reads
    `X509Certificate.SubjectDN` or `X509Name.CN`.
  - `BouncyCastleTlsStream` subclasses `TlsClientProtocol` to read the protected field
    `TlsProtocol.m_inputBuffers` (`ByteQueueInputStream.Available`).
  - `BouncyCastleTlsProvider` and `BouncyCastleTlsStream` use no other new Bouncy Castle type.
- The kept set did not change, and `Lib/` is byte-identical to the previous output.

## Files

- `strip/roots/BouncyCastleTlsProvider.cs`, `BouncyCastleTlsStream.cs`, `TurboTlsClient.cs`,
  `TurboTlsAuthentication.cs`, `strip/ROOTS_SHA`, `strip/roots.sha256`: written by
  `refresh_roots.py --turbohttp <turboHTTP clone at c220973>`.
- `strip/roots/RootStubs.cs`: new stand-ins, signatures as in turboHTTP at `c220973`:
  - `TurboHTTP.Core.TlsBackend` (`Runtime/Core/TlsBackend.cs`);
  - `IBuiltInTlsProvider`, `ITlsBufferedInput`, `TlsHandshakeTimeout.DefaultMillis`, `TlsFailureCategory`,
    `TlsHandshakeException` (`Runtime/Transport/Tls/`);
  - `AbandonableTask.Observe` and `TransportBufferPool.Rent`/`Return`/`Abandon`
    (`Runtime/Transport/Internal/`), all throwing;
  - `TlsCertificateNameMatcher.Matches` takes `(host, dnsNames, ipAddresses)`; the subject-CN parameters
    are gone.
- `strip/roots/BouncyCastleTlsStream.net471.cs`: `HandshakeAsync(TlsClient)` without a token, and
  `Abort()`, both throwing.

## Decisions

- **Only the members the glue uses**, as before: `TlsHandshakeTimeout.Create` is left out.
- **`TlsHandshakeException` and the two enums are mirrored whole.** They are plain data, like `TlsResult`;
  the constructor stores its arguments and nothing else.
- **The `[netframework]` stand-in does not implement `ITlsBufferedInput`.** The provider never asks the
  stream for it; the real stream's Bouncy Castle surface, including `m_inputBuffers`, is compiled by the
  netstandard2.1 sets.
- **Rebase surface.** The consumer now depends on a protected upstream field, `TlsProtocol.m_inputBuffers`.
  It is declared without `#if` at `BASE` and is still `protected readonly ByteQueueInputStream` at upstream
  `master` `4c62fba5` (2026-12-18). Step 3c compiles the root against the rewritten netstandard2.1 DLL, so a
  bump that renames or hides the field fails the strip.

## Deferred

- The smoke suite's `SmokeTlsClient` mirrors `TurboTlsClient` as of an earlier `ROOTS_SHA`: it still
  overrides `GetHandshakeTimeoutMillis`, and it has no unoffered-ALPN check. Follow-up: #81.
- turboHTTP's `Runtime/Transport/BouncyCastle/README.md` Provenance table is turboHTTP's to update.

## How verified

- `./tools/ci/check.sh --full` on Linux (Ubuntu 24.04, .NET SDK 8.0.134, OpenSSL 3.0.13). Its enforce run
  reported:
  - closure: fixpoint 680 files, 1 namespace stub, 0 same-level ties;
  - deny: 0 hits; budget: 680 of 748; reflection scan: 681 files, 0 hits;
  - smoke: 277/277 on `TurboBC.ns21` and `TurboBC.netfx` (the slow row skipped), and 27/27 DEBUG.
  Turbo NUnit tests: 126 passed. `tools/agent-tools`: 41 OK. The waves simulation passed.
- `strip/tool` tests: 208 of 215 passed. The 7 failures (`test_strip_sh`, `test_debug_variant`) all end in
  `rm: command not found`: the tests build a `PATH` of symlinks from `shutil.which`, and in the cloud
  container used here `rm` resolves to a wrapper script that needs the real `rm` later on `PATH`. The same
  7 fail on unmodified `origin/strip-v2` in that container, so `check.sh --full` exits 1 there. CI is the
  check for this step.
- Not run locally: `actionlint` and `shellcheck` (not installed), and the slow smoke row.
- `Lib/` is unchanged: `diff -rq strip/out/Lib <turboHTTP c220973>/Runtime/Transport/BouncyCastle/Lib`
  shows only turboHTTP's own `TurboHTTP.SecureProtocol.asmdef` and its `.meta`.
- Not run: Unity / IL2CPP. Nothing in `Lib/` changed.
