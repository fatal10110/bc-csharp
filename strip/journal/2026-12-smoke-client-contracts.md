# 2026-12 Smoke: SmokeTlsClient level with TurboTlsClient, consumer contract rows (#81)

## What

- `SmokeTlsClient` now makes the consumer's ALPN check at `ROOTS_SHA` `c220973`: an application protocol the
  client did not offer fails the handshake with `illegal_parameter` and the same detail text, from
  `ProcessServerExtensions` and again from `NotifyHandshakeComplete`. Its header lists every remaining difference.
- New row group `consumer-contract`, six rows on every DLL:
  - `alpn-unoffered-client-rejects-tls13`/`-tls12`: the server selects `smoke/unoffered`. The client raises
    `illegal_parameter(47)` with the consumer's detail, reports nothing as negotiated, and the server receives
    the alert.
  - `alpn-unoffered-engine-accepts-tls13`/`-tls12`: the same server with the client's check off.
  - `fatal-alert-message-format`: `TlsFatalAlert.Message` is `name(code); detail`, with and without a cause;
    `name(code)` alone without a detail and for `TlsFatalAlertReceived`. `BouncyCastleTlsProvider.AlertDetail`
    parses this.
  - `shared-random-reseeded-per-handshake`: one `SecureRandom`, `SetSeed(GenerateSeed(32))` before a TLS 1.3 and
    then a TLS 1.2 handshake, each with an echo (`BouncyCastleTlsProvider.HandshakeRandom`).

**Finding: the engine does not reject an unoffered ALPN selection.** `TlsClientProtocol` stores the server's
name in `SecurityParameters.ApplicationProtocol` without comparing it with the offer (ServerHello for TLS 1.2,
EncryptedExtensions for TLS 1.3). Without the client's check the handshake completes on both DLLs and both
versions, and reports the unoffered name. turboHTTP's own check is the only one. The engine does reject an ALPN
extension the client never sent (`unsupported_extension`), by reading; no row covers that.

## Files

- `strip/smoke/client/SmokeTlsClient.cs`: the check, the `RejectUnofferedAlpn` switch, the header.
- `strip/smoke/server/SmokeAlpnServers.cs` (new): `SmokeFixedAlpnServer`, one fixed name whatever the offer.
- `strip/smoke/rows/ConsumerContractRows.cs` (new).
- `strip/smoke/rows/TimeoutRows.cs`: comment only, what the rows do and do not cover.

## Decisions

- **`timeout/*` rows kept unchanged, with the `GetHandshakeTimeoutMillis` override.** Plan section 5 step 5 asks for
  both, and the blocking API they test is still in the kept surface. The consumer does not use it: it runs the
  engine non-blocking, where `CheckHandshakeTimeout` is never reached, and its provider enforces the deadline. So
  the rows say nothing about turboHTTP's handshake deadline, and the file now says that.
- **A switch, not a second client class**, to see the engine without the check: the rest of the client stays the
  same code. It is on by default, so every other row runs with the consumer's check.
- **`RequiresCloseNotify` and the two status-request overrides are not copied.** The consumer sets the values the
  stripped library already has. Copying them would hide a changed library default (E4) from the truncation and
  ClientHello rows.
- **The engine is not cut here.** RFC 7301 section 3.2 binds the server; it names no alert for a client that
  receives another name. The accept rows fail if a bump adds a check, so the change gets noticed.
- **The rejection rows drive the engine by hand** and half-close after the alert, so the server always reads it
  (a plain close with unread input can reset the connection first).

## Not covered

- `SetSeed` is exercised, not proven to change the generator's state: a `SetSeed` that did nothing would pass.
- `BouncyCastleTlsStream` reading `TlsProtocol.m_inputBuffers` has no smoke row. Step 3c compiles it on the
  netstandard2.1 sets, so a rename fails the strip.

## How verified

- `./tools/ci/check.sh` on Linux: OK. Smoke 286/286 on `TurboBC.ns21` and `TurboBC.netfx` (slow row skipped),
  27/27 DEBUG; closure 680 files, 0 deny hits, budget 680 of 748.
- `strip/smoke/run.sh --filter timeout --slow` on both DLLs: 3/3 each, the 30 s row included.
- Mutation: with the client's check off by default, both `client-rejects` rows fail on both DLLs ("expected
  TlsFatalAlert, nothing thrown").
- Not run: `check.sh --full` (CI runs it), Unity / IL2CPP. Nothing in `Lib/` changed.
