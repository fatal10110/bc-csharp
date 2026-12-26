# 2026-12 — TLS 1.2 policy smoke rows: renegotiation_info and HelloRequest (#87)

## What

Two smoke rows (group `tls12-policy`) pin what the TLS 1.2 client already does. No library change.

- `tls12-no-renegotiation-info-rejected`: a ServerHello without `renegotiation_info` ends the handshake with a
  fatal `handshake_failure` (`AbstractTlsPeer.NotifySecureRenegotiation`; RFC 5746 4.1).
- `tls12-hello-request-post-handshake`: a HelloRequest after the handshake is answered with a
  `no_renegotiation` warning, no ClientHello follows, and the connection still carries data
  (`TlsProtocol.RefuseRenegotiation`; RFC 5246 7.2.2 and 7.4.1.1).

## Files

- `strip/smoke/rows/Tls12PolicyRows.cs`, `strip/smoke/server/SmokeTls12PolicyServers.cs` (both new).

## Decisions

- **The first row runs its own control.** The same flight with the extension must get past the ServerHello and
  fail on a tripwire (`unexpected_message`). BC also reports `handshake_failure` when a server closes during the
  handshake, so the row checks the alert the server received, not only the exception.
- **Raw flight for the first row.** BASE `TlsServerProtocol` always answers the SCSV. The ServerHello and the
  tripwire share one record, so the client never closes with unread bytes and its alert is not lost to a reset.
- **The second row compares the server's whole event log**, so a missing alert, a new ClientHello or a dropped
  connection all fail it. The server subclass tolerates `no_renegotiation`, which BASE makes fatal.

## Deferred

- The extended master secret policy and its row `tls12-no-ems` wait for the owner; #87 stays open for them.

## Verified

- `./tools/ci/check.sh` (enforce): both rows pass on `TurboBC.ns21.dll` and `TurboBC.netfx.dll`.
- Each row fails when it should, on both DLLs (temporary edits, not committed): the first against a server that
  always sends the extension and one that never does, the second against a server that sends no HelloRequest.
  With `NotifySecureRenegotiation` accepting and `RefuseRenegotiation` silent in the library, both fail and no
  other fast row does.
- Not run: Unity, device, the slow smoke rows, `crypto/test` (no library change).
