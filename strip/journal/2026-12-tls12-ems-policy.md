# 2026-12 — TLS 1.2 extended master secret policy: accept a server without it (#87)

## What

The policy is written down and pinned by a smoke row. No library change.

- **Policy (owner decision): accept.** The client offers `extended_master_secret` and completes the handshake with
  a TLS 1.2 server that does not answer it (`AbstractTlsPeer.RequiresExtendedMasterSecret()` returns false;
  enforcement would be in `TlsClientProtocol.ProcessServerHello`).
- **Reason.** RFC 7627 5.2 leaves it to the client: it aborts only if it does not wish to interoperate with legacy
  servers. Such a session is open to the key synchronization of RFC 7627 section 1, which is harmful with session
  resumption, renegotiation, client authentication or key material used for application-level authentication (5.4).
  The consumer has no resumption, no renegotiation and no client certificates, and the consumer files in
  `strip/roots` export no key material. Revisit the decision if it gains one of them.
- Row `tls12-no-ems` (group `tls12-policy`): the client offers the extension, the server ignores it, the handshake
  and an echo complete.

## Files

- `strip/smoke/rows/Tls12PolicyRows.cs`, `strip/smoke/server/SmokeTls12PolicyServers.cs`.

## Decisions

- **The row runs its own control.** The same client and server with the extension supported negotiate it, so the
  row also fails if the client stops offering it or the server knob stops working.
- **The server reports what was negotiated**, so `SmokeTlsClient` gets no new difference from the consumer. The two
  sides derive the master secret from their own view, so the Finished messages verify only if the views agree.
- **No override anywhere.** The consumer's `TurboTlsClient` and the smoke mirror both inherit the library default.

## Deferred

- Nothing. The renegotiation rows of #87 merged earlier (`2026-12-tls12-policy-rows.md`).

## Verified

- `./tools/ci/check.sh` (enforce): the row passes on `TurboBC.ns21.dll` and `TurboBC.netfx.dll`.
- The row fails when it should, on both DLLs (temporary edits, not committed): with a client whose
  `RequiresExtendedMasterSecret()` returns true (`handshake_failure`, "Extended Master Secret extension is
  required"), with a client that does not offer the extension, and with a server that always answers it.
- Not run: Unity, device, the slow smoke rows, `crypto/test` (no library change).
