# 2026-12 — E15: TLS engine on hostile record sequences (#86)

## What

Four engine behaviours found by code reading, probed first, then cut or accepted. What the unchanged library did,
recorded with the new `hostile-engine/*` rows on both DLLs (36 rows each, 20 failed, the same ones on ns21 and netfx):

| # | Input | Before | Now |
| --- | --- | --- | --- |
| 1 | TLS 1.3 handshake bytes after ServerHello (also after a HelloRetryRequest), Finished or KeyUpdate in the same record: a whole message, or 2 bytes of the next one with the rest under the next key | handshake and echo complete, blocking and non-blocking (16 rows) | `unexpected_message` |
| 2a | TLS 1.3 warning alert 200 (unknown) or `bad_certificate` | ignored | fatal, `TlsFatalAlertReceived` |
| 2b | 4096 empty application_data records (1.2, 1.3), `user_canceled` (1.3), unknown warnings (1.2) or ChangeCipherSpec records (1.3 handshake) | ignored, echo completes | unchanged, see Decisions |
| 3 | KeyUsage `03 01 00` | `IndexOutOfRangeException` as `decrypt_error` (1.3) / `internal_error` (1.2) | `bad_certificate` |

The issue's reading of the code was right on every point, the alerts of item 3 included.

## Files

- `crypto/src/tls/TlsProtocol.cs`: `ProcessHandshakeQueue` (item 1), `HandleAlertMessage` (item 2a), one private helper.
- `crypto/src/tls/crypto/impl/bc/BcTlsCertificate.cs`: `SupportsKeyUsage` (item 3).
- `strip/smoke/server/SmokeHostileEngineServers.cs`, `strip/smoke/rows/HostileEngineRows.cs`: new.
- `STRIP_PLAN_V2.md`: §3 row E15 and the list of behavioural cuts; §5 hostile inputs.

## Decisions

- **Item 1, where.** One place, the queue loop, which knows how many bytes follow; both APIs go through it. Finished and
  KeyUpdate always change the receiving key, so they are refused before they are handled: the client sends no Finished
  and never reports the handshake as complete. For ServerHello the version is known only after handling it, so the check
  comes after; a HelloRetryRequest changes no key and is left alone. TLS 1.2 is unchanged (ChangeCipherSpec already
  requires empty queues). The loop is shared with `TlsServerProtocol`, where the same RFC rule holds; the strip ships a
  client only.
- **Item 1, legitimate flights.** EncryptedExtensions to Finished (1.3), ServerHello to ServerHelloDone (1.2) and two
  NewSessionTickets with a KeyUpdate at the end, each in one record and cut across three, pass on both APIs.
- **Item 2a.** RFC 8446 §6: the level can be ignored in TLS 1.3, and unknown alerts are error alerts. Only
  `close_notify` and `user_canceled` (§6.1) keep the warning path. An alert before the version is negotiated, and
  TLS 1.2 (RFC 5246 §7.2.2 leaves warnings to the receiver), are unchanged.
- **Item 2b, no count bound.** RFC 8446 sets none. What bounds it: an ignored record is dropped, nothing is kept, so the
  cost is linear in the bytes the server sends, the same as for real application data. In the non-blocking API that
  turboHTTP drives, `OfferInput` handles only the bytes of that call (one staging buffer), so control returns to the
  consumer after every socket read, and its 30 s handshake deadline and request timeout apply. A counter would add
  hunks to `TlsProtocol.cs` and `RecordStream.cs`, and a limit of our own that a long-lived connection could hit.
  Limit of this argument: in the blocking API one `Read` call keeps looping while empty records arrive. turboHTTP does
  not use it; a consumer that does needs its own deadline.
- **Item 3.** `bad_certificate`, because RFC 5280 §4.2.1.3 requires at least one bit. A KeyUsage with an octet but no bit
  set (`03 02 07 00`) still ends as `certificate_unknown` in `ValidateKeyUsage`.
- **Item 4, no cut.** `BcX25519` clears `m_privateKey` with `Array.Clear`. The array is a field of a live object and the
  call sits in a `finally`; `Arrays.ZeroMemory` exists to stop an optimizer from dropping a wipe of memory that is about
  to die, which is not the case here. No check could fail on the old code, and the same call wipes the TLS secrets
  (`AbstractTlsSecret.Destroy`), so changing one file would add rebase surface without a consistent rule.
  `BcTlsECDH` holds its private key as an immutable `BigInteger`, which has no wipe; that needs a different key type,
  not a cut. Fork-owned code keeps using `Arrays.ZeroMemory`.

## Deferred

Nothing from #86. Seen while reading, not probed and not part of it: the engine does not check that no other record
type arrives between the fragments of one handshake message (RFC 8446 §5.1). Tracked in #102.

## How verified

- Rows on the DLLs of the unchanged library, then with the cuts: `./tools/ci/check.sh` (enforce, smoke on both DLLs).
- Upstream tests, only `Org.BouncyCastle.Tls.Tests` and `Org.BouncyCastle.Tls.Crypto.Tests` (194 tests), with the `tls`
  folder of bc-test-data, diffed with `strip/tool/upstream_tests.py --trx`: 0 TLS regressions, no new expected failure.
- Not run: the rest of the `upstream_tests.py` filter (the full bc-test-data checkout is not on this machine), Unity,
  device.
