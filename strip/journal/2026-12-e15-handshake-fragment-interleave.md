# 2026-12 — E15: no other record inside a TLS 1.3 handshake message (#102)

## What

#102 was found by reading and never executed, so the rows came first. A NewSessionTicket cut after 2 bytes (inside the
header) or 9 bytes (inside the body), with one other record between its two records, TLS 1.3. "Before" is the
unchanged library, the same on the ns21 and netfx DLLs and on the blocking and the non-blocking API (14 of the new rows
failed per DLL):

| Record between the fragments | Before | Now |
| --- | --- | --- |
| application_data after the handshake | delivered, exchange completes | `unexpected_message` |
| warning `user_canceled`, after the handshake or between the records of the EncryptedExtensions..Finished flight | ignored, exchange completes | `unexpected_message` |
| one byte of an alert | kept in the alert queue, exchange completes | `unexpected_message` |
| error alert, level warning or fatal | `TlsFatalAlertReceived` with its description | unchanged |
| `close_notify` | clean end of stream | unchanged |
| dropped `change_cipher_spec` during the handshake | passes | unchanged |
| TLS 1.2: `user_canceled` inside the server's first flight, application_data inside a HelloRequest | passes | unchanged |

## Files

- `crypto/src/tls/TlsProtocol.cs`: `ProcessRecord`, two calls to one private helper.
- `strip/smoke/rows/HostileEngineRows.cs` (`interleave-*`), `strip/smoke/server/SmokeHostileEngineServers.cs`.
- `STRIP_PLAN_V2.md`: §3 row E15 item 4, §5 hostile inputs.

## Decisions

- **Cut, not accept.** RFC 8446 §5.1 is a MUST NOT, the state needed is already there (`m_handshakeQueue` holds bytes
  between records only while a message is incomplete, a partial header included), and both APIs go through
  `ProcessRecord`.
- **Alerts are checked after they are handled.** A check in front would replace a received error alert with our own
  `unexpected_message` and hide the peer's reason. An error alert throws while it is handled, so the check never sees
  it. What is left is `user_canceled` and an incomplete alert (RFC 8446 §5.1 does not allow fragmented alerts either).
- **`close_notify` keeps closing.** Data after it is ignored (RFC 8446 §6.1), so there is no later fragment for it to be
  "between". During the handshake it is still a `handshake_failure`. `user_canceled` and `close_notify` in one record
  close as well; `user_canceled` alone in its record is refused, although a cancelling server may send `close_notify`
  next: the connection ends either way.
- **TLS 1.2 unchanged.** RFC 5246 §6.2.1 allows records of different types to be interleaved.
- **`change_cipher_spec`.** During a TLS 1.3 handshake `RecordStream` drops it before `ProcessRecord`, so the cut does
  not see it (RFC 8446 §5). Outside that window it already failed.
- **Not covered: before the version is known** (by reading, no row). A plaintext `user_canceled` between the fragments
  of the first ServerHello is still ignored, because the client cannot tell yet whether TLS 1.2 or 1.3 rules apply. Refusing it
  later would need new state for a record that has no effect and that anyone on the path can inject or drop anyway.
  Application data there already fails.
- The code is shared with `TlsServerProtocol`, where the same RFC rule holds; the strip ships a client only.

## Deferred

Nothing.

## How verified

- Rows on the DLLs of the unchanged library, then with the cut: `./tools/ci/check.sh` (enforce, smoke on both DLLs).
- Upstream tests, only `Org.BouncyCastle.Tls.Tests` and `Org.BouncyCastle.Tls.Crypto.Tests` (194 tests, 99 passed), diffed
  with `strip/tool/upstream_tests.py --trx`: 0 TLS regressions, the 95 failures are the listed expected ones of earlier
  cuts.
- Not run: the rest of the `upstream_tests.py` filter, Unity, device.
