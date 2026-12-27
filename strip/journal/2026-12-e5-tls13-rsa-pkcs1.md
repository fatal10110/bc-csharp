# 2026-12 — E5: reject rsa_pkcs1_* in a TLS 1.3 CertificateVerify (#83)

## What

RFC 8446 §4.4.3 requires RSASSA-PSS for RSA signatures in CertificateVerify, whether or not `rsa_pkcs1_*` is in
`signature_algorithms`; §4.2.3 defines those values for certificate signatures only. The client offers
`rsa_pkcs1_sha256/384/512` for certificates and for TLS 1.2, and `Verify13CertificateVerify` only checked the scheme
against that list, so a server signing with 0x0401, 0x0501 or 0x0601 completed a TLS 1.3 handshake. It now fails with
`TlsFatalAlert(illegal_parameter)` before a verifier is built. The ClientHello and TLS 1.2 are unchanged.

## Files

- `crypto/src/tls/TlsUtilities.cs`: one hunk in `Verify13CertificateVerify`, marked `// turbo-strip: E5`.
- `strip/smoke/rows/HostileNegotiationRows.cs`: rows `cv-tls13-rsa-pkcs1-sha256-0x0401-rejected`,
  `-sha384-0x0501-`, `-sha512-0x0601-`, next to the `rsa_pkcs1_sha1` one.
- `STRIP_PLAN_V2.md`: §3 row E5 names the cut.
- `strip/upstream-expected-failures.txt`: 20 upstream TLS 1.3 tests, listed under E5.

## Decisions

- The test is `algorithm.Signature == SignatureAlgorithm.rsa` (low byte 1), after the offered-list check. It covers
  every `rsa_pkcs1_*` hash with one condition; the RSA-PSS schemes have their own signature codes.
- The cut is at the TLS 1.3 call site, not in `BcTlsRawKeyCertificate.CreateVerifier(int)`, as #83 asks.
- `Verify13CertificateVerify` is shared with the server side (client CertificateVerify). The same RFC rule holds
  there; the strip ships a client only.
- The 20 upstream tests use mock peers that sign a TLS 1.3 CertificateVerify with the first `rsa_pkcs1_*` scheme
  offered. That is what the cut forbids, so they are listed, and the upstream test files stay unedited. TLS 1.3
  handshakes stay covered by the smoke suite.

## Deferred

Nothing.

## How verified

- Rows first: `strip/strip.sh` on the unchanged library failed exactly the three new rows on both DLLs ("the
  handshake must fail; it completed as 1.3").
- With the fix: `./tools/ci/check.sh` (enforce + smoke, both DLLs), including the TLS 1.2 `rsa-pkcs1-*` interop rows
  and the ClientHello rows.
- Upstream tests, only `Org.BouncyCastle.Tls.Tests` and `Org.BouncyCastle.Tls.Crypto.Tests` (194 tests), with the
  `tls` folder of bc-test-data, diffed with `strip/tool/upstream_tests.py --trx`: 0 TLS regressions before the cut,
  the 20 listed ones after it, 0 with the list.
- Not run: the rest of the `upstream_tests.py` filter (the full bc-test-data checkout is not on this machine; the
  changed method has only the two TLS 1.3 protocol callers), Unity, device.
