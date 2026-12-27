# Project status

This is the only guide that changes as work progresses. Update it in a separate PR after a run,
never in a lane. GitHub issues are the authority; this page is a snapshot.

Last updated: 2026-12-27.

## Milestones

| Milestone | Status | Notes |
| --- | --- | --- |
| Plan (`STRIP_PLAN_V2.md`) | complete | rev 6.3; decisions A–G confirmed on turboHTTP#141 |
| Agent workflow and CI | complete | waves runs w1030–w1034. Merges are gated on 0 unresolved review threads, CodeQL included (#70). Multi-PR runs now use the lanewright plugin (`.lanewright/`), which replaced the in-repo `bcstrip-waves` runner; runs r1226 (PRs #96–#101, #103) and r1227 (PRs #105–#108). |
| M1 Tooling (#4–#10, #35, #42) | complete | includes the upstream-test exclusion list (#42) |
| M2 Bootstrap and edge cuts (#11–#21, #65) | complete | E1–E16 merged. E5 also binds TLS 1.3 ECDSA schemes to the key's curve (#65). The E13 guard edits are reverted (#67): no strip define set needs them. Since the hand-over: E5 rejects `rsa_pkcs1_*` in a TLS 1.3 CertificateVerify (#83), E15 hardens the TLS engine against hostile record sequences (#86, #102), and E16 stops reading library settings from the environment (#85). |
| M3 Smoke, enforce, hand-over (#22–#31, #58, #66, #71) | handed over | hand-over and addendum posted on turboHTTP#141; waiting for turboHTTP's gate |

## Current state of `strip-v2`

- **Hand-over commit:** `4df803aa` (addendum 2 on turboHTTP#141).
- **Changed since the hand-over:** four shipped files, `tls/TlsUtilities.cs` (E5, #83), `tls/TlsProtocol.cs`
  (E15, #86, #102), `tls/crypto/impl/bc/BcTlsCertificate.cs` (E15, #86) and `util/Platform.cs` (E16, #85).
  turboHTTP's `Lib/` does not have these fixes until its next sync; no new hand-over has been posted.
- **Pins:** BASE `7c9c8d5a`, roots at turboHTTP `c220973` (#82). `STRIP_INFO.md` records the strip commit (#91);
  `refresh_roots.py --check` reports roots lag (`tooling.md`).
- **Define sets:** `[netstandard21]` and `[netframework]`, captured from Unity 2021.3.45f2 (Android IL2CPP player). A DEBUG variant of `[netstandard21]` is built and smoke-tested too.
- **Policy decided by the owner:** a TLS 1.2 server without `extended_master_secret` is accepted (#87, row `tls12-no-ems`).
- **Enforce run** (`7416ac1b`): 680 kept files, budget 748, 0 deny hits, 0 unresolved names.
- **Smoke** (`7416ac1b`): 356/356 on `TurboBC.ns21` and `TurboBC.netfx` (with `--smoke-slow`), 27/27 on `TurboBC.ns21-debug`. That includes decision A (`Verify` throws) on the shipped DLLs.
- **Turbo NUnit tests:** 126/126 in `check.sh --full` (they fail if zero tests match).
- **Upstream tests** (`7416ac1b`, `upstream_tests.py`): 505 run, 408 pass, 97 expected failures, 0 regressions.
- **Unity 2021.3 check on the shipped Lib** (turboHTTP@3856398f; not repeated since, so the cuts of #83, #85, #86 and #102
  and the current glue are unverified in Unity):
  - player compile OK for Windows, Android and iOS at both API levels;
  - TLS integration tests: 87 passed, 0 failed (`testing.md` lists the known turboHTTP test bugs).
- **Review threads:** 0 unresolved on PRs #96–#101, #103 and #105–#108. The CodeQL check passed on `7416ac1b`.

## Open

| Issue | What | Waiting on |
| --- | --- | --- |
| #28, #3 | enforce/hand-over tracker and epic | turboHTTP: #140 and #143, then the #141 sync and gate, then #142 |
| #89 | bump BASE to upstream `4c62fba5` or later, due by 2027-01-26 | the owner (force-push; no lanewright run meanwhile) |
| #84 | define sets from Unity 2022.3 and 6000.x, the Unity versions in `CLAUDE.md` | Unity, owner |
| #93 | Linux support for the BouncyCastle backend: strip-side checklist | turboHTTP (it has no Linux certificate verifier) |
| #60 | follow-up to decision C: offer X25519MLKEM768 | after v1 |
| #61 | follow-up to decision D: OCSP stapling and must-staple | after v1 |

## Strip done

The strip is done when the smoke suite passes here **and** the turboHTTP#141 gate passes on output
from the recorded `BASE` + `ROOTS_SHA` (hand-over commit `4df803aa`).
