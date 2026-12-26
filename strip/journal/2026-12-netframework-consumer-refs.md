# 2026-12 — reference sets for the [netframework] consumer build (#92)

## What

The `[netframework]` set compiles the stand-in `BouncyCastleTlsStream.net471.cs` instead of turboHTTP's
`BouncyCastleTlsStream.cs`. This entry records which other reference sets were tried and why the stand-in stays.
`testing.md` now states that the current glue at Unity's .NET Framework API level is unverified.

## Files

- `strip/docs/agents/testing.md`: the "unverified (Unity)" entry under "Unity validation".
- `strip/tool/defines.py`: the comment on the root swap points here. No code change.

## Probe

2026-12-26, `strip-v2` at `4b84d666`, `ROOTS_SHA` `c220973`. The SDK 8.0.134 compiler, called directly with the
captured `[netframework]` defines and C# 9, compiled the consumer files with the real stream and without the
stand-in, against `TurboBC.netfx.dll` of a clean enforce run:

| Reference set | Result |
| --- | --- |
| net471 reference assemblies 1.0.3 (today's set) | 16 errors: 15 CS0246 (`Memory<>`, `ReadOnlyMemory<>`, `ValueTask`), 1 CS0115 |
| net471 plus the packages below | 3 declaration errors, all CS0115; 3 more in method bodies (below) |
| net48 reference assemblies 1.0.3 plus the packages below | the same 3 + 3 errors |
| Mono 6.8.0.105 class libraries (not reference assemblies) | 0 errors |

- Packages added: System.Memory 4.6.3, System.Threading.Tasks.Extensions 4.6.3, Microsoft.Bcl.AsyncInterfaces
  8.0.0, System.Buffers 4.6.1, System.Runtime.CompilerServices.Unsafe 6.1.2.
- The 3 CS0115 errors are the overrides `ReadAsync(Memory<byte>, ..)`, `WriteAsync(ReadOnlyMemory<byte>, ..)` and
  `DisposeAsync()`. A package can add types, but not virtual members to the `Stream` of the referenced `mscorlib`.
- They are declaration errors only: with them, csc does not report errors in method bodies. A scratch copy of the
  stream without those 3 `override` keywords gives 3 other errors with the packages, on net471 and on net48, all
  CS1501: the calls `_inner.ReadAsync(Memory<byte>, ..)` (`BouncyCastleTlsStream.cs` lines 181 and 596) and
  `_inner.WriteAsync(ReadOnlyMemory<byte>, ..)` (line 889). The inner `Stream` has no such overloads either.
- Mono came from the Ubuntu 24.04 packages `libmono-corlib4.5-dll`, `libmono-system4.0-cil` and
  `libmono-system-core4.0-cil` (6.8.0.105+dfsg-3.6ubuntu2), unpacked and not installed. The 681 rewritten
  library files compile against them with 0 errors too.
- Metadata of other `mscorlib.dll` files: `Stream` has no such members in Mono's own `4.5-api` to `4.8-api`
  reference assemblies (`mono-devel`), nor in the NuGet packages `Mono.ReferenceAssemblies.v4.5` 1.0.0 and
  `No.Build.ReferenceAssemblies.NETFramework.v4_7` 1.0.2. `Unity3D.SDK` 2021.1.14.1 has only `UnityEngine.dll` and
  `UnityEditor.dll`.
- About 20 nuget.org searches for Unity or Mono class libraries found no package with a matching `mscorlib`.

## Decisions

- **The stand-in stays.** The Mono class libraries are the only set found that compiles the real stream, and
  they are not practical for the gate:
  - They were not found on NuGet, where `Closure.csproj` gets its references. Every machine that runs
    `strip.sh`, and CI, would need Mono from a distribution package, whose version the distribution picks.
  - The closure and the consumer build share `roots_for_set`, so dropping the stand-in moves the closure's
    `[netframework]` set to Mono as well. Plan section 4 names the net471 reference assemblies for that set, so
    this needs a plan change first.
  - They are upstream Mono's implementation assemblies, not what Unity compiles against. Unity's Mono fork
    (`unity-2021.3-mbe`) lists the same `Stream` sources as Mono 6.8 in `corlib.dll.sources`, but Unity's own
    reference assemblies were not available to compare. A Unity compile would still be needed.
- **netstandard2.1 references for this consumer build: rejected.** The `[netstandard21]` set already compiles the
  real stream there, and the other consumer files would lose their net471 check.
- **The Mono result is not a Unity result.** It shows that the stream has no Bouncy Castle error under the
  `[netframework]` defines and that a Mono class library with these `Stream` members accepts it.

## Deferred

Nothing filed. The Unity compile is part of the check `testing.md` requires before a hand-over.

## Verified

- The probe above. It was a one-off and is not part of the gate.
- `./tools/ci/check.sh` (enforce, with the smoke suite); the result is in the PR. No new test: no behavior changes.
- Not run: Unity, devices.
