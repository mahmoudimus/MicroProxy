# NativeSampling method coverage checker

Coverage-only. The success line says `qualification=false`. This checker makes no noninterference,
delivery, Java-identity or physical-timing claim; the two-run harness proves the noninterference
statement over the same traces.

`SamplingMethodCoverage.cs` is a Dafny resolver plugin (a trusted, fail-closed observer of the resolved
AST) derived from [`../../codec/checker/CodecMethodCoverage.cs`](../../codec/checker/CodecMethodCoverage.cs).
Run it on both files together:

```
dafny resolve --plugin SamplingMethodCoverage.dll formal/crypto/NativeSampling.dfy formal/crypto/NativeJdkHash.dfy
```

## What it checks

- Exact inventory: module `NativeSampling` with its seven imports, datatype `FeedResult` (four exact
  variants), executable methods exactly `IsPrefix`, `Cbd2`, `Feed`, no executable functions; exact
  signatures; one ghost `trace: seq<int>` output each.
- Ordered event packets (`trace := trace + ...`) for every executable statement, as in the codec
  checker: `Ops` counts, `Read`/`Write` (site, role, typed-identical address), `Alloc`, `Branch` (guard),
  short-circuit tails as `if a then [] else tail` / `if a then tail else []`, `LoopBound`,
  `LoopCheck` and `Call`. Sites are numbered 1.. per method in evaluation order. Roles: input/primary
  coefficient array 0, byte array 1, Feed's buffer 2, Feed's partial result 3.
- `for` loops: `LoopBound(start)`, `LoopBound(end)`, `LoopCheck(true,i)` at body entry,
  `LoopCheck(false,end)` immediately after.
- `while` loops (new): admitted only in `Feed`, with progress variable `off` (a non-ghost `T.I` local,
  initialized before the loop, read by the guard, updated in the body). Every guard evaluation records
  the guard's events then `LoopCheck(site, outcome, off)`: the entry packet opens the body before any
  executable statement, the exit packet immediately follows the loop and holds exactly those events.
  No `return` inside a while body.
- Allocations (extended): each method allocates exactly its reviewed arrays once, outside loops
  (`Cbd2`: `f`; `Feed`: `a`, `partial`).
- Calls: local `IsPrefix` (target 1) with its child trace local; cross-module callees by reference to
  the exact declarations, with their namespace target: NativeCodec `Wipe` 1301, `Extract` 1308,
  `PublicDiv` 1310, `PublicMod` 1311 (untraced: `Call` then the exact public trace function on the actual
  arguments of its public formals), NativeField `ReduceOnce` 1501 (child trace local). For each untraced
  external, every trace-function parameter must be a declared public formal (`Wipe`: `length`).
- Public-only ensures (`SMP015`): exactly one `trace == XTrace(args)` per method; arguments may mention
  only declared public formals (none here), `.Length` of input formals, and the approved released forms
  `N.FirstInvalid(T.Ints(a))`, `FirstNegative(T.Ints(a))` (IsPrefix), the same for `current` plus
  `AcceptPattern(T.Bytes(b))` (Feed). Output formals, other variables and any other argument of a
  released call are rejected; trace-function parameters are `int`, `nat`, `T.I`, `bool` or `seq<bool>`.
- NativeJdkHash (`SMP016`): exactly `Hash` and `Expand`, each a bodiless static extern `{:axiom}` with
  `(input: array<bv8>) returns (output: array<bv8>, ghost trace: seq<int>)`, trace function exactly
  `Encode(ProviderCall(1,1700,op,digest,0,length,digest))`, exactly one `trace == XTrace(input.Length)`.
- No hidden ghost writes to the trace; unknown statements or expressions, extra executable members and
  internal faults (`SMP999`) reject.

`controls/run_controls.py` applies 55 single mutations (`controls/make_controls.py`), each of which must
resolve without the plugin and be rejected with its stated code and message.
