# NativeCodec method coverage checker

Coverage-only. Every success line says `qualification=false`. This checker makes no noninterference,
delivery, Java-identity or physical-timing claim; it does not check source values. Those are separate
source proofs (the two-run harness, `replay.py`) over the same traces.

## What it checks

`CodecMethodCoverage.cs` is a Dafny resolver plugin (a trusted, fail-closed observer of the resolved AST),
adapted from `../../shake/checker/ShakeMethodCoverage.cs`. On `formal/crypto/NativeCodec.dfy` it checks:

- Exact inventory: module `NativeCodec` with its six imports, the `DecodeResult` datatype, and exactly the
  non-ghost members `Wipe`, `Compress`, `Decompress`, `Encode`, `IsCanonical`, `Decode`, `CompressAndEncode`,
  `DecodeAndDecompress` (methods) and the 19 helper functions. Signatures, ghostness and formal names must
  match exactly; so must the canonical event vocabulary and the eight `SourceTrace` markers.
- Traced methods (the seven with a `ghost trace` output): ordered event packets (`trace := trace + ...`)
  for each executable statement: `Ops` counts (adjacent operations of one statement coalesce), `Read`/`Write`
  (site, role, address expression), `Alloc` (the size operations come first), `Branch` (guard expression),
  `LoopBound`, `LoopCheck` and `Call`. Sites are numbered 1.. in source order per method. A packet may sit
  before or after its statement, with no `return` and no rewrite of its operands in between.
- `a || b` and `a && b` record `Branch(site, a)` after a's events; work performed by `b` is recorded as the
  conditional `if a then [] else tail` (`||`) or `if a then tail else []` (`&&`) on the exact left operand.
- Calls: `Call(site,target,arity)` followed by the callee's own ghost trace local (traced methods), or by the
  callee's public trace function applied to the actual arguments (untraced roots). Targets are the local ids
  listed in the README; any call outside the 27 roots (including NativeField or NativeKeccak) is rejected.
- Untraced roots (`Wipe` and the 19 functions): the public trace function (`WipeTrace`, `Pow2Trace`, ...) is
  matched, path by path, against the events the checker computes for the root's own body, including `let`
  bindings (each must be typed-identical to the actual binding), if-expressions and `||` chains. `Wipe` is
  checked structurally: `WipeStep`, `WipeUpTo` and `WipeTrace` must be exactly the per-iteration events,
  the recursion and the loop bounds of its body.
- Loops: `LoopBound(start)`, `LoopBound(end)` (their operations first), `LoopCheck(true,i)` at body entry,
  `LoopCheck(false,end)` after the loop (only ghost statements may intervene).
- Returns: only a bare `return;`, last in its block, after the initial packet. It may sit inside a loop
  (`IsCanonical`'s declassified exit); no marker may be recorded across a `return`.
- Public-only traces (`CMC015`): each traced method must publish `trace == <Name>Trace(args)` whose
  arguments mention only the root's declared public input formals, array lengths of input formals, and
  the one approved released call per root, compared structurally (`FirstInvalid(T.Ints(a))` for
  `IsCanonical`; `DecodeFirstInvalid(T.Bytes(b), d)` for `Decode` and `DecodeAndDecompress`). Output
  formals, other variables and any other argument inside a released call are rejected. For `Wipe` and the
  untraced functions every trace-function parameter must be a declared public formal of that root
  (`Wipe`: `length`), and call-site binding uses only those.
- Variable-time operations (`CMC016`): a shift is admitted only on `bv64` (the generated Java's
  `dafny.Helpers.bv64ShiftRight`/`Left` are branch-free on the payload; the `bv8`/`bv16`/`bv32` helpers
  branch on it) with a literal or public distance, and `/` and `%` only when both operands are public:
  literals, for-loop indices, array lengths, the root's declared public formals, the reviewed
  operand-public formals (`Extract.shift`, `Shift.shift`, both operands of `PublicDiv` and `PublicMod`),
  arithmetic and pure calls of public operands, method locals with one public definition outside every
  `if`, and function `let` bindings of a public value outside every conditional branch. Every call of
  `Extract`, `Shift`, `PublicDiv` or `PublicMod` must pass public arguments for those formals.
- Slices (`a[i..]`, `a[..j]`, `a[..]`) are rejected in executable code (`CMC008`): they allocate and copy,
  which one `Read` event does not describe.
- No hidden ghost writes to the trace; unknown statement or expression forms, extra executable members and
  internal checker faults (`CMC999`) all reject.

## What it trusts

The Dafny resolver and AST (Dafny 4.9.1), the C# compiler and runtime, the canonical encoder policy
(`../../keccak/encoder/NativeCanonicalEncoderPolicy.cs`) and this file itself. Nothing here checks Dafny
verification results or Java generation. A control's `Dafny resolve` success is not verification.

## Error codes

| Code | Class |
| --- | --- |
| CMC001 | exact inventory, imports, reserved names |
| CMC002 | declaration signatures |
| CMC003 | trace packet structure, hidden ghost writes |
| CMC004 | event order, `Ops` counts, missing observations |
| CMC005 | call site/target/arity, child trace locals |
| CMC006 | untraced-call trace functions and `Wipe` |
| CMC007 | read/write address expressions |
| CMC008 | unsupported statements and expressions |
| CMC009 | vocabulary and marker declarations |
| CMC010 | array roles, allocations, read/write sites |
| CMC011 | loops |
| CMC012 | branches, `||`/`&&` conditionals |
| CMC013 | returns and packet placement |
| CMC014 | derived trace functions: bindings and if-expressions |
| CMC015 | public-only published traces |
| CMC016 | variable-time operations: shift width/distance, `/` and `%` operands, metadata-helper arguments |
| CMC999 | internal checker fault |

## Build and run

From the repo root, with a Dafny install whose directory holds `DafnyCore.dll`:

```sh
$R/tools/build-checker.sh formal/source/codec/checker/CodecMethodCoverage.csproj OUTDIR
"$DAFNY" resolve formal/crypto/NativeCodec.dfy --plugin OUTDIR/CodecMethodCoverage.dll
```

Success prints one `CODEC-METHOD-COVERAGE ROOT OK: NativeCodec.<name>` per root and a final
`CODEC-METHOD-COVERAGE OK: ... qualification=false`. Setting `CODEC_COVERAGE_DUMP=<file>` writes the public
trace function bodies the checker derives (the generator of the trace functions in `NativeCodec.dfy`).

## Negative controls

`../controls/make_controls.py` writes single-textual-mutation copies of `NativeCodec.dfy` (and of
`SourceTrace.dfy`): dropped/swapped events, wrong site/target/arity/role/Ops count/address/bound, removed
or swapped child traces, wrong untraced trace functions, unrecorded reads/writes/branches/operations,
loop and allocation mutations, returns and trace resets, inventory and signature mutations, public-only
ensures violations, a tampered marker, a `bv16` shift, a secret shift distance, a secret division, a
secret `PublicDiv` argument and an executable slice. `../controls/run_controls.py` builds nothing:

```sh
python3 formal/source/codec/controls/run_controls.py \
  --dafny "$DAFNY" --plugin OUTDIR/CodecMethodCoverage.dll \
  --source-root /path/to/copy/of/formal --output /path/to/new/empty/dir
```

It first requires the unmodified source to pass, then for each mutant requires that it resolves cleanly
without the plugin and that the plugin rejects it with the control's expected `CMC` code and message. The
last line is `CODEC-CONTROLS passed=N failed=M total=T`; exit status is 0 only if M is 0.
