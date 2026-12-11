# NativeMlKem method coverage checker

This checker covers only method coverage. Every success line says `qualification=false`. The checker
makes no claim about noninterference, delivery, Java identity or physical timing, and it does not check
source values. The two-run harness and `replay.py` prove those properties separately, over the same
traces.

## What it checks

`MlKemMethodCoverage.cs` is a Dafny resolver plugin. It is a trusted observer of the resolved AST that
rejects anything it does not recognize. It is adapted from `../../codec/checker/CodecMethodCoverage.cs`,
without the codec checker's derived-function mode: every NativeMlKem root is a traced method. On
`formal/crypto/NativeMlKem.dfy` it checks the following:

- **Exact inventory.** Module `NativeMlKem` must have its twelve resolved imports, the classes
  `PublicKey` and `SecretKey`, the `Encapsulation` datatype, and exactly 43 non-ghost static methods. Each
  class may have only its reviewed const fields, the mutable `destroyed`, one constructor and an
  executable `Destroy`. No executable functions are allowed. Signatures (including ghost formals and the
  ghost `allocatedObjects` output of `BuildKey`) and formal names must match exactly. So must the
  canonical event vocabulary and the eight `SourceTrace` markers.
- **Ordered event packets** (`trace := trace + ...`) for each executable statement. These cover `Ops`
  counts (adjacent operations of one statement coalesce), `Read`/`Write` (site, role, address
  expression), `Alloc` (size operations first), `Branch` (guard expression), `LoopBound`, `LoopCheck` and
  `Call`. Sites are numbered 1.. per method, in the order the statements' events occur. A packet may sit
  before or after its statement, provided no `return` and no rewrite of its operands comes between them.
  Writes with a computed index record the index operations before the right-hand side, as the generated
  Java evaluates them.
- **Calls.** A call records `Call(site,target,arity)` followed by the callee's own ghost `trace` output,
  bound by that call. Targets are:
  - local ids 1..47;
  - the traced Shake, Sampling, Codec, Polynomial and JdkHash callees (1112, 1202-1203, 1325-1327,
    1617-1623, 1701-1702).

  Arity excludes ghost arguments and the receiver. Instance calls are admitted only for `Destroy`, on a
  local or a const field. `new PublicKey(...)`/`new SecretKey(...)` record `Call(site,44|46,arity)` and
  the constructor's init trace. A constructor body may only assign each field once, from a non-ghost
  formal, with `destroyed := false`, so its init trace must be the constant `[]`.
- **Expressions.** The checker admits datatype values, discriminators and destructors (no events), const
  field reads of key objects (no events), and `.Length`. An if-expression records `Branch(site,test)`,
  then the chosen arm's events as a matching if-expression in the trace. Each per-root allocation
  (`AllocTable`) and constructor call (`NewTable`) must occur exactly as reviewed. An allocation
  initializer must be a constant `i => local`.
- **Loops.** For loops record `LoopBound(start)`, `LoopBound(end)`, `LoopCheck(true,i)` at body entry and
  `LoopCheck(false,end)` after the loop. A `while` records its guard's events and
  `Branch(site,guard)` at every body entry and once after the loop. `||`/`&&` record
  `Branch(site, left)`. Work done by the right operand is recorded as a conditional on the exact left
  operand.
- **Returns.** The only admitted return is a bare `return;`, last in its block, after the initial
  packet. Results are assigned by ordinary statements (`r := v; return;`). `return v, trace` is not
  admitted, because it changes the generated Java.
- **Public-only traces (`CMC015`).** Each root must publish exactly one `trace == <Name>Trace(args)`. The
  arguments may mention only:
  - the root's declared public input formals (e.g. `start`, `length`, `i`, `d`, `ntt`);
  - `.Length` of input formals;
  - the root's approved released calls, compared structurally: `Lengths(a)`, `SampleKept(bytes[..])`,
    `SamplePattern(bytes[..])`, `SampleRelease(rho[..],i as int,j as int)`,
    `SamplePatternRelease(rho[..],i as int,j as int)`, `MatrixRelease(rho[..])`, `MatrixPatterns(rho[..])`,
    `KeyGenRelease(seed[..])`, `KeyGenPatterns(seed[..])`, `KeyPartRelease(bytes[..],i as int)`,
    `KeyRelease(bytes[..])`, `ParseMatrixRelease(bytes[..])`, `ParseMatrixPatterns(bytes[..])`.

  Output formals, lengths of outputs or locals, secret formals, and any other argument inside a released
  call are rejected. Trace functions must be read-free ghost functions with scalar, `seq<int>`,
  `seq<bool>` or `seq<seq<bool>>` (released acceptance patterns) parameters.
- **Payload-sensitive runtime helpers (`CMC016`, as in the codec checker).** The pinned runtime's bv8/bv16/bv32 shift helpers
  branch on the payload's sign, and `DafnyEuclidean` division and modulus branch on operand signs. A
  shift is admitted only on `bv64` by a literal distance (whose helper branches only on the distance);
  `/` and `%` only when both operands are public scalars: literals, non-ghost loop indices, declared-public
  input formals of the root, or array lengths. Executable function calls are rejected (`CMC008`), so no
  helper can carry either operation.
- **Pinned release bodies (`CMC017`).** The approved release forms are checked by name and argument
  shape, so the body of each release function (`Lengths`, `Shape`, `ShapePatterns`, `SampleKept`,
  `SamplePattern`, `SampleRelease`, `SamplePatternRelease`, `MatrixRelease`, `MatrixPatterns`,
  `KeyGenRelease`, `KeyGenPatterns`, `KeyPartRelease`, `KeyRelease`, `ParseMatrixRelease`,
  `ParseMatrixPatterns`) must equal its exact printed resolved form in `ReleaseBodies`. A NativeMlKem
  function a pinned body calls must itself be pinned.
- **Rejections.** The checker rejects hidden ghost writes to the trace, unknown statement or expression
  forms, extra executable members and internal checker faults (`CMC999`).

## What it trusts

It trusts the following:

- the Dafny resolver and AST (Dafny 4.9.1);
- the C# compiler and runtime;
- the canonical encoder policy (`../../keccak/encoder/NativeCanonicalEncoderPolicy.cs`);
- the pinned release-function bodies (`ReleaseBodies`): what they release is reviewed by reading them,
  and the functions of other modules they call (`KemSpec`, `SpongeSpec`, `JdkHash`, `NativeSampling`,
  `NativeCodec`) are trusted as specified;
- Dafny's expression printer, which renders the bodies compared with `ReleaseBodies`;
- this file itself.

Nothing here checks Dafny verification results or Java generation. A control's `dafny resolve` success
is not verification.

## Error codes

| Code | Class |
| --- | --- |
| CMC001 | exact inventory, imports, classes, fields, reserved names |
| CMC002 | declaration signatures, trace-function shape |
| CMC003 | trace packet structure, hidden ghost writes |
| CMC004 | event order, `Ops` counts, missing observations |
| CMC005 | call site/target/arity, child trace locals, receivers |
| CMC006 | constructor init-trace leaves, constructor bodies |
| CMC007 | read/write address expressions |
| CMC008 | unsupported statements and expressions |
| CMC009 | vocabulary and marker declarations |
| CMC010 | array roles, allocations, constructor calls, read/write sites |
| CMC011 | loops (`for`, `while`) |
| CMC012 | branches, `||`/`&&` conditionals, if-expressions |
| CMC013 | returns and packet placement |
| CMC015 | public-only published traces |
| CMC016 | payload-sensitive runtime shifts, division and modulus |
| CMC017 | pinned release-function bodies |

`CMC014` is not used by this checker.
| CMC999 | internal checker fault |

## Build and run

```sh
dotnet build formal/source/mlkem/checker/MlKemMethodCoverage.csproj -c Release -o OUTDIR \
  -p:DafnyHome="$(dirname "$DAFNY")" -p:ImportDirectoryBuildProps=false -p:ImportDirectoryBuildTargets=false
"$DAFNY" resolve formal/crypto/NativeMlKem.dfy --plugin OUTDIR/MlKemMethodCoverage.dll
```

Success prints one `MLKEM-METHOD-COVERAGE ROOT OK: NativeMlKem.<name>` per root (47) and a final
`MLKEM-METHOD-COVERAGE OK: ... released declassification [...]; qualification=false`.

## Negative controls

`../controls/make_controls.py` writes 51 single-textual-mutation copies of `NativeMlKem.dfy` (one is of
`SourceTrace.dfy`). The mutation classes are:

- dropped or swapped events;
- wrong site, target, arity, role, `Ops` count, address or bound;
- a ghost argument or the receiver counted in an arity;
- removed or swapped child traces (including a Sampling and a JdkHash child), a wrong Sampling call
  target, wrong constructor init traces, and a
  constructor that computes;
- loop, `while` and if-expression mutations;
- a secret-dependent selection mask in `Select`;
- a `Select` mask through a bv16 shift and a division of the secret comparison accumulator (`CMC016`);
- a changed release-function body (`KeyGenRelease` releasing `G(d||3)[32..]`, `CMC017`);
- unrecorded reads and writes, and trace resets;
- inventory mutations;
- public-only `ensures` violations: a secret formal, an output length, an undeclared release, a release
  with a secret argument, and a release of the message;
- a tampered marker.

`../controls/run_controls.py` requires the following:

1. The unmodified source passes.
2. Each mutant resolves cleanly without the plugin.
3. The plugin rejects each mutant with the control's expected `CMC` code and message.

The last line is `MLKEM-CONTROLS passed=N failed=M total=T`.
