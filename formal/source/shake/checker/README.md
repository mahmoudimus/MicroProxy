# NativeShake method coverage checker

Coverage-only. Every success line says `qualification=false`. This checker
makes no noninterference, delivery, Java-identity or physical-timing claim; it
does not check source values or that a trace is a function of public inputs.
Those are separate source proofs over the same traces.

## What it checks

`ShakeMethodCoverage.cs` is a Dafny resolver plugin (a trusted, fail-closed
observer of the resolved AST), derived from `../../keccak/method-checker/
KeccakMethodCoverage.cs`. On `formal/crypto/NativeShake.dfy` it checks that the
ghost `trace` each method returns records, in execution order, every operation
the executable code performs:

- Exact inventory: module `NativeShake` with its five imports, the default
  class (non-ghost `Xof` and `XorWord` only), class `Sponge` (nine fixed
  fields, constructor plus `XorByte`, `Permute`, `AbsorbOne`, `Update`,
  `Start`, `Next`, `Read`, `Destroy`), and the `NativeKeccak`, `SourceTrace`
  and canonical-vocabulary modules it depends on. Signatures, ghostness and
  formal names must match exactly.
- Ordered event packets (`trace := trace + ...`) for each executable statement:
  `Ops` counts, `Read`/`Write` (site, role, address expression), `Alloc`,
  `Branch` (guard expression), `LoopBound`, `LoopCheck` and `Call`. Sites are
  numbered 1.. in source order per method. Roles: lanes 0, input 5, output 6;
  an array access with no registered role is rejected.
- Calls: `Call(site,target,arity)` followed by the exact child trace local the
  callee defined. Local targets are XorByte 1, Permute 2, AbsorbOne 3, Update
  4, Start 5, Next 6, Read 7, Destroy 8, constructor 10, XorWord 11. Calls into
  `NativeKeccak` must use `1000 + <Keccak local id>` (the ids are the ones in
  `KeccakMethodCoverage`), resolved by reference to the `NativeKeccak`
  declaration, and the child must be the callee's own ghost `trace` output.
- Constructor: the call in `Xof` is `Call(1,10,1)` followed by
  `sponge.constructTrace` of the object just constructed; inside the
  constructor the trace is the ghost local `t`, published exactly once by the
  final `constructTrace := t`.
- `XorWord` is untraced: the caller records `Call(site,11,arity)` then the
  exact `XorWordTrace()`, whose `Ops` must equal the operations the checker
  itself counts in `XorWord`'s body.
- Loops: `LoopBound(start)`, `LoopBound(end)`, `LoopCheck(true,i)` at body
  entry, `LoopCheck(false,end)` immediately after.
- Early returns: only a bare `return;` last in an `if` block outside loops,
  after the initial packet; no marker may be recorded across a `return`.
- No hidden ghost writes to the trace or `constructTrace`; unknown statement or
  expression forms, extra executable members, and internal checker faults
  (`SMC999`) all reject.

Scalar fields `rate`, `position`, `squeezing` are public configuration/phase,
not memory observations: reads and writes of them record nothing, but every
branch on them is recorded. Array `.Length` reads are not observed.

Differences from the Keccak checker, each fail-closed:

- Packets may sit before or after the statement they record (the instrumented
  source does both), not only immediately before. A marker's operands must not
  be rewritten, and no `return` may occur, between the marker and its
  statement; observations of an `if`/`for` must precede it and close their
  packet.
- Adjacent `Ops` events of one statement are recorded as one summed `Ops`.
- `ClearStep(i)` is expanded inline (its body must be markers only);
  `UpdateBoundsTrace`/`UpdateRejects` are accepted only when their bodies match
  the actual short-circuit guard `offset < 0 || offset > size || length < 0 ||
  length > size-offset`, with the last disjunct's `Ops` guarded by the prefix.

## What it trusts

The Dafny resolver and AST (Dafny 4.9.1), the C# compiler and runtime, the
canonical encoder policy (`../../keccak/encoder/NativeCanonicalEncoderPolicy.cs`),
and this file itself. `NativeKeccak`'s own coverage is checked separately by
`KeccakMethodCoverage`; here only its call interface (names, signatures,
target ids) is pinned. Nothing here checks Dafny verification results or Java
generation. A control's `Dafny resolve` success is not verification.

## Build and run

From the repo root, with a Dafny install whose directory holds `DafnyCore.dll`:

```sh
$R/tools/build-checker.sh formal/source/shake/checker/ShakeMethodCoverage.csproj OUTDIR
"$DAFNY" resolve formal/crypto/NativeShake.dfy --plugin OUTDIR/ShakeMethodCoverage.dll
```

(`build-checker.sh` is the offline builder used for the Keccak checker; any
`dotnet build -p:DafnyHome=<dir of DafnyCore.dll>` of the csproj also works.)
Success prints one `SHAKE-METHOD-COVERAGE ROOT OK: NativeShake.<name>` per
method and a final `SHAKE-METHOD-COVERAGE OK: ... qualification=false`.
Failures are Dafny errors coded `SMC001`..`SMC014`, `SMC999`.

## Negative controls

`../controls/make_controls.py` writes single-textual-mutation copies of
`NativeShake.dfy` (dropped/swapped events, wrong site/target/arity/role/Ops
count/address/bound, removed child, unrecorded read/write/branch/operation,
operand rewritten after its marker, inventory and constructor mutations).
`../controls/run_controls.py` builds nothing:

```sh
python3 formal/source/shake/controls/run_controls.py \
  --dafny "$DAFNY" --plugin OUTDIR/ShakeMethodCoverage.dll \
  --source-root /path/to/copy/of/formal --output /path/to/new/empty/dir
```

It first requires the unmodified source to pass, then for each mutant requires
that it resolves cleanly without the plugin and that the plugin rejects it
with the control's expected `SMC` code and message. The last line is
`SHAKE-CONTROLS passed=N failed=M total=T`; exit status is 0 only if M is 0.
