# NativeShake source traces

Every executable method of [`NativeShake`](../../crypto/NativeShake.dfy) returns `ghost trace: seq<int>`,
built from [`SourceTrace`](../SourceTrace.dfy) events, and proves `trace == F(public values)`: the
rate, position, phase, offsets and lengths. Lane, input and output contents never appear in a trace.
The traces are ghost-only, so the delivered `verifiedcrypto` Java is byte-identical.

## Contents

| Path | What it is |
| --- | --- |
| `NativeShakeTraceHarness.dfy` | Two-run harness: each method on two separate sponges with equal public fields and arbitrary contents; proves `t1 == t2`. |
| `checker/` | `ShakeMethodCoverage`, a Dafny resolved-AST plugin: every recorded event must match an executed operation, branch, call, loop bound or allocation, in order. Error codes `SMC001`–`SMC014`. See its README. |
| `controls/` | 34 single-mutation controls the checker must reject for their stated reason. |
| `replay.py` | The current-source replay CI runs (`dafny-shake-source-traces`). |

## Identifiers

Local call targets: XorByte 1, Permute 2, AbsorbOne 3, Update 4, Start 5, Next 6, Read 7, Destroy 8,
constructor 10, XorWord 11. Calls into NativeKeccak use the Keccak namespace, 1000 + Keccak's local id
(SetLane 1010, Wipe 1012, PermuteScratch 1017, NewOffsets 1019, NewSources 1021). Roles: lanes 0,
input 5, output 6.

## Replay

```
python -I -B formal/source/shake/replay.py --dafny DAFNY --z3 Z3 --cores 4 --output OUT
```

It verifies NativeShake, the harness, `ShakeOwnership`, `native_shake_domain` and the
NativeMlKem composition with the project's flags. It then requires a fresh translation of
`NativeMlKem.dfy` to equal the committed `verifiedcrypto` tree, and runs three secrecy controls. Each
control adds a secret-dependent read or branch to one method and its postcondition, checks that the
method still verifies, and requires the harness to fail. Last, it builds the checker, runs it on the
real source and runs its controls. `OUT/report.json` records the result with `qualification: false`.
Pass `--dotnet-arg=-p:...` for an offline targeting-pack root.

## Not established

NativeSampling, NativeCodec and the other NativeMlKem methods are not traced yet. Java refinement,
released-artifact qualification, physical JVM timing and independent review are outside this
component (#178).
