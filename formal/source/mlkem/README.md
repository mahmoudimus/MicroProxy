# NativeMlKem source traces

Every executable method of [`NativeMlKem`](../../crypto/NativeMlKem.dfy) (the 43 static methods, and
`Destroy` of the two key classes) returns a `ghost trace: seq<int>` built from
[`SourceTrace`](../SourceTrace.dfy) events and proves it equal to a ghost trace function of public
values. The two key constructors only store their arguments; their init traces are the constant `[]`. Key,
seed, message, coefficient and ciphertext contents never appear in a trace. The traces are ghost-only, so
the delivered `verifiedcrypto` Java is byte-identical.

## Contents

| Path | What it is |
| --- | --- |
| `NativeMlKemTraceHarness.dfy` | Two-run harness: every traced method on two inputs with equal public values and independent secret contents; proves `t1 == t2`. |
| `checker/` | `MlKemMethodCoverage`, a Dafny resolved-AST plugin: every recorded event must match an executed operation, branch, call, loop bound or allocation, in order; each root's published trace must mention only public formals, formal lengths and the approved released forms. Error codes `CMC001`-`CMC013` and `CMC015`-`CMC017`. See its README. |
| `controls/` | 51 single-mutation controls the checker must reject for their stated reason. |
| `replay.py` | The current-source replay (verification, Java identity, secrecy controls, checker, controls). |

## Roots and trace conventions

Call targets are `1400 + id` from another module and `id` inside NativeMlKem: WipeBytes 1, WipeInts 2,
WipePolys 3, Slice 4, Join 5, Tag 6, Select 7, CopyInto 8, Noise 9, SamplePrefix 10, Sample 11,
ExpandMatrix 12, Expand 13, EncodeVector 14, NoiseVector 15, Row 16, CopyInts 17, DotStep 18, Dot 19,
RowProduct 20, MatrixProduct 21, KeyMaterial 22, EncodePublic 23, AssembleKey 24, BuildKey 25, KeyGen 26,
DecodeKeyPart 27, ParseWords 28, Parse 29, EncryptU 30, EncryptV 31, Encrypt 32, CipherPart 33,
DecodeCipherU 34, DecryptMask 35, Decrypt 36, Encaps 37, WipeBytePreservingKey 38, WipeDecapsBuffers 39,
Decaps 40, DecapsAndDestroy 41, DecapsFromSeed 42, SerializeSecret 43, `new PublicKey` 44,
`PublicKey.Destroy` 45, `new SecretKey` 46, `SecretKey.Destroy` 47.

Traced callees in other modules: `NativeShake.Xof` 1112; `NativeSampling.Cbd2` 1202, `Feed` 1203;
`NativeCodec.Decode` 1325, `CompressAndEncode` 1326, `DecodeAndDecompress` 1327; `NativePolynomial.Ntt`
1617, `InverseNtt` 1618, `NttMul` 1620, `Add` 1622, `Sub` 1623; `NativeJdkHash.Hash` 1701, `Expand` 1702.
The JdkHash traces (`HashTrace(length)`, `ExpandTrace(length)`: one provider call with public lengths)
are `{:axiom}` contracts of the extern JDK bindings, not proofs. The caller appends `Call(site,target,arity)` and the callee's own
ghost trace output. Arity counts non-ghost arguments; an instance receiver and ghost arguments are not
counted.

Array roles (indexed reads/writes only) are listed per method in the checker's `RoleTable`. A
`ParseWords` `while` loop records `Branch` events for both evaluations of its guard
`i < 3 && !failed`: the left operand and the whole guard, at each body entry and once after the loop.

| Root | Published trace | Public values it depends on |
| --- | --- | --- |
| WipeBytes, WipeInts | `Wipe*Trace(a.Length)` | the array length |
| WipePolys | `WipePolysTrace(Lengths(a))` | the coefficient-array lengths (released shape) |
| Slice | `SliceTrace(start,length)` | start, length |
| Join, Tag | `JoinTrace(a.Length,b.Length)`, `TagTrace(a.Length)` | lengths (Tag's `tag` byte is not used) |
| Select | `SelectTrace()` | none |
| CopyInto | `CopyIntoTrace(a.Length,start)` | length, start |
| Noise, NoiseVector | `NoiseTrace()`, `NoiseVectorTrace(ntt)` | ntt flag |
| SamplePrefix, Sample, ExpandMatrix | released schedule (below) | public rho |
| Expand, EncodeVector | `ExpandTrace(d)`, `EncodeVectorTrace(d)` | d |
| Row, RowProduct, MatrixProduct | `RowTrace(i,transposed)`, ... | i, transposed, inverse |
| CopyInts, DotStep, Dot | `CopyIntsTrace(a.Length)`, `DotStepTrace()`, `DotTrace()` | length / none |
| KeyMaterial, EncodePublic, AssembleKey, BuildKey | constant | none |
| KeyGen | `KeyGenTrace(seed.Length,KeyGenRelease(seed),KeyGenPatterns(seed))` | seed length, released schedule |
| DecodeKeyPart, ParseWords, Parse | released public-key indices and schedule (below) | public ek |
| EncryptU, EncryptV, Encrypt, CipherPart, DecodeCipherU, DecryptMask, Decrypt | constant (CipherPart: `i`) | none |
| Encaps | `EncapsTrace(ek.Length,m.Length,KeyRelease(ek),ParseMatrixRelease(ek),ParseMatrixPatterns(ek))` | public ek; the message only through its length |
| WipeBytePreservingKey, WipeDecapsBuffers | lengths | lengths |
| Decaps | `DecapsTrace(ciphertext.Length)` | the ciphertext length |
| DecapsAndDestroy, SerializeSecret, both Destroy | constant | none |
| DecapsFromSeed | `DecapsFromSeedTrace(ciphertext.Length,seed.Length,KeyGenRelease(seed),KeyGenPatterns(seed))` | lengths, released schedule |

## Implicit rejection (#117 V7)

`Decaps` computes both K (`g[..32]`) and K-bar (`Xof(136, z || c, 32)`) unconditionally, then calls
`Select`. `Select` accumulates `diff |= c[i] ^ expected[i]` over all 1088 bytes, forms
`mask = ((diff as bv64 - 1) >> 56) as bv8` (a bv64 shift by the public constant 56: the pinned runtime's
bv64 shift branches only on its distance), and writes `(candidate[i] & mask) | (fallback[i] & !mask)` for
all 32 bytes. Its trace is the constant `SelectTrace()`. The match bit is not branched on, not an index
and not a loop bound. `DecapsTrace(ciphertext.Length)` depends on the length only. Two parts of the
harness prove this:

* `CheckSelect` and `CheckDecaps`: the two runs' ciphertexts, expected re-encryptions and keys are
  independent. One run may accept and the other reject.
* `CheckSelectMatchMismatch` and `CheckDecapsMatchMismatch` state that pairing explicitly. Run 1 matches
  (`c == expected`, or the spec-level `Matches(dk,c)`) and run 2 does not.

Two secrecy controls add an executable `if` on the match bit, one to `Select` (on `diff == 0`) and one
to `Decaps` (on `ciphertext[..] == expected[..]`). Each records the branch in the method's body and
postcondition, and the mutated method still verifies. The harness must
then fail at exactly `assert t1 == t2` of `CheckSelect` / `CheckDecaps`.

## Declassification (released information)

Each released function is applied in the published `ensures` to the whole input array (`x[..]`) and
public formals only. The checker accepts only these exact forms (`CMC015`) and pins each release
function's exact body (`CMC017`).

| Caller | Callee(s) | Input secret? | What is released |
| --- | --- | --- | --- |
| `SamplePrefix` <- `Sample` | `NativeSampling.Feed` | no: 840 XOF bytes of public rho | `SampleKept(bytes)`: 256 when the prefix fills the polynomial, else the number of accepted coefficients; `SamplePattern(bytes)` = `NativeSampling.AcceptPattern(bytes)`, Feed's own released acceptance pattern (it fixes Feed's loop count, write addresses and result) |
| `Sample` <- `ExpandMatrix` | `Xof`, `SamplePrefix` | no: rho, i, j public | `SampleRelease(rho,i,j)` = `SampleKept(Xof(168, rho‖j‖i, 840))`, `SamplePatternRelease(rho,i,j)` = `SamplePattern(Xof(168, rho‖j‖i, 840))` |
| `ExpandMatrix` <- `KeyGen`, `Parse` | `Sample` x9 | no: rho public | `MatrixRelease(rho)`, `MatrixPatterns(rho)`: the nine entries' values. ExpandMatrix stops at the first entry that needs more than 840 bytes (`RejectionLimit`), a function of `MatrixRelease`. |
| `KeyGen`, `DecapsFromSeed` | `NativeJdkHash.Expand` then `ExpandMatrix` | the seed is secret; rho = G(d‖3)[..32] is published in ek | `KeyGenRelease(seed)`, `KeyGenPatterns(seed)` = those of `G(d‖3)[..32]`: the schedule of the public rho, and the seed length. When KeyGen hits the rejection limit no ek is published, so the schedule of an unpublished rho is released; this is declared, not excluded (NativeSampling estimates the event at `2^-258` under a uniform-SHAKE assumption). |
| `DecodeKeyPart` <- `ParseWords` <- `Parse` <- `Encaps` | `NativeCodec.Decode(part,12)` | no: slice of the public key ek | `KeyPartRelease(ek,i)`: first non-canonical coefficient of part i (NativeCodec's released index) |
| `ParseWords` | `DecodeKeyPart` x≤3 | no: public ek | `KeyRelease(ek)`. The `while` loop stops at the first part that fails to decode. |
| `Parse`, `Encaps` | `ParseWords`, `ExpandMatrix` | no: public ek | `KeyRelease(ek)`, `ParseMatrixRelease(ek)` = `MatrixRelease(ek[1152..])` and `ParseMatrixPatterns(ek)` = `MatrixPatterns(ek[1152..])` |
| `WipePolys` | `WipeInts` per entry | no | `Lengths(a)`: coefficient-array lengths (256 or 0), a public shape |

Noise sampling from the secret sigma (`Noise`, `NoiseVector`, `KeyMaterial`, `EncryptU`, `EncryptV`)
releases nothing: `NoiseTrace()` is constant, and it includes `NativeSampling.Cbd2`'s own constant
`Cbd2Trace()`. The JdkHash calls release only their public input lengths. The message (`Encaps`, `EncryptV`, `Expand(m,1)`), the decryption
key (`DecryptMask`, `Decrypt`, `SerializeSecret`) and the ciphertext contents (`Decaps`, `CipherPart`,
`DecodeCipherU`) are released only through their lengths. The domain is unchanged: every method keeps
its original preconditions over arbitrary valid keys.

## Replay

```
python -I -B formal/source/mlkem/replay.py --dafny DAFNY --z3 Z3 --cores 4 --output OUT
```

The replay runs these steps:

1. Verifies the NativeMlKem composition (`NativeMlKem.dfy NativeJdkHash.dfy native_kem_domain.dfy`) and
   the harness. Every Dafny check is bounded by the 50M resource limit; its 600 s wall-clock limit is a
   hang guard only (`BASE` in `replay.py`).
2. Requires a fresh translation of `NativeMlKem.dfy` to equal the committed `verifiedcrypto` tree.
3. Runs seven secrecy controls. The first two are the match-bit branches in `Select` and `Decaps`. The
   others add a read of the noise seed (`NoiseVector`) or of sigma (`KeyMaterial`), the message (`EncryptV`), the
   secret vector (`DecryptMask`) or the retained seed (`SerializeSecret`). For each control, the mutated
   method must still verify, and the harness must fail only at the `assert t1 == t2` of its Check method.
4. Builds the checker, runs it on the real source and runs its 51 controls.

`OUT/report.json` records the result with `qualification: false`.

## Not established

* The JDK provider behind `NativeJdkHash` (its trace is an axiom at the extern boundary).
* Java refinement, released-artifact qualification, physical JVM timing and independent review are
  outside this component.
