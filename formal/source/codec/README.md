# NativeCodec source traces

Every executable method of [`NativeCodec`](../../crypto/NativeCodec.dfy) either returns a
`ghost trace: seq<int>` built from [`SourceTrace`](../SourceTrace.dfy) events and proves it equal to a
ghost trace function of public values, or is *untraced* and has a public trace function that the
coverage checker derives from its body. Coefficient and byte contents never appear in a trace. The
traces are ghost-only, so the delivered `verifiedcrypto` Java is byte-identical.

## Contents

| Path | What it is |
| --- | --- |
| `NativeCodecTraceHarness.dfy` | Two-run harness: each traced method on two inputs with equal public values and arbitrary contents; proves `t1 == t2`. |
| `checker/` | `CodecMethodCoverage`, a Dafny resolved-AST plugin: every recorded event must match an executed operation, branch, call, loop bound or allocation, in order; each root's published trace must mention only public formals plus the named released functions. Error codes `CMC001`-`CMC015`. See its README. |
| `controls/` | 53 single-mutation controls the checker must reject for their stated reason. |
| `replay.py` | The current-source replay (verification, Java identity, secrecy controls, checker, controls). |

## Roots and trace conventions

27 roots (call targets are `1300 + id` from another module): Wipe 1, Width 2, Pow2 3, GroupWords 4,
GroupBytes 5, BytePower 6, WordPower 7, Extract 8, Shift 9, PublicDiv 10, PublicMod 11, Compress 12,
DecompressionScale 13, Decompress 14, GroupValue 15, EncodeTenByte 16, EncodeTwelveByte 17,
DecodeTenWord 18, DecodeTwelveWord 19, EncodedByte 20, Encode 21, ByteGroup 22, DecodedWord 23,
IsCanonical 24, Decode 25, CompressAndEncode 26, DecodeAndDecompress 27. NativeCodec makes no executable
call into NativeField or NativeKeccak (`NativeShift24` and `BarrettBounds` are lemmas), so no `1500+`
or `1000+` target occurs; the Barrett and `>> 24` steps are counted as Ops here. Array roles:
coefficient array 0, byte array 1, second fresh coefficient array 2.

| Root | Form | Public values its trace depends on |
| --- | --- | --- |
| Compress, Decompress | traced method | d |
| Encode, CompressAndEncode | traced method | d |
| IsCanonical | traced method | the released first-invalid index (below) |
| Decode, DecodeAndDecompress | traced method | d, the input length and the released index (below) |
| Wipe | untraced method, `WipeTrace(length)` | the array length |
| the 19 pure helpers | untraced functions, `<Name>Trace(public args)` | Pow2 `d`; GroupWords/GroupBytes/Width `d`; BytePower `j`; WordPower `d,j`; Extract `bits`; Shift, PublicDiv, PublicMod none; DecompressionScale `d`; GroupValue/ByteGroup `d,g`; EncodedByte/DecodedWord `d,i`; EncodeTenByte/DecodeTenWord `at`; EncodeTwelveByte/DecodeTwelveWord `at` |

### Why Wipe and the helpers are untraced

The tuple form `function F(..): (T, ghost seq<int>)` was built and measured for all of them and rejected:

* a call such as `F(x).0` makes Dafny print an extra pair of parentheses in the generated Java
  (`(__default.GroupWords(d))`), so the delivered `verifiedcrypto` tree would no longer be
  byte-identical;
* `Extract`, `PublicDiv` and `PublicMod` are called inside expressions by `NativeSampling`, which must not
  change, and `Wipe` is called as an output-free statement there (`N.Wipe(a);` does not resolve if it has a
  ghost output);
* the tuple form raised the value postconditions of `EncodeTenByte`, `EncodeTwelveByte`, `EncodedByte`
  and the `LowBits` lemma to between 38M and 50M resource units.

An untraced root keeps its value-only signature and body. A caller records `Call(site,id,arity)` and
then the root's public trace function applied to its public arguments; the checker derives that function
from the root's own body (its operations, array reads, branches, if-expressions, calls to other helpers),
path by path, and rejects any difference. What is enforced (`CMC015`): every parameter of an untraced root's trace function must be one of the
root's declared public formals (`Wipe`: `length`, the array length), and call sites bind trace arguments
to the actual arguments of those formals only. For a traced method, the published `trace ==
<Name>Trace(args)` may mention only the method's declared public input formals, array lengths of input
formals, and the one approved released call per root (`FirstInvalid(T.Ints(a))` for `IsCanonical`,
`DecodeFirstInvalid(T.Bytes(b), d)` for `Decode` and `DecodeAndDecompress`); output formals, other
variables and any other argument of a released call are rejected. Nothing proves that an untraced
helper's derived trace is a function of public values beyond this binding: the helper's own body is the
only source of its events.

## Declassification (released information)

`IsCanonical` returns at the first coefficient outside `[0,3329)`. Its trace is
`IsCanonicalTrace(FirstInvalid(coefficients))`, where `FirstInvalid` is the index of that coefficient
(256 when the array is canonical). `Decode` and `DecodeAndDecompress` release the result variant
(`InvalidWidth`, `InvalidLength`, `ModulusError`, `Decoded`) and, through `IsCanonical`, the same index
(`DecodeFirstInvalid`). The index is released only for `d == 12`: for `d` in `{1,4,10}` every decoded word
is below 1024, so it is always 256 (`DecodeFirstInvalidNonModulus`, used by `CheckDecodeNonModulus` and
`CheckExpandNonModulus`). The released functions are named in the checker's root table, and the checker
rejects a trace that mentions anything else secret. `IsCanonical` additionally requires its coefficients
to be nonnegative (true of decoded words), so the second read of `a[i] < 0 || a[i] >= 3329` always
happens and the sign of the failing coefficient is not released.

Caller audit (every call of `IsCanonical`, `Decode`, `DecodeAndDecompress`, `CompressAndEncode`,
`Encode`, `Compress`, `Decompress`, `Wipe` and the helpers outside `NativeCodec`):

| Caller (NativeMlKem.dfy unless stated) | Callee | Input | Secret reaches a content-dependent exit? |
| --- | --- | --- | --- |
| `DecodeKeyPart` <- `ParseWords` <- `Parse` <- `Encaps` | `Decode(part,12)` | slice of the encapsulation key `ek` (public) | The exit exists (ModulusError, first non-canonical word) and releases information about a public input. `ParseWords` then stops at the first failing part, a branch outside NativeCodec. No secret input. |
| `Expand` (`EncryptV`, message) | `DecodeAndDecompress(m,1)` | message `m` (secret) | No: `d != 12`, no ModulusError path; IsCanonical runs to completion on words below 2. |
| `CipherPart` | `DecodeAndDecompress(part,10)` | ciphertext `u` (public) | No: `d != 12`. |
| `Decrypt` | `DecodeAndDecompress(last,4)` | ciphertext `v` (public) | No: `d != 12`. |
| `EncodeVector` <- `EncodePublic` | `CompressAndEncode(t[i],12)` | public-key polynomial (public output) | No: d == 12 calls `Encode`, which branches only on `d`. |
| `EncodeVector` <- `EncryptU` | `CompressAndEncode(u[i],10)` | `u` (derived from secret randomness) | No: `Compress` is straight-line arithmetic. |
| `EncryptV` | `CompressAndEncode(v,4)` | `v` (derived from the secret message) | No. |
| `Decrypt` | `CompressAndEncode(w,1)` | decrypted message polynomial (secret) | No. |
| `EncodeVector` <- `SerializeSecret` | `CompressAndEncode(dk.s[i],12)` | decapsulation-key polynomial (secret) | No: `Encode` only. |
| `NativeSampling.dfy:117` (unchanged) | `Wipe(a)` | sampled public coefficients | No: only the length is observed. |
| `NativeSampling.dfy:42-45,90-91` (unchanged) | `PublicDiv`, `PublicMod`, `Extract` | public indices; `Extract` on a secret byte with public shift/bits | No. |
| `native_codec_domain.dfy` | all | proof domain only | not executable |

No secret input reaches a content-dependent early exit of `NativeCodec`. No executable code was changed
to obtain this; the only contract change is the nonnegativity precondition of `IsCanonical`, proved at
its single caller.

## Replay

```
python -I -B formal/source/codec/replay.py --dafny DAFNY --z3 Z3 --cores 4 --output OUT
```

It verifies NativeCodec, the harness, `native_codec_domain`, `NativeSampling`, `native_sampling_domain`
and the NativeMlKem composition with the project's flags, requires a fresh translation of
`NativeMlKem.dfy` to equal the committed `verifiedcrypto` tree, and runs seven secrecy controls (Compress, Decompress, Encode, CompressAndEncode, IsCanonical, Decode,
DecodeAndDecompress). Each adds a content-dependent branch or read to one traced method and its
postcondition, checks that the method still verifies, and requires the harness to fail at exactly the
`assert t1 == t2` of that method's Check method (no other assertion may fail). Last, it builds the checker, runs it on the real source and
runs its controls. `OUT/report.json` records the result with `qualification: false`. Pass
`--dotnet-arg=-p:...` for an offline targeting-pack root.

## Not established

NativeMlKem's own methods are not traced; Java refinement, released-artifact qualification, physical JVM
timing and independent review are outside this component (#178).
