# NativeSampling and NativeJdkHash source traces

Every executable method of [`NativeSampling`](../../crypto/NativeSampling.dfy) returns a
`ghost trace: seq<int>` built from [`SourceTrace`](../SourceTrace.dfy) events and proves it equal to a
ghost trace function of public values and of the explicitly released values below. The two provider
bindings of [`NativeJdkHash`](../../crypto/NativeJdkHash.dfy) return a ghost trace that records one
`ProviderCall` with public lengths only. The traces are ghost-only, so the delivered `verifiedcrypto`
Java is byte-identical.

## Contents

| Path | What it is |
| --- | --- |
| `NativeSamplingTraceHarness.dfy` | Two-run harness: each method on two inputs with equal lengths and equal released values and otherwise arbitrary contents; proves `t1 == t2`. |
| `checker/` | `SamplingMethodCoverage`, a Dafny resolved-AST plugin derived from the NativeCodec checker: every recorded event must match an executed operation, read, write, branch, call, loop bound, loop check or allocation, in order; each published trace may mention only public formals, array lengths and the approved released forms; the NativeJdkHash axioms must have their exact form. Error codes `SMP001`-`SMP013`, `SMP015`-`SMP017` (no `SMP014`), `SMP999` internal fault. See its README. |
| `controls/` | 79 single-mutation controls the checker must reject for their stated reason. |
| `replay.py` | The current-source replay (verification, Java identity, secrecy and release-necessity controls, checker, controls). |

## Roots and trace conventions

NativeSampling call targets (`1200 + id` from another module): IsPrefix 1, Cbd2 2, Feed 3. Calls out of
the module use the callee's namespace and its own trace: NativeCodec `Wipe` 1301 + `N.WipeTrace(length)`,
`Extract` 1308 + `N.ExtractTrace(bits)`, `PublicDiv` 1310 + `N.PublicDivTrace()`, `PublicMod` 1311 +
`N.PublicModTrace()` (all four untraced in NativeCodec; their trace functions are derived from their
bodies by the NativeCodec checker), and NativeField `ReduceOnce` 1501 + its ghost trace
(`Ops(1,2,1,0,0,1,1)`, a constant). NativeJdkHash ids: Hash 1, Expand 2 (`1700 + id`). Array roles:
input/primary coefficient array 0, byte array 1, Feed's 256-word buffer 2, Feed's partial result 3.

The trace functions are written in accumulator form (`PrefixAppend(t,i)`, `CbdAppend(t,i)`,
`FeedAppend(t,k,..)`, `XThrough(t,n)`): each appends one iteration's events to `t` associated exactly as
the method appends them, so a loop step is proved by one unfolding rather than by sequence
associativity. This keeps every symbol well under the resource limit (table below).

A `while` loop (Feed's rejection loop) records, at every evaluation of its guard
`used < 256 && off < size`, the guard's own events (`Branch(11, used < 256)`) followed by
`LoopCheck(12, outcome, off)`: once at the start of every iteration and once after the loop.

| Method | Trace function | Its arguments |
| --- | --- | --- |
| `IsPrefix(a)` | `IsPrefixTrace(length, first, negative)` | `a.Length`, released `N.FirstInvalid(T.Ints(a))`, released `FirstNegative(T.Ints(a))` |
| `Cbd2(b)` | `Cbd2Trace()` | none: one constant trace (256 iterations of `CbdAppend`) |
| `Feed(current, b)` | `FeedTrace(length, first, negative, size, pattern)` | `current.Length`, `b.Length`, the IsPrefix releases for `current`, released `AcceptPattern(T.Bytes(b))` |
| `NativeJdkHash.Hash(input)` | `HashTrace(length)` = `Encode(ProviderCall(1,1700,1,32,0,length,32))` | `input.Length` |
| `NativeJdkHash.Expand(input)` | `ExpandTrace(length)` = `Encode(ProviderCall(1,1700,2,64,0,length,64))` | `input.Length` |

## Declassification (released information)

The released values are named in the checker's root table and are the only non-length arguments it
admits (`SMP015`), each in one exact form. Their definitions are pinned as well: the checker holds the
canonical text of the resolved declarations of `FirstNegative`, `AcceptPattern`, `N.FirstInvalid`, its
helper `N.FirstInvalidFrom`, `S.First`, `S.Second` and the `T.Ints`/`T.Bytes` wrappers, and rejects any
change to their signature, contract or body and any call to an unpinned function, so a release cannot be
widened (for example `FirstNegative` also answering `f[0] == 7` for a valid prefix) without failing the
checker.

| Method | Released | Why the trace needs it |
| --- | --- | --- |
| `IsPrefix` | `N.FirstInvalid(coefficients)`: index of the first coefficient outside `[0,3329)` (the length if none) | the loop returns at that coefficient |
| `IsPrefix` | `FirstNegative(coefficients)`: whether that coefficient is negative | the guard `a[i] < 0 \|\| a[i] >= 3329` short-circuits, so the second read happens only for a nonnegative coefficient |
| `Feed` | the two IsPrefix values for `current` | Feed calls IsPrefix first |
| `Feed` | `AcceptPattern(bytes)`: for every 3-byte group `k`, `First(bytes,3k) < 3329` and `Second(bytes,3k) < 3329` | rejection sampling: the write addresses, the number of coefficients, the number of loop iterations (consumed length) and the `Full`/`NeedMore` variant are functions of this pattern |
| `Cbd2` | nothing | straight-line loop over public indices; secret bytes reach only `Extract` with public shift/bits and the branch-free `ReduceOnce` |
| `Hash`, `Expand` | nothing beyond the input length | trust boundary below |

Not released: candidate values, accepted coefficient values, byte contents. The rejected-candidate
values never reach a branch or an address except through `x < 3329` / `y < 3329`, which is the pattern.
The release-necessity controls in `replay.py` drop each released equality from a harness precondition
and require the two-run proof to fail at `assert t1 == t2`, so each released value is observed in part.
They do not show that every released bit is observed. `AcceptPattern` over-declares: `FeedTrace` stops
using the pattern once 256 coefficients are accepted (`FeedFrom` stops recursing and `FeedExitAppend`
does not take the pattern), so the acceptance bits of every 3-byte group after that point are declared
released but never appear in the trace. For `SamplePrefix`'s 840-byte input the loop usually stops
before the last of the 280 groups. The error is conservative: the harness theorem assumes equality of
the whole pattern, so it covers fewer input pairs than the trace distinguishes, and nothing outside the
declared release leaks.

## Callers (NativeMlKem.dfy)

| Caller | Callee | Input secret? | What the trace releases | Why that is acceptable here |
| --- | --- | --- | --- | --- |
| `Noise` <- `NoiseVector` <- `KeyMaterial` <- `BuildKey` <- `KeyGen` | `Cbd2(bytes)` | yes: PRF of `sigma` | nothing (constant trace) | public schedule proved: no data-dependent branch, address or iteration count |
| `Noise` <- `NoiseVector`/`EncryptV` <- `Encrypt` <- `Encaps`, and `Decaps` re-encryption | `Cbd2(bytes)` | yes: PRF of the coins `r` | nothing (constant trace) | same; so the re-encryption in `Decaps` adds no observation that depends on the secret |
| `SamplePrefix` <- `Sample` <- `ExpandMatrix` <- `KeyGen` | `Feed(empty, 840 bytes of SHAKE128(rho\|\|j\|\|i))` | `rho = G(d\|\|3)[..32]` | IsPrefix values of the empty prefix (constant: 0, false), `AcceptPattern` of the stream | on success `rho` is published in the encapsulation key, so the stream and its pattern are functions of public data; see the failure case below |
| `SamplePrefix` <- `Sample` <- `ExpandMatrix` <- `Parse` <- `Encaps` | the same | no: `rho = ek[1152..]` | the same | the encapsulation key is public |
| `KeyGen` | `H.Expand(tagged)` | yes (`d\|\|3`) | input length 33 | constant length |
| `EncodePublic` <- `BuildKey` | `H.Hash(encoded)` | no | input length 1184 | constant length |
| `Parse` | `H.Hash(bytes)` | no | input length 1184 | constant length |
| `Encaps` | `H.Expand(input)` | yes (`m\|\|H(ek)`) | input length 64 | constant length |
| `Decaps` | `H.Expand(input)` | yes (`m'\|\|h`) | input length 64 | constant length |
| `native_sampling_domain.dfy` | `Cbd2`, `Feed` | proof domain only | | not executable |

`Decaps` does not call `ExpandMatrix`, `Parse` or `Feed`: it uses the matrix stored in `dk.ek`. The
hidden match bit of `Decaps` (the `Select` between the derived key and the implicit-rejection key) is
therefore not touched by any released Feed value: the only sampling in `Decaps` is the re-encryption's
`Cbd2`, whose trace is constant. `DecapsFromSeed` calls `KeyGen`, so it inherits the KeyGen row.

**KeyGen failure case.** If a matrix entry gets fewer than 256 accepted candidates from its 840-byte
block, `KeyGen` returns `Failure(RejectionLimit)` and `rho` is not published; the trace has still
released the acceptance pattern of the streams sampled so far. This is declared, not hidden: the release
is of a stream derived from a key that is then discarded, and the failure itself is an observable result
of `KeyGen`. Estimated probability, assuming uniform SHAKE128 output (`p = 3329/4096` per candidate,
560 candidates per entry): `P(entry fails) = 2^-261.24`, `P(any of 9 entries fails) = 2^-258.07`
(exact binomial tail, Python `fractions`). The original arbitrary-valid-key domain of the
`KeyGen`/`DecapsFromSeed` contracts is unchanged: no precondition was added to rule this case out.

No claim is made that internal schedules of two runs are equal beyond what the harness proves:
`IsPrefix` and `Feed` traces are equal only for inputs with equal lengths and equal released values.

## NativeJdkHash trust boundary

`Hash` and `Expand` are bodiless `{:extern} {:axiom}` bindings to the JDK SHA3-256/SHA3-512 provider.
Their new postcondition `trace == HashTrace(input.Length)` / `ExpandTrace(input.Length)` is an axiom,
not a proof: it states that, at the source level, a call reveals one provider call with its digest
length, no key and the input length. Input and digest bytes never appear. The JDK `MessageDigest`
implementation's own timing and memory behaviour are outside the claim. Every clause of an `{:axiom}`
is assumed at each call, so the checker pins the whole contract (`SMP016`): bodiless static extern
`{:axiom}`, `(input: array<bv8>) returns (output: array<bv8>, ghost trace: seq<int>)`, the trace
function body, no requires/modifies/reads, and exactly the four ensures clauses in order (fresh output of
the digest length, `output[..] == H/G(input[..])`, input unchanged, `trace == XTrace(input.Length)`).
An added or altered clause, such as `trace != (if input[0] == 0 then ... else [])`, is rejected.

## Resource use

Maximum resource units per symbol (Dafny 4.9.1, Z3 4.12.1, `--resource-limit 50000000`, kernel flags
with `O:smt.case_split=0`), measured on the base commit and on this change:

| Symbol | Before traces | With traces |
| --- | --- | --- |
| `NativeSampling.Feed` | 18,728,363 | 3,083,731 |
| `NativeSampling.Candidates` (new lemma) | | 10,562,177 |
| `NativeSampling.Cbd2` | 3,089,908 | 7,538,684 |
| `NativeSampling.IsPrefix` | 72,812 | 1,205,984 |
| every new trace function and lemma | | below 140,000 |

Feed's per-iteration step is split into three opaque parts (`FeedHead`, `FeedAcceptFirst`,
`FeedAcceptSecond`), each revealed only where it is matched; a first version with the step as one
function ran out of resources at 50M. `HashTrace` and `ExpandTrace` are opaque so that callers carry
the provider axiom without unfolding the canonical encoder: with transparent definitions the largest
`NativeMlKem.Decaps` assertion batch took 14,252,442 RU (base 9,167,939).

NativeMlKem composition (`NativeMlKem.dfy NativeJdkHash.dfy native_kem_domain.dfy`, 2782 verified,
0 errors in both runs, every batch passed; RU is deterministic for a given source), symbols whose
resource use changed. Percentages are (head - base) / base over complete runs only; runs with timed-out
batches are excluded because a timed-out batch reports truncated RU.

| Symbol | Batches | Largest batch base -> head | Sum base -> head |
| --- | --- | --- | --- |
| `NativeMlKem.Decaps` | 353 | 9,167,939 -> 12,549,240 (+36.88%) | 353,991,645 -> 371,818,475 (+5.04%) |
| `NativeMlKem.Encaps` | 174 | 8,297,717 -> 11,899,917 (+43.41%) | 105,020,508 -> 111,868,497 (+6.52%) |
| `NativeMlKem.KeyGen` | 204 | 3,465,188 -> 3,284,173 (-5.22%) | 67,458,279 -> 72,823,926 (+7.95%) |
| `NativeMlKem.Parse` | 138 | 756,433 -> 805,300 (+6.46%) | 37,848,467 -> 39,358,553 (+3.99%) |
| `NativeMlKem.Noise` | 2 | 891,828 -> 934,365 (+4.77%) | 1,038,604 -> 1,081,141 (+4.10%) |
| `NativeMlKem.EncodePublic` | 28 | 376,143 -> 379,752 (+0.96%) | 2,372,439 -> 2,536,641 (+6.92%) |
| `NativeMlKem.SamplePrefix` | 2 | 221,739 -> 336,893 (+51.93%) | 302,283 -> 417,437 (+38.09%) |
| `NativeJdkHash.Hash` / `Expand` | 1 | 16,966 -> 46,729 / 46,765 | |

Within `Decaps`, batch 220 grows 5,907,770 -> 12,549,240 and batch 214 4,013,275 -> 10,908,236. The
largest batch is 25.1% of the 50M limit. Under heavy host load (load average 34-86) these batches exceed
a 30 s wall clock, so the replay bounds proofs by the resource limit and keeps a 600 s wall clock only as
a hang guard.

## Replay

```
python -I -B formal/source/sampling/replay.py --dafny DAFNY --z3 Z3 --cores 4 --output OUT
```

It verifies NativeSampling, the harness, `native_sampling_domain` and the NativeMlKem composition with
the project's flags, requires a fresh translation of `NativeMlKem.dfy` to equal the committed
`verifiedcrypto` tree, and runs ten secrecy and release-necessity controls. A source control adds a
content-dependent observation to one method (on every return path) and its postcondition, checks that
the method still verifies, and requires the harness to fail at exactly the `assert t1 == t2` of that
method's Check method. A release-necessity control removes one released equality from a Check
precondition and requires the same failure. Last, it builds the checker, runs it on the real sources and
runs its controls. `OUT/report.json` records the result with `qualification: false`. Pass
`--dotnet-arg=-p:...` for an offline targeting-pack root.

## Not established

NativeMlKem's own methods are not traced here; Java refinement, released-artifact qualification,
physical JVM timing, the JDK provider's timing and independent review are outside this component (#178).
