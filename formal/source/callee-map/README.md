# Joint callee map

Each source-trace component labels a call with `Call(site, target, arity)`. Inside one component the
target is a local id; across components the issue #117 convention is a namespace `base + local id`.
Component checkers only know their own table, so a numeric label is not, by itself, a whole-call-graph
identity. This directory freezes one map from every Call label to exactly one callee and fails closed when
the source drifts from it.

## Contents

| Path | What it is |
| --- | --- |
| `registry.json` | Namespace partition and the traced components. A component is one line: name, Dafny module, resolution unit and, if needed, a root filter or a declared legacy scope. |
| `checker/` | `CalleeMapExtract`, a Dafny resolved-AST plugin. It reports every traced root and every Call-marker occurrence with the callee it is bound to. It applies no policy. |
| `policy.py` | The policy over the extracts (codes `JCM001`-`JCM015`, listed in its docstring). |
| `callee-map.json` | The frozen map. Its SHA-256 is pinned in `.github/workflows/formal-security.yml` (`dafny-callee-map`). |
| `replay.py` | Builds the plugin, extracts, checks, compares with the frozen map and runs the controls. `--freeze` regenerates the map. |
| `controls.py` | 23 controls: one unchanged copy that must pass, 17 source mutations, 3 registry mutations and 2 frozen-map mutations, each rejected with its stated code. |
| `test_policy.py`, `test_residual_inventory.py` | Unit tests of the policy over synthetic extracts and of the residual inventory over a synthetic checkout. |
| `residual_inventory.py`, `residual-plan.json`, `residual-inventory.json` | Recomputes the supplementary bytecode residual inventory (13/19/31) against this map. See [Residual inventory](#residual-inventory). |

## Partition

| Component | Namespace | Module | Traced now |
| --- | ---: | --- | --- |
| Keccak | 1000 | `NativeKeccak` | 15 roots |
| Shake | 1100 | `NativeShake` | 11 roots |
| Sampling | 1200 | `NativeSampling` | not yet (no traces on this base) |
| Codec | 1300 | `NativeCodec` | 27 roots |
| MlKem | 1400 | `NativeMlKem` | `Select` only (root filter) |
| Field | 1500 | `NativeField` | 7 roots |
| Polynomial | 1600 | `NativePolynomial` | 32 roots |
| JdkHash | 1700 | `NativeJdkHash` | not yet |
| HKDF | 1800 | `VerifiedHkdf` (`formal/dafny/hkdf/Hkdf.dfy`) | 8 roots |

Adding Sampling, JdkHash or the rest of MlKem is one line in `registry.json` (the `not_yet_traced` entries
say which), followed by `--freeze`, review of the map diff and a new pin.

## How a label resolves

The extractor binds each occurrence by what follows the marker in the trace expression:

| Binding | Form | Strength |
| --- | --- | --- |
| `call-output` | `Call(..) + t`, `t` assigned by a call statement | direct: the callee whose actual trace output is appended |
| `constructor-field` | `Call(..) + s.f`, `s := new C(..)` | direct |
| `trace-function` | `Call(..) + G(..)`, `G` the published trace function of one root | direct |
| `tuple-trace` | `Call(..) + F(..).1`, or `.1` of a local bound to `F(..)` | direct |
| `argument` | `EvCall(..) + EvBranch(.., !F(x))`: one executable call of the marker's arity inside the next event | direct (HKDF `ValidHash`, a leaf with no trace of its own) |
| `summary` | `Call(..) + G(..)`, `G` some other ghost function | by label only |
| `inline` | `Call(..) + Ops(..)`, the callee's events written out | by label only |

A namespaced label (`>= 1000`) must lie in the callee component's namespace. A local label (`< 100`)
resolves in the caller's own component. Label-only occurrences resolve through the labels that direct
bindings established in the same component. Inside a summary function they resolve in the scope of the
root that summary stands for, and only after every Call that the summary follows has been resolved; they
never fall back to the enclosing component's scope, and a label that also names a different root in that
scope is rejected (`JCM015`). Every label must end at exactly one root. Each global id must name one
root, and each root must be called under one id with one arity. Methods are proved equal to their trace
functions by Dafny, so a direct binding in either place ties the label to the callee.

A Call observation must be written through the unit's marker (`SourceTrace.Call`, HKDF `EvCall`). The
extractor also reports every other spelling it can see, and the policy rejects each one (`JCM014`):

* any construction of the vocabulary constructor `SourceObservationVocabulary.Event.Call`, including
  `O.Encode(O.Call(..))`, in any member of any module except the vocabulary itself and lemmas;
* an int sequence display whose first element folds (literals, `+`, `-`, `*`) to the Call tag (1, HKDF
  13) in a trace position: a leaf of a concatenation chain that contains a marker or event call, the
  right-hand side of an assignment to a ghost `seq<int>` variable or field, and, transitively, the
  result positions of functions called there (through `if`, `match`, `let`, slices, `.1` of ghost-trace
  tuple functions and the expression definitions of method locals).

Displays elsewhere (constant tables such as `CodecSpec.Pow2`, which starts with 1) are not trace
positions and are not reported. A Call built from non-constant elements, or passed through a
function parameter and returned, is not detected.

## The current map (`callee-map.json`)

85 global ids, 17 traced roots that no trace calls (entry points such as `Xof`, `Select`, `Ntt`,
`ExpandLabel`), 291 Call occurrences and 12 cross-component edges:

* Shake to Keccak: `SetLane` 1010, `Wipe` 1012, `PermuteScratch` 1017, `NewOffsets` 1019,
  `NewSources` 1021. All are namespaced and bound directly.
* Polynomial to Field: `ReduceOnce` 1501 to `AddMul` 1507. These use **component-local** labels
  1-7 written before the namespace convention. They are admitted only because the registry declares
  Polynomial's legacy scope of Field, and the map records it (`legacy_local_scopes`). The five
  `Field*Callee` functions in NativePolynomial are summaries of `NativeField.Add/Sub/Mul/MulSub/AddMul`,
  so their inner labels 1 and 2 resolve in Field's scope.

No other component makes a traced call into another. NativeMlKem (apart from `Select`), NativeSampling
and NativeJdkHash carry no traces yet, so the MlKem to Shake/Codec/Polynomial and Sampling to Codec
edges are not in any trace and are not covered here.

HKDF uses its own marker `EvCall` (event tag 13), not `SourceTrace.Call` (tag 1). Its labels are
namespaced into 1800 like the others. Its `EvMac`/`EvCreate` targets (Mac 1, result constructors 10-22)
share the HKDF checker's numbers but are not Call events, so the map does not cover them.

Each component's own checker also holds a copy of its id table. Those C# tables were cross-checked once
against this map (109 table rows: 98 agree, 0 disagree, 11 name roots that no trace calls). That
comparison read C# literals and is not part of the gate.

## Replay

```
python -I -B formal/source/callee-map/replay.py --dafny DAFNY --output OUT \
  --expected-map-sha256 SHA [--dotnet-arg=-p:...]
python -I -B -m unittest discover -s formal/source/callee-map -p 'test_*.py'
python -I -B formal/source/callee-map/residual_inventory.py --check
```

The replay rebuilds the plugin, extracts both units, rebuilds the map and compares it with the frozen
file and the pin (`JCM011`/`JCM012` on drift). It then runs 23 controls on copies of the sources
(`controls.py`): the unchanged copy must pass and each of the 22 mutants must fail with its expected
code (duplicate id, root under two ids, unresolved target, wrong or unregistered namespace,
cross-component local label, arity mismatch, summary for two roots, non-literal target, local label out
of range, HKDF duplicate id, source drift against the frozen map, a raw `[1,..]` Call, an
`O.Encode(O.Call(..))` Call, a folded `[0+1,..]` Call returned through a let in a helper function, a raw
HKDF `[13,..]` Call, a Polynomial label that shadows a Field summary's inner label, undeclared legacy
scope, shared namespace, unregistered callee module, stale frozen map, pin mismatch). `--freeze` rewrites
`callee-map.json` after a reviewed source change; the new sha256 then goes into the CI job.
`OUT/report.json` records `qualification: false`.

## Not established

The map checks label identity over trusted tooling: the extractor is reviewed code, not a semantics of
Dafny. It does not check that a summary function equals its root's trace function. The caller's verified
postcondition carries that. It also proves no noninterference, adds no trace to untraced modules, and
says nothing about Java refinement, physical timing or independent review.

## Residual inventory

The supplementary bytecode inventory stays in `formal/timing` and is not changed here: 13 open roots
(`policy.json` `open_roots`), 19 owned callees assumed by the five original caller certificates
(`PRODUCTION-EVIDENCE.json`, recomputed as the union of their owned `call_targets`) and 31 aggregate
unchecked labels (`policy.json` `unchecked_owned_callees`; the 19 are a subset).

`residual_inventory.py --check` recomputes the three sets, fails if the 19 no longer equal the callers'
owned targets or if `residual-plan.json` does not name exactly the 44 distinct labels, and derives each
label's source-trace status from `callee-map.json`:

| Set | Total | Source-traced | Partial | No source trace |
| --- | ---: | ---: | ---: | ---: |
| Open roots | 13 | 6 | 0 | 7 |
| Assumed owned callees | 19 | 4 | 0 | 15 |
| Unchecked labels | 31 | 8 | 1 | 22 |

Source-traced: the five `NativeShake.Sponge` roots, `VerifiedHkdf.ExpandLabel`, NativeCodec
`Extract`/`PublicMod`/`Wipe`, `VerifiedHkdf.ValidHash` (a leaf), `NativeKeccak.Permute`/`PermuteScratch`,
`NativeShake.Sponge.*` and `NativeShake.Xof`. A source trace does not discharge a bytecode label; each
entry in `residual-inventory.json` carries the step that would.

Without a source trace: the six `HkdfBridge` roots and `JdkHmac.compute` (handwritten Java), the
NativeMlKem roots and NativeSampling callees (no traces on this base), generated datatype constructors
(`FeedResult`, `BytesResult`, `FailureKind`) and `NativeTypes.I._typeDescriptor`.

With `--classes quic/target/classes --javap javap`, the script also lists every method of the eight
owned adapter classes (`JdkHmac`, `kem_hash`, `native_kem_hash`, `HkdfBridge`, `quic.Hkdf`,
`tls.MlKem768`, `tls.Shake`, `PacketKey`) with its handler and `athrow` counts: 52 methods, 44 without
any trace obligation, 17 with exception paths. The
bytecode facts (method list, handler, exception-table and `athrow` counts) are recorded with the sha256 of
each adapter source they came from. Without `--classes`, `--write` and `--check` reuse them only while
every adapter source still has that hash and otherwise refuse. Method statuses are always recomputed from
the current `formal/timing` policy and evidence.
