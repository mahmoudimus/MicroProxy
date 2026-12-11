# Scoped security verification

The governing claims and gaps are in [Security assurance](../docs/formal-security.md).
These artifacts prove properties of explicit models, not whole-stack Java security.

TLA+/TLC checks finite protocol-state models. Lean 4 checks universal mathematical
theorems and separately generated finite implementation observations. Neither is
the source of our generated Java. Dafny verifies executable algorithms against
their contracts and compiles them to Java; SAW checks supported actual bytecode
directly. Each route has its own implementation bridge and assumptions. See
[how verification reaches executable code](../docs/formal-security.md#how-verification-reaches-executable-code)
for the generation, review and production-adoption gates.

The separate, opt-in [SAW experiment](saw/README.md) verifies one bounded arithmetic
method from actual Java 21 bytecode. It has its own pinned inputs, negative controls
and trust boundary; it is not part of the Lean/TLC replay described below.

The [Dafny HKDF component](dafny/README.md) verifies our Extract/Expand/TLS-label
implementation and generates Java, then tests that output against real JCE and
standards vectors. It has separate trust/input gates and CI. Its compiler/runtime
and Java adapters remain trusted. Production HKDF delegates to this generated
component. A frozen copy of the previous implementation supplies an independent
differential test oracle; exact generated-source, class and JAR checks guard delivery.

The [packet scalar/trace replay](packet/README.md) verifies the generated packet-number/header kernel and applies an idealized two-run trace theorem to checked production bytecode. Its lowering and structural/range/taint checkers are explicit trusted bridges; downstream AEAD/JVM timing stays open.

The [Dafny primitive component](primitives/README.md) verifies the Keccak lane
permutation and seven ML-KEM scalar field helpers. The later
[native crypto component](crypto/README.md) extends this to the byte-oriented
SHAKE sponge/API, polynomial/NTT operations and deterministic ML-KEM-768
composition. Production uses its generated Java. Separate gates check native-array
refinements, generated sources, canonical classes, JAR contents and runtime loading.
These functional results do not establish cryptographic hardness or JVM timing.

The [source-first continuation](../docs/project/2026-11-03-dafny-source-assurance.md)
uses those executable Dafny bodies as the primary boundary for ownership,
freshness, aliasing, frame and secret-trace proofs. Source observations
must have a checked connection to actual execution; a second model or matching
source hashes alone cannot establish it. Existing bytecode analysis remains
supplementary, with its original assumptions and incomplete coverage visible.
The [direct source component](source/README.md) starts with universal SHAKE
freshness, disjointness and frame proofs over calls to the actual implementation.
Its source-trace and runtime boundaries are explicit.
The [HKDF source-trace component](source/hkdf/README.md) covers the actual
Extract/Expand/TLS-label bodies and their generated array-input composition.
Input-snapshot and alias/frame contracts are proved over executable Dafny rather
than a model of the removed Java copy helper. A reviewed, trusted resolved-AST
adapter checks observation coverage, short-circuit paths and child-trace order;
its correctness is not a Dafny theorem. Ghost erasure, generated classes and
runtime behavior have separate gates and trust boundaries. Trace composition
through the handwritten Java adapters is not established (see below).

The HKDF array-input change, the NativeShake, NativeCodec, NativeSampling and NativeMlKem source
traces and the QUIC TLS default group order are a
[declared pre-release delta](source/epochs/keccak-006-predelta/README.md) against
keccak-006: the gate checks the 0.10.0 bytes of their paths in a detached view, and
the HKDF, SHAKE, codec, sampling and ML-KEM source-trace jobs and the test suite establish the new bytes. The next release epoch
qualifies the built library and bundle that contain them. NativeShake's methods
return ghost traces proved equal to functions of public values, with a two-run
harness, a resolved-AST coverage checker and controls
([`source/shake`](source/shake/)); so are NativeCodec's, with released
declassification of the canonical-check index ([`source/codec`](source/codec/)); so are
NativeSampling's, with the rejection sampler's acceptance pattern released and a constant trace for
the noise sampler, and NativeJdkHash's provider calls carry a trace axiom of public lengths
([`source/sampling`](source/sampling/)); and so are NativeMlKem's, with implicit rejection whose source trace is
independent of the match bit, and released public-key and matrix-seed schedules; when key generation
fails its rejection limit, the matrix-seed schedule of an unpublished seed is released
([`source/mlkem`](source/mlkem/)).

The [joint callee map](source/callee-map/README.md) ties every source-trace Call label in all nine
namespaces (Keccak, Shake, Sampling, Codec, MlKem, Field, Polynomial, JdkHash, HKDF) to exactly one
root and fails closed on drift. With it, the SHAKE-to-Keccak, the sampling/codec/polynomial-to-KEM
and the ML-KEM comparison/selection paths, and the HKDF kernel, are composed at the source level.
The handwritten Java adapters and facades (`HkdfBridge`, `JdkHmac`, `quic.Hkdf`, `tls.MlKem768`,
`tls.Shake`, `PacketKey`, the SHA-3 shims) and the Java protocol comparisons that call
`MessageDigest.isEqual` have no trace theorem. They stay open as owned code and are not provider
assumptions. Generated datatype constructors and the runtime type descriptor stay open under the
compiler/runtime assumption. The per-path and per-label dispositions, the KeyGen release statement
and the recomputed bytecode residual cross-reference (13 open roots, 7 source-traced; 19 caller
assumptions, 4 plus the leaf `ValidHash`, which has no trace function; 31 unchecked labels, 15 plus that
leaf) are in
[V7 composition status and dispositions](../docs/formal-security.md#v7-composition-status-and-dispositions-117-2026-12-11).

The [obligation ledger](obligations.md) records the selected implementation route,
mandatory evidence, assumptions and remaining work for issue #117. Its Python
validator is a tested evidence gate, not a theorem. The
[secret-trace component](timing/README.md) covers only its explicitly certified
methods under an idealized observation model and a trusted bytecode mapper.
Broader call composition, the full AWS reference dependency replay, independent
expert review and physical JVM timing remain separate obligations.

From the repository root, with JDK 21+, Maven, Python 3.11+ and zstd:

```bash
python3 -m unittest discover -s scripts/security -p 'test_formal_tools.py' -v
python3 scripts/security/install_formal_tools.py
python3 scripts/security/formal_check.py
```

The installer caches checksum-pinned Lean 4.35.0 and TLC 1.7.4 outside the checkout, under
`~/.cache/microproxy-formal`. Use `MICROPROXY_FORMAL_CACHE` or `--cache` to override it.
It does not change global toolchains. `formal/tools.json` supports Linux x86-64 and macOS arm64;
another platform requires a reviewed official release asset and SHA256. Lean archive hashes
come from the official release API; TLC's release has no API digest, so its hash records the
official HTTPS download used here. The local cache, OS and tool binaries remain trusted.

The runner writes logs, actual Java observations and a JSON report to `target/formal-security`
(override with `--output`). Observations are regenerated into an empty observation directory.
Generated Lean examples are kernel-checked with `decide`, not native proof evaluation. This
checks only the finite observed cases. The runner audits all listed theorem dependencies,
rejecting proof holes/custom axioms/compiler-trust axioms; standard logical axioms are allowed.
Deliberately faulty models must fail proof obligations or produce named TLC counterexamples.

The QUIC protocol models in [formal/tla](tla/README.md#quic-protocol-models) are listed in
`formal/tla/quic-models.json` and replayed by `scripts/security/check_quic_models.py`, which
reuses the same checksum-pinned TLC jar. They model protocol designs rather than the Java, so
they are deliberately outside `formal/assurance.json` and its source pinning; their README
states what each model does and does not claim. The runner refuses a model that has no
positive control or no negative control, and runs mutation cases that delete one modeled rule
from a copy of the module and must be refuted. A negative control may be a liveness
counterexample, and a positive control that declares a temporal property must show TLC checked
it over the complete state space.

`formal/assurance.json` maps model theorems to source snapshots. A changed Java source fails the
hash check until deliberately renewed after reviewing the code, model, theorem, assumptions
and observation tests. Do not regenerate hashes merely to get a green check. Matching hashes
are a drift reminder, not semantic equivalence or a review signature.

The CI workflow replays these steps alongside normal Maven, standards-vector and interop tests.
Browser profiles and captured fixtures are unchanged.
