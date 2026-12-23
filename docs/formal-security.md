# Security assurance and formal verification

## Functionally verified cryptographic implementations with documented trust assumptions

Production HKDF, SHAKE128/256, ML-KEM-768 and the QUIC packet-number nonce primitive use Java generated from functionally verified
Dafny implementations. The proofs cover their stated functional specifications; checked source,
class and JAR delivery connects the verified source to the packaged Java. Compiler/runtime,
reviewed Java facades and selected JDK primitives remain trusted, as detailed below.

**Version scope:** these claims describe current `main` source and explicitly
validated build artifacts. The historical
[`v0.6.0` release](https://github.com/mahmoudimus/MicroProxy/releases/tag/v0.6.0)
predates the generated-backend integration; its downloadable binaries are outside
this proof scope. The published
[`v0.7.0` release](https://github.com/mahmoudimus/MicroProxy/releases/tag/v0.7.0)
contains the generated-backend source integration. Its downloadable artifacts
passed [scoped actual-artifact validation](https://github.com/mahmoudimus/MicroProxy/tree/main/formal/releases/v0.7.0)
for the recorded library and bundle SHA-256 digests, with identity and
loaded-origin checks on JDK 21/25. The exact published 0.8.1 library and bundle
also pass the actual-artifact validator, including the complete Keccak source
epoch described below. These are recorded artifact qualifications; a source
commit alone does not certify binary
files. [Current source builds](getting-started/install.md#building-from-source)
and later releases still need validation for their exact supplied artifacts.

MicroProxy has a custom TLS/QUIC implementation. Its assurance includes development review,
published standards vectors, interoperability/rejection tests, exploratory timing observations,
and the scoped models below. No end-to-end security proof, independent expert cryptographic
audit, certification, or constant-time HotSpot guarantee is claimed. Agent reviews are
development reviews, not an external expert audit. A green test or updated dependency does not
establish absence of vulnerabilities.

Interoperability and security assurance are separate. Our primitive boundary includes
owned ML-KEM and SHAKE algorithms as well as the selected JDK primitives.

## How verification reaches executable code

We use several tools for different obligations. They do not collectively establish
that the whole proxy is secure: each result names its inputs, property, domain and
remaining assumptions.

| Tool | What we use it for | Connection to Java |
|---|---|---|
| TLA+ with TLC | Explore TLS key/sequence/closure transitions and check invariants within the configured finite state space | Model checking plus finite observations of production behavior; it does not generate our Java or prove unbounded refinement. |
| Lean 4 | Kernel-checked mathematical theorems about counters, nonce/label encodings and resource bounds | Universal model theorems plus separately identified finite Java observations; it does not generate the production implementation. |
| Dafny | Specify exact results, verify executable algorithms, and generate Java from the verified source | Production HKDF, SHAKE and ML-KEM use generated Java with checked delivery. SHAKE/ML-KEM use native-array refinements; HKDF implements complete Extract/Expand/label equations. The packet kernel is integrated. Compiler/runtime, facades and any lowering are explicit trust boundaries. |
| SAW/Crucible | Prove a property of supported actual Java class-file methods | One bounded reduction method from the pre-adoption Java artifact; it does not prove the current generated backend. The `PacketKey.nonce` SAW attempt remains blocked; the adopted nonce uses a separate Dafny-generated functional route and claim. Unsupported operations and caller preconditions remain outside that experiment. |

For generated components the delivery sequence is:

1. Write a standards-based specification and an executable Dafny implementation
   with exact postconditions, input domains and loop invariants.
2. Verify the implementation and audit assumptions. Independent domain harnesses
   prevent narrowing a contract merely to make verification pass; deliberately
   broken implementations must fail actual proof obligations.
3. Generate Java from frozen verified source and record source, tool, generated
   source and class hashes. Full crypto delivery verifies every module first, then
   translates the same graph with `--no-verify` to preserve the separately checked
   solver policies. That flag does not replace the preceding proofs. Native crypto
   uses unmodified compiler output; the packet kernel's two bounded-shift lowerings
   remain separately documented compiler adaptations.
4. Test the generated artifact at its Java boundary using independent standards
   vectors, production comparisons, invalid inputs, ownership checks and applicable
   fingerprint fixtures. These tests cover integration; they do not prove the
   adapter or compiler correct.
5. Review packaging, runtime dependencies and performance before production
   adoption. Replay the proof and integration gates in CI when inputs change.

Functional correctness means the algorithm meets its stated equations. A separate
two-run trace proof can address modeled secret-dependent observations. Neither
proves cryptographic hardness, provider correctness or physical JVM/CPU timing.
Those distinctions also apply to the SHAKE/ML-KEM work. AWS attribution belongs
to the reused HKDF proof structure; our other Dafny models follow their respective
standards and have their own provenance.

The [verification artifact guide](https://github.com/mahmoudimus/MicroProxy/tree/main/formal)
contains replay commands. The component sections below state which claims have
actually been discharged and which implementation bridges remain trusted.

## Trusted primitives and our code

We assume the selected JDK/provider correctly implements AES-GCM, ChaCha20-Poly1305, HMAC,
SHA-1/2/3, classical key agreement and digital signatures. Suitable randomness and the usual
cryptographic hardness/pseudorandomness properties are assumptions, not proof conclusions.
Provider choice, runtime, native intrinsics, CPU and deployment configuration remain relevant.

| Component | Our responsibility | Evidence and remaining boundary |
|---|---|---|
| `TlsRecordLayer`, `crypto/PacketKey` | Key/IV/nonce construction, counters, AAD, buffers, errors and lifetime around JDK AEAD | Published record/packet vectors, rejection tests, counter/nonce model proofs. No full Java record refinement. |
| `Hkdf`, generated HKDF and Java/JCE adapters | Extract/Expand feedback/counters, block copying and TLS labels around JDK HMAC | The production facade delegates to the generated kernel. Full result equations, a general-domain harness, mutation controls, RFC/JCE vectors and source/class/JAR checks cover the selected route. The adapters, compiler/runtime and HMAC provider remain trusted; no HKDF security reduction or JVM timing proof. |
| `KeySchedule`, `Tls12Prf`, `Hpke`, `crypto/Keys` | Role/stage order, transcripts, labels, contexts and updates | TLS/HPKE/QUIC vectors and integration tests; no general protocol/key-schedule security proof. |
| `crypto/HeaderKey`, `packet/PacketNumber` | Mask/sample offsets, header bits, PN prefix/reconstruction | JDK AES/ChaCha plus packet vectors; generated scalar functional/trace proofs and fixed-address adapter checks below. No complete Java buffer/provider or whole-record timing refinement. |
| `KeyExchange`, `EcCurves`, `Signatures` | Encodings, hybrid order, public point/zero checks, signature contexts/parameters | JDK classical primitives plus vectors/interop/negative tests. Wire/policy glue remains ours. |
| `MlKem768` | Keygen, sampling, field arithmetic, NTT, codecs, compression and implicit rejection | Native Dafny refinement covers complete deterministic K-PKE/KEM, caller ranges, validation, key ownership, temporary cleanup on modeled returns and fallback selection. SHA3 is trusted through four declarations for two primitives. Production uses generated Java through reviewed facades and exact artifact delivery; JVM timing remains open. |
| `Shake` | Keccak-f and SHAKE absorb/pad/squeeze | Native Dafny permutation and byte-oriented sponge/API refinement covers both rates and arbitrary finite segmented I/O. Reviewed facade preconditions and hashlib vectors cover integration. Non-byte-aligned input is not an offered API; JVM timing and physical erasure remain unproved. |
| Tickets/tokens/reset tokens | Nonces, rotation, framing/AAD, lifetime/address/reuse policy and comparisons | JDK AEAD/HMAC/equality plus negative tests. Random nonce collision bounds and rotation/clock/concurrency proofs remain separate. |
| Authentication/resumption | Certificates, hostname, policy, signatures/Finished and cached evidence | Regression/interop/fail-closed tests. The traffic-key model does not verify all acceptance paths. |
| DNSSEC/X.509 construction | Wire/DER encodings, chain/denial acceptance, mappings, budgets/caches | JDK verification plus standards/synthetic tests and resource models. No complete DNSSEC/DER/certificate-policy proof. |

TLS exporter labels must be ASCII: non-ASCII strings previously underwent replacement encoding
and could alias distinct labels. The encoder now rejects them. Internal ASCII TLS/QUIC labels
retain their bytes. The label field's 16-bit output-length bound is separate from Expand's
tighter `255 * HashLen` bound. Distinct serialized inputs do not imply collision-free HKDF outputs.

## Lean theorem scope

`formal/lean/` imports the standard library and uses pinned Lean 4.35.0. The theorem list and
axiom audits are in `formal/assurance.json` and the runner report. Proof holes, custom axioms and
native-evaluation trust are rejected; standard logical axioms are explicitly allowed. See
[Lean's proof-validation reference](https://lean-lang.org/doc/reference/latest/ValidatingProofs/).

| Model | Universal mathematical result | Preconditions / exclusions |
|---|---|---|
| `RecordBounds.lean` | Arbitrary-length accepted allocations within one key epoch have unique sequences below the cap; exact capacity and exhaustion rejection | Nonnegative counters, valid initial bound; allocations include later crypto/I/O failure. No same-key reset. Actual key freshness and Java semantics are not inferred from epoch labels. |
| `CryptoEncoding.lean` nonce | Fixed 96-bit IV XOR zero-extended 64-bit sequence is injective | Fixed IV, distinct sequences. Does not prove AEAD security or that every caller allocates unique packet numbers. |
| `CryptoEncoding.lean` label | Legal encodings contain bytes, decode to all original fields, and distinguish input tuples | Length <65536, label <=249 bytes, context <=255 bytes, valid bytes. Java String-to-ASCII validation is a separate obligation. |
| `ResourceBounds.lean` budget | Accepted arbitrary-length nonnegative charges conserve allowance and never overspend; failure never adds credit | Nonnegative costs. Current Java callers charge positive constants or unsigned iteration counts; negative `int` inputs are outside this model. |
| `ResourceBounds.lean` cache | Purge never grows; insertion preserves capacity/unique keys and leaves future-dated entries | Initially bounded/unique state; newest-first representation; stable clock within one operation. No Java synchronization, wall-clock, allocation or real-time cleanup proof. |

Record completeness theorems establish that requests within capacity actually succeed, preventing
vacuous safety by rejecting everything. Another theorem shows why resetting the same actual key
to sequence zero would repeat an input.

## TLA+/TLC scope

`formal/tla/` models post-handshake TLS 1.3 allocation, final-old-key KeyUpdate records,
accepted/rejected key installation, directions, and closure/failure. Its `.cfg` files and runner
report state the finite caps/epoch/direction bounds, invariants and witness/negative cases.
TLC exhaustively explores those finite models: this is **bounded model checking**, not an
unbounded Java/TLS security proof. A fresh modeled epoch assumes fresh actual key material.
Generic crypto/I/O failure may consume a sequence without closing; key-policy rejection closes
the connection. The model preserves that distinction.

`formal/tla/VersionSelection.tla` is a bounded model of the QUIC version-negotiation
design (RFC 9368 and RFC 9369): an on-path attacker forges Version Negotiation packets,
Retry packets and long-header versions against TLS-authenticated Version Information.
It models the design written for issue #116 before F1 and F2 implemented client and server
compatible version negotiation, not the Java implementation (its actions are not mapped to
the F1/F2 Java). The safe configuration must pass. Configurations that drop the client's
Chosen Version check or its Available Versions validation must produce named counterexamples.
Mutation cases delete one client or server rule at a time from a copy of the model (the
Version Negotiation and Retry guards, the compatible-switch check, the server's Chosen Version
check) and must make the safe configuration fail with a named counterexample. The model notes
name the one client check that no property depends on because another check implies it.
The model also records an RFC 9368 limitation. A forced incompatible negotiation goes undetected
when the server could have parsed the Original Version. A client that offers only QUIC v1 and v2,
as MicroProxy's does, is not exposed to it. The
[model notes](https://github.com/mahmoudimus/MicroProxy/blob/main/formal/tla/README.md) give the
attacker, mapping and limits.

`formal/tla/PartialReset.tla` is a bounded model of reliable stream reset
(`RESET_STREAM_AT`, draft-ietf-quic-reliable-stream-reset-11) for issue #116: a sender that must
keep retransmitting the reliable prefix after a reset, a network that loses, reorders and
duplicates frames, and a receiver that reassembles the stream. Its safe configuration checks
that a reset is never reported as a clean end of stream, that the application sees the reset
only after the reliable prefix, that the prefix always stays recoverable, and that both sides
hold bounded state. Under stated weak fairness and finite loss it also checks the liveness
property that both sides finish and release that state. A sender that frees the prefix when it
resets must produce a safety and a liveness counterexample, and mutation cases drop one sender
or receiver rule at a time. The model notes map each rule to the Java read before F6
implemented it.

`formal/tla/PartialResetDelivery.tla` is a second bounded model, of a QUIC stream reset with
RESET_STREAM_AT over a lossy, reordering and duplicating network: the receiver reports the reset
only after the reliable prefix, and the sender releases the stream only once the receiver holds
that prefix. Three deliberately unsafe modes and a witness configuration are expected to fail. It
covers streams of 2 and 3 bytes and makes no liveness claim.

## Connection to the implementation

The formal runner invokes production classes through test fixtures, recording budget/cache
transitions, actual TLS guard behavior, TLS/QUIC nonces and HKDF-label bytes. Concrete Lean
propositions check these observations against model results with the kernel. Fixed clocks and
synthetic inputs make the checks reproducible; TLS integration tests cover surrounding updates.

These are finite implementation checks, **not** verified Java extraction, bytecode equivalence
or an unbounded refinement theorem. SHA256 source mapping detects drift and requires reviewed
renewal; matching hashes do not close that semantic gap. Deliberately weakened models must fail
proof obligations or the named TLC invariant, rather than merely failing to parse.

From the repository root, with JDK 21+, Maven, Python 3.11+ and zstd:

```bash
python3 -m unittest discover -s scripts/security -p 'test_formal_tools.py' -v
python3 scripts/security/install_formal_tools.py
python3 scripts/security/formal_check.py
python3 -m unittest discover -s scripts/security -p 'test_quic_models.py' -v
python3 scripts/security/check_quic_models.py
```

Tools are cached outside the checkout; evidence is in `target/formal-security/`. CI repeats the
checks. Normal Maven/interop tests still run separately. Formal tools are development dependencies.

### Which proofs a pull request runs

On `main`, and twice a week, CI runs every proof. A pull request into `main` skips ten long proof jobs when it changes
only files they do not read. `scripts/ci/proof_scope.py` lists them:

- the documentation and the examples
- the proxy
- the modules and tools that `quic` does not use

Any other file runs every proof. So does a `pom.xml`, or a name that starts with a dot, in any directory. The other jobs
always run. They include the checks that every change to a sealed source is declared.

## Timing and stronger implementation proofs

### Direct Java bytecode proof

The opt-in [SAW experiment](https://github.com/mahmoudimus/MicroProxy/tree/main/formal/saw) verifies the checksum-pinned Java 21
`MlKem768.reduceOnce(int)` class-file method from before Dafny adoption against mathematical remainder:
for every integer `0 <= a < 6658`, its result is `a mod 3329`. The proof has no
method overrides or admitted dependencies. It establishes one scalar method's
functional result under its precondition; it does not cover callers, other
ML-KEM operations or timing. It does not recompile a copied
method or substitute an older class-file version.

The runner pins the historical reference source and class hashes, snapshots existing classes,
and records SAW summaries. A wrong-modulus specification must produce a proof
counterexample, and a deliberately contradictory precondition must be detected
as vacuous. An actual `PacketKey.nonce(long)` proof attempt is recorded as blocked
by SAW's unsupported primitive-array `clone` translation, never as verified.
The original SAW input map is preserved verbatim and its pre-adoption
`PacketKey.java` entry is frozen under `formal/saw/historical`; a current-tree
replay is expected to fail that historical input check. The candidate production
nonce is a **separate** generated-Dafny functional route: `PacketKey.nonce`
delegates to `VerifiedNonce.__default.Nonce`, with its own proof/control/
generation/JDK21-25 receipt and a narrow `packet-nonce-functional-production`
claim. That claim is not a SAW bytecode result and makes no cryptographic-
hardness, timing or full-JAR claim.
SAW/Crucible semantics and translation, Cryptol, the solver, selected JDK classes
and the Java build remain trusted. This experiment is separate from the Lean/TLC
CI job and currently requires the documented local tool setup.

### Verified Dafny implementation and Java generation

The [Dafny HKDF component](https://github.com/mahmoudimus/MicroProxy/blob/main/formal/dafny/README.md) implements Extract, Expand,
TLS label serialization and their composition. The four sequence operations
return explicit validation results and have full output equations, with no caller
preconditions. The generated array-input entries compose those operations with
`CopyInput`, whose contract returns the entry-state sequence and preserves its
array. Saved snapshots survive subsequent writes, including aliased inputs.
Separate domain harnesses check that the operations remain callable over their
complete supported domain. Mutated feedback, counter,
truncation and prefix, a narrowed domain, an extra axiom and skipped verification
must be rejected. The sole permitted Dafny assumption is deterministic abstract
HMAC with its fixed output-length contract.

Generated `CopyInput` now takes input octet snapshots; output conversion and the
JCE boundary retain primitive-array bulk copies. An earlier integration
loop used `DafnySequence.select` on each secret byte; the pinned runtime boxed that
byte through Java's byte cache. The replacement uses the reviewed primitive-array
copy route. Actual-class checks and old-loop mutants guard the remaining Java
converters. The removed handwritten `HkdfBridge.sequence` helper's supplementary
bytecode receipt does not cover the new generated input route.
The pinned runtime's copying behavior remains an inspected and tested assumption;
this change does not prove HotSpot constant time.

The runner generates Java with verification enabled and compiles/tests that exact
output with the actual Java/JCE adapters. The small adapters, Dafny/Boogie/Z3,
Dafny's compiler/runtime, `javac`, JVM and provider remain trusted. Finite tests
check RFC 5869/9001 values, all three HMAC digests, high-bit octets, Unicode labels,
validation bounds, array ownership and concurrent calls. They do not prove the
adapter or compiler correct. Source/generated/class hashes identify the replay.

Production `Hkdf` delegates Extract, Expand and label serialization to this generated
kernel. A frozen copy of the earlier handwritten implementation supplies the test
oracle, so the differential comparison is independent of the new implementation.
The facade retains short nonempty PRKs, empty label suffixes, null IKM/info handling
and the public API. Java value/error conversion and the one-line composition in
`expandLabel` are reviewed and tested adapters, not universal Java refinement proofs.
Each HMAC block uses a fresh JCE `Mac`; the feedback loop shares no provider state.
No cryptographic security reduction or JVM/provider timing guarantee follows.

The [HKDF adoption record](https://github.com/mahmoudimus/MicroProxy/tree/main/formal/crypto/adoption/hkdf)
retains the fresh canonical replay, all 467 Maven library classes and minimized
bundle checks. The bundle's 82 scoped crypto classes, packaged runtime and notices
match the expected artifacts; full hybrid-handshake smoke tests check loaded-class
origins on JDK 21 and 25. These are artifact and finite integration checks.
The HKDF-only experiment adds 30.45% allocation on JDK 21 and 27.85% on JDK 25
per complete handshake relative to the previous HKDF with the same generated
SHAKE/ML-KEM backend.
Shared-host fork drift leaves CPU impact inconclusive; no capacity or timing-security
claim follows from those measurements.

The pinned AWS reference target replays with nine verified checks. Its full
71-file include graph failed with dependency obligations, resource/time limits and
a verifier backend exception. Those obligations remain open; our standalone
kernel is independently verified and imports none of that graph. The
[reference replay record](https://github.com/mahmoudimus/MicroProxy/tree/main/formal/reference/aws-hkdf)
keeps target success and full-graph failure separate.

### Reference implementations

Verified source that generates Java is another practical route.
[AWS's Dafny HKDF implementation](https://github.com/aws/aws-cryptographic-material-providers-library/blob/c787ad12612ac0f35975afe9209e5dbe6b546654/AwsCryptographyPrimitives/src/HKDF/HKDF.dfy)
specifies the Expand recurrence and truncation relative to an external HMAC
contract. Its Extract and top-level HKDF postconditions are weaker. Java generation,
the JCE HMAC implementation and runtime remain trust boundaries; these contracts
do not establish constant-time JIT execution. The primitives package also warns
against standalone consumption. This is evidence that verified Java generation
is feasible, not an adopted replacement for our code.

The reviewed external candidates did not supply a ready verified Java backend.
Porting a verified native implementation would require a checked link before its
proof could apply to Java. Our generated SHAKE/ML-KEM implementation and its Java
delivery boundary are described below. Production HKDF follows the same generated
implementation approach with its own explicit provider/Java boundary.

### Packet scalar and trace verification

The [packet component](https://github.com/mahmoudimus/MicroProxy/blob/7be2a23be1d8dfe557b847bd4705f6a18f110340/formal/packet/README.md) implements packet-number reconstruction,
fixed-prefix reading and header unmasking in Dafny, then generates Java and
integrates it into the receive path. Conditional reference equations specify exact
results; mask-based code preserves the existing signed-overflow/decision-priority
behavior for all 64-bit largest/truncated values and each legal length1..4.
Header serialization preserves bytes beyond the actual PN and retains published
v1/v2 AES/ChaCha packet outputs.

A generic Dafny straight-line register machine proves paired-run observation
equality for arbitrary secret values under an atomic word-operation observer.
A trusted checker disassembles actual production classes, rejects unlisted
control flow/memory/calls, expands the scalar call closure, extracts SSA programs
and generates a checked application of that theorem. A taint/range checker binds
the exact scalar class/signatures and verifies fixed-address adapters plus the
common validation path for legal lengths. The checkers and `javap` remain trusted;
they are not a formally verified JVM semantics or whole-Java refinement.

The dependency-free Java artifact uses a documented trusted compiler adaptation:
exactly two bounded-shift intrinsics are lowered to JVM shifts. Dafny proves their
count-mask equivalence under `count<64` and every call-site precondition. Raw and
packaged source hashes, actual classes, SSA programs and proof harnesses are
recorded. Unexpected dependencies, branches, assumptions, narrowed domains and
semantic/trace mutants must fail the corresponding gates; resource exhaustion is
never accepted as a counterexample.

Replay with JDK21+, Maven, Python3.11+ and Ubuntu24.04 `libicu74` when applicable:

```sh
python3 -m unittest discover -s formal/packet -p 'test_*.py' -v
python3 formal/packet/run.py
```

The observer excludes JIT/CPU/GC/provider timing, ByteBuffer internals, subsequent
AEAD/key-phase/metadata processing and the outbound protection path. Exclusive
buffer ownership and valid non-overlapping header layouts are assumptions at the
Java boundary. This improves two identified receive-side source patterns; it is
not a claim of whole-record constant time or absence of remote side channels.
The research reference is [EverQUIC's paper](https://www.andrew.cmu.edu/user/bparno/papers/quic-record.pdf);
its F*/C theorems do not automatically transfer to our Java implementation.

### SHAKE and ML-KEM implementations in Dafny

The [native crypto component](https://github.com/mahmoudimus/MicroProxy/tree/main/formal/crypto)
connects primitive-array implementations to separate standards equations. Its
functional refinements cover Keccak-f[1600], the byte-oriented SHAKE128/256 sponge
and segmented API, canonical polynomial ranges, both NTT inverse directions,
general negacyclic multiplication, codecs/compression, CBD2 and finite rejection
sampling. Deterministic ML-KEM-768 composition discharges caller ranges and proves
validation, deep key ownership, unchanged inputs, fresh outputs, temporary cleanup
on modeled returns and exact reencryption/implicit-rejection behavior. SHA3 uses four audited
declarations for two trusted primitives.

Caller harnesses cover the full documented domains. Broken arithmetic, padding,
indices, sampling, selection, cleanup and narrowed-domain variants must fail real
proof obligations. Parser errors, timeouts and resource exhaustion are
inconclusive. Independent hashlib/Go vectors and ownership/invalid-input tests on
JDK21 and JDK25 supplement these universal source theorems.

The sampler considers 840 bytes, or 280 complete triples, returning one failure
kind if it cannot fill 256 coefficients. This follows the permitted minimum in
[FIPS 203 Appendix B](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf).
The proof assumes neither eventual acceptance for every XOF stream nor universal
successful honest decapsulation; the standard permits a nonzero failure
probability. Source-level zeroing does not establish physical/JIT erasure.

Native execution uses bounded primitive integers and arrays. A narrow runtime
shift helper can branch on a signed payload even when the Dafny expression is
branchless. The selector therefore uses a wide shift with a public literal
distance; compiled controls reject a narrow helper, an equality-dependent branch
and payload boxing. Codec guards reject payload division/remainder and
payload-sized allocations. Secret values validated after widths1/4/10 have
proved bounds making those branch outcomes constant; width12 key validation
processes public encoded keys. These are reviewed source/bytecode checks with
explicit metadata boundaries, not a whole-program noninterference or JVM timing
proof.

Delivery freezes the include graph with the pinned Dafny parser, audits provider
assumptions, verifies every module and uses the compiler's built-in package
option without rewriting output. Reviewed facade templates are pinned too. Final
checks compare all actual Maven classes and JAR class entries byte for byte with
canonical compilation, including class attributes. The Maven DafnyRuntime is
pinned separately from the compiler bundle because their bytes differ. The quic
JAR bundles that Maven runtime, relocated to `io.github.mahmoudimus.quic.internal.dafny`,
so quic has no dependencies: the comparison above covers the classes before
relocation, and `formal/crypto/relocation.py` requires the shipped JAR to equal a
second run of the pinned relocation over those classes and the pinned runtime,
byte for byte. Compiler, runtime, maven-shade-plugin's relocation, providers and
the small handwritten facades remain trusted.

A scoped [toolchain review](https://github.com/mahmoudimus/MicroProxy/blob/main/formal/crypto/TOOLCHAIN-REVIEW.md)
checks three known upstream issues against our actual source and emitted axioms,
with focused cross-checks under Dafny 4.11. None has an affected construct in the
reviewed graph; this is not a general verifier-soundness proof or full 4.11 replay.

Production SHAKE/ML-KEM now use the generated Java after compatibility and
performance review, with the pinned Maven DafnyRuntime 4.9.1 bundled into the
quic JAR and relocated. The
[adoption record](https://github.com/mahmoudimus/MicroProxy/blob/main/formal/crypto/adoption/README.md)
binds the final stage, generated-source/class identity and agent evaluation to
the prior user authorization. Those earlier SHAKE/ML-KEM adoption measurements,
before generated HKDF, recorded about 21-22% more CPU and 29-30% more allocation
per complete in-memory hybrid handshake; observed local throughput was 13-27% lower.
These measurements are not network-capacity or side-channel evidence. The
[completion plan](project/2026-10-29-dafny-crypto-completion.md) and component README
record acceptance criteria and replay commands. ML-KEM formulas retain their Go
provenance; the Dafny specifications, proofs and native ownership refinements are
new work. AWS attribution belongs to the separate HKDF proof structure.

### Timing boundary

Functional correctness, cryptographic security and timing independence are separate. Lean can
formalize AES and prove implementation conformance under suitable semantics; that does not
prove AES immune to cryptanalysis. HKDF security reductions need HMAC/entropy/adversary assumptions.

A trace semantics can describe observable branches, addresses and costs, with a proof of their
independence from secrets. Connecting that to HotSpot machine code, native providers, CPUs,
allocation and GC requires another justified link. Branchless source and noisy timing checks do
not supply it. Our JDK primitive/runtime boundary is explicit; see the [timing review](security-timing-audit.md).

### Source-first continuation

The approved continuation proves ownership, freshness, aliasing and frame
contracts directly over executable Dafny, then generates Java from those same
verified bodies. Source-level secret-trace proofs must additionally establish
the connection between their observations and the actual executed operations.
An independently handwritten trace model, an unobserved operation, or an
unchecked ghost-trace annotation cannot supply that connection.

The [source-assurance design](project/2026-11-03-dafny-source-assurance.md) and
[implementation plan](project/2026-11-03-dafny-source-assurance-plan.md) record
this direction. The broader source-trace obligation is still open. This route
does not remove compiler/runtime assumptions or establish physical JVM timing.
The existing bytecode results below remain supplementary evidence for their
stated scopes; they are not the primary route for proving Dafny ownership.

### Complete Keccak source observations

The [Keccak source epoch](https://github.com/mahmoudimus/MicroProxy/tree/main/formal/source/epochs/keccak-004)
covers all eleven executable methods and four pure functions. Direct ghost
outputs and full-result call witnesses connect the source bodies to their
declared observations. Paired proofs permit independently varying private
state words and retain the original ranges, frames and allowed aliases.
Allocations, initialization, child calls, all 24 rounds and cleanup are included.

The replay requires 44 gates: nine complete proof roots with 1,877 overlapping
checks, nine clean assumption audits, paired proofs and intended-failure controls.
Separate resolved-AST method and pure-body observers must accept the same
program; their 61 method and 18 function controls reject omitted or forged
observations. These C# observers remain trusted reviewed tooling. Buffer roles
are logical identities. The seven-field arithmetic event summarizes its declared
operation families; it is not an ordered JVM instruction trace.

The parent gate requires current SHAKE functional, ownership/API, Select,
native composition, canonical delivery and Keccak evidence together. Only seven
unchanged polynomial theorem closures reuse their original proofs; the changed
whole ML-KEM composition is reverified. The complete canonical stage verifies
all 20 source roots. All 66 generated classes match separately compiled
released-source baselines within each qualified JDK21 and JDK25 profile,
including debug attributes.
The five raw Java changes are grouping-parenthesis pairs.

The selected actual-artifact invocation checks all 468 library classes, the
bundle's 84 crypto and 37 runtime classes, required notices, and nine handshake
and nine nonce cases on each of JDK 21 and 25. The
[current CI gate](https://github.com/mahmoudimus/MicroProxy/tree/main/formal/source/epochs/keccak-004/ci)
revalidates the retained Darwin-arm64 evidence and binds the current checkout's
complete source and fresh JDK21 class maps to that qualification. It does not
claim fresh Linux proof or artifact execution. Changed sources, classes or later
artifacts require explicit requalification.

This completes the Keccak component's logical observation scope. Full
SHAKE/sponge, NTT/ML-KEM and HKDF call-path composition, owned adapters and error
paths remain open. Compiler/runtime behavior, physical JVM timing and independent
external expert review remain separate assurance boundaries.

The [HKDF source-trace component](https://github.com/mahmoudimus/MicroProxy/tree/main/formal/source/hkdf)
uses the actual production Extract, Expand, LabelInfo and ExpandLabel bodies,
plus CopyInput and the three array-input entries, with ghost trace outputs.
Paired harnesses compare independently varying private byte contents when public
lengths, hash choice and TLS labels agree, including invalid-input and boundary
outcomes. Array aliasing is allowed. The current replay requires 257 kernel,
11 sequence-harness and 13 array-harness verification-condition rows, with
separate well-formedness and correctness checks.

A separately trusted C# adapter over Dafny's resolved AST checks that observations
cover the accepted executable operations and remain in order. It binds actual
declarations, formals, short-circuit evaluation paths and child outputs; bare
returns must have neither an authored RHS nor a resolved hidden update. Its
115 coverage fixtures include 112 named rejections and three valid positives.
Separate body controls require genuine correctness failures and passing
well-formedness; parser errors, missing checks, resource failures and timeouts
receive no credit. The checker is reviewed code, not a formally verified
execution semantics. Unknown statement/expression forms and unsupported effects
fail closed. `ValidHash` is an explicitly checked atomic public-only boundary;
the generated set implementation is outside these source observations.
The assign-such-that regression demonstrates why this matters: its complete
Dafny proofs and generated Java still pass after callee observations are erased,
so the coverage adapter must independently reject that binding. Site IDs are
opaque method-local labels, not JVM program counters. Java erasure/delivery checks and
JDK HMAC/compiler/runtime assumptions remain explicit; this does not establish
physical constant-time execution or whole-crypto trace independence.

The current HKDF component receipt also binds the original functional controls,
audit controls and both JDK runtime suites. The original 45-case suite has 2766
assertions; the array-input suite has 150 cases and 346 assertions. These are
separate suites, rather than additional proof obligations. The
`--hkdf-current-only` ledger command reports its component scope explicitly:
`full_ledger`, `globalV7` and `artifactqualification` are false.

Changing the generated input boundary changes bytes that the current keccak-006
epoch seals at their 0.10.0 release values. Until the next release epoch absorbs
them, the changed paths are a
[declared pre-release delta](https://github.com/mahmoudimus/MicroProxy/tree/main/formal/source/epochs/keccak-006-predelta),
covering: the HKDF array entry points; the ghost source-trace changes to `NativeShake`,
`NativeCodec`, `NativeSampling`, `NativeJdkHash` and `NativeMlKem` below (whose delivered
`verifiedcrypto` Java is byte-identical); the QUIC TLS default group order (`TlsConfig`,
putting secp256r1 last); server preferred-address path validation (#203, RFC 9000 section
9.6.2); and the issue #116 QUIC protocol changes under `quic/src/**` (client and server
compatible version negotiation and per-version tickets and tokens [F1/F2], blocking stream
send priorities and immediate requeue [F4], `RESET_STREAM_AT` codecs, negotiation and
reliable-prefix delivery [F5/F6], and the PR #252 MUST-gap and Handshake-PTO fixes covering Retry
version checks, Version Negotiation Retry/CID guards, automatic `RESET_STREAM` on `STOP_SENDING`,
`AEAD_LIMIT_REACHED` close handling and the capped unconfirmed 1-RTT PTO probe [pre-release delta
items (16)-(17)], plus the issue #257 optional FFM UDP ECN socket and QUIC ECN recovery changes
[item (18)] and the issue #258 RFC 9369 default `version_information` and 0-RTT `connectEarly`
coalescing changes [item (19)], and the bundled, relocated Dafny runtime in the quic JAR, whose
current-release identity tools and bundle harnesses now take the pre-shade and shipped JARs
[item (20)], and the local limit of the idle timeout [item (27)], with no change to the verified
cryptographic primitives).
The `keccak-current-epoch` job restores exactly those paths to their pinned 0.10.0
bytes in a detached worktree and runs the unchanged keccak-006 gate on it, so any
undeclared change still fails. The new bytes are established separately by the
`formal-security.yml` source-trace and current-checkout jobs (`dafny-hkdf-source-traces`,
`dafny-shake-source-traces`, `dafny-native-codec-source-traces`,
`dafny-sampling-source-traces`, `dafny-mlkem-source-traces`, `dafny-native-codec-sampling`,
`dafny-native-kem-current`, `dafny-shake-api`, `dafny-kem-composition`,
`dafny-native-crypto-delivery`)
and the `ci.yml` JDK 21 and 25 test suites. No released artifact contains them yet, so
there is no whole-artifact qualification of the change until that release epoch.
Published artifacts remain immutable.

The [polynomial source-trace component](https://github.com/mahmoudimus/MicroProxy/tree/main/formal/source/polynomial)
extends this approach to 13 native polynomial methods, their seven field-method
dependencies and 19 executable pure helpers. Paired harnesses call the actual
methods, including forward/inverse NTT and multiplication, with independently
varying permitted coefficient values. They retain the original frames and
within-call alias restrictions, and exercise permitted shared-buffer cases.
The body proofs include 1,001 polynomial and 86 field checks; the polynomial
paired harness has 26 checks and the field compatibility harness has 14.
The shared observation wrappers and canonical vocabulary are also verified.

Its separately trusted resolved-AST checker binds observations to actual
operations, resolved callees and trace outputs. The runner requires the exact
reviewed root identities, clears ambient test selectors and rejects scope
changes, omitted observations and reordered or replaced callee traces. Genuine
observed secret-branch and secret-index controls fail the paired proof. Memory
observations identify method-local buffer roles and indices, rather than physical
Java heap addresses. This scoped result does not discharge complete SHAKE,
ML-KEM, adapter or invalid-input composition. Generated class identity and the
existing functional and artifact checks remain separate delivery requirements.

The [Select source package](https://github.com/mahmoudimus/MicroProxy/tree/main/formal/source/select)
applies the same route to the actual `NativeMlKem.Select` body. Its Dafny
contracts return a fresh 32-byte result, preserve existing input arrays through
the method frame, and retain permitted input aliases. The paired harness calls
the real method with independently varying expected/candidate/fallback bytes,
including permitted aliases, and proves equal logical observations. Its six
checks cover the fixed 1088-byte comparison and 32-byte selection trace; its
original complete ML-KEM body replay has 2,773 overlapping checks. These counts are not
independent security theorems.

The resolved-AST coverage checker binds reads, writes, loop observations and
the single result allocation to the executable body. That C# checker remains
trusted code. Buffer roles and indices describe source observations, not
physical Java addresses. The package also checks erasure over 65 generated
algorithm sources/classes per supported JDK; the complete delivery's 66-class
inventory is a separate scope. These source, generation and delivery checks
retain their compiler/runtime/provider assumptions. Complete ML-KEM trace
composition, physical JVM timing and external expert review remain open.

Some component READMEs are frozen proof inputs. The polynomial README's 2,767
row and the released Baf ledger's 2,773 row describe their respective historical
snapshots. The new Keccak parent separately qualifies the affected current
consumers, including Select's focused eight-check proof and 118-check observed
root. Historical package-wide composition and erasure receipts are not relabeled
for the changed dependency graph.

The [direct source component](https://github.com/mahmoudimus/MicroProxy/tree/main/formal/source)
adds a SHAKE ownership harness that calls the actual constructor and methods.
It proves fresh outputs, a disjoint six-object factory footprint, preserved
frames and rate, unchanged external inputs, output survival through destruction,
and permitted external input/output aliasing. It verifies the included
implementation bodies and existing public-domain callers as well as the new
harness. These results use the existing contracts without changing executable
Dafny, generated Java or accepted caller domains. They do not discharge the
separate secret-trace, compiler-preservation or exclusive Java ownership claims.

The independent [SHAKE API state component](https://github.com/mahmoudimus/MicroProxy/tree/main/assurance/shake-api)
also proves public rate/position/phase and status coupling through the actual
constructor, Update, Start, Next, Read and Destroy calls. Secret contents vary
independently; the paired states are arbitrary valid instances with explicit
cross-run footprint separation. Shared external output buffers remain permitted.
The proofs cover invalid slices, phase-before-bounds precedence, empty reads,
segmented calls, rate boundaries and destruction/reuse. The actual
[qualification snapshot](https://github.com/mahmoudimus/MicroProxy/tree/main/assurance/shake-api/evidence/2026-11-04-macos)
records 1,558 included-body checks, 51 overlapping root-only checks, seven clean
source audits, five named assertion-failure controls and an included-body axiom
audit control. That historical snapshot remains unchanged. The Keccak parent
requalifies the affected ownership/API bodies against the changed source graph,
including the same arbitrary-state, status, alias and error domains.

This is an API state/status theorem, not a full SHAKE trace theorem. An internal
secret-dependent branch could leave these public fields unchanged. Checked
operation observations and transitive Keccak traces are still required, along
with the remaining adapter and failure-path composition. V7 remains partial;
this component enables no additional whole-SHAKE trace or release claim.

### NativeShake source traces

Every executable method of `NativeShake` (the constructor, `XorByte`, `Permute`,
`AbsorbOne`, `Update`, `Start`, `Next`, `Read`, `Destroy` and `Xof`) returns a ghost
trace of [source-trace events](https://github.com/mahmoudimus/MicroProxy/tree/main/formal/source/SourceTrace.dfy)
and proves it equal to a function of public values only: the rate, the sponge's
position and phase, offsets and lengths. Calls into NativeKeccak carry Keccak's own
proved traces under namespaced call targets. Branches record their public guards;
lane, input and output contents never appear. The traces are ghost-only, so the
delivered `verifiedcrypto` Java is unchanged.

The [two-run harness](https://github.com/mahmoudimus/MicroProxy/tree/main/formal/source/shake)
calls each method on two independent sponges that agree on their public fields and
proves the two traces equal, for arbitrary contents. A resolved-AST coverage checker
(a Dafny plugin) checks that each recorded event matches an executed operation,
branch, call, loop bound or allocation in the method body; it rejects all 34 of its
single-mutation controls. Three secrecy controls record a secret-dependent read or
branch while keeping the method body verified, and each breaks the harness.
`dafny-shake-source-traces` runs all of this on the current checkout together with
the changed callers (`NativeMlKem` composition included) and the generated-Java identity
check, and reports `qualification: false`.

This is a source-level theorem about NativeShake and its Keccak calls. It does not
cover NativeSampling, the remaining NativeMlKem methods, Java refinement,
released-artifact qualification or physical timing.

### NativeCodec source traces

Seven executable `NativeCodec` methods (`Compress`, `Decompress`, `Encode`, `IsCanonical`,
`Decode`, `CompressAndEncode`, `DecodeAndDecompress`) return a ghost trace proved equal to a
function of public values: the width, the input length and, where declared below, a released index.
`Wipe` and the 19 pure helpers keep their value-only signatures, because a ghost tuple result changes the
generated Java text and `NativeSampling` calls them as written; each has a public trace function that the
coverage checker derives from its own body and binds only to its declared public formals.

Two things are released rather than hidden. `IsCanonical` returns at the first coefficient outside
`[0, 3329)`, so its trace depends on that index. `Decode` and `DecodeAndDecompress` release their result
variant and, for width 12 only, that index; the encapsulation-key parse is their only caller that can
reach the early exit, and its input is public. The checker accepts these released calls only in their one
approved form and rejects any other mention of a coefficient or byte.

The [two-run harness](https://github.com/mahmoudimus/MicroProxy/tree/main/formal/source/codec) proves the
traces equal for arbitrary contents; the coverage checker rejects all 53 of its single-mutation controls;
seven secrecy controls each make the harness fail at its two-run assertion while the mutated method still
verifies. `dafny-native-codec-source-traces` runs this on the current checkout with the generated-Java
identity check and reports `qualification: false`. It does not cover the remaining NativeMlKem methods,
Java refinement, released-artifact qualification or physical timing.

### NativeSampling and NativeJdkHash source traces

`NativeSampling`'s three executable methods (`IsPrefix`, `Cbd2`, `Feed`) return a ghost trace proved
equal to a function of the lengths and of declared released values. `Cbd2`, the noise sampler that
runs on secret PRF output in key generation, encapsulation and the decapsulation re-encryption, has one
constant trace: no branch, address or iteration count depends on the bytes. `Feed`, the rejection
sampler, releases its acceptance pattern (for each 3-byte group, whether each 12-bit candidate is below
3329), which determines its loop count, write addresses and result; `IsPrefix` releases the index of the
first out-of-range coefficient and its sign. The only key-path caller of `Feed` samples the matrix from
`rho`, which the encapsulation key publishes; when key generation fails its rejection limit (estimated
`2^-258` under a uniform-SHAKE assumption) the pattern of an unpublished `rho` is released, and this is
declared rather than excluded. `Decaps` never calls `Feed`, so its hidden match bit is not affected.
The released functions and the functions they call are pinned to their exact resolved definitions, so a
release cannot be widened silently. The acceptance pattern is over-declared: bits for groups after the
256th accepted coefficient are declared released but never appear in the trace.

`NativeJdkHash`'s two JDK SHA-3 bindings gain a ghost trace axiom: one provider call with its digest
length and the input length. It is an `{:extern} {:axiom}` statement at the trust boundary, so the
checker pins the binding's whole contract (no clause can assume a fact about the input); the JDK
provider's own timing is outside the claim.

The [two-run harness](https://github.com/mahmoudimus/MicroProxy/tree/main/formal/source/sampling)
proves the traces equal for arbitrary contents with equal released values; a resolved-AST coverage
checker, extended with while loops, multiple allocations and cross-module callees, which admits shifts only
on `bv64` with a literal distance and `/`/`%` only on public operands, rejects all 79 of its
single-mutation controls; five secrecy controls and five release-necessity controls each make the
harness fail at its two-run assertion. `dafny-sampling-source-traces` runs this on the current checkout
with the generated-Java identity check and reports `qualification: false`. It does not cover the
remaining NativeMlKem methods, Java refinement, released-artifact qualification or physical timing.

### NativeMlKem source traces

Every executable `NativeMlKem` method has a ghost trace proved equal to a function of public values. That
covers `KeyGen`, `Encaps`, `Decaps`, `DecapsFromSeed`, `Parse`, `SerializeSecret`, their 37 helpers and
`Destroy` of both key classes. The trace of each call into Shake, Sampling, Codec or Polynomial is the
callee's own proved trace; a call into JdkHash appends that binding's provider trace axiom. The domain is unchanged: the methods keep their original preconditions over arbitrary valid
keys.

`Decaps` computes both the real key and the implicit-rejection key unconditionally. `Select` then chooses
between them with a mask derived from all 1088 ciphertext comparisons, without branching on the secret
match bit. The [two-run harness](https://github.com/mahmoudimus/MicroProxy/tree/main/formal/source/mlkem)
proves `Decaps` traces equal for independent decapsulation keys and ciphertexts of equal length. This
includes one run that accepts and one that rejects. Two secrecy controls add an executable branch on the match bit, one to
`Select` and one to `Decaps`. Each mutated method still verifies, and each control makes the harness
fail at its two-run assertion. This is equality of source traces only; it is not a constant-time claim
about the JVM.

The released values are:

- the rejection-sampling schedule of the matrix seed rho: per matrix entry, the number of kept
  coefficients and `Feed`'s released acceptance pattern. In `Parse`/`Encaps` rho comes from the
  encapsulation key, which is public. In `KeyGen` (and `DecapsFromSeed`, which runs it) rho =
  G(d‖3)[..32]; a successful `KeyGen` publishes it in the encapsulation key. On the rejection-limit path
  (some entry f keeps fewer than 256 coefficients) `KeyGen` publishes no key, yet its trace releases the
  kept counts and `Feed` patterns of entries 0..f of that unpublished rho. This is declared, not
  excluded (NativeSampling estimates the event at `2^-258` under a uniform-SHAKE assumption);
- the first non-canonical coefficient of each encapsulation-key part, where public-key parsing stops.

Noise sampling from the secret sigma (through `Cbd2`'s constant trace), the message, the decapsulation key
and the ciphertext contents release nothing beyond lengths.

The coverage checker covers all 47 roots and rejects all 51 of its single-mutation controls. It admits
only bv64 shifts by a literal distance and division or modulus of public scalars (the narrower runtime
shift helpers and Euclidean division branch on payload signs), and it pins the exact bodies of the
release functions.
`dafny-mlkem-source-traces` runs the following on the current checkout and reports
`qualification: false`:

- the composition;
- the harness;
- the generated-Java identity check;
- seven secrecy controls;
- the checker controls.

It does not cover Java refinement, released-artifact qualification or physical timing.

### V7 composition status and dispositions (#117, 2026-12-11)

This section states, path by path, what the source-trace composition proves and what it leaves open.
"Proved" means a Dafny two-run theorem over executable Dafny (`assert t1 == t2` for independent
secrets with equal public and released values), an observation-coverage checker with mutation controls,
secrecy controls that fail at that assertion, a byte-identical generated-Java check, and a label in the
joint callee map. Every component report keeps `qualification: false`. None of this is a Java
refinement or a physical timing result.

**Joint callee map.** [`formal/source/callee-map`](https://github.com/mahmoudimus/MicroProxy/tree/main/formal/source/callee-map)
now registers all nine namespaces: Keccak, Shake, Sampling, Codec, MlKem (all 47 roots), Field,
Polynomial, JdkHash and HKDF. The frozen map has 142 ids, 666 Call occurrences and 30
cross-component edges, and each label resolves to exactly one root. It was re-pinned. All 32 controls
pass: the unchanged copy is accepted and all 31 mutants are rejected, nine of them for the id classes
added with NativeSampling, NativeJdkHash and NativeMlKem. The map is a label-identity check over a
reviewed extractor. It is not a noninterference proof, and not every label is tied to a Dafny-proved trace
equation. Of the 142 ids, 112 have an `ensures` trace equation, 20 are bound only by the `<Name>Trace`
sibling convention, 9 inline their observations in the caller trace and 1 is a leaf with no trace
function. The 20 convention-bound ids are Shake `XorWord` (1111), 17 NativeCodec ids (`Wipe` and 16
untraced helpers: 1301-1305, 1308-1311, 1313, 1315-1320, 1323) and the NativeMlKem key constructors
(1444, 1446).
For these, the component's resolved-AST coverage checker, not Dafny, derives the trace function from the
root's body (Dafny cannot state a constructor's trace equation). Two of the 112 `ensures` bindings, JdkHash
`Hash` (1701) and `Expand` (1702), are extern `{:axiom}` contracts, not proved equations. The leaf is HKDF
`ValidHash` (1802). `residual-inventory.json` recomputes these counts from the map
(`callee_map_trace_bindings`).

| Composition path | Status | Basis | Not covered |
| --- | --- | --- | --- |
| SHAKE sponge to Keccak | proved at source level | Each NativeShake method appends NativeKeccak's own proved trace at five directly bound labels (`SetLane` 1010, `Wipe` 1012, `PermuteScratch` 1017, `NewOffsets` 1019, `NewSources` 1021). The Keccak epoch covers all eleven methods and four pure helpers. Ownership: `ShakeOwnership` and the Keccak epoch's frames. | The handwritten `tls.Shake` facade, which copies lanes, calls `Sponge` and `NativeKeccak.Permute`, and throws on public lengths. Also the bytecode `Sponge` labels, which stay open on dispatch. |
| Polynomial/NTT, codec and sampling to KEM | proved at source level | `NativeMlKem` appends the proved Shake, Sampling, Codec and Polynomial traces at 11 directly bound labels and the JdkHash provider axiom at two. | `tls.MlKem768` (handwritten facade with its nested `DecapsulationKey` and `Encapsulation` classes, six methods with exception paths). Three of them carry the secret-key entry paths: `DecapsulationKey.decapsulate` takes the secret key and calls `NativeMlKem.Decaps`, `fromSeed` calls `KeyGen`, and `generate` calls `fromSeed`. The JDK SHA-3 provider behind `NativeJdkHash`. |
| ML-KEM comparison and selection | proved at source level | `Decaps` and `Select` traces are independent of the match bit. The harness pairs one accepting run with one rejecting run, and the match-bit branch controls fail only at `assert t1 == t2`. | JVM timing of the generated bytes. |
| HKDF kernel | proved at source level | The eight `VerifiedHkdf` roots have same-body observations and array-input composition. HMAC is the one deterministic external `Mac` contract. The callee map binds the HKDF labels in the 1800 namespace. | Nothing further inside the kernel. |
| HKDF adapters | **not proved; open** | No Dafny body exists. `HkdfBridge.extract/expand/labelInfo/failure/hash/bytes` (six bytecode open roots), `JdkHmac.compute` (owned bridge to JCE HMAC, two handlers) and the `quic.Hkdf` facade are handwritten Java. | Closing needs one of two things. Either the bridge logic moves into generated Dafny (new production Java and delivery pins), or bytecode certificates admit handlers only on public conditions; the extractor currently rejects every method with an exception table. Neither was in reach by 2026-12-12 with full requalification. |
| Java protocol comparisons | **not proved; disposition** | TLS Finished, PSK binders, ECH acceptance confirmations, the Retry integrity tag, stateless reset tokens and ticket key names are compared by JDK `MessageDigest.isEqual`. That its comparison examines every byte and takes time that depends only on the first argument's length (its documented `@implNote`) is a provider assumption, recorded under the ledger assumption `jdk-primitives`, which V7 lists. Its physical timing stays outside the proofs (`jvm-timing-jit-cpu-gc`). Our call sites branch only on the result (accept or reject), which selects a protocol-visible action. | Our calling Java has no source-trace or bytecode theorem. |

**Owned helper, adapter and exception obligations.** Each remaining label keeps its written plan in
[`residual-plan.json`](https://github.com/mahmoudimus/MicroProxy/tree/main/formal/source/callee-map/residual-plan.json).
None is reclassified as a provider assumption. Our generated or handwritten code stays an open
obligation, and only the JDK primitive itself (HMAC, SHA-3, `MessageDigest.isEqual`) is a provider
assumption (ledger assumption `jdk-primitives`).

* The handwritten HKDF bridge and the JCE HMAC bridge account for eight labels: six open roots, the
  `NativeHkdf` aggregate and `JdkHmac.compute`. They stay open as owned code, with the plan described
  in the table above.
* The generated result datatypes account for twelve labels: `FeedResult` x5, `BytesResult` x3 and
  `FailureKind` x4. At the source level the variant is chosen by branches that the callers' traces
  record. HKDF records creation as `EvCreate`, and `Feed`'s branches are released through its
  acceptance pattern. The Java constructor bodies are compiler output under the explicit Dafny
  compiler/runtime assumption. Each label stays open until a bytecode leaf certificate exists.
* `NativeTypes.I._typeDescriptor` is compiler-generated runtime plumbing with no Dafny body. It stays
  open under the same compiler/runtime assumption until it has a bytecode leaf certificate.
* The eight owned adapter sources compile to 10 classes with 63 methods. Of these, 55 have no trace
  obligation and 20 have exception paths. The two extra classes are `tls.MlKem768`'s nested
  `DecapsulationKey` and `Encapsulation`. The facades (`quic.Hkdf`, `tls.MlKem768` with its nested
  classes, `tls.Shake`, `PacketKey`) and the SHA-3 shims (`kem_hash`, `native_kem_hash`) are owned code
  without a trace theorem. The shims' `MessageDigest` lookup and catch are ours; only the digest they call
  is the provider's.

**KeyGen sampling output and failure declassification: resolved.** `KeyGen` and `DecapsFromSeed` are
proved equal to `KeyGenTrace(seed.Length, KeyGenRelease(seed), KeyGenPatterns(seed))`. These two
release functions give each matrix entry's kept count and `Feed` acceptance pattern for
rho = G(d||3)[..32]. The resolution is an explicit release of the internal schedule: the proof does not
assume that a public rho and a uniform failure status make schedules equal. On success, rho is
published in the encapsulation key. On the rejection-limit path no key is published, and the
schedules of entries 0..f of that unpublished rho are released. This is declared, not excluded.
NativeSampling estimates the event at 2^-258 under a uniform-SHAKE assumption; no practical attack and
no actual SHAKE-derived failure witness is claimed. The hidden `Decaps` match bit is preserved:
`Decaps` never calls `Feed`, and its trace depends only on the ciphertext length. The domain is
preserved: all 47 executable NativeMlKem methods and constructors and all three NativeSampling
methods have the same `requires` clauses as on main.

**Bytecode residual inventory.** The `formal/timing` sets are unchanged: 13 open roots, 19 caller
assumptions and 31 unchecked labels. `residual_inventory.py --check`, run against the re-pinned
callee map, cross-references them with the source traces. A label counts as source-traced only if every
Dafny root it names has a trace function or an inline binding. HKDF `ValidHash` is a leaf with no trace
function, so it is counted separately:

| Set | Total | Source-traced | Of these, convention-bound only | Leaf, no trace function | No source trace |
| --- | ---: | ---: | ---: | ---: | ---: |
| Open roots | 13 | 7 | 0 | 0 | 6 |
| Assumed owned callees | 19 | 4 | 3 | 1 | 14 |
| Unchecked labels | 31 | 15 | 3 | 1 | 15 |

The three convention-bound labels are NativeCodec `Extract`, `PublicMod` and `Wipe`. On the merge base,
with the same rule, the figures were 6, 3 and 7 source-traced (one leaf each in the last two sets, plus one
partial unchecked label).

A source trace does not discharge a bytecode label, so the bytecode residual stays 13/19/31 until
bytecode certificates or a recorded retirement replace it.

### Existing bytecode trace evidence

The bytecode replay's source pins retain their released Baf scope. Its CI job
runs against that complete authenticated project; the current epoch gate
separately checks that all 468 compiled classes still match the qualified map.
The certificates retain their original preconditions and outstanding assumptions.

The [secret-trace component](https://github.com/mahmoudimus/MicroProxy/tree/main/formal/timing)
adds a Dafny paired-execution model and a checked extraction route for selected
compiled methods. Its observer and public/secret classifications are explicit.
The current five caller certificates cover ML-KEM comparison/selection,
public-seed rejection sampling and generated HKDF Extract, Expand and label
serialization. Their 19 opaque owned helper/adapter contracts are explicit
assumptions; checked class identity does not prove those callees' traces.
Only methods accepted by the extractor and covered by successful certificates
are in scope; unsupported operations, unresolved callees and assumptions stay
visible. The bytecode mapper and provider/runtime contracts remain trusted.
This work does not yet close the compositional trace obligation for all crypto
and authentication paths.

Review found a copy-operand mismatch between the bytecode extractor and its trace
model. It could make modeled loops degenerate despite successful proof checking.
The affected receipts have been replaced after correcting extraction and adding
execution controls for loop stores and secret-value flow. All five caller
certificate hashes changed. Four helper certificates and a separate composed
sampler certificate supplement them; they do not close all owned-call assumptions.
The finite execution controls require private-input liveness and stores to the
intended secret parameter role. They supplement the model theorem and do not
prove Java/JVM value refinement. The functional
HKDF/SHAKE/ML-KEM proofs are separate. This is also why the extractor remains an
explicit trust assumption: proving the emitted model does not itself prove that
the model faithfully represents Java execution.

The extractor also rejects every method with a declared exception table. A repair
prevents javap's column header from hiding catch/finally ranges and keeps methods
with `throws` declarations separate. Unbound Code arrays and non-increasing
bytecode offsets are rejected. Fifteen additional regression tests independently
read real javap tables/member boundaries and exercise malformed-input rejection.
The current selected bodies contain no handlers and retain their certificates'
mathematical content. `JdkHmac.compute` remains an opaque owned assumption and
can throw when called by the generated Extract/Expand bodies; its exceptions
are not modeled. The other three handler-bearing wrapper methods in the class
inventory are outside the certified call graph. Implicit exceptions and JVM
timing remain outside this observer.

The component also checks two static HKDF helper bodies and seven private field
arithmetic bodies, supported by two public constant helpers. Owned field calls
are expanded into their certificates; their remaining shift runtime contract is
explicit. These additions leave 13 open roots, the original 19 caller assumptions
and 31 aggregate unchecked labels. The clone/sequence model does not prove copied
contents or alias ownership, and modeled arithmetic does not refine JVM values.
The full adapter, polynomial/NTT and KEM trace composition remains open.

The replay also checks seven Keccak helper bodies, including the complete
`PermuteScratch` loop, with private calls and the actual pinned runtime shift
bodies inlined. A conservative Dafny extension retains the same observer and
proves default-semantics equivalence. Its additional `PublicOnly` property
checks known targets, exact argument counts, public scalar arguments and no heap arguments for every
remaining provider call. The concrete certificate proves that property; it is
not a new assumption about our helpers. Completed finite controls exercise all
24 rounds and check public heaps as well as registers and traces. They are not
JVM timing evidence. The compiler/runtime, reviewed extraction and oracle
mapping remain trusted. Within this supplementary bytecode route, full Sponge,
`Permute` wrapper, KEM and adapter trace composition is still open; the direct
source Keccak result above has its own scope. The original 19 caller assumptions, 13 open roots
and 31 aggregate labels remain explicit. Receiver/ownership prototypes have
not been promoted into this evidence.

### Obligation and release-claim gates

The [original ledger](https://github.com/mahmoudimus/MicroProxy/blob/main/formal/obligations.md)
tracks V0-V8, dependencies, source/tool pins, proof/control receipts and remaining
blockers. Its source-sensitive results now run against the complete authenticated
released Baf project and are explicitly historical. Its default CLI fails closed
against changed inputs; renewing old pins is not the current qualification route.

The [Keccak parent](https://github.com/mahmoudimus/MicroProxy/tree/main/formal/source/epochs/keccak-004/parent)
adds mandatory current replacements for every affected claim. It keeps the
historical project, current source views and full current delivery project
distinct, then requires the unchanged actual-artifact API. The required CI gate
checks those current prerequisites, the selected completed qualification, and
actual checkout identity. Both gates are tested Python tooling, not proofs of
the validators or of all project code.

Functional production claims, a current artifact identity check, complete upstream
reference replay, source-trace independence, physical timing and external expert
review are separate claims. A scoped functional claim can pass while the aggregate
`--require-all` gate fails. The latter must continue to fail while required work
remains open; agent review cannot satisfy external expert review.

The actual-artifact API accepts explicit classes, library JAR, minimized bundle, canonical
stage, runtime and JDK 21/25 inputs. It freshly runs the complete delivery and
bundle checks and supports `current-release-jar-identity` only for that invocation
and those unchanged artifacts. The current parent uses this route; CI clearly
distinguishes its retained execution from fresh source/class identity checks.
The committed historical ledger keeps the
claim deferred, so a historical build receipt cannot authenticate a later build
or deployment. See the ledger guide for the command, output protections and trust
boundaries. This artifact check adds no timing or cryptographic-security theorem.

Established projects name the layer they verify. [HACL*/EverCrypt](https://github.com/hacl-star/hacl-star)
verifies functional behavior and secret independence in F*/Low*, with Vale for selected assembly.
[s2n's HMAC verification](https://aws.amazon.com/blogs/security/automated-reasoning-and-amazon-s2n/)
is a component-level example. [SAW's JVM interface](https://galoisinc.github.io/saw-script/master/saw-user-manual/verifying-code.html)
supplies the bytecode interface used by the scoped experiment above.

Remaining work includes the unclosed AWS dependency replay, broader compositional
secret-trace coverage and independent expert review. The
[external review brief](project/2026-11-04-crypto-external-review-brief.md) lists
the implementation, specifications, trusted tooling and evidence to examine.
Preparing that brief does not satisfy the independent-review obligation.

Physical JVM/JIT/CPU/GC/provider timing stays outstanding as an assurance boundary.
Universal constant-time execution is not a promised Dafny deliverable. Measurements
and machine-code inspection can provide bounded evidence for a stated deployment;
they cannot discharge a universal claim across runtimes and machines. Functional
proofs and logical source traces do not close this item. The scoped results do not
establish that all custom TLS/QUIC glue is formally verified or that the whole
proxy is secure.

The [implementation roadmap](project/2026-10-28-quic-crypto-assurance-design.md)
uses Dafny across HKDF, SHAKE and ML-KEM, with TLA+/TLC and Lean covering their
separately stated protocol/model obligations. A theorem's scope and trust boundary
matter more than the language in which it was written.
