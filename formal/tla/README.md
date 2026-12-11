# Bounded TLS 1.3 traffic-key checks

`TrafficKeys.tla` models the post-handshake directional record counters, fragmented
application writes, local and peer-requested KeyUpdate, actual candidate-key
acceptance/rejection, I/O failures, and directional close. It starts after the
initial read/write traffic keys have been accepted. It is an independent model,
not an extraction or a refinement proof of the Java implementation.

## Mapping to Java

| Model | Java owning transition |
| --- | --- |
| `Consume` | `TlsRecordLayer.Tls13.cipher` (line 95): IV/sequence nonce construction, then `sequence++` before cipher initialization and output. Attempts count even if encryption/decryption or output subsequently fails. |
| `ApplicationFragment`, `BeginAutomaticUpdate` | `TlsRecordLayer.write(..., KeyUpdater)` (line 299): test the current counter before **each** fragment; reserve the old key's final slot for KeyUpdate. |
| `SendKeyUpdate`, `FlushKeyUpdate`, write-key decision | `TlsClientConnection.updateWriteKeys` (line 1163): old-key KeyUpdate, flush, derive next secret, validate and install protection. |
| `AcceptWriteKey`, `RejectWriteKey`, read-key decision | `TlsRecordLayer.writeKeys/readKeys` (lines 240/247): construct the actual candidate protection, call `policy.trafficKey` on its key, assign only on acceptance. A rejected label is never activated. |
| `ReceiveKeyUpdate`, `RespondToPeer` | `TlsClientConnection.onKeyUpdate` (line 1146): consume the peer record using old read protection, validate/install next read protection, optionally acquire `writeLock` and answer using the current write protection. |
| `ExhaustedKeyUpdate`, `ReadLimitFailure` | `writeRecord` (line 323) and `read` (line 367): reject an exhausted protection before another nonce attempt. |
| `Fail`, `HandleReadFailure`, `CloseWrite` | `TlsClientConnection.fail` (line 1246), `closeWrite` (line 1206): lock the writer, attempt an old-key alert if a nonce slot remains, and close the applicable directions. |
| Generic failed write/flush, `ReadIOException` | `write` (line 1192) and `read` catch only the relevant `QuicException` paths. Ordinary `IOException` does **not** imply closure or counter reset. |

Line numbers describe the source used when this artifact was added; method names
are the stable mapping. Read records can interleave with a writer holding the
lock. A read-policy failure or requested response waits for that entire write to
finish. Alert construction/output is abstracted atomically with closing; its
nonce attempt is retained even when output fails. Valid decoded KeyUpdates and
single-record KeyUpdate messages are modeled; parsing and message validation are
outside this lifecycle model.

## Checked properties

The safe configurations check `TypeOK`, `NoNonceReuse`, `NonceEventsBelowCap`,
`SequenceBounded`, `NoRejectedKeyActive`, `NoRejectedKeyInstalled`,
`NoDataOnRejectedKey`, `FinalOldKeySlotReserved`, and `ClosedAbsorbing`.

`uses[(direction, epoch, sequence)]` is an incrementing observer, not a guard
against reuse. It records all modeled AEAD attempts, including failed attempts,
so the below-cap property also covers every successfully emitted record.
`installed`, `rejected`, and `dataKeys` retain history. `previousClosed` observes
the preceding state to detect any reopening. The invariants are not conjoined
to `Init` or `Next`; only the production counter/lock/policy control flow
restricts transitions.

| Configuration | Cap | Epoch labels per direction | Fragments per call | Expected result |
| --- | ---: | --- | --- | --- |
| `TrafficKeys-cap2.cfg` | 2 | 0..1 | 1..2 | Complete search, exit 0 |
| `TrafficKeys-cap3.cfg` | 3 | 0..2 | 1..2 | Complete search, exit 0 |
| `TrafficKeys-unsafe-reuse.cfg` | 2 | 0..1 | 1..2 | `NoNonceReuse` violation, exit 12 |
| `TrafficKeys-witness.cfg` | 2 | 0..2 | 1..2 | `NoCoverageWitness` violation, exit 12 |

These are finite, exhaustive searches of the specified model. At a transition
that would install label `MaxEpoch+1`, the explicit `bounded` marker stops that
direction's modeled traffic. This is a finite-prefix boundary, **not** a claim
that Java closes there. No TLC `CONSTRAINT`, action constraint, depth limit, or
disabled-deadlock option truncates the graph. Fully closed/bounded terminal states
have an explicit stuttering transition. No fairness or liveness claim is made.

The witness is a separate expected-failure reachability check. Its counterexample
must contain successful read and write rotations, two successfully emitted
application fragments in one call, a generic I/O failure, an actual candidate
rejection, and both directions closed. This prevents a passing safety check from
being presented as evidence that these branches were reachable when they were
not. It is not a safety-model failure.

The unsafe mutation changes only accepted write-key installation to reset the
sequence while retaining the old key label. TLC must report a real duplicate
nonce attempt, not a parser/type error. A shortest counterexample accepts a peer
update, sends the response under write epoch 0/sequence 0, resets that same key's
counter, then tries close_notify with epoch 0/sequence 0 again.

## Running TLC

Use the pinned official TLA+ tools release 1.7.4 (`tlc2.TLC` identifies its bundled
checker as TLC2 2.19). From this directory, with `TLA2TOOLS_JAR` and `JAVA` pointing
to the pinned jar and a Java 21 executable:

```sh
"$JAVA" -XX:+UseParallelGC -Xmx2g -cp "$TLA2TOOLS_JAR" tlc2.TLC \
  -workers 1 -seed 1 -fp 0 -metadir /tmp/microproxy-tlc-cap2 \
  -config TrafficKeys-cap2.cfg TrafficKeys.tla
```

Repeat with each configuration and a separate `-metadir`. A checker must require
exit 0 and the completed-search success message for safe configurations. For the
two expected failures it must require exit 12 **and** the specifically named
invariant violation. Accepting an arbitrary nonzero exit would allow syntax and
tool failures to masquerade as successful negative controls.

Recorded run on 2026-10-28 with Java 21 and the pinned jar:

| Configuration | Generated states | Distinct states | Depth | Exit / observation |
| --- | ---: | ---: | ---: | --- |
| cap2 | 34,429 | 12,070 | 20 | 0; complete graph, no errors |
| cap3 | 2,402,564 | 801,935 | 35 | 0; complete graph, no errors |
| unsafe-reuse | 3,321 | 1,470 | 7 | 12; `NoNonceReuse` violation |
| witness | 27,680 | 11,273 | 12 | 12; `NoCoverageWitness` violation |

Both successful searches ended with zero queued states. The expected failures
stop at their counterexamples, so their counts are partial searches. These runs
used `-workers 1 -seed 1` and TLC's selected fingerprint polynomial; cap2/unsafe
used the default collector, and cap3/witness used `-XX:+UseParallelGC`. The command
above fixes the polynomial for reproducible subsequent checks. TLC uses 64-bit
state fingerprints: its reported collision estimates were about `1.5e-11` for
cap2 and `1.3e-7` for cap3. This is an additional model-checking limitation, not a
cryptographic assurance bound.

## Assurance limit

Fresh directional epoch labels assume that the actual key/IV derivation yields
distinct protection material; this model does not prove HKDF, AEAD, key
independence, certificate authentication, record encoding, or interoperability.
It does not explore all Java executions, arbitrary epoch counts, real record
caps, TLS 1.2, application thread misuse, or all exceptions. It provides bounded
evidence for the lifecycle abstraction above and a negative control showing that
the nonce invariant can detect reset-without-rekey. It is not evidence of full
TLS correctness or security parity with an established TLS implementation.

# QUIC protocol models

QUIC protocol models are listed in `quic-models.json` and run by
`scripts/security/check_quic_models.py`, separately from `formal_check.py` and the
source-pinned `formal/assurance.json`. The runner uses the TLC jar that
`install_formal_tools.py` caches and refuses one whose SHA-256 differs from
`formal/tools.json`. It runs every case with the flags above (`-workers 1 -seed 1 -fp 0`)
and fails closed:

- every listed module needs at least one `pass` and one `counterexample` case;
- a `pass` case needs exit 0, the completed-search message, zero states left on the queue,
  and more than zero distinct states (at least `min_distinct_states` when set);
- a `counterexample` case needs exit 12, a trace, and exactly the named invariant violated,
  which its `.cfg` must check; a configuration that passes is a failure;
- a mutation case (`name` and `mutation`) is a `counterexample` case run on a copy of the
  module with one rule deleted or weakened by exact text replacement (each replaced text must
  occur exactly once). It shows that a property of its configuration depends on that rule: a
  rule a mutant can drop while the configuration still passes is modeled but not evidenced.

```sh
python3 -m unittest discover -s scripts/security -p 'test_quic_models.py' -v
python3 scripts/security/install_formal_tools.py
python3 scripts/security/check_quic_models.py
```

Logs and `report.json` (counts, depth, log SHA-256 and, for a complete search, TLC's two
fingerprint-collision estimates verbatim) go to `target/formal-security/quic-models`
(override with `--output`); mutated module copies go to `mutant-<name>/` there. A failed run
deletes the previous report first.

## Version selection (`VersionSelection.tla`)

A bounded model of the version-selection **design** for issue #116 (F1/F2), not of the Java
code: most of the server side does not exist yet. It covers the client's Original, Chosen and
active (packet protection) versions; its offer (Available Versions); the server's parse,
Retry and compatible selection; incompatible negotiation with one new attempt; and the
TLS-authenticated Version Information each side sends.

Configurations: versions 1 and 2 stand for QUIC v1 and v2, which are compatible in both
directions (RFC 9369 section 4); version 3 is compatible with neither. `Init` enumerates every
client (Original Version, supported set, preference order) and every single-instance server
(deployed set, preference) up to the 1/2 symmetry: 198 initial states.

Attacker: on path, it reads every packet and, up to `MaxForgeries` = 2 times, injects a
Version Negotiation packet listing any versions, a server Initial or a Retry in any version,
or a copy of a client first flight with a rewritten long-header Version. It cannot change
either side's Version Information. The network may drop, delay, reorder and duplicate.

Packet protection is **not** credited with binding the version: a handshake completes
whatever version each side's keys use. That gives the attacker more power than it has against
v1/v2, whose HKDF labels differ (RFC 9369 section 3.3.2), so the checks below are shown to be
sufficient without that barrier, as for any pair of compatible versions RFC 9368 allows.

| Rule | Model | Java on `main` |
| --- | --- | --- |
| Ignore a VN after another server packet, one listing the Original Version, or any VN in an attempt a VN started (RFC 9000 section 6.2, RFC 9368 section 4) | `ClientVersionNegotiation` guards | Partly. `Connection.handleVersionNegotiation` ignores a VN that lists the current version or arrives after an authenticated packet. **Gap:** it checks only `totalAuthedPackets`, which `handleRetry` does not increment, so a VN that arrives after a valid Retry and does not list the client's version ends the connection with `VERSION_MISMATCH` instead of being discarded (run in a scratch test, not committed: one Retry received, `receivedPackets() == 0`, then `VERSION_MISMATCH`); F1 |
| Pick the most preferred common version and make a new attempt; abort when there is none (RFC 9368 section 2.1) | `ClientVersionNegotiation` | Not implemented: a VN ends the connection (`VERSION_MISMATCH`); F1 |
| Retry in the client's Chosen Version only, and the answer keeps it (RFC 9369 section 4.1) | `ServerRetry`, `ClientRetry` | `handleRetry` checks the integrity tag with the packet's own version (`ProtectedPacket.verifyRetry`); no comparison with the connection's version was found (code reading, not tested) |
| One compatible switch to an offered version (RFC 9368 section 2.3) | `ClientInitial` | `Connection.followVersion` |
| Server: client's Chosen Version equals the version in use, then select a supported, compatible, offered version (RFC 9368 sections 2.3 and 4) | `ServerAccept` | Not implemented: the server parses a client's `version_information` (`TransportParameters` validation) but neither compares its Chosen Version with the version in use nor selects or sends its own; F2 |
| Client: server's Chosen Version was offered and equals the negotiated version (RFC 9368 section 4) | `ClientTransportParameters` (`notOffered`, `wrongChosen`) | `Connection.handlePeerParams` (`VERSION_NEGOTIATION_ERROR`) |
| Client after a VN: it would have chosen the same version from the server's Available Versions plus the Negotiated Version (RFC 9368 section 4) | `ClientTransportParameters` (`downgraded`) | Not implemented; F1 |

The Java column records the code read at commit 92c49ef2 (`quic/` is unchanged at 55f6d0f1).
The model makes no claim about the Java until F1/F2 implement these rules and their tests map
to these actions.

Properties of the safe configuration:

- `ServerSelectsOffered`: the server negotiates only a deployed version the client offered and
  its parsed Chosen Version is compatible with.
- `ChosenIsAuthenticated`: a connected client uses the version the genuine server negotiated
  for that attempt, which is the Chosen Version it authenticated.
- `VnChoiceAuthentic`: after acting on a VN, the client's Chosen Version is the one it would
  pick from the server's real versions.
- `NoDowngrade`: a connected client has the attack-free outcome, or the outcome of a genuine
  incompatible negotiation to its own most preferred version among the server's.
- `SingleFamilyNoDowngrade`: a client whose versions are all mutually compatible (MicroProxy's:
  v1 and v2) always gets exactly the attack-free outcome.
- `VnNeedsEarlyForgery`: a connected client has the attack-free outcome unless the attacker
  injected a VN before the client processed any other server packet in that attempt.
  Rewriting a first flight's long-header Version (so the genuine server sends a VN listing the
  Original Version) or injecting a VN after the server's Retry or Initial is not enough. The
  history variable `earlyVn` records the injection time; the network may still deliver an
  early VN late.
- `RetryAnswersOwnFlight`: a Retry the client accepts, if it is the server's, was sent for a
  first flight in the client's Chosen Version, not for a copy whose version the attacker
  rewrote. This is a protocol-conformance property, stated over the server's history
  variable `sRetryVer`. No outcome property depends on the Retry version check, because the
  client's answer keeps its Chosen Version whatever the Retry's version.
- `ActiveOffered`: the active version is always one the client offered. So the client's
  `notOffered` check is implied by `wrongChosen` in every configuration that checks the
  Chosen Version. It is kept to mirror RFC 9368 but has no evidence of its own; deleting it
  leaves the safe search unchanged.

Without `VnNeedsEarlyForgery` and `RetryAnswersOwnFlight`, the safe configuration passed with
the VN-lists-Original, VN-after-packet and Retry-version guards deleted (found in review): the
Available Versions validation subsumes the two VN guards for every downgrade property above,
and the Retry's version is never used after it is accepted. The mutation cases below now fail
if any of those guards is dropped.

| Configuration | Change | Expected result |
| --- | --- | --- |
| `VersionSelection-safe.cfg` | All checks | Complete search, exit 0 |
| `VersionSelection-weak.cfg` | Client skips the Chosen = negotiated check (`CheckChosenVersion = FALSE`) | `ChosenIsAuthenticated` violation, exit 12 |
| `VersionSelection-weak-vn.cfg` | Client skips the Available Versions validation (`CheckVnDowngrade = FALSE`) | `VnChoiceAuthentic` violation, exit 12 |
| `VersionSelection-forced-vn.cfg` | All checks, client-preference property | `ClientRankNoDowngrade` violation, exit 12 |
| `VersionSelection-witness.cfg` | All checks, reachability | `NoCoverageWitness` violation, exit 12 |

Mutation cases, each run against `VersionSelection-safe.cfg`:

| Case (`VersionSelection-mutant-...`) | Rule deleted from a copy of the module | Expected result |
| --- | --- | --- |
| `vn-lists-original` | Client acts on a VN that lists its Original Version | `VnNeedsEarlyForgery` violation |
| `vn-after-packet` | Client acts on a VN after a Retry or Initial | `VnNeedsEarlyForgery` violation |
| `vn-twice` | Client acts on a second VN | `TypeOK` violation (a third attempt) |
| `retry-any-version` | Client accepts a Retry in any version | `RetryAnswersOwnFlight` violation |
| `switch-unoffered` | Client follows a switch to any version | `TypeOK` violation (active version not supported) |
| `server-no-chosen-check` | Server skips Chosen Version = version in use (closes only when it has nothing to select) | `NoDowngrade` violation |

Recorded run on 2026-12-10 with OpenJDK 21.0.13 and the pinned jar (TLC2 2.19), copied from
`report.json`:

| Case | Generated states | Distinct states | Depth | Exit / observation |
| --- | ---: | ---: | ---: | --- |
| safe | 5,684,176 | 1,685,108 | 12 | 0; complete graph, no errors |
| weak | 325,265 | 142,927 | 5 | 12; `ChosenIsAuthenticated` |
| weak-vn | 885,496 | 371,074 | 6 | 12; `VnChoiceAuthentic` |
| forced-vn | 1,590,281 | 624,829 | 6 | 12; `ClientRankNoDowngrade` |
| witness | 3,713,661 | 1,264,005 | 8 | 12; `NoCoverageWitness` |
| mutant-vn-lists-original | 2,837,750 | 1,121,666 | 7 | 12; `VnNeedsEarlyForgery` |
| mutant-vn-after-packet | 3,411,440 | 1,239,954 | 8 | 12; `VnNeedsEarlyForgery` |
| mutant-vn-twice | 325,830 | 143,059 | 5 | 12; `TypeOK` |
| mutant-retry-any-version | 66,451 | 35,578 | 4 | 12; `RetryAnswersOwnFlight` |
| mutant-switch-unoffered | 3,878 | 3,819 | 3 | 12; `TypeOK` |
| mutant-server-no-chosen-check | 468,077 | 200,429 | 5 | 12; `NoDowngrade` |

The expected failures stop at their counterexamples, so their counts are partial. For the
safe search TLC printed two fingerprint-collision estimates: `calculated (optimistic): val =
3.7E-7` and `based on the actual fingerprints: val = 4.9E-7` (the report records both as
`fingerprint_collision_calculated` and `fingerprint_collision_observed`). The same counts and
estimates came out on OpenJDK 25.0.5.1 and over three repeated runs. An ad hoc search with
`MaxForgeries = 3` and the safe invariants also completed without an error (73,461,543
states generated, 18,440,770 distinct, depth 13, eight workers; collision estimates 5.5E-5
calculated and 0.0012 from the actual fingerprints); the committed budget stays at 2 to keep
CI short.

Counterexamples (shortest, from the run above):

- weak: client offers {v1, v2}, the server deploys only v1 and negotiates v1. The attacker
  injects a v2 server Initial, the client follows it, and the server's authenticated
  Chosen Version (v1) is accepted although the client now uses v2.
- weak-vn: client and server both prefer v1. A forged VN listing only v2 sends the client to
  a v2 attempt; without the validation it completes after choosing a version it would not
  have picked from the server's real list.
- witness: with no attacker packet, a server that cannot parse version 3 sends VN {1, 2}; the
  client retries with v1, accepts a Retry in v1, follows the server's switch to v2, passes the
  Available Versions validation and connects. So the safe search reaches the VN, Retry,
  compatible-switch and validation branches. Reaching a branch does not show that a property
  depends on its guards; the mutation cases show that.
- vn-lists-original: the client supports 1 and 3, prefers 3 and starts with 1; the server
  deploys both. The attacker rewrites the first flight's version to 2, the server sends a
  genuine VN {1, 3}, and the mutant client acts on it although it lists 1, retries with 3 and
  connects on 3. Attack-free, it connects on 1; no VN was injected.
- vn-after-packet: same configuration. The client accepts the server's Retry in 1, then the
  attacker injects VN {3}; the mutant client acts on it and connects on 3.
- retry-any-version: the client supports only 1, the server only 2. The attacker rewrites the
  first flight's version to 2, the server sends a Retry in 2, and the mutant client accepts a
  Retry the server sent for a flight it never sent.

### RFC 9368 limitation found by `forced-vn`

RFC 9368's checks cannot detect a forged VN that omits the Original Version when the server
could have parsed that version: the validation only confirms the client's choice from the
VN. In the shortest counterexample the client supports versions 1, 2 and 3, prefers
1 > 3 > 2 and starts with 3; the server deploys all three and prefers 2 over 1. Attack-free,
the server accepts 3. A forged VN listing only 1 makes the client retry with 1 (offering 1
and 2); the server switches to its preferred 2; every check passes, since 1 is the client's
first choice from {1, 2, 3}. The client ends on its least preferred version. `NoDowngrade`
states what does hold.

MicroProxy's client offers only v1 and v2, a single compatible family, so
`SingleFamilyNoDowngrade` applies to it. A client configuration that adds an incompatible
version reaches this case; that choice belongs to the F1/F2 version policy.

### Bounds and limits

- Three versions, one VN-triggered attempt (RFC 9368 section 4 ignores later VNs), at most two
  attacker packets per behavior, and a single server instance whose Acceptable, Offered and
  Fully Deployed versions are equal. RFC 9368 section 5 notes that downgrade is possible
  during rollout windows; they are not modeled.
- The server always sends Version Information. A server that omits it (allowed by RFC 9368)
  is out of scope, as is a client that offers only its Chosen Version.
- Not modeled: 0-RTT, ALPN, tokens and session tickets, connection-ID authentication of a
  Retry, and liveness. `ClientTimeout` lets any handshake end, so no state is a deadlock.
- Bounded model checking of a design model, not a proof about the Java implementation or
  about unbounded versions or attacker budgets.
