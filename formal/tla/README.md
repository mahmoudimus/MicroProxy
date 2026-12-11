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
- a `counterexample` case may name a temporal `property` instead of an invariant. It needs
  exit 13, TLC's "Temporal properties were violated" message, a counterexample behavior and no
  invariant violation. TLC does not say which property failed, so the `.cfg` must check exactly
  that one property;
- a `pass` case whose `.cfg` checks temporal properties also needs TLC's message that it
  checked them over the complete state space (`Checking temporal properties for the complete
  state space`, or `Checking N branches of temporal properties ...` when the properties, such
  as two `PROPERTIES` or a conjunction of leads-to formulas, form several tableau branches);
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

A bounded model of the version-selection **design** for issue #116 (F1/F2), written before F1
and F2 implemented them, not an extraction or refinement proof of the Java code. It covers the client's Original, Chosen and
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

| Rule | Model | Java at `92c49ef2` |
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

F1 has since implemented two of these client rules, and they have not been mapped to the model's
actions yet. `Endpoint.restartAfterVersionNegotiation` makes the one new attempt with the client's
most preferred version that the packet lists, and makes none when no listed version is enabled.
It runs only when `ClientConfig.Builder.versionNegotiationRestart` is on, which is off by default;
otherwise a VN still ends the connection with `VERSION_MISMATCH`. A restarted attempt ignores
further VNs. `Connection.checkVersionInformation` closes a restarted attempt with
`VERSION_NEGOTIATION_ERROR` when the server's Available Versions plus the Negotiated Version
would have given another version (`downgraded`). F2 has since implemented the server selection and
`version_information` rules (`ServerConfig.Builder.compatibleVersionNegotiation`,
`Connection.selectVersion`), off by default, and per-version tickets and tokens; those have not
been mapped to the model's actions either. PR #252 has since closed the Retry and Version
Negotiation gaps in the first and third rows: `Connection.handleVersionNegotiation` now checks
`retryReceived` alongside `totalAuthedPackets` and verifies that the packet echoes both
`initialDcid` and `handshakeCid` (RFC 9000 sections 6.2 and 17.2.1; `vn.client.vn-packet` is
`supported` in `quic-interop/coverage.json`), and `Connection.handleRetry` now discards any Retry
whose `p.version()` differs from the connection's version (RFC 9000 section 17.2.5.2, RFC 9369
section 4.1; `rfc9000.address-validation.retry` is `supported` in `quic-interop/coverage.json`),
covered by `CompatibleVersionNegotiationTest` and `ConnectionTest`. Those rules have not been
mapped to the model's actions either.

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

## Partial reset (`PartialReset.tla`)

A bounded model of the reliable stream reset **design** for issue #116 F6 (the
`RESET_STREAM_AT` frame of draft-ietf-quic-reliable-stream-reset-11), not of the Java code:
when it was written `main` only sent and received `RESET_STREAM`. On 2026-12-11 the datatracker listed revision
-11 (2026-09-06) in the RFC Editor queue with no RFC number; frame type 0x24 and transport
parameter 0x1d. The section references below are to that text.

It models one stream in one direction:

- **Sender.** The application writes up to `MaxLen` bytes, may close with FIN, may call
  `resetAt(r)` for a prefix it already submitted (`r` at most the bytes written), and may lower
  the Reliable Size later but never raise it (section 5.2). The retransmission buffer `sBuf`
  holds unacknowledged bytes, and after a reset only those below the current Reliable Size
  (section 5). The first reset fixes the Final Size: the FIN's, or any size from
  max(bytes sent, Reliable Size) up to the bytes written. The sender retransmits data, the
  FIN, and the frame carrying the current Reliable Size until each is acknowledged, and stops
  at "Data Recvd" (section 5.3). STOP_SENDING on a stream in "Ready" or "Send" makes it
  reset with Reliable Size 0 (RFC 9000 section 3.5, draft section 5.4).
- **Network.** Frames in flight are a set: delivered in any order, at most `MaxLoss` dropped,
  and duplicated whenever the sender retransmits before the acknowledgement arrives. ACKs are
  abstracted: the sender may learn of any frame the receiver has at any later time, since
  ACK frames repeat ranges and a lost ACK is the same as a late one.
- **Receiver.** It rejects a Reliable Size above the Final Size (FRAME_ENCODING_ERROR,
  section 4), a changed final size or data past it (FINAL_SIZE_ERROR), keeps the smallest
  Reliable Size received and ignores an increase (section 5.2), and holds received bytes
  below that size for in-order reading. The application sees a clean end only after the FIN
  and every byte, and the reset only after reading the reliable prefix (section 1). It may
  stop reading (STOP_SENDING).

Two choices the draft leaves open: the receiver discards bytes at or past the Reliable Size
instead of delivering them (section 5 allows delivering them), and it never withholds the
reset signal once the prefix is read. The stream ID, the error code (constant, as section 5.2
requires) and flow-control updates are not modeled; the Final Size never exceeds `MaxLen`,
the receiver's limit.

| Property | Meaning |
| --- | --- |
| `NoProtocolError` | No frame the sender sends makes the receiver close the connection |
| `FinalSizeAgreed` | The receiver's final size is the sender's, and no byte past it arrived |
| `ReadOnlyWritten` | The application reads only bytes the sender wrote |
| `NoPrematureEOF` | A clean end of stream only after FIN and every byte was read: a reset never looks like a FIN |
| `PrefixDeliveredBeforeReset` | The reset reaches the application only after the prefix of the sender's last `resetAt` was read |
| `ReceiverRelSound` | The receiver's Reliable Size is one the sender sent, and not below the current one |
| `PrefixRecoverable` | Every byte of the sender's current reliable prefix is received, in flight, or retained |
| `ReceiverCanFinish` | Every byte the receiver waits for is in flight or retained, or a reset lowering the prefix below it is still on its way |
| `SenderBounded` | The sender retains only unacknowledged written bytes, after a reset only below the Reliable Size, and nothing once done |
| `ReceiverBounded` | The receiver holds only unread bytes below its limit (smallest Reliable Size, else final size), and nothing once the application saw the end, the reset, or stopped |
| `EventuallyClosed` (liveness) | Once the sender closes or resets, or the application stops reading, both sides finish and release all retained state |

`EventuallyClosed` is checked only under `LiveSpec`, which adds weak fairness for the transport
steps (transmission, retransmission, delivery, acknowledgement, the STOP_SENDING response) and
for the reading application. The sending application's choices, `StopReading` and loss are not
fair. Weak fairness on delivery suffices only because loss is finite (`MaxLoss`); with
unbounded loss a frame could be lost every time, and delivery would need strong fairness (a
fair lossy channel). Liveness under unbounded loss is not checked.

| Configuration | Change | Expected result |
| --- | --- | --- |
| `PartialReset-safe.cfg` | All rules, `MaxLen = 2`, `MaxLoss = 1`, `LiveSpec` | Complete search and liveness check, exit 0 |
| `PartialReset-early-release.cfg` | Sender frees its whole buffer on reset (`EarlyRelease = TRUE`) | `PrefixRecoverable` violation, exit 12 |
| `PartialReset-early-release-liveness.cfg` | The same sender, liveness only | `EventuallyClosed` violation, exit 13 |
| `PartialReset-witness.cfg` | All rules, reachability | `NoCoverageWitness` violation, exit 12 |

Mutation cases, each run against `PartialReset-safe.cfg`:

| Case (`PartialReset-mutant-...`) | Rule deleted or weakened in a copy of the module | Expected result |
| --- | --- | --- |
| `reset-before-prefix` | Receiver signals the reset without waiting for the prefix | `PrefixDeliveredBeforeReset` |
| `reset-as-eof` | Receiver reports the reset as a clean end of stream | `NoPrematureEOF` |
| `receiver-raises-reliable-size` | Receiver takes the latest Reliable Size, not the smallest | `ReceiverCanFinish` |
| `sender-raises-reliable-size` | Sender may raise the Reliable Size | `PrefixRecoverable` |
| `sender-keeps-past-reliable` | Sender keeps bytes past the Reliable Size | `SenderBounded` |
| `reset-ack-any-size` | An ACK of any earlier reset frame completes the reset | `ReceiverCanFinish` |
| `final-size-ignores-reliable` | Final Size may be below the Reliable Size | `NoProtocolError` |
| `final-size-is-reliable` | Final Size may be below the bytes sent | `NoProtocolError` |
| `receiver-keeps-past-reliable` | Receiver holds bytes past the Reliable Size | `ReceiverBounded` |
| `stop-sending-ignored` | Sender never answers STOP_SENDING | `EventuallyClosed` (exit 13) |
| `reset-retransmission-unfair` | Retransmitting the reset frame loses its fairness (`WF_vars(RetransmitReset)` removed from `Fairness`); the step itself stays | `EventuallyClosed` (exit 13) |

TLC's default deadlock check stays on, so the safe search also shows that every reachable
state has a next step or is a finished end state (`Done`). A first version of the last mutant,
which deleted reset retransmission outright, failed with a deadlock (exit 11) rather than a
liveness violation: the stopped receiver and the sender waiting for an ACK had nothing left to
do. The committed case removes only the fairness of that step.

The receiver's own FRAME_ENCODING_ERROR and FINAL_SIZE_ERROR checks have no mutation case: an
honest sender never triggers them, so no property here depends on them. The decoder and
malformed-frame tests of F5/F6 cover them.

| Rule | Model | Java at `72e7899d` |
| --- | --- | --- |
| After a reset, retain and retransmit unacknowledged bytes below the Reliable Size (section 5) | `Retain`, `Transmit` | Not implemented. `QuicStream.reset` reaches `StreamsState.reset` and `Send.reset`, whose `SendBuffer.discard` releases every byte: right for `RESET_STREAM` (Reliable Size 0), and the `EarlyRelease` sender for any larger size; F6 |
| Final Size at least the bytes sent and the Reliable Size | `FinalSizes` | `StreamsState.writeControlFrames` sends `RESET_STREAM` with `Send.offset()`, every byte written, which stays within the stream's flow-control credit (`Send.write`) |
| Lower the Reliable Size only; retransmit the frame with the current one until it is acknowledged; only its ACK counts (section 5.2) | `LowerReset`, `RetransmitReset`, `AckReset` | Not implemented; F6. For `RESET_STREAM`, `Recovery` calls `StreamsState.resetAcked` on its ACK |
| Reliable Size above Final Size is FRAME_ENCODING_ERROR (section 4) | `RecvReset` | Not implemented; F5 decoder |
| Keep the smallest Reliable Size, ignore an increase (section 5.2) | `RecvReset` | Not implemented; F6 |
| Final size fixed once known; no data past it | `RecvData`, `RecvFin`, `RecvReset` | `Recv.reset` (FINAL_SIZE_ERROR for a changed final size or one below the highest offset received) |
| Signal the reset only after the reliable prefix | `SignalReset` | `Recv.reset` clears the assembler at once: right for `RESET_STREAM`, and the `reset-before-prefix` mutant for a non-zero Reliable Size; F6 |
| Answer STOP_SENDING on a stream in "Ready" or "Send" with a reset, Reliable Size 0 (RFC 9000 section 3.5, draft section 5.4) | `OnStopSending` | `StreamsState.receivedStopSending` and `Send.tryStop` record the code and report `StreamEvent.Stopped`; writes then fail with `STOPPED`. No code path was found that sends `RESET_STREAM` without the application calling `QuicStream.reset` (code reading, not tested) |

The Java column records the code read at 72e7899d (its `quic/` is the same as at 92c49ef2;
`origin/main` at 9ba1f485 changes only TLS classes under `quic/` since then). The model makes
no claim about the Java until F6 implements these rules and its tests map to these actions.

F5 and F6 have since implemented the rows marked F5 and F6. `FrameDecoder` rejects a Reliable
Size above the Final Size with FRAME_ENCODING_ERROR. The F6 sender and receiver
(`StreamsState.resetAt` and `receivedResetAt`, `Recv`, `Chunks.next`) are mapped action by action
to `PartialResetDelivery.tla` in its section below; this model's actions are not remapped.
PR #252 has since closed the `STOP_SENDING` row above: `StreamsState.receivedStopSending` now
immediately transitions a stream in `Ready` or `Send` to `RESET_SENT` and queues `RESET_STREAM`
with the peer's error code without waiting for an application `reset` call (RFC 9000 section 3.5;
`rfc9000.streams.state-errors` is `supported` in `quic-interop/coverage.json`, covered by
`ConnectionTest`, `StreamLifecycleTest`, `StreamsStateTest` and `PartialResetTest`), though this
model's actions are not remapped to it.

Recorded run on 2026-12-11 with OpenJDK 21.0.13 and the pinned jar (TLC2 2.19), copied from
`report.json`:

| Case | Generated states | Distinct states | Depth | Exit / observation |
| --- | ---: | ---: | ---: | --- |
| safe | 2,484,735 | 355,588 | 30 | 0; complete graph and liveness check, no errors |
| early-release | 10 | 10 | 3 | 12; `PrefixRecoverable` |
| early-release-liveness | 10,674 | 4,473 | - | 13; `EventuallyClosed` |
| witness | 470,017 | 102,409 | 16 | 12; `NoCoverageWitness` |
| mutant-reset-before-prefix | 220 | 160 | 5 | 12; `PrefixDeliveredBeforeReset` |
| mutant-reset-as-eof | 84 | 64 | 4 | 12; `NoPrematureEOF` |
| mutant-receiver-raises-reliable-size | 2,228 | 1,117 | 7 | 12; `ReceiverCanFinish` |
| mutant-sender-raises-reliable-size | 17 | 17 | 3 | 12; `PrefixRecoverable` |
| mutant-sender-keeps-past-reliable | 8 | 8 | 3 | 12; `SenderBounded` |
| mutant-reset-ack-any-size | 2,255 | 1,124 | 7 | 12; `ReceiverCanFinish` |
| mutant-final-size-ignores-reliable | 52 | 48 | 4 | 12; `NoProtocolError` |
| mutant-final-size-is-reliable | 850 | 505 | 6 | 12; `NoProtocolError` |
| mutant-receiver-keeps-past-reliable | 804 | 479 | 6 | 12; `ReceiverBounded` |
| mutant-stop-sending-ignored | 4,690 | 2,134 | - | 13; `EventuallyClosed` |
| mutant-reset-retransmission-unfair | 3,883 | 1,787 | - | 13; `EventuallyClosed` |

The expected failures stop at their counterexamples, so their counts are partial. TLC checks
temporal properties periodically while it explores, so the counts of the three liveness
counterexamples depend on when that check ran and can differ between runs; every other count
is fixed by `-workers 1 -seed 1 -fp 0`. For the safe search TLC printed `calculated
(optimistic): val = 4.1E-8` and `based on the actual fingerprints: val = 3.1E-9`. By TLC's
own timing on a loaded 20-core host, the safe search with its liveness check took 4 min 31 s and
the other 14 cases 54 s together.

Counterexamples (shortest, from the run above):

- witness: the application writes two bytes, closes with FIN, resets with Reliable Size 2 and
  lowers it to 1 (byte 1, never sent, is freed). Byte 0 is sent, received, sent again before
  its ACK, and acknowledged; the size-1 frame arrives and is acknowledged, so the sender is
  done. The FIN is lost, the reordered size-2 frame arrives and is ignored, and the
  application reads byte 0 and then sees the reset, with the duplicate of byte 0 still in
  flight.
- early-release: the application writes one byte and calls `resetAt` with Reliable Size 1
  before the byte is sent. The sender frees it, so no copy of a byte the receiver must get
  exists anywhere.
- early-release-liveness: the application stops reading, the sender writes two bytes and
  resets with Reliable Size 2, freeing both. The receiver acknowledges the reset, but the
  bytes the sender needs acknowledged before it reaches "Data Recvd" are gone, so it never
  finishes.
- reset-before-prefix: one byte written, `resetAt` with Reliable Size 1; the reset frame
  arrives first and the mutant receiver reports the reset with nothing read.
- receiver-raises-reliable-size: `resetAt` with Reliable Size 1, then lowered to 0 (the sender
  frees the byte). The receiver gets the size-0 frame and the sender its ACK; the reordered
  size-1 frame then arrives and the mutant receiver waits for a byte nobody holds.
- reset-ack-any-size: the same reset and lowering; the size-0 frame is lost, the size-1 frame
  arrives, and the mutant sender takes its ACK as completing the reset. It stops
  retransmitting the size-0 frame while the receiver waits for the freed byte.
- final-size-ignores-reliable: `resetAt` with Reliable Size 1 before the byte is sent gives a
  Final Size of 0, and the receiver closes with FRAME_ENCODING_ERROR.
- final-size-is-reliable: the byte is sent, then a reset with Reliable Size 0 and Final Size 0;
  the byte arrives before the reset, which the receiver rejects with FINAL_SIZE_ERROR.
- stop-sending-ignored: the application stops reading before anything is written, and the
  mutant sender never resets, so the stream never finishes.

### Bounds and limits

- Two bytes, one frame loss, one stream and one direction. Reordering, duplication, a lowered
  Reliable Size, reset after FIN and STOP_SENDING are reachable at this size (the witness and
  the mutation cases show it); longer streams, more loss and gaps inside a longer prefix are
  not checked.
- A byte stands for any range: frames carry one byte, and STREAM frames that split or merge
  ranges are not modeled. The FIN travels as its own frame.
- Not modeled: flow-control credit updates (the Final Size stays within `MaxLen`), the error
  code, `RESET_STREAM_AT` in 0-RTT and its transport-parameter negotiation (F5), several
  streams, and a peer that breaks the rules (the receiver's error checks are modeled but no
  property depends on them).
- Bounded model checking of a design model, not a proof about the Java implementation.
# Bounded partial-reset delivery checks (`PartialResetDelivery.tla`)

This model came with the F6 implementation and maps each action to the Java that
implements it. It is run by hand, not by `check_quic_models.py`; the CI-run
`PartialReset.tla` above models the same draft rules from the design, with liveness
and mutation cases, and its Java column records the code before F6.

`PartialResetDelivery.tla` models one stream of `N` bytes reset with RESET_STREAM_AT
(draft-ietf-quic-reliable-stream-reset-11 sections 4 and 5), between a sender and a receiver over
a network that loses, reorders and duplicates every frame and acknowledgement. The sender has
written all `N` bytes before the reset. It is an independent model of the Java logic, not an
extraction or a refinement proof.

| Model | Java owning transition |
| --- | --- |
| `SendData` | `StreamsState.writeStreamFrames` and `retransmit`: only unacknowledged bytes below the Reliable Size once reset (`SendBuffer.truncate`, `SendBuffer.retransmit`) |
| `Reset`, `ResendReset` | `StreamsState.resetAt` (a later size may only be smaller) and `writeControlFrames` (a lost frame goes again with the current size) |
| `RecvAckData`, `RecvAckReset`, `Release` | `StreamsState.receivedAckOf`, `resetAcked(id, reliableSize)` and `releaseIfResetDone`: only the acknowledgement of a frame with the current size counts |
| `RecvData`, `RecvDataDup`, `RecvReset` | `StreamsState.received` and `receivedResetAt`, `Recv.resetAt` (the smallest Reliable Size received) |
| `Read`, `Surface` | `Chunks.next` (ordered reads stop at the Reliable Size, then the reset) and `Connection.read` |

`Mode` selects the model or one deliberate defect. Checked: `TypeOK`, `NoEarlyReset` (the reset
reaches the application only after the prefix), `ReadsInOrder`, `SenderReleaseSafe` (when the
sender forgets the stream, the receiver holds a Reliable Size no larger than the sender's and every
byte below it), and the action property `SizeNeverGrows`. Deadlock checking is on; `Done` is the
explicit end once both sides finished and nothing is in flight.

| Configuration | `N` | `Mode` | Expected result |
| --- | ---: | --- | --- |
| `PartialResetDelivery-n2.cfg` | 2 | `safe` | Complete search, exit 0 |
| `PartialResetDelivery-n3.cfg` | 3 | `safe` | Complete search, exit 0 |
| `PartialResetDelivery-unsafe-release.cfg` | 2 | sender counts the acknowledgement of an older, larger size | `SenderReleaseSafe` violation, exit 12 |
| `PartialResetDelivery-unsafe-latest.cfg` | 2 | receiver keeps the latest size, not the smallest | `NoEarlyReset` violation, exit 12 |
| `PartialResetDelivery-unsafe-early-reset.cfg` | 2 | receiver reports the reset on its first frame | `NoEarlyReset` violation, exit 12 |
| `PartialResetDelivery-witness.cfg` | 2 | `safe` | `NoCoverageWitness` violation, exit 12 |

The witness requires a run that loses a frame, lowers a nonzero Reliable Size, reads part of the
stream and finishes both ends. Run each configuration as above, with its own `-metadir`.

Recorded run on 2026-12-11 with Java 21.0.13.1 and the pinned jar (`-workers 1 -seed 1 -fp 0`):

| Configuration | Generated states | Distinct states | Depth | Exit / observation |
| --- | ---: | ---: | ---: | --- |
| n2 | 3,273,507 | 214,540 | 20 | 0; complete graph, no errors |
| n3 | 201,371,715 | 9,506,920 | 26 | 0; complete graph, no errors (18 min 27 s) |
| unsafe-release | 3,924 | 1,364 | 6 | 12; `SenderReleaseSafe` violation |
| unsafe-latest | 3,827 | 1,337 | 6 | 12; `NoEarlyReset` violation |
| unsafe-early-reset | 181 | 112 | 4 | 12; `NoEarlyReset` violation |
| witness | 295,550 | 43,492 | 11 | 12; `NoCoverageWitness` violation |

TLC's fingerprint collision estimates from the actual fingerprints were `4.2e-9` for n2 and
`2.5e-6` for n3.

The shortest `unsafe-release` counterexample resets with size 1, lowers it to 0, delivers the
size-1 frame, counts its acknowledgement and releases the stream while the receiver still waits
for byte 0 that nothing will resend.

Limits: one stream, all data written before the reset, no flow control, STOP_SENDING, FIN,
unordered reads or connection close, and no fairness or liveness claim; the absence of deadlock
says only that some step is always possible.
