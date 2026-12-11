# QUIC feature matrix

What the `quic` module and its interop endpoint support, area by area, against the QUIC baseline of
issue [#116](https://github.com/mahmoudimus/MicroProxy/issues/116). Each area points at rows of the
coverage ledger,
[`quic-interop/coverage.json`](https://github.com/mahmoudimus/MicroProxy/blob/main/quic-interop/coverage.json),
which names the code, the tests, the status and the issue that owns each gap.

## Baseline and statuses

The baseline is RFC 9000 (transport), RFC 9001 (TLS), RFC 9002 (recovery), RFC 9368 (compatible
version negotiation), RFC 9369 (QUIC version 2), RFC 9221 (DATAGRAM) and
draft-ietf-quic-reliable-stream-reset-11. That draft was checked again on 2026-12-11: revision 11
of 2026-09-06 is in the RFC Editor queue and has no RFC number. It uses frame type 0x24 and
transport parameter 0x1d. HTTP/3 and RFC 9218 priorities are outside the baseline. The ledger
works at section and feature level, not sentence level.

Each ledger row has a `role` (`client`, `server` or `both`) and a `requirement_level` (`MUST`,
`SHOULD`, `MAY`, `promised-optional` for features the project has promised, or `out-of-baseline`).
Its `status` is one of:

| Status | Meaning |
|---|---|
| `supported` | Implemented, with tests that exercise it |
| `partial` | Some of the requirement is implemented or tested, not all |
| `unsupported` | Not implemented |
| `unverified` | Implemented, but no test or measured run shows it |

A `MUST` or `promised-optional` row that is not `supported` names the issue that owns the gap.
Until per-gap issues are opened, that issue is #116.
`python3 scripts/security/check_quic_coverage.py` checks that every cited class, method and test
exists. It does not run the tests or judge whether they prove the requirement.

## Transport (RFC 9000)

Supported: stream IDs and send/receive states (except automatic `RESET_STREAM` on `STOP_SENDING`,
below), flow control and stream limits, the connection ID lifecycle, transport parameters and
connection ID authentication, address validation with `NEW_TOKEN` and Retry (except Retry packet
version checking, below), path validation, idle timeout, immediate close, stateless reset, frame
and packet codecs, coalescing, ACK generation, retransmission, Initial padding and DPLPMTUD. Rows:
`rfc9000.*`, `migration.*`.

| Gap | Role | Level | Status | Detail |
|---|---|---|---|---|
| `rfc9000.address-validation.retry` | both | MUST | `partial` | `Connection.handlePacket` routes `PacketType.RETRY` to `handleRetry` before the long-header version check, `handleRetry` does not check `p.version() == version`, and `ProtectedPacket.verifyRetry` verifies the Retry Integrity Tag with the packet's own version, so a v1 client accepts a forged v2 Retry carrying a valid v2 tag (RFC 9000 section 17.2.5.2, RFC 9369 section 4.1) |
| `rfc9000.handshake.crypto-buffering` | both | MUST | `unverified` | No connection test drives out-of-order CRYPTO frames past the 16 KiB bound (`TransportConfig` `cryptoBufferSize`, checked in `Connection.readCrypto`) |
| `rfc9000.packets.spin-bit` | both | MAY | `unverified` | Only the header codec is tested |
| `rfc9000.streams.state-errors` | both | MUST | `partial` | `StreamsState.receivedStopSending` records `stopReason` and emits `StreamEvent.Stopped` without queuing or sending `RESET_STREAM` for a stream in `Ready` or `Send` unless the application explicitly calls `resetStream`/`reset` (RFC 9000 section 3.5); no cited test checks that `RESET_STREAM` is transmitted |

## Version negotiation (RFC 9000, 9368, 9369)

The ledger keeps three things apart. Client following of a compatible version is
`vn.client.compatible-follow`. Server selection is `vn.server.selection`. The restart after an
incompatible Version Negotiation packet is `vn.client.restart`.

Supported: the server's Version Negotiation packet (`vn.server.vn-packet`) and v2's packet format
and keys (`rfc9369.packet-format`, `rfc9369.cryptography`). A forced v2 handshake is not evidence
of compatible negotiation.
With `ServerConfig.Builder.compatibleVersionNegotiation` on (off by default), the server moves a
client to a compatible version it offered (`vn.server.selection`) and sends and checks
`version_information` (`vn.server.version-information`). Session tickets and Retry and NEW_TOKEN
tokens count only in the QUIC version they were issued in, on both sides and with negotiation on or
off (`vn.v2.tickets-and-tokens`).
A client that offers versions, through `ClientConfig.Builder.compatibleVersions` or a transport
parameter profile, follows the server to one of them once (`vn.client.compatible-follow`) and checks
the server's `version_information` (`vn.client.downgrade-validation`). With
`ClientConfig.Builder.versionNegotiationRestart` on (off by default), a Version Negotiation packet
leads to one new attempt in a version both sides support (`vn.client.restart`).

| Gap | Role | Level | Status | Detail |
|---|---|---|---|---|
| `vn.client.vn-packet` | client | MUST | `partial` | `Connection.handleVersionNegotiation` checks `totalAuthedPackets` but not `retryReceived`, so a Version Negotiation packet received after a valid Retry ends or restarts the attempt instead of being discarded (RFC 9000 section 6.2); neither cited test exercises VN after a processed packet |
| `vn.v2.version-information` | both | MUST | `partial` | RFC 9369 requires `version_information` from any v2 endpoint; a version 1 client that offers no versions, and a server with compatible version negotiation off, send none |

## TLS and packet protection (RFC 9001)

Supported: CRYPTO frames per encryption level, TLS 1.3 only, ALPN, the transport parameters
extension, peer authentication and the local acceptance policy (`rfc9001.tls-acceptance`),
HelloRetryRequest, session resumption, 0-RTT acceptance, rejection, configuration checks and
anti-replay, Initial secrets and AEAD and header protection against the RFC vectors, key discard,
key update and the Retry integrity tag computation (connection-level Retry packet version matching is tracked under `rfc9000.address-validation.retry`).

| Gap | Role | Level | Status | Detail |
|---|---|---|---|---|
| `rfc9001.keys.aead-limits` | both | MUST | `partial` | The integrity limit (`AEAD_LIMIT_REACHED`) has no test |
| `rfc9001.key-update-error` | both | MUST | `unverified` | No test sends a second update before the first is acknowledged |

## Recovery and congestion control (RFC 9002)

Supported: RTT estimation, loss detection by packet and time thresholds, PTO and probes, key and
space discard, NewReno and CUBIC (the default), persistent congestion, pacing and the
application-limited rule. BBR is experimental and outside the baseline. Rows: `rfc9002.*`.

## ECN capability boundary

ECN counts, ACK frames with ECN counts, validation of the peer's counts and the RFC 9002
congestion response exist in the sans-I/O layer and are unit tested (`ecn.sans-io`, `partial`).
They never run over UDP. Both socket directions are `unsupported`:

- **Reading** (`ecn.socket-reading`). `DatagramChannel.receive` returns only the source address,
  not the IP ECN field. `EndpointDriver.route` and `ConnectionDriver.loop` therefore pass ECN 0,
  and the connection reports no counts.
- **Marking** (`ecn.socket-marking`). The `Connection` constructor calls
  `recovery.setSendingEcn(false)`, and `EndpointDriver` sets no `IP_TOS`. The JDK can mark,
  though. On 2026-12-11, a JDK 21 `DatagramChannel` with `StandardSocketOptions.IP_TOS` set to 1,
  2 and 3 sent IPv4 and IPv6 loopback datagrams. A Linux receiver read them back with ECN 1, 2
  and 3. Other platforms were not checked. `IP_TOS` applies to a whole socket, and an endpoint's
  connections share their socket, so one path that fails ECN validation cannot stop marking on
  its own.

Decision: socket ECN stays outside this baseline. Reading needs a native or FFM socket
transport, which needs its own reviewed issue; it is not an implied new dependency of this work.
Send-side marking through `IP_TOS` needs no new dependency and is a separate optional issue.
Until those issues exist, both rows point at #116. The runner's `ecn` case stays `unsupported`
(`runner.ecn`).

## Migration and preferred address

Supported in the library: a server follows its client and validates the new path, a client
probes or rebinds, `disable_active_migration` works both ways, and the preferred address works on
client and server (`migration.preferred-address.client`, `migration.preferred-address.server`); a
server validates the path from its preferred address before it sends from there (RFC 9000 section
9.6.2). Client preferred-address fallback (`migration.preferred-address.fallback`, `supported`)
is covered by `InteropEndpointTest` over IPv4 loopback for an unreachable preferred address, a
`PATH_RESPONSE` arriving after the probe deadline, and late validation arriving before the
deadline, alongside `MigrationTest`'s general probe timeout (`Connection.probePreferredAddress`
dispatches IPv6 through the same probe and timeout path, without a separate IPv6 fallback test).
These are tested on the in-memory pair, on loopback, and against aioquic where it takes
part. The runner's server `connectionmigration` case exercises the server's preferred address
(`migration.preferred-address.runner`, `supported`): it passed against the ngtcp2 and picoquic
clients in the
[2026-12-11 connectionmigration run](https://github.com/mahmoudimus/MicroProxy/blob/main/quic-interop/results/2026-12-11-connectionmigration.json).

## DATAGRAM (RFC 9221)

Supported: the transport parameter, both frame types, bounded buffers and sending only when the
peer allows it. `rfc9221.peer-interop` cites the two aioquic DATAGRAM tests,
`AioquicInteropTest.javaServerLargeTransferManyStreamsDatagramsAndKeyUpdates` and
`javaClientLargeTransferManyStreamsDatagramsAndKeyUpdates`, which CI runs on JDK 21 and 25.

## Stream priority

Supported: `Connection.setPriority` on the sans-I/O connection, higher priority first and
round-robin among equals (`streams.priority.sans-io`); the blocking `QuicStream.setPriority(int)`
and `priority()`, thread-safe under the connection lock (`streams.priority.facade`); and a queued
stream whose priority changes moves at once, behind the streams already at its new priority
(`streams.priority.reprioritize-queued`). `StreamPriorityLoopbackTest` observes the order over
loopback UDP: a stream raised after three writers queued their data finishes first.

| Gap | Role | Level | Status | Detail |
|---|---|---|---|---|
| `streams.priority.rfc9218-scheduling` | server | out-of-baseline | `unsupported` | HTTP/3 priorities and `PRIORITY_UPDATE` are not claimed |

## Reliable stream reset (draft -11)

Supported, off by default: the RESET_STREAM_AT frame and the `reset_stream_at` parameter, their
memory for 0-RTT, reliable delivery of the prefix (the sender keeps and retransmits it, the
receiver reads it before the reset) and the application API `QuicStream.resetAt(errorCode,
reliableSize)`. `TransportConfig.Builder.resetStreamAt(true)` advertises the parameter; the
Firefox 159 client profile always sends it. Rows: `reset-stream-at.api`, `.frame`,
`.reliable-delivery`, `.transport-parameter`, `.zero-rtt-memory`, all `promised-optional`. The
evidence is the module's own tests, in memory and over loopback UDP; no independent peer has run
against it yet (#116 F7).

## Interop runner cases

One `runner.<case>` row exists for each of the 22 functional cases of the
[QUIC Interop Runner](https://github.com/quic-interop/quic-interop-runner), except
`connectionmigration`, which has a row per role: the runner sends `connectionmigration` to the
server and `transfer` to the client. The `supported` cases
passed in both roles in the
[2026-10-28 local run](https://github.com/mahmoudimus/MicroProxy/blob/main/quic-interop/results/2026-10-28.json):
handshake, transfer, chacha20, retry, resumption, zerortt, keyupdate, http3 and ipv6 against
aioquic, and handshake and transfer against quic-go. http3 and ipv6 are outside the baseline.
Both roles of `connectionmigration` are `supported` from the
[2026-12-11 connectionmigration run](https://github.com/mahmoudimus/MicroProxy/blob/main/quic-interop/results/2026-12-11-connectionmigration.json):
the server passed against the ngtcp2 and picoquic clients and the client against picoquic, and the
runner traced the path and connection ID change. The server failed against the quic-go client,
which did not move to the preferred address, and the client failed against the ngtcp2 server,
whose first packet from its preferred address carries no PATH_CHALLENGE.
`v2` is `supported` in both roles from the
[2026-12-11 v2 run](https://github.com/mahmoudimus/MicroProxy/blob/main/quic-interop/results/2026-12-11-v2.json):
it passed against ngtcp2, picoquic and aioquic, and each pcap shows the client starting in v1 and
the server moving the connection to v2.

The
[2026-12-11 pre-feature baseline](https://github.com/mahmoudimus/MicroProxy/blob/main/quic-interop/results/2026-12-11-baseline.json)
(source `92c49ef2`, before F1 to F6 and before `EndpointFiles` wrote client downloads `rw-r--r--`)
ran all 22 functional cases in both roles against aioquic and quic-go (88 pairs: 33 passed, 42
failed, 11 unsupported, 2 invalid from concurrent-runner interference whose locked reruns passed
5/5). In that baseline, every unprivileged client download that completed failed the runner's file check
with `EACCES` (mode `0600` files owned by container root; diagnostic root-runner runs separated
that defect from protocol behavior), the server failed `rebind-port` (6/6 quic-go, 4/6 aioquic)
and `rebind-addr` (5/6 quic-go, 3/6 aioquic), and the client failed `amplificationlimit` against
quic-go (6/6 unprivileged: 5/6 `QuicConnectionException: timed out` and 1/6 `EACCES`; 4/6 root
diagnostic, all `QuicConnectionException: timed out`) and intermittently failed `rebind-addr`
against quic-go (1/6 root diagnostic).

Because that baseline predates F1 to F6 and records those failures, it does not close F7.
`unsupported`: `ecn`. `unverified` (owned by #116 F7, awaiting a clean post-feature full matrix):
multiplexing, longrtt, amplificationlimit, blackhole, handshakeloss, transferloss,
handshakecorruption, transfercorruption, rebind-port and rebind-addr. F7 closes only once a
post-feature full functional matrix passes and all 17 remaining `MUST` and `promised-optional`
ledger gaps (seven `MUST` rows: `rfc9000.address-validation.retry`,
`rfc9000.handshake.crypto-buffering`, `rfc9000.streams.state-errors`, `rfc9001.key-update-error`,
`rfc9001.keys.aead-limits`, `vn.client.vn-packet` and `vn.v2.version-information`; plus the 10
`unverified` `runner.*` rows) are resolved under `scripts/security/check_quic_release.py --require-resolved`. These are local
runs of the upstream runner, not results from the public interop service. The
[endpoint guide](https://github.com/mahmoudimus/MicroProxy/blob/main/quic-interop/README.md)
describes the adapter.

## Provenance

- [PR #114](https://github.com/mahmoudimus/MicroProxy/pull/114), the QUIC interop endpoint and
  baseline implementation, merged on 2026-10-30 as `67777e80`.
- The
  [2026-10-28 local run](https://github.com/mahmoudimus/MicroProxy/blob/main/quic-interop/results/2026-10-28.json)
  used source `f18f94f0`, a commit of PR #114, and the published image
  `mahmoudimus/microproxy-quic-interop:f18f94f04ead`. Its digest is
  `sha256:823b3748071eb3f653357e9b476a3ec254fb7f3d95bb0cabd1951432efa59cdf`, which remained
  `:latest` on 2026-12-11.
- The
  [2026-12-11 pre-feature baseline](https://github.com/mahmoudimus/MicroProxy/blob/main/quic-interop/results/2026-12-11-baseline.json)
  ran all 22 functional cases against aioquic and quic-go on an unpublished local build of source
  `92c49ef2` (`sha256:400b272cd1a599666e3b7080d373aab18788673c795bfbe93c3d823a2bb6c2cc`), before
  F1 to F6.
- The
  [2026-12-11 connectionmigration run](https://github.com/mahmoudimus/MicroProxy/blob/main/quic-interop/results/2026-12-11-connectionmigration.json)
  ran `connectionmigration` in both roles on an unpublished local build of source `b73a432f`
  (`sha256:16b1c22b23d6ffb2e9efb1e6a9afa77dd79120ddc6707cd4466996c5e80c5ddd`).
- The
  [2026-12-11 v2 run](https://github.com/mahmoudimus/MicroProxy/blob/main/quic-interop/results/2026-12-11-v2.json)
  ran `v2` in both roles on an unpublished local build of source `90563f0b`
  (`sha256:205c9f92ddacffe37a2aaaee64a4073e6cb5cb0b06e4b7998afa87c81ddab0a8`), binding every attempt
  to its container image IDs.
- No post-feature release image or full post-feature functional matrix has been run or published
  yet; F7 tracks both.

## Checking the ledger

```console
$ python3 scripts/security/check_quic_coverage.py
$ python3 -m unittest discover -s scripts/security -p 'test_quic_coverage.py' -v
$ python3 -m unittest discover -s scripts/security -p 'test_quic_release.py' -v
```

CI's `quic-coverage` job runs all three. The row schema, reference rules and release gate are in the
[endpoint guide](https://github.com/mahmoudimus/MicroProxy/blob/main/quic-interop/README.md#coverage-ledger).
The [QUIC implementation plan](../project/2026-10-28-quic-feature-completion.md) lists the work
(F1 to F7) that moves these rows.
