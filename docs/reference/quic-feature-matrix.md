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
None is left: #258 (F7 release assurance, split from #116) closed the last 11. Current ledger
totals (126 rows): 124 `supported`, 0 `partial`, 1 `unsupported`, 1 `unverified`.
`python3 scripts/security/check_quic_coverage.py` checks that every cited class, method and test
exists. It does not run the tests or judge whether they prove the requirement.

## Transport (RFC 9000)

Supported: stream IDs and send/receive states (including automatic `RESET_STREAM` on
`STOP_SENDING` in `Ready` and `Send`, `rfc9000.streams.state-errors`), out-of-order CRYPTO
buffering limits (`rfc9000.handshake.crypto-buffering`), flow control and stream limits, the
connection ID lifecycle, transport parameters and connection ID authentication, address validation
with `NEW_TOKEN` and Retry (including discarding wrong-version, duplicate and post-Initial Retry
packets, `rfc9000.address-validation.retry`), path validation, idle timeout, immediate close,
stateless reset, frame and packet codecs, coalescing, ACK generation, retransmission, Initial
padding and DPLPMTUD. Rows: `rfc9000.*`, `migration.*`.

| Gap | Role | Level | Status | Detail |
|---|---|---|---|---|
| `rfc9000.packets.spin-bit` | both | MAY | `unverified` | Only the header codec is tested |

## Version negotiation (RFC 9000, 9368, 9369)

The ledger keeps three things apart. Client following of a compatible version is
`vn.client.compatible-follow`. Server selection is `vn.server.selection`. The restart after an
incompatible Version Negotiation packet is `vn.client.restart`.

Supported: the server's Version Negotiation packet (`vn.server.vn-packet`), how the client handles
one (`vn.client.vn-packet`, including CID-echo validation and discarding Version Negotiation
packets after a valid Retry or authenticated packet) and v2's packet format and keys
(`rfc9369.packet-format`, `rfc9369.cryptography`). A forced v2 handshake is not evidence of
compatible negotiation.
With `ServerConfig.Builder.compatibleVersionNegotiation` on (off by default), the server moves a
client to a compatible version it offered (`vn.server.selection`) and sends and checks
`version_information` (`vn.server.version-information`). Session tickets and Retry and NEW_TOKEN
tokens count only in the QUIC version they were issued in, on both sides and with negotiation on or
off (`vn.v2.tickets-and-tokens`).
A client that offers versions, through `ClientConfig.Builder.compatibleVersions` or a transport
parameter profile, follows the server to one of them once (`vn.client.compatible-follow`) and checks
the server's `version_information` (`vn.client.downgrade-validation`). Any endpoint with version 2 in
`EndpointConfig.supportedVersions` (the default) sends, processes and validates `version_information`
in both roles, on version 1 connections too (`vn.v2.version-information`); a client using a captured
transport parameter profile sends the profile's bytes unchanged. With
`ClientConfig.Builder.versionNegotiationRestart` on (off by default), a Version Negotiation packet
leads to one new attempt in a version both sides support (`vn.client.restart`).

## TLS and packet protection (RFC 9001)

Supported: CRYPTO frames per encryption level, TLS 1.3 only, ALPN, the transport parameters
extension, peer authentication and the local acceptance policy (`rfc9001.tls-acceptance`),
HelloRetryRequest, session resumption, 0-RTT acceptance, rejection, configuration checks and
anti-replay, Initial secrets and AEAD and header protection against the RFC vectors, AEAD
confidentiality and integrity limits (`rfc9001.keys.aead-limits`, closing with
`CONNECTION_CLOSE(AEAD_LIMIT_REACHED)` and processing no further packets), key discard, key update
and premature-update rejection (`rfc9001.key-update-error`, `KEY_UPDATE_ERROR`), and the Retry
integrity tag computation (`rfc9001.retry.integrity-tag`). All RFC 9001 rows (`rfc9001.*`) are
`supported`.

## Recovery and congestion control (RFC 9002)

Supported: RTT estimation, loss detection by packet and time thresholds, PTO and probes
(including a padded 1-RTT probe coalesced behind the Handshake probe in both datagrams of an
unconfirmed client's Handshake PTO, `rfc9002.pto`), key and space discard, NewReno and CUBIC (the default), persistent congestion,
pacing and the application-limited rule. BBR is experimental and outside the baseline. Rows:
`rfc9002.*`.

## ECN capability boundary

Supported end to end across sans-I/O recovery and the optional FFM UDP socket backend (`ecn.sans-io`,
`ecn.socket-marking`, `ecn.socket-reading`, `runner.ecn`, all `supported`, closing #257):

- **Sans-I/O recovery** (`ecn.sans-io`). `Transmit` carries the per-datagram ECN codepoint (`ECT(0)`,
  codepoint 2, while ECN is active), `SentPacket` tracks `ecnMarked` and path generation, and
  `Recovery` validates peer `ACK_ECN` deltas per path, triggers RFC 9002 section 7.1 congestion
  events on `CE`, disables ECN on bleaching, `ECT(1)` corruption, missing ECN counts, or PTO
  blackhole fallback (after 2 unvalidated or 3 validated PTOs), preserves ECN on early 1-RTT
  packets buffered before `Handshake` `Finished`, and re-arms ECN validation on migrated paths.
- **Per-datagram socket marking and reading** (`ecn.socket-marking`, `ecn.socket-reading`).
  `EcnDatagramSocket` uses `java.lang.foreign` (FFM) POSIX `sendmsg` (`IP_TOS` / `IPV6_TCLASS`,
  including `IP_TOS` for IPv4-mapped targets on Linux dual-stack `AF_INET6` sockets) and `recvmsg`
  (`IP_RECVTOS` / `IPV6_RECVTCLASS`) on 64-bit Linux (`x86_64`/`aarch64`) and macOS
  (`arm64`/`x86_64`) across JDK 21 and JDK 25+, adding zero Maven or JNI binary dependencies.
  Because marking is per datagram, disabling ECN on one bleached path leaves sibling connections on
  a shared `QuicServer` socket marking `ECT(0)`. Inbound ECN is also preserved across
  `QuicServer.DatagramFilter` hold and `inject`.
- **Pure-Java fallback**. On other operating systems, when FFM native access is unavailable, or
  when `EndpointConfig.Builder.ecnSocket(false)` (or `-Dio.github.mahmoudimus.quic.ecnSocket=false`)
  is set, `EndpointDriver` falls back transparently to `DatagramChannel` with outbound ECN off and
  inbound ECN reported as `0`.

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

Supported, off by default as an opt-in extension: the RESET_STREAM_AT frame and the `reset_stream_at` parameter, their
memory for 0-RTT, reliable delivery of the prefix (the sender keeps and retransmits it, the
receiver reads it before the reset) and the application API `QuicStream.resetAt(errorCode,
reliableSize)`. `TransportConfig.Builder.resetStreamAt(true)` advertises the parameter; the
Firefox 159 client profile always sends it. Rows: `reset-stream-at.api`, `.frame`,
`.reliable-delivery`, `.transport-parameter`, `.zero-rtt-memory` and `.peer-interop`, all
`promised-optional`. The runner has no case for it, so `.peer-interop` cites a separate fixture:
`AioquicInteropTest` exchanges RESET_STREAM_AT with aioquic 1.9.3, an independent implementation,
in both roles and both directions, and a Java client sends RESET_STREAM to an aioquic server
without the parameter. IANA registered the frame and the parameter as permanent; the parameter
stays off by default (#268).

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
`ecn` is `supported` in both roles from the
[2026-12-11 ecn run](https://github.com/mahmoudimus/MicroProxy/blob/main/quic-interop/results/2026-12-11-ecn.json):
it passed 3/3 in each role against ngtcp2 (`ECT(0)`) and picoquic (`ECT(1)`) and 3/3 in MicroProxy
self-interop (the pinned aioquic and quic-go images exit 127), with `tshark` confirming ECN-marked
UDP packets and decrypted `ACK_ECN` frames in both directions.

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

That baseline predates F1 to F6. The post-feature release image (source `fc71d87c`, published as
`mahmoudimus/microproxy-quic-interop@sha256:2c4c204222a4f6c50ded8d00cfb25fbe68bc7e8e53adaad8f8c35adb0fbcba82`)
closes the remaining 10 runner rows (multiplexing, longrtt, amplificationlimit, blackhole,
handshakeloss, transferloss, handshakecorruption, transfercorruption, rebind-port and rebind-addr):

- The
  [2026-12-12 matrix](https://github.com/mahmoudimus/MicroProxy/blob/main/quic-interop/results/2026-12-12-matrix.json)
  ran all 22 functional cases in both roles against picoquic, ngtcp2, aioquic and quic-go (176
  cells: 159 passed, 8 unsupported by the peer, 9 failed), with two more attempts of each
  failure. Seven failures passed both repeats: the server's `rebind-port` and `rebind-addr`
  against picoquic, ngtcp2 and aioquic, and the client's `handshakeloss` against quic-go. They
  were faults of the library, fixed after that image was built (#278, #279); the repeats ran the
  failed cases alone. The other two failed
  all three attempts and are not faults of the endpoint, as in the 2026-12-11 connectionmigration
  run: `connectionmigration` against the ngtcp2 server and the quic-go client. The
  [endpoint's README](https://github.com/mahmoudimus/MicroProxy/blob/main/quic-interop/README.md#recorded-local-runner-results)
  gives the cause of each.
- The
  [2026-12-13 release run](https://github.com/mahmoudimus/MicroProxy/blob/main/quic-interop/results/2026-12-13-release.json)
  passed all 22 cases in both roles against picoquic (44 of 44).

The current release image has the fixes for those seven failures (source `3a4595a9`, published as
`mahmoudimus/microproxy-quic-interop@sha256:f5081b0eaad04fd689ca29e0925ed0e10ba32d3e5390d5b2d2b5c0ff41eb2389`).
It ran with a newer runner, whose `v2` case also checks `version_information`, and newer peer images:

- The
  [2026-12-24 matrix](https://github.com/mahmoudimus/MicroProxy/blob/main/quic-interop/results/2026-12-24-matrix.json)
  ran the same 176 cells: 166 passed, 8 unsupported by the peer, 2 failed. The two are
  `connectionmigration` against the ngtcp2 server and the quic-go client, all three attempts each, for
  the same reasons as before.
- The
  [2026-12-24 release run](https://github.com/mahmoudimus/MicroProxy/blob/main/quic-interop/results/2026-12-24-release.json)
  passed all 22 cases in both roles against picoquic (44 of 44). The release manifest
  [`quic-interop/release.json`](https://github.com/mahmoudimus/MicroProxy/blob/main/quic-interop/release.json)
  binds it to the source and image; the `quic-release.yml` workflow checks it with
  `scripts/security/check_quic_release.py --require-resolved` when it changes. That gate covers
  picoquic only.

These are local runs of the upstream runner, not results from the public interop service. The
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
- [PR #252](https://github.com/mahmoudimus/MicroProxy/pull/252) (`d250e190`) closed six `MUST`
  ledger gaps (`rfc9000.address-validation.retry`, `rfc9000.handshake.crypto-buffering`,
  `rfc9000.streams.state-errors`, `rfc9001.key-update-error`, `rfc9001.keys.aead-limits`,
  `vn.client.vn-packet`) and the unconfirmed Handshake-PTO rebind deadlock, leaving
  `vn.v2.version-information` as the only remaining `MUST` gap.
- [PR #263](https://github.com/mahmoudimus/MicroProxy/pull/263) (`fc71d87c`) made
  `version_information` the default for v2-capable endpoints and fixed four runner failures a
  pre-release matrix found, from three causes (0-RTT coalescing for `zerortt` against quic-go,
  multi-token `PATH_RESPONSE` for `rebind-port` and `rebind-addr` against ngtcp2, sim readiness
  polling for `rebind-addr` against picoquic). Its image was published as `:fc71d87c7bab` and,
  until the next release, `:latest`
  (`sha256:2c4c204222a4f6c50ded8d00cfb25fbe68bc7e8e53adaad8f8c35adb0fbcba82`) and measured in the 2026-12-12 matrix and the
  2026-12-13 release run. The runner registration on the fork branch
  [`diff/add-microproxy-quic`](https://github.com/mahmoudimus/quic-interop-runner/commit/c1e8d05a34959440cea1dbf1812722383d62516d) records that digest.
- [PR #278](https://github.com/mahmoudimus/MicroProxy/pull/278) and
  [PR #279](https://github.com/mahmoudimus/MicroProxy/pull/279) fixed the seven failures of the
  2026-12-12 matrix that were the library's. The image of `3a4595a9`, published as
  `:3a4595a9d578` and `:latest`
  (`sha256:f5081b0eaad04fd689ca29e0925ed0e10ba32d3e5390d5b2d2b5c0ff41eb2389`), has
  them, and was measured in the 2026-12-24 matrix and release run.

## Checking the ledger

```console
$ python3 scripts/security/check_quic_coverage.py
$ python3 -m unittest discover -s scripts/security -p 'test_quic_coverage.py' -v
$ python3 -m unittest discover -s scripts/security -p 'test_quic_release.py' -v
$ python3 scripts/security/check_quic_release.py --manifest quic-interop/release.json --require-resolved
```

CI's `quic-coverage` job runs the first three; `quic-release.yml` runs the fourth when the release
manifest or its result file changes. The row schema, reference rules and release gate are in the
[endpoint guide](https://github.com/mahmoudimus/MicroProxy/blob/main/quic-interop/README.md#coverage-ledger).
The [QUIC implementation plan](../project/2026-10-28-quic-feature-completion.md) lists the work
(F1 to F7) that moves these rows.
