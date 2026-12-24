# QUIC Interop Runner endpoint

This optional application exposes MicroProxy's QUIC library as the file server and
client required by the [QUIC Interop Runner](https://github.com/quic-interop/quic-interop-runner).
It uses `hq-interop` (HTTP/0.9 over QUIC) and `h3` for the HTTP/3 case. It does not
participate in proxy routing or change browser profiles.

## Protocol scope

The library implements QUIC v1 and direct v2, TLS 1.3, bidirectional/unidirectional
streams, Retry, AES-128-GCM/AES-256-GCM/ChaCha20-Poly1305, key updates, ticket
resumption, 0-RTT, DATAGRAM, and client/server migration machinery. Stream send
priorities are exposed on the sans-I/O `Connection` and on the blocking `QuicStream`.

Basic Version Negotiation includes server responses and client version-mismatch
detection; a client restarts once after a Version Negotiation packet only with
`ClientConfig.Builder.versionNegotiationRestart` on. The library implements
RFC 9368 compatible-version following and chosen-version validation on the
client (`ClientConfig.Builder.compatibleVersions`), compatible version
selection and client-version validation on the server
(`ServerConfig.Builder.compatibleVersionNegotiation`), and per-version session
tickets and Retry/NEW_TOKEN tokens in both roles (RFC 9369 section 5). Both roles
send and validate `version_information` whenever version 2 is supported, which
it is by default (RFC 9369 section 4, `vn.v2.version-information`). The adapter's `v2` case
negotiates from v1 to v2 in both roles; direct v2 alone does not satisfy that test. Reliable stream resets with partial
delivery (RESET_STREAM_AT) are implemented in the library, off by default; the
endpoint does not advertise them and the runner has no case for them.

| Endpoint TESTCASE | Client | Server | Behavior |
|---|---|---|---|
| `handshake` | yes | yes | Verified certificate/hostname, file download |
| `transfer` | yes | yes | Concurrent request streams, small flow-control windows |
| `retry` | yes | yes | Server requires Retry |
| `chacha20` | yes | yes | Restrict TLS cipher selection |
| `keyupdate` | yes | unsupported | Client initiates update; runner uses `transfer` for server |
| `multiconnect` | yes | yes | Separate connection per request |
| `resumption`, `zerortt` | yes | yes | First connection obtains ticket, second resumes; 0-RTT uses early connection API |
| `http3` | yes | yes | Static QPACK, control stream, framed file response |
| `rebind-port`, `rebind-addr` | yes | yes | Ordinary transfer; runner normally sends `transfer` and mutates the network |
| `connectionmigration` | yes | yes | The server advertises a preferred address and validates the path from it; the runner sends the client `transfer`, and the client follows preferred addresses in every case |
| `v2` | yes | yes | Client starts in version 1 and offers version 2; server negotiates compatibly (RFC 9368) with version 2 preferred; other cases never leave version 1. Passed in both roles against ngtcp2, picoquic and aioquic, with pcap evidence ([2026-12-11 manifest](results/2026-12-11-v2.json)) |
| `ecn` | yes | yes | Per-datagram `ECT(0)` marking and inbound ECN reading via FFM `sendmsg`/`recvmsg` (`--enable-native-access=ALL-UNNAMED`) with `ACK_ECN` feedback. Passed 3/3 in both roles against ngtcp2 and picoquic plus self-interop ([2026-12-11 manifest](results/2026-12-11-ecn.json)) |
| Unknown cases/roles | unsupported | unsupported | Exit 127 before configuration or network setup |

For the server's `connectionmigration` case the adapter advertises the first
IPv4 and IPv6 interface address that is not loopback, link-local, wildcard or
multicast (or the bound address), each on an ephemeral port that `QuicServer`
binds, so the preferred path differs even on the same address; the runner's
trace check treats a port-only change as a new path. The server validates the
path from its preferred address before it sends from there (RFC 9000 section
9.6.2), so its first packet on that path carries the PATH_CHALLENGE the runner
requires. In the [2026-12-11 manifest](results/2026-12-11-connectionmigration.json)
the server passed against the ngtcp2 and picoquic clients and the client
against picoquic, with an unprivileged runner. The server failed against the
quic-go client, which did not move to the preferred address, and the client
against the ngtcp2 server, whose first packet from its preferred address has no
PATH_CHALLENGE. The manifest keeps the earlier client-only image's runs and the
server runs that failed before the library validated that path. Downloads are written `rw-r--r--` so such a
runner can read the files the endpoint writes as root.
For the tiny `zerortt` transfers, the client disables MTU discovery: padded MTU
probes alone otherwise exceed the runner's 1-RTT byte ceiling. Request bytes are
queued before response tasks and filesystem work so they can leave as early data.
The runner maps other scenarios (loss, corruption, multiplexing, amplification,
rebinding) onto these endpoint TESTCASE values. Endpoint support is not itself a
passing result. The upstream runner checks downloaded bytes and packet traces.
Interoperability results are separate from [security assurance](../docs/formal-security.md).

## Recorded local runner results

The [2026-10-28 result manifest](results/2026-10-28.json) records the source revision,
image digest, peer/simulator pins and raw result hashes. All 22 selected test/role
pairs passed: nine cases in each direction against aioquic (handshake, transfer,
ChaCha20, Retry, resumption, 0-RTT, key update, HTTP/3, IPv6), plus handshake and
transfer in each direction against quic-go. These were local executions of the
upstream runner; they are not results from the public testing service.

An earlier bringup run passed multiplexing and port/address rebinding, but failed
the 0-RTT byte ceiling. The adapter fix and the successful replay are recorded;
those earlier passes are excluded from the 22-case final-image count. The 2026-10-28
manifest did not run the loss/corruption/measurement cases. Logs, packet captures
and test traffic secrets remain outside the repository.

The [2026-12-11 baseline manifest](results/2026-12-11-baseline.json) records all 22
functional runner cases in both roles against aioquic and quic-go for pre-feature
`main` (`92c49ef2`, before #116 F1-F6 and before the `EndpointFiles` `rw-r--r--`
download permission fix), with every failure (including unprivileged client `EACCES`,
server `rebind-port`/`rebind-addr`, and client `amplificationlimit` against quic-go),
its cause, the repetition counts and the cases left unrepeated with the reason.
Two post-feature case-scoped manifests record the new adapter cases on unpublished
local images: [2026-12-11 connectionmigration](results/2026-12-11-connectionmigration.json)
(`b73a432f`) and [2026-12-11 v2](results/2026-12-11-v2.json) (`90563f0b`). None of the
2026-12-11 manifests is a published image. The post-feature release (#258, split from
#116 F7) is recorded in two files, both for source `fc71d87c` and the published image
`mahmoudimus/microproxy-quic-interop@sha256:2c4c204222a4f6c50ded8d00cfb25fbe68bc7e8e53adaad8f8c35adb0fbcba82`
(tags `:fc71d87c7bab` and `:latest`). [2026-12-12 matrix](results/2026-12-12-matrix.json)
holds all 22 functional cases in both roles against picoquic, ngtcp2, aioquic and quic-go
(176 cells: 159 passed, 8 unsupported by the peer, 9 failed), with two more attempts of
each failure. Seven of those failures passed both repeats: the server's `rebind-port` and
`rebind-addr` against picoquic, ngtcp2 and aioquic, and the client's `handshakeloss` against quic-go.
They were faults of the library, fixed after this image was built. The file's `observed_failures`
predates the diagnosis:

- `rebind-port` and `rebind-addr`: the simulator's first rebinding, one second in, came after the
  client's first Initial and before the server's first flight reached the client. The server ignored
  the client's new address until its handshake ended, so the connection stalled (fixed in #279). The
  runner can still fail such an attempt though the download completes: it wants a PATH_CHALLENGE in
  the server's first packet to the new address, which is then an Initial, where the frame is not
  allowed.
- `handshakeloss`: each probe timeout sent the client's Finished once, and the simulator dropped the
  three copies sent before the server gave up on the handshake (fixed in #278: each sends it twice).

The other two failed all three attempts, `connectionmigration` against the ngtcp2 server and the
quic-go client, and are not faults of the endpoint. The ngtcp2 server answers the client's probe of
its preferred address with a PATH_RESPONSE and sends its own PATH_CHALLENGE one packet later, while
the runner wants the PATH_CHALLENGE in the first. The quic-go client receives the preferred address
and stays on the original one; RFC 9000 section 9.6.1 recommends the move but does not require it.
`:latest` was moved to this image before these runs.
[2026-12-13 release](results/2026-12-13-release.json) is that image's picoquic run, 44 of 44 passed.

The current release has both fixes. It is built from source `3a4595a9` and published as
`mahmoudimus/microproxy-quic-interop@sha256:f5081b0eaad04fd689ca29e0925ed0e10ba32d3e5390d5b2d2b5c0ff41eb2389`
(tags `:3a4595a9d578` and `:latest`), and it ran with a newer runner (`1458e18e`, whose `v2` case also
checks `version_information`) and the peer images of that day; only picoquic's was still the same.
[2026-12-24 matrix](results/2026-12-24-matrix.json) holds the same 176 cells: 166 passed, 8 are
unsupported by the peer, and the two `connectionmigration` cells above failed all three attempts, for
the same reasons. [2026-12-24 release](results/2026-12-24-release.json) is the picoquic run, 44 of 44
passed, that [`release.json`](release.json) binds. These runs came first; the image was then
published unchanged from its OCI archive.

An attempt disturbed by another runner on the same host is
recorded as `invalid` (the runner's own label is kept in `runner_result`) and is
not counted as a pass, failure or unsupported case. `test_result_manifests.py`
checks every manifest in `results/` against the 2026-10-28 keys and types, and
checks that counts, repetition summaries, exemptions and evidence copies agree
with the recorded attempts. Every manifest but the 2026-10-28, 2026-12-11 baseline
and 2026-12-11 connectionmigration ones must also bind each
attempt to the images that ran: it names MicroProxy's image by digest in
`image_reference`, and each attempt's `containers` records, for the sim, server
and client containers the runner created, the digest reference given, the image
ID and a creation time inside the attempt's `attempt_window_epoch`.

## Build and run

From the repository root, with JDK 21 and Maven:

```sh
mvn --batch-mode -Pinterop -pl quic-interop -am verify
python3 -m unittest discover -s quic-interop -p 'test_*.py' -v
docker build --platform linux/amd64 --provenance=false -f quic-interop/Dockerfile \
  --build-arg SOURCE_REVISION="$(git rev-parse HEAD)" \
  -t mahmoudimus/microproxy-quic-interop:local .
```

The default reactor excludes this module. The shaded jar is
`quic-interop/target/quic-interop.jar`. The Dockerfile pins base images and uses the
official simulator endpoint's routing setup. Its build context allowlist excludes
the checkout's history, tests, local files and generated artifacts.

The [runner contract](https://github.com/quic-interop/quic-interop-runner/blob/master/quic.md)
supplies `ROLE`, `TESTCASE`, `REQUESTS`, `/certs`, `/www`, `/downloads`,
`SSLKEYLOGFILE` and `QLOGDIR`. Both SEC1 EC and PKCS#8 private keys are accepted.
Files are constrained to their roots, symlinks/traversal are rejected, and client
downloads are published atomically after stream completion. Key logs and qlogs
contain test connection secrets; retain them with the test evidence, not in Git.

For direct local smoke tests only, `MICROPROXY_INTEROP_SKIP_SETUP=1` bypasses the
simulator routing setup. `PORT`, `CERTS`, `WWW`, and `DOWNLOADS` allow temporary
local fixtures; the standard container defaults are used by the upstream runner.

In a clone of the runner, add the `microproxy` entry from the registration PR to
`implementations_quic.json`, install its requirements and tshark >= 4.5, then run:

```sh
python run.py -s aioquic -c microproxy -t handshake,transfer \
  -r microproxy=mahmoudimus/microproxy-quic-interop:local \
  -l logs-client -j client-results.json
python run.py -s microproxy -c aioquic -t handshake,transfer \
  -r microproxy=mahmoudimus/microproxy-quic-interop:local \
  -l logs-server -j server-results.json
```

The endpoint CI builds and tests the optional module and image; it does not claim
the upstream simulator matrix runs in CI. Public images are manually published
from a tested revision. Update `latest` only after repeating both-role runner
checks, and keep the revision tag and immutable image digest with the results.
The runner registration lives on the fork branch
[`diff/add-microproxy-quic`](https://github.com/mahmoudimus/quic-interop-runner/commit/c1e8d05a34959440cea1dbf1812722383d62516d), which names
`:latest` and records the digest it pointed at.

## Coverage ledger

[`coverage.json`](coverage.json) records, per requirement of the baseline standards (RFC 9000,
9001, 9002, 9368, 9369, 9221 and draft-ietf-quic-reliable-stream-reset-11), the code that
implements it, the tests that exercise it, its status and the issue that owns any gap. The
[QUIC feature matrix](../docs/reference/quic-feature-matrix.md) summarizes it by area. Check it with:

```sh
python3 scripts/security/check_quic_coverage.py
python3 -m unittest discover -s scripts/security -p 'test_quic_coverage.py' -v
```

The CI job `quic-coverage` runs both. The schema is `microproxy.quic-coverage/1`: an object
with `schema`, an optional `description` and `rows`, sorted by `id`. Each row has exactly:

| Key | Value |
|---|---|
| `id` | Unique dotted lowercase name, such as `rfc9001.retry.integrity-tag` |
| `standard` | `RFC9000`, `RFC9001`, `RFC9002`, `RFC9368`, `RFC9369`, `RFC9221`, `draft-ietf-quic-reliable-stream-reset-11` or `out-of-baseline` |
| `standard_section` | Section number(s) in that standard, a non-empty string |
| `role` | `client`, `server` or `both` |
| `requirement_level` | `MUST`, `SHOULD`, `MAY`, `promised-optional` or `out-of-baseline` (required when `standard` is `out-of-baseline`) |
| `implementation` | List of `path#Symbol` references |
| `tests` | List of `path#method` references |
| `status` | `supported`, `partial`, `unsupported` or `unverified` |
| `issue` | Issue number, or `null` |
| `notes` | String |

A reference's path must be a Java or Python source file that Git tracks, relative to the
repository root, and the name after `#` must be declared in it: a type, method, field or enum
constant directly in a Java type body (anonymous classes included), or a Python function, class
or module- or class-level name. A name that only appears in a comment, a string, a call, a local
variable or a parameter does not count, and neither does a constructor (cite its type). A `tests`
reference must be a test source: a Java file under `src/test/` or a Python `test_*.py` or
`*_test.py` file. A `supported` row cites at least one implementation and one test. Any other
status on a `MUST` or `promised-optional` row needs an `issue`. The checker confirms that the
cited evidence exists, not that the tests prove the requirement.

## Release gate

A release of the interop image is described by a manifest (schema `microproxy.quic-release/1`)
that binds the tested source revision to the image, the baseline standards, the pinned runner
and peers, the recorded runner results and the coverage ledger. Check one with:

```sh
python3 scripts/security/check_quic_release.py --manifest PATH [--require-resolved]
python3 -m unittest discover -s scripts/security -p 'test_quic_release.py' -v
```

The CI job `quic-coverage` runs the tests. The workflow `quic-release.yml` checks the committed
manifest, [`release.json`](release.json), with `--require-resolved` whenever the manifest or the
result file it binds changes: the gate requires the checkout's image sources and coverage ledger to
equal the release's, so it describes a release, not every later commit. A new release regenerates
both. The manifest requires every functional case in both roles against picoquic; picoquic and
ngtcp2 are the pinned peers that implement all 22, and picoquic is the one with no repeatable
failure. The other peers' results are in the 2026-12-12 matrix and are not part of the gate. The
manifest is an object with exactly these keys (`description` is optional):

| Key | Value |
|---|---|
| `schema` | `microproxy.quic-release/1` |
| `source_commit` | 40-hex commit the image was built from and the results were run on |
| `source_paths` | Repository-relative files or directories that make up the image; they must cover `quic-interop/Dockerfile`, `quic-interop/Dockerfile.dockerignore` and everything the Dockerfile copies: `pom.xml`, the `pom.xml` of `zstd-decoder`, `zstd-encoder`, `http2-codec`, `http3-codec`, `quic`, `microproxy`, `microproxy-otel`, `microproxy-starlark` and `quic-interop`, `quic/src/main`, `http3-codec/src/main`, `quic-interop/src/main` and `quic-interop/run_endpoint.sh` |
| `source_sha256` | sha256 over `path NUL sha256(content) LF` for every file under `source_paths` at `source_commit`, sorted by path |
| `image` | `{"reference": ..., "digest": "sha256:..."}` |
| `standards` | Exactly the baseline revisions of the coverage ledger |
| `tools` | `runner_commit` (the runner the gate's functional case list comes from, `1458e18e271c55dae8acc972ee54714296b60c8f`) and `simulator` (image pinned by digest) |
| `peers` | Peer name to image pinned by digest, for every peer the matrix names |
| `coverage` | `{"path", "sha256"}` of the coverage ledger; the path must be `quic-interop/coverage.json` |
| `results` | `{"path", "sha256"}` of each result file, in the format of [`results/`](results/); an `invalid` attempt (one that did not measure the pair) is no result; a case named in a file's `unsupported_endpoint_cases` (`"<case>"`, or `"<case> as client"` or `"<case> as server"` for one role, optionally followed by ` (<reason>)`) counts as unsupported in its roles against every peer of that file's runs where no run records the case; a recorded failure stays a failure, and a recorded success contradicts the declaration |
| `matrix` | Required results: `case`, `role` (`client` or `server`, the endpoint's role), `peer` and `expect` (`succeeded` or `unsupported`); an `unsupported` entry also has `exit_code` 127, the owning `issue` and a `reason`. It lists each of the runner's 22 functional cases (`TESTCASES_QUIC`, not the measurements) in both roles against every peer of `peers`, and no other case |
| `unresolved_issues` | Exactly the issues that own a non-`supported` coverage row |

The gate fails when the checkout's files under `source_paths` (tracked or untracked, ignored or
not, because Docker copies ignored files too) differ from `source_commit`, or `source_sha256` does
not match them; when the matrix lacks a functional case in a role against a pinned peer, names a
case that is not one, or the manifest pins another runner; when a result file
differs from its recorded sha256 or names another source commit (stale), image digest, runner,
simulator or peer image; when a matrix entry has no recorded result, or any recorded result for it
differs from `expect` (a failure is never accepted as unsupported, a repeat that failed is not
hidden by one that passed, and exit 127 never satisfies a required success); when a result outside
the matrix failed or was unsupported; when a peer or tool is missing or unpinned, or a standard
revision is missing or wrong; and when the coverage ledger is not `quic-interop/coverage.json`,
fails its checker or its unresolved issues differ from `unresolved_issues`.
`--require-resolved` also fails while any `MUST` or
`promised-optional` coverage row is not `supported`. The gate does not run the runner or ask a
registry what an image tag points at. The 2026-10-28 results predate the current sources, so a
manifest built from them fails with source drift.
