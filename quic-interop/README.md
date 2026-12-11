# QUIC Interop Runner endpoint

This optional application exposes MicroProxy's QUIC library as the file server and
client required by the [QUIC Interop Runner](https://github.com/quic-interop/quic-interop-runner).
It uses `hq-interop` (HTTP/0.9 over QUIC) and `h3` for the HTTP/3 case. It does not
participate in proxy routing or change browser profiles.

## Protocol scope

The library implements QUIC v1 and direct v2, TLS 1.3, bidirectional/unidirectional
streams, Retry, AES-128-GCM/AES-256-GCM/ChaCha20-Poly1305, key updates, ticket
resumption, 0-RTT, DATAGRAM, and client/server migration machinery. Stream priority
scheduling is exposed through the sans-I/O `Connection` API, not the blocking facade.

Basic Version Negotiation includes server responses and client version-mismatch
detection, without automatic retry. The library also has partial client-side
RFC 9368 compatible-version following and chosen-version validation. Complete
client/server conformance and the adapter's `v2` case remain unverified;
direct v2 alone does not satisfy that test. Reliable stream resets with partial
delivery are absent.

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
| `connectionmigration` | yes | yes | Server advertises a preferred address on its own host; the runner sends the client `transfer`, and the client follows preferred addresses in every case |
| `v2`, unknown cases/roles | unsupported | unsupported | Exit 127 before configuration or network setup; library version negotiation is partial |

For `connectionmigration` the server advertises a preferred address (RFC 9000
section 9.6) on the addresses it finds on its own interfaces at startup: the
first IPv4 and IPv6 address that is not loopback, link-local, wildcard or
multicast, or the bound address for a server bound to one. `QuicServer` binds
each on an ephemeral port and advertises that port, so the preferred path
differs from the handshake path even on the same address; the runner's trace
check treats such a port-only change as a new path. In the
[2026-12-11 manifest](results/2026-12-11-connectionmigration.json) the client
passed against picoquic. The server fails against ngtcp2 and picoquic: the
runner requires a PATH_CHALLENGE in the server's first packet on the new path,
and the library's server answers the client's probe without validating the
preferred path. Against ngtcp2 the client run fails the same check on the
ngtcp2 server's packets, and the quic-go client does not follow preferred
addresses.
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
those earlier passes are excluded from the 22-case final-image count. The complete
loss/corruption/measurement matrix has not been rerun here. Logs, packet captures
and test traffic secrets remain outside the repository.

The [2026-12-11 baseline manifest](results/2026-12-11-baseline.json) records all 22
functional runner cases in both roles against both peers for a later source revision,
with every failure, its cause, the repetition counts and the cases left unrepeated
with the reason. An attempt disturbed by another runner on the same host is
recorded as `invalid` (the runner's own label is kept in `runner_result`) and is
not counted as a pass, failure or unsupported case. `test_result_manifests.py`
checks every manifest in `results/` against the 2026-10-28 keys and types, and
checks that counts, repetition summaries, exemptions and evidence copies agree
with the recorded attempts.

## Build and run

From the repository root, with JDK 21 and Maven:

```sh
mvn --batch-mode -Pinterop -pl quic-interop -am verify
python3 -m unittest discover -s quic-interop -p 'test_*.py' -v
docker build --platform linux/amd64 -f quic-interop/Dockerfile \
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
