# Building and testing

Build MicroProxy from source, run its test suites (unit, interop, conformance, DNSSEC), and cut
releases. Use this page when contributing code; documentation changes are described in [Writing
documentation](../CONTRIBUTING-DOCS.md).

## Building

```bash
mvn verify                      # every module, with the tests
mvn -pl microproxy test         # just the core
```

`microproxy-starlark` reuses the core's test helpers through its `tests` jar. The build needs
JDK 21 or newer, and runs the parser, WebSocket and SIMD tests a second time with the Vector API
module ([SIMD](../guides/performance.md#simd-optional)).

How a request flows through the proxy, which parts are HTTP/1-specific and how HTTP/2 streams run
the same exchange logic concurrently, is described in
[`microproxy/src/main/java/org/microproxy/impl/README.md`](https://github.com/mahmoudimus/MicroProxy/blob/main/microproxy/src/main/java/org/microproxy/impl/README.md).
`AllocationTest` fails if a small keep-alive request starts allocating much more than it does now.

The jars are compiled for Java 21 and are the same whichever JDK builds them. From Java 25 on, the core holds what a thread
knows of the request it serves in scoped values, which it reaches without naming them in the source. `mvn verify` checks
in the finished core and `-all` jars that this part is there and works (`JarCheck`), so a build that lost it fails, on JDK
21 too.

The JMH benchmarks against LittleProxy are a separate module built only with `-Pbench`; see
[Benchmarks against LittleProxy](benchmarks.md).

## Adding an option

The defaults are the safe ones, and a proxy warns at start of each setting that takes a protection away
([Settings that weaken a protection](../security.md#settings-that-weaken-a-protection)). So each option of the launcher is
judged when it is added. `LauncherOptionsJudgedTest` fails, with the option's name, until it is in one of three lists there:

| List | For an option |
|---|---|
| `weakening()` | with a value that takes a protection away: a check, a limit, a login. `SecurityWarnings` has to warn of that value, and the table in the security page to name it. |
| `BY_PURPOSE` | that opens, records or passes on something because that is what it is for. Its documentation says what. |
| `HARMLESS` | that adds a protection, or changes nothing an attacker gains by. |

## Releases

Releases are cut by [release-please](https://github.com/googleapis/release-please). It reads
[Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `feat!:`) on
`main` and keeps a release pull request open that bumps every `pom.xml`, the versions in the
README and the docs (the files listed in `release-please-config.json`) and `CHANGELOG.md`. Merging it tags `vX.Y.Z`, publishes a GitHub release with the jars
and their `SHA256SUMS` attached, and opens a follow-up pull request that moves `main` to the
next `-SNAPSHOT` version.

Starting with 0.1.1, the release workflow also publishes signed artifacts, sources, and Javadoc
to Maven Central under `io.github.mahmoudimus`. See [publishing setup and retries](../PUBLISHING.md)
for the required secrets and manual recovery command.

## Tests

The tests use JUnit 5, the JDK's `HttpClient` as the client, `com.sun.net.httpserver` as origin
servers, and raw sockets for wire-level checks. They cover proxying, filters, authentication,
CONNECT, MITM, chaining (HTTP, TLS, SOCKS4/5, fallback), timeouts, PROXY protocol, throttling,
lifecycle, the codec, certificate generation, the shared pool, WebSocket frames, access logs,
HTTP/2 (with the JDK's HTTP/2 client, frame-by-frame protocol tests, a codec-based HTTP/2 origin
for the server side and gRPC-style streaming, and, when installed, `curl --http2`; CI also runs
[h2spec](../guides/http2.md#conformance-h2spec) and [grpcio's client and server](../guides/http2.md#grpc-interop-grpcio)),
content codings (Brotli against streams from the reference encoder, and malformed streams that it
rejects) and the scripting hooks, sandbox limits and reloading.

A test or lifecycle method (such as `@AfterEach`) that hangs fails after five minutes, by name and
with the stack it hangs in. Each runs on a thread of its own, so nothing a test needs may be tied to
the thread that ran `@BeforeEach`. `-Dtest.method.timeout="20 m"` changes the limit for a run, and
`@Timeout` for a method, or for all test methods of a class but not its lifecycle methods. If a
module's test run takes more than 90 minutes, its JVM is killed; `-Dsurefire.timeout=<seconds>`
changes that.

DNSSEC is tested in three ways, all offline:

- **Real responses:** responses recorded from real signed, unsigned and deliberately broken zones
  are replayed with the clock fixed at recording time, then tampered with.
- **Synthetic zones:** a signed hierarchy built in the test covers wildcards, unsigned delegations
  and forgeries.
- **Published values:** the IANA root key's tag and digest, and the RFC 5155 hash vectors.

Live validation is opt-in locally (CI runs it on every push and pull request), and so is
re-recording. It asks Cloudflare, Google and Quad9 over DNS over HTTPS, by name and then by
address (1.1.1.1, 8.8.8.8, 8.8.4.4, 9.9.9.9), each in turn when the one before cannot answer
(`DnsTransport.failover`); a comma-separated `-Dmicroproxy.dns.doh` replaces the list:

```bash
mvn test -Dtest=DnssecLiveTest -Dmicroproxy.dns.live=true [-Dmicroproxy.dns.record=true]
```

[Reverse tunnels](../guides/reverse-tunnels.md) are tested end to end in one JVM. The test jar's
`ReverseTunnelHarness` starts an origin, a relay whose tunnel port has a self-signed certificate,
and an agent that dials it. It returns once the relay lists the agent's tunnels: it polls the
relay's registry (`RelayProbe`) and does not sleep. It can restart the relay on the same tunnel
port while the agent stays up, so the agent's own redial of that address is tested. The `ReverseTunnel*Test` classes send requests from HTTP/1.1,
HTTP/2 and HTTP/3 users through a relay and an agent. They check bodies streamed both ways, a
256 MiB upload under flow control, trailers, gRPC (grpcio), WebSockets as extended `CONNECT`,
reconnects, the agent's filters, cache, WARC recording and access log, and the relay's
header-size and request-head limits. Other modules' tests can use the harness from the test jar,
as `ScriptedReverseTunnelTest` does for an agent's Starlark script.

## Interop and conformance in CI

CI (`.github/workflows/ci.yml`) runs `mvn verify` on JDK 21 and 25 with every test, skipping
none: its Python peers are installed (aioquic for QUIC and HTTP/3 interop, opentelemetry-proto
for the OTLP encodings, grpcio for [gRPC interop](../guides/http2.md#grpc-interop-grpcio)) and
required (`-Dquic.interop.required=true`, `-Dotel.interop.required=true`,
`-Dgrpc.interop.required=true`, so a missing peer fails the build), and the live DNSSEC test runs
too (`-Dmicroproxy.dns.live=true`). It also runs [h2spec](../guides/http2.md#conformance-h2spec)
against the `h2c` listener, a check of the Maven Central sources and Javadoc, and the documentation build (`mkdocs build --strict`, the link check and the
`llms.txt` check; see [Writing documentation](../CONTRIBUTING-DOCS.md)). `DocsDriftTest` fails
when a launcher flag or a properties key is missing from the reference pages.

## Native image

A GraalVM native image of the launcher is **not supported yet**. In one, a waiting thread can miss its wake-up
([oracle/graal#15051](https://github.com/oracle/graal/issues/15051)), and a connection then stalls. Run the jar with Java.

The metadata an image would need is kept ready in `META-INF/native-image`. `.github/workflows/native.yml` checks it for changes
to the code. When it says that something is missing, this adds it:

```bash
mvn -DskipTests package
python3 scripts/ci/native_image.py metadata --write
```

For the script interpreter's classes, run
`mvn test -Dtest=NativeImageMetadataTest -Dsurefire.failIfNoSpecifiedTests=false -Dmicroproxy.metadata.write=true` instead.
`native_image.py build` makes an image, once there is a GraalVM that wakes its threads. Until then it refuses.
