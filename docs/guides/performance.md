# Performance options

Run the proxy on JDK 25: it is the choice that makes it faster. Two more options are for special cases: SIMD byte loops,
and an experimental build with value classes. None is needed.

## The JDK: 25 for throughput

MicroProxy runs on JDK 21 and later. At the same load on one CPU, JDK 25 needs less of it and answers sooner:

| At 9,537 requests a second | JDK 21 | JDK 25 |
|---|---|---|
| CPU per request | 97.3 µs | 83.0 µs |
| p99 latency | 150 ms, at its limit | 14 ms |

On the dedicated machine of the [comparison with other proxies](../project/performance.md#the-jdk), one core sustains
48,748 requests a second on JDK 25. On JDK 21 it is about 36,900.

**Embedding MicroProxy on JDK 21?** Start your application with `-Djdk.useDirectRegister=true`. The launcher does it for you.

<details markdown>
<summary>Why, how it was measured, and settings that did not help</summary>

- JDK 25 waits for ready sockets on the threads that do the work (`jdk.pollerMode=2`, the default on Linux). JDK 21 wakes
  another thread for each one, and no setting removes that.
- `jdk.useDirectRegister=true` saves JDK 21 a second such thread. JDK 22 and later always do it.
- Measured with the [load-testing harness](../project/load-testing.md) over 128 keep-alive connections, medians of three
  runs. The setup is in [Architecture](../architecture.md#what-a-request-costs-on-one-core).

| CPU per request | JDK 21 | JDK 25 |
|---|---|---|
| release 0.3.0 | 117.6 µs | 97.5 µs |
| release 0.3.0 with `-Djdk.useDirectRegister=true` | 106.4 µs | (no such property) |
| the version measured above | 97.3 µs | 83.0 µs |

- `-Djdk.pollerMode=1` on JDK 25 was slower than both: 130 µs with release 0.3.0.
- The garbage collector made no difference: 117.3 µs with `-XX:+UseSerialGC`, 117.6 µs with G1.

</details>

## SIMD (optional)

SIMD speeds up reading WebSocket payloads, parsing HTTP and rewriting `br` bodies. It needs the JDK's incubating Vector
API:

```bash
# prints "SIMD: vector 512-bit"
java --add-modules jdk.incubator.vector -jar microproxy.jar
```

The JVM warns that the module is incubating. On a 4-core AVX-512 machine:

| | Without | With SIMD |
|---|---|---|
| unmask a 1 KiB WebSocket payload | 5.9 GB/s | 41.7 GB/s |
| unmask a 64 KiB payload | 5.7 GB/s | 35.5 GB/s |
| find the end of a 400-byte header line | 7.1 GB/s | 25.8 GB/s |

<details markdown>
<summary>Turning it off, and where it does not apply</summary>

- `-Dmicroproxy.simd=false` turns it off again. `-Dmicroproxy.simd=true` warns if the module is missing.
- The Brotli encoder follows, unless `-Djaybrotli.simd` (`false`, `arrays` or `true`) is set.
- Inputs shorter than two vectors (128 bytes with AVX-512) use the plain code, which is faster there.
- The API is incubating in JDK 21 through 26. The build tests both paths.

</details>

## Value classes (Project Valhalla, experimental)

**Not worth running in production today:** the gain is under 1%. A build profile exists to follow Project Valhalla as it
matures.

<details markdown>
<summary>Build it, and what was measured</summary>

Value classes (JEP 401) are a preview feature of JDK 28 and run only on that exact JDK. The profile turns 19 small records
marked `// @value-candidate`, such as `HttpVersion`, `HttpResponseStatus`, `HostAndPort` and `Framing`, into value classes.

<!-- x-release-please-start-version -->
```bash
MICROPROXY_VERSION=0.12.1-SNAPSHOT
# JAVA_HOME = a JDK 28 early-access build (https://jdk.java.net/28/)
mvn -Pvalhalla -pl zstd-decoder,microproxy verify   # all tests, with value classes
java --enable-preview \
    -cp microproxy/target/microproxy-${MICROPROXY_VERSION}-valhalla.jar \
    org.microproxy.Launcher
```
<!-- x-release-please-end -->

On JDK 28 EA (build 18):

| | Records | Value classes |
|---|---|---|
| allocation per small keep-alive request, [before the header work](../architecture.md#why-virtual-threads-instead-of-netty) | 10,224 bytes | 10,135 bytes |
| throughput, 16 clients | ~36,500 req/s | ~34,700 req/s (within noise) |
| heap per idle connection pair | 10.3 KiB | 11.8 KiB (within noise) |

These records are short-lived, and the JVM already removes most of them. What a request allocates is mostly the strings and
arrays of its headers, which value classes do not change.

</details>

What makes the proxy fast by default is in [Architecture](../architecture.md#why-virtual-threads-instead-of-netty).
