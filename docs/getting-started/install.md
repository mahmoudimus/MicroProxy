# Install

Get MicroProxy as one jar to run, or as a Maven or Gradle dependency. You need Java 21 or newer.

## Download the jar

<a id="the-self-contained-all-jar"></a>

Get `microproxy-starlark-<version>-all.jar` from the
[latest release](https://github.com/mahmoudimus/MicroProxy/releases/latest) and save it as `microproxy.jar`. In a terminal:

```bash
curl -fL -o microproxy.jar "$(
    curl -fsS https://api.github.com/repos/mahmoudimus/MicroProxy/releases/latest |
    grep -o 'https://[^"]*-all\.jar')"
```

Check that it starts:

```bash
java -jar microproxy.jar --help
```

Every command in these pages runs this file. It has all features built in: HTTP/2, HTTP/3, `zstd`, scripts and OpenTelemetry.
The smaller `microproxy-<version>.jar` in the same release is the core alone and has none of these.

Now follow the [Quick start](quick-start.md). To run it as a service without installing Java, use the
[container image](docker.md).

<details markdown>
<summary>With the GitHub CLI, checking the file, and the Maven coordinates</summary>

```bash
gh release download -R mahmoudimus/MicroProxy -p '*-all.jar' -O microproxy.jar
```

- Each release has a `SHA256SUMS` file. Compare the line of the `-all` jar with `sha256sum microproxy.jar`.
- From 0.13.0 on, `gh attestation verify microproxy.jar -R mahmoudimus/MicroProxy` shows that the project's own workflow
  built it.
- The same jar is `io.github.mahmoudimus:microproxy-starlark:<version>:all` on Maven Central, but for 0.12.0, which is on GitHub only.

</details>

## Add it to a Java project

The snippets show the version these pages describe. If it ends in `-SNAPSHOT`, it is not released: use the newest one on
[Maven Central](https://repo1.maven.org/maven2/io/github/mahmoudimus/microproxy/), or
[build it](#building-from-source). Version 0.12.0 is not on Maven Central, only on GitHub.

<div class="mp-tabs" markdown>

**Maven**

<!-- x-release-please-start-version -->
```xml
<dependency>
    <groupId>io.github.mahmoudimus</groupId>
    <artifactId>microproxy</artifactId>
    <version>0.12.1-SNAPSHOT</version>
</dependency>
<!-- Optional: HTTP/2 to clients and servers. -->
<dependency>
    <groupId>io.github.mahmoudimus</groupId>
    <artifactId>http2-codec</artifactId>
    <version>0.12.1-SNAPSHOT</version>
</dependency>
```
<!-- x-release-please-end -->

**Gradle**

<!-- x-release-please-start-version -->
```kotlin
dependencies {
    implementation("io.github.mahmoudimus:microproxy:0.12.1-SNAPSHOT")
    // Optional: HTTP/2 to clients and servers.
    implementation("io.github.mahmoudimus:http2-codec:0.12.1-SNAPSHOT")
}
```
<!-- x-release-please-end -->

</div>

Then [start a proxy from Java](quick-start.md#start-it-from-java).

## Modules and artifacts

`microproxy` is the proxy and needs no other jar. Add a module for each extra feature, at the same version and in the same
group, `io.github.mahmoudimus`:

| For | Add |
|---|---|
| [HTTP/2](../guides/http2.md) | `http2-codec` |
| [HTTP/3](../guides/http3.md), [CONNECT-UDP](../guides/masque.md), [transparent QUIC](../guides/transparent-mode.md#transparent-quic) | `quic` and `http3-codec` |
| [HTTP/3 frames in an `Http3FramePipeline`](../guides/frame-interception.md#http3-frames) | `http3-codec` |
| reading `zstd` bodies, gRPC's included | `zstd-decoder` |
| [compressing responses](../guides/compression.md) with `zstd` | `zstd-encoder` |
| [scripts](../guides/scripting.md) (`--script`) | `microproxy-starlark` |
| [OpenTelemetry](../observability/opentelemetry.md) (`--otel`, `OTEL_*`) | `microproxy-otel` |

<details markdown>
<summary>What happens without a module, dependencies, and the codecs on their own</summary>

- HTTP/2 is on by default. Without `http2-codec` the proxy speaks HTTP/1.1 and logs that once.
- HTTP/2 asked for by flag (`--http2`, `--http2-upstream`, `--http2-cleartext`), or HTTP/3, needs its jars. Without them the
  start fails with an `IllegalStateException` that says so.
- `microproxy-starlark` needs Guava. No other module needs a jar from outside the group.
- `quic` contains `org.dafny:DafnyRuntime:4.9.1`, relocated to `io.github.mahmoudimus.quic.internal.dafny`. Up to 0.10.0 it
  was a separate dependency, which a class path written by hand must list.
- Logs go through `System.Logger`. To send them to SLF4J or Log4j, add `slf4j-jdk-platform-logging` or `log4j-jpl`.
- The tests also run on JDK 25.

These modules also work without the proxy. Each has a README:
[`zstd-decoder`](https://github.com/mahmoudimus/MicroProxy/blob/main/zstd-decoder/README.md),
[`zstd-encoder`](https://github.com/mahmoudimus/MicroProxy/blob/main/zstd-encoder/README.md),
[`http2-codec`](https://github.com/mahmoudimus/MicroProxy/blob/main/http2-codec/README.md),
[`http3-codec`](https://github.com/mahmoudimus/MicroProxy/blob/main/http3-codec/README.md) and
[`quic`](https://github.com/mahmoudimus/MicroProxy/blob/main/quic/README.md), a QUIC transport with its own TLS 1.3.

`org.microproxy.Launcher` is the main class of the `microproxy` jar and of the `-all` jar. Modules on the class path add their
own flags to it.

</details>

## Building from source

<!-- x-release-please-start-version -->
```bash
git clone https://github.com/mahmoudimus/MicroProxy.git && cd MicroProxy
mvn -DskipTests package          # leave out -DskipTests to run the tests too
cp microproxy-starlark/target/microproxy-starlark-0.12.1-SNAPSHOT-all.jar microproxy.jar
java -jar microproxy.jar --help
```
<!-- x-release-please-end -->

`mvn install` makes the same version available to your own Maven build. See
[Building and testing](../project/building-and-testing.md) for the test suites.

## Reference

- [Command-line flags](../reference/cli.md) and [configuration properties](../reference/properties.md), for a `--config` file.
- [Javadoc](https://mahmoudimus.github.io/MicroProxy/api/) of every module ([about it](../java-api.md)). The Javadoc of each
  release is on [javadoc.io](https://javadoc.io/doc/io.github.mahmoudimus/microproxy).
