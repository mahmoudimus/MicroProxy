# Quick start

Run a proxy, send a request through it, open HTTPS and start one from Java. It takes a minute, with Java 21 or newer and
[`microproxy.jar`](install.md#download-the-jar).

## Run a proxy

```bash
java -jar microproxy.jar
```

It is ready when it prints:

```text
MicroProxy listening on localhost/127.0.0.1:8080
```

In a second terminal, send a request through it:

```console
$ curl -x http://127.0.0.1:8080 -I http://example.com/
HTTP/1.1 200 OK
...
Via: 1.1 microproxy-004672de
```

The `Via` line shows that the response came through the proxy. Stop it with Ctrl+C.

`--port 3128` picks another port. Only programs on your own machine can connect, unless you add `--server` and
[a password](../guides/authentication.md). Read [Security](../security.md) before you do.

## Look inside HTTPS

Without more flags the proxy passes HTTPS on closed. With `--mitm` it opens it, so you can read and change it:

```bash
java -jar microproxy.jar --mitm --log-http headers
```

```bash
curl -x http://127.0.0.1:8080 --cacert microproxy-ca.pem https://example.com/
```

The first run writes a certificate to `microproxy-ca.pem`. Clients must trust it: curl does with `--cacert`, a browser once
you import it. The key is in `microproxy-ca.p12`: keep that file to yourself. See
[Open HTTPS](../guides/mitm.md).

## Do more

Add flags to `java -jar microproxy.jar`. They can be combined:

| To | Add |
|---|---|
| [run a script](first-script.md) | `--script proxy.star` |
| [write an access log](../observability/access-logs.md) | `--activity-log-format clf` |
| [print requests and responses](../observability/request-logging.md) | `--log-http headers` |
| [record traffic](../guides/addons.md#har-files) | `--mitm --save-har flows.har` |
| [replay it without the servers](../guides/addons.md#replaying-traffic) | `--mitm --server-replay flows.har` |
| [leave a site's HTTPS closed](../guides/mitm.md#ignoring-and-allowing-hosts) | `--mitm --ignore-hosts '\.bank\.example:443$'` |
| [stand in front of a server](../guides/reverse-proxy.md) | `--reverse https://example.com` |
| [serve SOCKS5 clients](../guides/socks.md) | `--mode socks5` |
| [check DNS answers with DNSSEC](../guides/dnssec.md) | `--dnssec` |

`--help` lists every flag, as does the [command-line reference](../reference/cli.md).

<details markdown>
<summary>Longer examples: HTTPS and HTTP/3 servers, UDP, transparent mode, OpenTelemetry</summary>

[HTTP/2](../guides/http2.md) is on by default; `--no-http2` and `--no-http2-upstream` turn it off.

```bash
# Traces, metrics and access logs to an OpenTelemetry Collector
OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318 java -jar microproxy.jar

# A reverse proxy serving HTTPS, HTTP/2 and HTTP/3 (UDP 8443),
# with HTTP/3 to servers that offer it
java -jar microproxy.jar --port 8443 --mode reverse:https://example.com \
    --listener-cert fullchain.pem --listener-key privkey.pem \
    --http3 --http3-upstream

# A forward proxy on TLS and HTTP/3, for UDP flows (CONNECT-UDP) too,
# opening the QUIC inside them
java -jar microproxy.jar --port 8443 \
    --listener-cert fullchain.pem --listener-key privkey.pem --http3 --mitm --masque-intercept-quic

# A plain forward proxy that takes UDP flows over h2c or an HTTP/1.1 upgrade
java -jar microproxy.jar --http2-cleartext --masque

# A transparent proxy for redirected TCP (8080) and QUIC (UDP 8443),
# with a script for QUIC. Whoever reaches it can use it, which logs a warning
java -jar microproxy.jar --server --allow-open-proxy --transparent \
    --transparent-quic-port 8443 --mitm --http3-upstream --script quic.star
```

Their guides: [OpenTelemetry](../observability/opentelemetry.md), [HTTP/3](../guides/http3.md),
[CONNECT-UDP](../guides/masque.md), [transparent mode](../guides/transparent-mode.md).

</details>

## Start it from Java

[Add `microproxy` to your build](install.md#add-it-to-a-java-project), then:

```java
import org.microproxy.HttpProxyServer;
import org.microproxy.MicroProxy;

public class Proxy {
    public static void main(String[] args) {
        HttpProxyServer proxy = MicroProxy.bootstrap()
                .withPort(8080)
                .start();
        System.out.println("listening on " + proxy.getListenAddress());
    }
}
```

It runs until `proxy.stop()`, or until the program exits. The guides show each setting as a flag and as a Java method.
`MicroProxy.bootstrapFromFile(path)` reads them from a [properties file](../reference/properties.md).

## Next

- [Your first script](first-script.md): change traffic with a few lines of Starlark, no build needed.
- [Your first filter](first-filter.md): the same in Java.
