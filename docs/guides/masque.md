# CONNECT-UDP (MASQUE)

Send UDP, such as DNS or QUIC, through a forward proxy, and see or change each datagram. The client must support
CONNECT-UDP, the part of MASQUE that proxies UDP.

## Turn it on

<a id="connect-udp-over-http3-http2-and-http11"></a>

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --port 8080 --masque --connect-udp-port 53
```

**Java**

```java
MicroProxy.bootstrap()
        .withPort(8080)
        .withConnectUdp(true)
        .withDestinationPolicy(DestinationPolicy.builder().connectUdpPort(53).build())
        .start();
```

</div>

- **Only UDP port 443 is open by default.** Open others with `--connect-udp-port`. Targets given as IP addresses need
  `--connect-ip-literals` ([Security](../security.md#which-servers-clients-can-reach-ssrf)).
- It needs the `quic` and `http3-codec` jars. The `microproxy-starlark` `-all` jar has them.
- `--masque` needs no certificate. With an [HTTP/3 listener](http3.md#an-http3-forward-proxy-listener) (`--http3`),
  CONNECT-UDP is on already, over TCP too.
- A reverse proxy fails to start with `--masque`.

Each client can use whichever transport it speaks:

| Transport | Needs | Request | Datagrams travel in |
|---|---|---|---|
| HTTP/1.1, plain or TLS | `--masque` or `--http3` | `GET` with `Upgrade: connect-udp` | capsules on the connection |
| HTTP/2, over TLS or `h2c` (`--http2-cleartext`) | the same | extended `CONNECT`, `:protocol connect-udp` | capsules in the stream's DATA |
| HTTP/3 | `--http3` | the same as HTTP/2 | QUIC DATAGRAM frames, or capsules |

## Send a datagram

The request's path names the target: `/.well-known/masque/udp/{target_host}/{target_port}/`. A DNS query from Python:

<div class="mp-tabs" markdown>

**HTTP/1.1**

```python
sock.sendall(b"GET /.well-known/masque/udp/dns.example/53/ HTTP/1.1\r\n"
             b"Host: proxy.example:8080\r\nConnection: Upgrade\r\n"
             b"Upgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n")
# once the 101 has arrived: type 0, length, context ID 0, then the UDP payload
# (a payload under 63 bytes keeps the length to one byte)
sock.sendall(bytes([0x00, 1 + len(dns_query), 0x00]) + dns_query)
```

**HTTP/3 (aioquic)**

```python
http = H3Connection(quic, enable_webtransport=True)   # sends SETTINGS_H3_DATAGRAM
http.send_headers(stream_id, [
    (b":method", b"CONNECT"), (b":protocol", b"connect-udp"), (b":scheme", b"https"),
    (b":authority", b"proxy.example:8443"),
    (b":path", b"/.well-known/masque/udp/dns.example/53/"), (b"capsule-protocol", b"?1")])
# once the 200 has arrived: context ID 0, then the UDP payload
http.send_datagram(stream_id, b"\x00" + dns_query)
```

</div>

An HTTP/2 client sends the same capsule as HTTP/1.1, in DATA frames.

Filters see the request as a `GET` with `Upgrade: connect-udp`, whatever the transport, and may answer it. Passwords
apply (`407`).

<details markdown>
<summary>Answers, routing, and where it is not served</summary>

| Case | Answer |
|---|---|
| accepted | `101` over HTTP/1.1, `200` over HTTP/2 and HTTP/3, with `capsule-protocol: ?1`. Filters and trackers see a `101`. |
| the path does not match the template | `400` |
| the target's name does not resolve, or its route goes only through chained proxies, which carry no UDP | `502` |
| too many flows | `503` |
| a reverse proxy, opened HTTPS, or a proxy without `--masque` or `--http3` | `501` over HTTP/2 and HTTP/3. Over HTTP/1.1 the `Upgrade` is left out, as any but `websocket`, and the server answers a plain `GET`. A transparent proxy [may send it on](../security.md#uninvited-protocol-switches). |

- The target is routed as `CONNECT host:port` would be. `proxyToServerRequest` may answer, and the filters' resolution
  hooks apply.
- The request's version is `HTTP/1.1`, `HTTP/2.0` or `HTTP/3.0`. An HTTP/1.1 request may be in origin or absolute form.
- Over HTTP/2, the proxy sends `SETTINGS_ENABLE_CONNECT_PROTOCOL`.

**Your own path.** `--masque-udp-template` (`Http3Options.connectUdpTemplate`) is a path with an optional query, or an
absolute URI whose authority is the proxy's. It names each variable once. Values are percent-decoded, so an IPv6
address's colons may be encoded.

</details>

<details markdown>
<summary>Capsules and datagrams on the wire</summary>

- Payloads are HTTP Datagrams with context ID 0. Other context IDs are dropped, and capsules of unknown types are
  skipped.
- A QUIC DATAGRAM frame starts with the stream's quarter stream ID.
- The proxy reads capsules over HTTP/3 whatever was negotiated. It sends DATAGRAM frames if the client's
  SETTINGS_H3_DATAGRAM and transport parameters allow them and the payload fits, else capsules.
- A stream that ends inside a capsule, or a DATAGRAM capsule larger than any UDP payload, resets the flow (HTTP/2
  `CANCEL`).

</details>

## See or change datagrams

Set one `UdpInterceptor` for the whole proxy:

```java
bootstrap.withUdpInterceptor((msg, ctx) ->
        msg.fromClient() && ctx.port() == 53 && msg.text().contains("blocked")
                ? null            // drop it
                : msg.data());    // pass it on
```

| Hook | When |
|---|---|
| `udpStart(ctx)` | the flow is open |
| `udpMessage(msg, ctx)` | for each datagram, both ways. Return the payload to send, or `null` to drop it. If it or `udpStart` throws, [the flow is ended](filters.md#when-a-hook-fails). |
| `udpEnd(ctx)` | the flow has ended |

`ctx.send(fromClient, bytes)` adds a datagram, as if that side had sent it. Scripts use
[`on_udp_message`](scripting.md#udp-hooks).

## Limits

| Limit | Default | Flag | `Http3Options` |
|---|---|---|---|
| Time without a datagram, after which a flow ends | 60 s | `--masque-udp-idle-timeout` | `connectUdpIdleTimeout` |
| Flows at once | 4096 | `--masque-max-udp-flows` | `connectUdpMaxFlows` |
| Flows of one client connection | 64 | `--masque-max-udp-flows-per-connection` | `connectUdpMaxFlows` |
| Datagrams waiting, each way of a flow | 128, and 512 KiB | | `connectUdpQueue` |

A request over a flow limit gets `503`. Datagrams over the queue limit are dropped, as a network would. So a client that
does not read, or a slow target, holds up nothing else.

<details markdown>
<summary>Ending a flow and opening another, and slow clients</summary>

**Each flow** has a UDP socket of its own. It ends when the client ends or resets its stream (over HTTP/1.1, closes its
side of the connection), or when it is idle. An HTTP/1.1 connection carries one flow.

**Room for the next flow**

- On the same connection, a request sent right after ending a flow finds its place free.
- So does a client that has read the proxy's end of a flow.
- On another connection, the new request may be read first. If all places are taken while flows are closing, it waits up
  to `--masque-release-wait` (250 ms, `connectUdpReleaseWait`). If none are closing, it is refused at once.

**Slow clients**

- A capsule to the client waits for flow control, as other data does. Later datagrams queue, then are dropped.
- `masque.datagrams_dropped` counts them, with `.to_client` and `.to_target` for each direction.
- A client that takes nothing for the idle timeout (`--idle-timeout`) has its flow reset.
- The client's own capsules are always read as they come.

</details>

## QUIC inside CONNECT-UDP flows

The QUIC in a flow is passed on unread, unless you turn on `--masque-intercept-quic`. Then filters see the HTTP/3
requests inside it, as with [transparent QUIC](transparent-mode.md#transparent-quic):

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --port 8443 --http3 --mitm --masque-intercept-quic \
    --listener-keystore proxy.p12 --listener-keystore-password secret \
    --ignore-hosts '\.bank\.example:443$'       # passed on untouched
```

**Java**

```java
MicroProxy.bootstrap()
        .withPort(8443)
        .withSslContextSource(new KeyStoreSslContextSource(
                Path.of("proxy.p12"), password))
        .withHttp3(true)
        .withManInTheMiddle(new CertificateAuthorityMitmManager(ca))
        .withHttp3Options(Http3Options.builder().connectUdpInterceptQuic(true).build())
        .withIgnoreHosts("\\.bank\\.example:443$")          // passed on untouched
        .start();
```

</div>

| QUIC in the flow | What happens |
|---|---|
| HTTP/3 | Filters, scripts and trackers see its requests. `FlowContext.isTransparentQuic()` is true. |
| another protocol, with a [QUIC interceptor](quic-hooks.md) | It goes through the QUIC stream hooks. `QuicContext.masque()` is true. |
| an ignored or declined host, or another protocol without one | It is passed on untouched. |

- **Only target port 443** is looked at. Name others with `--masque-quic-ports` (`any` for all), and open them with
  `--connect-udp-port`.
- **The UDP hooks see nothing** of a flow whose QUIC is intercepted.
- It works with `--masque` alone too, without `--http3`.

<details markdown>
<summary>How the proxy decides, and which names and addresses it uses</summary>

- A flow is looked at if its first datagram from the client is a QUIC Initial. The proxy holds its datagrams until it
  has read the ClientHello.
- The [ignore and allow rules](mitm.md#ignoring-and-allowing-hosts) apply to the target and the SNI. Then the ALPN,
  `shouldIntercept` and `on_client_hello` decide.
- The client is not asked for a password again. The inner connection has its address and user.
- If the target is an IP address, the server's certificate is checked against the SNI.
- Flows passed on go out from their own socket, the held datagrams first.
- Replies travel back in the flow, over HTTP/1.1 and HTTP/2 always as capsules.
- In Java, the ports are `connectUdpQuicPorts(443, 8443)`.

</details>

## Limitations

- CONNECT-UDP cannot go on to another MASQUE proxy, and CONNECT-IP is not supported.
- A flow whose first datagram is not a QUIC Initial is passed on as UDP throughout. Once one QUIC connection in a flow
  is passed on, so is the rest of the flow.

<details markdown>
<summary>QUIC connections that move between flows</summary>

- A client may move an intercepted connection to another flow to the same target. It goes on there, once the proxy has
  validated the new path. It closes when the flow it is on ends, not one it left.
- QUIC that is passed on is not followed between flows.

</details>
