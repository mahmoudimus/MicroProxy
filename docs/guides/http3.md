# HTTP/3 and QUIC

MicroProxy speaks HTTP/3 to clients and to servers, over its own QUIC transport. It is off until you turn it on.

| | |
|---|---|
| **Is it on?** | No. `--http3` serves it to clients, `--http3-upstream` speaks it to servers. |
| **Which jars?** | `quic` and `http3-codec` ([Install](../getting-started/install.md#modules-and-artifacts)). The `microproxy-starlark` `-all` jar has them. |
| **Does it need anything else?** | For clients: a certificate, and the UDP port with the listener's number open. |
| **What changes for filters?** | Little: each stream is a request of its own, with version `HTTP/3.0`. |
| **What if a browser uses HTTP/3 around my proxy?** | [See below](#alt-svc-which-clients-may-move-to-http3): it can bypass the proxy unless you stop it. |

## Turn it on

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --port 8443 --mode reverse:https://backend.internal \
    --listener-keystore site.p12 --listener-keystore-password secret \
    --http3 --http3-upstream
```

**Java**

```java
MicroProxy.bootstrap()
        .withPort(8443)
        .withReverseProxy("https://backend.internal")
        .withSslContextSource(new KeyStoreSslContextSource(Path.of("site.p12"), password))
        .withHttp3(true)             // to clients
        .withHttp3Upstream(true)     // to servers
        .start();
```

</div>

| Where HTTP/3 is spoken | How |
|---|---|
| to the clients of a reverse proxy | [`--http3`](#serving-http3-in-reverse-mode) |
| to clients set up to use an HTTP/3 proxy | [`--http3`](#an-http3-forward-proxy-listener) on a forward proxy with a TLS listener |
| to clients whose QUIC is redirected to the proxy | [Transparent QUIC](transparent-mode.md#transparent-quic) |
| to clients inside a UDP tunnel | [QUIC inside CONNECT-UDP](masque.md#quic-inside-connect-udp-flows) |
| to servers | [`--http3-upstream`](#http3-to-servers) |

QUIC that carries something other than HTTP/3 goes through the [QUIC stream hooks](quic-hooks.md).

Without the jars, a proxy started with HTTP/3 fails with an `IllegalStateException` that says so. The modules have their
own pages: [`quic`](https://github.com/mahmoudimus/MicroProxy/blob/main/quic/README.md) and
[`http3-codec`](https://github.com/mahmoudimus/MicroProxy/blob/main/http3-codec/README.md).

## What changes for filters

- Filters, cache, passwords, logs, recordings and trackers work as with HTTP/1.1 and HTTP/2.
- `FlowContext.getHttpVersion()` is `HTTP/3.0` (`HttpVersion.HTTP_3_0`), and `getStreamId()` is the QUIC stream's id.
  Scripts see `req.http_version == "HTTP/3"`.
- Streams of one client run at the same time, each on a thread of its own.
- `FlowContext.isEarlyData()` marks a request that [may have been replayed](#0-rtt-to-the-proxy).

To see or change the frames, use [frame interception](frame-interception.md#http3-frame-interception).

## Serving HTTP/3 in reverse mode

`--http3` with `--mode reverse:...` opens a UDP listener on the TCP listener's port number. It presents the TLS
listener's certificate.

Browsers find it through an `Alt-Svc` header, which the proxy adds to its responses over TCP. They follow it only over
HTTPS, so give the proxy a TLS listener. `--no-http3-alt-svc` stops the header.

Requests reach the upstream in whichever version it speaks. WebSockets [work too](#websockets-over-http3).

<details markdown>
<summary>Certificates, Alt-Svc details, and what is refused</summary>

**Certificates**

- QUIC needs the key itself, so the `SslContextSource` must give it as `KeyMaterial` (`getKeyMaterial`).
  `CertificateFiles` (`--listener-cert`, `--listener-keystore`), `KeyStoreSslContextSource` and
  `SelfSignedSslContextSource` do.
- Without a TLS listener, a `CertificateAuthorityMitmManager` (`--mitm`) issues a certificate for the name the client
  asks for.
- For a client that asks for none, the name is the upstream's host. With [routes](reverse-proxy.md), it is the first
  host a route names, or else the first endpoint's.
- With neither, the proxy fails at startup.

**Client certificates**

- `withAuthenticateSslClients(true)` on the TLS listener holds for HTTP/3 clients too.
- The proxy needs to know what the listener's `SSLContext` trusts. A context from `SslContexts` or one of the sources
  above tells it. With another one, the proxy fails at startup.
- The proxy also fails at startup if the source's `configure` requires client certificates by itself, or fails when it
  is tried: that would hold for TCP clients only.
- Every connection presents its certificate. There are no session tickets, and so no 0-RTT.
- Next to `--transparent-quic-port`, whose clients cannot be asked for one, the proxy fails at startup.

**The header** is `Alt-Svc: h3=":<port>"; ma=86400`.

- Behind `--accept-proxy-protocol`, HTTP/3 is refused at startup. With
  [`--quic-without-proxy-protocol`](forward-proxy.md#proxy-protocol), it is served, and this header is not sent.
- `Http3Options.altSvcMaxAge` sets `ma`. `altSvc(false)` or `http3_alt_svc=false` turns the header off.
- If the server's own `Alt-Svc` is left after [`h3` is removed](#alt-svc-which-clients-may-move-to-http3), the client
  gets that one instead.
- A `proxyToClientResponse` filter may remove it.

**To an HTTP/1.1 upstream**, a body without `content-length` goes chunked. Trailers go end to end where both sides carry
them. `100-continue` and `103 Early Hints` reach the client.

**Refused:** `CONNECT` with `400`, and CONNECT-UDP with `501`. There is no server push. HTTP datagrams are off:
SETTINGS_H3_DATAGRAM is not sent, and QUIC DATAGRAM frames are not accepted.

</details>

## An HTTP/3 forward-proxy listener

`--http3` on a forward proxy that has a TLS listener serves HTTP/3 on the same port number, over UDP:

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --port 8443 --http3 \
    --listener-keystore proxy.p12 --listener-keystore-password secret
```

**Java**

```java
MicroProxy.bootstrap()
        .withPort(8443)
        .withSslContextSource(new KeyStoreSslContextSource(
                Path.of("proxy.p12"), password))
        .withHttp3(true)                     // UDP 8443 too
        .withManInTheMiddle(new CertificateAuthorityMitmManager(ca))   // optional
        .start();
```

</div>

**Browsers never use HTTP/3 to talk to a proxy.** This listener is for clients that do, [MASQUE](masque.md) clients
first. Over one connection, they tunnel TCP with `CONNECT`, WebSockets, and UDP with CONNECT-UDP.

- Filters see absolute URIs, `http://host:port/path`, as for any proxy request.
- With proxy authentication, each stream needs its own credentials. One without them gets a `407`, and the connection
  goes on.
- With `--http3`, a forward proxy without a TLS listener, or a transparent proxy, fails to start.

<details markdown>
<summary>Targets and settings of this listener</summary>

- `:scheme` and `:authority` name a request's target. Every authority is served, so there is no `421`.
- No `Alt-Svc` is added, as the responses are the servers'.
- The listener sends SETTINGS_ENABLE_CONNECT_PROTOCOL and SETTINGS_H3_DATAGRAM. It accepts QUIC DATAGRAM frames
  (`max_datagram_frame_size`).
- A transparent proxy's clients send their QUIC to `--transparent-quic-port`.

</details>

## CONNECT over HTTP/3

A `CONNECT` stream is a tunnel, intercepted by the same rules as an HTTP/1 `CONNECT` ([Deciding what to
intercept](mitm.md#deciding-what-to-intercept-the-clienthello)). Chained proxies, NO_PROXY, the [TCP
hooks](tcp-hooks.md#raw-tcp-streams) and `--tcp-hosts` apply to it as well.

<details markdown>
<summary>How the stream works, and CONNECT inside intercepted HTTP/3</summary>

- The request has only `:method CONNECT` and `:authority host:port`. Its `200` leaves the stream open, and DATA frames
  carry the bytes. The stream's FIN closes one direction.
- A reset ends the tunnel and its server connection, and does not count as a rapid reset.
- A server connection that fails resets the stream with H3_CONNECT_ERROR. HEADERS after the `CONNECT`'s are a connection
  error (H3_FRAME_UNEXPECTED).
- An intercepted TLS session inside the stream is a client connection of its own, in HTTP/1.1, or in HTTP/2 if the
  client negotiates `h2`.
- Inside intercepted HTTP/3 (transparent QUIC), a `CONNECT` goes to the intercepted server. The client takes it for its
  HTTPS proxy ([In front of an HTTP or HTTPS proxy](chained-proxies.md#in-front-of-an-http-or-https-proxy)). A request
  for another host gets `421`.

</details>

### WebSockets over HTTP/3

Clients can open WebSockets over any HTTP/3 connection to the proxy. Filters and the [WebSocket
hooks](websockets.md#websocket-frames-and-messages) see them as over HTTP/1: a `GET` with `Upgrade: websocket`, answered
with a `101`.

<details markdown>
<summary>What the client sends, and how it goes on to the server</summary>

The client sends an extended `CONNECT` with `:protocol websocket`, and gets a `200` for the `101`. With aioquic:

```python
http.send_headers(stream_id, [
    (b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"),
    (b":authority", b"chat.example:443"), (b":path", b"/socket"),
    (b"sec-websocket-version", b"13")])
```

- `:scheme` is `http` or `https`. On a forward proxy, filters see an absolute URI.
- To the server it goes as an HTTP/1.1 upgrade, or as a stream over HTTP/2 or HTTP/3 if the server's SETTINGS enable
  that. HTTP/3 needs `--http3-upstream`.
- A server that resets the connection cancels the stream (H3_REQUEST_CANCELLED).
- Other `:protocol` values get `501`. `connect-udp` is served on [a forward proxy](masque.md).

</details>

## HTTP/3 to servers

With `--http3-upstream`, the proxy uses HTTP/3 to servers that support it, whatever the client speaks. It learns of them
from the `Alt-Svc` header of their responses over TLS. To use HTTP/3 from the first request, name the servers:

```bash
java -jar microproxy.jar --port 8080 --mitm --http3-upstream \
    --http3-upstream-hosts '\.internal:'       # a regular expression on host:port
```

- **It falls back to TCP** when QUIC does not connect within a second, and stays there for five minutes.
- **One connection per server** is shared by all clients with the same trust manager. If your MITM manager makes a new
  `SSLContext` for each call, each request gets a connection: return the same one.
- **Many cancelled requests:** some servers close a connection for them. So after 50 requests on a connection were
  cancelled before their response ended, in 30 seconds, new ones go to a new connection. The old one keeps its requests
  and closes when they are done. It goes on instead if no new one can be made, or if two such old ones are still open.
- **Certificates are checked** as for TLS: with the MITM manager's trust, or the JDK's without one.
- **Only direct connections** use HTTP/3. Requests through chained proxies, or with a PROXY protocol header, stay on
  TCP. So do requests for which a filter [chose the address](filters.md).
- **Client certificates** are not sent over HTTP/3.

<details markdown>
<summary>How servers are remembered, timeouts, failures and WebSockets</summary>

**Remembering.** A server is known once it advertised `h3` on its own host (`Alt-Svc: h3=":443"`).

- It is remembered for the header's `ma`, or 24 hours without one. `Alt-Svc: clear` or `ma=0` makes the proxy forget it.
- The proxy learns before it removes `h3` for the client.
- With [transparent QUIC](transparent-mode.md#transparent-quic), or QUIC opened inside `CONNECT-UDP`, a server also counts as
  known for 24 hours once a client has completed a handshake for it. The first failed connection to it ends that.
- It learns only over connections of its own to an address that the server's name resolved to. An address that a filter chose
  (`resolveWith`) or a client gave for a `CONNECT-UDP` flow teaches nothing, nor does a chained proxy: others' requests may
  go to another server.
- Alternatives on other hosts, and draft versions (`h3-29`), are never used.
- Hosts named with `withHttp3UpstreamHosts` (`http3_upstream_hosts`) are reached on their URI's port.

**Trust.** The proxy asks `MitmManager.serverTrustManager`, which `CertificateAuthorityMitmManager` and every context
from `SslContexts` provide. So `--mitm-trust-all` works too. A manager whose trust the proxy cannot reproduce keeps its
servers on TCP.

**Timeouts.** `Http3Options.upstreamHandshakeTimeout` (1 second) and `upstreamFailureTimeout` (5 minutes). Requests for
a server wait for a handshake in progress. For a free stream they wait [up to the connect
timeout](upstream-resilience.md#a-server-that-gives-no-stream).

**Failures**

| What happens | Result |
|---|---|
| `GOAWAY`, or a stream refused with `H3_REQUEST_REJECTED` | The request can be sent again on a new connection. |
| QUIC's idle timeout | `504` (`ProxyFailure.ServerTimeout`) |
| Another reset or connection error | `502` (`ProxyFailure.BadServerResponse`), or a reset stream once the response has started |

**Also on TCP:** proxy requests, and requests through a tunnel that a session's server opened.

**WebSockets** use HTTP/3 if the server's SETTINGS enable extended `CONNECT`, waited for up to
`upstreamHandshakeTimeout`. Otherwise they get an HTTP/1.1 connection of their own.

**Addresses.** The proxy's QUIC connections do not move to a new local address. They move to a server's preferred
address, but do not follow a server that moves by itself.

</details>

## Alt-Svc: which clients may move to HTTP/3

**A client that learns that a server speaks HTTP/3 can bypass the proxy**, and with it interception, filters and
logging. HTTP/3 uses UDP, which browsers never send through an HTTP proxy, and a transparent setup may redirect only
TCP. Clients learn of it in two ways:

- **`Alt-Svc` headers.** With `--mitm` or `--transparent`, the proxy removes `h3` from them. A plain forward proxy does
  not.
- **DNS `HTTPS` records**, which the proxy never sees. In a transparent setup without a [QUIC
  port](transparent-mode.md#transparent-quic), **block UDP port 443**. Clients then fall back to TCP:

```bash
iptables -A FORWARD -p udp --dport 443 -j REJECT
```

| To | Flag | Property | Java |
|---|---|---|---|
| remove `h3` for every client | `--no-alt-svc-h3` | `strip_alt_svc_h3=true` | `withoutHttp3Advertisement()` |
| keep `h3` for every client | `--keep-alt-svc-h3` | `strip_alt_svc_h3=false` | `withAltSvcH3Stripping(false)` |

By default, who keeps it depends on whether their HTTP/3 reaches the proxy:

| Client | Proxy | `h3` in `Alt-Svc` | Its HTTP/3 then |
|---|---|---|---|
| uses the proxy explicitly | plain forward proxy | kept | goes around the proxy |
| uses the proxy explicitly | `--mitm` or `--transparent` | removed | stays on TCP, through the proxy |
| redirected | `--transparent`, no QUIC port | removed | stays on TCP. Block UDP 443 for DNS `HTTPS` records. |
| redirected | `--transparent --transparent-quic-port` | kept | reaches the QUIC port: intercepted with `--mitm`, or relayed |
| on HTTP/3 through the QUIC port | `--transparent-quic-port` | kept | already goes through the proxy |
| of a reverse proxy | `--http3` | the proxy's own | reaches the proxy's HTTP/3 listener |

<details markdown>
<summary>What exactly is removed, and what filters see</summary>

- The `h3` alternatives go, with the draft versions (`h3-29`, `h3-Q050`, ...) and Google's `quic`.
- Others, such as `h2=":443"`, stay with their parameters (`ma`, `persist`). An empty header is removed. `Alt-Svc:
  clear` is passed on.
- Filters see the header unchanged in `serverToProxyResponse`, and already without `h3` in `proxyToClientResponse`.
- Answers from the cache and from filters are treated the same as they are sent.
- With `--http3-upstream`, the proxy itself learns from the header first.
- A client that uses the proxy explicitly, but whose UDP is redirected to the QUIC port anyway, may keep `h3`
  (`--keep-alt-svc-h3`).
- HTTP/2's `ALTSVC` frames are never sent, and those of servers are dropped.

</details>

## Session resumption and 0-RTT

A returning client resumes its session, which saves the certificate exchange. This needs no setting.

<details markdown>
<summary>Tickets, and where they work</summary>

- After the handshake, a client gets two session tickets, sealed with a key that changes every six hours. It also gets
  two NEW_TOKEN tokens, which let it skip the Retry round trip of `--http3-retry`.
- Tickets work across all QUIC servers of one proxy process, but not in another process.
- When the listener's certificates [change](forward-proxy.md#renewed-certificates), the tickets of before stop working.
- That covers `--http3`, HTTP/3 intercepted from [transparent QUIC](transparent-mode.md#transparent-quic), and HTTP/3
  inside CONNECT-UDP with `--masque-intercept-quic`.
- QUIC that goes through the [stream hooks](quic-hooks.md) gets no tickets, so no resumption and no 0-RTT. The proxy
  cannot tell what in it is safe to replay.
- With [groups](groups.md#whose-a-connection-is) there are no tickets either.

</details>

### 0-RTT to the proxy

`--http3-0rtt` (`Http3Options.zeroRtt(true)`, `http3_0rtt=true`) lets a returning client send requests before its
handshake is done, which saves a round trip. It is off by default, for a reason:

**Early requests can be replayed.** Whoever captures a client's first packets can send them again, and the proxy would
act on them twice ([RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446#section-8)). So the proxy does this:

- **Only `GET`, `HEAD` and `OPTIONS` without a body go on.** Anything else, `CONNECT` included, gets `425 Too Early`,
  and the client sends it again after its handshake.
- **The server is told**, with `Early-Data: 1`. It may answer `425` itself, which the client gets.
- **Your filters can refuse more**, such as a `GET` with side effects:

  ```python
  def on_request(req, ctx):
      if ctx.early_data and "/checkout" in req.uri:
          return response(425, "too early\n")
  ```

In Java, that is `FlowContext.isEarlyData()`.

<details markdown>
<summary>How replays are limited</summary>

- A ticket's early data is accepted at most once. The ticket's age, as the client reports it, must also agree with the
  proxy's within 10 seconds, which a stale capture fails.
- Used tickets are kept in memory, per process, in a record of bounded size. When it is full, early data is refused.
- Refused early data costs the client only the round trip, as it sends it again.
- Early requests are not held back until the handshake is done. One stays marked even if the handshake has completed
  when it goes on. [RFC 8470](https://datatracker.ietf.org/doc/html/rfc8470) describes this use of `425`.

</details>

### 0-RTT to servers

With `--http3-upstream`, the proxy sends its own first request to a known server early, if it is a `GET`, `HEAD` or
`OPTIONS` without a body. Turn this off with `--no-http3-upstream-0rtt` (`Http3Options.upstreamZeroRtt`,
`http3_upstream_0rtt=false`).

<details markdown>
<summary>Tickets, and what happens when a server refuses</summary>

- The proxy keeps servers' tickets per server name and trust manager, for as long as it runs. A resumed session shows no
  certificate, so no other trust manager uses it. The ticket must allow early data.
- Other requests wait for the handshake.
- A server that rejects the early data gets it again after the handshake. So does one that answers `425 Too Early`.
- If the request itself arrived early (`Early-Data: 1`), its client gets the `425`.

</details>

## Limits

Every HTTP/3 connection from a client has limits that protect the proxy. These are the ones you may want to change:

| Limit | Default | When exceeded | Setting |
|---|---|---|---|
| Open requests per connection | 100 | New ones wait. | `maxConcurrentStreams`, `--http3-max-streams` |
| Bytes buffered per stream | 256 KiB | QUIC closes the connection. | `streamReceiveWindow` |
| Bytes buffered per connection | 1 MiB, or 64 KiB when [memory](../security.md#client-connection-limits) is short | QUIC closes the connection. | `connectionReceiveWindow` |
| Size of a request's headers | 24 KiB | `431`, and the connection goes on. | `maxFieldSectionSize` |
| Checking a client's address first (QUIC Retry) | from 64 unfinished handshakes on | | `retry`, `--http3-retry`: always |
| Time for a handshake | 10 seconds | QUIC closes the connection. | `--tls-handshake-timeout` |

```java
MicroProxy.bootstrap()
        .withHttp3Options(Http3Options.builder().maxConcurrentStreams(200).build())
        .start();
```

Some browsers send a `PRIORITY_UPDATE` frame for a request, and some clients a frame of a reserved type. So each request
stream allows 10 of the frames that `maxUnknownFrames` limits, and only those beyond that count. The limit holds for
servers too, on the proxy's HTTP/3 connections to them.

<details markdown>
<summary>Every limit, and what happens when it is exceeded</summary>

A window is 10 seconds (`rateWindow`).

| Limit | Default | When exceeded | Setting |
|---|---|---|---|
| Request streams open per connection | 100 | QUIC holds new streams back until one ends | `maxConcurrentStreams` |
| Bytes a peer sends ahead of the proxy, per stream | 256 KiB (QUIC flow control), plus 64 KiB read ahead | QUIC `FLOW_CONTROL_ERROR` | `streamReceiveWindow` |
| The same, per connection | 1 MiB | QUIC `FLOW_CONTROL_ERROR` | `connectionReceiveWindow` |
| Field section: names and values, plus 32 per field (SETTINGS_MAX_FIELD_SECTION_SIZE) | `max_request_headers_kb` for requests if set. Else `max_header_size` + `max_initial_line_length` (24 KiB) | `431` for a request, `502` for a response | `maxFieldSectionSize` |
| Request header fields, without pseudo-headers | 100 | `431`, and the connection goes on | [`max_headers_count`](protocol-policies.md#header-limits) |
| QPACK dynamic table, each way | 4096 bytes | `QPACK_ENCODER_STREAM_ERROR` | `qpackMaxTableCapacity` |
| Handshakes under way | 2048, and 256 from one address or IPv6 `/64` | first packets are dropped, and clients send them again. `downstream_quic_handshakes_dropped` counts them | none |
| Handshakes before addresses are checked with a Retry | 64, or a sixteenth of the [connection limit](../security.md#client-connection-limits) | the client gets a Retry, which costs one more round trip | `retry`, always |
| Streams blocked on the peer's QPACK encoder stream | 16, each for at most `idle_connection_timeout` | `QPACK_DECOMPRESSION_FAILED`, or the stream is rejected | `qpackBlockedStreams` |
| Frames of unknown and reserved types (`PRIORITY_UPDATE` is one), and empty DATA frames, beyond 10 for each request stream | 1000 per window | `H3_EXCESSIVE_LOAD` | `maxUnknownFrames` |
| Unidirectional streams of unknown and reserved types | 100 per window, each abandoned with `STOP_SENDING` | `H3_EXCESSIVE_LOAD` | `maxUnknownStreams` |
| Requests the client reset, or stopped with `STOP_SENDING`, before their response completed (Rapid Reset) | 100 per window | `H3_EXCESSIVE_LOAD` | `maxRapidResets` |
| A response stream whose client takes nothing, though its connection goes on | `idle_connection_timeout` | the stream is reset | `withIdleConnectionTimeout` |
| A QPACK stream of which the client takes nothing, while instructions for it wait | `idle_connection_timeout` | `H3_EXCESSIVE_LOAD` | `withIdleConnectionTimeout` |
| A connection with nothing to do | `idle_connection_timeout` (70 s), [sooner under pressure](overload-manager.md#timeouts-that-reduce_timeouts-scales) | QUIC's idle timeout closes it | `withIdleConnectionTimeout` |
| A request stream waiting for request data | `stream_idle_timeout`. Unset: `idle_connection_timeout` | `408` (`SI`) before the response, else the stream is reset | `withStreamIdleTimeout`, [`stream_idle_timeout`](protocol-policies.md#request-and-stream-timeouts) |
| A whole request, head and body, from the stream's opening | `request_timeout`, off by default | `408` before the response, else the stream is reset | `withRequestTimeout`, [`request_timeout`](protocol-policies.md#request-and-stream-timeouts) |

Of the frames that request streams allow, those that have not come are kept for later, up to the limit.

A video player that pauses for longer than `idle_connection_timeout` loses its response, as over HTTP/2, and has to ask for the
rest. Raise the timeout if your players do not. Tunnels and WebSockets may pause.

</details>

<details markdown>
<summary>Protocol violations and malformed requests</summary>

These close the connection:

| Violation | Code |
|---|---|
| a second control or QPACK stream, or a push stream from a client | `H3_STREAM_CREATION_ERROR` |
| frames out of place | `H3_FRAME_UNEXPECTED`, `H3_MISSING_SETTINGS` |
| a critical stream that ends | `H3_CLOSED_CRITICAL_STREAM` |
| bad settings | `H3_SETTINGS_ERROR` |
| bad QPACK | the QPACK standard's codes |

A malformed request only resets its stream, with `H3_MESSAGE_ERROR`. That is one with missing or repeated
pseudo-headers, upper-case or connection-specific fields, or a `content-length` that the DATA does not match.

</details>

<a id="http3-congestion-control"></a>

### Congestion control

The proxy's QUIC connections, to clients and to servers, use CUBIC. `--quic-congestion` (`quic_congestion`,
`Http3Options.quicCongestionControl`) chooses `newreno` or `bbr` instead.

BBR is experimental. It keeps its speed on paths that lose packets at random, such as wireless links, where CUBIC
collapses. It is not tuned to share a bottleneck fairly. See the [quic
module](https://github.com/mahmoudimus/MicroProxy/blob/main/quic/README.md#connection-internals).

### Shutting down

`stop()` sends `GOAWAY` and refuses new streams with `H3_REQUEST_REJECTED`, which clients retry elsewhere. Open streams
finish, for up to the graceful stop timeout. The connection closes when the client closes it, or after two seconds.

## Limitations and what is next

- Clients that use the proxy explicitly are kept on TCP, unless they use the forward proxy's HTTP/3 listener.
- Transparent QUIC finds the original server by the name in the ClientHello (SNI). It uses neither TPROXY nor
  `SO_ORIGINAL_DST`.
- HTTP/3 to servers works over direct connections only, and without client certificates.
- There is no server push. The proxy never asks for it (it sends no MAX_PUSH_ID).
- Other pages list the limits of [QUIC stream hooks](quic-hooks.md#limitations) and
  [CONNECT-UDP](masque.md#limitations).
