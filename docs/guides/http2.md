# HTTP/2

MicroProxy speaks HTTP/2 to clients and to servers. It is on by default over TLS, and you can turn either side off.

| | |
|---|---|
| **Is it on?** | Yes, for clients and servers that offer it over TLS. Others keep HTTP/1.1. |
| **Which jar?** | `http2-codec` next to `microproxy` ([Install](../getting-started/install.md#modules-and-artifacts)). The `microproxy-starlark` `-all` jar has it. |
| **How do I turn it off?** | `--no-http2` for clients, `--no-http2-upstream` for servers. |
| **What changes for filters?** | Little: each stream is a request of its own. [Several may run at once](#what-changes-for-filters). |

## Turn it on or off

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --port 8080 --mitm                              # on, both ways
java -jar microproxy.jar --port 8080 --mitm --no-http2 --no-http2-upstream # HTTP/1.1 only
java -jar microproxy.jar --port 8080 --http2-cleartext                   # without TLS too
```

**Java**

```java
MicroProxy.bootstrap()
        .withManInTheMiddle(new CertificateAuthorityMitmManager(ca))
        .withHttp2(false)              // to clients
        .withHttp2Upstream(false)      // to servers
        .start();
```

</div>

| HTTP/2 | By default | Flags | Property |
|---|---|---|---|
| to clients, over TLS | on | `--http2`, `--no-http2` | `http2` |
| to servers, over TLS | on | `--http2-upstream`, `--no-http2-upstream` | `http2_upstream` |
| to clients, [without TLS](#h2c-with-prior-knowledge) | off | `--http2-cleartext` | `http2_cleartext` |
| [nothing but HTTP/2](#h2c-only-listener), without TLS | off | `--http2-cleartext-only` | `http2_cleartext_only` |

The two sides are independent: an HTTP/1 client can reach an HTTP/2 server, and the other way round.

**Without the jar**, the defaults fall back to HTTP/1.1, which the proxy logs once at `INFO`
(`org.microproxy.impl.Http2Support`). If you asked for HTTP/2 explicitly, the proxy fails to start with an
`IllegalStateException`.

## What changes for filters

<a id="what-a-stream-looks-like-to-filters"></a>
<a id="concurrency"></a>
<a id="compatibility"></a>

- Each stream has its own filters, `FlowContext`, cache lookup, error answers and log lines, like an HTTP/1 request.
- **Streams run at the same time.** Filters and `ActivityTracker` callbacks for one client connection may run
  concurrently, on different threads.
- The request's version is `HTTP/2.0`, and so is the response's when the server speaks HTTP/2.
- `FlowContext.getStreamId()` is the stream's id, and 0 for HTTP/1.
- To keep something per client connection, use `ctx.getConnectionContext()` as the key.

To see or change the frames themselves, use [frame interception](frame-interception.md).

<details markdown>
<summary>How requests and responses are translated</summary>

**Requests from an HTTP/2 client**

- The URI is a path inside opened HTTPS. It is absolute (`http://host/path`) on the plain and TLS listeners, which are
  forward proxies.
- `:authority` becomes `Host`, and split `cookie` fields are joined. Trailers arrive in the `LastHttpContent`.
- An HTTP/1.1 server gets an HTTP/1.1 request line and `Via: 2 <alias>`. A body without `Content-Length` goes chunked,
  with its trailers.

**Responses to an HTTP/2 client**

- `Connection`, `Keep-Alive`, `Transfer-Encoding`, `Upgrade` and other connection fields are removed. `Content-Length`
  stays.
- Chunked trailers become a trailing HEADERS frame.
- A response with `Content-Length: 0` is one HEADERS frame.
- `100 Continue` goes only to a client that asked for it. Other 1xx responses, such as `103 Early Hints`, are passed on.
  They get the route's changes to response headers and lose `h3` in `Alt-Svc`, as final responses do. Filters and scripts do
  not see them. Where there are any, a `1xx` therefore passes with its status and `Link` only: a header that a filter takes
  out of responses must not get out this way.

**Requests to an HTTP/2 server**

- The request line and `Host` become `:method`, `:scheme`, `:authority` and `:path`.
- `Connection` and what it names, `Keep-Alive`, `Proxy-Connection`, `Transfer-Encoding` and `Upgrade` are removed.
- `cookie` is split. `te` is sent only as `te: trailers`, if the client sent that.

**Responses from an HTTP/2 server**

- Filters see an `HTTP/2.0` response. Without a `content-length`, its body is chunked (`Transfer-Encoding: chunked`).
- HTTP/1 clients get an `HTTP/1.1` status line, `Via: 2 <alias>` and the trailers.

**In the API**

- `FlowContext.equals` and `hashCode` compare the stream id too, so trackers keyed by it keep one entry per stream.
- The HTTP/2 methods of `HttpProxyServerBootstrap`, `getHttp2Options` among them, are default methods. Your own
  implementation of it still compiles.

</details>

## HTTP/2 to clients

<a id="negotiation"></a>

A client that offers `h2` in its TLS handshake gets HTTP/2, in HTTPS the proxy opens and on the proxy's own [TLS
listener](forward-proxy.md#tls-listener). A client that offers something else, or nothing, gets HTTP/1.1. The handshake
never fails over this.

In opened HTTPS, a server that chose HTTP/1.1 decides for the client too ([ALPN mirroring](mitm.md#alpn-mirroring)).

**Passwords.** In opened HTTPS, the `CONNECT` is authenticated, and its streams inherit that. On the plain and TLS
listeners, each stream needs its own `Proxy-Authorization`.

<details markdown>
<summary>Threads, server connections and logs</summary>

- One thread reads the connection's frames, and each stream runs on a virtual thread of its own. A slow stream does not
  hold up the others.
- With an HTTP/1.1 server, each stream takes a server connection of its own. Idle ones are reused by later streams of
  the same client connection. The `CONNECT`'s own server connection serves the first stream.
- The TLS log line shows what was chosen (`alpn=h2`).
- The TLS listener keeps its certificate, client authentication and socket settings.

</details>

## HTTP/2 to servers

The proxy offers `h2` on its TLS connections to servers. A server that picks it is spoken to in HTTP/2, and any other
keeps HTTP/1.1. An intercepted client that offered only `http/1.1` never gets HTTP/2 to the server.

- **One connection, many requests.** Requests to the same server share a connection, up to the server's stream limit.
  Then another is made.
- **Sharing between clients** needs the shared pool: `withSharedServerConnectionPool` and
  `withPoolSharedMitmConnections`.
- **Plain `http://` stays HTTP/1.1**, except to an [`h2c://` upstream](#h2c-to-a-reverse-proxys-upstream) or a [chained
  proxy that speaks HTTP/2](chained-proxies.md#http2-to-chained-proxies).
- **Slow clients** slow down only their own stream. The proxy does not buffer more than the stream's window for them.

<details markdown>
<summary>Which requests share a connection</summary>

- Requests share one only with the same target, the same route (direct, or which chained proxy) and the same MITM
  manager.
- A connection particular to one client serves only that client. That is one with a PROXY protocol header, or one whose
  TLS was set up by a `serverSslContext` or `configureServerSocket` override that takes a `FlowContext`.
- Private connections close with their client. Shared ones close after the idle timeout without streams.
- A burst of requests waits for the connection that one of them is making.
- An intercepted `CONNECT` that will use an existing connection makes none, and fires no connection hooks.
- When the server's `SETTINGS_MAX_CONCURRENT_STREAMS` is reached, the new connection counts against the shared pool's
  limits.
- `MitmManager.configureServerSocket` runs after `h2` is offered, and may change that.
- Through an HTTP `CONNECT` chained proxy or SOCKS, HTTP/2 works as on a direct connection.

</details>

<details markdown>
<summary>When a stream or connection fails</summary>

- A stream the server refuses (`REFUSED_STREAM`), or did not process before its `GOAWAY`, is sent again on another
  connection, up to three times. The request must have no body, or a buffered one.
- A `GOAWAY` lets the streams in progress finish, and starts no new ones.
- **Many cancelled requests:** servers close a connection for too many resets. So after 50 streams of a connection were reset
  within 30 seconds, new requests take another one, or a new one: at most two more, within the limits. If none can be made,
  they share those there are.
- Any other reset is a `ProxyFailure.BadServerResponse`: `proxyToServerFailure` is asked, and the client gets a `502`.
- Once the response has started, the client's stream is reset instead (HTTP/2), or its connection closed (HTTP/1).
- A connection error fails every stream on it. `PUSH_PROMISE` is refused, as push is off.

</details>

<details markdown>
<summary>Buffers, hooks and byte counts</summary>

- A stream buffers response data up to `initialWindowSize` (256 KiB). It gets more only as the client takes what is
  there.
- The connection's window (`connectionWindowSize`) is given back as data arrives, so one slow client does not hold up
  others.
- Connection hooks, timings, `upstreamStatus`, `HttpLogger` and the WARC recorder work per request, as with HTTP/1.1.
- A new connection fires its hooks for the request that made it. Later requests look like ones on a pooled connection.
- Bytes are counted per stream, and the connection's own frames for the connection ([activity
  tracking](../observability/activity-tracking.md)).

</details>

## Connection coalescing

One server often answers for several names. With coalescing on, a request for `b.example.com` may use a connection made
for `a.example.com`. It is off by default:

| Flag | Property | Java |
|---|---|---|
| `--http2-coalesce` | `http2_coalesce=true` | `Http2Options.builder().coalesceConnections(true)` |

Both must hold:

1. The server's certificate on that connection is valid for `b.example.com`.
2. `b.example.com` resolves to the same address, or the server named it in an ORIGIN frame.

A connection is never shared where the client certificate, the trust or other TLS settings would differ. What the client
sees does not change.

<details markdown>
<summary>Exact rules for names, addresses and TLS</summary>

**Names and addresses**

- The certificate needs a matching DNS subject alternative name. One wildcard may stand for the left-most label. The
  common name is not used.
- The name is resolved as for connecting: `withServerResolver`, DNSSEC and the `proxyToServerResolution*` hooks apply. A
  request that then needs its own connection does not resolve it again.
- Once a server has sent an ORIGIN frame, only the names in it count, and DNS is not asked. Its own name is always one.
- Through a chained proxy, only an ORIGIN frame allows another name.
- Names found to be served are remembered as long as the connection lives.

**Never coalesced**

- Requests that could not share a connection anyway: another route, MITM manager, or client of a private connection.
- Names for which the MITM manager gives another `SSLContext`.
- Connections that did not send their own name as SNI.
- An `SSLContext` with a client certificate, presented or not: it may be for some names only.
- An `SSLContext` that `SslContexts`, `CertificateAuthority` or `BrowserProfile` did not make: its trust manager may
  refuse one name and not another. The JDK's default context is shared, unless `javax.net.ssl.keyStore` is set.
- Managers that override `configureServerSocket`.
- Targets that are IP addresses.
- Requests whose filters chose a [TLS identity](mitm.md#server-name-and-verification-host) (`proxyToServerTlsIdentity`).
  They use only connections made with it.

**An intercepted `CONNECT`** for a name that a connection serves makes no connection. The client's certificate is made
from that server's.

**`421 Misdirected Request`** on a coalesced connection: that name is not sent there again. The request goes on a
connection of its own if it has no body, a buffered one, or one the server refused before reading (`Expect:
100-continue`). Otherwise the client gets the `421`.

**Stats.** `http2.upstream.coalesced_streams` counts streams on another name's connection.
`http2.upstream.misdirected_421_retry` counts requests sent again, also in their cluster's `upstream_rq_retry`. With
`--stats-per-host`, a request counts for its own name, and the connection for the name it was made for.

</details>

## Trailers and gRPC

gRPC works through `--mitm` with no further settings: unary and streaming calls, and error responses that are only
trailers. Trailers go end to end, also to and from HTTP/1 clients, in the chunked body.
What a filter, a script, a route or a setting removes from a request's headers, replaces or adds there, is removed from its
trailers too, as some servers read them as headers. Remove such a header without looking first whether it is there: a client may
send it in the trailers only. After `clear()` no
trailer passes, not even an upload's checksum: replace all headers with `set(all)`, or remove them by name.

**A filter that reads the pieces of request bodies stops two-way streaming.** The whole request is then sent before the
response is read, so that filters are never called from two threads at once. Without one, both directions flow at the
same time, between HTTP/1.1, HTTP/2 and HTTP/3 in any pairing. An `Upgrade` request is the exception.

While a client holds its side of a call open, its stream idle limit ends a call that a server does not answer: `408` with the flag
`SI`. The server is not charged with it, as the proxy cannot tell whether it waits for the client. [Active health
checks](reverse-proxy.md#active-health-checks) find a server that hangs.

To read calls, log them with [content views](content-views.md#content-views) (`--log-http-view auto`). Scripts can
rewrite messages with the [`protobuf` and `grpc` modules](scripting.md).

## h2c with prior knowledge

`--http2-cleartext` (`withHttp2Cleartext(true)`) serves HTTP/2 without TLS, known as `h2c`, on the plain listener. The
client must start with HTTP/2 directly. HTTP/1 clients on the same port are unaffected.

<details markdown>
<summary>Targets, protocols to servers, and Upgrade: h2c</summary>

- The proxy tells the two apart by the connection's first bytes, the HTTP/2 preface `PRI * HTTP/2.0`.
- Streams are proxy requests: `:scheme` and `:authority` name the target, and any target is valid.
- `http` requests reach servers as HTTP/1.1, or as HTTP/2 to an `h2c://` upstream.
- For `:scheme https`, secure WebSockets included, the [proxy opens TLS
  itself](forward-proxy.md#tls-origination-https-uris-without-connect), and may use HTTP/2 or HTTP/3 there.
- `Upgrade: h2c`, which is deprecated, is ignored, also beside `websocket`: the request is answered in HTTP/1.1. A
  transparent proxy [may send it on](../security.md#uninvited-protocol-switches).

</details>

### h2c-only listener

If only HTTP/2 clients use the listener, such as in front of gRPC servers, `--http2-cleartext-only` refuses everything
else:

```bash
java -jar microproxy.jar --port 8080 --mode reverse:https://grpc.example.com \
    --http2-cleartext-only
```

- It turns on `--http2-cleartext` (in Java, `withHttp2CleartextOnly(true)`).
- Any other connection gets a `GOAWAY` with `PROTOCOL_ERROR` and is closed.
- The proxy fails to start if it also has a TLS listener, SOCKS, transparent mode or a `tcp://` reverse proxy.
- The admin API's `/listeners` shows the listener as `h2c` alone.

### h2c to a reverse proxy's upstream

An `h2c://` upstream is spoken to in HTTP/2 without TLS. With both, cleartext gRPC goes through end to end:

```bash
java -jar microproxy.jar --port 8080 --mode reverse:h2c://127.0.0.1:50051 \
    --http2-cleartext-only
```

There is no fallback: an upstream that does not answer in HTTP/2 fails the request with `502`. See [Reverse proxy
mode](reverse-proxy.md#reverse-proxy-mode).

<details markdown>
<summary>Port, connection limits, WebSockets and traces</summary>

- The port is 80 if you name none (`--mode reverse:h2c://host[:port]`). The proxy sends `:scheme http`.
- Requests share a connection up to the upstream's `SETTINGS_MAX_CONCURRENT_STREAMS`.
- With the shared pool, `withMaxConnectionsPerHost` and `withMaxConnections` apply as to an `http://` upstream. When all
  are full, a request waits for a place, then gets `503`.
- The proxy fails to start if HTTP/2 to servers is off (`--no-http2-upstream`).
- A WebSocket needs the upstream's extended `CONNECT`.
- Traces and OpenTelemetry CLIENT spans report the attempt as not TLS (`url.full` is `http://`).

</details>

## CONNECT and WebSockets

`CONNECT` and WebSockets work over HTTP/2 as they do over HTTP/1, each on a stream of its own. Closing one does not
close the connection or its other streams.

- **`CONNECT`** on the plain and TLS listeners is intercepted by the same rules as an HTTP/1 `CONNECT` ([Deciding what
  to intercept](mitm.md#deciding-what-to-intercept-the-clienthello)).
- **WebSockets** may use HTTP/1 on one side and HTTP/2 on the other. A server that does not take them over HTTP/2 gets a
  separate HTTP/1.1 connection.
- **Filters see a WebSocket as in HTTP/1:** a `GET` with `Upgrade: websocket`, and a `101` as its answer. The [WebSocket
  hooks](websockets.md#websocket-frames-and-messages) and limits are the same.

<a id="remaining-limits"></a>

Inside opened HTTPS, a request for a host other than the intercepted one gets `421 Misdirected Request`. The client then
retries on a connection of its own.

<details markdown>
<summary>How CONNECT streams work</summary>

- A `CONNECT` stream has `:method CONNECT` and `:authority host:port`, and no `:scheme` or `:path`.
- Its `200` leaves the stream open, and DATA frames carry the bytes. END_STREAM closes one direction.
- RST_STREAM closes the tunnel's server connection. It does not count as a rapid reset.
- An intercepted stream carries the client's TLS session. Its requests, HTTP/1.1 or HTTP/2, belong to a client
  connection of their own, covered by the `CONNECT`'s credentials.
- The first bytes decide, as in HTTP/1: host rules, ClientHello hooks, ALPN mirroring, plain HTTP, or another protocol.
- A server that does not speak TLS gets a plain tunnel.
- To a chained HTTP proxy, the stream goes as an HTTP/1.1 `CONNECT`, or [over
  HTTP/2](chained-proxies.md#http2-to-chained-proxies).
- Inside opened HTTPS, a plain `CONNECT` and a `:scheme http` request go to the intercepted server. The client takes it
  for its HTTPS proxy ([In front of an HTTP or HTTPS proxy](chained-proxies.md#in-front-of-an-http-or-https-proxy)).

</details>

<details markdown>
<summary>How WebSocket streams work</summary>

- The proxy advertises `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`.
- The client sends `:method CONNECT`, `:protocol websocket`, `:authority`, `:path`, and `:scheme` `http` (ws) or `https`
  (wss). The answer is a `200` that leaves the stream open.
- WebSocket frames travel in DATA frames, whose boundaries mean nothing. `Connection` and `Upgrade` are not allowed as
  HTTP/2 fields.
- A TLS server that advertises `SETTINGS_ENABLE_CONNECT_PROTOCOL` gets the WebSocket on the shared HTTP/2 connection.
- Filters see a request with version `HTTP/2.0` and generated upgrade headers. `upstreamStatus` keeps the server's real
  status.
- A filter that rejects the handshake ends the exchange, and nothing is relayed.
- For `wss` on the plain and TLS listeners, the proxy opens TLS with the MITM manager's settings. Without a manager, it
  uses the JVM's trust store.
- `:protocol connect-udp` opens a UDP flow on a forward proxy with `--masque` or `--http3` ([CONNECT-UDP](masque.md)).
  Elsewhere it gets `501`, as do other protocols.

</details>

## Limits

Every limit has a default that suits browsers and API clients, and protects the proxy from hostile ones. These are the
ones you may want to change:

| Limit | Default | When exceeded | Setting |
|---|---|---|---|
| Open streams per connection | 100 | The stream is refused, and clients retry. | `maxConcurrentStreams`, `--http2-max-streams` |
| Request bytes buffered per stream | 256 KiB | The stream is reset. | `initialWindowSize` |
| Request bytes buffered per connection | 1 MiB | The connection is closed. | `connectionWindowSize` |
| Size of a request's headers | 24 KiB, or `max_request_headers_kb` | `431`, and the connection goes on. | `maxHeaderListSize` |

```java
MicroProxy.bootstrap()
        .withHttp2Options(Http2Options.builder().maxConcurrentStreams(200).build())
        .start();
```

The first three are [properties](../reference/properties.md) too: `http2_max_concurrent_streams`,
`http2_initial_window_size` and `http2_connection_window_size`.

<details markdown>
<summary>Every limit, and what happens when it is exceeded</summary>

A window is 10 seconds (`rateWindow`). "Calm" stands for `GOAWAY ENHANCE_YOUR_CALM`, which closes the connection.

| Limit | Default | When exceeded | Setting |
|---|---|---|---|
| Open streams per connection | 100 | `REFUSED_STREAM` | `maxConcurrentStreams` |
| Request bytes buffered per stream | 256 KiB, its flow-control window | stream reset `FLOW_CONTROL_ERROR` | `initialWindowSize` |
| Request bytes buffered per connection | 1 MiB, the connection window | `GOAWAY FLOW_CONTROL_ERROR` | `connectionWindowSize` |
| Request header list: names and values, plus 32 per field | `max_request_headers_kb` if set. Else `max_header_size` + `max_initial_line_length` (24 KiB) | `431` on the stream | `maxHeaderListSize` |
| Request header fields, without pseudo-headers | 100 | `431` on the stream | [`max_headers_count`](protocol-policies.md#header-limits) |
| Encoded header block, with CONTINUATION frames | 64 KiB, or the header list limit plus 4 KiB if larger | Calm | |
| CONTINUATION frames per header block | 128 | Calm | |
| HPACK dynamic table | 4096 bytes | `GOAWAY COMPRESSION_ERROR` | |
| Frame size | 16384 bytes | `GOAWAY FRAME_SIZE_ERROR` | |
| Streams reset by the client before their response completed, or refused (Rapid Reset, CVE-2023-44487). [What does not count](#frames-that-come-with-requests) | 100 per window | Calm | `maxRapidResets` |
| PING frames, beyond [one for each DATA frame sent](#frames-that-answer-a-download) | 100 per window | Calm | `maxPings` |
| SETTINGS frames | 100 per window | Calm | `maxSettings` |
| Answers the peer leaves unread: PING and SETTINGS acknowledgements, WINDOW_UPDATE, RST_STREAM. Holds for servers too | 1000 | Calm | |
| RST_STREAM and PRIORITY frames, beyond [one RST_STREAM and 10 PRIORITY for each stream opened](#frames-that-come-with-requests) | 1000 per window | Calm | `maxResets` |
| WINDOW_UPDATE frames, beyond [20 for each DATA frame sent](#frames-that-answer-a-download) | 10000 per window | Calm | `maxWindowUpdates` |
| Empty DATA frames, without END_STREAM | 1000 per window | Calm | `maxEmptyFrames` |
| Acknowledging the proxy's SETTINGS | 10 seconds | `GOAWAY SETTINGS_TIMEOUT` | `settingsAckTimeout` |
| A connection with no open streams | `idle_connection_timeout` (70 s) | `GOAWAY NO_ERROR`, then closed | `withIdleConnectionTimeout` |
| A stream waiting for request data | `stream_idle_timeout`. Unset: `idle_connection_timeout` | `408` (`SI`) before the response, else the stream is reset | `withStreamIdleTimeout`, [`stream_idle_timeout`](protocol-policies.md#request-and-stream-timeouts) |
| A whole request, head and body | `request_timeout`, off by default | `408` before the response, else the stream is reset | `withRequestTimeout`, [`request_timeout`](protocol-policies.md#request-and-stream-timeouts) |
| A stream waiting for flow-control window | `idle_connection_timeout` | the stream is reset | `withIdleConnectionTimeout` |
| A write the client does not read | `idle_connection_timeout` | the connection is closed | `withIdleConnectionTimeout` |

Towards servers:

| Limit | Default | When exceeded | Setting |
|---|---|---|---|
| Response bytes buffered per stream | 256 KiB, its window | the server waits | `initialWindowSize` |
| A connection with no streams | `idle_connection_timeout` | `GOAWAY NO_ERROR`, then closed | `withIdleConnectionTimeout` |
| A server that sends nothing for a stream | `idle_connection_timeout` | `504` | `withIdleConnectionTimeout` |
| A write the server does not read | `idle_connection_timeout` | the connection is closed | `withIdleConnectionTimeout` |

A client connection holds at most its connection window of request data, two 16 KiB I/O buffers and its HPACK tables.

</details>

<details markdown>
<summary>Protocol violations and malformed messages</summary>

These close the connection, with `GOAWAY` and the error the HTTP/2 standard names:

- a bad preface, or a first frame other than SETTINGS;
- even or decreasing stream ids (`PROTOCOL_ERROR`, `STREAM_CLOSED`), or frames on idle streams;
- `PUSH_PROMISE` from a client.

These only reset their stream:

- missing or repeated pseudo-headers, and upper-case or connection-specific fields;
- a `content-length` that the DATA does not match;
- a stream that depends on itself;
- frames a client sends on a stream after resetting it (`STREAM_CLOSED`).

A malformed response from a server resets its stream, and the client gets a `502`.

</details>

### Frames that answer a download

A client sends WINDOW_UPDATE frames, and a gRPC client PING frames, as fast as the proxy sends it data. So each DATA
frame the proxy sends allows 20 WINDOW_UPDATE frames and one PING. `maxWindowUpdates` and `maxPings` count only those
beyond that.

<details markdown>
<summary>What is kept for later, and DATA that allows nothing</summary>

- Allowed frames that have not come are kept for later, up to the limit.
- An empty DATA frame allows none.
- Nor does one that the client's window cut to less than 1 KiB with data left to send. A client could otherwise ask for
  its data byte by byte, and send as many frames as it liked.
- Without DATA, the limits are what they say.

</details>

### Frames that come with requests

A client may reset a stream whose response came before its request had ended. A browser sends PRIORITY frames when a
request's priority changes. So each stream the client opens allows one RST_STREAM and 10 PRIORITY frames. `maxResets`
counts only those beyond that.

`maxRapidResets` still counts each stream reset before its response completed. A reset that ends an open tunnel does not
count.

<details markdown>
<summary>What is kept for later, and resets at the end of a response</summary>

- Allowed frames that have not come are kept for later, up to the limit, for each of the two kinds. Without new streams,
  the limit is what it says.
- A client may reset a stream as soon as it reads the end of the response. So a reset does not count as rapid once the
  proxy writes the frame that ends the response.
- It does count while that frame waits for others to be written.

</details>

## Shutting down

`stop()` sends `GOAWAY` to HTTP/2 clients, refuses new streams and lets the open ones finish, for up to the graceful
stop timeout. Then the connections to servers get `GOAWAY` and are closed.

## Conformance (h2spec)

CI runs [h2spec](https://github.com/summerwind/h2spec) in strict mode against the `h2c` listener. All 147 cases pass on
the [h2c-only listener](#h2c-only-listener), and all but one on a listener shared with HTTP/1.

<details markdown>
<summary>The case left out, and how to run it</summary>

The run on a shared listener leaves out `http2/3.5/2` (*Sends invalid connection preface*), which expects `GOAWAY` or a
closed connection. On a shared listener, a connection without the preface is HTTP/1. It gets an HTTP/1 error response
before it is closed.

```bash
mvn -DskipTests test-compile -pl microproxy -am
# a listener shared with HTTP/1 (--http2-cleartext)
.github/scripts/h2spec.sh --strict
# the h2c-only listener
H2SPEC_TARGET_OPTS=-Dh2spec.cleartextOnly=true .github/scripts/h2spec.sh --strict
```

The script downloads h2spec v2.6.0, or uses `$H2SPEC`. Its target is `org.microproxy.H2specTarget` from the test
sources: a proxy with a filter that answers every request with `200`.

</details>

## gRPC interop (grpcio)

CI also runs real gRPC clients and servers (grpcio) through the proxy, on every push and pull request.

<details markdown>
<summary>What is covered, and how to run it</summary>

The client goes through the proxy with `CONNECT` (grpcio's `grpc.http_proxy`) and trusts its CA. The proxy speaks HTTP/2
on both sides. The calls:

- unary, with text and binary metadata both ways;
- server, client and bidirectional streaming, each message answered while the request stays open;
- an error, `INVALID_ARGUMENT`, with a `google.rpc.Status` in `grpc-status-details-bin`;
- a deadline (`grpc-timeout`), which the server sees and which ends the call;
- a cancellation, whose `RST_STREAM` `CANCEL` reaches the server;
- large messages: 8 MiB each way, 4 x 2 MiB from the server, and 6 MiB and 1 MiB to it.

`GrpcInteropTest` runs them directly and through a `FrameInterceptor`. `ScriptedGrpcInteropTest` does so through an
`on_frame` script, and `ReverseProxyH2cTest` over `h2c`. Without grpcio they are skipped, except in
[CI](https://github.com/mahmoudimus/MicroProxy/blob/main/.github/workflows/ci.yml), which sets
`-Dgrpc.interop.required=true`.

```bash
python3 -m pip install grpcio==1.84.0
mvn -pl microproxy,microproxy-starlark -am verify \
    -Dtest=GrpcInteropTest,ScriptedGrpcInteropTest \
    -Dsurefire.failIfNoSpecifiedTests=false -Dgrpc.interop.python=python3
```

</details>
