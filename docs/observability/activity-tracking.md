# Activity tracking and timings

Follow connections, exchanges, tunnels and flows from Java with `ActivityTracker` callbacks: where
each response came from, per-exchange timings, failures, TLS handshakes and one record per exchange
or flow. Use this page to build your own logging or metrics; the [access log](access-logs.md),
[metrics](metrics.md) and [OpenTelemetry](opentelemetry.md) are built on the same data.

<a id="observability"></a>

## `ActivityTracker` callbacks

`ActivityTracker` callbacks run on the connection's virtual thread. Besides LittleProxy's events:

- **Where a response came from:** `responseSentToClient(ctx, response, source)` receives a
  `ResponseSource`: `SERVER` (relayed, maybe with headers or body edited in place), `PROXY` (the
  proxy's error answers, `407`, the `CONNECT` `200`), `FILTER` (a short-circuit, a failure answer
  from a filter, or a server or proxy response a filter replaced or gave another status), `CACHE`
  or `REPLAY` (a recorded response from `ServerReplay`).
  `ctx.upstreamStatus()` is the status the server sent, so a `500` a filter turned into a `200`
  still shows. The two-argument callback keeps working.
- **Timings:** `ctx.timings()` returns a `FlowTimings` snapshot for the exchange in progress:
  `dnsLookup()`, `connect()`, `tlsHandshake()` (towards the server or a TLS chained proxy),
  `clientTlsHandshake()`, `timeToFirstByte()` and `total()`, plus the raw offsets from the first
  byte of the request. A request on a reused connection has no lookup or connect; when intercepting,
  the server handshake belongs to the `CONNECT` exchange. Take the snapshot in
  `responseCompleted(ctx, response)`, which follows the last byte of the response. Recording costs
  a few `System.nanoTime()` calls and no allocation per request.
- **Server-side failures:** `serverConnectionExceptionCaught(serverContext, cause)` reports each
  failed connection attempt, server timeout or bad response once, with the server (or chained
  proxy) it concerned. Client-side errors still go to `connectionExceptionCaught`.
- **TLS handshakes:** `tlsHandshakeFailed(ctx, clientSide, cause)` reports each failed or timed-out
  handshake: with a client (TLS listener or interception) or with a server or TLS chained proxy
  (then `ctx` is a `FullFlowContext` naming it), including one the server (or a chained proxy in
  front of it) ended by closing or resetting the connection, each attempt at a route once.
- **Server TLS session:** `FullFlowContext.getServerSslSession()` is the session with the origin
  server of the connection a request is sent on, already established in `requestSentToServer`;
  `null` without TLS with the server ([details](../guides/filters.md#the-servers-tls-session)).
- **Correlation:** `ctx.getConnectionId()` and `ctx.acceptedAt()` identify the client connection,
  and the proxy's log lines about it start with `[conn <id>]`.
- **HTTP/2 streams:** `ctx.getStreamId()` names the stream (0 for HTTP/1), and log lines about it
  start with `[conn <id> stream <id>]`. Each stream has its own context, with its own timings and
  upstream status; contexts are equal only for the same connection and stream, and
  `ctx.getConnectionContext()` is the connection's. Callbacks for one connection's streams run
  concurrently, on the streams' threads. A stream that ends without a complete response (the
  client reset it, or the connection closed) is reported with `connectionExceptionCaught(streamCtx,
  cause)`. The request's `protocolVersion()` is `HTTP/2.0`; access logs say `HTTP/2`, as Envoy does.
- **Bytes over HTTP/2 and HTTP/3:** `bytesReceivedFromClient` and `bytesSentToClient` report a
  stream's bytes against the stream's context, with its own user, and the rest against the
  connection's. A stream's are its HEADERS (with their CONTINUATIONs) and DATA frames, and the
  client's RST_STREAM for it; over HTTP/3, every byte of its request stream. The connection's are
  the preface, SETTINGS, PING, GOAWAY, WINDOW_UPDATE, PRIORITY and extension frames (those a frame
  interceptor adds included), the RST_STREAM the proxy sends, bytes that are no frame, and frames of
  a stream whose exchange has ended. A
  stream's bytes that arrive before it is authenticated are reported once its user is known, and all
  of a stream's are reported before its `flowEnded`, so a tracker that totals per user there has
  them. A stream that carries a tunnel or an intercepted session (a `CONNECT`) reports its bytes,
  with its user, until it ends: after the `CONNECT`'s `flowEnded`. Together they add up to the bytes
  the connection read and wrote; a byte sent counts when the frame writer accepts it. When each
  stream authenticates on its own, the connection's context has no user: its bytes are no stream's
  user's. On a relay with per-backend authentication, a stream's user is known once its backend's
  access rule decided it. An HTTP/2 connection to a server reports its bytes the same way: each
  exchange's frames against its server context, the connection's own (a frame cut short or that
  failed to decode included) against a context of the connection's, with its server and no client
  or user, so that none is reported on an exchange's context after its `flowEnded`.
  The callbacks run on a thread of the connection, never with a connection or stream I/O or state
  lock held: the connection's reader for what it read (before it acts on the frame) and for the
  frames it writes itself, a stream's thread for what it wrote, and the thread that ends or settles
  a stream for counts held until then (until its user is known, say). Counts are reported in the order they were
  made, a frame received before the reply it caused (a PING before its ACK); those of a flow and
  direction made one after another add up, so one call may carry several frames' bytes. One
  stream's bytes are reported one call at a time: bytes of a stream whose report is in progress on
  another thread are handed to that thread, which reports them next, so the reader is not held up
  by a tracker that blocks on a stream's thread. A stream's end waits for a report of its own bytes
  in progress, never for another flow's. A `CONNECT` tunnel's or session's stream is the exception:
  its bytes are its own until the stream ends, after its `CONNECT`'s `flowEnded`, which does not
  wait for them. A tracker must therefore not block for long on the
  reader's reports, and must never wait in a byte callback for an event of the same flow (its
  `flowEnded`) or of another flow of the connection. A relay that writes through a stream under an output lock of its own (a
  WebSocket's or a TCP session's) may still hold that one when the callback runs. Bytes a writer
  still holds as the connection closes (a write in progress then) may be reported after
  `clientDisconnected` or `serverDisconnected`.
- **Transparent QUIC:** each flow of the [transparent QUIC](../guides/transparent-mode.md#transparent-quic) listener is a
  client connection of its own (`clientConnected` ... `clientDisconnected`, with
  `ctx.isTransparentQuic()` true), whose made-up `CONNECT` is reported as a request.
  `transparentQuicFlowDecided(ctx, clientHello, intercepted, reason)` says whether it is
  intercepted or relayed, and why; a relayed flow then reports `serverConnected`, the bytes both
  ways and `serverDisconnected`. The logger `org.microproxy.impl.TransparentQuicListener` writes
  each decision, and why a new client was dropped, at DEBUG.
- **Why an exchange ended as it did:** `ctx.failure()` (the `ProxyFailure` the proxy answered, set
  before filters see it), `ctx.responseFlags()` (Envoy's flags: `UF`, `DC`, `UT`, ...) and
  `ctx.responseCodeDetails()` (`via_upstream`, `proxy_failure:connect_failed`, ...); see
  [Response flags and details](../reference/response-flags.md#response-flags-and-details). Filters may add their own with
  `ctx.addResponseFlag(flag)` and `ctx.setResponseCodeDetails(details)`.
- **One record per exchange or flow:** `flowEnded(record)` comes once per HTTP exchange, when it
  has ended however it ended, and once per tunnel (`CONNECT`, SOCKS, WebSocket, TCP hooks),
  CONNECT-UDP flow and relayed or stream-intercepted QUIC flow when it closes. The `FlowRecord`
  has the request and response heads, the bytes each way (to the client and on the server's
  wire), the upstream and local addresses and TLS sessions, the duration, the flags and details,
  what kind of flow it was, and, for an intercepted `CONNECT` and the requests inside its session,
  the server handshake mode it used (`serverHandshake()`: `DEFERRED` or `EAGER`, see [Server TLS
  failures](../guides/mitm.md#server-tls-failures)); the [access log](access-logs.md#access-logs-envoy-compatible) is made of them.
- **In filters:** `HttpFilters.proxyToClientResponseSent(response, source)` is called once a
  response has been written in full, whoever made it, with the head as sent and its
  `ResponseSource`; `ctx.timings()` covers the whole exchange by then.
  `HttpFilters.exchangeEnded(completed)` follows exactly once however the exchange ended (also
  when the client left half-way, the server failed or a filter aborted; for tunnels when they
  close), so filters can release what they hold per exchange.

## TLS handshake log lines

The logger `org.microproxy.impl.Tls` writes one line per handshake event, without stack traces:

| event | level | contents |
|---|---|---|
| started | DEBUG | peer address, host, the proxy's TLS role (`mode=client` / `server`), whether a client certificate is required |
| succeeded | DEBUG | the same, the duration, negotiated protocol and cipher suite, the ALPN protocol (`alpn=h2`) when one was negotiated, and the SNI name a client asked for |
| failed with a client | DEBUG | the error and its root cause (`certificate_unknown`, `no cipher suites in common`, `TLS handshake not finished within 10000 ms`, ...), and a certificate summary: the proxy's own certificate, then the peer's chain (subject, issuer, `notAfter`, SANs) |
| failed with a server or chained proxy | WARNING for certificate problems (untrusted, expired, wrong name, client certificate refused), DEBUG when the server does not speak TLS (it answered with bytes that are not TLS; the `CONNECT` is tunnelled instead), INFO otherwise (timeouts, protocol mismatches, a connection closed or reset during the handshake) | the same |

Client handshakes fail routinely (clients giving up, scanners, clients that do not trust the
interception CA), hence DEBUG. The JDK discards a peer chain it rejected for an unknown issuer, so
for that failure the summary has no peer chain. Turn the lines on with, for example,
`-Djava.util.logging.config.file=...` setting `org.microproxy.impl.Tls.level = FINE`.
