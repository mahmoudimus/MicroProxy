# Activity tracking and timings

Follow connections, requests, tunnels and bytes from Java, to build your own logging or metrics. The
[access log](access-logs.md), [metrics](metrics.md) and [OpenTelemetry](opentelemetry.md) may already have what you need.

<a id="observability"></a>

## `ActivityTracker` callbacks

Extend `ActivityTrackerAdapter`, override what you need, and add it with `plusActivityTracker`:

```java
MicroProxy.bootstrap()
        .withPort(8080)
        .plusActivityTracker(new ActivityTrackerAdapter() {
            @Override
            public void flowEnded(FlowRecord record) {
                System.out.println(record);
            }
        })
        .start();
```

Callbacks run on the connection's own thread, so a slow one slows that connection. LittleProxy's callbacks are all here;
these are the ones MicroProxy adds:

| To learn | Use | Good to know |
|---|---|---|
| everything about a finished request or tunnel | `flowEnded(record)` | Comes once, however it ended. [What it holds](#one-record-per-exchange) |
| where a response came from | `responseSentToClient(ctx, response, source)` | `SERVER`, `PROXY`, `FILTER`, `CACHE` or `REPLAY`. [What each means](#where-a-response-came-from) |
| what status the server really sent | `ctx.upstreamStatus()` | Still `500` when a filter made it a `200` |
| how long each step took | `ctx.timings()` | Read it in `responseCompleted`. [The steps](#timings) |
| that a server failed | `serverConnectionExceptionCaught(serverContext, cause)` | Once per failed attempt, timeout or bad response. Client errors go to `connectionExceptionCaught` |
| that a TLS handshake failed | `tlsHandshakeFailed(ctx, clientSide, cause)` | Once per attempt. For servers, and for [clients of an opened `CONNECT`](../guides/mitm.md#when-a-client-rejects-the-certificate), `ctx` is a `FullFlowContext` that names the server |
| the TLS session with the server | `FullFlowContext.getServerSslSession()` | Set by `requestSentToServer`; `null` without TLS ([details](../guides/filters.md#the-servers-tls-session)) |
| why an exchange ended as it did | `ctx.failure()`, `ctx.responseFlags()`, `ctx.responseCodeDetails()` | [Response flags](../reference/response-flags.md#response-flags-and-details). A filter can add its own with `ctx.addResponseFlag(flag)` and `ctx.setResponseCodeDetails(details)` |
| which connection this is | `ctx.getConnectionId()`, `ctx.acceptedAt()` | The proxy's log lines start with `[conn <id>]` |
| which HTTP/2 stream this is | `ctx.getStreamId()` | 0 for HTTP/1. [Streams](#http2-streams) |
| how many bytes went each way | `bytesReceivedFromClient`, `bytesSentToClient` | [Whose bytes are whose](#bytes-over-http2-and-http3) |

### Where a response came from

| `ResponseSource` | The response |
|---|---|
| `SERVER` | came from the server, perhaps with its headers or body edited on the way |
| `PROXY` | is the proxy's own: an error, a `407`, the `200` of a `CONNECT` |
| `FILTER` | was made by a filter, or a filter replaced it or changed its status |
| `CACHE` | came from the cache |
| `REPLAY` | is a recorded one, from `ServerReplay` |

The callback with two arguments still works.

### Timings

`ctx.timings()` is a `FlowTimings` snapshot:

| Step | Measures |
|---|---|
| `dnsLookup()` | finding the server's address |
| `connect()` | opening the connection |
| `tlsHandshake()` | TLS with the server, or with a TLS chained proxy |
| `clientTlsHandshake()` | TLS with the client |
| `timeToFirstByte()` | the wait for the response's first byte |
| `total()` | all of it |

It also has the raw offsets from the request's first byte. A request on a connection that was open already has no lookup
and no connect. With interception, the server's handshake belongs to the `CONNECT`, not to the requests inside. Recording
costs a few `System.nanoTime()` calls per request and allocates nothing.

### One record per exchange

`flowEnded(record)` comes once for each HTTP exchange, and once when a tunnel, a CONNECT-UDP flow or a QUIC flow closes.
(Tunnels are `CONNECT`, SOCKS, WebSocket and TCP hooks; QUIC flows are the relayed ones and those whose streams are
intercepted.) The `FlowRecord` holds:

- the request's and the response's head;
- the bytes each way, to the client and on the server's wire;
- the addresses and TLS sessions;
- the duration, flags and details, and the kind of flow;
- for an intercepted `CONNECT` and the requests in it, `serverHandshake()`: `DEFERRED` or `EAGER`
  ([what that means](../guides/mitm.md#server-tls-failures)).

The [access log](access-logs.md#access-logs-envoy-compatible) is made from these records.

### In filters

A filter can learn the same without a tracker:

- `HttpFilters.proxyToClientResponseSent(response, source)` comes once a response has been written in full, whoever made
  it. `ctx.timings()` covers the whole exchange by then.
- `HttpFilters.exchangeEnded(completed)` comes exactly once, also when the client left, the server failed or a filter
  aborted. For a tunnel, it comes when the tunnel closes. Release what you hold for the exchange here.

## HTTP/2 streams

Each stream has a context of its own, with its own timings and upstream status. `ctx.getConnectionContext()` is the
connection's.

- Streams of one connection run at the same time, so their callbacks do too, each on its stream's thread.
- Two contexts are equal only for the same connection and stream.
- A stream that ends without a complete response is reported with `connectionExceptionCaught(streamCtx, cause)`.
- Log lines start with `[conn <id> stream <id>]`.
- The request's `protocolVersion()` is `HTTP/2.0`. Access logs say `HTTP/2`, as Envoy does.

## Bytes over HTTP/2 and HTTP/3

One connection carries many requests, so each byte is reported either for a stream or for the connection. Together they
add up to all the bytes read and written.

| Bytes | Reported for |
|---|---|
| HEADERS (with CONTINUATION) and DATA | the stream |
| the client's RST_STREAM | the stream |
| everything on an HTTP/3 request stream | the stream |
| preface, SETTINGS, PING, GOAWAY, WINDOW_UPDATE, PRIORITY, extension frames, and those a frame interceptor adds | the connection |
| the proxy's own RST_STREAM | the connection |
| frames of a stream whose exchange has ended, and bytes that are no frame | the connection |

**Add up a user's bytes in `flowEnded`.** All of a stream's bytes are reported before it, with the stream's user. Bytes
that arrive before the user is known wait until it is.

**The exception is a `CONNECT`.** Its stream goes on after its `flowEnded`, and reports its bytes, with its user, until the
tunnel or the intercepted session ends.

**Never wait in a byte callback** for another event of the same connection, such as its `flowEnded`. A tracker that blocks
there for long holds up the connection.

<details markdown>
<summary>The exact rules: threads, order and server connections</summary>

**Threads**

- Callbacks run on a thread of the connection: its reader for what it read (before it acts on the frame) and for frames it
  writes itself, a stream's thread for what that wrote, and the thread that ends or settles a stream for counts held until
  then.
- No connection, stream I/O or state lock is held. A relay that writes through a stream under an output lock of its own
  (a WebSocket's or a TCP session's) may still hold that one.
- One stream's bytes are reported one call at a time. If another thread is reporting that stream, it is handed the new
  bytes and reports them next, so the reader is not held up.
- A stream's end waits for a report of its own bytes that is in progress, never for another flow's. A `CONNECT`'s
  `flowEnded` does not wait.

**Order and counts**

- Counts come in the order they were made: a PING before its ACK.
- Counts of one flow and direction made one after another add up, so one call may cover several frames.
- A sent byte counts when the frame writer accepts it.
- Bytes that a write in progress still holds as the connection closes may come after `clientDisconnected` or
  `serverDisconnected`.

**Users**

- When each stream authenticates on its own, the connection's context has no user.
- On a relay with authentication per backend, a stream's user is known once the backend's access rule has decided.

**Connections to servers**

- An HTTP/2 connection to a server reports the same way: each exchange's frames for its server context.
- The connection's own bytes, with frames cut short or that failed to decode, go to a context of the connection's, which
  has a server but no client or user. So nothing is reported on an exchange's context after its `flowEnded`.

</details>

## Transparent QUIC

Each flow of the [transparent QUIC](../guides/transparent-mode.md#transparent-quic) listener counts as a client connection
of its own, from `clientConnected` to `clientDisconnected`. `ctx.isTransparentQuic()` is true, and its made-up `CONNECT` is
reported as a request.

`transparentQuicFlowDecided(ctx, clientHello, intercepted, reason)` says whether the flow is intercepted or relayed, and
why. A relayed flow then reports `serverConnected`, the bytes both ways and `serverDisconnected`. The logger
`org.microproxy.impl.TransparentQuicListener` writes each decision at DEBUG, and why a new client was dropped.

## TLS handshake log lines

The logger `org.microproxy.impl.Tls` writes one line per handshake event, without stack traces:

| Event | Level | Contents |
|---|---|---|
| started | DEBUG | the peer's address, the host, the proxy's role (`mode=client` or `server`), and whether a client certificate is required |
| succeeded | DEBUG | the same, with the duration, protocol, cipher suite, ALPN (`alpn=h2`) and the name a client asked for |
| failed with a client | DEBUG | the error and its cause, the proxy's own certificate, then the peer's chain (subject, issuer, `notAfter`, SANs) |
| failed with a server or chained proxy: its certificate, or it refused ours | WARNING | the same |
| failed with a server or chained proxy: it does not speak TLS | DEBUG | the same; the `CONNECT` is tunnelled instead |
| failed with a server or chained proxy: timeout, versions, connection lost | INFO | the same |

Typical causes are `certificate_unknown`, `no cipher suites in common` and `TLS handshake not finished within 10000 ms`.

Clients fail handshakes all the time (they give up, they scan, they do not trust the interception CA), so those lines are
at DEBUG. When the JDK rejects a peer's unknown issuer it discards the chain, and the line has none.

To see the lines, set `org.microproxy.impl.Tls.level = FINE` in the file that `-Djava.util.logging.config.file=...` names.
