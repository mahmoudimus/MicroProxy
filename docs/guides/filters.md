# Filters

Filters are Java hooks that see, change, answer or drop each request and response. They keep LittleProxy's API. New to
them? Start with [Your first filter](../getting-started/first-filter.md).

## Write one

<a id="filters-from-lambdas"></a>
<a id="the-filter-api"></a>

<div class="mp-tabs" markdown>

**Lambdas**

```java
var filters = HttpFilters.builder()
        .onRequest(req -> HttpUtil.normalizedPath(req).map(p -> p.startsWith("/admin")).orElse(true) ? forbidden() : null)   // answer it here
        .beforeSending(req -> { req.headers().set("X-Trace", traceId()); return null; })
        .onResponse(res -> { res.headers().remove("Server"); return res; })
        .build();

MicroProxy.bootstrap().withFiltersSource(filters).start();
```

**A class**

```java
MicroProxy.bootstrap()
        .withFiltersSource((request, ctx) -> new HttpFilters() {
            @Override
            public HttpResponse clientToProxyRequest(HttpObject part) {
                return HttpUtil.normalizedPath(request).map(p -> p.startsWith("/admin")).orElse(true) ? forbidden() : null;   // answer it here
            }

            @Override
            public HttpObject serverToProxyResponse(HttpObject part) {
                if (part instanceof HttpResponse response) response.headers().remove("Server");
                return part;
            }
        })
        .start();
```

</div>

- The source runs once per request. Return `null` to leave a request alone.
- Every hook has a default, so override only what you need.
- Add more sources with `plusFiltersSource(...)`. They run in order, as an `HttpFiltersChain`.

## Pick a hook

| To | Hook | In the builder |
|---|---|---|
| answer a request yourself, or change it as it arrives | `clientToProxyRequest` | `onRequest`, `onRequestBody` |
| change what the server gets | `proxyToServerRequest` | `beforeSending` |
| change or drop the server's response | `serverToProxyResponse` | `onResponse`, `onResponseBody` |
| change anything the client gets, the proxy's own answers included | `proxyToClientResponse` | `beforeResponding` |
| write your own error pages | [`proxyToServerFailure`](#failure-responses) | `onFailure` |
| read a whole body at once | `requestBufferSizeInBytes`, `responseBufferSizeInBytes` ([bodies](rewriting-bodies.md)) | `bufferRequests`, `bufferResponses` |
| change WebSocket messages | `filterWebSocketFrame`, `filterWebSocketMessage` ([WebSockets](websockets.md)) | `onWebSocketFrame`, `onWebSocketMessage` |
| leave a site's HTTPS closed | `proxyToServerAllowMitm` ([MITM](mitm.md#deciding-what-to-intercept-the-clienthello)) | `allowMitm` |
| send a request to another address | `proxyToServerResolutionStarted` | `resolveWith` |
| reach an internal address for one request | `destinationAllowance` ([why it is needed](../security.md#which-servers-clients-can-reach-ssrf)) | `destinationAllowance` |
| free what you hold for a request | `exchangeEnded` | |

**What to return.** The two request hooks return a response to answer with, or `null` to go on. The two response hooks
return the message, changed or not, or `null` to hang up on the client.

**The address is asked for each request.** `resolveWith` and `proxyToServerResolutionStarted` choose where a request goes,
on an open server connection too. That is used only if it goes to the same answer, so groups with servers of their own
under one name get their own. Each other answer costs a connection, so return the same address for as long as it will do.
In the session of a `CONNECT`, `null` means the address chosen for the `CONNECT`. To look names up in another way, use
`withServerResolver`: it is asked for new connections only.

**Bodies come in pieces.** A hook runs for the head, then for each piece. If no filter looks at bodies, they skip the hooks
and stay fast.

The [Javadoc of `HttpFilters`](https://mahmoudimus.github.io/MicroProxy/api/org/microproxy/HttpFilters.html) has them all.

<details markdown>
<summary>Less common hooks, and exact timing</summary>

| Hook | When it runs |
|---|---|
| `proxyToServerMitmHandshake()` | For a `CONNECT` the proxy opens: choose whether the server's TLS handshake comes before the answer (`EAGER`) or after the ClientHello (`DEFERRED`). Builder: `mitmServerHandshake` ([MITM](mitm.md#server-tls-failures)) |
| `proxyToServerTlsIdentity(hostAndPort)` | Before a TLS connection is chosen: return the SNI name and the host to check the certificate for. Builder: `tlsIdentity` ([MITM](mitm.md#server-name-and-verification-host)) |
| `webSocketFrameReceived` | For each WebSocket frame, to watch it |
| `proxyToClientResponseSent(response, source)` | Once the response is written ([activity tracking](../observability/activity-tracking.md#in-filters)) |

These report progress and return nothing: `proxyToServerRequestSending`, `proxyToServerRequestSent`,
`serverToProxyResponseReceiving`, `serverToProxyResponseReceived`, `serverToProxyResponseTimedOut`,
`proxyToServerResolutionSucceeded`, `proxyToServerResolutionFailed`, `proxyToServerConnectionStarted`,
`proxyToServerConnectionSSLHandshakeStarted`, `proxyToServerConnectionFailed`, `proxyToServerConnectionSucceeded`.

- `proxyToServerRequest` runs before the server's name is looked up. The [policy](protocol-policies.md) field
  `resolve_before_proxy_to_server_request` turns that round, as LittleProxy does.
- The `200` that opens a `CONNECT` passes both response hooks, unless the policy field `filter_connect_answer` is off.
- A hook registered twice in the builder runs both, in order.
- A hook that opens a `StructuredTaskScope` (a preview in Java) has to close it before it returns. From Java 25 on, one that
  is kept for a later hook fails with a `StructureViolationException`.
- A class that overrides a request or response hook only for heads can implement `SelectiveFilters`. The proxy then asks its
  `sees(Body)`, and bodies stay fast.
- `getMaximumRequestBufferSizeInBytes()` and `getMaximumResponseBufferSizeInBytes()` on the source buffer every message, as
  in LittleProxy.
- `log(httpLogger)` in the builder [logs each exchange](../observability/request-logging.md) around your lambdas.

</details>

## When a hook fails

A hook that may change or drop traffic is a judgement. **One that throws means no**: what it was to judge is not passed on.
Hooks that are only told of something do not disturb the traffic.

| Hook that throws | What happens |
|---|---|
| `clientToProxyRequest`, `proxyToServerRequest`, `serverToProxyResponse`, `proxyToClientResponse` | the client's connection is closed, or its HTTP/2 or HTTP/3 stream reset. Nothing more is sent |
| `proxyToServerResolutionStarted`, `...ResolutionSucceeded`, `...ConnectionStarted`, `...ConnectionSSLHandshakeStarted`, `...ConnectionSucceeded`, `ChainedProxy.connectionSucceeded` | the request goes nowhere: no other address, chained proxy or protocol is tried, and the new connection is closed before anybody uses it. The client's connection is closed, or its stream reset |
| `proxyToServerAllowMitm()`, for a `CONNECT` | the client gets a `500` |
| `proxyToServerAllowMitm(hello)`, `MitmManager.shouldIntercept` | the connection is closed; a QUIC flow is dropped |
| `filterWebSocketFrame`, `filterWebSocketMessage(s)` | both sides get a close with code 1011 |
| `TcpInterceptor.tcpStart`, `tcpMessage` | the tunnel is closed |
| `UdpInterceptor.udpStart`, `udpMessage` | the flow is ended |
| `QuicInterceptor.streamOpened`, `streamData`, `streamMessage` | the stream is reset |
| `QuicInterceptor.quicStart`, `datagram` | the client's QUIC connection is closed |
| `FrameInterceptor`, for `DATA` and `HEADERS` | [the stream is reset](frame-interception.md) |
| `destinationAllowance` | no extra address is allowed |
| timeouts, `retryPolicy`, `retryBackoff`, `proxyToServerTlsIdentity`, `proxyToServerMitmHandshake` | the proxy's own setting applies |
| `webSocketFrameReceived`, activity trackers, `exchangeEnded`, the `End`, `Error` and `HalfClose` hooks | a line in the log |

**Do not refuse a server in the hooks of its connection.** They are called when a new connection is made, and other requests, of other
clients too, then use that connection without being asked. They wait up to 250 ms for a hook that decides on an HTTP/3 connection, then
one of them makes another. A request waits for two such decisions at most, half a second, and then goes over TCP. Refuse in `proxyToServerRequest`, which sees every request, or by address
with the [destination rules](../security.md#which-servers-clients-can-reach-ssrf).

- To refuse with a status, return a response from `proxyToServerRequest`. A client may repeat a request whose connection was closed, and
  the repeat may go over a connection made before, for which no hook is asked.
- **A connection hook that only watches must not throw.** Its `NullPointerException` ends the request; the next address or chained proxy
  is not tried.

Failures of a hook are logged at most once in ten seconds, with the number left out. `hooks.<family>.errors`
[counts them all](../reference/stats.md).

> **`withHookFailureModeAllow(true)` (`--hook-failure-mode-allow`) passes the traffic on instead.** Use it only for hooks that
> log or improve traffic, as a client can make most hooks fail. The rows for `clientToProxyRequest` and
> `destinationAllowance` do not change, nor does the one for the connection hooks: `proxyToServerResolutionStarted`,
> `proxyToServerResolutionSucceeded`, `proxyToServerConnectionStarted`, `proxyToServerConnectionSSLHandshakeStarted`,
> `proxyToServerConnectionSucceeded` and a chained proxy's `connectionSucceeded` always end the request when they throw. The proxy logs a warning when it starts.

<details markdown>
<summary>Messages that are too large or cannot be read</summary>

- A request or response over the size a filter asked for: [Bodies](rewriting-bodies.md#in-a-filter).
- A WebSocket frame over `withMaxWebSocketFrameBufferSize` closes the connection with 1009 when a filter may change or drop
  frames. A filter whose `takesTruncatedWebSocketFrames()` is true gets it with `isTruncated()` and a `null` payload instead.
- A WebSocket message over `withMaxWebSocketMessageSize` closes the connection with 1009.
- With a filter that judges WebSocket frames or messages, framing that RFC 6455 forbids closes it with 1002. A server that
  agrees on an extension the proxy does not know, or switches to another protocol, gets the client a `502`.
- `WebSocketMessage.text()` replaces bytes that are not UTF-8. `textOrNull()` returns `null` for them.
- Bytes that end a framed QUIC stream without being a whole message reset it.

</details>

## Time limits for one request

<a id="per-request-connect-timeout"></a>
<a id="per-request-tls-handshake-timeout"></a>
<a id="per-request-retry-backoff"></a>

```java
HttpFilters.builder()
        .connectTimeout(Duration.ofMillis(500))        // then try the next upstream
        .tlsHandshakeTimeout(Duration.ofMillis(200))
        .retryBackoff(RetryBackoff.exponential(Duration.ofMillis(100), Duration.ofSeconds(1)))
        .build();
```

| Builder | Hook | Limits | Otherwise |
|---|---|---|---|
| `connectTimeout` | `proxyToServerConnectTimeout()` | each connection attempt, to the server or a chained proxy, over [all its addresses](upstream-resilience.md#names-with-several-addresses) | `withConnectTimeout` |
| `tlsHandshakeTimeout` | `proxyToServerTlsHandshakeTimeout()` | each TLS handshake with them | `withTlsHandshakeTimeout`, 10 seconds |
| `retryBackoff` | `chainedProxyRetryBackoff()` | the wait before the next chained proxy | [`withChainedProxyRetryBackoff`](chained-proxies.md#retries-and-backoff) |

They apply only when the request needs a new connection. `null` keeps the server's setting.

<details markdown>
<summary>When several filters set one, and what is not covered</summary>

- In a chain, the shortest timeout wins, and the first filter that names a backoff.
- A duration of zero or less keeps the server's timeout, so a filter cannot turn a limit off.
- The connect timeout covers neither the name lookup nor TLS. The [wait for a
  stream](upstream-resilience.md#a-server-that-gives-no-stream) over HTTP/2 or HTTP/3 has the same length, counted anew.
- A chained proxy has [at least 70 seconds](chained-proxies.md#how-long-it-is-waited-for) to answer `CONNECT` or SOCKS, as it
  connects to the server first.
- A TLS handshake that runs out of time is a `ProxyFailure.TlsFailed` with a `SocketTimeoutException` as its cause (flag
  `UF`). The next chained proxy is tried, if there is one.
- HTTP/3 to servers keeps `Http3Options.upstreamHandshakeTimeout()`, as its connections are shared. When it runs out, the
  request goes over TCP.
- `RetryBackoff` can also be `exponentialWithJitter`, `fixed` or `none()`. All of a request's waits together are bounded by the
  connect timeout, 30 seconds at most. `.withBudget(Duration)` changes that, `.unbudgeted()` lifts it.

</details>

## Failure responses

When a request cannot be served, the proxy answers with a short plain text that never repeats the request. To send your
own page, switch on the cause:

```java
MicroProxy.bootstrap()
        .withFailureResponder((request, failure) -> switch (failure) {
            case ProxyFailure.TlsFailed f -> errorPage(502, "The site's certificate is not trusted");
            case ProxyFailure.ServerTimeout f -> errorPage(504, "The site took too long to answer");
            default -> null;   // keep the proxy's answer
        })
        .start();
```

| `ProxyFailure` | What happened | Answer |
|---|---|---|
| `UnresolvedHost` | the server's name was not found | `502` |
| `ConnectFailed` | the server, or a [chained proxy](chained-proxies.md#when-a-chained-proxy-refuses-the-connect), refused or could not be reached | `502` |
| `TlsFailed` | TLS with the server or a chained proxy failed | `502` |
| `BadServerResponse` | the response was malformed, cut short, or [too large](rewriting-bodies.md#in-a-filter) for a filter that must see all of it | `502` |
| `NoRoute` | the request names no host, or no proxy may take it | `502` |
| `ServerTimeout` | the server did not answer, or stopped reading, for the idle timeout | `504` |
| `NoConnectionAvailable` | the connection pool is full | `503` |
| `NoHealthyUpstream` | every route is [ejected](upstream-resilience.md#outlier-detection) | `503` |
| `NoTunnelAgent` | no agent is connected for the backend | `503` |
| `UnknownBackend` | a [tunnel route](reverse-tunnels.md#routing) names an unknown backend | `404` |
| `BadRequest` | the request is not one the proxy may take | `400` |
| `RequestTooLarge` | the body is larger than a filter may buffer | `413` |
| `DestinationDenied` | the address is [off limits](../security.md#which-servers-clients-can-reach-ssrf); `verdict()` says why | `403` |

- A filter's `proxyToServerFailure` is asked first, then the `FailureResponder`. The first answer wins.
- Scripts use [`on_failure`](scripting.md).
- The proxy sets the length and handles `HEAD`. If your code throws, the default is sent.
- A request too broken to parse gets a plain `4xx`, and nobody is asked.

### The proxy's responses in proxyToClientResponse

`proxyToClientResponse` also sees answers that never came from a server: failures, and what other filters answered. A
filter that marks every response wants that. One written for servers' responses may not:

| `generatedResponses` | The hook |
|---|---|
| `REPLACEABLE`, the default | sees them and may replace them |
| `IN_PLACE`, for filters from LittleProxy 1.x | sees them and may change them, but not swap them for another |
| `SKIP` | never sees them |

```java
MicroProxy.bootstrap()
        .onHttp1(p -> p.generatedResponses(GeneratedResponses.IN_PLACE))
        .start();
```

`FlowContext.responseSource()` tells them apart: `SERVER`, `PROXY`, `FILTER`, `CACHE` or `REPLAY`. No filter sees the `407`
that asks for a password, which is sent before filters are made.

## What a filter knows about the connection

### Addresses of a flow

| `FlowContext` | The address |
|---|---|
| `getClientAddress()` | the client, as named by a [trusted proxy](../security.md#who-the-client-is) in front, if there is one |
| `getDirectClientAddress()` | whoever connected: the client, or your load balancer |
| `getLocalAddress()` | the proxy's own address that was connected to |
| `getProxyProtocolDestinationAddress()` | the address the client reached at the load balancer; `null` without a PROXY header |

`FullFlowContext` adds `getRemoteAddress()`, the server or chained proxy. `getHttpVersion()` is what the client speaks:
HTTP/1.1, HTTP/2 or HTTP/3.

A filter may name the user with `getClientDetails().setUserName(...)`. The name holds for that request, or for the session if
the request is a `CONNECT`. Name it for each request.

<details markdown>
<summary>Where each address comes from</summary>

- `getClientAddress()` takes, in order: `X-Forwarded-For` or `Forwarded` from a [trusted hop](../security.md#who-the-client-is)
  (`--trusted-proxies`), the PROXY header's source, the TCP peer. Scripts (`ctx.client_ip`, `ctx.client_port`) and external
  authorization see the same.
- `getLocalAddress()` is the TCP socket's address on every TCP listener, the UDP address for HTTP/3 and transparent QUIC, and
  the outer connection's inside an opened `CONNECT` stream.

</details>

### The server's TLS session

`FullFlowContext.getServerSslSession()` is the TLS session a request goes out on:

```java
public void requestSentToServer(FullFlowContext ctx, HttpRequest request) {
    SSLSession session = ctx.getServerSslSession();
    if (session != null) log.info("{} over {}", request.uri(), session.getProtocol());
}
```

It is always the session with the server itself, also through a TLS chained proxy. It is `null` for plain HTTP, for tunnels
the proxy does not open, before the handshake is done, and for HTTP/3. After the exchange, find it in
[`FlowRecord.upstreamSslSession()`](../observability/activity-tracking.md#one-record-per-exchange).
