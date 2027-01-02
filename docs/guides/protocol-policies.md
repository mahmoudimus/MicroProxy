# Protocol policies

A protocol policy sets limits, timeouts and a few behaviours for HTTP/1, HTTP/2 and HTTP/3 clients, each on its own. Use
it to limit clients, or to give some of them LittleProxy's behaviour.

## Set a policy

<a id="configuring-policies"></a>

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --policy max_headers_count=200 \
    --http1-policy preset=littleproxy,filter_connect_answer=true
```

**Properties file**

```properties
policy.max_headers_count=200
policy.http1.preset=littleproxy
policy.http1.filter_connect_answer=true
```

**Java**

```java
MicroProxy.bootstrap()
        .onAllProtocols(p -> p.maxHeadersCount(200))
        .onHttp1(p -> p.preset(ProtocolPolicy.littleProxy())   // LittleProxy's behaviour
                       .filterConnectAnswer(true))             // ... but for this
        .start();
```

</div>

| For clients of | Flag | Property | Bootstrap |
|---|---|---|---|
| every protocol | `--policy` | `policy.<field>` | `onAllProtocols` |
| HTTP/1 | `--http1-policy` | `policy.http1.<field>` | `onHttp1` |
| HTTP/2 | `--http2-policy` | `policy.http2.<field>` | `onHttp2` |
| HTTP/3 | `--http3-policy` | `policy.http3.<field>` | `onHttp3` |

- One protocol's setting wins over the one for every protocol.
- `preset` is `littleproxy` or `microproxy`. Fields set after it win over it.
- `--littleproxy-compat` (`littleproxy_compatibility=true`, `withLittleProxyCompatibility()`) makes LittleProxy's preset the
  default for HTTP/1. HTTP/2 and HTTP/3 keep MicroProxy's.
- Times are in milliseconds in flags and properties.

## Connection, stream and header limits

Each limit is also a flag, a property and a bootstrap method for every protocol: `--max-headers-count`,
`max_headers_count`, `withMaxHeadersCount`. The flag of the last one is `--headers-with-underscores`.

| Field | What it limits | Default | Past it |
|---|---|---|---|
| [`max_requests_per_connection`](#connection-lifetime) | requests on one client connection | none | the connection closes gracefully |
| [`max_connection_duration`](#connection-lifetime) | how long a client connection lives | none | the connection closes gracefully |
| [`drain_timeout`](#connection-lifetime) | how long such a closing connection waits for its requests | 5 seconds | they are cut off |
| [`request_head_timeout`](#request-and-stream-timeouts) | how long an HTTP/1 head takes to arrive | 30 seconds | `408` |
| [`request_timeout`](#request-and-stream-timeouts) | how long a whole request takes to arrive | none | `408` |
| [`stream_idle_timeout`](#request-and-stream-timeouts) | silence of an HTTP/2 or HTTP/3 client in the middle of a body | the idle connection timeout | `408` |
| [`max_stream_duration`](#max_stream_duration) | the whole exchange, response included; a `CONNECT` until its answer | none | `408`, or the response is cut |
| [`max_headers_count`](#header-limits) | header fields of a request | 100 | `431` |
| [`max_request_headers_kb`](#header-limits) | size of a request head, 1 to 8192 KiB | each protocol's own | `431` |
| [`headers_with_underscores_action`](../security.md#header-names-with-underscores) | header names with `_`: `allow`, `drop_header`, `reject_request` | `drop_header` for a reverse proxy and a relay, else `allow` | `400` if refused |

`0` means no limit, except that `drain_timeout=0` does not wait at all. **Those without a default are
off.** Without `request_timeout` and `max_stream_duration`, a slow client can hold a connection to your server for a long time. Set the
ones that fit your clients before you [let others in](../security.md#before-you-let-others-in).

Filters can choose two of them for one request, with `HttpFilters.maxStreamDuration()` and
`HttpFilters.streamIdleTimeout()`. Scripts use [`upstream_policy`](scripting.md#per-request-retries-and-limits).

<details markdown>
<summary>Names in Java, Envoy's defaults and stats</summary>

| Policy builder | Bootstrap | Envoy's default | Stat |
|---|---|---|---|
| `maxRequestsPerConnection` | `withMaxRequestsPerConnection` | none | `downstream_cx_max_requests_reached` |
| `maxConnectionDuration` | `withMaxConnectionDuration` | none | `downstream_cx_max_duration_reached` |
| `drainTimeout` | `withDrainTimeout` | 5 seconds | |
| `requestHeadTimeout` | `withRequestHeadTimeout` | | `downstream_rq_head_timeout` |
| `requestTimeout` | `withRequestTimeout` | none | `downstream_rq_timeout` |
| `streamIdleTimeout` | `withStreamIdleTimeout` | 5 minutes | `downstream_rq_idle_timeout` |
| `maxStreamDuration` | `withMaxStreamDuration` | none | `downstream_rq_max_duration_reached` |
| `maxHeadersCount` | `withMaxHeadersCount` | 100 | `downstream_rq_too_many_headers` |
| `maxRequestHeadersKb` | `withMaxRequestHeadersKb` | 60 KiB | |
| `headersWithUnderscoresAction` | `withHeadersWithUnderscoresAction` | by mode | `downstream_rq_headers_with_underscores_dropped`, `_rejected` |

- In Java the underscore actions are `ALLOW`, `DROP_HEADER` and `REJECT_REQUEST`.
- `HttpFilters.maxStreamDuration()` and `streamIdleTimeout()` are also in `HttpFiltersBuilder`. `null` keeps the policy's
  value, zero turns it off, and the first filter of a chain that chooses wins.
- In a script the names are `max_stream_duration_ms` and `stream_idle_timeout_ms`.

</details>

### Header limits

`max_headers_count` counts each header line, a repeated name each time. A server's response with too many gets `502`. An
origin that sends many `Set-Cookie` headers can reach 100: raise the limit for every protocol then, or turn it off with `0`.

```bash
java -jar microproxy.jar --max-headers-count 200 --max-request-headers-kb 60
```

With `--littleproxy-compat`, neither HTTP/1 requests nor servers' responses have a count limit.

<details markdown>
<summary>What is counted and measured, and how each protocol answers</summary>

- Pseudo-headers (`:method`, `:path`) and trailers are not counted. A folded line counts with its header, and each `cookie`
  field of HTTP/2 and HTTP/3 counts.
- Servers' responses are held to HTTP/1 clients' count. The client gets `502` with `UPE` and
  `proxy_failure:bad_server_response`. Their size is held to `withMaxHeaderSize`.
- The size is what each protocol measures. HTTP/1: the header lines, while the request line has `withMaxInitialLineLength`.
  HTTP/2 and HTTP/3: names and values plus 32 bytes each, pseudo-headers included.
- If `max_request_headers_kb` is not set, the size limit is `withMaxHeaderSize` for HTTP/1, `Http2Options.maxHeaderListSize`
  for HTTP/2 and `Http3Options.maxFieldSectionSize` for HTTP/3. Setting one of those yourself wins for its protocol.
- HTTP/2 and HTTP/3 announce the size in their SETTINGS (`SETTINGS_MAX_HEADER_LIST_SIZE`,
  `SETTINGS_MAX_FIELD_SECTION_SIZE`).
- A `431` has the flag `DPE` and the details `http1.too_many_headers` or `http1.headers_too_large` (or `http2.`, `http3.`).
- HTTP/1 closes the connection after its `431`. HTTP/2 and HTTP/3 end only the stream, with `NO_ERROR` on HTTP/2 if the body
  was still coming.
- On HTTP/2 and HTTP/3, a `431` for size has no body. Nor has one for a `HEAD` with too many headers.

</details>

### Request and stream timeouts

```bash
java -jar microproxy.jar --http2-cleartext \
    --request-timeout 30000 --stream-idle-timeout 300000
```

These run only while the proxy waits for the client. A request that has arrived never times out, however long the server
takes, and `request_timeout` ends once the response starts. A body that comes slowly but steadily is not limited by default: set
`request_timeout` if you have no long uploads. Tunnels and WebSockets are not under them. Nor is the time a
`CONNECT` takes to connect: that is under [`max_stream_duration`](#max_stream_duration).

| Past | Before the response | After it began |
|---|---|---|
| `request_head_timeout` | `408`, and the connection closes | |
| `request_timeout` | `408` | the stream is reset, or the HTTP/1 connection closes |
| `stream_idle_timeout` | `408` | the stream is reset |

<details markdown>
<summary>When each clock starts, and what the access log says</summary>

- `request_timeout` starts at the head's first byte on HTTP/1, and at the stream's head on HTTP/2 and HTTP/3. A gRPC stream,
  whose body and response overlap, is not cut off by it.
- On HTTP/1 an incomplete head is held to the shorter of `request_head_timeout` and `request_timeout`.
- `request_head_timeout` acts only on HTTP/1. Zero turns it off.
- `stream_idle_timeout` is for each wait for the next piece of a body. HTTP/1 ignores it. Tunnels, and streams to servers
  over HTTP/3, keep the idle connection timeout.
- The server's idle timeout runs only while the proxy waits for the server: again from each piece of the body it is sent, and not
  while the client is the one to go on. So a `stream_idle_timeout` may be longer than the idle connection timeout. If it is `0`,
  the idle connection timeout ends a stalled upload, with the same `408`. An HTTP/3 connection to a server that carries nothing
  else ends at its own idle timeout, and the upload with it.
- After a `408` the stream is reset or the connection closed, as the rest of the request is not read.

| Expired | Flag | Details | Stat |
|---|---|---|---|
| `request_timeout` | none, or `LR` after the response began | `request_overall_timeout` | `downstream_rq_timeout` |
| `stream_idle_timeout` | `SI` | `stream_idle_timeout` | `downstream_rq_idle_timeout` |

</details>

#### max_stream_duration

`max_stream_duration` limits an exchange from the request's first byte to the response's last, the server's time included.
A response that has begun is cut short, so set it above your longest download.

```bash
java -jar microproxy.jar --http2-cleartext --max-stream-duration 600000
```

A `CONNECT` is under it until it is answered, and so is an upgrade, such as a WebSocket. The open tunnel is not. Requests
inside an opened HTTPS session each are.

> **Tunnels have to open within the limit too**, those to slow servers and through chained proxies included. To exempt them,
> have a filter return `Duration.ZERO` from `maxStreamDuration()` for `CONNECT` requests.

<details markdown>
<summary>What is closed, and what the access log says</summary>

- The clock starts at the request's first byte over HTTP/1, and as its stream opens over HTTP/3. Over HTTP/2 it starts once
  the request's head has arrived in full.
- Before the response, the client gets `408` with the body `downstream duration timeout`. The HTTP/1 connection to the
  server is closed, and never used again. An HTTP/2 or HTTP/3 one loses only the stream.
- While the proxy is still connecting, the `408` comes at the limit too. The connection it was making is closed.
- So it does while the request waits to be sent: for [throttling](forward-proxy.md#throttling), or, on a shared HTTP/2
  connection, for its turn or for flow-control window. A frame that has begun is still sent whole, so other requests go on.
- If an HTTP/2 server stops reading in the middle of a frame, the exchange may end later. That connection closes once a
  second has passed and no other request uses it, or at the idle timeout, if there is one.
- So too if the HTTP/2 connection to the server runs through a chained HTTP/2 proxy: a frame that has begun waits for its
  turn, or for window, on the proxy's connection, whatever the limit.
- After the response began, the client's stream is reset or its HTTP/1 connection closed.
- The body is under the same limit, whether it is passed on or held for filters.
- An upgrade is an HTTP/1 `Upgrade`, or an extended `CONNECT` over HTTP/2 and HTTP/3. It is answered by the `101` or `200`.
- A filter's own limit counts from the request's start too. A `CONNECT` can have one. It takes no [reverse proxy
  route](reverse-proxy.md#settings-of-one-route), so a route's limit is not for it.
- Other timeouts still apply, such as the connect timeout. The one that comes first counts.
- The access log has the flag `DT` and the details `max_duration_timeout`. The stat is
  `downstream_rq_max_duration_reached`.

</details>

<details markdown>
<summary>What holds for a <code>CONNECT</code></summary>

| `CONNECT` | Under the limit |
|---|---|
| to the server, or through chained proxies | until the `200`: the name lookup, the connections and the chained proxies' answers |
| intercepted, with the `deferred` [server handshake](mitm.md#server-tls-failures) | the same. TLS with the server comes after the `200`, under the TLS handshake timeout |
| intercepted, with the `eager` one | until the `200`, TLS with the server included |
| inside an opened session, for the proxy that the client reached through it | until that proxy's `200` is passed on |
| through a [relay](reverse-tunnels.md) | until the agent answered. The agent has a limit of its own, and its `408` is passed on |
| of a [SOCKS](socks.md) client | from the end of the SOCKS handshake to the reply. The reply is that of a connect timeout, `0x06` |
| none, as with transparent TLS or a `tcp://` reverse proxy | until the connection to the server is made. At the limit the client's connection closes |

- Time that is left when the `200` goes out is not used for anything. A session that starts later is under no limit from
  its `CONNECT`.
- With `proxyToServerAllowOfflineMitm()`, the limit is still answered `408`. No session is opened without the server.
- A filter's own answer ends the limit too. One that it gives after the limit is replaced by the `408`.
- An HTTP/1 or SOCKS client that leaves meanwhile is noticed at the limit, or when the connection is made. An HTTP/2 or
  HTTP/3 one ends its requests as it leaves, except one that
  [makes a connection others may share](forward-proxy.md#shared-server-connection-pool).

</details>

<details markdown>
<summary>What the limit ends while the proxy is connecting</summary>

| Waiting for | At the limit |
|---|---|
| the name lookup | The request ends, and the lookup is interrupted. The JDK's cannot be, and finishes in the background |
| the TCP connection, TLS, or a chained proxy's answer | The connection is closed. A stream of a shared HTTP/2 connection is reset |
| bytes held back by [throttling](forward-proxy.md#throttling), or its turn to write on a shared HTTP/2 connection | The wait ends |
| a place in the shared pool, or a retry's backoff | The request leaves the queue |
| an HTTP/2 or HTTP/3 connection that another request makes | That connection goes on |
| an HTTP/2 or HTTP/3 connection it makes itself | The connection is closed. A request that waits for it makes the next one |

- A request that makes the next HTTP/2 or HTTP/3 connection starts from the beginning. If the limit cut the last attempt short
  no longer ago than the connect and handshake timeouts, it makes that one to the end, whatever its own limit, so that a server
  slower to connect than every limit is still reached. Its `408` comes late then: once the connection is made, or the connect,
  handshake or idle timeout ends the attempt. Such a failure is the server's or the chained proxy's, and is told and counted.
  Its client's leaving does not end the attempt, as it ends no other connection being made.
- With the `deferred` handshake, only the TCP connection, or the way through the chained proxies, is under a `CONNECT`'s
  limit. The rule above does not hold for it then, but it does for a connection to an HTTP/2 chained proxy, which all
  share. Nor does it hold inside a session, for the proxy that the client reached through it.
- `ChainedProxy.connectionSucceeded` is called for a connection that comes too late for its request, too. Trackers are not told
  `serverConnected` of one to an HTTP/2 chained proxy or over HTTP/3 then, as no stream was taken on it.
- Its places in the pool and the circuit breakers are given back.
- No other route is tried, and no retry is made.
- It does not go from HTTP/3 to TCP.
- Filters and trackers hear of a failed connection, and the server's or chained proxy's `upstream_cx_connect_fail`
  counts it.
- `ChainedProxy.connectionFailed` is not called, and [outlier
  detection](upstream-resilience.md#outlier-detection) does not count it. Neither blames a proxy for a client's short
  limit.
- Under a limit, your own `HostResolver` runs on a virtual thread of its own, not on the request's.
- The time your own code takes, such as a filter or a `ChainedProxyManager`, is not cut short.

</details>

### Limits on connections to servers

These are on the bootstrap, not in a policy. A connection past them takes no new request
([Upstream connection limits](forward-proxy.md#upstream-connection-limits)).

| Flag | Bootstrap | Stat |
|---|---|---|
| `--upstream-max-requests-per-connection` | `withUpstreamMaxRequestsPerConnection` | `upstream_cx_max_requests` |
| `--upstream-max-connection-duration` | `withUpstreamMaxConnectionDuration` | `upstream_cx_max_duration_reached` |
| `--upstream-drain-timeout`, 5 seconds | `withUpstreamDrainTimeout` | |

## Connection lifetime

Close client connections after some requests or some time, so that clients spread over new instances behind a load balancer:

```java
MicroProxy.bootstrap()
        .withMaxRequestsPerConnection(1000)
        .withMaxConnectionDuration(Duration.ofMinutes(10))
        .withDrainTimeout(Duration.ofSeconds(30))
        // An HTTP/2 connection carries many more requests than an HTTP/1 one.
        .onHttp2(p -> p.maxRequestsPerConnection(10_000));
```

HTTP/1 clients are told with `Connection: close`, HTTP/2 and HTTP/3 clients with GOAWAY. The connection closes once its
requests are done.

> **`drain_timeout` cuts off what is still running then**, tunnels, WebSockets and long downloads included. The default is
> 5 seconds. Set it above the longest request you want to finish.

<details markdown>
<summary>What each protocol does</summary>

- **HTTP/1:** the last response says `Connection: close`. At the end of its time, an idle connection closes at once, a busy
  one after its exchange. A response that has begun cannot say it any more.
- **HTTP/2:** GOAWAY names the last stream that is served. Later ones get `REFUSED_STREAM`, and clients retry them on a new
  connection. A session that starts after the time is up refuses every stream.
- **HTTP/3:** GOAWAY names the first refused stream. Later ones get `H3_REQUEST_REJECTED`.
- Requests that are cut off get `CANCEL` or `H3_REQUEST_CANCELLED`, or the HTTP/1 connection closes. The access log has the
  flag `DT` and the details `max_connection_duration_reached` or `max_requests_per_connection_reached`.

</details>

<details markdown>
<summary>What counts, and which connections</summary>

- Every request counts, `CONNECT`s and every accepted stream included. Requests inside an opened HTTP/1 `CONNECT` count on
  the same connection, and the first at or past the limit closes it.
- The time starts when the connection is accepted. The policy of the protocol it starts with applies: a session that turns
  to HTTP/2 inside a `CONNECT` keeps HTTP/1's time and `drain_timeout`.
- SOCKS, transparent TLS and raw TCP reverse proxy connections are under HTTP/1's policy, as `CONNECT` tunnels are.
- Connections inside another's stream, QUIC inside CONNECT-UDP and a [tunnel agent](reverse-tunnels.md#agent)'s tunnel have
  no limits of their own.
- A connection counts once in `downstream_cx_max_requests_reached`, `downstream_cx_max_duration_reached` or
  `downstream_cx_drain_close`, for what first retired it. The last is the proxy's own
  [drain](../observability/admin.md#lifecycle-draining-and-shutdown).

</details>

## Behaviours that differ from LittleProxy

<a id="the-fields-of-a-policy"></a>

| Field | What it decides | MicroProxy | LittleProxy |
|---|---|---|---|
| `resolve_before_proxy_to_server_request` | look the server's name up before `proxyToServerRequest` runs | `false` | `true` |
| `filter_connect_answer` | pass the `200` to a `CONNECT` through the response hooks | `true` | `false` |
| `serve_plain_http_after_connect` | treat plain HTTP inside a `CONNECT` as HTTP, not raw bytes | `true` | `false` |
| `proxy_protocol_destination` | which address a [PROXY header](forward-proxy.md#proxy-protocol) to a server names | `local_address` | `server_address` |
| `generated_responses` | what filters may do with [the proxy's own answers](filters.md#the-proxys-responses-in-proxytoclientresponse) | `replaceable` | `replaceable`. 1.x: `in_place`. |
| `mitm_server_handshake` | when the [server's TLS handshake](mitm.md#server-tls-failures) runs for an opened `CONNECT` | `deferred` | `eager` |
| `tls_retry_without_sni` | [try again without a name](mitm.md#server-tls-failures) if the server rejects it | `false` | `true` |
| `max_headers_count` | header fields of a request | 100 | no limit |

What else differs is in [Moving from LittleProxy](../migrating-from-littleproxy.md#behaviour-differences).

> **`allow_chunked_length`, for HTTP/1 only, accepts requests with both `Transfer-Encoding` and `Content-Length`.** They are
> the classic way to [smuggle requests](../security.md#request-smuggling). It is off by default, and neither preset
> turns it on.

<details markdown>
<summary>What each value means</summary>

- `resolve_before_proxy_to_server_request`: with `false`, the hook can answer or redirect a request without a lookup. With
  `true`, a name that does not resolve gets `502` without the hook.
- `filter_connect_answer`: with `true`, a filter can turn the `200` into a refusal, in `serverToProxyResponse` or
  `proxyToClientResponse`. Trackers, `proxyToClientResponseSent` and `exchangeEnded` see it either way.
- `serve_plain_http_after_connect`: this is for a `CONNECT` that could be opened, such as one with a `ws://` WebSocket.
- `proxy_protocol_destination`: this is for clients that brought no header. `local_address` is the address the client
  connected to. `server_address` is the server's, with no header when the address families differ.
- `generated_responses`: `skip` keeps the proxy's answers from the hook.
- `mitm_server_handshake`: `deferred` runs after the ClientHello, which it can imitate. A failure answers the first request
  with `502`. `eager` runs before the `CONNECT` is answered, and a failure answers that.
- `tls_retry_without_sni`: the server must send an `unrecognized_name` alert, and is tried once more.
- `allow_chunked_length` defaults to `withAllowChunkedLength`.
- The `littleproxy` preset has the 30 second `request_head_timeout` too, which LittleProxy lacks.

In Java the fields are `resolveBeforeProxyToServerRequest`, `filterConnectAnswer`, `servePlainHttpAfterConnect`,
`proxyProtocolDestination`, `generatedResponses`, `mitmServerHandshake`, `tlsRetryWithoutSni` and, on `Http1PolicyBuilder`
alone, `allowChunkedLength`. Their values are `LOCAL_ADDRESS`, `SERVER_ADDRESS`, `REPLACEABLE`, `IN_PLACE`, `SKIP`,
`DEFERRED` and `EAGER`.

</details>

## Which policy applies

The first of these that sets a field decides:

1. the request's filters, for `mitm_server_handshake`, `max_stream_duration` and `stream_idle_timeout`
2. the policy of the client's protocol
3. the policy of every protocol, and the bootstrap's own methods, such as `withTlsRetryWithoutSni`
4. the defaults: `ProtocolPolicy.defaults()`, or `ProtocolPolicy.littleProxy()` for HTTP/1 with LittleProxy compatibility

What counts is the protocol the client speaks to the proxy (`FlowContext.getHttpVersion()`, `ctx.protocol` in scripts), not
the server's.

<details markdown>
<summary>Tunnels, SOCKS and QUIC, and one exception</summary>

- Inside an opened tunnel, what the client speaks there counts. HTTP/1.1 requests inside an HTTP/2 client's `CONNECT` take
  HTTP/1's policy, and the `CONNECT` itself HTTP/2's.
- SOCKS and transparent TLS clients are HTTP/1, until their TLS session agrees on HTTP/2.
- Transparent QUIC, and QUIC inside CONNECT-UDP, is HTTP/3.
- The exception: a `mitm_server_handshake` that comes from a preset gives way to
  `MitmManager.preferredServerHandshake()`. That is `DEFERRED` for a `CertificateAuthorityMitmManager` with a browser
  profile. To keep `EAGER` there, set it yourself or in a filter (`proxyToServerMitmHandshake()`).
  `ProtocolPolicy.mitmServerHandshakeExplicit()` tells the two apart.

</details>

To see the result, call `HttpProxyServer.getProtocolPolicy(HttpVersion)`, or look under `protocol_policies` in the admin's
[`/config_dump`](../reference/admin-api.md).
