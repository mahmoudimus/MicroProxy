# Protocol policies

Where MicroProxy can behave in more than one way (the order of the filter hooks, how the answer to
a `CONNECT` is written, how the proxy talks TLS to servers), a protocol policy chooses, separately
for HTTP/1.x, HTTP/2 and HTTP/3 clients. Use this page to give some clients LittleProxy's
behaviour while others keep MicroProxy's, or to change one such behaviour on its own.

## The fields of a policy

| Field (Java / configuration name) | MicroProxy's default | LittleProxy's (`ProtocolPolicy.littleProxy()`) |
|---|---|---|
| `resolveBeforeProxyToServerRequest` / `resolve_before_proxy_to_server_request`: whether the server's name is resolved before `proxyToServerRequest` runs (a name that does not resolve is then answered `502` without that hook) | `false`: the hook can answer or redirect a request without a DNS lookup | `true` |
| `filterConnectAnswer` / `filter_connect_answer`: whether the `200 Connection established` answer to a client's `CONNECT` goes through `serverToProxyResponse` and `proxyToClientResponse` (trackers, `proxyToClientResponseSent` and `exchangeEnded` see it either way) | `true`: a filter can see it or turn it into a refusal | `false`: written straight to the client |
| `servePlainHttpAfterConnect` / `serve_plain_http_after_connect`: whether plain HTTP sent after a `CONNECT` that could be intercepted (a `ws://` WebSocket, say) is served as HTTP, through the filters | `true` | `false`: relayed as raw bytes |
| `proxyProtocolDestination` / `proxy_protocol_destination`: the destination a PROXY header sent to a server names, when the client brought none ([PROXY protocol](forward-proxy.md#proxy-protocol)) | `LOCAL_ADDRESS` (`local_address`): the address the client connected to | `SERVER_ADDRESS` (`server_address`): the server connection's remote address, and no header when the families differ |
| `generatedResponses` / `generated_responses`: what `proxyToClientResponse` may do with the responses the proxy answers with itself, its error responses and filters' short-circuit responses ([The proxy's responses in proxyToClientResponse](filters.md#the-proxys-responses-in-proxytoclientresponse)) | `REPLACEABLE` (`replaceable`): replace them | `REPLACEABLE`, as LittleProxy 2.x; LittleProxy 1.x and its forks: `IN_PLACE` (`in_place`), change them in place only. `SKIP` (`skip`) keeps them from the hook |
| `mitmServerHandshake` / `mitm_server_handshake`: when the proxy runs its TLS handshake with the server for an intercepted `CONNECT` ([Server TLS failures](mitm.md#server-tls-failures)); `HttpFilters.proxyToServerMitmHandshake()` overrides it per request | `DEFERRED` (`deferred`): after the `CONNECT` is answered and the ClientHello read, mirroring it; a failure answers the session's first request `502` | `EAGER` (`eager`): before answering, so a failure answers the `CONNECT` `502` |
| `tlsRetryWithoutSni` / `tls_retry_without_sni`: whether a server that rejects the server name with an `unrecognized_name` alert is tried once more without SNI ([Server TLS failures](mitm.md#server-tls-failures)) | `false` | `true` |
| HTTP/1 request-head deadline: `requestHeadTimeout` / `request_head_timeout`, measured from its first byte to the end of its headers; zero disables it | 30 seconds: an incomplete head receives `408` and the connection closes | 30 seconds (MicroProxy hardening; LittleProxy has no corresponding setting) |
| Connection, stream and header limits ([below](#connection-stream-and-header-limits)): `maxRequestsPerConnection`, `maxConnectionDuration`, `drainTimeout`, `requestTimeout`, `streamIdleTimeout`, `maxStreamDuration`, `maxHeadersCount`, `maxRequestHeadersKb`, `headersWithUnderscoresAction` | `max_headers_count` 100 and `drain_timeout` 5 seconds, as in Envoy; every other limit off or unset | the same, but no `max_headers_count` limit: LittleProxy (Netty's `HttpObjectDecoder`) never counted header fields |
| HTTP/1 only: `allowChunkedLength` / `allow_chunked_length`: whether a request with both `Transfer-Encoding` and `Content-Length` is accepted ([Security](../security.md#request-parsing)) | `withAllowChunkedLength` (`false`) | not part of the preset: LittleProxy refuses such requests too |

Each field and the LittleProxy 2.9.1 code that behaves so are listed in
[Migrating from LittleProxy](../migrating-from-littleproxy.md#behaviour-differences).

## Configuring policies

On the bootstrap, `onHttp1`, `onHttp2` and `onHttp3` set fields of one protocol's policy, and
`onAllProtocols` of every protocol's. Each takes a lambda that sets fields on a builder; `preset`
copies every field of a preset, and the fields set after it win over it:

```java
MicroProxy.bootstrap()
        .onHttp1(p -> p.preset(ProtocolPolicy.littleProxy())   // LittleProxy's behaviour for HTTP/1 clients
                       .filterConnectAnswer(true))              // ... but filters see the CONNECT's 200
        .onAllProtocols(p -> p.tlsRetryWithoutSni(true))
        .start();
```

`withLittleProxyCompatibility()` (`--littleproxy-compat`, `littleproxy_compatibility=true`) makes
the LittleProxy preset HTTP/1's defaults; HTTP/2 and HTTP/3 clients, which LittleProxy never
served, keep MicroProxy's. `allowChunkedLength` is only available on HTTP/1's builder
(`Http1PolicyBuilder`); `requestHeadTimeout` is available in every policy but only applies to
HTTP/1.

Set the timeout for every protocol with `withRequestHeadTimeout(Duration)` or
`--request-head-timeout` / `request_head_timeout`. The HTTP/1 policy can override it with
`onHttp1(p -> p.requestHeadTimeout(Duration))`, `--http1-policy request_head_timeout=<millis>` or
`policy.http1.request_head_timeout=<millis>`. The default is 30 seconds; zero disables the deadline.
HTTP/2 and HTTP/3 do not use this field.

In a properties file, `policy.<field>` sets a field for every protocol and `policy.http1.<field>`,
`policy.http2.<field>` and `policy.http3.<field>` for one; `preset` names a preset (`littleproxy`
or `microproxy`) and is applied before the other fields of its scope. On the command line,
`--policy`, `--http1-policy`, `--http2-policy` and `--http3-policy` take comma-separated
`field=value` pairs, applied left to right:

```properties
policy.http1.preset=littleproxy
policy.http1.filter_connect_answer=true
policy.tls_retry_without_sni=true
```

```bash
java -jar microproxy.jar --mitm --http1-policy preset=littleproxy,filter_connect_answer=true \
    --policy tls_retry_without_sni=true
```

## Connection, stream and header limits

Envoy's connection, stream and header limits are policy fields too, so that they can differ by
client protocol. Each has a bootstrap method that sets it for every protocol, a flag and a
properties key with the same name as the policy field:

| Field (Java / configuration name) | What it limits | Default | Envoy's default |
|---|---|---|---|
| `maxRequestsPerConnection` / `max_requests_per_connection` (`withMaxRequestsPerConnection`, `--max-requests-per-connection`) | requests a client connection may carry; after them HTTP/1 answers `Connection: close`, HTTP/2 and HTTP/3 send GOAWAY and drain (`downstream_cx_max_requests_reached`) | `0`, no limit | none |
| `maxConnectionDuration` / `max_connection_duration` (`withMaxConnectionDuration`, `--max-connection-duration`) | how long a client connection lives; then it closes as above (`downstream_cx_max_duration_reached`) | zero, no limit | none |
| `drainTimeout` / `drain_timeout` (`withDrainTimeout`, `--drain-timeout`) | how long a connection those two limits close keeps its requests in progress | 5 seconds | 5 seconds |
| `requestTimeout` / `request_timeout` (`withRequestTimeout`, `--request-timeout`) | how long a whole request, head and body, may take to arrive; `408` after (`downstream_rq_timeout`) | zero, no limit | none |
| `streamIdleTimeout` / `stream_idle_timeout` (`withStreamIdleTimeout`, `--stream-idle-timeout`) | how long an HTTP/2 or HTTP/3 stream may go without a frame (`downstream_rq_idle_timeout`, `SI`); zero for no limit | unset: the idle connection timeout | 5 minutes |
| `maxStreamDuration` / `max_stream_duration` (`withMaxStreamDuration`, `--max-stream-duration`) | how long a whole exchange may take, response included (`downstream_rq_max_duration_reached`) | zero, no limit | none |
| `maxHeadersCount` / `max_headers_count` (`withMaxHeadersCount`, `--max-headers-count`) | header fields a request head may have; `431` over (`downstream_rq_too_many_headers`); a server's response with more gets `502` ([Header limits](#header-limits)) | 100 | 100 |
| `maxRequestHeadersKb` / `max_request_headers_kb` (`withMaxRequestHeadersKb`, `--max-request-headers-kb`) | the size of a request head in KiB, 1 to 8192, one limit for every protocol; `431` over ([Header limits](#header-limits)) | unset: `withMaxHeaderSize` for HTTP/1, `Http2Options.maxHeaderListSize` for HTTP/2 and `Http3Options.maxFieldSectionSize` for HTTP/3 | 60 KiB |
| `headersWithUnderscoresAction` / `headers_with_underscores_action` (`withHeadersWithUnderscoresAction`, `--headers-with-underscores`) | request headers with an underscore in the name: `ALLOW`, `DROP_HEADER` (`downstream_rq_headers_with_underscores_dropped`) or `REJECT_REQUEST`, `400` (`_rejected`) | `ALLOW` | `ALLOW` |

`max_headers_count` is the one limit on by default: Envoy's value, which protects without
refusing what a client that works through Envoy sends. The others are off, or left to the limits
MicroProxy already had, so that upgrading changes nothing for existing users.

### Header limits

`max_headers_count` and `max_request_headers_kb` are enforced on every client protocol:

- **`max_headers_count`** counts a request head's header fields: each field line of an HTTP/1
  head (a folded line continues its field), each field of an HTTP/2 or HTTP/3 field section but
  the pseudo-header fields (`:method`, `:path`, ...), so that one value means the same on every
  protocol. A repeated name counts each time it appears, as does each `cookie` field HTTP/2 and
  HTTP/3 clients split their cookies into. The request after the limit is answered `431` with the `DPE` flag and
  the details `http1.too_many_headers` (or `http2.`, `http3.`), counted in
  `downstream_rq_too_many_headers`; trailers are not counted.
- **The same count limits servers' responses**: a response head from an HTTP/1, HTTP/2 or HTTP/3
  server with more fields than HTTP/1 clients' `max_headers_count` (the value for every protocol,
  unless `onHttp1` sets its own) fails the exchange, which the client gets as `502` with `UPE`
  (`proxy_failure:bad_server_response`), as Envoy does. The framing the proxy adds to an HTTP/2 or
  HTTP/3 response that has no `content-length` is not counted.
- **`max_request_headers_kb`**, when set, is the size limit of every protocol's request heads,
  each measured as its protocol measures it: HTTP/1's field lines with their line ends (the request
  line has its own limit, `withMaxInitialLineLength`), HTTP/2's header list and HTTP/3's field
  section (names and values plus 32 bytes per field, pseudo-header fields included). It replaces
  the defaults those limits are derived from, and HTTP/2 and HTTP/3 advertise it in their SETTINGS
  (`SETTINGS_MAX_HEADER_LIST_SIZE`, `SETTINGS_MAX_FIELD_SECTION_SIZE`). A protocol's own setting,
  set explicitly, still wins for that protocol: `withMaxHeaderSize` for HTTP/1,
  `Http2Options.maxHeaderListSize` and `Http3Options.maxFieldSectionSize`. A larger head is
  answered `431` (`DPE`, `http1.headers_too_large`, ...); servers' responses keep
  `withMaxHeaderSize`.

HTTP/2 and HTTP/3 answer the one stream, and the connection goes on; HTTP/1 closes the connection
after its `431`. An HTTP/2 stream refused while the client is still sending its body
is answered first, then reset with `NO_ERROR` (RFC 9113 section 8.1); Envoy resets such a stream
instead. The header block is decoded all the same, so HPACK and QPACK stay in step with the
client. On HTTP/2 and HTTP/3, a `431` for a head over the size limit has no content
(`content-length: 0`), as the request's method, which may be `HEAD`, is not known; nor has the
`431` for a `HEAD` request over `max_headers_count`.

An origin that sends many `Set-Cookie` fields can reach 100; raise the limit for every protocol
(`--max-headers-count 200`, `max_headers_count=200`) or turn it off with 0. With
`--littleproxy-compat`, HTTP/1 has no count limit, and so neither do servers' responses.

Upstream connections have limits of their own, set on the bootstrap only:
`withUpstreamMaxRequestsPerConnection` (`--upstream-max-requests-per-connection`,
`upstream_max_requests_per_connection`; `upstream_cx_max_requests`),
`withUpstreamMaxConnectionDuration` (`--upstream-max-connection-duration`;
`upstream_cx_max_duration_reached`) and `withUpstreamDrainTimeout` (`--upstream-drain-timeout`,
5 seconds). A connection past them is retired: it takes no new request and closes once its
requests in progress are done.

A request's filters can choose `max_stream_duration` and `stream_idle_timeout` for themselves, as
Envoy's routes can: `HttpFilters.maxStreamDuration()` and `HttpFilters.streamIdleTimeout()`
(`HttpFiltersBuilder.maxStreamDuration` and `.streamIdleTimeout`), where `null` keeps the
policy's, zero turns the limit off, and the first filter of a chain that chooses wins.

!!! warning "Not enforced yet"
    These fields, the upstream limits included, are accepted, checked and shown by
    `/config_dump` now, and their stats are registered at zero; the proxy enforces each as the
    work of [#93](https://github.com/mahmoudimus/MicroProxy/issues/93) lands. Until then they do
    not change how traffic is handled: no request is refused, no header is dropped and no
    connection is closed for them. Do not rely on `headers_with_underscores_action` to protect a
    server yet. `max_headers_count` and `max_request_headers_kb` are enforced
    ([Header limits](#header-limits)).

## Which policy applies

A field's value for an exchange is, from the first that sets it:

1. the request's filters, for a field a hook decides per request (`mitm_server_handshake`:
   `proxyToServerMitmHandshake()`; `max_stream_duration`: `maxStreamDuration()`;
   `stream_idle_timeout`: `streamIdleTimeout()`);
2. the policy of the client's protocol (`onHttp1`, `policy.http1.*`, ...);
3. the policy of every protocol (`onAllProtocols`, `policy.*`, and the bootstrap's own setters
   for those fields, such as `withTlsRetryWithoutSni`);
4. the protocol's defaults: `ProtocolPolicy.defaults()`, or for HTTP/1 with
   `withLittleProxyCompatibility()`, `ProtocolPolicy.littleProxy()`.

One exception: `mitm_server_handshake` taken from a built-in preset (`defaults()` or
`littleProxy()`, whether as the protocol's defaults or applied with `preset`) gives way to the MITM
manager's preference (`MitmManager.preferredServerHandshake()`), which is `DEFERRED` for a
`CertificateAuthorityMitmManager` with a browser profile's context; only a value set explicitly,
or the filters' choice, keeps `EAGER` then ([Server TLS failures](mitm.md#server-tls-failures)).
`ProtocolPolicy.mitmServerHandshakeExplicit()` tells the two apart.

The client's protocol is the one it speaks to the proxy, `FlowContext.getHttpVersion()` (and
`ctx.protocol` in Starlark), whatever the proxy speaks to the server:

- An HTTP/1.x connection's requests, its `CONNECT`s included, take HTTP/1's policy; an HTTP/2
  connection's streams (`h2` and `h2c`, their `CONNECT`s and extended `CONNECT`s included) take
  HTTP/2's; an HTTP/3 connection's streams take HTTP/3's.
- Inside a tunnel the proxy intercepts, the requests take the policy of what the client speaks
  inside it. The `CONNECT` stream of an HTTP/2 client is HTTP/2's (its answer, and what is done
  with plain HTTP after it), while the HTTP/1.1 requests the client then sends inside the stream's
  TLS are HTTP/1's.
- SOCKS clients and transparent TLS connections, whose `CONNECT` the proxy makes up, are HTTP/1
  connections until the intercepted TLS negotiates HTTP/2. A reverse proxy's clients take the
  policy of the protocol they speak to it. Transparent QUIC, and the QUIC inside a CONNECT-UDP
  flow, is HTTP/3.

`HttpProxyServer.getProtocolPolicy(HttpVersion)` returns a protocol's policy with every field
resolved, and the admin [`/config_dump`](../reference/admin-api.md) shows them under
`protocol_policies`. The policies are resolved once, when the server starts: choosing one costs an
exchange nothing.
