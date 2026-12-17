# Security

What MicroProxy does to stay safe with untrusted clients and servers, and what an operator has to
decide: who may reach the proxy, which servers clients may reach through it, what it trusts, and
what it logs. Read this before exposing a proxy beyond your own machine. Each section links to the
guide with the details.

The custom TLS/QUIC implementation has regression tests and scoped formal models; these are not
an end-to-end security proof or an independent expert cryptographic audit. AES/HMAC and other
listed primitives use trusted JDK providers, while ML-KEM and SHAKE include handwritten code.
See [security assurance and formal verification](formal-security.md) for exact claims, trusted
components, proof boundaries and remaining work. Interoperability is evidence of compatibility,
not a substitute for security analysis.

## Exposure: who can use the proxy

- **Loopback by default.** The listener accepts connections on loopback only; `--server`
  (`allow_local_only=false`) listens on every interface. Put a proxy that listens on a network
  behind [proxy authentication](guides/authentication.md), a firewall, or both.
- **Proxy authentication** checks Basic credentials or any scheme of your own, per connection or
  per request, and removes `Proxy-Authorization` from every request before filters see it, so it
  is never forwarded ([Proxy authentication](guides/authentication.md)). SOCKS5 clients
  authenticate with a username and password through the same authenticator
  ([SOCKS](guides/socks.md#authentication)). Script authenticators fail closed
  ([Authenticating clients](guides/scripting.md#authenticating-clients)).
- **Concurrency limits** keep one client, user or target from taking every connection:
  `--max-concurrent-per-client` or a [`ConcurrencyLimiter`](guides/concurrency-limiting.md).
- **PROXY protocol** makes the address a header names the client's, for logs, authorization and
  limits alike. Required mode (`--accept-proxy-protocol`) is safe when only load balancers can
  reach the listener. Optional mode (`--proxy-protocol-mode optional`) lets any client that can
  connect claim any address by sending a header: use it only behind a load balancer on a trusted
  network, and name the load balancers with `--proxy-protocol-trusted-sources`, so that a header
  from any other peer closes its connection. `%DOWNSTREAM_DIRECT_REMOTE_ADDRESS%` logs the TCP
  peer either way ([PROXY protocol](guides/forward-proxy.md#proxy-protocol)).
- **Forwarding headers** name the client only when a hop the operator trusts says so:
  `--trusted-proxies` lists the hops whose `X-Forwarded-For` or `Forwarded` count, and the client
  is the right-most address that is not itself trusted ([Who the client is](#who-the-client-is)).
- **A credential can be bound** to the addresses it may be used from and the upstreams it may
  reach, and its traffic is counted by credential ([Credential binding](#credential-binding)).
- **The admin API** can drain and stop the proxy. It listens on `127.0.0.1` unless told otherwise,
  takes a token (`--admin-token`, `--admin-token-file`) and refuses to start on an address that is
  not loopback without one (`--admin-insecure` overrides, with a warning; the read-only stats
  listener is exempt), answers on loopback only to `Host`s that
  are loopback names (against DNS rebinding), refuses `POST`s that carry an `Origin`, and redacts
  secrets in `/config_dump` and `/server_info` ([Admin security](observability/admin.md#security)).

## Request parsing

The HTTP/1 parser rejects `Transfer-Encoding` together with `Content-Length`, conflicting
lengths, obs-fold in requests, and oversized lines and headers; header values are validated
against CR/LF injection; and `Host` is replaced by the absolute-form authority. The limits are
`max_initial_line_length` (8192), `max_header_size` (16384) and `max_chunk_size` (16384)
([Configuration properties](reference/properties.md)). When the proxy answers itself, its short
plain-text body never echoes the request ([Failure responses](guides/filters.md#failure-responses)).
`withLittleProxyCompatibility()` does not relax any of this.

The parser does not rewrite request paths. A filter or script that allows or refuses requests by
path prefix can be passed with `/a/../admin`, `/a/..;/admin`, `/a/..\admin`, `//admin` or
`/admin%2Fx` when the server resolves those to the protected path. `--normalize-path`, `--merge-slashes` and `--path-with-escaped-slashes
reject` (Envoy's `normalize_path`, `merge_slashes` and `path_with_escaped_slashes_action`) rewrite
or refuse such paths before the health check, routing, authentication, filters and scripts see
them. All three are off by default, as in Envoy; see [Path
normalization](guides/reverse-proxy.md#path-normalization).

Every client protocol limits request heads the same way ([Header limits](guides/protocol-policies.md#header-limits)):
at most 100 header fields (`max_headers_count`, Envoy's default; none for HTTP/1 with
`withLittleProxyCompatibility()`), and, when `max_request_headers_kb` is set, one size limit in
KiB for HTTP/1, HTTP/2 and HTTP/3. A head over either is answered `431`. The same count limits
servers' response heads, which are answered `502` with `UPE` when over it.

A request with both `Transfer-Encoding` and `Content-Length` is the classic request smuggling
vector: two hops that frame it differently disagree on where the next request starts. RFC 9112
section 6.1 lets a server reject it, which MicroProxy does (`400`), as LittleProxy does through
Netty's decoder. Some LittleProxy forks accepted such requests; for clients that send them,
`--allow-chunked-length` (`allow_chunked_length`, `withAllowChunkedLength(true)`) accepts them as
the RFC describes, and only when the rest of the framing is sound: `chunked` exactly once, as the
final coding, a `Content-Length` valid on its own, HTTP/1.1, and neither a `CONNECT` nor an
`Upgrade`. The `Content-Length` is removed
before filters see the request, the body is read by its chunked coding, and the client connection
is closed after the response, so whatever followed the body is never read as a request. Accepted
requests are flagged (`FlowContext.isChunkedWithContentLength()`, `%MP_CHUNKED_LENGTH%`, the
`downstream_rq_chunked_length` counter) so they can be watched. A server's response with both
headers is always framed by its transfer coding, its `Content-Length` dropped, as RFC 9112
section 6.3 requires of an intermediary, and its connection is not reused.

When an HTTP/1 connection closes after a response while the client may still be sending (a `408`
for a head still arriving, a `400`, a refused or short-circuited request whose body was never
read, a server's early answer), the proxy closes it lingering, as RFC 9112 section 9.6 describes:
it sends the response and the end of its output, then reads and discards what the client still
sends until the client closes too, for at most 2 seconds (less if the idle timeout is shorter)
and 1 MiB. Closing outright would reset the connection, and a reset can discard the response at
the client before it is read.

### Header names with underscores

RFC 9110 allows `_` in a header name, but some servers and frameworks read `X_Forwarded_For` as
`X-Forwarded-For`: CGI (RFC 3875) and the interfaces modelled on it turn both into
`HTTP_X_FORWARDED_FOR`. A client can then send a header that a rule in the proxy, matching the
hyphenated name, never sees as such. `headers_with_underscores_action`, Envoy's setting of that
name, decides what happens to request headers whose names contain an underscore:

| Value | What happens | Counter |
|---|---|---|
| `allow` (default, as in Envoy) | they pass as any other header | none |
| `drop_header` (`drop`) | each such field is removed | `http.<name>.downstream_rq_headers_with_underscores_dropped`, one per field |
| `reject_request` (`reject`) | the request is answered `400 Bad Request` (flag `DPE`, details `unexpected_underscore`); over HTTP/1 the connection closes | `http.<name>.downstream_rq_headers_with_underscores_rejected`, one per request |

It applies to every client request over HTTP/1, HTTP/2 and HTTP/3, intercepted ones included,
before anything else sees the request: trackers, the access log, the proxy authenticator, the
health check, filters and scripts get it with the fields already removed. A refused request
reaches none of them; only its access-log record (`ActivityTracker.flowEnded`) is made. HTTP/2 and HTTP/3 pseudo-headers are never affected;
response headers are not checked.

Request trailers get the same action, as Envoy's codecs give it to every header block, once the
body has been read and before the trailers go on to the server or a filter sees them: `drop_header`
removes the fields (counted as above), and `reject_request` stops the request before its trailers
(the server connection or stream is closed, so the server sees it cut off) and answers `400` with
the same flag and details, or resets the stream or connection if the response has begun. A request
that a filter buffers is refused before the server is contacted. Envoy resets an HTTP/2 stream it refuses
for this; MicroProxy answers `400` on every protocol, and an HTTP/2 or HTTP/3 connection carries
on with its other streams. Set it with `--headers-with-underscores
<allow|drop|reject>`, `headers_with_underscores_action` in a properties file,
`withHeadersWithUnderscoresAction` on the bootstrap, or per protocol through a
[protocol policy](guides/protocol-policies.md#connection-stream-and-header-limits)
(`--http1-policy headers_with_underscores_action=reject_request`).

### Connection tokens and protected headers

A `Connection` field lists header fields for the next hop to remove (RFC 9110 section 7.6.1), and
`Proxy-Connection` is read the same way. A client that could name any field there would remove
what a hop in front of the proxy added, so that the origin saw the proxy as the client:
`Connection: X-Forwarded-For, Forwarded, X-Real-IP, Via, Authorization`. MicroProxy keeps a list of
protected fields that no token removes, from a request or from a response:

`Forwarded`, `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto`, `X-Forwarded-Port`,
`X-Real-IP`, `Via`, `Date`, `X-Request-Id`, `traceparent`, `tracestate` (what the proxy or its tracer
adds), `Authorization`, `Proxy-Authorization`, `Cookie`, `Host`, `Content-Length` and
`Transfer-Encoding`. Add to it with `--protected-headers <list>`, `protected_headers` in a
properties file or `plusProtectedHeaders(names...)`; the defaults cannot be removed. The list
protects a field the message carries when it arrives; a field a filter adds after that is not told
apart from one the client sent, so list the fields your filters set.

A token that names a protected field is **ignored, and the message goes on**: RFC 9110 lets an
intermediary remove the listed fields, it does not oblige it to, and a client or an origin that
names such a field may be honest, so a refusal would break it for no gain. The field is forwarded,
the `Connection` field itself is removed as always, and each ignored token is counted
(`http.<name>.downstream_rq_protected_header_kept` for requests, `downstream_rs_protected_header_kept`
for responses). Fields not on the list are removed as before.

With `--transparent` the proxy leaves headers alone, but it still removes from `Connection` and
`Proxy-Connection` the tokens that name a protected field, in requests and responses, so that the
next hop cannot be told to remove them either; nothing else changes and no `Via` is added.
HTTP/2 and HTTP/3 clients cannot send `Connection` at all (see below). A message that goes on to
an HTTP/2 or HTTP/3 peer has been through one of the two treatments above before it is converted,
so the HTTP/2 codec's own removal of the fields a `Connection` field names never finds a protected one.

### Loops, `TRACE` and `Max-Forwards`

The proxy writes its pseudonym into every `Via` field it adds (`--proxy-alias`, `proxy_alias`,
`withProxyAlias`). A request whose `Via` already names it, as the received-by of any element
(compared without regard to case; a comment or a longer name does not count), has been through this
proxy and is answered `508 Loop Detected` once it is authenticated, before routing, filters or any
connection to a server; it is counted in `http.<name>.downstream_rq_loop_detected` and logged. The
default pseudonym is `microproxy-` and eight random hex digits, chosen when the proxy is made, so
that two MicroProxy hops, one behind the other, never refuse each other and no host name is
revealed. If you set one (a stable name helps logs), give every hop of a chain its own: two hops
with the same name refuse each other's requests.

`Max-Forwards` (RFC 9110 section 7.6.2) is honoured for `TRACE` and `OPTIONS`: at `0` the proxy
answers itself (`OPTIONS`: `200` with `Allow`; `TRACE`: `200`, `message/http`, the request as
received without `Authorization`, `Proxy-Authorization` and `Cookie`), otherwise the request goes on
with the value decremented (counted as `downstream_rq_max_forwards_answered` when answered). A value
that is not a single run of digits is answered `400`. Other methods ignore the field.

`TRACE` is **refused with `405` by default**, Max-Forwards or not (`downstream_rq_trace_refused`):
a server that implements it reflects the request, cookies and credentials included, which is what
cross-site tracing reads, and MicroProxy forwarded it like any method before. `--allow-trace`
(`allow_trace`, `withAllowTrace(true)`) forwards it again.

### Request smuggling

Two hops that frame a message differently disagree on where the next one starts. MicroProxy
re-serializes every message it forwards, so what reaches a server is what the proxy parsed; the
review below is of where the proxy and a peer could still disagree. Each case is in
`SmugglingCorpusTest`, which sends it over raw HTTP/1.1, over HTTP/2 and over HTTP/3 to a strict
origin and checks that it is refused or normalized, and that the next request on the pooled
connection to the origin gets its own answer:

- **HTTP/1.1 requests.** Refused with `400`: `Transfer-Encoding` with `Content-Length`;
  differing or malformed `Content-Length` values (lists, signs, hex, overflow); a transfer coding
  that does not end with `chunked`, or `chunked` more than once; `Transfer-Encoding` in an
  HTTP/1.0 request; whitespace before the colon, obs-fold, a bare LF or CR in the head or in a
  chunk-size line, NUL; a chunk size that is not 1 to 15 hex digits; chunk data longer than its
  size. A `Content-Length` that is a list, has an empty element (`5,`, `,5`) or is on several lines is
  sent on as the one number it names, and `Content-Length: ,` alone is refused; `Transfer-Encoding`
  is sent on as its non-empty codings in one field (`chunked,` becomes `chunked`). Servers that read
  only the first element of such a list would otherwise frame the body differently. Identical
  repeated `Content-Length` values are collapsed to one. Optional whitespace is a
  space or a tab and nothing else: a vertical tab or form feed is part of the value, so
  `Transfer-Encoding: <VT>chunked` is not `chunked`. Chunk extensions are accepted and dropped.
  A `GET` with a body is framed by its `Content-Length` and forwarded with it; `Expect:
  100-continue` is answered by the proxy or the server, and the body is framed the same way.
- **HTTP/2 and HTTP/3 requests**, which become HTTP/1.1 requests to the server: connection-specific
  fields (`connection`, `keep-alive`, `proxy-connection`, `transfer-encoding`, `upgrade`, and `te`
  other than `trailers`), NUL, CR or LF in names or values, upper-case names, names that are not
  tokens (a colon, a space, `(`), duplicate pseudo-headers, a pseudo-header after a regular field,
  an unknown pseudo-header, a `:method` that is not a token, a `:scheme` that is not a scheme, a
  `:path` that is empty or has a space or control character, `CONNECT` with `:path` or `:scheme`,
  and DATA that does not match `content-length` (a head that ends the stream with a `content-length` above zero included) are malformed: the stream is reset
  (`PROTOCOL_ERROR`, `H3_MESSAGE_ERROR`) and nothing is sent to the server. A repeated or list
  `content-length` that agrees is sent on as one value.
- **Responses from servers.** A response with both `Transfer-Encoding` and `Content-Length` is framed
  by its transfer coding, as RFC 9112 section 6.1 requires, and the proxy does not reuse that
  connection. Nor does it reuse any connection that has bytes waiting after a response, or when it
  is leased again: a server that sends more than it was asked for cannot have its extra bytes read
  as the answer to a later request. This is best effort: an idle HTTP/1 upstream connection is looked at,
  not read. The proxy checks a connection's input when it takes it from the pool, once more right
  before the next request is written (a request that finds late bytes is sent on a new connection),
  and an idle connection is polled every 25 ms and closed if the server wrote to it. A byte that
  arrives between the last look and the write cannot be told from the answer to that request;
  HTTP/1.1 has no way to rule it out. Over TLS the looks see only data the TLS layer has already
  taken in, since a pending record cannot be told from a post-handshake session ticket without
  reading it; late bytes on a TLS connection are found when a read takes them in, which is too late
  for the request that reads them. With the shared server connection pool
  (`withSharedServerConnectionPool`) a server's extra response in that window can therefore reach
  another client than the one whose request provoked it; without it, only the same client's next
  request. Use HTTP/2 to the server, where every response belongs to a stream, if a server cannot
  be trusted to frame its responses. `chunked` more than once, differing or malformed `Content-Length`
  values and whitespace before a field's colon are answered `502`.

## Denial of service

Every input has a bound, and a peer that exceeds it loses its stream or connection, not the proxy:

| Area | Protections | Details |
|---|---|---|
| HTTP/2 (on by default over TLS, to clients and servers; `--no-http2`, `--no-http2-upstream`) | stream, header-list, CONTINUATION, HPACK and flow-control limits; Rapid Reset (CVE-2023-44487), PING, SETTINGS, RST_STREAM, WINDOW_UPDATE and empty-frame floods; idle and stalled-write timeouts | [HTTP/2 limits](guides/http2.md#limits) |
| HTTP/3 | QUIC's stream limits and flow control, field-section and QPACK limits, unknown frame and stream floods, Rapid Reset, optional address validation with Retry | [HTTP/3 limits](guides/http3.md#limits) |
| TLS | a handshake timeout (`--tls-handshake-timeout`, 10 s) on both sides; a ClientHello is read up to 64 KiB within that timeout | [Deciding what to intercept](guides/mitm.md#deciding-what-to-intercept-the-clienthello) |
| HTTP/1 request heads | a total 30 s deadline from the first byte; expired heads receive `408` and the connection closes. Set `--request-head-timeout 0` to disable | [Request parsing](security.md#request-parsing) |
| SOCKS | the whole handshake within the TLS handshake timeout; field lengths bounded | [SOCKS hardening](guides/socks.md#hardening) |
| WebSockets | frames over 1 MiB stream through unbuffered; messages, joined or inflated, over 16 MiB close the connection with 1009 (decompression bombs included) | [WebSockets](guides/websockets.md) |
| Bodies | decoding is capped at 64 MiB to defuse compression bombs; a Brotli body with bytes after its end, or a command past its meta-block, is rejected as the reference decoder does; buffered requests over the filters' limit get `413` | [Rewriting bodies](guides/rewriting-bodies.md) |
| Transparent QUIC and CONNECT-UDP | bounded pending clients, per-IP flows, held datagrams and queues; datagrams past a bound are dropped | [Transparent QUIC](guides/transparent-mode.md#transparent-quic), [CONNECT-UDP](guides/masque.md) |
| QUIC message framing | messages over `--quic-max-message-size` reset their stream | [QUIC message framing](guides/quic-hooks.md#quic-message-framing) |
| Scripts | each hook call is bounded in steps, time and allocation, and sandboxed (no files, network or processes) | [Budgets and measurements](reference/starlark-api.md#script-budgets) |
| Idle connections | `--idle-timeout` (70 s) closes idle client and server connections and tunnels | [Command-line flags](reference/cli.md) |
| Client connections | off by default: `--global-downstream-max-connections` caps the connections held at once, `--max-connections-per-client` those of one client address; more are closed as accepted | [Client connection limits](#client-connection-limits) |

### Client connection limits

By default nothing limits how many client connections the proxy holds open, so a flood of
connections can exhaust its file descriptors or memory. Envoy has no default for its
`global_downstream_max_connections` either, and warns at startup when none is set; MicroProxy
leaves both limits off so that existing deployments keep working, and documents the risk here.

| Limit | Bootstrap | Flag / property | Over it |
|---|---|---|---|
| Connections at once, the TCP and HTTP/3 listeners' together | `withGlobalDownstreamMaxConnections(int)` | `--global-downstream-max-connections` / `global_downstream_max_connections` | counted in `listener.<address>.downstream_cx_overflow` |
| Connections at once from one client address | `withMaxConnectionsPerClient(int)` | `--max-connections-per-client` / `max_connections_per_client` | counted in `listener.<address>.downstream_cx_overflow_per_client` (Envoy has no such limit) |

`0` sets no limit, and is the default for both.

- A connection over a limit is accepted and closed at once, before anything is read from it: a TCP
  client sees the connection close, or a reset if it had sent bytes already; an HTTP/3 client's
  QUIC connection is closed with `H3_EXCESSIVE_LOAD`. Nothing reaches filters, trackers, the access
  log or a server, and `downstream_cx_total` does not count it.
- A connection holds its slot until it has closed, however long it lives: a `CONNECT` tunnel, an
  intercepted session with all its requests, an HTTP/2 or HTTP/3 connection with all its streams.
- Only the listeners' connections count. The tunnels an HTTP/2 client opens as `CONNECT` streams,
  QUIC inside a CONNECT-UDP flow and the flows of the transparent QUIC listener do not.
- The client address is the TCP or UDP peer's, as accepted. Behind a load balancer that sends a
  PROXY header, the per-client limit counts the load balancer, since the header has not been read
  yet; use the load balancer's own limits there.
- A server and its clones (`HttpProxyServer.clone()`) share both limits and their counts, as
  Envoy's limit counts all the listeners of its process: a connection to either takes one of the
  same slots. A clone given limits of its own (`withGlobalDownstreamMaxConnections` or
  `withMaxConnectionsPerClient` on the cloned bootstrap) counts its own connections instead.
  Servers started from separate bootstraps in one JVM count separately; the command line starts
  one server, so there the limits cover the whole process.

## Which servers clients can reach (SSRF)

**The proxy does not connect to internal destinations unless the operator allows them.** This is
the default in the library and on the command line, and it changed in the release that added it:
a proxy that used to reach loopback, private networks or instance metadata now answers `403`.

The destination policy ([`DestinationPolicy`](java-api.md)) judges the *address* a connection is
about to be made to, on every connection the proxy opens to a server: HTTP/1, HTTP/2 and HTTP/3
requests, `CONNECT` tunnels, SOCKS, WebSockets, CONNECT-UDP and transparent QUIC flows, health
checks of a reverse proxy's upstreams, and the call to an
[external authorization](guides/external-authorization.md) service. What it denies:

- IPv4: `0.0.0.0/8`, loopback `127.0.0.0/8`, link-local `169.254.0.0/16` (cloud instance metadata
  and container credential endpoints), `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
  `100.64.0.0/10`, `198.18.0.0/15`, the documentation ranges, `192.0.0.0/24`, `192.88.99.0/24`,
  `240.0.0.0/4`, multicast `224.0.0.0/4`, the broadcast address and the host platform endpoint
  of a public cloud, `168.63.129.16/32`;
- IPv6: `::`, `::1`, `fe80::/10`, `fec0::/10`, unique local `fc00::/7` (`fd00:ec2::254` is in
  it), `ff00::/8`, `100::/64`, `2001:2::/48`, `2001:db8::/32`, `3fff::/20` and the reserved
  `2001:10::/28` (deprecated ORCHID) and `5f00::/16` (SRv6 SIDs);
- IPv6 forms of an IPv4 address, judged by the IPv4 address they embed: IPv4-mapped
  (`::ffff:127.0.0.1`), IPv4-compatible, NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4
  (`2002::/16`) and Teredo (`2001::/32`, the client address);
- host names reserved for local use (`localhost`, `*.localhost`, `*.local`, `*.localdomain`,
  `*.internal`, `*.home.arpa`);
- the unspecified address (`0.0.0.0/8`, `::`), which the system takes for "this host", and the
  proxy's own listener, admin, stats and relay tunnel ports at every address of this host
  (loopback, the host's name, each interface), whatever it is bound to and whatever else is
  allowed.

A denied request is answered `403` (a refused `CONNECT` too; HTTP/2 and HTTP/3 streams and
CONNECT-UDP requests get the same status; a SOCKS client the "connection not allowed" reply). The
answer says nothing about why. The reason is in the log (the address that was judged, never the
client's credentials) and in the `destination.denied.<reason>` [stats](reference/stats.md).

**A name that resolved to a denied address is answered as a name that did not resolve** (`502`
with the same body, the SOCKS "host unreachable" reply), so that a client cannot tell which names
are internal by the difference. The log and the stats keep the real reason. An IP literal, or a
reserved name such as `localhost`, which need no lookup to judge, are answered `403`.

**What is judged is the address, after canonicalization.** The host is read before it is judged:
user information (`user@host`) is refused; percent-encoding is decoded once and refused if
anything is still encoded; a trailing dot is removed; non-ASCII names go through IDNA. A host
whose last label is a number is an IPv4 literal in the forms resolvers accept: `2130706433`,
`0x7f.1`, `0177.0.0.1`, `127.1`. The C library and the JDK read some of these differently
(`0177.0.0.1` is `127.0.0.1` to `inet_aton` and `177.0.0.1` to the JDK), so every reading is
judged and any form other than plain dotted decimal is refused even when no reading is denied. A
name is resolved by the proxy's resolver, *each time*, and the address that comes back is judged
again at the connect, on the very address the socket is opened to: a name that answers a public
address first and `127.0.0.1` later (DNS rebinding) is denied the second time, and so is an
address a filter's `proxyToServerResolutionStarted` returns.

**Chained proxies.** The final destination is judged before the request goes to any route,
whether the route is direct, chosen by `NO_PROXY` rules (they go direct and are still judged) or
chained: by its name (the reserved names above) and, if it is an IP literal, by its address. A
chained proxy resolves other names itself, where the proxy cannot see the address: trust the
chained proxy not to relay into the network behind it, or allow only what you mean it to reach.

The address of the chained proxy itself is judged too, resolved by the proxy's own resolver, and
the proxy is never one's own chained proxy (the self rule below). Which proxies are the
operator's static choice is decided by who chose them: those of an `UpstreamProxyManager`
(`--upstream-proxy`, `--upstream-https-proxy`, `--env-proxy`, or one built on a bootstrap) are the
configuration and are allowed as configured, with the exact `host:port` as for any configured
destination. A proxy that any other `ChainedProxyManager` or a script's `upstream()` returns may
depend on the request, and no code can tell otherwise, so it is judged by the whole policy: allow
its address with `--allow-internal` if it is on an internal network.

**Allowing destinations.** Allowances come from the operator's configuration, or from the code of
an application that embeds the proxy (per exchange, below), never from a request, header or
script. They belong to one proxy: listeners that need different ones are proxies of their own, each
with its policy.

```bash
java -jar microproxy.jar --allow-internal 10.20.0.0/16 --allow-internal api.internal
java -jar microproxy.jar --allow-all-destinations     # judge nothing
```

```java
MicroProxy.bootstrap()
        .withDestinationPolicy(DestinationPolicy.builder()
                .allow("10.20.0.0/16")             // an address or CIDR block
                .allowHost("api.internal")         // any address this name resolves to
                .build())                          // or DestinationPolicy.permitAll()
        .start();
```

Each connection an allowance lets through is counted (`destination.allowed_by_operator`) and
logged: at debug level for the operator's (`reason=allowed_by_cidr` or `allowed_by_host`), at INFO
for an exchange's (`allowed_by_exchange`).

An IPv4 block allows the IPv6 forms of its addresses; an IPv6 block never allows one that embeds an
IPv4 address.

**Per-exchange allowances (Java library).** An application that embeds the proxy can grant
extra CIDR blocks for a single exchange by overriding `HttpFilters.destinationAllowance()` (or
with `HttpFilters.builder().destinationAllowance(...)`), returning a `DestinationPolicy.Allowance`
supplied by the embedding application's code (such as a list it keeps for the caller), never parsed
from the request, its headers or a script.

- It applies on every path the destination guard judges for that exchange: the resolver's answer,
  an address from `proxyToServerResolutionStarted`, the connect check, the address of a proxy a
  `ChainedProxyManager` returns, an IP literal handed to a chained proxy and `CONNECT` IP literals.
- It keeps the embedded-IPv4 rule above, and in an `HttpFiltersChain` the filters' allowances are
  unioned; if the hook throws, it fails closed to `Allowance.NONE`.
- It can only open what a bootstrap `allow(...)` could open, and it **never** opens instance
  metadata or link-local ranges (the addresses listed [below](#which-servers-clients-can-reach-ssrf)
  under "A host name never opens instance metadata"), loopback (`127.0.0.0/8`, `::1` and their IPv6 forms) or unspecified
  addresses (`0.0.0.0/8`, `::`), the proxy's own listener, admin, stats and relay ports
  (`self_destination`), or anything on the denylist (`deny`, `denyHost`, `own_platform`).
- Nothing else limits how wide it is. `0.0.0.0/0` opens every other internal IPv4 range, and lets
  a `CONNECT` name any other IPv4 address. If others can edit the list it comes from, check the
  entries first, and put what must never be reached on the denylist, which an allowance does not
  override.
- Upstream connections opened under an exchange's allowance are isolated by that allowance across
  keep-alive connections, the shared connection pool, HTTP/2 upstream and chained-proxy sessions
  and HTTP/3 origins, and a `CONNECT`'s allowance does not carry into inner intercepted requests:
  an exchange that lacks the allowance never reuses a connection opened under it.
- The [HTTP cache](guides/caching.md) stores nothing fetched under an allowance. A filter of your own
  that keeps responses must do the same, or keep them apart: `FlowContext.getDestinationAllowance()`.
- Each connection it opens is an INFO [decision line](#what-is-logged) with
  `reason=allowed_by_exchange`, the client and the user, and counts in
  `destination.allowed_by_exchange` and `destination.allowed_by_operator`. A request on a
  connection already open adds no line. The counters are for the whole proxy: use the lines to
  count by user.

**A host name never opens instance metadata.** `--allow-internal <host>` lets the name resolve to
any internal address *except* the addresses of metadata services: link-local `169.254.0.0/16` and
`fe80::/10`, `fd00:ec2::/32`, `168.63.129.16`, the other providers' `100.100.100.200`, `192.0.0.192`,
`fd20:ce::254` and `fd00:c1::a9fe:a9fe`, and the IPv6 forms of the IPv4 ones. Only an
explicit CIDR block (`--allow-internal 169.254.169.254/32`) opens those, and that holds for a
configured destination too, whether it is a name or an IP literal (a reverse proxy configured at
`http://169.254.169.254` needs the CIDR). A name that comes to answer with such an address (a
rebinding attack on an allowed name) is refused.

**What the operator configured needs no allowance.** These destinations are the operator's own
choice, so the proxy connects to them without `--allow-internal`: a reverse proxy's upstream
(`--reverse`, `--mode reverse:...`, `withReverseProxy`), an agent's target and its TCP host and
`--tunnel-tcp-ports`, the health checks of those, the proxies of an `UpstreamProxyManager`, a
request mirror's own target, the [external authorization](guides/external-authorization.md)
service and a DNS or DNS-over-HTTPS resolver. Exactly the configured `host:port` is allowed: an
IP literal is that address, a name is any address it resolves to (except instance metadata, as
above); datagrams (HTTP/3, CONNECT-UDP) only to the port of the same number, so that an Alt-Svc
port the server advertises gets the whole policy. A destination that a filter, a script, a
resolution hook or the client chooses, and is not one of those, is judged by the whole policy: a
filter that points a reverse proxy at another port on loopback, or at `169.254.169.254`, gets
`403`; so does a mirror target chosen per request (`RequestMirror.choose`, `req.mirror = "..."`),
whose copy is not made. The addresses a DNS-over-HTTPS resolver answers are judged like any
other, since they come back through the proxy's resolver. The proxy's own addresses are never
allowed: an upstream that is the proxy's own listener or admin address fails at startup (when
the port is given) or is refused with `403`.

The proxy's own listener, admin, stats and relay tunnel ports cannot be allowed: even
`--allow-all-destinations` (`permitAll()`) refuses a connection to them at any address of this
host, and the unspecified address (`0.0.0.0`, `::`) is refused outright. That is documented
behaviour, not a bug.

**The platform's own hosts.** A forward proxy that runs inside a platform can be asked to relay a
client's traffic back into it, where the request arrives from the platform's own egress addresses
and looks internal. List what the proxy must never forward to: the platform's authentication
server, its admin and internal APIs, its public API domains.

```bash
java -jar microproxy.jar --deny-destination auth.example.com --deny-destination '*.api.example.com' \
        --deny-destination 198.51.100.0/24 --deny-destination 2001:db8:77::/48
```

```java
DestinationPolicy.builder()
        .denyHost("auth.example.com", "*.api.example.com")   // a name, or a suffix: the domain and everything under it
        .deny("198.51.100.0/24")                             // an address or CIDR block
        .build();
```

- **It beats every allowance**: `--allow-internal`, `--allow-all-destinations` (a denylist is judged
  even then, and so is every canonicalization rule above) and the implicit allowance of a
  configured upstream, except as the next point says.
- **Names and addresses are both judged.** A name is canonicalized (case-insensitive, one trailing
  dot removed, IDNA) and compared with `host`, `*.suffix` or `.suffix` before it is resolved, so a
  listed name is never looked up. `*.example.com` and `.example.com` are the same entry and match
  `example.com` itself and every name under it (unlike `--allow-internal '*.example.com'`, which
  leaves the domain out: a deny that did so would be a trap). The address a name resolved to is
  compared with the listed blocks, on every connection, so a name that is *not* listed and
  resolves into a listed block is refused too; the IPv6 forms of a listed IPv4 block (mapped,
  NAT64, 6to4, Teredo) are refused with it. For a destination that goes to a chained proxy only
  the name (and an IP literal) can be judged.
- **Answers.** A listed name and a listed IP literal get `403`. A name outside the list that
  resolved into a listed block is answered as a name that did not resolve (`502` with the same body,
  the SOCKS "host unreachable" reply), as for any denied address, so a client cannot map the block by
  trying names. Both are counted in `destination.denied.own_platform` (the reason in the log is
  `own_platform`).
- **A configured destination is exempt only for the operator's own connection to it.** A reverse
  proxy's upstream, an agent's target and TCP ports, a request mirror's own target, the proxies of an
  `UpstreamProxyManager`, the health checks of those and the external authorization service are named
  on purpose, so the proxy's own connection to exactly that `host:port` is exempt from the
  denylist, whether the host is listed itself or resolves into a listed block (and the proxy logs a
  warning when a configured destination is also listed). It is not a startup error: a gateway in front
  of the platform's API has to forward to it. The exemption belongs to that connection, not to the
  `host:port`: a destination that a client, a filter or a script chooses (a forward request, a
  `CONNECT`, SOCKS, CONNECT-UDP, a rewritten URI) is judged by the whole policy even when it equals a
  configured one or resolves to it, and whether or not the proxy has used the configured one yet. Any
  other port of the same host is judged too.
- **Entries are ASCII.** `--deny-destination` takes an internationalized name only as its A-label
  (`xn--strae-oqa.example`): IDNA2003, which the JDK implements, and IDNA2008, which browsers send, make
  different A-labels of some names (`straße`), so an entry in Unicode is refused at startup rather
  than guessed.

**Which `CONNECT`s are accepted.** A `CONNECT` is a request for a raw tunnel to any port, so it is
limited separately from the address:

- **Ports.** `CONNECT` to port `443` only, and to the ports the operator adds: `--connect-port 8443`
  or a range, `--connect-port 8000-8100` (repeatable), or every port with `--connect-any-port`. A
  `CONNECT` to another port gets `403` (`connect_port` in the stats), before the name is resolved.
  It applies to `CONNECT` over HTTP/1, HTTP/2 and HTTP/3 and to SOCKS `CONNECT` (the "connection not
  allowed" reply). It does not apply to requests in absolute form (`GET http://host:8080/`), which
  only the destination policy judges; to the connections that the proxy makes a `CONNECT` of itself
  (transparent TLS, a `tcp://` reverse proxy), which nobody asked for, though a transparent
  connection's SNI is the client's choice of host: an IP literal in it is refused as any other
  (`connect_ip_literal`, RFC 6066 forbids literals in SNI) unless `--connect-ip-literals` or an
  allowance covers it, the port being the listener's, which the operator chose; nor to the TCP ports
  of a reverse proxy's agents, which the operator lists with `--tunnel-tcp-ports`.
- **CONNECT-UDP (MASQUE) has its own set of ports**, also `443` (HTTP/3) by default and added to
  with `--connect-udp-port` and `--connect-udp-any-port`: a UDP target is mostly HTTP/3, DNS or
  STUN, and opening TCP `8443` should not open UDP `8443`.
- **IP literals.** `CONNECT 203.0.113.7:443` is refused (`connect_ip_literal`) unless the operator
  accepts them with `--connect-ip-literals`, or an `--allow-internal` block covers the address (an
  IPv6 form of a covered IPv4 address counts; a name allowance and `--allow-all-destinations` do
  not). Every spelling counts as a literal (`2130706433`, `0x7f.1`, `[::1]`). The same holds for
  SOCKS addresses and CONNECT-UDP targets. The address is still judged by the destination policy
  after that. Absolute-form requests to an IP literal stay with the destination policy alone.
- **`--allow-all-destinations` does not open ports or literals.** The two are separate: `--allow-all-destinations
  --connect-any-port --connect-ip-literals` is the proxy of the old behaviour.

In the library the same settings are `DestinationPolicy.Builder.connectPort`, `connectPorts`,
`connectAnyPort`, `connectUdpPort`, `connectUdpPorts`, `connectUdpAnyPort` and `connectIpLiterals`; in a
properties file `connect_port`, `connect_any_port`, `connect_udp_port`, `connect_udp_any_port`,
`connect_ip_literals` and `deny_destination`.

**No header or field of a client chooses the destination.** The server of a request comes from the
request target (an absolute URI, or the `CONNECT` authority), from the route, or, for an origin-form
request when the operator turned `--allow-requests-to-origin-server` (transparent HTTP) on, from `Host`; never from anything else. These
were checked, and each has a test showing that it changes nothing: `X-Forwarded-Host`,
`X-Forwarded-Server`, `X-Forwarded-Uri`, `X-Original-URL`, `X-Rewrite-URL`, `X-Host`,
`X-HTTP-Host-Override`, `Forwarded: host=`, `Destination`, `Origin`, `Referer` and `Via`; a `Host`
that differs from the absolute URI of a request or from the `CONNECT` authority; and, inside an
intercepted session, an absolute URI or any of these headers that name another server (the
session's requests go to the `CONNECT` target; only a filter that rewrites the URI changes that, and
the new destination is judged by the whole policy). A `Host` that names another server inside an
intercepted session is refused with `421` ([Host and SNI consistency](#host-and-sni-consistency)).
Only an operator's filter or script can move a destination.

**Logging.** Denials are logged at INFO as [one decision line each](#what-is-logged), at most ten
lines a second for each kind; the next line says how many were left out, and
`destination.denied.<reason>` counts all of them.

- **Forward proxy:** the client chooses the server, by design, as with any forward proxy; the
  destination policy decides which are off limits. Filters may refuse more (`clientToProxyRequest`,
  a script or a [`BlockList`](guides/addons.md)).
- **Reverse proxy:** the client never picks the server. Absolute-form URIs are made origin-form
  for the upstream, `:authority` chooses nothing, and `CONNECT` is refused
  ([Reverse proxy](guides/reverse-proxy.md)).
- **Transparent proxy:** the SNI or `Host` names the server; put the proxy where only the clients
  it serves can reach it ([Transparent mode](guides/transparent-mode.md)).
- **TLS origination:** `https://` URIs sent without `CONNECT` are fetched over TLS the proxy opens
  (on by default). Turn it off with `--no-originate-tls` when plain-HTTP clients should reach TLS
  servers only through tunnels: host rules and `proxyToServerAllowMitm` do not apply to these
  requests, and on the plain listener the request crosses the network in clear text
  ([TLS origination](guides/forward-proxy.md#tls-origination-https-uris-without-connect)).

### Deploying a proxy others can use

The destination policy is one layer, inside the process. Where the proxy serves clients you do not
fully trust, back it with the network it runs in:

- **Deny internal ranges at the network too.** Block the proxy's host or pods from instance
  metadata, the pod and service ranges and the control plane with a firewall, security group or
  network policy, and open only what the proxy needs (its resolver, the upstreams you configured).
- **Limit instance metadata.** Where the platform has the setting, require session tokens for the
  metadata service and set its response hop limit to 1, so that a container on its own network
  cannot reach it through the host.
- **Give the proxy a resolver without your internal zones.** A resolver that cannot answer for
  cluster-internal or private names cannot reveal them either.
- **List internal ranges that use public addresses.** The default policy knows the private and
  reserved ranges, not yours: if a service range or a platform's own addresses are outside them,
  deny them with `--deny-destination <cidr>`.
- **Do not rely on lists of names.** Anyone can point a name they own at any address, and wildcard
  DNS services do it for every address. DNSSEC does not help: the owner of the zone signs the
  record. Deny addresses, and use names only to refuse more.

### Host and SNI consistency

The server of a request comes from its route, never from the client's `Host`, `:authority` or SNI.
Where the route fixes the server (a `CONNECT` session, a connection routed by its SNI, a reverse
proxy, a relay), what the client says about the server is checked against it, or replaced:

| Path | The connection goes to | The `Host` or `:authority` the request must name | TLS server name and certificate name |
|---|---|---|---|
| forward proxy, absolute URI | the URI's authority | the URI's: it replaces a `Host` that differs (RFC 9112 section 3.2.2); HTTP/2 and HTTP/3 treat a `Host` that differs from `:authority` as malformed | the URI's host |
| intercepted `CONNECT` or SOCKS | the target | the target: any other gets `421`. For a target that is an IP address: the SNI's name, and any name when the client sent no SNI | the target's host (the SNI the client sent, only when the target is an IP address) |
| transparent TLS | the SNI's host, on `--transparent-tls-port` | the SNI's host (the port is not compared): any other gets `421` | the SNI's host |
| transparent HTTP | the `Host`, by design (Java cannot read the original destination); decided for each request and judged by the destination policy | the one that chose it | none: plain HTTP |
| reverse proxy | the configured upstream | the upstream's, unless `--keep-host-header` keeps the client's: either way it chooses nothing | the upstream's host, whatever the `Host` |
| relay | an agent's tunnel of the backend the route picks, decided for each request | the user's, kept; it picks a route only through the relay's own route table | the agent's own: it connects to its configured target |

**A request for another origin gets `421`.** In an intercepted session (a `CONNECT`, or a TLS
connection routed by its SNI) an origin-form request whose `Host` or `:authority` names another
origin than the session's server is answered `421 Misdirected Request` (RFC 9110 section
15.5.20). It is refused rather than rewritten: a rewrite would send the server a request its
client did not make, and a `421` is the answer that tells a client which coalesced several origins
onto one connection to retry on its own. The answer is given before authentication and the
filters, nothing reaches a server, and the connection stays usable. The authority is compared as
a name (case, one trailing dot and IDNA are ignored) and, if it names one, a port (a port left
out is the session's); the port is not compared on a transparent listener or over HTTP/3, where it
is the proxy's, not the client's. A session to an IP address serves the name of the SNI its client
sent, which is the name its server's TLS is set up as, and any name when the client sent none
(plain HTTP, TLS without SNI, SOCKS5 with the name resolved by the client): the address is what
the policy judged, and the `Host` names a virtual host on it. A denylist of names
(`--deny-destination`) does not stop a request that reaches the platform by its address with the
platform's name in the `Host`: list the addresses too, and leave the refusal of IP-literal
`CONNECT`s on (the default). Absolute-form requests in a session are
proxy requests for the session's server, as before, and a filter that rewrites a request's URI
(`map_remote`, `req.uri`) is the operator's own choice, judged by the whole policy. Each
mismatch is counted in `host.mismatch` and `host.mismatch.<where>` (`mitm`, `transparent_tls`,
`transparent_quic`) and logged at INFO, at most ten lines a second.

This is a breaking change for a client that sent a `Host` other than the `CONNECT` target's inside
the session; such a client, if it must, can be given a route of its own: a `CONNECT` for the
authority it names.

**A pooled connection is for one origin.** A server connection is found by the request's
destination (`host:port`), its TLS settings and any per-exchange `destinationAllowance()`, so a
connection opened for one origin (or under one exchange's allowance) carries no request for
another; an HTTP/3 connection learned from `Alt-Svc` serves only the origin that
advertised it. The one exception is HTTP/2 connection coalescing (off by default,
`--http2-coalesce`): a connection made for `a.example` carries a request for `b.example` only
when the destination policy has judged `b.example`, its certificate is valid for it, its TLS
settings match and DNS puts it at the connection's address, or the server named it in an `ORIGIN`
frame ([Connection coalescing](guides/http2.md#connection-coalescing)).

### Redirects

MicroProxy follows no redirect in the requests it makes itself: health checks of an agent's target, the
request mirror's copies, the external authorization call, DNS over HTTPS, OTLP export and an
agent's tunnel upgrade. A `3xx` answer is a failure of that call (a failed check, a discarded
copy, the service's answer, a failed resolver or export, a refused upgrade), and the server it
names is never connected to, whatever it is. The proxy passes a server's redirect to the client
unchanged, as any other answer. The HTTP client given to `ExternalAuthorization.Builder.httpClient`
must not follow redirects (`Redirect.NEVER`), or the builder refuses it.

If something is ever made to follow redirects, it must judge every hop with the whole destination
policy, cap the number of hops, and refuse a hop from `https` to `http`.

## Who the client is

Logs, statistics, rate and concurrency limiters, [external authorization](guides/external-authorization.md),
filters and scripts, and the source blocks of a [credential](#credential-binding) all use one
address for the client, `FlowContext.getClientAddress()` (`%DOWNSTREAM_REMOTE_ADDRESS%` in access
logs). It is, in this order:

1. **A trusted hop's header.** When the peer is one of `--trusted-proxies`
   (`trusted_proxies`, `withTrustedProxies(...)`: addresses and CIDR ranges), the client is read
   from the one header those hops write, named by `--trusted-proxy-header` (`trusted_proxy_header`,
   `withTrustedProxyHeader(...)`): `x-forwarded-for` (the default; every such header, in order, as one
   list) or `forwarded` (RFC 7239, its `for=` of each element). The other header is never read, even
   when present: a client can write it, and with hops that write only `Forwarded` a client's own
   `X-Forwarded-For` would otherwise name it. The
   peer is the one that connected, or the address a PROXY header named. The walk goes from the right:
   the address a trusted hop vouches for becomes the candidate, and the first one that is not itself
   trusted is the client, the *right-most untrusted address*. Addresses to the left of it are what
   some client wrote, and are never read. When every address is trusted, the left-most is the client.
2. **The PROXY protocol header's source**, when one was accepted ([PROXY
   protocol](guides/forward-proxy.md#proxy-protocol), v1 and v2, with `--proxy-protocol-trusted-sources`).
3. **The TCP peer.**

A request from a peer that is not trusted is judged by that peer's own address, whatever headers
it carries: a client cannot give itself an address by writing a header. With no trusted hop (the
default) the headers are never read. The request is judged for each request, not each connection: a
hop may send the requests of different clients on one connection, and each HTTP/2 or HTTP/3 stream
has its own client.

A value that cannot be read ends the walk at the hop that vouched for it, and that hop is the
client: a malformed entry, `unknown`, an obfuscated identifier (`_hidden`), an empty element, a
host name, a number in decimal, octal or hexadecimal form, a leading zero, a port over 65535, or an
IPv6 address in `Forwarded` without brackets. Values are read as addresses and never looked up.
IPv4 is dotted decimal without leading zeros, IPv6 the standard text forms with any embedded IPv4
address in the same strict form (`::ffff:010.1.1.1` is not an address; an IPv4-mapped one is the IPv4
address), and a port may follow (`203.0.113.9:4711`, `[2001:db8::1]:4711`) in canonical decimal, 1 to
65535 (`0080`, `+80` and `0` are not ports). A list is read from its last 64
entries; a longer one is cut there, and the walk stops at the cut.

What sees which address: `FlowContext.getClientAddress()` is the derived one for filters, scripts,
trackers, limiters, external authorization (its `X-Forwarded-For`) and access logs;
`getDirectClientAddress()` (`%DOWNSTREAM_DIRECT_REMOTE_ADDRESS%`) is the TCP peer;
`ClientDetails.getClientAddress()`, which belongs to the connection, stays the connection's address
(the PROXY header's source, else the peer). The per-client connection limit counts connections as
they are accepted, before any header is read ([Client connection limits](#client-connection-limits)).
The proxy forwards `X-Forwarded-For` and `Forwarded` to the server as it received them.

## What is logged

Every policy decision is one line in the `key=value` form, written by the logger
`org.microproxy.impl.DecisionLog`:

```text
policy decision=denied kind=destination reason=loopback client=203.0.113.9:51234 user=alice host=127.0.0.1 upstream=127.0.0.1:8080
policy decision=denied kind=destination reason=connect_port client=203.0.113.9:51240 host=example.com port=8080
policy decision=denied kind=credential reason=credential_upstream client=203.0.113.9:51244 user=alice host=db.example upstream=198.51.100.7:5432
policy decision=denied kind=auth reason=rejected client=203.0.113.9:51250 host=example.com port=443
policy decision=denied kind=host reason=mitm client=203.0.113.9:51260 host=other.example reaches=origin.example:443 action=421
policy decision=allowed kind=destination reason=allowed_by_cidr client=10.1.2.3:51270 host=db.internal upstream=10.20.0.5:5432
```

| Key | Value |
|---|---|
| `decision` | `denied` (INFO), `allowed` (DEBUG; INFO for `reason=allowed_by_exchange`), or `suppressed` (the line after a burst, with `count=`) |
| `kind` | `destination` (the destination policy, and the `CONNECT` port and IP-literal rules), `credential` (a binding), `auth`, `host` (Host and SNI consistency), `loop` (a request that would loop through the proxy: `reason=via`, its `Via` names this proxy, `508`; `origin_form`; `invalid_max_forwards`, `400`), `trace` (`reason=not_allowed`, a `TRACE`, `405`) |
| `reason` | the code the counter uses: `destination.denied.<reason>`, `auth.failures.<reason>` (`missing`, `rejected`), `host.mismatch.<where>`, `origin_form` for the loop guard |
| `client` | the client address, [as above](#who-the-client-is); `direct` is added when the TCP peer is another |
| `user` | the credential the client authenticated with, when it did |
| `host` | the destination as the client named it (no user information, no path or query); `port` is added when no address was resolved |
| any value | cut at 200 characters, whether it is quoted or not (a user name, a method or a host a client chose cannot make a long line) |
| `upstream` | the resolved `address:port` the policy judged, when there is one (a literal's own address, or what a name resolved to; a refused name answers the client as unresolved, and only the log says which address) |

Denials are rate-limited for each kind, ten lines a second, as the destination policy's always
were: the counters count every one, and a line says how many were left out
(`policy decision=suppressed kind=destination count=15 window=1s`), when the second ends, whether
or not anything else is denied after it. A connection the policy let
through is one DEBUG line, which is not rate-limited because it is off by default; one that only a
[per-exchange allowance](#which-servers-clients-can-reach-ssrf) let through is an INFO line, not rate-limited
either, so that one caller's connections do not hide another's. For the rest, at INFO the
[access log](observability/access-logs.md) is its record. It has the resolved upstream address
(`%UPSTREAM_REMOTE_ADDRESS%`, which is in Envoy's default format as `%UPSTREAM_HOST%`; `-` for a
request refused before a connection was made), the client the proxy acted on
(`%DOWNSTREAM_REMOTE_ADDRESS%`) and the credential (`%MP_USER%`), for every exchange, `CONNECT`
tunnel and SOCKS client.
The loop guard refuses a request in origin-form (the client takes the proxy for its origin) and
logs it as `kind=loop reason=origin_form`. A request refused for a `Via` that names this proxy, for a
malformed `Max-Forwards`, or for being a `TRACE` is a line too (with `method=`), next to the counters
of [loops, `TRACE` and `Max-Forwards`](#loops-trace-and-max-forwards).

## Credential binding

A credential of the proxy's authenticator may be bound to where it can be used from and what it can
reach. Without a binding it works from any address to any destination the destination policy allows,
as before.

`--proxy-auth-file <file>` (`proxy_auth_file`, `BasicCredentials.load(path)`) installs Basic
authentication from a UTF-8 file with one credential a line: `user:password`, split at the first
`:`, the form `--tunnel-user-auth` reads; blank lines and lines that start with `#` are skipped. A
binding follows the password as whitespace-separated `key=value` tokens, each key once:

```text
# anyone on the team, from anywhere
alice:s3cret
# only from the office and the VPN, only to the API and its CDN, only on the web ports
bob:hunter2  source=203.0.113.0/24,198.51.100.7  upstream=api.example.com,*.cdn.example.com,192.0.2.0/24  ports=443,8000-8100
# a service that may reach one database host and nothing else
batch:pw-with spaces  upstream=db.example.com ports=5432
```

| Key | Entries | Meaning |
|---|---|---|
| `source=` | addresses and CIDR blocks | the client address ([as above](#who-the-client-is)) must be in one of them |
| `upstream=` | host names, `*.suffix`, addresses and CIDR blocks | the destination must be one of them: its name equals a host or is under a `*.suffix` (not the suffix itself: list it too), or its address is in a block |
| `ports=` | ports and ranges | the destination's port must be one of them |

The tokens are read from the end of the line while they start with `source=`, `upstream=` or
`ports=`, so a line without them is read as it always was, spaces in a password included. A
password that itself ends in a space and one of those keys cannot be used on a line with bindings.
Any run of whitespace separates the password from the first binding token and the tokens from one
another, and is not part of the password; a password may contain spaces (`bob:two words  source=...`
is the password `two words`), but not end in whitespace on a line with bindings. A user name must
not start or end with whitespace, a byte order mark at the start of the file is ignored, and an IPv6
address is written without brackets (`upstream=2001:db8::/32`). A line that cannot be read, a
duplicate user, an empty password and the user `other` (the metrics
series of the users without a credential of their own) are refused at startup, with the file and the
line number. In the library, `BasicCredentials.builder()` and `CredentialBinding.builder()` build the
same, and any `ProxyAuthenticator` can publish its credentials' bindings with `credentials()`.
Passwords are kept as SHA-256 digests, compared in constant time, with a dummy comparison for a user
that does not exist.

**When a request is authenticated.** An HTTP/1 connection is authenticated by its first request, and
its later requests were served as the credential of that one. Now a request is authenticated again
when it carries another `Proxy-Authorization` than the one that authenticated the connection (a
failure is a `407`, counted in `auth.failures`, and the connection is not authenticated any more;
a success makes the new credential's binding and counters apply), and **every** request is
authenticated when any credential of the authenticator is bound to anything, or when the peer is one
of the `--trusted-proxies` (a hop sends the requests of many clients down one connection): a request
with no `Proxy-Authorization` on such a connection is a `407`, not a request served as the one
before it. Without bindings and without trusted hops, a request without credentials on an
authenticated connection is still served as that connection's, as before. HTTP/2 and HTTP/3 streams
each authenticate on their own, as they did; the requests of an intercepted session are the
`CONNECT`'s, and its streams have the credential of their `CONNECT`. SOCKS and transparent
connections keep what their handshake decided.

**What is enforced.** The authenticator identifies the client; the proxy enforces the binding after
that, on every request (a connection that authenticated once is judged again for each request, and
each HTTP/2 or HTTP/3 stream for its own credential):

- **Source.** A client address outside the blocks is answered `403`, for HTTP forward requests,
  `CONNECT`, HTTP/2 and HTTP/3 streams, and SOCKS (the "connection not allowed" reply). It is `403`
  and not `407`: the client authenticated, and asking for credentials again would not help. It is
  counted in `destination.denied.credential_source` and `credential.<name>.rq_denied`, and logged as
  `kind=credential reason=credential_source`.
- **Upstream.** The destination is judged *after* the destination policy, on the same address at the
  same place, the connect: a binding can only narrow what the policy allows, never open what it
  denies (a credential that lists `127.0.0.0/8` still gets `loopback` from the policy, and an
  `--allow-internal` allowance does not open a destination the binding leaves out). A refused
  port, literal or name is answered `403`. A name that the binding judges by its address
  (an `upstream=` with blocks and no entry for the name) is looked up once when the request is made,
  and answered as a name that did not resolve (`502`, the same body) when its address is outside the
  blocks, so that the answer does not tell a client which names resolve where: the rule of the destination
  policy. Counted in `destination.denied.credential_upstream`, logged as `kind=credential
  reason=credential_upstream`. The destinations the operator configured for itself (a reverse
  proxy's upstream, an agent's target) are not any client's: a binding's upstream list does not apply
  to them.
- **Chained proxies.** Where a chained proxy resolves a name itself, its address is never seen
  here, so the binding judges what can be judged, as the policy does: the port, an IP literal and
  the name. A name that an `upstream=` list with blocks and no entry for it would judge by its
  address is looked up locally; when that lookup fails there, it is refused (its address cannot be
  judged).
- **Connections that are open already** (a pooled HTTP/1 connection, an HTTP/2 connection) are for
  one origin, found by its name and port: the name and port of each request are judged, but the
  address of a name that the binding judges by its address is the one it resolves to when the
  request is made, which a connection opened earlier may not be at.
- **Transparent QUIC flows** that an authenticator accepted without credentials (a loopback trust,
  say) have the credential's source block judged when the flow is decided on, and its upstream list
  where the flow's datagrams are sent.
- **Where it does not apply:** a reverse-tunnel relay's requests go down its agents' tunnels, to no
  address, so an upstream list says nothing about them (the source blocks apply as everywhere;
  relays and agents have settings of their own for their users and agents,
  `--tunnel-user-auth` and `--tunnel-tokens`), and transparent QUIC flows carry no credentials.

**Counters by credential.** `credential.<name>.rq_total`, `rq_denied`, `rx_bytes` and `tx_bytes`
(label `microproxy_credential`; [stats](reference/stats.md)) count the exchanges, refusals and bytes
of each credential the authenticator is configured with, and `credential.other.*` those of every other
user name it accepted. Only configured credentials get a series of their own, at most
`--stats-max-clusters` of them (100 by default; the rest count in `other`), so a flood of made-up
names cannot make series: the number of series is the number you configured. The series exist (at
0) from startup. An alert on a sudden jump in `rate(credential_rq_total)` or `tx_bytes` of one
credential, or on any `credential.other` traffic, needs nothing else.

## Trust settings

- **Upstream certificates** are validated against the JDK's trust store by default, by the MITM
  manager's server context when one is configured. `--mitm-trust-all` (`SslContexts.trustAll()`)
  turns validation off: use it only for testing. For private CAs, add anchors with
  `SslContexts.systemDefaultPlus(caCert)` instead ([MITM](guides/mitm.md#turning-interception-on)).
- **The interception CA** signs certificates every client that trusts it will accept. `--mitm`
  keeps its key in `microproxy-ca.p12`, protected by `--mitm-ca-password` (default `microproxy`):
  set your own password, keep the file private, and trust its certificate only on clients you
  control.
- **TLS versions:** only TLS 1.3 and 1.2 are allowed by default on every TLS connection
  ([TLS protocol versions](guides/mitm.md#tls-protocol-versions)).
- **Browser fingerprints:** captured ClientHello suites stay on the wire, but the fingerprint
  client's acceptance policy checks the selected cipher, group, signature and certificate keys.
  CBC record protection is disabled. Cipher restrictions and `SSLParameters` algorithm constraints
  apply to full and resumed handshakes; JDK TLS disabled-algorithm restrictions are checked too.
  Named-group and signature-scheme lists on `SSLParameters`, endpoint-identification modes other
  than HTTPS, and unsupported disabled-algorithm syntax are rejected explicitly. With a custom
  algorithm constraint on JDK 21, the hybrid ML-KEM group is refused when its complete key cannot
  be inspected. Delegated-credential and client-certificate sessions require full authentication
  on subsequent TCP connections. See the
  [timing review and local assessment](security-timing-audit.md) for the comparison inventory,
  advisory references and limits of timing measurements.
- **Traffic keys:** the fingerprint TLS client's AES-GCM keys are capped at 2^23 records per
  direction. TLS 1.3 writes rotate traffic keys before reaching the cap, including within large
  application writes. Reads require the peer to update its keys before the cap; TLS 1.2
  connections must reconnect before it. Exhausted counters fail closed.
- **Server names:** a server that rejects the name the proxy sends (SNI) is retried without it
  only with `--tls-retry-without-sni` (on by default in LittleProxy compatibility mode); a filter
  may send another name or check the certificate against another host
  (`proxyToServerTlsIdentity`). Neither skips a check: the certificate is still validated and
  matched against the intended (or the filter's) host, since SNI authenticates nothing
  ([Server TLS failures](guides/mitm.md#server-tls-failures)).
- **DNS:** `--dnssec` validates answers from the root down and never falls back to unvalidated DNS
  ([DNSSEC](guides/dnssec.md)). Validation has a work budget shared by the whole resolution,
  including address-family fallback, aliases and the trust chain. Exhausting the budget or
  exceeding the NSEC3 iteration ceiling fails validation. Answer, zone-key and delegation caches
  each have a size limit and discard expired entries.
- **0-RTT:** early data from HTTP/3 clients can be replayed, so it is off by default
  (`--http3-0rtt`); when on, methods that are not safe to repeat get `425 Too Early`
  ([Session resumption and 0-RTT](guides/http3.md#session-resumption-and-0-rtt)).

## Sensitive data

- **Request logging** redacts `Authorization`, `Cookie`, `Set-Cookie` and `Proxy-Authorization`
  by default, but `BODY` logs payloads unredacted ([Request/response
  logging](observability/request-logging.md)). WARC files and HAR files record traffic complete and
  unredacted ([WARC recording](guides/warc.md), [HAR files](guides/addons.md#har-files)).
- **Tracing headers** can be removed from requests sent upstream (`--strip-tracing-headers`)
  ([Removing tracing headers](guides/forward-proxy.md#removing-tracing-headers)), and
  `--otel-ignore-incoming` makes the proxy a trust boundary for trace context
  ([OpenTelemetry](observability/opentelemetry.md#propagation)).
- **Secrets on the command line** are visible to other local users (`ps`): use
  `--admin-token-file` and `--script-var-file` rather than their inline forms.
