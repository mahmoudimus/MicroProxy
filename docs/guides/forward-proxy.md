# Forward proxy

This is the default mode: clients name MicroProxy as their HTTP proxy, and it fetches what they ask for. This page
starts one and covers what you may add: TLS to the proxy, load balancers in front, limits and shared connections.

## Start one

<a id="running-a-forward-proxy"></a>
<a id="connect-tunnels"></a>

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --port 8080
```

**Java**

```java
HttpProxyServer proxy = MicroProxy.bootstrap()
        .withPort(8080)
        .start();
```

</div>

```bash
curl -x http://127.0.0.1:8080 http://example.com/
curl -x http://127.0.0.1:8080 https://example.com/
```

HTTPS goes through a `CONNECT` tunnel that the proxy does not look into. To see inside, [open HTTPS](mitm.md). For other
protocols, [TCP hooks](tcp-hooks.md) see the bytes.

| To | Command line | Java |
|---|---|---|
| let other machines use it | `--server`, with a password | `withAllowLocalOnly(false)` |
| ask for a password | [`--proxy-auth-file <file>`](authentication.md) | `withProxyAuthenticator(...)` |
| let clients reach an internal address | `--allow-internal <cidr\|host>` | `withDestinationPolicy(...)` |
| close idle connections sooner or later | `--idle-timeout <seconds>`, 70 by default | `withIdleConnectionTimeout(...)` |

**With `--server`, ask for a password too**, or the proxy does not start: anyone who can reach the port could use it. If a
firewall decides who can, say so with `--allow-open-proxy` ([Security](../security.md#exposure-who-can-use-the-proxy)).
From Java nothing is refused: `withAllowLocalOnly(false)` alone is an open proxy, and logs
[a warning](../security.md#settings-that-weaken-a-protection).

**Internal addresses are denied** with `403`: loopback, private networks, cloud instance metadata, and the proxy's own
ports. Allow single ones with `--allow-internal`. `--allow-all-destinations` (`DestinationPolicy.permitAll()`) turns the
check off ([why it is there](../security.md#which-servers-clients-can-reach-ssrf)).

<a id="http10-and-11-proxying"></a>

<details markdown>
<summary>What it does with HTTP/1 requests</summary>

- It keeps connections open on both sides, and handles pipelining, chunked bodies, trailers and `1xx` answers.
- It answers `Expect: 100-continue` with `100` for servers that ignore it.
- It chunks responses that end with the connection, and removes chunking for HTTP/1.0 clients.
- It tries again when a kept connection turns out to be closed.
- It adds `Via`, with a name of its own unless you set `--proxy-alias` (`proxy_alias`, `withProxyAlias`). A request
  whose `Via` already has that name gets `508`.
- It removes hop-by-hop headers and those that `Connection` names, except [protected
  ones](../security.md#connection-tokens-and-protected-headers). [Transparent mode](transparent-mode.md) keeps them.
- It refuses requests without a server in the URL (`GET /path`), unless `--allow-requests-to-origin-server`
  (`allow_requests_to_origin_server`) is set.
- It parses strictly ([Security](../security.md#request-parsing)). Its own answers are short plain text
  ([Failure responses](filters.md#failure-responses)).
- When one side of a tunnel stops sending, the other may go on.

</details>

<a id="tls-listener"></a>

## Encrypt the way to the proxy

Give the proxy a certificate, and clients connect to it over TLS (an "HTTPS proxy"). They can then use HTTP/2 too:

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --port 8443 \
    --listener-cert fullchain.pem --listener-key privkey.pem
```

**Properties file**

```properties
port=8443
listener_cert=fullchain.pem
listener_key=privkey.pem
```

**Java**

```java
MicroProxy.bootstrap()
        .withPort(8443)
        .withSslContextSource(CertificateFiles.builder()
                .pem(Path.of("fullchain.pem"), Path.of("privkey.pem"))
                .build())
        .start();
```

</div>

- The files are PEM, as ACME clients write them: the certificate with its issuers, and the key without a password.
- For a PKCS#12 or JKS key store, use `--listener-keystore proxy.p12` and `--listener-keystore-password-file`. Its first
  key is used.
- `--no-http2` turns HTTP/2 off. `--http3` adds [HTTP/3](http3.md#an-http3-forward-proxy-listener), with the same
  certificates.

### Several certificates

Repeat the pair of flags, or list the files with commas in a properties file. The client's server name (SNI) chooses:

```bash
java -jar microproxy.jar --port 443 --server --mode reverse:https://backend.example \
    --listener-cert example.pem --listener-key example.key \
    --listener-cert shop.pem --listener-key shop.key
```

1. a certificate with exactly that name in its subject alternative names
2. a certificate with a wildcard for its first label: `*.example.com` serves `a.example.com`, not `a.b.example.com`
3. the first certificate, also for a client that sends no name

With `--listener-require-sni-match`, the proxy refuses the handshake instead of step 3.

The name chooses the certificate only. The proxy does not compare it with the request's `Host`, so certificates do not
keep sites apart: a client that connects as `example.com` may ask for `shop.example`.

You may give an RSA and an EC certificate for one name. Each client gets the first one it can use, over HTTP/3 too.

### Renewed certificates

The proxy reads the files again when they change. You do not restart it, and open connections go on.

- It looks at most once a second, when a client connects. A new modification time, size or file counts as a change.
  Links are followed, so certbot's `live` directory and mounted Kubernetes secrets work.
- `POST /reload_certs` on the [admin listener](../observability/admin.md) reads the files at once.
- If a file cannot be used, all the old certificates stay in use, and the proxy tries again. It logs a warning and counts
  `listener.<address>.ssl.certificate_reload_failure`, once for each reason. This holds for a key that does not fit its
  certificate, and for a chain whose certificates did not issue one another.
- The file of `--listener-client-ca` goes by itself: a new one counts although a certificate is broken. But while **it**
  cannot be used, the old CA goes on letting clients in. So watch the counter when you withdraw a CA.
- `GET /certs` shows the certificates in use, when they were read, and why the last reload failed.
- Watch `server.days_until_first_cert_expiring`.
- The log names the certificates that came and went, and warns when the CAs for clients changed.

A client cannot resume a session from before the change, over TCP or HTTP/3. This matters when you replace a certificate
because its key was lost. Connections that are open at that moment stay open: to end them, restart the proxy.

`KeyStoreSslContextSource`, for Java, reads its file once.

**Who may write these files decides whom the listener trusts**, and needs no restart for it. So the proxy refuses:

- a file that every user of the machine may write, or replace because its folder is open to them
- anything that is not a regular file, and files over 1 MiB

For a private key it logs a warning when others can read it, by the [rules for the interception CA](mitm.md#turn-it-on).
For the file of `--listener-client-ca`, it warns when others than root and the proxy's own user can write it. The folders
above are not checked.

<a id="client-certificates"></a>

### Client certificates

`--listener-client-ca` lets in only clients with a certificate from your own CA, over TCP and HTTP/3:

```bash
java -jar microproxy.jar --port 8443 --http3 \
    --listener-cert fullchain.pem --listener-key privkey.pem \
    --listener-client-ca clients-ca.pem
```

This counts as a [login](../security.md#exposure-who-can-use-the-proxy): with `--server`, the proxy needs no other. Use a CA
of your own. A public one gives anybody a certificate, so it does not count, and is refused when it comes with a reload.

The property is `listener_client_ca`. In Java, it is `CertificateFiles.Builder.clientCa`. The file is read again when it
changes, as the certificates are.

| To see who the client is | Use |
|---|---|
| in a filter | `flow.getClientCertificate()` |
| in a script | [`ctx.client_cert`](../reference/starlark-api.md#ctx) |
| in the access log | `%DOWNSTREAM_PEER_SUBJECT%`, `%DOWNSTREAM_PEER_DNS_SAN%`, `%DOWNSTREAM_PEER_URI_SAN%` |

- **A client of a withdrawn CA stays connected.** The new CA counts from the next handshake on. To end open connections,
  restart the proxy.
- The proxy does not tell the server what the certificate says. A filter or a script may, in a header.
- In reverse mode, the proxy removes the headers that name a client's certificate from what clients send, before the
  filters run: `X-Forwarded-Client-Cert`, `Client-Cert`, `Client-Cert-Chain`, `X-Client-Cert...`, `X-ARR-ClientCert`,
  `SSL-Client-...` and `X-SSL-...`. It does so without `--listener-client-ca` too. A hop in front that writes them
  must be one of [`--trusted-proxies`](../security.md#who-the-client-is).
- Whoever has a certificate made may choose its names. Compare the DNS names and URIs that your CA checks, not parts of
  the subject: a common name may contain `CN=admin`.
- Revocation lists and OCSP are not checked.
- In Java, `withAuthenticateSslClients(true)` requires a certificate with any `SslContextSource`. It is checked as the
  `SSLContext` checks its peers. `KeyStoreSslContextSource` uses the JDK's trust store, so a certificate from any
  public CA passes.

<a id="proxy-protocol"></a>

## Behind a load balancer

A load balancer hides who the client is. Two ways to learn it:

| The load balancer | Use |
|---|---|
| speaks TCP and sends a PROXY protocol header (v1 or v2) | `--accept-proxy-protocol` |
| speaks HTTP and sets `X-Forwarded-For` or `Forwarded` | `--trusted-proxies` ([Who the client is](../security.md#who-the-client-is)) |

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --server --proxy-auth-file users.txt \
    --listener-cert fullchain.pem --listener-key privkey.pem --accept-proxy-protocol \
    --proxy-protocol-trusted-sources 10.0.0.0/8,192.0.2.10
```

**Java**

```java
MicroProxy.bootstrap()
        .withAllowLocalOnly(false)
        .withProxyAuthenticator(authenticator)     // see Authentication
        .withSslContextSource(certificates)        // see above
        .withAcceptProxyProtocol(true)
        .withProxyProtocolTrustedSources("10.0.0.0/8", "192.0.2.10")
        .start();
```

</div>

The balancer passes TLS through, and the PROXY header comes before it. Without `--listener-cert` and `--listener-key` passwords
cross the network in clear text, and the proxy logs [a warning](../security.md#settings-that-weaken-a-protection).

Every connection must then start with the header. The address in it is the client from then on, in filters, logs and
limits.

**Name your load balancers** with `--proxy-protocol-trusted-sources`. The proxy does not start without it, as anyone could
then claim any address. Connections from others are closed.

If a firewall lets nobody but the load balancers in, and their addresses change, use `--proxy-protocol-trusted-sources any`.
It logs [a warning](../security.md#settings-that-weaken-a-protection).

### Load balancers and direct clients on one port

**HTTP/3 and transparent QUIC have no PROXY header.** Whoever reaches the UDP port would go round the load balancer, so
the proxy does not start with both. `--quic-without-proxy-protocol` allows it, if a firewall guards the port for you. The
proxy does not advertise HTTP/3 then.

`--proxy-protocol-mode optional` reads the header only when there is one.

Clients without a header are then served as usual. One that is not a trusted source and sends a header is closed. This mode
needs `--proxy-protocol-trusted-sources` too.

### Pass the client's address on

`--send-proxy-protocol` sends a v1 header to servers. The [shared pool](#shared-server-connection-pool) is not used
then, as each server connection belongs to one client.

<details markdown>
<summary>Properties, addresses, bad headers and where it is not sent</summary>

| | Property | Java |
|---|---|---|
| require a header | `allow_proxy_protocol=true` | `withAcceptProxyProtocol(true)` |
| optional | `allow_proxy_protocol=optional` | `withAcceptProxyProtocol(ProxyProtocolMode.OPTIONAL)` |
| trusted sources | `proxy_protocol_trusted_sources` | `withProxyProtocolTrustedSources(...)` |
| send one | `send_proxy_protocol` | `withSendProxyProtocol(true)` |

**Addresses**

| Address | In Java | In logs |
|---|---|---|
| the client | `FlowContext.getClientAddress()`, `ClientDetails` | `%DOWNSTREAM_REMOTE_ADDRESS%`, `client.address` |
| the load balancer | `FlowContext.getDirectClientAddress()` | `%DOWNSTREAM_DIRECT_REMOTE_ADDRESS%` |
| what the client connected to | `FlowContext.getProxyProtocolDestinationAddress()` | |
| the proxy's own | `getLocalAddress()` ([Addresses of a flow](filters.md#addresses-of-a-flow)) | |

**Reading**

- The header comes before everything else: TLS, SOCKS and HTTP/2.
- A v1 `UNKNOWN` header, a v2 `LOCAL` one and one without addresses leave the address that connected.
- Once the first byte has come, the whole header must arrive within 5 seconds, or the idle timeout if that is shorter.
- Addresses are read strictly and never looked up. These close the connection: `127.1`, `2130706433`, `0177.0.0.1`, a
  host name, a port like `01`, and a `TCP4` or `TCP6` header with the other kind of address.
- In optional mode, `PROXY ` or the 12-byte v2 signature starts a header. Anything else is served untouched.
- `--trusted-proxies` also works behind PROXY protocol: the header then names the HTTP load balancer.
- The `proxy_proto.*` [stats](../reference/stats.md) count headers read, missing, malformed and from untrusted sources.

**Sending**

- The header names whoever connected to the proxy, or the PROXY header's source, and not the client that a [trusted
  hop](../security.md#who-the-client-is) names in `X-Forwarded-For`. That hop sends the requests of many clients on one
  connection, and they share the connection to the server, which can carry one name only. Behind such a hop, have the
  server read `X-Forwarded-For` instead.
- The header goes first on a direct connection, or through the tunnel of an HTTP chained proxy.
- It is not sent through SOCKS chained proxies, or with plain requests to an HTTP chained proxy.

</details>

<a id="throttling"></a>

## Limit bandwidth

`--throttle <read> <write>` limits all traffic with servers together, in bytes per second. `0` is no limit. Here, 10
MB/s in and 1 MB/s out:

```bash
java -jar microproxy.jar --throttle 10000000 1000000
```

In Java it is `withThrottling(read, write)`, and `HttpProxyServer.setThrottle(read, write)` changes it while the proxy
runs. The properties are `throttle_read_bytes_per_second` and `throttle_write_bytes_per_second`.

Over HTTP/2, the small frames that end a stream or keep a connection going are sent at once. They count towards the
limit for up to half of it, and for a second's worth on top at the start, so that uploads have the other half. What is
above that goes out on top of the limit:

- for a download, at most 130 bytes per MiB with the default windows;
- for each request, up to 22 bytes that end or cancel it.

Answers that a server can ask for without end (to `PING` and `SETTINGS`, and `RST_STREAM` for a stream that is no more)
are sent at once up to as much again. Beyond that they wait as requests do, and a server that asks for more while 1,000
of its answers wait is disconnected.

The end or the `RST_STREAM` of a stream still waits while another stream's `DATA` frame, or such an answer, is held back
on the same connection. A `DATA` frame is at most 16,384 bytes, about 8 seconds at 2,000 bytes a second, and longer while
other connections upload too. An end may wait for several of them while that stream goes on sending. The client and its
record do not wait for a `RST_STREAM`. They do for the end of a tunnel, which the server is to hear of first.

<a id="tls-origination-https-uris-without-connect"></a>

## Clients that send https:// URLs without CONNECT

Some clients ask for `https://` pages in plain HTTP and leave TLS to the proxy. It fetches them over TLS itself, and
checks the server's certificate:

```bash
printf 'GET https://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n' \
    | nc 127.0.0.1 8080
```

**The proxy sees such requests in the clear**, on any site. `--ignore-hosts`, `--allow-hosts` and
`proxyToServerAllowMitm` do not keep it out, as they do for a `CONNECT`.

**They cross the network to the proxy in plain text**, cookies and passwords included, unless clients
[use TLS to the proxy](#tls-listener).

To refuse them with `400`, use `--no-originate-tls` (`originate_tls=false`, `withTlsOrigination(false)`). Clients then
reach TLS servers only through tunnels.

<details markdown>
<summary>Trust, connections, chained proxies and logs</summary>

- **Which requests:** `GET https://...` in HTTP/1, `:scheme https` on [h2c](http2.md#h2c-with-prior-knowledge) or on the
  proxy's TLS listener, and `wss://` WebSockets.
- **Trust:** the [MITM manager's](mitm.md#trust-a-server-with-a-private-ca), or the JVM's without one. A failure is
  `ProxyFailure.TlsFailed`, a `502` ([more](mitm.md#server-tls-failures)). A filter can
  [check for another name](mitm.md#server-name-and-verification-host).
- **Connections** are used like those of an opened session, HTTP/2 and [coalescing](http2.md#connection-coalescing)
  included. With the [shared pool](#shared-server-connection-pool) and `pool_shared_mitm_connections`, clients share
  them. With `--http3-upstream`, known HTTP/3 servers get HTTP/3 on direct routes.
- **Chained proxies** are asked for a tunnel (`CONNECT host:443`), so they do not see the request.
  `UpstreamProxyManager` takes its `--upstream-https-proxy`.
- **Filters** see the `https://` URL. In scripts, `req.scheme` is `"https"`. The server gets the path and a `Host`.
- **Logs** have the server's TLS session (`%UPSTREAM_TLS_VERSION%`, `%UPSTREAM_PEER_SUBJECT%`) and errors
  (`%UPSTREAM_TRANSPORT_FAILURE_REASON%`, `UF`, `proxy_failure:tls_failed`). Handshakes count in
  `cluster.direct.ssl.handshake`, failed ones in `ssl.connection_error`. OpenTelemetry spans say `https` in `url.scheme`
  and `url.full`.
- **Turned off,** the refusal is `ProxyFailure.BadRequest`, with the flag `DPE`: `https:// URIs need CONNECT (TLS
  origination is off)`.
- An `https://` URL that a filter or script sets is always fetched over TLS (`MapRemote`, `req.uri = ...`). So are
  requests in opened sessions and to a reverse proxy's `https://` server.

</details>

<a id="removing-tracing-headers"></a>

## Header names with underscores

A forward proxy passes headers such as `access_token` on, though a [reverse proxy](reverse-proxy.md) drops them. Some servers
read `X_User` as `X-User`, so such a name can pass a rule on the other. But here:

- The servers are other people's, and some APIs want these names. The client would get a `401` that nobody can explain.
- A request signed over its headers breaks without one.
- A proxy is to forward the headers it does not know (RFC 9110, section 5.1).

If your filters set or check headers for servers of your own, use `--headers-with-underscores drop`
([Security](../security.md#header-names-with-underscores)).

## Remove tracing headers

Tracing headers can carry user ids to every server your clients talk to. To remove them:

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --strip-tracing-headers --strip-request-headers X-Request-Id
```

**Java**

```java
MicroProxy.bootstrap()
        .withoutTracingHeadersUpstream()
        .plusStrippedRequestHeaders("X-Request-Id")      // and any others
        .start();
```

</div>

They are removed after every filter, so one that a filter added goes too. A tunnel that is not
[opened](mitm.md) cannot be changed.

<details markdown>
<summary>Which headers, and who still sees them</summary>

- **The list** (`HttpHeaderNames.TRACING_HEADERS`): `traceparent`, `tracestate`, `baggage`, `b3`, `X-B3-TraceId`,
  `X-B3-SpanId`, `X-B3-ParentSpanId`, `X-B3-Sampled`, `X-B3-Flags`, `uber-trace-id`, `X-Amzn-Trace-Id`,
  `X-Cloud-Trace-Context`, `grpc-trace-bin` and `sentry-trace`.
- **Not on it:** `X-Request-Id`, as servers often want it.
- **Where:** plain requests, those in opened sessions, WebSocket upgrades, and the `CONNECT` sent to HTTP chained
  proxies.
- **Filters**, `HttpLogger`'s "forwarded as" view and `ActivityTracker.requestReceivedFromClient` still see them.
  `requestSentToServer` does not.
- `withStrippedRequestHeaders(names...)` replaces the list. Names match in any case, in trailers too.
- The properties are `strip_tracing_headers=true` and `strip_request_headers=a,b`.

</details>

<a id="shared-server-connection-pool"></a>

## Share server connections between clients

By default each client connection has its own connections to servers. With a shared pool, all clients use the same ones.

**Not with servers that log in the connection** and not each request, as NTLM and Negotiate do: a client would act as whoever
logged in on it before. The proxy logs [a warning](../security.md#settings-that-weaken-a-protection).

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --shared-pool
```

**Java**

```java
MicroProxy.bootstrap()
        .withSharedServerConnectionPool(true)
        .withMaxConnectionsPerHost(50)
        .withPoolIdleTimeout(Duration.ofSeconds(30))
        .start();
```

</div>

| Java | Property | What it sets | Default |
|---|---|---|---|
| `withMaxConnections(n)` | `max_total_connections` | connections in all | 200 |
| `withMaxConnectionsPerHost(n)` | `max_connections_per_host` | connections to one server | 10 |
| `withPoolIdleTimeout(d)` | `pool_idle_timeout`, in seconds | when to close an idle one | never |
| `withPoolSharedMitmConnections(true)` | `pool_shared_mitm_connections` | whether [opened HTTPS sessions](mitm.md) share too | off |
| `withPoolPerRequestInMitm(true)` | `pool_per_request_in_mitm` | whether they share for each request, not each session | off |

When the pool is full, a request waits up to the connect timeout, then gets `503`.

When an HTTP/2 or HTTP/3 client leaves, or resets a stream, its requests end, whatever they wait for. Only a connection that
others may share is made to its end: the request that makes it, and its record, last until then, or until the connect and TLS
handshake timeouts. For HTTP/3 that is [the handshake timeout](http3.md), 1 second by default. A chained proxy that does not
answer a `CONNECT` or a SOCKS handshake adds the time it has for that: the connect timeout, but at least 70 seconds, and not
more than the idle timeout, if there is one.

<details markdown>
<summary>What is kept apart, and metrics</summary>

- A connection serves one request at a time. It goes back when the response is complete.
- Connections are kept apart by server and route: direct, through a chained proxy, and opened HTTPS.
- Opened sessions share only between clients with the same [MITM manager](mitm.md#interception-per-client-connection).
- A pooled connection that the server closed is handled [like any other](#when-a-server-closes-a-kept-connection).
- `HttpProxyServer.getServerConnectionPoolMetrics()` has the counts. The property for the pool itself is
  `use_shared_server_connection_pool`.
- LittleProxy answered `502` at once when the pool was full.

</details>

<a id="upstream-connection-limits"></a>

## When a server closes a kept connection

A server may close an idle HTTP/1.1 connection just as the proxy sends the next request on it. The proxy cannot tell whether
the server acted on that request, so it sends it again only if that is safe:

| The request | What happens |
|---|---|
| `GET`, `HEAD`, `OPTIONS`, `TRACE`, `PUT` or `DELETE`, without a body or with one a filter buffered | sent again on another connection, up to three times |
| any other, such as a `POST`, if the proxy sees that the connection is closed before it sends | sent on another connection |
| any other, if the server closes later | `502` |

To send a `POST` again too, use a [retry policy](upstream-resilience.md#retry-policy) with `reset` and
`retry_non_idempotent`. The server may then get it twice.

<details markdown>
<summary>When it looks, and other cases</summary>

- Before a request that could not be sent again, the proxy looks at a connection that was idle for 100 ms or more. On an open
  connection this takes about a millisecond.
- So a `POST` gets `502` if it comes within 100 ms of the last response on a connection that the server has closed, or if the
  server closes after the look.
- After three connections that turned out closed, the request gets a new one.
- Over HTTP/1.1, nothing is sent again once an interim response other than `100` has gone to the client.
- HTTP/2 and HTTP/3 servers say which requests they did not process. Those go again, whatever the method.

</details>

## Renew server connections

Long-lived connections can stick to an old server behind a load balancer. These limits, off by default, replace a
connection after some requests or some time:

```java
MicroProxy.bootstrap()
        .withUpstreamMaxRequestsPerConnection(1000)
        .withUpstreamMaxConnectionDuration(Duration.ofMinutes(10))
        .start();
```

| Java | Flag | What it does |
|---|---|---|
| `withUpstreamMaxRequestsPerConnection(n)` | `--upstream-max-requests-per-connection` | takes no new request after `n` |
| `withUpstreamMaxConnectionDuration(d)` | `--upstream-max-connection-duration`, in milliseconds | takes no new request after this time |
| `withUpstreamDrainTimeout(d)` | `--upstream-drain-timeout`, in milliseconds | how long HTTP/2 and HTTP/3 requests may go on after that time; 5 seconds by default, `0` for no limit |

A connection past a limit finishes its requests and closes. They apply to servers and chained proxies, with or without
the shared pool.

<details markdown>
<summary>By protocol, and stats</summary>

- **HTTP/1.1:** a connection closes when its last response is complete, or at its age if it is idle.
- **HTTP/2 and HTTP/3:** each stream counts as a request. The connection is not used or
  [coalesced](http2.md#connection-coalescing) any more, and closes when its streams are done.
- **The drain timeout** applies only after the time limit. Streams still open then fail.
- **Tunnels and WebSockets** are never cut. Over HTTP/2 to a chained proxy, each tunnel counts as one stream.
- **Properties:** `upstream_max_requests_per_connection`, `upstream_max_connection_duration` and
  `upstream_drain_timeout`.
- **Stats:** each connection counts once, in `cluster.<cluster>.upstream_cx_max_requests` or
  `cluster.<cluster>.upstream_cx_max_duration_reached`. `/config_dump` shows the limits under
  `upstream_connection_limits`.
- They work as Envoy's `max_requests_per_connection` and `max_connection_duration`.

</details>

<a id="request-targets"></a>

## Which URLs a request may have

In every mode, a request must ask for one of these. Anything else gets `400`, before your filters and rules see it:

| Form | Example |
|---|---|
| a path | `GET /admin?x=1` |
| an `http://`, `https://`, `ws://` or `wss://` URL with a host | `GET http://example.com/`, `GET http://[::1]/` |
| the server itself | `OPTIONS *` |
| a host and port, for a tunnel | `CONNECT example.com:443` |

The host must be written as the name to connect to: `%78.test`, `x%2etest` and `[x.test]` are refused, in `Host` too, and so
is any host with characters that are not ASCII. A rule would compare another name than the proxy looks up. Browsers and
other clients send `münchen.example` as `xn--mnchen-3ya.example`.

A port is digits, from 1 to 65535: `example.com:+80`, `example.com:0x50` and `example.com:99999` are refused, in `Host`
too. `http://example.com:/` has the default port. (The `Host` next to a full URL is ignored, its port too.)

So `GET ftp://host/admin`, `GET admin`, `GET http:/host/admin` and anything with a `#` are refused. A rule on paths
could miss them while the server still serves `/admin`.

**URLs that your filters set are not checked.** If a filter edits them as text, make sure it leaves a path or an
`http://` or `https://` URL.

<details markdown>
<summary>WebSocket URLs, filters in reverse mode and error details</summary>

- The response code details are `invalid_request_target`. The rule covers HTTP/1, HTTP/2 and HTTP/3 (`:path`), in every
  mode.
- `http://:80/`, `http://[]/` and `http://::1/` have no valid host.
- A `Host` next to a full URL is not looked at: the URL's host takes its place.
- Only an IPv6 address goes in brackets. Only a link-local one may have a zone: `[fe80::1%25eth0]`, or `[fe80::1%eth0]`.
- A `CONNECT` needs a port from 1 to 65535: not `example.com`, `example.com:` or `example.com:+443`. An IPv6 address
  needs brackets, as in `[::1]:443`.
- A `ws://` or `wss://` URL counts as `http://` or `https://` in filters, rules, the cache and logs.
- After the filters, a reverse proxy's or relay's routes still refuse a target that is no path or has a `#`, with `400`.
- A URL a filter left without a host (`http:///admin`) gets `502`.

**In reverse mode**

- A filter that only edits the path of the URL it sees leaves the request with your server:
  `MapRemote.of("|/v1/|/v2/")`, or a script that builds the URL from `req.scheme`, `req.host` and `req.port`.
- It stays when the scheme and host are the client's own, or when the URL names no host. The scheme is `https` when the
  client uses TLS over TCP.
- Any other server or scheme that the filter names is where the request goes.
- A rule that sends requests to exactly the server in the client's `Host` cannot be told from a path edit, so they stay.
- Two different `Host` headers, or one that is no host and port (`evil.test/x`), get `400` before the filters.

</details>
