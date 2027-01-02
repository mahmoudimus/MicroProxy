# Migrating from LittleProxy

MicroProxy keeps LittleProxy's API under a new package name, and replaces Netty with virtual threads. A recipe does the
mechanical part of the move, and your coding agent can do most of the rest.

<a id="at-a-glance"></a>

You need Java 21. Filters, trackers, chained proxies, authenticators and the properties file keep their shape. What changes
is Netty's types, TLS contexts, and [a few safer defaults](#behaviour-differences).

## Ask your AI to do it

Open your project in a coding agent and paste this:

<div class="mp-copy" data-label="Copy the prompt" markdown>

```text
Move this project from LittleProxy to MicroProxy.
Read https://mahmoudimus.github.io/MicroProxy/assets/migrate/littleproxy-agent.txt
and follow it step by step, with every check it names.
Ask me about each decision it leaves to me, and never turn a protection off without my yes.
```

</div>

It runs the recipe below, fixes what no longer compiles, and translates command lines and properties files. Then it asks you
about the differences that affect you, runs your tests, and reports. You can
[read the instructions](https://mahmoudimus.github.io/MicroProxy/assets/migrate/littleproxy-agent.txt) first.

## Do it yourself

Start from a clean Git state. The project must still compile with LittleProxy.

<div class="mp-tabs" markdown>

**Maven**

```bash
mvn org.openrewrite.maven:rewrite-maven-plugin:6.46.1:run \
    -Drewrite.configLocation=https://mahmoudimus.github.io/MicroProxy/assets/migrate/littleproxy.yml \
    -Drewrite.activeRecipes=org.microproxy.migrate.LittleProxyToMicroProxy
```

**Gradle**

```bash
RECIPE=$(mktemp -d)
URL=https://mahmoudimus.github.io/MicroProxy/assets/migrate
curl -fsS -o "$RECIPE/littleproxy.yml" $URL/littleproxy.yml
curl -fsS -o "$RECIPE/littleproxy.init.gradle" $URL/littleproxy.init.gradle
./gradlew --init-script "$RECIPE/littleproxy.init.gradle" rewriteRun
```

</div>

Your build file changes in one place only, the dependency. The recipe also renames packages, types and methods, and turns
Netty's HTTP types into those of `org.microproxy.http`. Your own Netty servers and clients stay on Netty.

It leaves alone what has no exact counterpart. That no longer compiles, or carries a comment that starts with
`MicroProxy migration:`. What is left:

| Left for you | Do |
|---|---|
| Java level below 21 | raise it |
| `ByteBuf`, `Unpooled` | use `byte[]` or `String`. Read and write buffered bodies with [`HttpBodies`](guides/rewriting-bodies.md) |
| `ctx.channel()...` in a filter | use [`FlowContext`](guides/filters.md#addresses-of-a-flow), for example `getDirectClientAddress()` |
| methods that return an `SSLEngine` | return the `SSLContext` you made it from |
| `SelfSignedMitmManager`, `SelfSignedSslEngineSource` | choose a [replacement](#classes-and-methods) |
| methods that are never called now | do what the comment says, and add `@Override` |
| your own use of Netty, Guava or `slf4j-api` | add the dependency, LittleProxy no longer brings it |
| scripts, properties files, logger names | see the [tables](#find-the-new-name) |

<details markdown>
<summary>What the recipe is made of, and what it cannot do</summary>

- It uses only OpenRewrite's own Apache-licensed modules. [Read it](https://mahmoudimus.github.io/MicroProxy/assets/migrate/littleproxy.yml)
  before you run it.
- It was tried on Java sources, with Maven and with a Groovy `build.gradle`. Kotlin sources, `build.gradle.kts` and version
  catalogs are untested.
- It takes the newest MicroProxy release. In a Maven build, a `littleproxy.version` property becomes `microproxy.version`.
- It cannot rewrite `ByteBuf` code or move an `SSLEngine`'s settings. It does not touch scripts or properties files.

</details>

<a id="behaviour-differences"></a>

## What behaves differently

To keep LittleProxy's order of events for HTTP/1 clients, start with **`--littleproxy-compat`**
(`withLittleProxyCompatibility()`, `littleproxy_compatibility=true`). It changes [these details](#what-littleproxy-compat-restores).
It does not touch the table below, except where that says so.

| What changes | For you | To get the old behavior |
|---|---|---|
| Internal addresses are refused | Requests to loopback, private networks and cloud metadata get `403`, or `502` if a name leads there. A chained proxy there is refused too | [Allow the ranges](security.md#which-servers-clients-can-reach-ssrf) you need: `--allow-internal 10.20.0.7/32`, `withDestinationPolicy(...)`. `DestinationPolicy.permitAll()` allows all |
| `CONNECT` goes to port 443 only, and not to IP addresses | HTTPS on another port, or by address, gets `403` | `--connect-port 8443` for a port you need. `--connect-any-port` and `--connect-ip-literals` open more |
| `--server` opens the proxy to the network | In LittleProxy it only kept the process running | Leave it out. Both proxies listen on loopback by default |
| Servers' certificates are checked when you open HTTPS | `SelfSignedMitmManager(path)` and `--mitm` accepted any certificate | Trust your own CA with `SslContexts.systemDefaultPlus(caCert)`, never without a certificate. `--mitm-trust-all` checks nothing: only for tests |
| The certificate of a chained proxy is checked for its name | A `ChainedProxy` with TLS whose certificate is for another name fails: the next one is tried, or the client gets a `502` | Give the address by the name in the certificate. Else return `false` from `verifiesHostName()`, [with care](guides/chained-proxies.md#a-proxy-whose-certificate-is-for-another-name) |
| Clients must trust a new CA | `--mitm` signs a certificate for each host with [its own CA](guides/mitm.md#turning-interception-on) | Install `microproxy-ca.pem` on the clients |
| Buffered bodies arrive as they were sent | A filter may see gzip where LittleProxy had unpacked it | Read them with `HttpBodies.text(message)` |
| HTTP/2 is on, if `http2-codec` is there (it is in the `-all` jar) | Filters see `HTTP/2.0`, and [one connection's requests run at the same time](guides/http2.md#concurrency) | `--no-http2 --no-http2-upstream`, `withHttp2(false)`, `withHttp2Upstream(false)` |
| The admin interface is new, and off | On an address that is not loopback it refuses to start without a token | Set `--admin-token`. `--admin-insecure` starts it open to anyone who can reach it, with a warning |
| A chained proxy manager is asked for every request | One that picks a new proxy each time closes the kept connection | [Return the same proxy](guides/chained-proxies.md) while it is fine |
| Slow or huge request heads are refused | `408` after 30 seconds, `431` over 100 headers | Raise `--request-head-timeout` or `--max-headers-count`; 0 removes a protection against slow or huge requests. `--littleproxy-compat` lifts only the count |
| Logs do not show the values in a URL's query | `/reset?token=██` in the access log, in every format | `--log-query-values`, or `showQueryValues(true)` on the logger, for logs that nobody else can read |
| Loops are detected | A request whose `Via` already names this proxy gets `508` | Give each proxy in a chain its own `--proxy-alias` |

> **What you allow is open to every client.** A range allowed for a chained proxy also lets clients reach any address in it,
> with `CONNECT` by IP address too. Allow the proxy's exact address (`/32`). For one fixed proxy, use `--upstream-proxy` or an
> [`UpstreamProxyManager`](guides/chained-proxies.md): it needs no allowance.

> **`SslContexts.systemDefaultPlus()` without a certificate fails for every site.** If your list can be empty, use
> `SslContexts.systemDefault()` then.

Some of it takes a protection away. The proxy logs [a warning for each](security.md#settings-that-weaken-a-protection), with
the setting that brings the protection back.

<a id="what-littleproxy-compat-restores"></a>

<details markdown>
<summary>What --littleproxy-compat restores, field by field</summary>

It is a [protocol policy](guides/protocol-policies.md), `ProtocolPolicy.littleProxy()`, for HTTP/1 clients. HTTP/2 and
HTTP/3 clients keep MicroProxy's. A field you set yourself wins over it.

| Field | With it, as LittleProxy 2.9.1 | Without it |
|---|---|---|
| `resolve_before_proxy_to_server_request` | `true`: the name is looked up before `proxyToServerRequest`. If that fails, the client gets `502` and the hook does not run | `false`: the hook can answer without a lookup |
| `filter_connect_answer` | `false`: filters do not see the `200` that opens a `CONNECT` | `true` |
| `serve_plain_http_after_connect` | `false`: plain HTTP after a `CONNECT` is passed on unread | `true`: filters see it |
| `proxy_protocol_destination` | `server_address`, and no header when client and server use different IP versions | `local_address`, the address the client connected to |
| `mitm_server_handshake` | `eager`: a server's TLS failure answers the `CONNECT` with `502` | `deferred`: the first request inside gets the `502` ([why](guides/mitm.md#server-tls-failures)) |
| `tls_retry_without_sni` | `true`: try again without a server name if the server rejects it | `false` |
| `max_headers_count` | no limit | 100 |
| `generated_responses` | `replaceable` | the same |
| `request_head_timeout` | 30 seconds | the same. LittleProxy ended a slow head at the idle timeout |

- With `eager`, a server that answers with bytes that are not TLS still gets the `CONNECT` a `200`, and a plain tunnel. If
  it closes the connection instead, the answer is `502`. LittleProxy 2.9.1 does both, too.
- With a browser profile, `eager` gives way to `deferred`, unless you set it yourself.
- With `filter_connect_answer` off, trackers, `proxyToClientResponseSent` and `exchangeEnded` still see the answer.
- A chained proxy's answer to the proxy's own `CONNECT` reaches no filter, either way. LittleProxy showed it to
  `serverToProxyResponse`.

To change one field:

```java
MicroProxy.bootstrap()
        .withLittleProxyCompatibility()
        .onHttp1(p -> p.filterConnectAnswer(true))
        .start();
```

Filters written for LittleProxy 1.x change the proxy's own responses in place. They want this:

```java
MicroProxy.bootstrap()
        .onHttp1(p -> p.preset(ProtocolPolicy.littleProxy())
                       .generatedResponses(GeneratedResponses.IN_PLACE))
        .start();
```

</details>

<details markdown>
<summary>Smaller differences, and what forks of LittleProxy added</summary>

- **`TRACE`** gets `405`, unless you pass `--allow-trace`.
- **`Proxy-Authorization`** is removed from every request before filters see it. LittleProxy removed it only from the one
  that logged in. The user name is in `FlowContext.getClientDetails()`.
- **A full shared connection pool** makes a request wait up to the connect timeout, then answers `503`. LittleProxy answered
  `502` at once.
- **Lengths.** The proxy sets `Content-Length` when a filter replaces a body.
- **Both lengths.** A request with `Transfer-Encoding` and `Content-Length` gets `400`, as in LittleProxy 2.9. Some forks
  accepted it: `--allow-chunked-length` ([Security](security.md#request-parsing)). A response with both does not go back to
  the pool.
- **`Connection` tokens** cannot remove [protected headers](security.md#connection-tokens-and-protected-headers), such as
  `X-Forwarded-For`. `Max-Forwards` is honored for `TRACE` and `OPTIONS`.
- **Headers that `Connection` names** are removed before filters run, not after. A filter that sets one of them keeps it.
- **`407`** challenges reach no filter, as in LittleProxy.
- **Direct requests** to the proxy, without a host in the first line, get `400` as before. A filter can answer them, or use
  `--allow-requests-to-origin-server`.
- **TLS handshakes** end after 10 seconds, as before. `withTlsHandshakeTimeout` changes it, and
  `proxyToServerTlsHandshakeTimeout()` for one request.
- **Retries.** The next chained proxy is tried at once, as before. Forks that waited without jitter want
  `RetryBackoff.exponential(initial, max).unbudgeted()`
  ([Retries and backoff](guides/chained-proxies.md#retries-and-backoff)).
- **Another server name.** Forks that connected by address and sent another name want
  [`proxyToServerTlsIdentity`](guides/mitm.md#server-name-and-verification-host).
- **Why TLS failed** is in `ProxyFailure.TlsFailed`, with `reason()`, `alert()` and the JDK's exception as `cause()`.
- **Message types are sealed.** Create or extend the `Default*` classes. You cannot implement `HttpRequest` yourself.

</details>

> **PROXY protocol, optional mode.** LittleProxy only knew a required header. `--proxy-protocol-mode optional` also takes
> connections without one. Both modes need `--proxy-protocol-trusted-sources`, the addresses of your load balancers
> ([PROXY protocol](guides/forward-proxy.md#proxy-protocol)).

## Find the new name

<a id="api-renames"></a>

<div class="mp-explorer-source" data-search="Search a flag, a key, a class or a method" markdown>

<a id="command-line"></a>

### Flags

| LittleProxy | MicroProxy |
|---|---|
| `./run.bash`, `org.littleshoot.proxy.Launcher` | `java -jar microproxy.jar`, `org.microproxy.Launcher`. Flags have dashes, and switches take no value |
| `--config`, `--port`, `--address`, `--name`, `--help` | the same |
| `--server` | leave it out. MicroProxy always keeps running, and its `--server` listens on every interface |
| `--allow_local_only false` | `--server`, with a login or `--allow-open-proxy`, else it does not start. Loopback only is the default in both |
| `--mitm` | `--mitm`, with a CA in `microproxy-ca.p12` ([MITM](guides/mitm.md)) |
| `--proxy_alias` | `--proxy-alias` |
| `--dnssec true` | `--dnssec` ([DNSSEC](guides/dnssec.md)) |
| `--transparent true` | `--transparent` |
| `--allow_requests_to_origin_server true` | `--allow-requests-to-origin-server` |
| `--allow_proxy_protocol true` | `--accept-proxy-protocol` with `--proxy-protocol-trusted-sources <addresses>` |
| `--send_proxy_protocol true` | `--send-proxy-protocol` |
| `--throttle_read_bytes_per_second`, `--throttle_write_bytes_per_second` | `--throttle <read> <write>` |
| `--activity_log_format` | `--activity-log-format`, or [`--access-log <path>`](observability/access-logs.md) to write a file |
| `--log_config` | `-Djava.util.logging.config.file=<file>`, or your SLF4J or Log4j configuration through its bridge |
| `--nic` | the property `nic` |
| `--authenticate_ssl_clients`, `--ssl_clients_keystore_path`, `--ssl_clients_keystore_password` | `--listener-keystore`, `--listener-keystore-password` for the listener. To ask clients for certificates: `--listener-client-ca` with a PEM file of the CAs |
| `--ssl_clients_send_certs`, `--ssl_clients_trust_all_servers`, `--ssl_clients_keystore_alias` | none. In Java: [`SslContexts.withKey(...)`](guides/mitm.md#interception-per-client-connection) |
| `--client_to_proxy_worker_threads`, `--proxy_to_server_worker_threads`, `--acceptor_threads` | none, there are no thread pools |

<a id="configuration-file"></a>

### Properties

| LittleProxy | MicroProxy |
|---|---|
| `name`, `proxy_alias`, `nic`, `dnssec`, `transparent`, `activity_log_format` | the same |
| `port`, `address` | the same, and now used. LittleProxy's launcher ignored both in the file |
| `allow_local_only` | the same, `true` when missing in both |
| `idle_connection_timeout`, `connect_timeout` | the same: seconds and milliseconds. When missing: 70 seconds and 40000 |
| `max_initial_line_length`, `max_header_size`, `max_chunk_size` | the same |
| `throttle_read_bytes_per_second`, `throttle_write_bytes_per_second` | the same |
| `allow_requests_to_origin_server`, `send_proxy_protocol` | the same |
| `allow_proxy_protocol` | the same, and also `optional`, `required` or `off`; needs `proxy_protocol_trusted_sources` |
| `max_total_connections`, `max_connections_per_host`, `pool_shared_mitm_connections`, `pool_per_request_in_mitm` | the same |
| `server_connection_pool_name` | not read. `server_connection_pool_type` has one value, `CONCURRENT_MAP` |
| `authenticate_ssl_clients`, `ssl_clients_keystore_path` and the other `ssl_clients_` keys | not read. Use `listener_keystore` and `listener_keystore_password`, and `listener_client_ca` for client certificates |
| `client_to_proxy_worker_threads`, `proxy_to_server_worker_threads`, `acceptor_threads` | not read |

<a id="embedding"></a>
<a id="filters"></a>
<a id="mitm"></a>
<a id="activity-logging"></a>
<a id="not-ported"></a>
<a id="tls-to-servers"></a>

### Classes and methods

| LittleProxy | MicroProxy |
|---|---|
| `io.github.littleproxy:littleproxy` | `io.github.mahmoudimus:microproxy` ([Install](getting-started/install.md)) |
| `org.littleshoot.proxy` | `org.microproxy` |
| `HttpFilters`, `HttpFiltersSource`, `ActivityTracker`, `ChainedProxy`, `ChainedProxyManager`, `ProxyAuthenticator`, `HostResolver`, and each `...Adapter` | the same names |
| `server.clone()`, `withSharedServerConnectionPool` and the pool's limits | the same names |
| `withServerConnectionPoolName`, `withServerConnectionPoolOption` | none, there is one pool: `withServerConnectionPoolType` |
| `DefaultHttpProxyServer.bootstrap()` | `MicroProxy.bootstrap()` |
| `bootstrapFromFile(String)` | `MicroProxy.bootstrapFromFile(Path)` |
| `filterRequest(HttpRequest, ChannelHandlerContext)` | `filterRequest(HttpRequest, FlowContext)` |
| `HttpFiltersAdapter(request, ctx)`, field `ctx` | `HttpFiltersAdapter(request, flowContext)`, field `flowContext` |
| `proxyToServerConnectionSucceeded(ChannelHandlerContext)` | `proxyToServerConnectionSucceeded(FullFlowContext)` |
| `ctx.channel().remoteAddress()` | `FlowContext.getDirectClientAddress()`, or `getClientAddress()` |
| `ctx.channel().localAddress()` | `FlowContext.getLocalAddress()` |
| `getProxyToServerContext()`, for the TLS session with the server | `FullFlowContext.getServerSslSession()` ([details](guides/filters.md#the-servers-tls-session)) |
| the destination in a PROXY header (`getHaProxyMessage()`) | `FlowContext.getProxyProtocolDestinationAddress()` |
| `FlowContext.getTimingData("dns_resolution_...")` | `FlowContext.timings()` ([Timings](observability/activity-tracking.md#timings)). The old method compiles, but finds nothing |
| `shouldBufferRequest(request)` | `HttpFilters.requestBufferSizeInBytes(request)` |
| `requestTimeout()` | `HttpFilters.maxStreamDuration()` |
| `SslEngineSource.newSslEngine()`, `withSslEngineSource` | `SslContextSource.getSslContext()`, `withSslContextSource`. Set up sockets in `configure(SSLSocket, clientMode)` |
| `MitmManager.serverSslEngine`, `clientSslEngineFor` | `serverSslContext`, `clientSslContextFor`, which return an `SSLContext` |
| `SelfSignedSslEngineSource` | `org.microproxy.tls.SelfSignedSslContextSource`, a new certificate each run for `localhost`, `127.0.0.1`, `::1` or the names you pass. To keep your key store: `KeyStoreSslContextSource` |
| `SelfSignedMitmManager`, the LittleProxy-mitm extension | [`org.microproxy.tls.CertificateAuthorityMitmManager`](guides/mitm.md#turning-interception-on) |
| `DnsSecServerResolver` | `org.microproxy.dns.DnssecHostResolver` |
| `extras.ActivityLogger`, `extras.LogFormat` | the same names in `org.microproxy.extras`, with `JSON_EXTENDED` and `ENVOY` added |
| the logger `org.littleshoot.proxy.extras.ActivityLogger` | `org.microproxy.extras.ActivityLogger`, a `System.Logger` |
| `impl.ClientDetails` | `org.microproxy.ClientDetails` |
| `impl.PoolMetrics`, `getTotalConnections()` | `org.microproxy.PoolMetrics`, `totalConnections()` ([pool](guides/forward-proxy.md#shared-server-connection-pool)) |
| `int getIdleConnectionTimeout()` | a `Duration` |
| `ThreadPoolConfiguration`, `ServerGroup`, `TransportProtocol` | none, there are no thread pools or transports to choose |
| `connectionSaturated`, `connectionWritable`, `proxyToServerConnectionQueued` | none, there are no such events |

### HTTP messages

| LittleProxy | MicroProxy |
|---|---|
| `io.netty.handler.codec.http.HttpRequest`, `HttpResponse`, `HttpContent`, `LastHttpContent` | the same names in `org.microproxy.http` |
| `FullHttpRequest`, `FullHttpResponse`, `HttpMethod`, `HttpVersion`, `HttpUtil` | the same names in `org.microproxy.http` |
| `HttpHeaders`, `DefaultHttpHeaders` | `org.microproxy.http.HttpHeaders`. `remove` returns a `boolean` |
| `ByteBuf content()` | `byte[] content()`, `setContent(byte[])`, `contentAsString()` |
| `new DefaultFullHttpResponse(version, status, buf)` | the same with a `byte[]` or a `String` |
| `HttpResponseStatus.CONFLICT` and others it does not have | `HttpResponseStatus.valueOf(409, "Conflict")` |
| `HttpHeaderValues`, and names not in `HttpHeaderNames` | strings |
| `LastHttpContent.EMPTY_LAST_CONTENT`, to compare | `instanceof LastHttpContent`, not a `FullHttpMessage`, and empty |
| `retain()`, `release()` | none, nothing is counted |

</div>
