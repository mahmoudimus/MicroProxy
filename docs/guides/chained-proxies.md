# Chained proxies

Send traffic on through another proxy: a corporate HTTP or HTTPS proxy, a SOCKS proxy, or a second MicroProxy. Pick one for
everything, or choose for each request in Java or a script. To accept SOCKS clients, see [SOCKS](socks.md).

## Send everything through a proxy

<a id="upstream-proxies-and-no_proxy"></a>

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --upstream-proxy http://proxy.corp:3128 \
    --no-proxy "localhost,.corp,10.0.0.0/8"
```

**Java**

```java
MicroProxy.bootstrap()
        .withChainProxyManager(new UpstreamProxyManager(
                "http://user:secret@proxy.corp:3128",       // for http:// requests
                null,                                       // for HTTPS; null: the same
                NoProxyRules.parse("localhost,.corp,10.0.0.0/8")))
        .start();
```

</div>

| Proxy URL | The way to the proxy | Default port |
|---|---|---|
| `http://[user:pw@]host[:port]` | plain | 80 |
| `https://...` | TLS | 443 |
| `h2://...` | [HTTP/2](#http2-to-chained-proxies) over TLS | 443 |
| `h2c://...` | HTTP/2 without TLS | 80 |
| `socks4://...`, `socks5://...` | SOCKS4a or SOCKS5; the proxy looks up the names | 1080 |

- **The certificate of an `https://` or `h2://` proxy** has to be from an authority that Java trusts, and for the host in the
  URL: for its name, or for its IP address if you give that. Otherwise the proxy gets no login and no request, and your
  client gets a `502`.
- **Several proxies:** list them with commas, each with its scheme: `--upstream-proxy http://a.corp:3128,http://b.corp:3128`.
  Every request tries them in this order and goes to the next only [if one fails](#when-a-proxy-fails). Requests are not
  spread over them. A connection that is open goes on being used, so a client that came to the second proxy stays there for as long as its
  connection is, also when the first one is back. In Java it is `UpstreamProxyManager.of(...)`.
- **Another proxy for HTTPS:** `--upstream-https-proxy <url>`, or a list. Without it, HTTPS takes the proxies above.
- **From the environment:** `--env-proxy` (`use_env_proxy=true`, `UpstreamProxyManager.fromEnvironment(System.getenv())`)
  reads `http_proxy`, `https_proxy`, `all_proxy` and `no_proxy`, as curl does.
- **Connect directly if the proxy is down, or all of a list:** `upstream_fallback_to_direct=true` next to `upstream_proxy` in a properties
  file, or `withFallbackToDirect(true)`. It is off by default. **A direct connection stays in use too:** one that was
  made while the proxies were down goes on taking requests past them, also once they are back, until it closes: when it is idle for too
  long, or by `--upstream-max-connection-duration` if you set that.

Hosts in `--no-proxy` are reached directly:

| Entry | Matches |
|---|---|
| `example.com`, `.example.com`, `*.example.com` | the domain and everything below it |
| `10.0.0.0/8`, `127.0.0.1` | addresses, only if the request names an address; names are not looked up |
| `example.com:8443` | that port only |
| `*` | everything |

Upper-case `HTTP_PROXY` is ignored, as in curl: CGI servers set it from a request header, so a client could choose the proxy.

### Internal addresses stay blocked

The [destination policy](../security.md#which-servers-clients-can-reach-ssrf) also applies to requests that go through a chained
proxy:

- A request for `localhost`, `10.1.2.3` or the instance metadata address gets a `403`, whether it would go direct or
  through the proxy. To reach the internal hosts in the example above, add `--allow-internal localhost` and
  `--allow-internal 10.0.0.0/8`.
- The chained proxy gets the name and looks it up itself. MicroProxy never sees that address, so make sure that the
  proxy does not reach into the network behind it.
- A proxy from `--upstream-proxy`, the environment or an `UpstreamProxyManager` may itself be on an internal network. It may
  not be MicroProxy's own address or instance metadata.
- A proxy that your own `ChainedProxyManager` or a script returns needs `--allow-internal` if it is internal.

## Choose for each request

A `ChainedProxyManager` lists the proxies to try, in order:

```java
MicroProxy.bootstrap()
        .withChainProxyManager((request, proxies, client) -> {
            if ("alice".equals(client.getUserName())) {
                proxies.add(UpstreamProxyManager.proxy("socks5://proxy-c.example:1080"));
            } else {
                proxies.add(UpstreamProxyManager.proxy("http://proxy-a.example:3128"));
                proxies.add(UpstreamProxyManager.proxy("http://proxy-b.example:3128"));
                proxies.add(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
            }
        })
        .start();
```

- An empty list rejects the request with a `502`.
- The manager is asked for every request, also on a connection that is already open.
- **Give the same answer for the same kind of request.** If the list no longer has the connection's proxy, the connection is
  closed and a new one opened. A round-robin manager does that on every request.
- Scripts do the same in [`upstream(req, ctx)`](../reference/starlark-api.md).

For a proxy whose certificate comes from a private authority, return `SslContexts.systemDefaultPlus(caCert)` from its
`getSslContext()`. Keep one instance and reuse it.

### A proxy whose certificate is for another name

The certificate is checked against the host of `getChainedProxyAddress()`, as you give it there, whatever the DNS says. If
it is for another name, give the proxy by that name, or get a certificate for the one you use. A
`HostResolver` can lead the name to any address.

If neither is possible, return `false` from `verifiesHostName()`, for that proxy alone.

> **Then trust nothing but that proxy's own certificate**: `SslContexts.trusting(proxyCert)` in `getSslContext()`. With any
> wider trust, whoever is between the two proxies can show a certificate for a name of their own, and gets the login. The
> first connection to such a proxy logs a [security warning](../security.md#settings-that-weaken-a-protection).

<details markdown>
<summary>When the manager is asked again, what it sees, and when two proxies count as the same</summary>

**When it is asked**

- Once for each attempt to find a route. A retry asks again, and so does a failover from an HTTP/2 proxy that did not
  process a request.
- A request that is sent again because its connection was stale, or after a `421`, keeps its route.
- With outlier detection, it may also be asked whether an ejected proxy still has an alternative.

**What it sees**

- A request inside intercepted HTTPS arrives as a copy with the full URL. Its `Host` is set to match, so the client's `Host`
  cannot change the route.
- A request with a full URL inside such a session arrives as a `CONNECT` to its host and port. So does one in plain HTTP after
  a `CONNECT`.

**The same proxy**

- Proxies are compared by type, address, TLS, credentials and local address, not by object. Without TLS, two names for one
  address are the same proxy. With TLS, the name counts too, and whether it is checked (`verifiesHostName()`).
- An HTTP/2 proxy over TLS is the same only with the same `SSLContext` instance. The connection pool compares in the same
  way.
- The getters of a `ChainedProxy` must always return the same values and never throw. For other credentials, return another
  object.
- Servers that authenticate the connection (NTLM, Negotiate) inside intercepted HTTPS need the same route for all requests of a
  session.

</details>

## When a proxy fails

The next proxy on the list is tried at once. That covers a refused or timed-out connection, a name that is not found, a failed
TLS handshake and a refused `CONNECT`. For [intercepted HTTPS](mitm.md), it also covers a failed TLS handshake with the server
[through the proxy](mitm.md#server-tls-failures).

### How long it is waited for

- **To reach the proxy:** `--connect-timeout`, 40 seconds by default. A filter or a cluster can give less.
- **For its answer** to `CONNECT` or SOCKS: 70 seconds, or `--connect-timeout` if that is longer. `--idle-timeout` ends this wait
  too if it is shorter.

The proxy connects to the server before it answers. So a connect timeout under 70 seconds does not count for the answer. If
the server is silent, the proxy says so once its own timeout is up, after a minute in some. If yours takes longer than this,
all you see is that the proxy did not answer. Raise `--connect-timeout` then, and `--idle-timeout` above it.

### Retries and backoff

To wait before the next proxy, so that a struggling one is not flooded:

<div class="mp-tabs" markdown>

**Command line**

```bash
--chained-proxy-backoff 100:2000    # up to 100 ms, then 200, 400, ... at most 2000
```

**Java**

```java
MicroProxy.bootstrap()
        .withChainProxyManager(upstreams)
        .withChainedProxyRetryBackoff(RetryBackoff.exponentialWithJitter(
                Duration.ofMillis(100), Duration.ofSeconds(2)))
        .start();
```

</div>

| Policy | Waits before attempts 2, 3, 4 | Flag |
|---|---|---|
| `RetryBackoff.none()` | not at all; the default | `--chained-proxy-backoff 0` |
| `RetryBackoff.exponentialWithJitter(initial, max)` | a random time up to `initial`, then up to 2 and 4 times as long | `--chained-proxy-backoff` |
| `RetryBackoff.exponential(initial, max)` | exactly `initial`, then 2 and 4 times as long | `--chained-proxy-backoff-deterministic` |
| `RetryBackoff.fixed(delay)` | `delay` each time | |

A filter can choose another policy [for one request](filters.md#per-request-retry-backoff).

<details markdown>
<summary>Properties, the limit on all waits together, and clients that leave</summary>

- Properties: `chained_proxy_backoff_initial_ms`, `chained_proxy_backoff_max_ms`, and `chained_proxy_backoff_jitter=false` for
  exact waits. Without a maximum, it is 8 times the first wait.
- `withChainedProxyRetryBackoff(initial, max)` is short for the policy with jitter.
- All waits of a request together take at most the connect timeout, and never more than 30 seconds. After that, the rest of the
  list is tried without waiting.
- `withBudget(Duration)` changes that limit, and `unbudgeted()` lifts it. As a property, it is
  `chained_proxy_backoff_budget_ms`, in milliseconds or `unlimited`.
- There is no wait before the first attempt or after the last.
- If the client leaves during a wait, the request ends. That goes unnoticed once the client has sent 64 KiB meanwhile.
- The waits count in the connect phase of `FlowContext.timings()`.

</details>

### Ejecting a failing chained proxy

With [outlier detection](upstream-resilience.md#outlier-detection), a proxy that fails five times in a row is skipped for 30
seconds, and longer each time after that:

```java
MicroProxy.bootstrap()
        .withChainProxyManager(upstreams)
        .withOutlierDetection(OutlierDetection.builder().maxEjectionPercent(50).build())
        .start();
```

Set the percentage. The default of 10 never ejects one from a short list, and 50 fits a list of two.

It counts as a failure if the proxy cannot be reached or answers nothing at all. An answer such as `502` for a server that is
down does not: a client could name such servers until your proxy is passed over for everybody. The request itself still goes
on to the next proxy. [What counts](upstream-resilience.md#settings-and-defaults) has the details.

**A proxy whose own way out is dead is not skipped,** as it still answers. If it says `502`, each request takes the detour. If it
says nothing, each request first waits up to 70 seconds; a shorter `--idle-timeout` shortens that. The next section finds such a
proxy.

### Check that a proxy gets through

<a id="health-checks"></a>

MicroProxy can open a tunnel through each proxy every 10 seconds, to a server of yours. A proxy that fails three times in a row is
tried last, until it passes twice:

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --upstream-proxy http://a.corp:3128,http://b.corp:3128 \
    --chained-proxy-health-check target=probe.corp.example:443
```

**Java**

```java
MicroProxy.bootstrap()
        .withChainProxyManager(UpstreamProxyManager.of(
                List.of("http://a.corp:3128", "http://b.corp:3128"), List.of(), null))
        .withChainedProxyHealthCheck(ChainedProxyHealthCheck.to("probe.corp.example:443"), List.of())
        .start();
```

</div>

- **Pick a target of your own** that every proxy can reach, not somebody's website. Up to four, separated by `;`: reaching one is
  enough, so one that is down does not condemn a good proxy.
- **A check only changes the order.** An unhealthy proxy is tried after the healthy ones of its list. If none is healthy, the list
  is used as it is, so a dead target stops no traffic.
- **No check sends a request past the proxies.** With `upstream_fallback_to_direct`, a request goes direct only after every proxy
  really failed, the unhealthy ones too. [A direct connection that was made then](#send-everything-through-a-proxy) stays in use.
- **The proxies of a script or your own `ChainedProxyManager`** are not known before a request. List them with
  `--chained-proxy-health-check-for <urls>`, or as the second argument in Java.

| Setting | What it sets | Default |
|---|---|---|
| `target` | where the tunnels go: `<host>:<port>[;<host>:<port>...]` | required |
| `interval_ms` | the time between checks of a proxy, 100 to 3600000 | 10000 |
| `timeout_ms` | how long a check may take, at most the interval | 5000 |
| `unhealthy_threshold` | failures in a row that make a proxy unhealthy, 1 to 1000 | 3 |
| `healthy_threshold` | passes in a row that make it healthy again, 1 to 1000 | 2 |
| `uneject` | whether a pass also ends an [ejection](upstream-resilience.md#outlier-detection) | `true` |
| `to_direct` | go direct, where that is a last resort, before an unhealthy proxy | `false` |

**Think twice about `to_direct=true`.** Whoever can take your targets down then sends everybody's requests past the proxies. The
proxy [warns of it](../security.md#settings-that-weaken-a-protection) at the start.

<details markdown>
<summary>How a check runs, what it costs, and its limits</summary>

- It passes if the proxy answers the `CONNECT` with a `2xx`, or lets the SOCKS request through. Nothing is sent through the tunnel. Any
  other answer fails, a `403` or `407` too: the target and the login are yours. A proxy that says `2xx` before it has connected always
  passes.
- It speaks to the proxy as requests do: with TLS, HTTP/2 and the proxy's own login, never with a client's. A proxy listed with several
  logins is checked with the first.
- A proxy counts as healthy until its checks say otherwise. A silent one is found after 38 seconds at most, with the defaults.
- Clients' requests do not count, and no client can choose the target. The target needs no `--allow-internal`, but may not be instance
  metadata.
- Each proxy has one check at a time, on a connection of its own that is closed at once. At most 64 run together. They take no place
  in [circuit breakers](upstream-resilience.md#circuit-breakers).
- **When all of a list fail a request,** the unhealthy proxy is waited for as well, only later: the check saves no time then, and costs
  none.
- **A proxy can be judged wrongly:** its way to your target is dead, but not the one to the server of a request. It still comes after
  the others, one of which may be silent for that server.
- **Connections at hand** through an unhealthy proxy take no new request if a healthy proxy is there. Requests and tunnels that run go on.
- **A stop** ends the checks at once and counts none of them. What they found last holds for the requests that are still finished. A drain
  goes on checking.
- **A [reload](reloading.md) may bring other proxies.** They are checked from then on, and those that stay are as healthy as they
  were. The check itself changes only with a restart. A reload that leaves it no proxy is refused.
- [Outlier detection](upstream-resilience.md#outlier-detection) works beside this, or without it. A failed check adds nothing to its counts.
- The admin's `/clusters` shows each proxy's `health_flags` (`healthy` or `/failed_active_hc`) and `last_health_check_failure`: a status or the kind of failure, in none of the proxy's words. The
  [stats](../reference/stats.md) are `chained_proxy.<host_port>.health_check.*`. If a cluster of a [reverse proxy](reverse-proxy.md)
  has the name `<host_port>` too, `/clusters` lists the chained proxy as `chained_proxy.<host_port>`.

</details>

### When a chained proxy refuses the CONNECT

Once no proxy is left, the client gets a `502`. To find out why, look at the
[`ProxyFailure.ConnectFailed`](filters.md#failure-responses) in your failure responder or filter:

| `reason()` | What the proxy did |
|---|---|
| `CHAINED_PROXY_REFUSED` | answered with an error; `chainedProxyStatus()` has it, such as `407` |
| `CHAINED_PROXY_CLOSED` | closed the connection before it answered |
| `CHAINED_PROXY_RESET` | reset the connection before it answered |
| `OTHER` | anything else: it could not be reached, did not answer in time, or answered with nonsense |

If the tunnel opened and then ended during TLS with the server, the failure is a [`TlsFailed`](mitm.md#server-tls-failures).
SOCKS proxies always give `OTHER`.

<a id="over-http2"></a>

<details markdown>
<summary>The exception behind it, and the same over HTTP/2</summary>

The `cause()` is a `ChainedProxyConnectException`. Its `outcome()` is `REFUSED`, `CLOSED` or `RESET`.
`ChainedProxy.connectionFailed` and `serverConnectionExceptionCaught` get it too. A message reads, for example,
`chained proxy refused CONNECT: 407 Proxy Authentication Required`.

Over HTTP/2, the cause names the error code of the stream or the `GOAWAY`:

| Before the proxy answers | `reason()` |
|---|---|
| it resets the stream (`RST_STREAM`), except with `REFUSED_STREAM` | `CHAINED_PROXY_RESET` |
| it resets the TCP connection, or sends a `GOAWAY` with an error and the connection ends | `CHAINED_PROXY_RESET` |
| it closes the TCP connection, or ends the stream without a final answer | `CHAINED_PROXY_CLOSED` |
| it answers with something other than `2xx` | `CHAINED_PROXY_REFUSED` |
| MicroProxy itself ends it: the client left, a timeout, a stop | `OTHER` |
| its answer is malformed | `OTHER` |

The proxy may leave a stream unprocessed (`REFUSED_STREAM`, or above the last stream of a `GOAWAY`). It is then sent again on
another connection to the same proxy. After two such streams, the next proxy is tried. If none is left, the reason is `OTHER`.

</details>

## HTTP/2 to chained proxies

By default, each tunnel takes a connection of its own to the proxy. If the proxy speaks HTTP/2, all of them can share a few:

```bash
java -jar microproxy.jar --upstream-proxy h2://alice:s3cret@proxy.corp:443 --mitm
java -jar microproxy.jar --upstream-proxy h2c://127.0.0.1:3128
```

- With `h2://`, a proxy that does not choose HTTP/2 is spoken to in HTTP/1.1. With `h2c://`, it must speak HTTP/2.
- Another MicroProxy works as the proxy: on its TLS listener, or with `--http2-cleartext`.
- In Java, return `true` from `ChainedProxy.http2()`, and for `h2://` from `requiresEncryption()` too.
- This needs the `http2-codec` module, which is in the `-all` jar.

<details markdown>
<summary>What is shared, credentials, failures and stats</summary>

- **Streams.** Every `CONNECT` and every plain HTTP request is a stream. So is a tunnel for
  [an `https://` request](forward-proxy.md#tls-origination-https-uris-without-connect), or to
  [a client's own proxy](#in-front-of-an-http-or-https-proxy). A WebSocket over plain HTTP still uses HTTP/1.1.
- **Connections** are shared by all clients. A new one opens when all are at the proxy's `SETTINGS_MAX_CONCURRENT_STREAMS`. One
  without streams closes after the idle timeout.
- After many resets, of tunnels too, new streams take another connection, as those [to servers](http2.md#http2-to-servers) do.
- **Sharing depends on the proxy only**: its address, TLS, `SSLContext` instance, credentials and local address.
- **ALPN.** Both `h2` and `http/1.1` are offered. The proxy's `configure` may change that.
- **Credentials** go on every stream. A `407` to a plain request reaches the client without its challenge. A refused `CONNECT` is
  a `502`.
- **Slow clients** hold up their own stream only.
- **`--send-proxy-protocol`** puts its header inside the tunnel.
- **Failures** move on to the next proxy, as with HTTP/1.1. A lost connection affects only its own streams. A stream that had
  started is not sent again, and is logged with flag `UC`.
- **Stats.** `cluster.<host_port>.*` counts connections in `upstream_cx_total` and `upstream_cx_http2_total`, requests in
  `upstream_rq_*` and bytes in `upstream_cx_rx_bytes_total` and `upstream_cx_tx_bytes_total`. Streams are in
  `http2.upstream.*`.
- **Logs.** `%UPSTREAM_CLUSTER%` names the proxy, and `%MP_UPSTREAM_PROTOCOL%` says `HTTP/2`. In Java that is
  `FlowRecord.upstreamProtocol()`, in [OpenTelemetry](../observability/opentelemetry.md) `microproxy.upstream_protocol`.
- **Without `http2-codec`**, an `h2://` or `h2c://` URL fails at startup. A `ChainedProxy` with `http2()` is spoken to in
  HTTP/1.1.

</details>

## In front of an HTTP or HTTPS proxy

Here the client has a proxy of its own, `corp.example:443`, and MicroProxy sits between the two. With
[HTTPS interception](mitm.md) on, MicroProxy opens the client's connection to that proxy. It then passes on what the client asks
the proxy for. It never goes around the proxy to reach the site itself.

```java
MicroProxy.bootstrap()
        .withManInTheMiddle(new CertificateAuthorityMitmManager(ca))
        .withFiltersSource((request, ctx) -> new HttpFilters() {
            @Override
            public boolean proxyToServerAllowMitm() {
                // Open the connection to the proxy, but not the tunnels through it.
                return ctx.forwardedVia().isEmpty();
            }
        })
        .start();
```

- **Filters see each request to the proxy**, its answer, and the requests inside the tunnels you open.
- **`FlowContext.forwardedVia()`** (`ctx.forwarded_via` in scripts) names the client's proxy, as `host:port`. It is empty for
  other requests.
- **The proxy gets the client's `Proxy-Authorization`**, and the client gets the proxy's answers, a `407` included. These
  connections are never shared with other clients.
- **It works for plain HTTP proxies too**, such as a Squid at `corp.example:3128`, if the client uses `CONNECT` to reach it.
  Allow its port with `--connect-port 3128`.
- **Without a MITM manager**, all of this is one tunnel that MicroProxy does not look into.

<details markdown>
<summary>Connections, rewritten addresses, and what happens inside a tunnel</summary>

- **To the proxy.** A `CONNECT` is a stream if the connection to the proxy speaks HTTP/2 (`withHttp2Upstream`, on by default).
  Otherwise it takes an HTTP/1.1 connection, made with the session's routes and trust (`configureServerSocket` included).
- **Fields** pass through both ways, without hop-by-hop fields and with `Via`. After a refusal, an HTTP/1.1 client can try again
  on the same session.
- **A full URL from the client** (`GET http://example.com/`) goes to the proxy. A full URL that a filter or script sets
  (`MapRemote`, `req.uri`) goes straight to that server, and `forwardedVia()` is empty.
- **`proxyToServerRequest`** may change a `CONNECT`'s target. A filter that answers it, with a `403` for example, refuses it.
- **Inside a tunnel**, the client's first bytes decide, as [after any `CONNECT`](mitm.md#deciding-what-to-intercept-the-clienthello).
  TLS is opened if your rules allow, plain HTTP is filtered, and the rest is relayed through the [TCP hooks](tcp-hooks.md).
- **Requests in an opened tunnel** always go through the same proxy, on connections that are not pooled.
  `FullFlowContext.getChainedProxy()` names it.
- **A target that does not speak TLS** gets a new, plain tunnel. One that hangs up during TLS is a `TlsFailed`, with reason
  `CLOSED_BEFORE_CLIENT_HELLO` or `CLOSED_DURING_HANDSHAKE`.
- **A reset** on one side resets the other. It does not count as a rapid reset once the tunnel is open.
- **Over HTTP/2**, a `:scheme https` request for another host gets a `421` ([connection
  coalescing](http2.md#connection-coalescing)). So does a WebSocket's extended `CONNECT`.

</details>
