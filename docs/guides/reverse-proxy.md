# Reverse proxy

A reverse proxy stands in front of your servers, and clients talk to it as if it were the server. Start with one server,
then add more, choose between them by path or host, and share the load.

Your server cannot accept connections? Use a [reverse tunnel](reverse-tunnels.md).

<a id="reverse-proxy-mode"></a>

## In front of one server

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --port 8080 --reverse https://example.com
```

**Java**

```java
MicroProxy.bootstrap()
        .withPort(8080)
        .withReverseProxy("https://example.com")
        .start();
```

**Properties file**

```properties
port = 8080
mode = reverse:https://example.com
```

</div>

```console
$ curl http://127.0.0.1:8080/
<!doctype html>...            # from example.com
```

Only this machine can connect so far. `--server` lets others in: do [these steps](../security.md#a-reverse-proxy) first.

`--mode reverse:https://example.com` does the same. The address is `[scheme://]host[:port]`:

| Scheme | The proxy speaks to the server | Port if you give none |
|---|---|---|
| `https`, the default | TLS, with HTTP/2 when the server offers it | 443 |
| `http` | plain HTTP/1.1 | 80 |
| `h2c` | HTTP/2 without TLS, for [plain gRPC servers](http2.md#h2c-to-a-reverse-proxys-upstream) | 80 |
| `tcp` | raw bytes, one connection for each client's | none: give one |

The proxy does not start with anything more in it: a path, a query or user information.

**The client never picks the server.** Whatever URL, `Host` or `:authority` a request names, it goes to the server you
configured. A client cannot use the proxy to reach other hosts (SSRF). `CONNECT` gets `400`. Only your own filters and
scripts can send a request elsewhere.

Filters, scripts, the cache and logs work as for any request.

### Common settings

| To | Command line | Java |
|---|---|---|
| let the server see the client's `Host`, not its own name | `--keep-host-header` | `withKeepHostHeader(true)` |
| let the server see the `Host` as `X-Forwarded-Host`, beside its own name | [`--forwarded-host`](../security.md#what-your-servers-are-told) | `withForwardedHost(true)` |
| let the server see the client's address | nothing: it gets [`X-Forwarded-For` and `X-Forwarded-Proto`](../security.md#what-your-servers-are-told) | |
| let the server see it in `X-Real-IP`, as many do behind nginx | a [script](scripting.md) with `req.headers["X-Real-IP"] = ctx.client_ip` in `on_request` | a filter |
| serve HTTPS and HTTP/2 to clients | [`--listener-cert`, `--listener-key`](forward-proxy.md#tls-listener) | `withSslContextSource(...)` |
| serve [HTTP/3](http3.md#serving-http3-in-reverse-mode) too | `--http3` | `withHttp3(true)` |
| use HTTP/3 to a server that offers it | `--http3-upstream` | `withHttp3Upstream(true)` |
| take plain-text gRPC clients | `--http2-cleartext` | `withHttp2Cleartext(true)` |
| trust a server with a private CA | only in Java | a [MITM manager](mitm.md#trust-a-server-with-a-private-ca) with that CA |

An `https` server's certificate must be valid for the name you gave. It is checked against the JVM's trust store, or by
the [MITM manager](mitm.md) if you set one.

<details markdown>
<summary>Hosts, IP addresses, h2c and filters that redirect</summary>

- **`Host`** is set before filters run. It has the port unless that is the scheme's default.
- **Every request is routed on its own**, also when many share one connection.
- **A server named by its IP address** gets no server name (SNI), and its certificate is checked for that address. To
  use a name, see [`proxyToServerTlsIdentity`](mitm.md#server-name-and-verification-host).
- **`h2c` has no fallback.** A server that does not speak HTTP/2 gives `502`. So does a WebSocket, if the server does
  not send `SETTINGS_ENABLE_CONNECT_PROTOCOL`. The proxy does not start with `--no-http2-upstream`.
- **`h2c` connections are shared** up to the server's `SETTINGS_MAX_CONCURRENT_STREAMS`. They count in the shared pool's
  limits, and trailers pass.
- **A filter that names another server** (`MapRemote`, or a script that sets `req.uri`) sends the request there. One
  that only edits the path [leaves it with your server](forward-proxy.md#request-targets).
- **Malformed targets** get `400` before filters run ([Request targets](forward-proxy.md#request-targets)).

</details>

<a id="several-upstreams-routes-and-clusters"></a>

## In front of several servers

A **cluster** is a named group of servers. A **route** says which requests go to it. This cluster has two servers, and
`any` sends it every request:

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar \
    --reverse-cluster 'web=http://10.0.0.1:8080,10.0.0.2:8080' \
    --reverse-route 'any -> web'
```

**Java**

```java
UpstreamCluster web = UpstreamCluster.builder("web", "http")
        .endpoint("10.0.0.1", 8080)
        .endpoint("10.0.0.2", 8080)
        .build();

MicroProxy.bootstrap()
        .withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().to(web)))
        .start();
```

</div>

The servers take turns. All of a cluster's servers use one scheme: `http`, `https` or `h2c`. What is said
[above](#in-front-of-one-server) of one server holds for each of them. The client never picks one.

Quote clusters and routes on the command line: `>` and `*` mean something to a shell.

## Send requests to different servers

Routes are tried in order, and the first that matches decides. Here `/api` goes to one cluster and the rest to another:

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar \
    --reverse-cluster 'api=http://10.0.0.1:8080' \
    --reverse-cluster 'site=https://site.internal:443' \
    --reverse-route 'prefix:/api -> api' \
    --reverse-route 'any -> site'
```

**Java**

```java
UpstreamCluster api = UpstreamCluster.builder("api", "http")
        .endpoint("10.0.0.1", 8080).build();
UpstreamCluster site = UpstreamCluster.builder("site", "https")
        .endpoint("site.internal", 443).build();

MicroProxy.bootstrap()
        .withReverseRoutes(ReverseRoutes.of(
                ReverseRoutes.route().pathPrefix("/api").to(api),
                ReverseRoutes.route().to(site)))
        .start();
```

</div>

A route may have several conditions, and all must hold:

| Matches | Command line | Java |
|---|---|---|
| a host, in any case, without its port | `host:api.example.com` | `host("api.example.com")` |
| `/api` and all below it, but not `/apis` | `prefix:/api` | `pathPrefix("/api")` |
| one whole path | `path:/status` | `path("/status")` |
| a whole path, by a Java regular expression | `regex:/users/[0-9]++` | `pathRegex("/users/[0-9]++")` |
| the scheme the client used, `http` or `https` ([more](#send-http-to-https)) | `scheme:http` | `scheme("http")` |
| one header with this value | `header:X-Env=canary` | `header("X-Env", "canary")` |
| a header with any value | `header:X-Env` | `header("X-Env")` |
| everything | `any`, alone | no condition |

- **No route matches:** `502`, with the flag `NR`. A last route without conditions catches the rest.
- **Split traffic by weight:** `'prefix:/api -> api*95, api-canary*5'`, or `.to(api, 95).to(canary, 5)`. A weight of 0
  sends none.
- **Steer with a filter:** routes run after `clientToProxyRequest`, so a filter or script can set a header that a route
  looks at. **A client can send that header too: remove or overwrite it in the filter.**

**Rules on paths** hold for other spellings too. `/x/../admin`, `/%61dmin`, `//admin` and `/x/..;y/admin` are `/admin` to
your routes and to the server, and a path with `%2F` gets `400`. That is [path normalization](#path-normalization): leave it on
when access depends on paths.

**Prefer prefixes to regular expressions.** Clients choose the paths, and Java's engine backtracks. A match that takes
too long is given up with `400`. Write `++` rather than nested repetition.

<details markdown>
<summary>Refused requests, and what routes see</summary>

These get `400`:

- a path with `%2F` or `%5C`, and with [`--path-with-escaped-slashes keep`](#path-normalization) still one that would take
  another route if these were slashes;
- a target that is no path, has another scheme or has a `#`: `GET ftp://host/admin`, `GET admin/users`, `GET /admin#x`;
- a request that names two different hosts;
- a path whose regular expression match looks at more than a million characters, or runs out of stack.

What else to know:

- Paths are matched without the query. The normalized path is sent on when any route looks at the path.
- An `http://`, `https://`, `ws://` or `wss://` URL counts as its path, `/` if it has none.
- `OPTIONS *`, also written `OPTIONS http://host`, takes the first matching route that looks at no path.
- Filters see the client's `Host`. It becomes the server's once one is picked, unless `--keep-host-header` is set.
- What `proxyToServerRequest` and later hooks change is not routed again.

</details>

## Answer without a server

A route can answer by itself: with a redirect, or with a fixed response. It then names no cluster.

### Send http to https

Put this route first. What came over `https` goes on to the next one:

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --port 80 --server \
    --trusted-proxies 10.0.0.0/8 \
    --reverse-cluster 'web=http://10.0.0.1:8080' \
    --reverse-route 'scheme:http -> https_redirect:true' \
    --reverse-route 'any -> web'
```

**Java**

```java
MicroProxy.bootstrap().withPort(80)
        .withAllowLocalOnly(false)
        .withTrustedProxies("10.0.0.0/8")
        .withReverseRoutes(ReverseRoutes.of(
                ReverseRoutes.route().scheme("http")
                        .redirect(ReverseRoutes.redirect().withScheme("https")),
                ReverseRoutes.route().to(web)))
        .start();
```

</div>

```console
$ curl -i http://127.0.0.1/a?b=c -H 'Host: www.example.com'
HTTP/1.1 301 Moved Permanently
Location: https://www.example.com/a?b=c
```

- **Behind a load balancer that ends TLS**, every request arrives as `http`. Name it with
  [`--trusted-proxies`](../security.md#who-the-client-is), as here. Its `X-Forwarded-Proto` then says what the client
  used, or its `Forwarded` with `--trusted-proxy-header forwarded`. **It must write that header itself.** The last
  value counts. If it only passes headers on, that is the client's own, and any client can say `https`.
- **Without `--trusted-proxies`** a request on a plain listener is `http`, whatever its `X-Forwarded-Proto` says: anyone can
  send it. Behind another proxy that ends TLS all requests are then redirected, again and again.
- **A login is not asked for first.** A redirect that changes only the scheme, and perhaps the port, is sent before
  any password, filter or limit. Over `http` a password would be in clear.
- **A trusted proxy that sends no scheme** leaves it to its connection to you: `https` over TLS, else `http`. All its
  requests are then redirected on a plain listener. A scheme that cannot be read counts as `http`.
- **Without `scheme:http`** the route also redirects what came over `https`. A redirect to the same URL gets `508`.

### Redirects

| Setting | Changes in the URL the client asked for |
|---|---|
| `https_redirect:true`, or `scheme_redirect:<scheme>` | the scheme |
| `host_redirect:<host>` | the host |
| `port_redirect:<port>` | the port |
| `path_redirect:/new` | the path; with a query of its own, `/new?a=b`, that too |
| `prefix_rewrite:`, or `regex_rewrite:` and `substitution:` | the path, as [below](#change-requests-on-their-way) |
| `strip_query:true` | removes the query |
| `response_code:308` | nothing: the status, `301` unless you say `302`, `303`, `307` or `308` |

```bash
java -jar microproxy.jar \
    --reverse-route 'host:old.example.com -> host_redirect:www.example.com' \
    --reverse-route 'prefix:/v1 -> prefix_rewrite:/v2 response_code:308' \
    --reverse-route 'path:/robots.txt -> direct_response:200 body:"User-agent: *"' \
    --reverse-route 'any -> direct_response:404'
```

**The host is the client's** unless you give one. A client can send any `Host`, and gets it back. If a shared cache is
in front, use `host:` or `host_redirect:`.

### Fixed responses

`direct_response:<status>` answers with that status, and `body:<text>` with a plain text of at most 4096 bytes. In
Java it is `directResponse(200, "text")`.

<details markdown>
<summary>What runs before the answer, ports, gRPC, and differences from Envoy</summary>

- **Before any other answer run** the overload manager, the health check path, path normalization, authentication, the
  route's own `jwt:` rule, and the `clientToProxyRequest` filters: [external authorization](external-authorization.md), [rate
  limits](rate-limiting.md), concurrency limits, block lists, the [cache](caching.md) and scripts. A request one of
  them refuses is not redirected.
- **The port** of the request stays while the scheme does. With another scheme or host it is dropped: `http://a:8080`
  goes to `https://a`. Use `port_redirect` for another one. Envoy keeps a port that is not 80 or 443.
- **gRPC and WebSocket clients** get the same answer as others.
- `OPTIONS *` has no path, and gets `400` from a redirect. So does a request without a valid `Host`, if the redirect
  needs it.
- These answers count in `rq_direct_response`, and have the [details](../reference/response-flags.md)
  `direct_response`.
- `scheme:` does not work with the cache when there are trusted proxies or HTTP/3. The cache answers before the
  routes.

</details>

## Change requests on their way

After the clusters, say what changes. This sends `/api/users` to the server as `/v2/users`:

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar \
    --reverse-cluster 'api=http://10.0.0.1:8080' \
    --reverse-route 'prefix:/api -> api prefix_rewrite:/v2'
```

**Java**

```java
ReverseRoutes.route().pathPrefix("/api").to(api)
        .pathRewrite(ReverseRoutes.PathRewrite.prefix("/v2"));
```

</div>

| Setting | Java | What it does |
|---|---|---|
| `prefix_rewrite:/v2` | `pathRewrite(PathRewrite.prefix("/v2"))` | replaces the route's `prefix:`, or its whole `path:` or `regex:` |
| `regex_rewrite:<regex> substitution:<text>` | `pathRewrite(PathRewrite.regex(...))` | replaces every match in the path; `\1` to `\9` are the groups, `\0` the match |
| `host_rewrite_literal:app.internal` | `hostRewriteLiteral(...)` | sends this `Host` |
| `auto_host_rewrite:true` or `false` | `autoHostRewrite(...)` | sends the server's own name as `Host`, or the client's, whatever `--keep-host-header` says |
| `request_headers_to_add:X-Env=blue` | `requestHeadersToAdd(...)` | sends this header in place of the client's |
| `request_headers_to_append:X-Env=blue` | `requestHeadersToAppend(...)` | sends it after the client's. A trailer of that name from the client is removed, as for the others |
| `request_headers_to_remove:X-Env` | `requestHeadersToRemove(...)` | removes it, from trailers too |
| the same with `response_` | `responseHeaders...` | for responses, also the route's own |

This makes `/service/foo/v1/api` into `/v1/api/instance/foo`:

```bash
--reverse-route 'any -> api regex_rewrite:^/service/([^/]+)(/.*)$ substitution:\2/instance/\1'
```

- **The query stays** as it is.
- **The server finds the path before** in `x-envoy-original-path`. A client cannot send that header: the proxy always
  removes it, with or without routes.
- **Who sees which path:** the server, mirrors, retries and `proxyToServerRequest` hooks see the new one. Everything
  before sees the one that [normalization](#path-normalization) left: `clientToProxyRequest` filters, scripts, external
  authorization, rate limits and the cache. Access logs and traces have the path as it came.
- **A rewritten path is not routed again.** With `substitution:/\1` a client may reach any path of that cluster, also
  one that another route is for.

<details markdown>
<summary>Refused paths, headers, and differences from Envoy</summary>

**A path gets `400`** when the rewrite gives it dot segments, `//` at its start, an escaped slash it did not have, or
something [path normalization](#path-normalization) would change, or a `%` without two hex digits. So does one that
would become another path if its `%2F` or `%5C` were slashes. The limits of
[`regex:`](#send-requests-to-different-servers) hold for `regex_rewrite` too, and the new path has at most 65536
characters.

**Prefixes** are whole segments, as in the condition. `prefix:/api` with `prefix_rewrite:/` makes `/api/users` into
`/users`. Envoy, which replaces characters, makes it `//users` for such a prefix. A route without a condition on the
path gets the new prefix in front.

**Headers**

- `request_headers_to_add` replaces, unlike in Envoy, which appends unless told otherwise. Many servers read the first
  header of a name: that would be the client's.
- The value is sent as it is: there are no `%...%` variables. Put one with spaces in quotes:
  `request_headers_to_add:"X-Note=a b"`.
- Values are never shown, as they may be secrets. `/config_dump` has `[redacted]`, and errors stop before them.
- A route cannot change `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade` or other headers about
  the connection. No `Connection` header can remove what a route adds.

**Host.** `auto_host_rewrite:true` also sends the address of a server that is given by its address. Envoy does so only
for names.

**Logs.** `%REQ(:PATH)%` and `%PATH(WQ:ORIG)%` are the path as the client wrote it, so that a log shows an attempt.
[`%PATH(WQ:PATH)%`](../reference/access-log-format.md) is what the server got. In Envoy the first is the rewritten
path, and the second the normalized one. `x-envoy-original-path` is normalized here too.

**Not there:** `host_rewrite_header`, `host_rewrite_path_regex`, `append_x_forwarded_host`, `x-envoy-original-host`
and path templates. Regular expressions are Java's, not RE2's.

</details>

## Share the load

Add `balance:` to a cluster, or `loadBalancing(...)` in Java:

```bash
java -jar microproxy.jar \
    --reverse-cluster 'web=http://10.0.0.1:8080*3,10.0.0.2:8080 balance:least_request' \
    --reverse-route 'any -> web'
```

| `balance:` | Java | Picks |
|---|---|---|
| `round_robin` | `ROUND_ROBIN`, the default | each server in turn |
| `least_request` | `LEAST_REQUEST` | the less busy of two drawn at random |
| `random` | `RANDOM` | any server |
| `ring_hash`, `maglev` | `RING_HASH`, `MAGLEV` | the same server for the same user ([below](#balancing-by-hash)) |

`*3` is a weight: that server gets three times the share. In Java it is `endpoint("10.0.0.1", 8080, 3)`. "Busy" counts
this proxy's own requests, and open WebSockets.

### Balancing by hash

To keep each user on one server, balance by `maglev` or `ring_hash`, and say in the route what identifies a user:

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar \
    --reverse-cluster 'web=http://10.0.0.1:8080,10.0.0.2:8080 balance:maglev' \
    --reverse-route 'any -> web hash_policy:cookie=sid;ttl_ms=3600000'
```

**Java**

```java
UpstreamCluster web = UpstreamCluster.builder("web", "http")
        .endpoint("10.0.0.1", 8080).endpoint("10.0.0.2", 8080)
        .loadBalancing(UpstreamCluster.LoadBalancing.MAGLEV)
        .build();
ReverseRoutes.route().to(web)
        .hashPolicy(HashPolicy.cookie("sid", Duration.ofHours(1), "/"));
```

</div>

| `hash_policy:` | Java: `HashPolicy` | Keeps together requests with the same |
|---|---|---|
| `header=<name>` | `header(name)` | header |
| `cookie=<name>` | `cookie(name)` | cookie |
| `cookie=<name>;ttl_ms=<ms>[;path=<path>]` | `cookie(name, ttl, path)` | cookie, which the proxy [gives to clients without one](#a-cookie-the-proxy-gives) |
| `source_ip` | `sourceIp()` | client address, behind [trusted proxies](../security.md#who-the-client-is) too |
| `query_parameter=<name>` | `queryParameter(name)` | query parameter, not decoded |

- **Several policies** are combined, in order. End one with `;terminal` (`asTerminal()`) to stop there once a value was
  found: `hash_policy:header=X-User;terminal hash_policy:source_ip`.
- **No value found:** the request goes to a random server.
- **A user's server is down:** their requests go to one other server, and return when it is back.
- **`maglev` or `ring_hash`?** `maglev` finds the server in one lookup. A ring moves the fewest users when a server
  leaves.

<details markdown>
<summary>Table sizes, combining, and differences from Envoy</summary>

| Option | Java | Default | Limit |
|---|---|---|---|
| `minimum_ring_size:<n>` | `ringSize(min, max)` | 1024 | the maximum size |
| `maximum_ring_size:<n>` | `ringSize(min, max)` | 1048576 | 8388608; a point takes 8 bytes |
| `maglev_table_size:<prime>` | `maglevTableSize(n)` | 65537 | 5000011; an entry takes 4 bytes |

**Sizes**

- A static cluster with more servers than the size is refused. In a `strict_dns` one, the servers beyond it take no
  request, and a warning is logged.
- Shares follow the weights. For Maglev to stay within about a percent of them, use a table of at least a hundred times
  the servers.
- The table is built again when servers join or leave, not when one fails.

**Hashing**

- The hash is xxHash64, combined as Envoy combines it. Several values of a header are sorted and joined.
- An empty cookie counts as none. An empty header or parameter is a value.
- `;terminal` also ends the list when an earlier policy found a value.
- A route with hash policies needs a cluster that balances by hash. Its other clusters pick as they always do.
- A server that is unhealthy, ejected or already tried is replaced by another chosen by the same hash.

**Unlike Envoy:** the largest ring is smaller by default, and there is no `hash_function`, `use_hostname_for_hashing` or
`hash_balance_factor`. Filter state and connection policies are missing too.

**Stats**, under `cluster.<name>.`: `ring_hash_lb.size`, `ring_hash_lb.min_hashes_per_host` and `.max_hashes_per_host`,
`maglev_lb.min_entries_per_host` and `.max_entries_per_host`. `lb_hash_random` counts requests without a value, and
`lb_hash_walked` those sent to another server. `/config_dump` shows `ring_hash_lb_config` or `maglev_lb_config`.

</details>

<a id="a-cookie-the-proxy-gives"></a>

<details markdown>
<summary>The cookie the proxy gives</summary>

- With a time to live, a request without the cookie, or with an empty one, gets a new one: 128 random bits.
- It is sent as `Set-Cookie: <name>=<value>; Max-Age=<seconds>; Path=<path>; HttpOnly`, and `; Secure` when the client
  uses https, to the proxy or, as a [trusted hop](../security.md#who-the-client-is) says, to that hop. The path is `/` unless you give one.
- The time is in whole seconds, 1 to 2147483647.
- If the server sets a cookie of that name itself, the client gets only the server's.
- The cookie is added after all filters, so neither they nor the [cache](caching.md) see it. Error answers from the
  proxy get none.
- A route can have one such policy.

</details>

## Find servers by DNS

With `discovery:strict_dns`, every address a name answers is a server of the cluster. The proxy looks the names up again
every 5 seconds:

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar \
    --reverse-cluster 'web=https://web.internal:8443 discovery:strict_dns' \
    --reverse-route 'any -> web'
```

**Java**

```java
UpstreamCluster web = UpstreamCluster.builder("web", "https")
        .endpoint("web.internal", 8443)
        .discovery(UpstreamCluster.Discovery.STRICT_DNS)
        .build();
```

</div>

| Option | Default | What it sets |
|---|---|---|
| `dns_refresh_ms:<ms>` | 5000 | the time between lookups, 500 to 86400000 |
| `dns_family:<family>` | `v4_preferred` | which addresses: `v4_preferred`, `auto` (IPv6 first), `v4_only`, `v6_only` or `all` |

- `Host`, the TLS server name and the certificate check still use the name, not the address.
- A lookup that fails keeps the addresses it had.
- A cluster without any address yet answers `503`, with the flag `UH`.
- When an address goes away, requests in progress finish, and no new ones are sent.

Without `discovery:`, a name is looked up when a connection is made, and counts as one server.

**Which addresses are allowed:** internal ones are, as you chose the name. Instance metadata addresses, the proxy's own
listener and your [denylist](../security.md#which-servers-clients-can-reach-ssrf) are not. Each address is checked at
the lookup and again at each connection.

<details markdown>
<summary>Timing, members, changes and stats</summary>

**Timing**

- Each wait is up to a tenth longer, at random. DNS TTLs are not read.
- The resolver may answer from its cache. The JDK's (`networkaddress.cache.ttl`) keeps 30 seconds by default. The
  [DNSSEC resolver](dnssec.md) follows the TTLs.
- After a failure, the name is tried again after one second, then two, and so on up to the interval.
- The proxy starts when the first lookups are done, or after five seconds.
- Lookups use at most four threads, and never a request's.

**Members**

- A member is known by its `address:port` in stats, circuit breakers, outlier detection and the pool.
- It has the port and weight of its name. A name with three addresses gets three times the share of a name with one.
- An address that two names answer is one member, with both weights and the first name.
- A cluster has at most 256 members: the lowest addresses.
- HTTP/3 to servers is not used for members.

**When an address goes away**

- Its idle connections are closed at once, unless another cluster has it. The others close when their requests are done.
- A connection whose TLS handshake ends just after that may stay until normal cleanup.
- A static route to the same address and TLS name may have to connect again.
- Outlier detection remembers the address until its entry expires.

**DNSSEC.** The resolver is asked only for the record types the family uses. If one of two queries gets no answer, the
other's addresses are used, as insecure and not cached. A bogus answer fails the lookup.

**Stats**, under `cluster.<name>.`: `update_attempt`, `update_success`, `update_failure`, `update_no_rebuild` and
`membership_total`. `/clusters` lists the members and the last failure, as `<name>::discovery::strict_dns`. An address
that policy refuses is counted and logged once.

</details>

<a id="active-health-checks"></a>

## Check that servers are up

With `health_check:`, the proxy asks each server every 5 seconds whether it is well. One that fails three times in a row
gets no requests until it passes twice:

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar \
    --reverse-cluster 'web=http://10.0.0.1:8080,10.0.0.2:8080 health_check:type=http,path=/healthz' \
    --reverse-route 'any -> web'
```

**Java**

```java
UpstreamCluster web = UpstreamCluster.builder("web", "http")
        .endpoint("10.0.0.1", 8080).endpoint("10.0.0.2", 8080)
        .healthCheck(UpstreamCluster.HealthCheck.http("/healthz"))
        .build();
```

</div>

| Check | Passes when | Example |
|---|---|---|
| `type=http` | the path answers `200`, or a status you list | `type=http,path=/healthz,expected_statuses=200-299` |
| `type=tcp` | the server accepts a connection, or answers with the bytes you list | `type=tcp,send=50494e470d0a,receive=2b504f4e47` |
| `type=grpc` | the gRPC health service says `SERVING`; for `h2c` and `https` clusters | `type=grpc,service_name=pkg.v1.Orders` |

Settings follow the type, separated by commas, without spaces:

| Setting | For | What it sets | Default |
|---|---|---|---|
| `path` | HTTP | the path and query to ask for; write a comma as `%2C` | required |
| `host` | HTTP | the `Host` to send | the server's |
| `expected_statuses` | HTTP | up to 16 statuses or ranges, separated by `;`: `200-299;304` | `200` |
| `send` | TCP | bytes to send first, in hexadecimal | nothing |
| `receive` | TCP | blocks of bytes to expect, in order, in hexadecimal, separated by `;` | none |
| `service_name` | gRPC | the service to ask about | the whole server |
| `authority` | gRPC | the `:authority` to send | the server's |
| `sni` | `https` clusters | the name to send and to check the certificate for | the server's |
| `interval_ms` | all | the time between checks, 100 to 3600000 | 5000 |
| `timeout_ms` | all | how long a check may take, at most the interval | 1000 |
| `unhealthy_threshold` | all | failures in a row that take a server out, 1 to 1000 | 3 |
| `healthy_threshold` | all | passes in a row that bring it back, 1 to 1000 | 2 |
| `uneject` | all | whether a pass also ends an [ejection](upstream-resilience.md#outlier-detection) | `true` |

**When most servers are down,** health is ignored: under 50% healthy, every server that is not ejected gets
requests. Change it with
`healthy_panic_threshold:<percent>`, 0 to 100. With 0, a cluster without a healthy server answers `503`.

<details markdown>
<summary>How checks run</summary>

- Every server is checked once before the proxy takes requests, for at most five seconds in all. A server not checked
  yet gets none.
- One pass is enough for the first check. After a failed first check, `healthy_threshold` passes are needed.
- The wait before the second check is random, within the interval. Each later one is the interval and up to a tenth
  more.
- Each check opens a new connection and takes the same way as requests, through a [chained proxy](chained-proxies.md)
  too. The destination policy applies.
- Checks never carry a client's credentials.
- At most 64 checks run at once. A check still running when the next is due makes that one be skipped.
- The time limit covers a name lookup. At most 32 lookups run in the JVM, 16 for one proxy. When all hang, checks that
  need another are skipped.
- A server that a `strict_dns` name adds is checked at once. One that leaves is checked no more.
- A retried request whose server became unhealthy goes to another.

</details>

<details markdown>
<summary>What each kind of check sends and accepts</summary>

**HTTP**

- It sends `GET <path>` with `Host`, `User-Agent: MicroProxy-health-check` and `Accept`. It uses HTTP/2 in an `h2c`
  cluster, and in an `https` one whose server takes it.
- It follows no redirect and reads no body. A head over 64 KiB, or a malformed one, fails.
- A MITM manager's `configureServerSocket(SSLSocket)` applies.

**TCP**

- In an `https` cluster it sends and reads after the TLS handshake. It reads at most 64 KiB.

**gRPC**

- It calls `grpc.health.v1.Health/Check` over HTTP/2, which needs the `http2-codec` module. Without it the proxy does
  not start.
- It passes on status 200, a `content-type` of `application/grpc`, `grpc-status` `0` in the trailers, and one
  uncompressed message that says `SERVING`.
- `NOT_SERVING`, `SERVICE_UNKNOWN` and `UNKNOWN` fail, and so does any other `grpc-status`: `12` (`UNIMPLEMENTED`) means
  the server has no health service.
- `grpc-status` `0` with `grpc-status-details-bin` fails, as do a reset stream, a `GOAWAY` and malformed HTTP/2.
- It reads at most 16 KiB of messages, 256 KiB of frames and 64 KiB of each header block. `service_name` has at most
  1024 characters.

**Unlike Envoy:** every check opens a connection (no `reuse_connection`), status ranges include both ends, and there is
no `no_traffic_interval` and no event log.

</details>

<details markdown>
<summary>Stats and admin pages</summary>

| Under `cluster.<name>.` | Counts |
|---|---|
| `health_check.attempt`, `.success`, `.failure` | checks made, passed, failed |
| `health_check.network_failure` | checks without a connection or an answer in time |
| `health_check.skipped` | checks that were not made |
| `health_check.healthy`, `membership_healthy` | healthy servers now |
| `membership_total` | all servers |
| `lb_healthy_panic` | requests sent with health ignored |

The admin's `/clusters` shows each server's `health_flags` (`healthy`, `/failed_active_hc`, or `/pending_active_hc`
before the first check) and `last_health_check_failure`. `/config_dump` shows the check.

</details>

## When a server fails

By default a request whose server cannot be reached gets `502`. It is not sent to another server. Add what you need:

| To | Use |
|---|---|
| send a failed request to another server | a [retry policy](upstream-resilience.md#retry-policy), or `retry_on:` on [one route](#settings-of-one-route) |
| stop using a server that keeps failing | [outlier detection](upstream-resilience.md#outlier-detection) or [health checks](#active-health-checks) |
| limit what one cluster can take | [circuit breakers](upstream-resilience.md#a-reverse-proxys-clusters) |
| give up connecting sooner | `connect_timeout_ms:<ms>` on the cluster |

- A retry picks a server it has not tried, in the same cluster.
- When every server is ejected, requests get `503` with the flag `UH`.
- **Small clusters:** at the default `max_ejection_percent` of 10, a cluster of fewer than ten servers ejects none.
  Raise it.

<details markdown>
<summary>Shared state, timeouts and stats</summary>

- Circuit breakers, outlier detection and pools know a server by its `host:port`. Two clusters that list the same server
  share what is known of it.
- `connect_timeout_ms` replaces `--connect-timeout`. A filter's `proxyToServerConnectTimeout()` comes first.
- Requests count in the cluster they were routed to (`cluster.api.upstream_rq_total`).
- Connections count in the cluster that opened them (`cluster.api.upstream_cx_total`), even if another one uses them
  later.
- Outlier detection counts by server: `cluster.direct.outlier_detection.*`, or under the server's name with
  `--stats-per-host`.
- Cluster names that differ only by `.` and `_` are refused, as stats write both as `_`.
- With `--stats-per-host`, a cluster named like a server (`10_0_0_1_8080`) or a chained proxy (`<host>_<port>`) shares
  its stats.

</details>

## Writing clusters and routes

This example has it all: weights, a header, a regular expression and a fallback.

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --port 8080 \
    --reverse-cluster 'api=http://10.0.0.1:8080,10.0.0.2:8080 balance:least_request' \
    --reverse-cluster 'api-canary=http://10.0.1.1:8080' \
    --reverse-cluster 'site=https://site.internal:443' \
    --reverse-route 'prefix:/api header:X-Env=canary -> api-canary' \
    --reverse-route 'prefix:/api -> api*95, api-canary*5' \
    --reverse-route 'regex:"/old%20(one|two)\.[a-z]{2,4}" -> site' \
    --reverse-route 'any -> site'
```

**Properties file**

```properties
reverse_cluster.api = http://10.0.0.1:8080,10.0.0.2:8080 balance:least_request
reverse_cluster.api-canary = http://10.0.1.1:8080
reverse_cluster.site = https://site.internal:443
reverse_route.1 = prefix:/api header:X-Env=canary -> api-canary
reverse_route.2 = prefix:/api -> api*95, api-canary*5
reverse_route.3 = regex:"/old%20(one|two)\\.[a-z]{2,4}" -> site
reverse_route.4 = any -> site
```

</div>

In a properties file, write a backslash twice. Routes go by their numbers, which may leave gaps.

**A cluster** is `<name>=<scheme>://<host>:<port>[*<weight>]`, more `<host>:<port>` after commas, then options after
spaces. Every server needs a port. An IPv6 address goes in brackets: `[fd00::2]:8080`.

| Option | See |
|---|---|
| `balance:<policy>` | [Share the load](#share-the-load) |
| `minimum_ring_size:<n>`, `maximum_ring_size:<n>`, `maglev_table_size:<prime>` | [Balancing by hash](#balancing-by-hash) |
| `discovery:static` or `discovery:strict_dns`, `dns_refresh_ms:<ms>`, `dns_family:<family>` | [Find servers by DNS](#find-servers-by-dns) |
| `health_check:<check>`, `healthy_panic_threshold:<percent>` | [Check that servers are up](#active-health-checks) |
| `connect_timeout_ms:<ms>` | [When a server fails](#when-a-server-fails) |

**A route** is its conditions, ` -> `, its clusters with their weights or [its own answer](#answer-without-a-server),
and its settings. A value with spaces goes in
double quotes, with each quote in it doubled: `header:X-Note="say ""hi"" -> now"`.

### Settings of one route

After the clusters, a route can have its own settings: `'prefix:/slow -> api retry_on:5xx num_retries:2'`.

| Setting | Java | What it does |
|---|---|---|
| `retry_on:5xx,reset` | `retryPolicy(...)` | sends failed requests again, with this route's [policy](upstream-resilience.md#retry-policy) and not the proxy's |
| `num_retries:2`, `per_try_timeout_ms:500`, `retriable_status_codes:409,429` | `retryPolicy(...)` | details of that policy; they need `retry_on` |
| `jwt:<provider>` | `jwt(...)` | asks for a [JSON Web Token](jwt.md) |
| `max_stream_duration_ms:30000` | `maxStreamDuration(...)` | how long an exchange may last; `0` for no limit |
| `hash_policy:<policy>` | `hashPolicy(...)` | what [balancing by hash](#balancing-by-hash) looks at |

A route may also [change what it sends on](#change-requests-on-their-way).

For no retries on a route, use `retry_on` with `num_retries:0`. A filter's or script's own `retryPolicy()` and
`maxStreamDuration()` come first.

<details markdown>
<summary>How route settings combine, and bodies of retried requests</summary>

- A route's retry policy takes the defaults for what you leave out. It keeps only the proxy's `--retry-budget`.
- `max_stream_duration_ms` replaces the protocol's `max_stream_duration`. It counts from the request's start. If it runs
  out while a retry waits, the answer is `408`.
- A request that a filter sends to another route, or off the routes, gets the time limit of where it goes.
- Milliseconds go up to 9223372036854.
- A policy built in Java may also set a backoff, a budget, `retry_non_idempotent` and `max_replay_bytes`. The admin's
  config dump does not show those.
- To send a body again, the proxy reads it first. The route is chosen as the request arrives. If a filter then moves it
  to another route, a body already streaming is not sent again.
- A body read whole, for a retry or for filters (`getMaximumRequestBufferSizeInBytes`), goes on with a
  `Content-Length`. It has no `Expect` or `Transfer-Encoding`, though routes can still match them.

</details>

### Combining with other options

- **Routes make the proxy a reverse proxy**: no `--mode` is needed. It does not start with a single `--reverse` server,
  a relay, an agent, SOCKS, CONNECT-UDP or transparent QUIC as well.
- **With the [cache](caching.md)**, a response from one of a route's clusters answers for all of them. Routes by header
  do not start with a cache, as it knows only URLs. It knows the client's, not rewritten ones.
- **With `--config`**, a `--reverse-cluster` replaces the file's cluster of that name. Any `--reverse-route` replaces
  all the file's routes.

<details markdown>
<summary>Errors, warnings and reserved names</summary>

- A route to an unknown cluster is an error, and so are clusters without any route. A cluster no route names is a
  warning.
- `h2c` clusters need HTTP/2 to servers: the proxy does not start with `--no-http2-upstream`.
- The names `direct`, `cache`, `replay`, `chained_proxy` and `other` are taken.
- `--mode` or `--reverse` drops the file's routes and clusters. `--mode regular` does only that.
- A cluster of the file that is dropped or replaced is not read, so a mistake in it does no harm.
- A key that looks like a route's but is not (`reverse-route.1`, `reverse_routes.1`, `reverse_cluster`) is an error.
  Other keys, such as `reverse_route_table`, are left alone.

</details>

<a id="the-upstream-is-allowed-anything-else-is-judged"></a>

## Which addresses it may reach

The servers you configure may be internal: `http://127.0.0.1:8080` works without `--allow-internal`. Only exactly those
`host:port` pairs are allowed, and never instance metadata addresses.

**A request that a filter or script sends elsewhere** is judged by the whole [destination
policy](../security.md#which-servers-clients-can-reach-ssrf). Another port on loopback, or `169.254.169.254`, gets
`403`.

The proxy refuses its own listener or admin address as a server: at startup when you give the port, else with `403`.

## Path normalization

**A rule on a path can be passed by writing the path another way.** A filter that checks for `/admin` does not see it in
`/a/../admin`, `/%61dmin`, `//admin` or `/admin%2Fusers`, but your server may. So a reverse proxy and a
[relay](reverse-tunnels.md) rewrite paths to one spelling, and refuse escaped slashes. This runs before routing, passwords,
filters and scripts, and the server gets the rewritten path.

| What it does | Turn it off with | Java |
|---|---|---|
| `/a/../%61dmin` becomes `/admin` | `--no-normalize-path`, `normalize_path=false` | `withNormalizePath(false)` |
| `//a///b` becomes `/a/b` | `--no-merge-slashes`, `merge_slashes=false` | `withMergeSlashes(false)` |
| `%2F` and `%5C` get `400` | `--path-with-escaped-slashes keep`, `path_with_escaped_slashes_action` | `withPathWithEscapedSlashesAction(...)` |

**Merged slashes change a URL inside a path**, `/proxy/http://x.test/` to `/proxy/http:/x.test/`, and names in object stores
that have `//` in them. If the path is signed, the signature fails. Use `--no-merge-slashes` for such a server.

**If your server needs escaped slashes** (package names such as `@scope%2fname`, project paths such as `group%2Fproject`), use
`keep`. Turning any of them off logs [a warning](../security.md#settings-that-weaken-a-protection).

A forward proxy does none of this by default ([why](../security.md#paths-that-hide-from-your-rules)). `--normalize-path` and
`--merge-slashes` turn it on there. In Envoy all are off by default.

| Escaped slashes | Java: `PathWithEscapedSlashesAction` | The request |
|---|---|---|
| `keep`, the default of a forward proxy | `KEEP_UNCHANGED` | goes on as it is |
| `reject`, the default of a reverse proxy | `REJECT_REQUEST` | gets `400` |
| `redirect` | `UNESCAPE_AND_REDIRECT` | gets `307` to the path with real slashes, but one at the start: `//host` would lead to another site |
| `unescape` | `UNESCAPE_AND_FORWARD` | goes on with real slashes; do not use it when a later hop controls access by path |

**Without these settings,** `--block-list` still refuses every spelling, and other URL rules (`~u`) remove dot segments. Your
own filters and scripts see the path as sent. Let them decide by `HttpUtil.normalizedPath(request)`, or
[`req.normalized_path`](../reference/starlark-api.md#paths-to-decide-by).

<details markdown>
<summary>Exactly what is rewritten</summary>

- Escaped slashes come first, then dot segments, then runs of slashes. The query, scheme and host never change.
- Escapes of letters, digits and `-._~` are decoded, `%2E` too. Other escapes stay, in upper case.
- A segment of parameters alone goes, unless it is the last: `/;x/admin` is `/admin`, and `/app/;jsessionid=1` stays.
- `;x=1` after a name stays. A server that drops it reads `/admin;x=1` as `/admin`, so let a rule cover `/admin;` too.
- `/public/..;jsessionid=1/admin` becomes `/admin`: a dot segment goes with its parameters. `%2E%2E;x` counts too,
  unlike in Envoy.
- With `normalize_path`, a backslash is a slash, so `/public/..\admin` is `/admin`. A path with `%00` gets `400`.
- `/../../admin` is `/admin`.
- It applies to HTTP/1, HTTP/2 and HTTP/3, to `/path` and `http://host/path`, and inside intercepted sessions. `CONNECT`
  and `OPTIONS *` are left alone.
- [Malformed targets](forward-proxy.md#request-targets), and any with a `#`, get `400` with or without these settings.
  Their details are `invalid_request_target`.
- **Not made one:** double escapes (`%252F`), overlong UTF-8 (`%C0%AF`), upper and lower case (`/Admin`), and a dot or slash at
  the end (`/admin.`, `/admin/`). If your server reads two of them as one, let your rules cover both.
- A URL in a header is not rewritten: WebDAV's `Destination` names a path that your rules do not see. If your server takes
  `COPY` or `MOVE`, let a rule look at that header too.
- Trackers see the path as sent, in `requestReceivedFromClient` and the `FlowRecord`.
- Refused requests count in `downstream_rq_failed_path_normalization`, redirected ones in
  `downstream_rq_redirected_with_normalized_path` ([Stats](../reference/stats.md)). Both have the details
  `path_normalization_failed`, and no filter sees them.

</details>

## Header names with underscores

Some servers read `X_User` as `X-User`, so a client could pass your rules on `X-User` with the other name. A reverse proxy and
a relay remove such headers from requests. If your server needs them, use `--headers-with-underscores allow`
([Security](../security.md#header-names-with-underscores)). That logs a warning.
