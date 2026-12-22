# Reverse proxy

Serve one upstream server, over HTTP, HTTPS, HTTP/2, HTTP/3 or raw TCP, so that clients talk to
MicroProxy as if it were that server. Use this page to put MicroProxy in front of a backend; HTTP/3
to clients is described in [Serving HTTP/3 in reverse
mode](http3.md#serving-http3-in-reverse-mode).

Requests can also be spread over several upstreams, by host, path and header: see [Several
upstreams](#several-upstreams-routes-and-clusters).

A backend that accepts no inbound connections can be served through a relay instead, by an agent
that dials out to it: see [Reverse tunnels](reverse-tunnels.md).

## Reverse proxy mode

`--mode reverse:https://example.com` (or `--reverse https://example.com`,
`withReverseProxy("https://example.com")`, `mode=reverse:https://example.com`) makes the proxy a
server for one upstream, in mitmproxy's specification syntax: `[scheme://]host[:port]`, the
scheme `https` by default, the port 443 for `https` and 80 for `http` and `h2c`.

- Every request goes to the upstream, whatever it names. Origin-form requests (`GET /path`) are
  accepted, and absolute-form ones are made origin-form. As in an intercepted session, a filter
  that gives a request an absolute URI of its own (`MapRemote`, a script assigning `req.uri`)
  sends it to that URI's server instead.
- **The client never picks the server.** Nothing a client sends chooses where its request goes,
  so a reverse proxy cannot be used to reach other hosts (server-side request forgery): an
  absolute-form URI (`GET http://127.0.0.1:6379/`) is made origin-form for the upstream before
  any filter sees it, as mitmproxy's reverse mode sets the upstream's address on every request,
  and its authority survives only as the `Host` that `--keep-host-header` keeps; an HTTP/2
  `:authority` chooses nothing either; and `CONNECT` is refused with `400`, with or without a
  MITM manager, as mitmproxy refuses it outside its regular and upstream modes. Only filters and
  scripts may send a request elsewhere: an absolute URI that a filter sets is followed, the one
  the client sent never is.
- A target in no form a request may have is answered `400` before path normalization, authentication
  and the filters ([Request targets](forward-proxy.md#request-targets)). A filter that edits the path of
  the URL it sees (`http://host/path`) leaves the request with the upstream; only a server it names
  itself is where the request goes instead.
- `Host` is set to the upstream's (`example.com`, with the port unless it is the scheme's
  default) before any filter sees the request, unless `--keep-host-header` (`keep_host_header`,
  `withKeepHostHeader(true)`) keeps the client's. Either way the `Host` is only what the upstream
  is told: the connection, the TLS server name and the certificate name are the upstream's, and
  every request on a client's connection is routed on its own (HTTP/1.1 keep-alive, HTTP/2
  streams).
- `https://` upstreams are reached over TLS, validated with the MITM manager's server context
  when one is configured (`--mitm-trust-all` works too) and the JVM's trust store otherwise, and
  over HTTP/2 when the upstream offers it (unless `--no-http2-upstream`). `http://` upstreams get plain HTTP.
  An upstream named by its IP address (`reverse:https://10.0.0.7`) gets no SNI and its
  certificate is checked against that address; a filter's `proxyToServerTlsIdentity` can send the
  service's name and check the certificate against it instead
  ([Server name and verification host](mitm.md#server-name-and-verification-host)).
- `h2c://host[:port]` speaks HTTP/2 with prior knowledge (RFC 9113 section 3.3) to the upstream
  over plain TCP, as a cleartext gRPC server or an `h2c` sidecar expects
  (`--mode reverse:h2c://127.0.0.1:50051`, `withReverseProxy("h2c://127.0.0.1:50051")`).
  Requests share one connection as streams up to the upstream's `SETTINGS_MAX_CONCURRENT_STREAMS`,
  carry `:scheme http`, and keep their trailers, so gRPC works through it. With the shared pool
  on, the connections count against its per-host and total limits as an `http://` upstream's do. There is no
  negotiation and no fallback: an upstream that does not answer the preface with HTTP/2 fails the
  request with `502`. A WebSocket goes as an extended `CONNECT` stream (RFC 8441), so the upstream
  must send `SETTINGS_ENABLE_CONNECT_PROTOCOL`; otherwise it gets `502` too. HTTP/2 to servers
  must be on (the default; the proxy refuses to start with `--no-http2-upstream`). Clients reach
  the proxy over whatever its listener serves: for gRPC clients in cleartext, add
  `--http2-cleartext` (see [h2c to a reverse proxy's upstream](http2.md#h2c-to-a-reverse-proxys-upstream)).
- `tcp://host:port` relays each client connection to the upstream as raw bytes.
- With a TLS listener (`withSslContextSource`, `--listener-keystore`), the proxy terminates TLS,
  and serves HTTP/2 to clients that offer it (unless `--no-http2`). With `--http3`, it serves HTTP/3 on
  the UDP port with the same number, and advertises it with `Alt-Svc` (see
  [HTTP/3 and QUIC](http3.md)); with `--http3-upstream`, it speaks HTTP/3 to an upstream
  that offers it.
- Filters, scripts, the cache, logging and failure answers work as for any request.

## Several upstreams: routes and clusters

`withReverseRoutes` (`--reverse-cluster` and `--reverse-route`) serves several upstreams instead of
one. Each request takes the first route that matches it, which names one or more clusters; the
cluster picks one of its endpoints.

```java
UpstreamCluster api = UpstreamCluster.builder("api", "http")
        .endpoint("10.0.0.1", 8080)
        .endpoint("10.0.0.2", 8080)
        .loadBalancing(UpstreamCluster.LoadBalancing.LEAST_REQUEST)
        .build();
UpstreamCluster canary = UpstreamCluster.builder("api-canary", "http").endpoint("10.0.1.1", 8080).build();
UpstreamCluster site = UpstreamCluster.builder("site", "https").endpoint("site.internal", 443).build();

MicroProxy.bootstrap().withPort(8080)
        .withReverseRoutes(ReverseRoutes.of(
                ReverseRoutes.route().header("X-Env", "canary").pathPrefix("/api").to(canary),
                ReverseRoutes.route().pathPrefix("/api").to(api, 95).to(canary, 5),
                ReverseRoutes.route().to(site)))
        .start();
```

The same on the command line, with a fourth route added:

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

and in a properties file, where a backslash is written twice:

```properties
reverse_cluster.api = http://10.0.0.1:8080,10.0.0.2:8080 balance:least_request
reverse_cluster.api-canary = http://10.0.1.1:8080
reverse_cluster.site = https://site.internal:443
reverse_route.1 = prefix:/api header:X-Env=canary -> api-canary
reverse_route.2 = prefix:/api -> api*95, api-canary*5
reverse_route.3 = regex:"/old%20(one|two)\\.[a-z]{2,4}" -> site
reverse_route.4 = any -> site
```

[Writing clusters and routes](#writing-clusters-and-routes) has the rules of both.

What [reverse proxy mode](#reverse-proxy-mode) says of one upstream holds for each endpoint:
how `http`, `https` and `h2c` are spoken, that the client never names the server, that a filter's
absolute URI goes to that URI's server. The differences:

**Routes** match on any combination of these; every condition given must hold:

| condition | matches |
|---|---|
| `host("api.example.com")` | the `Host` (`:authority`), without its port or a final dot, in any case |
| `pathPrefix("/api")` | `/api` and everything below it, by whole segments: not `/apis` |
| `path("/status")` | that whole path |
| `pathRegex("/users/[0-9]++")` | a whole path, by a Java regular expression |
| `header("X-Env", "canary")` | exactly one `X-Env` field, with that value; `header("X-Env")`, any |

- Routes run after `clientToProxyRequest` filters and scripts, so one can steer a request by
  setting a header. A client can send that header too: the filter should remove or overwrite it.
- Filters see the client's `Host`. It is replaced by the endpoint's once one is picked, unless
  `withKeepHostHeader(true)` keeps it.
- A request no route matches gets `502` with the `NR` flag; a last route without conditions catches
  the rest. A request that names two different hosts gets `400`.
- A request draws one of its route's clusters at random by weight; a weight of 0 sends none.

**Paths** are matched without the query and normalized: `/x/../admin` and `/%61dmin` are `/admin`.
When any route looks at the path, the normalized one is what the endpoint gets. A path that would
take another route if its `%2F`, `%5C` or backslashes were slashes gets `400`, since the server may
read it so. Runs of slashes and `..;x` segments are not resolved:
turn on [path normalization](#path-normalization) when access depends on paths.

A target with another scheme, or that is not a path, or that has a `#`, gets `400`, whatever the
routes look at: `GET ftp://host/admin`, `GET admin/users`, `GET /admin#x`, or an HTTP/2 or HTTP/3
`:path` like those. It would pass by the routes that look at paths, while a server may read a path
out of it. An `http://`, `https://`, `ws://` or `wss://` URI is made a path first, `/` when it has
none. `OPTIONS *`, also written as `OPTIONS http://host`, goes to the first matching route that looks
at no path.

Routes see the request as the `clientToProxyRequest` filters leave it. What `proxyToServerRequest` and
later hooks change is not routed again.

**Regular expressions** run on paths that clients choose, and Java's engine backtracks. A match
that looks at more than a million characters, or runs out of stack, is given up and the request
gets `400`, so one request costs a bounded time; still, prefer prefixes, and possessive quantifiers
(`++`) over nested repetition.

**Load balancing** considers the endpoints in service:

| policy | picks |
|---|---|
| `ROUND_ROBIN` (default) | each in turn, as often as its weight says, spread evenly |
| `LEAST_REQUEST` | of two drawn at random by weight, the one with fewer requests in progress for its weight |
| `RANDOM` | one at random by weight |
| `RING_HASH` | by the request's hash, on a ring of points ([Balancing by hash](#balancing-by-hash)) |
| `MAGLEV` | by the request's hash, in a Maglev table ([Balancing by hash](#balancing-by-hash)) |

Requests in progress are this proxy's own, WebSockets included until they close.

- **Retries.** A request the [retry policy](upstream-resilience.md), its route's or the proxy's, sends
  again goes to an endpoint it has not tried, if one is in service, in the same cluster. Without a retry policy, a failed
  connection is the request's failure (`502`): it does not move on by itself.
- **Outlier detection.** An ejected endpoint is passed over; with all of them ejected the request
  gets `503` with the `UH` flag. `max_ejection_percent` is of the cluster's endpoints: at
  the default 10, a cluster of fewer than ten ejects none.
- Circuit breakers, outlier detection and connection pools know an endpoint by its `host:port`, so
  two clusters that list the same one share its state. A cluster can also have
  [circuit breakers of its own](upstream-resilience.md#a-reverse-proxys-clusters), across its
  endpoints.
- **Stats** count by cluster name: a request's in the cluster it was routed to
  (`cluster.api.upstream_rq_total`), a connection's in the cluster whose request opened it
  (`cluster.api.upstream_cx_total`), even when a request routed to another cluster that lists the
  same endpoint reuses it from the pool. Outlier detection's stats are still by endpoint
  (`cluster.direct.outlier_detection.*`, or the endpoint's with `--stats-per-host`). Two clusters
  whose names differ only by `.` and `_` are refused, since a dot is `_` in a stats name; with
  `--stats-per-host`, a cluster named like an endpoint's stats (`10_0_0_1_8080`), or like a chained
  proxy's (`<host>_<port>`), shares them.

#### Balancing by hash

A `ring_hash` or `maglev` cluster sends requests with the same hash to the same member, as Envoy's
`RING_HASH` and `MAGLEV`; the route says what the hash is made of, with its hash policies:

```java
UpstreamCluster sessions = UpstreamCluster.builder("sessions", "http")
        .endpoint("10.0.0.1", 8080).endpoint("10.0.0.2", 8080).endpoint("10.0.0.3", 8080)
        .loadBalancing(UpstreamCluster.LoadBalancing.MAGLEV)
        .build();
ReverseRoutes.route().pathPrefix("/app").to(sessions)
        .hashPolicy(HashPolicy.header("X-User").asTerminal(), HashPolicy.sourceIp());
```

```bash
--reverse-cluster 'sessions=http://10.0.0.1:8080,10.0.0.2:8080,10.0.0.3:8080 balance:maglev'
--reverse-route 'prefix:/app -> sessions hash_policy:header=X-User;terminal hash_policy:source_ip'
```

| policy | text | hashes |
|---|---|---|
| `HashPolicy.header(name)` | `header=<name>` | the header's values; several are sorted and joined, as Envoy does |
| `HashPolicy.cookie(name)` | `cookie=<name>` | the cookie's value |
| `HashPolicy.cookie(name, ttl, path)` | `cookie=<name>;ttl_ms=<ms>[;path=<path>]` | the cookie's value; a request without it is given one ([below](#a-cookie-the-proxy-gives)) |
| `HashPolicy.sourceIp()` | `source_ip` | the client's address, as the access log and the rate limiter take it: from the PROXY protocol or trusted proxies when those are set |
| `HashPolicy.queryParameter(name)` | `query_parameter=<name>` | the parameter's first value, as the target has it (not decoded) |

- **Combining.** The policies are tried in order. Each one that finds its value hashes it (xxHash64),
  and the hash so far is rotated left by one bit and XORed with it, as in Envoy. A policy that finds
  no value adds nothing; an empty cookie is none, and the next cookie of its name is taken (an empty
  header or query parameter is a value, and hashed). Once there is a hash, `;terminal`
  (`asTerminal()`) ends the list, whether that policy found its value or one before it did (Envoy's
  `hash_policy.cc`).
- **No hash.** A request for which no policy finds a value goes to a member drawn at random by
  weight, and counts in `lb_hash_random`.
- **Routes.** A route with hash policies needs at least one cluster that balances by hash, or it is
  refused. In a route split between clusters by weight, the policies serve only the clusters that
  balance by hash; the others pick as they always do.
- **Ring hash.** Each member has points on a ring by its share of the weights, the least weight at
  least its share of `minimum_ring_size` points (1024 by default), all of them at most
  `maximum_ring_size` (1048576 by default, up to 8388608). A point is the xxHash64 of
  `<host>:<port>_<n>`, and a request goes to the first point at or after its hash. The points are
  counted as Envoy counts them, but in exact integer arithmetic (Envoy's doubles can give the least
  weight a point more than its share, or the ring one point over the maximum), and a member whose
  share comes to no point gets one while the maximum has room for every member. A member that
  leaves moves its own requests; the others keep theirs, but for some that land on the points
  they gain when the least share grows. Each point takes 8 bytes (twice that while the ring is
  built).
- **Maglev.** Each member fills its share of a table of `maglev_table_size` entries (65537 by
  default; a prime, at most 5000011) along its own permutation, as Envoy builds it; a request goes to
  entry `hash mod size`. One lookup per request, and a member that leaves moves few requests of the
  others. Each entry takes 4 bytes. Envoy advises a table at least a hundred times the members,
  which keeps their shares within about a percent of their weights. The table is built in the
  order Envoy's turns fill it, but by events, so that building it takes time by its size, not by
  its size times the members.
- **Room.** A static cluster's endpoints must fit: no more than `maximum_ring_size`, or than
  `maglev_table_size`, or it is refused. A `strict_dns` cluster's names may answer more addresses
  than that; then those beyond the room take no request, and a warning is logged.
- **Members that cannot take it.** The table is built when the members change (a `strict_dns`
  answer), not when one fails a health check or is ejected, so a request's member stays its member:
  when it is unhealthy, ejected or already tried by a retry, the request goes to another chosen by
  the same hash among those that can take it (weighted rendezvous hashing), and counts in
  `lb_hash_walked`. Requests with the same hash go to the same other member, and back to theirs
  when it returns. Envoy walks the ring or rebuilds the table instead.
- **Stats.** `cluster.<name>.ring_hash_lb.size`, `.min_hashes_per_host` and
  `.max_hashes_per_host` for a ring; `cluster.<name>.maglev_lb.min_entries_per_host` and
  `.max_entries_per_host` for Maglev; and `lb_hash_random` and `lb_hash_walked` for both. The admin's
  `/config_dump` gives the cluster's `ring_hash_lb_config` or `maglev_lb_config`.
- **Unlike Envoy.** `maximum_ring_size` is 1048576 unless given (Envoy's is 8388608), so that a ring
  takes at most 8 MiB by default; there is no `hash_function` choice (xxHash64 only), no
  `use_hostname_for_hashing`, no `hash_balance_factor`, and no filter state or connection policies.

##### A cookie the proxy gives

With a time to live, a cookie policy gives a request that lacks the cookie a new one: 128 random
bits, base64url-encoded. The request is hashed on it, and the server's response gets
`Set-Cookie: <name>=<value>; Max-Age=<seconds>; Path=<path>; HttpOnly`, the path `/` unless given,
with `; Secure` when the client's connection is TLS (HTTP/3 included). A request whose cookie is
empty is given one too. A response that sets a cookie of that name itself gets no other, the
server's being the one the client keeps. A route has at most one policy that gives a cookie. The client's next requests send it back and keep to the same member.
The time is whole seconds, 1 to 2147483647. Envoy derives the value from the client's address
instead; a random value keeps clients behind one address apart. The cookie is added after the
filters, the last of them (`proxyToClientResponse`) included, so that none of them, the [HTTP cache](caching.md) included, sees it or keeps it for
other clients; a response the proxy makes without a server's (an error) gets none.

**DNS discovery.** By default a cluster's endpoints are fixed, and a name is looked up when a
connection is made. With `discovery:strict_dns` (`UpstreamCluster.Discovery.STRICT_DNS`), as
Envoy's `STRICT_DNS`, the proxy looks each name up in the background, and every address it answers
is a member of the cluster, on the endpoint's port and with the endpoint's weight: a name with three
addresses gets three times the share of a name with one.

```bash
--reverse-cluster 'web=https://web.internal:8443,backup.internal:8443 discovery:strict_dns dns_refresh_ms:10000'
```

- **Refresh.** The names are looked up every `dns_refresh_ms` (5000 by default, 500 to 86400000),
  each wait up to a tenth longer at random. The interval is fixed: the answers' TTLs are not read,
  and the resolver's cache (the JDK's `networkaddress.cache.ttl`, 30 seconds by default, or the
  [DNSSEC resolver](dnssec.md)'s, which follows the TTLs) may answer from what it has. The DNSSEC
  resolver is asked for the records the family uses: the `A` ones for `v4_only`, the `AAAA` ones
  for `v6_only`, and both for the others. When both are asked for and one query gets no answer (a
  timeout, a server failure) while the other has addresses, those are taken, as insecure and not
  cached; a bogus answer of either still fails the lookup. Lookups run on at most
  four threads of their own, never on a request's, and a cluster has at most one in progress.
- **Families.** `dns_family` is `v4_preferred` (the default: the IPv4 addresses if there are any,
  else the IPv6 ones), `auto` (the reverse, Envoy's default), `v4_only`, `v6_only` or `all`. The
  default differs from Envoy's so that a host whose names have IPv6 addresses it has no route to
  does not get members it cannot reach.
- **Members.** A member is known by its `address:port` to circuit breakers, outlier detection,
  stats and the connection pool, but its requests carry the endpoint's name: as the `Host`, as the
  TLS server name, and as the name the certificate is checked against; a retry on another member
  carries that member's name. An address two names answer is one member, with their weights added
  and the first name's. A cluster takes at most 256 members, the lowest addresses.
- **Changes.** A lookup that answers the same addresses changes nothing. A member that leaves is
  picked no more: the requests in progress to it finish, a retry goes to the members of the time,
  and, unless another cluster still has it, its idle connections are closed (pooled, kept for a
  client, an HTTP/2 or HTTP/3 client's streams included, or HTTP/2 ones) and the others once they
  are done: an HTTP/2 connection takes no new streams. So is a connection made to it as it left.
  (HTTP/3 to servers is not used for a member: its requests carry the name as their TLS identity,
  and `--http3-upstream` is used only without one.)
  What outlier detection knows of it stays until it expires.
  A name that leaves an address another name keeps (in any cluster) takes its connections there
  with it: they were made with its TLS identity. Names are compared as TLS has them, in lower case
  and without a trailing dot.
  Two cases are not covered. A connection whose handshake ends after the sweep for a name that
  just left its address is kept until normal cleanup closes it, which for a connection a client
  owns can be the client's lifetime unless a maximum lifetime is set: that late check looks at the
  address only. And a static route to the same address with the same TLS name as a departing
  member can have its connections retired with the member's (idle ones close at once, in-use ones
  when their exchange ends), which costs it a reconnect.
- **Failures.** A name that fails, or answers no address of the family, keeps what it answered
  last, and is looked up again after one second, then two, doubling up to the refresh interval.
  The proxy starts once the first lookups end, or after five seconds; a cluster whose names have
  not answered yet has no members, and its requests get `503` with the `UH` flag until they do.
  `cluster.<name>.update_attempt`, `update_success`, `update_failure` and `update_no_rebuild` count
  the lookups, `cluster.<name>.membership_total` is the members, and `/clusters` lists them with
  the last failure, in the cluster's one entry (`<name>::discovery::strict_dns`).
- **Destination policy.** Each address is judged when it is looked up and again when a connection
  is made, as an address of the operator's own upstream: internal addresses are allowed, instance
  metadata addresses are not, and, unlike the name the operator wrote, the
  [denylist](../security.md#which-servers-clients-can-reach-ssrf) applies to the addresses it
  answers. An address that is the proxy's own listener is no member either. An address refused at
  the lookup is not judged again while its name keeps answering it, so it is counted and logged
  once; the check at the connect is made every time.

#### Active health checks

A cluster with `health_check:` has its members checked every interval, and a member whose checks
fail takes no requests until they pass again, as in Envoy's active health checking:

```bash
--reverse-cluster 'web=http://10.0.0.1:8080,10.0.0.2:8080 health_check:type=http,path=/healthz,expected_statuses=200-299'
--reverse-cluster 'cache=http://10.0.0.5:6379 health_check:type=tcp,send=50494e470d0a,receive=2b504f4e47'
--reverse-cluster 'api=h2c://10.0.0.7:50051 health_check:type=grpc,service_name=pkg.v1.Orders'
```

The check is `type=http`, `type=tcp` or `type=grpc` first, then settings separated by commas, with
no white space. A `grpc` check needs a cluster whose members speak HTTP/2: `h2c` or `https`.

| setting | meaning | default |
|---|---|---|
| `path` | an HTTP check's path and query, from `/`, with no `,` (write `%2C`); required | |
| `host` | an HTTP check's `Host` | the member's (its name for a `strict_dns` member) |
| `expected_statuses` | the statuses that pass, ranges or single statuses separated by `;`, each range including both ends (`200-299;304`); at most 16 | `200` |
| `send` | a TCP check's bytes to send once connected, in hexadecimal | nothing |
| `receive` | the blocks of bytes a TCP check's answer must hold, in that order, in hexadecimal, separated by `;` | none: the connection is enough |
| `interval_ms` | the time between a member's checks, 100 to 3600000 | 5000 |
| `timeout_ms` | how long a check waits for its answer, at most the interval | 1000 |
| `unhealthy_threshold` | the failures in a row that make a healthy member unhealthy, 1 to 1000 | 3 |
| `healthy_threshold` | the passes in a row that make an unhealthy member healthy, 1 to 1000 | 2 |
| `uneject` | whether a passing check ends the member's [outlier ejection](upstream-resilience.md#outlier-detection), `true` or `false` | `true` |
| `service_name` | the service a gRPC check asks about, 1 to 1024 visible ASCII characters with no `,` | the empty name: the whole server |
| `authority` | a gRPC check's `:authority` | the member's (its name for a `strict_dns` member) |
| `sni` | an `https` cluster's checks' TLS server name, and the name the certificate is checked against | the member's: its name for a `strict_dns` member, else its host |

- **Starting.** Every member is checked once before the proxy takes requests, for at most five
  seconds in all; then every interval, the first at a random point within it, and each wait up to
  a tenth longer at random. A member not checked yet takes no requests, and one pass makes it
  healthy; after a failed first check it needs `healthy_threshold` passes. The HTTP/3 listener,
  like the TCP one, takes connections only once that first round is over; a member a lookup puts
  in place of another meanwhile is waited for too, within the same time. A member a `strict_dns`
  name adds is checked at once; one that leaves has its check in progress interrupted (or no
  longer waiting for room) and no more checks, and a check of it that ends anyway changes nothing,
  its ejection included.
- **What a check sends.** An HTTP check is `GET <path>` over a new connection each time, as
  HTTP/1.1, or HTTP/2 to an `h2c` cluster and to an `https` one whose server takes it; over TLS for
  `https`, with the member's name as the TLS server name and as the name its certificate is checked
  against (or `sni`), and with the MITM manager's `configureServerSocket(SSLSocket)` settings. It
  carries only `Host`, `User-Agent: MicroProxy-health-check`, `Accept`, and over HTTP/1.1
  `Connection: close`. It follows no redirect and reads no body. Over HTTP/1.1 it reads the
  answer's whole head, through its blank line, before the status counts: heads longer than 64 KiB
  in all (with each line's CRLF), a version other than `HTTP/1.0` to `HTTP/1.9`, a control
  character in the reason phrase, or a malformed status or field line, fail it. A folded field
  line (obs-fold) goes on the field before it, as the proxy reads a response's head. A check passes only within its timeout:
  an answer that comes after it is a failure. A TCP check of an `https` cluster sends and reads past the TLS handshake, and
  reads at most 64 KiB of the answer. Checks go the way requests go (through a chained proxy if
  there is one), are judged by the destination policy as the operator's own upstream, and use no
  client's credentials, which belong to client traffic only. At most 64 checks run at once; a member
  whose check is still running when the next is due skips it, and the skip is counted. The timeout
  bounds the lookup of a name too (an endpoint given by name in a `static` cluster, a chained
  proxy's name): a resolver that does not answer in time fails the check. The JDK's lookup cannot be
  cut short, so it goes on in the background, once at most for each name, and later checks of the
  name wait for it. At most 32 such lookups run at once in the JVM, over all its proxies, and at
  most 16 for one proxy. While that many hang, checks that need another lookup are skipped and
  counted so, and their members keep the health they had: one that was never checked still takes
  no requests. Members given by address are checked as ever.
- **gRPC checks.** A `grpc` check calls `grpc.health.v1.Health/Check` over a new HTTP/2
  connection each time: with prior knowledge to an `h2c` cluster, and over TLS offering ALPN `h2`
  alone to an `https` one, whose server must choose it. The request is `POST`, with
  `content-type: application/grpc`, `te: trailers` and `User-Agent: MicroProxy-health-check`, and
  its message is `HealthCheckRequest` naming `service_name`. It passes only on `:status` 200, a
  `content-type` of `application/grpc` (with any `+` suffix or parameters), one `grpc-status` in
  the trailers, exactly `0` (in the head only when it ends the stream, a trailers-only answer),
  and one uncompressed `HealthCheckResponse` whose status is `SERVING`. `NOT_SERVING`,
  `SERVICE_UNKNOWN` and `UNKNOWN` (or no status) fail it, and the failure names the status; so does
  any other `grpc-status`, such as `12` (`UNIMPLEMENTED`) from a server without the health service,
  whose failure is `grpc-status <n>` and the `grpc-message`; and so does a `grpc-status` 0 with a
  `grpc-status-details-bin` that is not empty, in the head or the trailers: the details of an
  error there is not. A `content-type` with a `,` outside a quoted string (two values in one
  field) is not gRPC's. A reset stream, a `GOAWAY` that leaves
  the call out, answers without trailers or with more than one message, a `grpc-status` given
  twice, in a head the trailers follow or in an interim one, or not in digits (`+0`), more than
  one `content-type`, a head or trailers HTTP/2
  calls malformed (a second `:status`, a pseudo-header in trailers), DATA other than its
  `content-length`, a server whose first frame is not its SETTINGS, and DATA past the 65,535-byte
  window the check never opens further (padding counts) fail it as a network failure does. It
  answers the server's PINGs. It reads at most 16 KiB of messages, 256 KiB of frames in all
  (frames of unknown types included) and 64 KiB of each field block, and no frame once its
  timeout has passed. Its HTTP/2 needs the `http2-codec` module: without it on the class path, a
  cluster with a gRPC check keeps the proxy from starting.
- **Names.** A check goes to the member as it is when the check starts: when another `strict_dns`
  name comes to answer a member's address, the address keeps its health and its checks carry that
  name.
- **Panic.** When fewer than `healthy_panic_threshold` percent of a cluster's members are healthy
  (50 by default, 0 to 100), health is set aside and every member not ejected takes requests, as
  in Envoy; each such pick counts in `lb_healthy_panic` (a request that finds no member in
  service is no pick). With `healthy_panic_threshold:0` a cluster with no healthy member answers
  `503`. A request sent again because its kept connection turned out to be closed goes to another
  member if its own has become unhealthy since it was picked, as if it had left, unless the
  cluster is in panic.
- **Stats.** `cluster.<name>.health_check.attempt`, `.success`, `.failure`, `.network_failure`
  (no connection or no answer in time) count the checks made, and `.skipped` those that were not;
  `health_check.healthy` and
  `membership_healthy` give the healthy members, `membership_total` all of them. The admin's
  `/clusters` gives each member's `health_flags` (`healthy`, `/failed_active_hc`, and
  `/pending_active_hc` before its first check) and `last_health_check_failure`, which the text
  form writes on one line (a line break as `\n`, a backslash as `\\`, other control characters
  as `\u` and four hex digits); `/config_dump` gives the check.
- **Unlike Envoy.** A check opens a new connection each time, where Envoy keeps one
  (`reuse_connection`); status ranges include both ends, where Envoy's exclude the end; and the
  settings are fewer: no `no_traffic_interval`, no event log. A gRPC check needs no HTTP/2 setting
  of the cluster's: its `h2c` or `https` scheme is enough.

### Writing clusters and routes

Each `--reverse-cluster` (`reverse_cluster.<name>`) gives one cluster, and each `--reverse-route`
(`reverse_route.<n>`) one route.

**A cluster** is `<name>=<scheme>://<host>:<port>[*<weight>][,<host>:<port>[*<weight>]...]
[balance:<policy>] [discovery:<discovery>] [dns_refresh_ms:<ms>] [dns_family:<family>]
[health_check:<check>] [healthy_panic_threshold:<percent>] [minimum_ring_size:<n>]
[maximum_ring_size:<n>] [maglev_table_size:<prime>]`. The scheme
is `http`, `https` or `h2c`, for all the endpoints; every endpoint has a port, and an IPv6 address
is in brackets (`[fd00::2]:8080`). The policy is `round_robin`, `least_request`, `random`,
`ring_hash` or `maglev`; only `ring_hash` has the ring sizes and only `maglev` the table size
([Balancing by hash](#balancing-by-hash)). The
discovery is `static` or `strict_dns`, and only a `strict_dns` cluster has the other two ([DNS
discovery](#several-upstreams-routes-and-clusters)). The check and the threshold are described in
[Active health checks](#active-health-checks); the threshold needs a check. The property has the name in its key,
`reverse_cluster.<name>`, and the rest as its value. The names `direct`, `cache`, `replay`,
`chained_proxy` and `other` are the proxy's own stats clusters and are refused, in any case and
with `.` for `_`. After the endpoints, `connect_timeout_ms:<ms>` gives the cluster's endpoints
their own connect timeout, instead of `--connect-timeout`'s (Envoy's cluster `connect_timeout`);
a filter's `proxyToServerConnectTimeout()` still comes first.

**A route** is its conditions, ` -> `, and its clusters with their weights, separated by commas:

| text | the Java condition |
|---|---|
| `host:api.example.com` | `host("api.example.com")` |
| `prefix:/api` | `pathPrefix("/api")` |
| `path:/status` | `path("/status")` |
| `regex:/users/[0-9]++` | `pathRegex("/users/[0-9]++")` |
| `header:X-Env=canary`, `header:X-Env` | `header("X-Env", "canary")`, `header("X-Env")` |
| `any`, alone | none: every request |

- After the clusters, a route may have settings of its own, as Envoy's per-route ones:

  | text | the Java setting |
  |---|---|
  | `retry_on:5xx,reset`, `num_retries:2`, `per_try_timeout_ms:500`, `retriable_status_codes:409,429` | `retryPolicy(...)` |
  | `max_stream_duration_ms:30000`, `0` for no limit | `maxStreamDuration(...)` |

  A route's retry settings need `retry_on`: the others alone would give it a policy that retries
  nothing (for no retries on the route, `retry_on` with `num_retries:0`). They give the route a
  retry policy of its own, with Envoy's defaults for the ones left out, which replaces the proxy's
  (`--retry-on` and the rest) for its requests; only the proxy policy's `--retry-budget` carries
  over to a route policy without one. The duration limit replaces the client protocol's
  `max_stream_duration` for the route's exchanges and still counts from the request's start, over a
  body read ahead too. A request a `clientToProxyRequest` filter sends from a route with a limit to
  one without, or to an absolute URI off the routes, has the protocol's limit again. Both settings'
  milliseconds go up to 9223372036854. A route built in Java may have a policy with a
  backoff, a budget, `retry_non_idempotent` or `max_replay_bytes`: its text, as the admin config
  dump shows it, does not have those. A filter's or script's `retryPolicy()` and
  `maxStreamDuration()` for a request come before the route's. A body is read ahead, for the route's
  policy to send it again, only on a route with one, chosen by the request as it arrives: a
  `clientToProxyRequest` filter that sends it to another route leaves the body read or streamed as
  the first route said, and a streamed body is not sent again; with `num_retries:0` it is never read
  ahead. A body read whole for it, or for the filters
  (`getMaximumRequestBufferSizeInBytes`), is sent with its `Content-Length`, without `Expect` or
  `Transfer-Encoding` (the proxy answered `100 Continue` itself); the routes still match those
  fields as the client sent them, unless a filter set one of them to something else. A request the
  routes would refuse (`400`, above) is not read ahead, so it gets its answer without sending its
  body. A duration limit that comes during a retry's backoff ends the wait and the exchange (`408`):
  no attempt follows it. Example: `'prefix:/slow -> api retry_on:5xx num_retries:2
  max_stream_duration_ms:60000'`.
- After the clusters too, `hash_policy:<policy>` tokens, as many as needed and in order, give the
  route's [hash policies](#balancing-by-hash): `any -> web hash_policy:cookie=sid;ttl_ms=3600000`.
- White space separates the conditions and surrounds the arrow. A value that has white space in it,
  or starts with a double quote, goes in double quotes, with the double quotes in it doubled:
  `header:X-Note="say ""hi"" -> now"`. Commas, `=`, `->` and backslashes mean nothing in a value and
  need no quotes.
- On a command line, put each cluster and route in single quotes: to a shell, `>` redirects and `*`
  matches files.
- Routes are tried in the order of their flags, or of the numbers of their properties,
  `reverse_route.<n>`. The numbers may leave gaps (10, 20, 30).
- A route that names a cluster there is none of is an error. A cluster no route names is a warning,
  so that a cluster can stay defined while nothing is sent to it; clusters without any route are an
  error.
- With `--config`, a `--reverse-cluster` replaces the file's cluster of that name and leaves the
  others. Any `--reverse-route` replaces all the file's routes. A `--mode` or `--reverse` drops the
  file's routes and clusters; `--mode regular` does only that. A cluster of the file that is dropped
  or replaced is not read, so a mistake in it does not stop the proxy.
- A key of the file that looks like a route's or a cluster's and is not one (`reverse-route.1`,
  `reverse_routes.1`, `reverse_cluster`) is an error, whatever replaces the file's routes. Keys of
  other things, such as `reverse_route_table`, are left alone.
- Routes make the proxy a reverse proxy without a `--mode`. With another upstream, a relay, an agent
  or SOCKS, from a flag or the file, the proxy does not start.

The proxy does not start with routes and `withReverseProxy`, `withRelay`, `withAgent`, SOCKS,
CONNECT-UDP or transparent QUIC; with an `h2c` cluster and HTTP/2 to servers off; or with a route by
header and the HTTP cache, whose entries are keyed on the URL alone. With other routes and a cache,
a response from one of a route's clusters answers for all of them.

## The upstream is allowed, anything else is judged

The upstream you configure is your own choice, so it needs no `--allow-internal`: a reverse proxy to
`http://127.0.0.1:8080` or `http://backend.internal:8080` works under the proxy's default
[destination policy](../security.md#which-servers-clients-can-reach-ssrf), which denies internal
destinations. Exactly the configured `host:port` is allowed (a name, at any address it resolves to,
except those of instance metadata), and so is each endpoint of a route's clusters (the addresses a
`strict_dns` cluster's names answer too, but for the denylist). A request a filter or script sends
to another destination, such as another port on loopback or `169.254.169.254`, is judged by the
whole policy and gets `403`. An upstream that is the proxy's own listener or admin address is
refused: it fails at startup when the listen port is given, else every request gets `403`.

## Path normalization

A rule on a path prefix (a filter checking `/admin`, a script's `req.path.startswith`, a
`BlockList` entry) sees the path as the client wrote it. A client can write the same path in
other ways: `/a/../admin`, `//admin`, `/admin%2Fusers`. The upstream may resolve those to
`/admin`, which the rule never matched. Three settings, Envoy's, rewrite the path first. They are
applied once, before the health check, reverse-mode routing, authentication, filters and scripts
see the request, and the rewritten path is the one forwarded:

| setting | flag | property | bootstrap | default |
|---|---|---|---|---|
| remove dot segments (RFC 3986 section 5.2.4): `/a/../admin` is `/admin` | `--normalize-path` | `normalize_path` | `withNormalizePath(true)` | off |
| merge runs of slashes: `//a///b` is `/a/b` | `--merge-slashes` | `merge_slashes` | `withMergeSlashes(true)` | off |
| what to do with `%2F` or `%5C` in the path | `--path-with-escaped-slashes <action>` | `path_with_escaped_slashes_action` | `withPathWithEscapedSlashesAction(...)` | `keep` |

The escaped-slash actions are those of `PathWithEscapedSlashesAction`:

- `keep` (`KEEP_UNCHANGED`) forwards the path as it is.
- `reject` (`REJECT_REQUEST`) answers `400`.
- `redirect` (`UNESCAPE_AND_REDIRECT`) answers `307`. Its `Location` is the path with `%2F` made
  `/` and `%5C` made `\`, normalized by the other two settings (so with `normalize_path` that `\`
  is a `/`), with the query. The client then asks for the path that everything after the proxy
  will see.
- `unescape` (`UNESCAPE_AND_FORWARD`) unescapes the path the same way and forwards the request.
  Envoy warns against it when a later hop controls access by path.

```sh
java -jar microproxy.jar --reverse https://app.internal --normalize-path --merge-slashes \
  --path-with-escaped-slashes reject
```

All three are off by default, as in Envoy, so requests are forwarded exactly as before. Turn on
`normalize_path` and `merge_slashes` wherever rules look at paths.

- Only the path changes. The query (`?next=/../x`), scheme and authority are left alone.
- A segment of `%2E` or `%2E%2E`, in either case or mixed with plain dots, counts as a dot
  segment, as browsers and Envoy count it. Other escapes are left as they are.
- A dot segment with path parameters counts too, and goes with its parameters:
  `/public/..;jsessionid=1/admin` is `/admin`, as Tomcat, Jetty and Spring resolve it and as Envoy
  strips it. MicroProxy also counts `%2E%2E;x`, which Envoy leaves as `..;x`.
- With `normalize_path`, a backslash is a slash, as Envoy's canonicalizer writes it and as IIS
  resolves it: `/public/..\admin` is `/admin`. With `unescape` or `redirect`, an unescaped `%5C`
  is one too. Without `normalize_path`, backslashes are left as they are.
- With `normalize_path`, a path holding `%00` (`/xyz/.%00../abc`) is answered `400`, as Envoy
  answers it.
- A target holding `#` is answered `400`, as Envoy answers it (`http_reject_path_with_fragment`),
  with or without these settings, before normalization: its details are `invalid_request_target`
  ([Request targets](forward-proxy.md#request-targets)).
- `..` above the root stays at the root: `/../../admin` is `/admin`.
- Escaped slashes are handled first, then dot segments, then runs of slashes, the order Envoy uses.
- Origin-form (`/path`) and absolute-form (`http://host/path`) targets are normalized on HTTP/1,
  HTTP/2 (`:path`) and HTTP/3. A `CONNECT`'s authority and `OPTIONS *` are not touched. Any other
  target (`GET a/../admin`) is answered `400` before normalization, as an invalid request target.
- Normalization applies in every mode, not only reverse mode: a forward proxy normalizes
  absolute-form requests, and an intercepted session normalizes the requests inside it.
- Trackers see the request as the client sent it, in `requestReceivedFromClient` and in the
  `FlowRecord` they are handed. Everything else sees the normalized path.
- A refused request counts in `downstream_rq_failed_path_normalization` and a redirected one in
  `downstream_rq_redirected_with_normalized_path` ([Stats](../reference/stats.md)). Both carry
  the response code details `path_normalization_failed`. Neither reaches authentication or
  the filters.
- `FlowFilter` URL rules (`~u`), and so `BlockList`, already remove dot segments when they match.
  They do not merge `//` or unescape `%2F`, and a hand-written filter or script removes nothing.
