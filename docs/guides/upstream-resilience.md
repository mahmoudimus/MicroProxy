# Upstream resilience

Protect servers and chained proxies from more traffic than they can take, and keep one slow
upstream from tying up the proxy. Use this page to set Envoy's circuit breakers per destination
and per chained proxy, and to read what they did from the stats and the access log. Its later
sections set Envoy's retry policy for failed requests and its outlier detection, which takes an
upstream that keeps failing out of service for a while.

On a [reverse-tunnel relay](reverse-tunnels.md#limits-and-upstream-resilience), each backend is an
upstream for the circuit breakers and the retry policy; outlier detection does not apply to it.

## Circuit breakers

A circuit breaker limits what the proxy has in use with one upstream at once. Over a limit, the
request (or `CONNECT`) is answered `503 Service Unavailable` at once, with the `UO` response
flag, instead of waiting behind the others until the connect timeout. The thresholds and their
defaults are Envoy's, but the breakers are off until you set them (see below):

| threshold | what counts against it | Envoy's default |
|---|---|---|
| `max_connections` | connections open to the upstream, idle ones included: TCP connections (whatever they carry: HTTP/1.1, an HTTP/2 connection's streams, a `CONNECT` tunnel), and each tunnel or request stream through an HTTP/2 chained proxy. A request that needs a new connection is refused; one that finds an idle connection (its client's, or a pooled one) is not. HTTP/3 connections to servers (`--http3-upstream`) take no slot: neither a server's nor a cluster's `max_connections` bounds them | `1024` |
| `max_pending_requests` | requests and `CONNECT`s waiting for a connection: connecting, waiting for a pooled connection (`--shared-pool` with its per-host limit), or for a stream on an HTTP/2 connection being made | `1024` |
| `max_requests` | requests in progress to the upstream, from the moment the proxy starts looking for a connection until the response is relayed (direct and chained-proxy `CONNECT` tunnels count as connections, not requests; [reverse-tunnel `CONNECT`s](reverse-tunnels.md#limits-and-upstream-resilience) hold a `max_requests` slot for the tunnel's lifetime) | `1024` |
| `max_retries` | retries in progress to the upstream, for the [retry policy](#retry-policy): a retry counts from when it is decided until its attempt has an outcome (its final response head, an interim `1xx` relayed to the client, or a failure), or the request ends. A retry it refuses is not sent: the attempt's answer stands, with `UO`. A policy with a [retry budget](#retry-budget) is limited by the budget instead | `3` |

An upstream is:

- the destination `host:port` for requests and tunnels that go straight to the server (each port
  of a host is an upstream of its own);
- the chained proxy, by its address, for everything that goes through it, whatever the
  destination: a proxy's thresholds cover all the traffic sent through it;
- a [reverse-tunnel](reverse-tunnels.md#limits-and-upstream-resilience) backend, under the
  synthetic cluster `tunnel:<backend>`: every backend inherits the default thresholds (per-host
  entries require `host:port`, so per-backend custom thresholds are not configurable via
  `forHost` or `--circuit-breakers-for`), `max_connections` does not apply, and both HTTP
  requests and relayed `CONNECT` tunnels share `max_pending_requests` and `max_requests`. A retry
  policy's retry of a relayed request takes a `max_retries` slot of `tunnel:<backend>`.

A request counts against the upstream it is sent to. When a route lists several chained proxies
(or a chained proxy and the direct connection), one whose `max_connections`,
`max_pending_requests` or `max_requests` breaker is open is passed over for the next, as no
failure of its own, and so is one that a request fails over to after the first could not be
reached; when every one is, the request gets `503` and `UO`.

The breakers are off by default (`unlimited`). Envoy turns them on with the thresholds above, but
here that would newly refuse traffic a proxy carries today: a forward proxy that sends every
client through one chained proxy would refuse its 1025th open tunnel. Set `default` to get
Envoy's thresholds, or thresholds sized for your upstreams.

### Configuring

The default thresholds apply to every upstream that has none of its own. Each setting takes
`max_connections=N,max_pending_requests=N,max_requests=N,max_retries=N`, in any order; a
threshold left out takes Envoy's default (whatever the defaults are set to), a value may be
`unlimited`, the whole setting `default` sets Envoy's four thresholds, and `unlimited` removes
every limit. Naming one destination or chained proxy limits only that one while the defaults
stay `unlimited`.

```sh
java -jar microproxy.jar --circuit-breakers max_connections=256,max_requests=512 \
    --circuit-breakers-for api.example.com:443=max_requests=64 \
    --circuit-breakers-for-proxy proxy.internal:3128=unlimited
```

```properties
circuit_breakers = max_connections=256,max_requests=512
# A destination: <host>_<port> (or host\:port, with the colon escaped).
circuit_breakers.api.example.com_443 = max_requests=64
# A chained proxy, by its address.
circuit_breakers_proxy.proxy.internal_3128 = unlimited
```

```java
MicroProxy.bootstrap().withCircuitBreakers(CircuitBreakers
        .of(CircuitBreakers.Thresholds.parse("max_connections=256,max_requests=512"))
        .forHost("api.example.com:443", new CircuitBreakers.Thresholds(1024, 1024, 64, 3))
        .forChainedProxy("proxy.internal:3128", CircuitBreakers.Thresholds.unlimited()));
```

### A reverse proxy's clusters

A [cluster](reverse-proxy.md#several-upstreams-routes-and-clusters) of a reverse proxy with routes
can have thresholds of its own, as Envoy's cluster circuit breakers: they limit what the requests
routed to it use across all its endpoints together. Each endpoint keeps its own thresholds too
(its `--circuit-breakers-for`, else the defaults), and a request must pass both: with
`max_requests=1` for the cluster, a second request is refused with `503` and `UO` while the first
is in progress, even when it would go to another endpoint with nothing in progress. A cluster
without thresholds of its own has no limit as a whole.

```sh
java -jar microproxy.jar --reverse-cluster 'api=http://10.0.0.1:8080,10.0.0.2:8080' \
    --reverse-route 'any -> api' \
    --circuit-breakers-for-cluster api=max_connections=64,max_requests=256
```

```properties
circuit_breakers_cluster.api = max_connections=64,max_requests=256
```

```java
CircuitBreakers.unlimited().forCluster("api", CircuitBreakers.Thresholds.parse("max_connections=64,max_requests=256"))
```

A connection counts toward the cluster whose request opened it, for as long as it is open. Two
clusters that list the same endpoint share its pooled connections: one opened for `api` and then
reused, idle in the pool, by a request routed to `api-canary` still counts toward `api`'s
`max_connections`, and in `api`'s `upstream_cx_*` stats, while the request counts toward
`api-canary`'s `max_requests` and in its `upstream_rq_*` stats.

A cluster's name in `--circuit-breakers-for-cluster` is matched whatever its case, as the routes
match it; one that names no cluster the routes send to stops the proxy at start, and one given again
in another case replaces it. A `circuit_breakers_cluster.<name>` of a `--config` file goes with the
file's routes: a `--mode` or `--reverse` drops it, and so does a `--reverse-route`, unless a route
of the command line sends to its cluster; a `--circuit-breakers-for-cluster` for the same cluster
replaces it. The cluster's own breakers count in its stats
(`cluster.api.circuit_breakers.default.*`), an endpoint's in the endpoint's cluster
(`cluster.direct.*`, or the endpoint's with `--stats-per-host`).

A destination is named as requests name it: the host in lower case and the port
(`[2001:db8::1]:443` for an IPv6 literal). A chained proxy is named by its address as the
`ChainedProxy` gives it (`getChainedProxyAddress()`): the host name it was configured with, or
the IP address.

A retry counts against the upstream its request is charged to (`max_requests`): the one the
failed attempt went to. Unlike a request or `CONNECT` over the other thresholds, a retry over
`max_retries` gets no `503` of its own: the attempt it would have replaced is the answer, with the
`UO` response flag, as in Envoy.

Every retry the [retry policy](#retry-policy) decides takes a `max_retries` slot (or room in the
[retry budget](#retry-budget)), whatever made the attempt fail (a connect failure, a reset or
refused stream, a per-try timeout or a retriable status), whatever the upstream speaks (HTTP/1.1,
`h2`, `h2c` or `h3`), and whether the policy is the proxy's, a filter's or a Starlark script's.
The proxy's own resends, of a request a reused connection closed before answering, of a stream
the server or an agent left unprocessed (`GOAWAY`, `REFUSED_STREAM`), or after a `421`, are not
policy retries: they take no `max_retries` slot, though they count in `upstream_rq_retry`.

### Compared with the pool's limits

The [shared pool](forward-proxy.md#shared-server-connection-pool) has limits of its own
(`--shared-pool`, `max_connections_per_host`, `max_total_connections`): a request over them waits
up to the connect timeout for a connection to come back, then gets `503`. The circuit breakers
apply with or without the pool, and refuse at once. With both, a request waiting for a pooled
connection is a pending request, so `max_pending_requests` bounds how many wait.

### What they show

- **Access log:** a refused request or `CONNECT` ends with `503`, the `UO` response flag and the
  details `proxy_failure:no_connection_available` ([Response flags](../reference/response-flags.md)).
- **Stats:** in the upstream's cluster ([Clusters and
  cardinality](../observability/metrics.md#clusters-and-cardinality): `direct`, or the server's
  own with per-host clusters, or the chained proxy's), `upstream_cx_overflow` counts connections
  refused by `max_connections`, `upstream_rq_pending_overflow` requests refused by
  `max_pending_requests` or `max_requests` (as in Envoy), and `upstream_rq_retry_overflow`
  retries refused by `max_retries` (or by a [retry budget](#retry-budget)). The gauges `circuit_breakers.default.cx_open`,
  `rq_pending_open`, `rq_open` and `rq_retry_open` are 1 while an upstream of the cluster is at
  that threshold ([Stats](../reference/stats.md#http-listener-cluster-and-server-stats)).
- **Admin listener:** `/clusters` lists each cluster's thresholds as Envoy does
  (`<cluster>::default_priority::max_connections::1024`, and a `circuit_breakers` object with
  `?format=json`), and `/config_dump` the configured ones under `circuit_breakers`.

QUIC connections to HTTP/3 servers (`--http3-upstream`) are not counted against
`max_connections`; their requests count against `max_requests` as any others do.

## Retry policy

Without a retry policy, the proxy sends a request again only in the cases it always has: a
kept-alive connection the server had closed, a stream an HTTP/2 or HTTP/3 server did not process
(`GOAWAY`, `REFUSED_STREAM`), and the next route a chained proxy manager offers. A retry policy
also retries failures of the server itself, as Envoy's route retry policy does. It is off by
default; it is on once it names a condition.

### Conditions

`retry_on` takes Envoy's names, separated by commas:

| condition | retries |
|---|---|
| `connect-failure` | a connection that could not be made: refused, timed out, its TLS handshake failed. A name that does not resolve (`DF`) and an open circuit breaker (`UO`) are not retried |
| `reset` | a server that did not answer: it closed or reset the connection or stream before its response head was complete, sent a malformed head, or let the [per-try timeout](#per-try-timeout) run out. Includes `connect-failure` and `refused-stream` |
| `refused-stream` | a stream an HTTP/2 server reset with `REFUSED_STREAM` (an HTTP/3 server's `H3_REQUEST_REJECTED`), once the proxy's own three resends of such a stream are spent |
| `5xx` | any `5xx` response, and whatever `reset` retries |
| `gateway-error` | a `502`, `503` or `504` response, and whatever `reset` retries |
| `retriable-status-codes` | a response whose status is in `retriable_status_codes` (which do nothing without this condition, as in Envoy) |
| `retriable-4xx` | a `409 Conflict` response |

A response the policy retries never reaches the filters or the client: the proxy decides on the
response head before any filter sees it, closes that connection (or resets that stream) without
reading the body, and sends the request again on a new one.

### What is retried

A request is retried only while it is safe to send again:

- **Idempotent methods.** `GET`, `HEAD`, `OPTIONS`, `TRACE`, `PUT` and `DELETE` (RFC 9110). `POST`,
  `PATCH` and other methods only with `retry_non_idempotent`: a server may have acted on a request
  whose answer was lost. Envoy retries every method; this policy does not unless told to.
  `CONNECT`, WebSocket and other upgrades are never retried.
- **Replayable bodies.** The proxy reads a request body of at most `retry_max_replay_bytes`
  (default 64 KiB) in full before it sends the request, so that it can send it again; a client
  that sent `Expect: 100-continue` gets the `100 Continue` from the proxy. A body declared larger
  is streamed as before; one of unknown length (chunked) that turns out larger is streamed too,
  from the bytes already read. Neither is retried. A body read in full keeps its trailers (an
  HTTP/1.1 server gets it chunked, on every attempt); one that is malformed or cut short ends
  the request as it does without a policy: `400 Bad Request`, or the client's disconnect (`DC`).
  A request whose body never ends before its response (a gRPC bidirectional stream) waits for
  that limit, so leave non-idempotent methods off for such traffic.
- **Nothing sent to the client yet.** Once a response head, or an interim (`1xx`) response, has
  gone to the client, nothing is retried: a server that resets mid-body leaves the client with a
  truncated response (`UR`), as without a policy.

### Number of retries and backoff

`num_retries` (default 1) is how many times a request may be sent again after its first attempt:
with `2`, the server sees it at most three times. The proxy's own resends after a stale
connection do not count against it.

Between attempts the proxy waits as Envoy does: a random time up to 25 ms before the first retry,
up to 50 ms before the second, doubling up to 250 ms (`retry_backoff = 25,250`; `<base>` alone
sets the maximum to ten times it, and `0` retries at once). The waits have no budget of their own:
`num_retries` bounds them. In Java, `RetryPolicy.Builder.backoff` takes any `RetryBackoff`, whose
budget (`withBudget`, or the default: the connect timeout, at most 30 s) then caps their sum. A
client that leaves ends the wait.

### Retry budget

A retry budget, as Envoy's `retry_budget`, caps the retries in progress to an upstream at a share of
its requests in progress: when an upstream fails every request at once, only that share is sent
again, instead of every request doubling the load on it. A retry may start while the retries in
progress to its upstream are fewer than

    max(min_retry_concurrency, floor(budget_percent / 100 × requests in progress))

where the requests in progress are those counted for `max_requests` (the retrying ones among
them). Envoy's values are `budget_percent` 20 and `min_retry_concurrency` 3: with ten requests
failing together, three are retried; with a hundred, twenty. A retry the budget has no room for is
not sent: the attempt's answer stands, with the `UO` response flag, and counts as
`upstream_rq_retry_overflow`. A retry, once sent, counts until its attempt has an outcome: its
final response head, an interim `1xx` relayed to the client (no retry can follow one), or a
failure.

There is no budget by default (`retry_budget` is unset in Envoy too). As in Envoy, a budget
overrides the upstream's `max_retries` [circuit breaker](#circuit-breakers): a retry under a
policy with a budget needs room in the budget only. Its retries still count against `max_retries`,
so a retry under a policy without a budget (a request's own, say) finds less room there, and the
`rq_retry_open` gauge reads 1 while the retries in progress are at `max_retries` or over it,
whatever the budget allows. With the breakers off, the proxy starts counting requests per
upstream when it first sees a policy with a budget; until the requests already in progress end,
it counts fewer than there are, so the budget is stricter than it says (its minimum still holds).

### Per-try timeout

`per_try_timeout` (milliseconds) bounds how long each attempt waits for the server's response head
once the request has been sent, for the requests the policy may retry. An attempt that runs out is
retried under `reset`, `5xx` or `gateway-error`; the last one is answered `504` with `UT` (and
`URX` when the policy would have retried it). It does not bound the body, which the idle timeout
still does.

### Configuring

```sh
java -jar microproxy.jar --retry-on connect-failure,reset,gateway-error --num-retries 2 \
    --per-try-timeout 2000 --retry-backoff 25,250 --retry-budget 20,3
```

```properties
retry_on = connect-failure,reset,gateway-error
num_retries = 2
per_try_timeout = 2000
retriable_status_codes = 429
retry_backoff = 25,250
retry_non_idempotent = false
retry_max_replay_bytes = 65536
retry_budget = 20,3
```

```java
MicroProxy.bootstrap().withRetryPolicy(RetryPolicy.builder()
        .retryOn(RetryOn.CONNECT_FAILURE, RetryOn.RESET, RetryOn.GATEWAY_ERROR)
        .numRetries(2)
        .perTryTimeout(Duration.ofSeconds(2))
        .budget(20, 3)
        .build());
```

The policy applies to every request the proxy sends to a server: forward-proxy requests,
requests in intercepted sessions and a reverse proxy's. Through a chained proxy, the route's own
failover comes first: the policy's `connect-failure` retry starts again from the first route once
every route has failed.

### Per-request policy

As Envoy's routes can, a request can have a retry policy of its own:

- **Filters:** `HttpFilters.retryPolicy()` (`HttpFiltersBuilder.retryPolicy`) returns the policy
  for the request, or `null` for the proxy's. The proxy asks once, when the filters are made and
  before `clientToProxyRequest`; in a chain, the first filter that returns one wins.
- **Starlark:** the `upstream_policy(req, ctx)` hook returns a dict with `retry_on`, `num_retries`,
  `per_try_timeout_ms` and `retriable_status_codes` (and `max_stream_duration_ms` and
  `stream_idle_timeout_ms`): see [Per-request retries and
  limits](scripting.md#per-request-retries-and-limits).

A request's policy replaces the proxy's whole, as Envoy's route policy replaces the virtual
host's, except for the [retry budget](#retry-budget): a policy without one keeps the proxy
policy's. A policy that names no condition turns retries off for the request. The safety rules
above hold whatever the policy.

### What it shows

- **Access log:** a request whose retries ran out, on a condition the policy retries, gets the
  last attempt's answer with the `URX` response flag (beside that answer's own, such as `UF` or
  `UT`). A retry that `max_retries` or the retry budget refused leaves the attempt's answer with
  `UO`. A request that succeeded after retries has no flag for them.
- **Stats:** in the cluster of the attempt ([Stats](../reference/stats.md#http-listener-cluster-and-server-stats)),
  `upstream_rq_retry` counts every request sent again (the policy's retries and the proxy's own
  stale-connection resends), `upstream_rq_retry_success` retried requests whose last attempt got
  a response the policy let through, `upstream_rq_retry_limit_exceeded` requests the policy would
  have retried again with no retry left, `upstream_rq_retry_overflow` retries `max_retries` or the
  retry budget refused, and `upstream_rq_per_try_timeout` attempts whose per-try timeout ran
  out. Each attempt counts in `upstream_rq_total` and its status class
  (`upstream_rq_5xx`, ...).
- **Admin listener:** `/config_dump` shows the policy under `retry_policy`, with Envoy's field
  names (the budget as `retry_budget`, with `budget_percent` and `min_retry_concurrency`).

## Outlier detection

Outlier detection ejects an upstream that fails several times in a row, or far more often than the
others of its group: for a while, requests no longer go to it. An ejected chained proxy is passed
over, as one whose connection failed would be, and the next route the `ChainedProxyManager` offered
takes its traffic. A request whose every route is ejected (such as one that goes straight to an
ejected server) is answered `503 Service Unavailable` at once, with the `UH` response flag, without
the server being asked. This is Envoy's consecutive-failure detection (`consecutive_5xx` and
`consecutive_gateway_failure`) and its success-rate and failure-percentage detection. It is off
unless set.

An upstream is what the [circuit breakers](#circuit-breakers) count against: a chained proxy, by
its address, for what goes through one, and the destination `host:port` for what goes straight to
the server. A destination reached through a chained proxy counts as the proxy's results, not its
own.

### What counts as a failure

As in Envoy, without its split of local and external errors (`split_external_local_origin_errors`
off), every result is an HTTP status:

- a response's status: the chained proxy's response, for an upstream that is one;
- a connection that could not be made (refused, timed out, its TLS handshake failed, a chained
  proxy that did not answer its `CONNECT` or SOCKS request) counts as a `503`; a chained proxy that
  refused the `CONNECT` with a status counts as that status;
- a server that reset or closed the connection or stream before its response head counts as a
  `503`, one that did not send it in time (the idle timeout, or the retry policy's per-try
  timeout) as a `504`;
- a `CONNECT` tunnel made through the upstream counts as a `200` (as Envoy's TCP proxy reports a
  connection made).

A `5xx` adds to the upstream's `consecutive_5xx` count; a `502`, `503` or `504` adds to its
`consecutive_gateway_failure` count too, and any other `5xx` ends that one. Any other status ends
both. A name that does not resolve and an open circuit breaker are no failure of the upstream, nor
is a kept-alive connection the server had closed (which the proxy sends again on its own), nor a
connection or stream the proxy cut itself: the server connection of a client connection closed at
its `drain_timeout`, or a stream cut at the upstream drain timeout of a retired connection. Nor is
a failed TLS handshake with the server inside the tunnel a chained proxy made (an intercepted
request whose server's certificate is not trusted, say) a failure of that chained proxy: through a
chained proxy only the proxy is counted, and its tunnel worked. Reached directly, the server's
failed handshake is its own, and counts as a `503`.

### Ejection

A count that reaches its threshold is a detection: the count starts again, and the upstream is
ejected unless

- that would eject more than `max_ejection_percent` of the request's routes (for a reverse proxy's
  [cluster](reverse-proxy.md#several-upstreams-routes-and-clusters), its endpoints; else the chained proxies,
  and the direct connection, that the `ChainedProxyManager` offered for it; a request that goes
  straight to a server has that server as its only route). `outlier_detection.ejections_overflow`
  counts the ejection not made. With `always_eject_one_host`, one route may always be ejected while
  no other is;
- the detection is not enforced: `enforcing_consecutive_5xx` and
  `enforcing_consecutive_gateway_failure` are the chance, in percent, that a detection ejects.

### Success rate and failure percentage

These judge an upstream next to the others of its group, Envoy's cluster: the endpoints of a
reverse proxy's [cluster](reverse-proxy.md#several-upstreams-routes-and-clusters), or the routes
(chained proxies, and the direct connection) a `ChainedProxyManager` gave a request. A request
that goes straight to the one server it names has no group: only the consecutive counts apply to
it. Over each `interval`, each upstream of a group counts its requests and how many failed (a
`5xx`, a failed connection, a reset or a timeout, as above; a request the proxy answered itself
without reaching the upstream, such as one an open circuit breaker refused, counts neither way).
When the interval is over:

- **Success rate:** the upstreams with `success_rate_request_volume` requests or more are compared,
  if there are at least `success_rate_minimum_hosts` of them. One whose success rate is below their
  mean less `success_rate_stdev_factor` thousandths of their standard deviation (1.9 by default) is
  an outlier.
- **Failure percentage:** with at least `failure_percentage_minimum_hosts` upstreams that have
  `failure_percentage_request_volume` requests or more, one of them whose failures are
  `failure_percentage_threshold` percent of its requests or more is an outlier.

An outlier is a detection, ejected as above: `max_ejection_percent` is of the group, and
`enforcing_success_rate` and `enforcing_failure_percentage` are the chance that it ejects.
Unlike Envoy, which looks on a timer, an interval is judged when the group's first result after it
comes in, once, on that request's thread; an interval judged an interval or more after its end is
dropped, not judged. An upstream listed by two groups (an endpoint of two clusters, say) is
counted in each apart; once judged an outlier in one, it is ejected from both, being one upstream
by its address, where Envoy ejects a cluster's host from that cluster only.

With Envoy's defaults, success-rate detection ejects (`enforcing_success_rate` 100) wherever
outlier detection is on, for groups of at least 5 upstreams with 100 requests each in an interval;
failure percentage is counted but does not eject (`enforcing_failure_percentage` 0).

### Ejection time

An upstream is ejected for `base_ejection_time` times the number of times it has been ejected, at
most `max_ejection_time`. That number goes down by one for each `interval` the upstream stays in
service, so an upstream that recovers is soon back to the base time. When its time is up, the
upstream is back in service with its counts started afresh. Results of exchanges that were under
way when it was ejected are not counted.

The defaults are Envoy's:

| Setting | Default |
|---|---|
| `consecutive_5xx` | `5` (`0` turns it off) |
| `enforcing_consecutive_5xx` | `100` |
| `consecutive_gateway_failure` | `5` (`0` turns it off) |
| `enforcing_consecutive_gateway_failure` | `0`: detected and counted, never ejecting |
| `base_ejection_time` | `30000` ms |
| `max_ejection_time` | `300000` ms, or `base_ejection_time` when that is longer (never shorter than it) |
| `interval` | `10000` ms |
| `max_ejection_percent` | `10` |
| `always_eject_one_host` | `false` |
| `success_rate_minimum_hosts` | `5` |
| `success_rate_request_volume` | `100` |
| `success_rate_stdev_factor` | `1900` (1.9 standard deviations) |
| `enforcing_success_rate` | `100` |
| `failure_percentage_threshold` | `85` |
| `failure_percentage_minimum_hosts` | `5` |
| `failure_percentage_request_volume` | `50` |
| `enforcing_failure_percentage` | `0`: detected and counted, never ejecting |

The three times (`base_ejection_time`, `max_ejection_time`, `interval`) are positive, and at most
2305843009213 ms (about 73 years): a quarter of the longest time in nanoseconds, so that the
detector can add them up.

With Envoy's `max_ejection_percent` of 10, a route of fewer than ten upstreams has none ejected:
one of two is 50%. For a chained proxy with one fallback, raise it to `50` (or set
`always_eject_one_host`). A server reached directly is the whole of its route, so it is ejected
only with `max_ejection_percent=100` or `always_eject_one_host=true`.

Differences from Envoy:

- Envoy looks for ejections that are over every `interval`, so an ejection lasts up to an
  `interval` longer than its time; here it ends when its time is up.
- Envoy routes to every host of a cluster whose healthy hosts fall below its panic threshold
  (50% by default), ejected or not. There is no panic threshold here: a request whose routes are
  all ejected gets `503` with `UH`.
- `max_ejection_percent` applies to each request's routes, since a forward proxy has no fixed
  cluster of hosts: a chained proxy offered in several routes counts in each. When a detection is
  to eject an upstream, the `ChainedProxyManager` is asked for the request's routes once more, so a
  manager whose answer changes from call to call (round robin, say) is consulted an extra time.
- An upstream's state is kept only while it has failures to count, an ejection, or an ejection
  count still wearing off; those idle for longer than any ejection lasts are dropped once more than
  1024 upstreams are kept. At most 16384 are kept at once: when that many are, a new upstream's
  failure first drops the servers that have only a failure count (whose counts start again);
  while ejected or backed-off upstreams still fill the room, new ones are not counted until some
  wear off.

### Configuring

```sh
java -jar microproxy.jar --outlier-detection consecutive_5xx=5,base_ejection_time=30000,max_ejection_percent=50
```

```properties
outlier_detection = consecutive_5xx=5,base_ejection_time=30000,max_ejection_percent=50
```

```java
MicroProxy.bootstrap().withOutlierDetection(OutlierDetection.builder()
        .consecutive5xx(5)
        .baseEjectionTime(Duration.ofSeconds(30))
        .maxEjectionPercent(50)
        .build());
```

A setting left out keeps Envoy's default; `default` alone sets all of them, and `off` turns
outlier detection off. Times are in milliseconds.

Outlier detection and the [retry policy](#retry-policy) work together: a retry after the failure
that ejected an upstream goes to the next route.

### What it shows

- **Access log:** a request answered because every route was ejected has the `UH` response flag
  and the details `proxy_failure:no_healthy_upstream`. Filters and a `FailureResponder` see it as
  `ProxyFailure.NoHealthyUpstream`, and Starlark's `on_failure` as the kind
  `"no_healthy_upstream"`.
- **Stats:** each cluster ([Stats](../reference/stats.md#http-listener-cluster-and-server-stats))
  has, under `outlier_detection.`, `ejections_active` (its upstreams ejected now),
  `ejections_enforced_total`, `ejections_enforced_consecutive_5xx`,
  `ejections_enforced_consecutive_gateway_failure`, `ejections_enforced_success_rate` and
  `ejections_enforced_failure_percentage` (ejections made), `ejections_detected_consecutive_5xx`,
  `ejections_detected_consecutive_gateway_failure`, `ejections_detected_success_rate` and
  `ejections_detected_failure_percentage` (detections, ejecting or not), `ejections_overflow`
  (ejections `max_ejection_percent` kept from being made) and Envoy's deprecated
  `ejections_consecutive_5xx` (`consecutive_5xx` detections). They exist only while outlier
  detection is on.
- **Admin listener:** `/config_dump` shows the settings under `outlier_detection`, with Envoy's
  field names (null when off).
