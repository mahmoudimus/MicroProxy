# Upstream resilience

Keep one slow or failing server from taking the proxy down with it: retry failed requests, cap the traffic each server
gets, and stop sending to one that keeps failing. All three are off until you set them, and work as Envoy's do.
The proxy also [tries every address of a name](#names-with-several-addresses). That is on from the start.

```sh
java -jar microproxy.jar --port 8080 \
    --retry-on connect-failure,reset,gateway-error --num-retries 2 \
    --circuit-breakers default \
    --outlier-detection consecutive_5xx=5,max_ejection_percent=50
```

| To | Use | When it gives up, the client gets | [Flag](../reference/response-flags.md) in the access log |
|---|---|---|---|
| send a failed request again | [retry policy](#retry-policy) | the last attempt's answer | `URX` |
| cap what one server has in progress | [circuit breakers](#circuit-breakers) | `503` at once | `UO` |
| stop using a server that keeps failing | [outlier detection](#outlier-detection) | `503` at once, if no other route is left | `UH` |

For one server that refuses connections, `--num-retries 1` and
`--outlier-detection consecutive_5xx=4,max_ejection_percent=100` leave this in the
[access log](../observability/access-logs.md):

```text
"GET / HTTP/1.1" 502 UF,URX      two attempts, both refused
"GET / HTTP/1.1" 502 UF,URX      two more: the server is now ejected
"GET / HTTP/1.1" 503 UH          answered without asking the server
```

An **upstream** below is what these settings count for: a server, as `host:port`, or a [chained
proxy](chained-proxies.md), for everything sent through it. Each port of a host is an upstream of its own.

## Retry policy

Name the failures to retry, and how often:

<div class="mp-tabs" markdown>

**Command line**

```sh
java -jar microproxy.jar --retry-on connect-failure,reset,gateway-error \
    --num-retries 2 --per-try-timeout 2000
```

**Properties**

```properties
retry_on = connect-failure,reset,gateway-error
num_retries = 2
per_try_timeout = 2000
```

**Java**

```java
MicroProxy.bootstrap().withRetryPolicy(RetryPolicy.builder()
        .retryOn(RetryOn.CONNECT_FAILURE, RetryOn.RESET, RetryOn.GATEWAY_ERROR)
        .numRetries(2)
        .perTryTimeout(Duration.ofSeconds(2))
        .build());
```

</div>

Only requests that are safe to send twice are retried: `GET`, `HEAD`, `OPTIONS`, `TRACE`, `PUT` and `DELETE`. The policy
covers forward-proxy requests, those inside opened HTTPS, and a reverse proxy's. A response that is retried never reaches
filters or the client.

### Conditions

| `retry_on` | Retries |
|---|---|
| `connect-failure` | a connection that was refused, timed out or failed its TLS handshake |
| `reset` | a server that closed, reset, sent a malformed head or ran out of the per-try timeout. Includes `connect-failure` and `refused-stream` |
| `gateway-error` | `502`, `503` and `504`, and whatever `reset` retries |
| `5xx` | any `5xx`, and whatever `reset` retries |
| `retriable-status-codes` | the statuses in `retriable_status_codes`, which do nothing without this condition |
| `retriable-4xx` | `409 Conflict` |
| `refused-stream` | an HTTP/2 or HTTP/3 stream the server refused |

A name that does not resolve and an open circuit breaker are never retried.

### Settings

| Flag | Property | Default |
|---|---|---|
| `--retry-on <list>` | `retry_on` | none: no policy |
| `--num-retries <n>`, after the first attempt | `num_retries` | `1` |
| `--per-try-timeout <millis>` | `per_try_timeout` | none |
| `--retriable-status-codes <list>` | `retriable_status_codes` | none |
| `--retry-backoff <base>[,<max>]`, in milliseconds | `retry_backoff` | `25,250` |
| `--retry-budget <percent>[,<min>]` | [`retry_budget`](#retry-budget) | none |
| `--retry-non-idempotent` | `retry_non_idempotent` | `false` |
| `--retry-max-replay-bytes <n>` | `retry_max_replay_bytes` | `65536` |

With `--retry-non-idempotent`, `POST` and `PATCH` are retried too. The server may already have acted on the first one.

<details markdown>
<summary>What is never retried, how bodies are kept, and the wait between attempts</summary>

- **Never retried:** `CONNECT`, WebSocket and other upgrades, and a request whose response head or `1xx` has reached the
  client. A server that resets mid-body leaves a cut response (`UR`).
- **Bodies:** a body of at most `retry_max_replay_bytes` is read in full before the request goes out. A larger one is
  streamed and not retried.
- The proxy itself answers `100 Continue` to a client that sent `Expect: 100-continue`.
- A body read in full keeps its trailers. An HTTP/1.1 server gets it chunked.
- A malformed or cut body ends the request with `400`, or `DC`.
- **Two-way streams:** a gRPC bidirectional stream waits until the body limit is reached. Leave `retry_non_idempotent` off
  for such traffic.
- **Backoff:** a random time up to 25 ms, then 50 ms, doubling up to 250 ms. `<base>` alone sets the maximum to ten times
  it, and `0` retries at once. A client that leaves ends the wait.
- **In Java:** `RetryPolicy.Builder.backoff` takes any `RetryBackoff`. Its budget (`withBudget`, or the connect timeout, at
  most 30 seconds) caps the waits together.
- **Without a policy** the proxy still resends in three cases: a kept-alive connection turned out closed (only
  [requests that are safe to repeat](forward-proxy.md#when-a-server-closes-a-kept-connection)), an HTTP/2 or
  HTTP/3 server did not process the stream (`GOAWAY`, `REFUSED_STREAM`), or there is another chained proxy. Those resends
  do not count against `num_retries`.
- `refused-stream` covers `REFUSED_STREAM` and HTTP/3's `H3_REQUEST_REJECTED`, once the proxy's own three resends are spent.
- **Chained proxies:** the route's failover comes first. A `connect-failure` retry starts again from the first route.

</details>

### Per-try timeout

`per_try_timeout` limits how long each attempt waits for the response head, once the request is sent. It applies to
requests the policy may retry. An attempt that runs out is retried under `reset`, `5xx` or `gateway-error`. The last one
is answered `504` with `UT`. The body stays under the idle timeout.

### Retry budget

When a server fails every request, retries double its load. A budget caps the retries in progress at a share of the
requests in progress:

```sh
java -jar microproxy.jar --retry-on reset,gateway-error --retry-budget 20,3
```

With `20,3`, at most 20% of the requests in progress are retries, and three are always allowed. Ten requests failing
together get three retries; a hundred get twenty. A retry without room is not sent: its attempt's answer stands, with `UO`.

<details markdown>
<summary>How the budget is counted, and how it meets max_retries</summary>

- Allowed at once: `max(min_retry_concurrency, floor(budget_percent / 100 × requests in progress))`. The retrying requests
  are among those in progress.
- `--retry-budget default` is Envoy's `budget_percent` 20 and `min_retry_concurrency` 3. In Java: `budget(20, 3)`.
- A retry counts until its attempt has a final response head, a `1xx` sent on to the client, or a failure.
- A budget replaces the upstream's `max_retries` breaker for its own requests. Its retries still count there, so a policy
  without a budget finds less room, and `rq_retry_open` may read 1.
- With the breakers off, counting starts at the first policy with a budget. Until older requests end, the budget is
  stricter than it says.

</details>

### Per-request policy

A filter or a script can give one request a policy of its own:

- **Filters:** return it from `HttpFilters.retryPolicy()` (builder: `retryPolicy`), or `null` for the proxy's.
- **Scripts:** the [`upstream_policy`](scripting.md#per-request-retries-and-limits) hook returns `retry_on`, `num_retries`,
  `per_try_timeout_ms` and more.

It replaces the proxy's policy whole. One that names no condition turns retries off for that request.

<details markdown>
<summary>When it is asked, and what it keeps</summary>

- The proxy asks once, before `clientToProxyRequest`. In a chain, the first filter that returns a policy wins.
- A policy without a retry budget keeps the proxy's.
- The rules on what is safe to send again always hold.
- A script may also set `retriable_status_codes`, `max_stream_duration_ms` and `stream_idle_timeout_ms`.

</details>

## Circuit breakers

A circuit breaker refuses a request at once with `503` when its upstream already has too much in progress. Nothing queues
behind a server that is stuck.

<div class="mp-tabs" markdown>

**Command line**

```sh
java -jar microproxy.jar \
    --circuit-breakers max_connections=256,max_requests=512 \
    --circuit-breakers-for api.example.com:443=max_requests=64 \
    --circuit-breakers-for-proxy proxy.internal:3128=unlimited
```

**Properties**

```properties
circuit_breakers = max_connections=256,max_requests=512
# A server: <host>_<port>, or host\:port with the colon escaped
circuit_breakers.api.example.com_443 = max_requests=64
# A chained proxy, by its address
circuit_breakers_proxy.proxy.internal_3128 = unlimited
```

**Java**

```java
var limits = CircuitBreakers.Thresholds.parse("max_connections=256,max_requests=512");
MicroProxy.bootstrap().withCircuitBreakers(CircuitBreakers.of(limits)
        .forHost("api.example.com:443", new CircuitBreakers.Thresholds(1024, 1024, 64, 3))
        .forChainedProxy("proxy.internal:3128", CircuitBreakers.Thresholds.unlimited()));
```

</div>

| Threshold | Limits, for each upstream | With `default` |
|---|---|---|
| `max_connections` | open connections, idle ones and tunnels included | `1024` |
| `max_pending_requests` | requests waiting for a connection | `1024` |
| `max_requests` | requests in progress | `1024` |
| `max_retries` | retries in progress, unless there is a [budget](#retry-budget) | `3` |

- `default` sets all four, and `unlimited` lifts them. A threshold you leave out takes the default above.
- Before turning them on for a proxy that sends everyone through one chained proxy, size `max_connections`: with `default`,
  the 1025th open tunnel is refused.
- With several chained proxies to choose from, one whose breaker is open is passed over for the next.
- `max_retries` never causes a `503` of its own: the failed attempt's answer stands, with `UO`.

<details markdown>
<summary>Exactly what counts</summary>

- **`max_connections`:** each TCP connection counts once, whatever it carries. So does each tunnel or request stream through
  an HTTP/2 chained proxy. A request that finds an idle connection is not refused.
- HTTP/3 connections to servers (`--http3-upstream`) take no `max_connections` slot. Their requests count in `max_requests`.
- **`max_pending_requests`:** connecting, waiting for a pooled connection (`--shared-pool`), or for a stream on an HTTP/2
  connection being made.
- **`max_requests`:** from the search for a connection until the response is relayed. `CONNECT` tunnels count as
  connections instead.
- **`max_retries`:** every retry the policy decides, until its attempt has an outcome. A filter's or script's policy counts
  too. It is charged to the upstream the failed attempt went to.
- The proxy's own resends (a closed kept-alive connection, `GOAWAY`, `REFUSED_STREAM`, `421`) take no `max_retries` slot.
- **Names:** the host in lower case and without a final dot, `[2001:db8::1]:443` for IPv6, a
  chained proxy's without a zone. A chained proxy is named as `getChainedProxyAddress()`
  gives it.
- **[Reverse-tunnel](reverse-tunnels.md#limits-and-upstream-resilience) backends** are upstreams named `tunnel:<backend>`,
  under the default thresholds. `max_connections` and `--circuit-breakers-for` do not apply to them. A relayed `CONNECT`
  holds a `max_requests` slot until it closes.
- **[Shared pool](forward-proxy.md#shared-server-connection-pool):** its limits (`max_connections_per_host`,
  `max_total_connections`) make a request wait up to the connect timeout. `max_pending_requests` bounds how many wait.

</details>

### A reverse proxy's clusters

A [cluster](reverse-proxy.md#several-upstreams-routes-and-clusters) can have limits for all its endpoints together:

```sh
java -jar microproxy.jar --reverse-cluster 'api=http://10.0.0.1:8080,10.0.0.2:8080' \
    --reverse-route 'any -> api' \
    --circuit-breakers-for-cluster api=max_connections=64,max_requests=256
```

The property is `circuit_breakers_cluster.api`, and in Java `CircuitBreakers.forCluster("api", thresholds)`. Each endpoint
keeps its own thresholds too, and a request must pass both. Without limits of its own, a cluster has none as a whole.

<details markdown>
<summary>Shared endpoints, names and --config files</summary>

- A connection counts for the cluster whose request opened it. If `api-canary` then reuses it, the connection stays in
  `api`'s `max_connections` and `upstream_cx_*` stats, and the request counts in `api-canary`'s.
- Cluster names match whatever their case. A name no route sends to stops the proxy at start.
- `--mode` or `--reverse` drops a config file's `circuit_breakers_cluster.<name>`, as it drops the file's routes.
  `--reverse-route` drops it unless a route still sends there. `--circuit-breakers-for-cluster` replaces it.
- The cluster's breakers show in `cluster.api.circuit_breakers.default.*`, an endpoint's in `cluster.direct.*`, or in its
  own cluster with `--stats-per-host`.

</details>

## Outlier detection

Outlier detection takes an upstream that keeps failing out of service for a while. Requests go to the next route: another
endpoint of the cluster, or another chained proxy.

<div class="mp-tabs" markdown>

**Command line**

```sh
java -jar microproxy.jar \
    --outlier-detection consecutive_5xx=5,base_ejection_time=30000,max_ejection_percent=50
```

**Properties**

```properties
outlier_detection = consecutive_5xx=5,base_ejection_time=30000,max_ejection_percent=50
```

**Java**

```java
MicroProxy.bootstrap().withOutlierDetection(OutlierDetection.builder()
        .consecutive5xx(5)
        .baseEjectionTime(Duration.ofSeconds(30))
        .maxEjectionPercent(50)
        .build());
```

</div>

**Set `max_ejection_percent`.** The default of 10 ejects nothing when there are fewer than ten routes:

| You have | Set |
|---|---|
| two routes, such as a proxy and its fallback | `max_ejection_percent=50`, or `always_eject_one_host=true` |
| a server reached directly, with no other route | `max_ejection_percent=100`, or `always_eject_one_host=true` |

When every route is ejected, requests get `503` with `UH` until one is back.

**If one route is a direct connection,** such as with `withFallbackToDirect(true)`, an ejected proxy means that every request goes out
directly. Leave outlier detection off if nothing may bypass the proxy, and the fallback too.

### Ejection time

The first ejection lasts `base_ejection_time`, the second twice that, up to `max_ejection_time`. Each `interval` in service
takes one step back off.

### Settings and defaults

A setting left out keeps its default. `default` alone sets them all, and `off` turns detection off. Times are in
milliseconds.

| Setting | Default | Meaning |
|---|---|---|
| `consecutive_5xx` | `5` | failures in a row that eject; `0` turns it off |
| `consecutive_gateway_failure` | `5` | the same for `502`, `503` and `504`. Only counted by default, see the enforcing settings below |
| `base_ejection_time` | `30000` | the first ejection |
| `max_ejection_time` | `300000` | the longest one, never below the base |
| `interval` | `10000` | how often groups are compared, and ejection counts wear off |
| `max_ejection_percent` | `10` | the share of a request's routes that may be out at once |
| `always_eject_one_host` | `false` | one route may be out, whatever the percentage |

<details markdown>
<summary>Comparing servers with each other: success rate and failure percentage</summary>

These compare the endpoints of a cluster, or the chained proxies offered for a request, over each `interval`. A server
reached directly has no group, so only the consecutive counts apply.

| Setting | Default | Meaning |
|---|---|---|
| `success_rate_minimum_hosts` | `5` | upstreams with enough requests to compare |
| `success_rate_request_volume` | `100` | requests an upstream needs in the interval |
| `success_rate_stdev_factor` | `1900` | how far below the mean is an outlier: 1.9 standard deviations |
| `failure_percentage_threshold` | `85` | the percentage of failures that makes an outlier |
| `failure_percentage_minimum_hosts` | `5` | upstreams with enough requests |
| `failure_percentage_request_volume` | `50` | requests an upstream needs |

- By default success rate ejects wherever detection is on. Failure percentage is only counted.
- An interval is judged when the group's next result comes in. One judged a whole interval late is dropped.
- An upstream in two groups is counted in each. Ejected for one, it is out of both.

</details>

<details markdown>
<summary>Detecting without ejecting: the enforcing settings</summary>

Each is the chance, in percent, that a detection ejects. At `0` it is only counted.

| Setting | Default |
|---|---|
| `enforcing_consecutive_5xx` | `100` |
| `enforcing_consecutive_gateway_failure` | `0` |
| `enforcing_success_rate` | `100` |
| `enforcing_failure_percentage` | `0` |

</details>

<details markdown>
<summary>What counts as a failure</summary>

**Of a server,** reached directly:

| Result | Counts as |
|---|---|
| a response | its status |
| a connection refused, timed out or failing TLS; a reset or close before the response head | `503` |
| no response head in time | `504` |
| a tunnel that opened | `200` |

**Of a chained proxy.** A client chooses the server, so what a server may have caused is not held against the proxy:

| Result | Counts as |
|---|---|
| no connection to the proxy, by TCP, TLS or a SOCKS login | `503` |
| a tunnel that opened; a response below `500` of an HTTP proxy, `403` and `407` included | a success |
| any other failure: silence, a close, a reset, nonsense | nothing, if the proxy still answers when it is asked itself; else a failure |

- A `5xx` of the proxy, or a SOCKS refusal, counts for nothing: the proxy is there, and says that it could not reach the server. So does
  whatever comes through its tunnel.
- **Asking the proxy:** on a new connection, with `OPTIONS *` and `Max-Forwards: 0`, or the SOCKS greeting, and nothing of any client. Any
  answer will do, a refusal too. So will a close, but not of a SOCKS5 proxy, which has to answer a greeting. It has 10 seconds, or the
  connect timeout if that is shorter. It is asked beside the request, once at a time, and the result holds for 5 seconds. The stats
  `proxy_checks` and `proxy_checks_failed` count this.
- **A proxy that hangs** is found some 80 seconds after the first of five requests: each waits for it up to the idle timeout, 70 seconds
  by default, and then it is asked. A shorter `--idle-timeout` or `--connect-timeout` shortens that.
- **A proxy that answers, but whose way out is dead, is never passed over.** Requests through it get no answer, and each waits up
  to 70 seconds before it goes to the next proxy, for as long as that lasts. A shorter `--idle-timeout` shortens the wait. To take
  such a proxy out, use a `ChainedProxyManager` that counts what `connectionFailed` tells.
- The request goes on to the next proxy in any case, if it can, and `ChainedProxy.connectionFailed` is called.

- Any other `5xx` ends a run of gateway failures. A status below `500` ends both runs.
- Not counted: a name that does not resolve, and an open circuit breaker.
- Nor are a kept-alive connection the server had closed, and what the proxy cut itself at a drain timeout.
- Nor is a request that ends before its response because the client left, or because the proxy ended it for the client's
  side (`request_timeout`, `max_stream_duration`, `drain_timeout`). It does not count as a success either.
  A connection attempt that fails meanwhile still counts, but not one that `max_stream_duration` cut short.
- Nor is what comes of a client that leaves its request unfinished, or a server could be ejected with a few uploads that never
  end. That is a timeout while the proxy waits for the rest of the request, and a reset, a close or a `5xx` from a server that
  gives up first, once the request has been unfinished for 3 seconds (and for a second after an end that came later).
  A server that ends each request sooner still counts. If yours gives a request less than 3 seconds, set a `request_timeout` below
  that limit. For a limit on silence alone, a shorter `stream_idle_timeout` does, and for HTTP/1.1 clients the idle connection
  timeout. The proxy then ends such an upload first, and the server is not counted.
- To detect a server that never answers while clients give up first, use active health checks, or set a
  per-try timeout shorter than theirs. That one applies only to requests the retry policy may retry, and not to WebSockets.
- Through a chained proxy only that proxy is counted, never the server behind it.
- Results of requests already under way when an upstream was ejected are not counted.

</details>

<details markdown>
<summary>Differences from Envoy, and limits</summary>

- An ejection ends when its time is up. Envoy's lasts up to an `interval` longer.
- There is no panic threshold: Envoy sends to ejected hosts when too few are healthy; here the answer is `503` with `UH`.
- Local and external errors are not told apart (`split_external_local_origin_errors` off).
- `max_ejection_percent` counts each request's own routes. Before an ejection the `ChainedProxyManager` is asked for them
  once more, which a round-robin manager will notice.
- Times are at most 2305843009213 ms.
- State is kept for at most 16384 upstreams. Past 1024, long idle ones are dropped. When it is full, servers with only a
  failure count go first; if that frees nothing, new upstreams are not counted.
- A [reverse-tunnel relay](reverse-tunnels.md#limits-and-upstream-resilience)'s backends have no outlier detection.

</details>

## A server that gives no stream

A server can accept a connection and then let no request onto it. Such a request has reached nobody, so it waits only
as long as it may take to connect: `--connect-timeout`, 40 seconds by default.

| Over | What the request waits for | Then |
|---|---|---|
| HTTP/2 | the server's first SETTINGS | it fails, as when connecting fails |
| HTTP/3, on a connection that has carried others | a free stream | it waits as long again, on one more connection |
| HTTP/3, on a new connection | a stream | it goes over TCP |

<details markdown>
<summary>Exactly how it waits</summary>

- **HTTP/2:** if the server's streams are all in use, there is no wait. The request makes another connection.
- **HTTP/3:** all that waited too long share the new connection. The old one finishes the requests it has, then
  closes. There are at most three for one server and trust manager, with those that its `GOAWAY` has ended for new
  requests. With three, requests go over TCP. For 10 seconds after one has waited in vain, the next wait a tenth of a second for a stream on that
  connection, not each the whole time.
- A server that gave no stream at all is reached over TCP for `upstreamFailureTimeout` (5 minutes), as after a failed
  handshake.
- A server without TCP cannot take such a request. The client gets the TCP error, and the log at `DEBUG` has the first
  reason.
- **In all:** by default, a request can spend 172 seconds before the server has it. That is two waits for an HTTP/3 stream (40
  each, and 1 for each handshake), then TCP (40), its TLS handshake (10) and the start of HTTP/2 (40). To allow less, set
  [`max_stream_duration`](protocol-policies.md#max_stream_duration). (`request_timeout` is about the client: how long it may take to
  send a request.)
- With `--connect-timeout 0` this wait still ends after 40 seconds. The server decides how long it takes, so there is
  always a limit.

</details>

## Names with several addresses

A name often has more than one address: IPv4 and IPv6, or one for each of several servers. When an address does not
connect, the proxy tries the next one. A broken IPv6 network, or one dead server of three, then costs a request a moment
instead of a `502`. This is on by default, and known as *Happy Eyeballs* (RFC 8305).

```sh
java -jar microproxy.jar --port 8080 --happy-eyeballs-delay 100
```

- **An address that fails** has the next one tried at once.
- **An address that stays silent** has the next one tried beside it after 250 ms, or `--happy-eyeballs-delay`. The first to
  connect is used, and the others are closed.
- **IPv4 and IPv6 take turns**, starting with the resolver's first address. At most four addresses are tried,
  so that a DNS answer with hundreds makes few connections.
- **The connect timeout is for all addresses together**, as in Envoy. Keep it well above the delay.
- **The address that worked is tried first** for the next ten minutes, while the name still has it.

`--no-happy-eyeballs` tries only the first address. In Java, use `withHappyEyeballs(false)` and
`withHappyEyeballsDelay(Duration)`.

**IPv4 comes first by default**, as Java's resolver sorts addresses that way, where RFC 8305 prefers IPv6. To start with IPv6,
run `java -Djava.net.preferIPv6Addresses=true -jar microproxy.jar`. The value `system` keeps the operating system's order.

All addresses are one connection attempt. A retry policy, a circuit breaker, outlier detection and a filter see one success
or one failure. The access log has the address that connected. The error in the debug log names each address tried.

<details markdown>
<summary>Where it applies, and what is judged</summary>

- It covers servers, chained proxies given by name, the servers of a cluster and their health checks, and the relays an
  agent dials.
- A `strict_dns` cluster has each address as a server of its own, so one address is tried for each.
- An address that connects but then fails, in its TLS handshake for example, is the one used: no other is tried.
- HTTP/3 goes to one address: the one that last worked over TCP, or else the first. If its handshake fails, the request goes
  over TCP, to any of the addresses.
- CONNECT-UDP, transparent QUIC, request mirrors and the external authorization service use one address.
- The [destination policy](../security.md#which-servers-clients-can-reach-ssrf) judges every address before it is tried.
- With a fixed local port (`withNetworkInterface`, or a chained proxy's `getLocalAddress`, with a port), one address is tried after the
  other, each with its part of the connect timeout: one connection has the port at a time.
- Your own `HostResolver` gives one address, unless it overrides `resolveAll`.
- `max_connections` of a circuit breaker counts one connection, though up to four sockets may be open while it is made. At
  most 1024 attempts run beside others at a time, and 64 of them for one client (its user, else its address; 96 for an IPv6 /56, 128
  for a /48). Past that, the next address is tried only when one fails.
- With `max_stream_duration`, or when the client leaves, all attempts end.
- Envoy remembers no address between connections.

</details>

## See what they did

| Look at | For |
|---|---|
| the [access log](../observability/access-logs.md) | the flags `URX`, `UO` and `UH` |
| [`/stats`](../reference/stats.md#http-listener-cluster-and-server-stats) | the counts below, for each [cluster](../observability/metrics.md#clusters-and-cardinality) |
| `/clusters` on the [admin listener](../observability/admin.md) | each cluster's thresholds, as `direct::default_priority::max_connections::1024` |
| `/config_dump` | `circuit_breakers`, `retry_policy`, `outlier_detection` and `happy_eyeballs` as they are in effect |

| Stat, under `cluster.<cluster>.` | Counts |
|---|---|
| `upstream_rq_retry` | requests sent again, the proxy's own resends included |
| `upstream_rq_retry_success` | retried requests that then got an answer the policy accepts |
| `upstream_rq_retry_limit_exceeded` | requests that ran out of retries |
| `upstream_rq_retry_overflow` | retries refused by `max_retries` or the budget |
| `upstream_cx_overflow` | connections refused by `max_connections` |
| `upstream_cx_other_address` | connections made to another address of a name than its first: a steady rise points at a dead address |
| `upstream_rq_pending_overflow` | requests refused by `max_pending_requests` or `max_requests` |
| `outlier_detection.ejections_active` | upstreams out of service now |
| `outlier_detection.ejections_enforced_total` | ejections so far |
| `outlier_detection.ejections_overflow` | ejections `max_ejection_percent` prevented |

<details markdown>
<summary>More stats, and the details scripts and filters see</summary>

- `upstream_rq_per_try_timeout` counts attempts whose per-try timeout ran out. Each attempt counts in `upstream_rq_total`
  and its status class.
- The gauges `circuit_breakers.default.cx_open`, `rq_pending_open`, `rq_open` and `rq_retry_open` are 1 while an upstream is
  at that threshold.
- `ejections_enforced_<why>` and `ejections_detected_<why>` split by `consecutive_5xx`, `consecutive_gateway_failure`,
  `success_rate` and `failure_percentage`. `ejections_consecutive_5xx` is Envoy's deprecated count. They exist only while
  detection is on.
- A refusal by a breaker has the details `proxy_failure:no_connection_available`.
- One by ejection has `proxy_failure:no_healthy_upstream`: `ProxyFailure.NoHealthyUpstream` in Java, and
  `"no_healthy_upstream"` in a script's `on_failure`.
- A request that succeeded after retries has no flag for them. A request that ran out has `URX` beside the last answer's own.

</details>
