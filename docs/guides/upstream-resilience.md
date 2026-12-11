# Upstream resilience

Protect servers and chained proxies from more traffic than they can take, and keep one slow
upstream from tying up the proxy. Use this page to set Envoy's circuit breakers per destination
and per chained proxy, and to read what they did from the stats and the access log.

## Circuit breakers

A circuit breaker limits what the proxy has in use with one upstream at once. Over a limit, the
request (or `CONNECT`) is answered `503 Service Unavailable` at once, with the `UO` response
flag, instead of waiting behind the others until the connect timeout. The thresholds and their
defaults are Envoy's, but the breakers are off until you set them (see below):

| threshold | what counts against it | Envoy's default |
|---|---|---|
| `max_connections` | connections open to the upstream, idle ones included: TCP connections (whatever they carry: HTTP/1.1, an HTTP/2 connection's streams, a `CONNECT` tunnel), and each tunnel or request stream through an HTTP/2 chained proxy. A request that needs a new connection is refused; one that finds an idle connection (its client's, or a pooled one) is not | `1024` |
| `max_pending_requests` | requests and `CONNECT`s waiting for a connection: connecting, waiting for a pooled connection (`--shared-pool` with its per-host limit), or for a stream on an HTTP/2 connection being made | `1024` |
| `max_requests` | requests in progress to the upstream, from the moment the proxy starts looking for a connection until the response is relayed (`CONNECT` tunnels count as connections, not requests) | `1024` |
| `max_retries` | retries in progress to the upstream, for the retry policy | `3` |

An upstream is:

- the destination `host:port` for requests and tunnels that go straight to the server (each port
  of a host is an upstream of its own);
- the chained proxy, by its address, for everything that goes through it, whatever the
  destination: a proxy's thresholds cover all the traffic sent through it.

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

A destination is named as requests name it: the host in lower case and the port
(`[2001:db8::1]:443` for an IPv6 literal). A chained proxy is named by its address as the
`ChainedProxy` gives it (`getChainedProxyAddress()`): the host name it was configured with, or
the IP address.

`max_retries` is read and shown with the others; the retry policy enforces it.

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
  retries refused by `max_retries`. The gauges `circuit_breakers.default.cx_open`,
  `rq_pending_open`, `rq_open` and `rq_retry_open` are 1 while an upstream of the cluster is at
  that threshold ([Stats](../reference/stats.md#http-listener-cluster-and-server-stats)).
- **Admin listener:** `/clusters` lists each cluster's thresholds as Envoy does
  (`<cluster>::default_priority::max_connections::1024`, and a `circuit_breakers` object with
  `?format=json`), and `/config_dump` the configured ones under `circuit_breakers`.

QUIC connections to HTTP/3 servers (`--http3-upstream`) are not counted against
`max_connections`; their requests count against `max_requests` as any others do.
