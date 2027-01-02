# Metrics, Prometheus and statsd

Count requests, errors, latencies and connections, and send them to Prometheus or statsd. The names are Envoy's, so
dashboards and alerts written for Envoy work.

<a id="metrics-envoy-compatible-stats"></a>

```sh
java -jar microproxy.jar --port 8080 --name edge --stats-port 9902
```

```console
$ curl -s 'localhost:9902/stats?filter=downstream_rq_.xx&usedonly'
http.edge.downstream_rq_2xx: 1042
http.edge.downstream_rq_5xx: 3
```

`--stats-port` serves the stats, read-only and without a token, on this machine only. The [admin interface](admin.md)
serves them too.

## Send them somewhere

**Prometheus** scrapes `/stats/prometheus`. If it runs on another machine, open an address for it, such as
`--stats-address 10.0.0.5:9902`. Whoever can reach that address can read the stats, so let in only Prometheus:

```yaml
scrape_configs:
  - job_name: microproxy
    metrics_path: /stats/prometheus
    static_configs: [{targets: ["proxy.internal:9902"]}]
```

**statsd or DogStatsD** gets them every 5 seconds over UDP:

```sh
java -jar microproxy.jar --port 8080 --statsd 127.0.0.1:8125
java -jar microproxy.jar --port 8080 --dogstatsd 127.0.0.1:8125    # with tags
```

**An OpenTelemetry collector** gets them from the [OpenTelemetry module](opentelemetry.md).

<details markdown>
<summary>From Java</summary>

```java
StatsRegistry stats = StatsRegistry.builder().prefix("envoy").build();
HttpProxyServer proxy = MicroProxy.bootstrap().withName("edge").withStats(stats).start();

String scrape = StatsFormatter.prometheus(proxy.getStats());
// Every 5 seconds, until close():
StatsdSink sink = StatsdSink.builder(stats, "127.0.0.1:8125").build().start();
```

`withMetrics(true)` makes a registry for you. The classes are in `org.microproxy.stats`.

</details>

## What to watch

| Stat | Tells you |
|---|---|
| `http.<name>.downstream_rq_5xx` | errors clients see |
| `http.<name>.downstream_rq_time` | how long requests take, in milliseconds |
| `listener.<address>.downstream_cx_active` | open client connections |
| `cluster.<cluster>.upstream_cx_connect_fail` | servers that cannot be reached |

The [stats reference](../reference/stats.md) lists them all.

## Names and tags

Prometheus gets the variable parts of a name as labels:

| In `/stats` and statsd | In Prometheus |
|---|---|
| `cluster.direct.upstream_rq_2xx` | `envoy_cluster_upstream_rq_xx{envoy_cluster_name="direct",envoy_response_code_class="2"}` |

`--stats-prefix microproxy` changes the `envoy` in front.

<details markdown>
<summary>Every label, and the histogram buckets</summary>

| Label | Value |
|---|---|
| `envoy_http_conn_manager_prefix` | the proxy's name (`--name`, `withName`) |
| `envoy_cluster_name` | the [cluster](#clusters-and-cardinality) |
| `envoy_listener_address` | `0.0.0.0_8080`, `[__1]_8080` |
| `envoy_response_code_class` | `2` for `2xx` |
| `microproxy_response_flag` | the [response flag](../reference/response-flags.md) |
| `microproxy_chained_proxy` | the [checked chained proxy](../guides/chained-proxies.md#health-checks), as `proxy_example_com_3128` |
| `microproxy_direction` | `downstream` or `upstream` |
| `microproxy_quic_scope`, `microproxy_quic_error`, `microproxy_congestion_controller`, `microproxy_drop_reason` | for QUIC |
| `microproxy_socks_version`, `microproxy_socks_reply`, `microproxy_reject_reason` | for SOCKS, and for refused CONNECT-UDP requests |
| `microproxy_tunnel_kind`, `microproxy_tunnel_backend`, `microproxy_close_code` | for tunnels and WebSockets |
| `microproxy_hook`, `microproxy_script`, `microproxy_script_hook`, `microproxy_budget` | for filters' and scripts' calls |

Histograms have Envoy's buckets, in milliseconds: 0.5, 1, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000,
60000, 300000, 600000, 1800000 and 3600000. Prometheus shows them as `_bucket{le="..."}`, `_sum` and `_count`.

</details>

## Clusters and cardinality

A cluster is where a request went:

| Request | Cluster |
|---|---|
| straight to a server | `direct`, for all servers together |
| through a chained proxy | its address, as `proxy_example_com_3128` |
| to a reverse proxy's [cluster](../guides/reverse-proxy.md#several-upstreams-routes-and-clusters) | that cluster's name |
| answered from the cache or a replay | `cache` or `replay` |

`--stats-per-host` gives each server its own cluster, such as `api_example_com_443`. At most 100 servers and chained proxies
get one, so that clients cannot fill the memory. The rest share the cluster `other`.

<details markdown>
<summary>Changing the limit</summary>

- `--stats-max-clusters <n>` (`maxClusters`) sets another limit.
- `--stats-cluster-lru` (`clusterOverflow(Overflow.LRU)`) drops the least recently used cluster's stats instead of using
  `other`. They start from zero if it comes back.
- `--stats-per-host` is `perHostClusters(true)` in Java.
- The host in a cluster's name is in lower case, without a final dot, and an IPv6 address in its shortest form without a
  zone: `x.example.` and `X.EXAMPLE` count as `x.example`.
- A reverse proxy's clusters are always kept. HTTP/3 connections their requests open count in them too.

</details>

## Script stats

A script's `stats` module makes metrics of its own, named `script.<name>`:

```python
BLOCKED = stats.counter("blocked")          # looked up once, at load time

def on_request(req, ctx):
    stats.histogram("path_length").record(len(req.path))
    path = req.normalized_path                # None if servers may read it in different ways
    if path == None or path.startswith("/admin"):
        BLOCKED.inc()
        return response(403)
```

A script can make 100 of them (`maxScriptStats`). Past that, new names count nothing, and a warning is logged once.

<details markdown>
<summary>Methods</summary>

| Metric | Has |
|---|---|
| counter | `inc(n=1)`, `value` |
| gauge | `set(v)`, `inc(n=1)`, `dec(n=1)`, `value` |
| histogram | `record(x)`, `count` |

Without metrics on, they do nothing.

</details>

## Settings

| Flag | Property | Does |
|---|---|---|
| `--metrics` | `metrics` | keeps the stats. Every flag below that serves or sends them, and `--admin-port`, turns it on |
| `--stats-port <port>` | `stats_port` | serves them on the [stats listener](../reference/admin-api.md#stats-listener) |
| `--statsd <host:port>` | | sends them to statsd, and once more at the end |
| `--dogstatsd <host:port>` | | the same, with tags |
| `--stats-prefix <prefix>` | `stats_prefix` | the prefix of exported names, `envoy` by default |

<details markdown>
<summary>What the numbers leave out, and what metrics cost</summary>

- QUIC connections are counted when they close, so `quic.*` counters lag. `connections_active` and
  `QuicConnection.stats()` are live.
- `quic.upstream.migrations` counts only moves to a server's preferred address. A relayed transparent flow counts in no
  `quic.*` stat.
- `http2.*.outbound_flood` does not exist here, as writes block rather than queue.
- Headers with underscores are counted for all protocols together:
  `http.<name>.downstream_rq_headers_with_underscores_rejected` and `_dropped`. Envoy counts them per codec, as
  `requests_rejected_with_underscores_in_headers` and `dropped_headers_with_underscores`.
- `upstream_cx_destroy_*` and `downstream_cx_destroy_*` say who closed first only where the proxy saw it.
- statsd gets a histogram as its mean and count (one timer, sampled at `1/n`), not its spread. DogStatsD lines look like
  `name:1|c|#tag:value`.
- Counting a request is a few additions and allocates nothing. `AllocationTest` and `StatsFastPathTest` check it.

</details>
