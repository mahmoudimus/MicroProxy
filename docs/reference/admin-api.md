# Admin endpoints

Every path of the admin API, with its method and answer, and the flags and properties that
configure the admin listener, draining and health checks. Use this page when scripting against the
admin listener; [Admin, readiness and draining](../observability/admin.md) explains the security
model, server states and draining.

## Paths

| path | method | answer |
|---|---|---|
| `/`, `/help` | GET | the paths and what they do |
| `/stats` | GET | the stats as `name: value` lines, histograms as their quantiles (Envoy's text dump); [`?filter=<regex>`](#stats-filter) keeps the names it finds, `?usedonly` the stats with a value, `?format=json` or `?format=prometheus` changes the form |
| `/stats/prometheus` | GET | Prometheus's text exposition format 0.0.4 (`text/plain; version=0.0.4; charset=utf-8`), with `?filter=` and `?usedonly` too |
| `/ready` | GET | `200 LIVE`, or `503` and the state: `DRAINING`, `INITIALIZING`, `PRE_INITIALIZING`, `HEALTH_CHECK_FAILED` after `/healthcheck/fail`, `OVERLOADED` while the [overload manager](../guides/overload-manager.md#readiness) stops requests and is told to fail readiness, `NOT_ACCEPTING` while a port for clients or for a relay's agents cannot accept connections (no file descriptor left, say; the proxy tries on, and is ready again 5 seconds after accepting works), or `NOT_READY` while the embedder's [readiness check](#stats-listener) is false; needs no token |
| `/live` | GET | `200 ALIVE`, or `503 STOPPED` once the proxy has stopped, or `503 NOT_ACCEPTING` when it is `LIVE` but its listener no longer accepts (closed, or its acceptor thread gone); starting and draining are alive, so a liveness probe does not restart a proxy finishing its exchanges. It opens no connection to the proxy |
| `/server_info` | GET | JSON: the version, state, uptime (`uptime_current_epoch`), listeners, the features in use (`h2`, `h2c`, `h3`, `quic`, `socks`, `masque`, `mitm`, `transparent`, `reverse_proxy`, `cache`, `replay`, `scripting`, `tracing`, ...), the drain settings, the JVM, and the command line, secrets redacted |
| `/listeners` | GET | a line per listener, `name::address::transport::protocols` (`edge::127.0.0.1:8080::tcp::http/1.1,h2c`), and `::not_accepting` after one that has stopped, or whose last accept failed; a relay's tunnel port is `<name>_tunnel` (`edge_tunnel::0.0.0.0:8443::tcp::tls,http/1.1,microproxy-tunnel/1`); `?format=json` |
| `/clusters` | GET | a line per cluster stat, `cluster::stat::value`, for `direct`, the chained proxies, `cache`, `replay` and, with `--stats-per-host`, each server; with the shared pool's state on `direct`; `?format=json` (histograms as count, p50 and p99) |
| `/config_dump` | GET | JSON: the configuration in effect (`security_warnings`: [what weakens a protection](../security.md#settings-that-weaken-a-protection); listener, modes, timeouts, limits, pool, chained proxies, HTTP/2 and HTTP/3 options, TLS, interception, filters, `filter_configs` (for each script, `filter_config_hook`: whether it defines [`filter_config`](../guides/scripting.md#per-route-filter-config); for each local rate limiter, `per_route`: the per-route config last seen under each name, up to 1024 names, as `name` and `config` text), trackers, tracer, stats, drain, health check, a relay's or an agent's reverse tunnels, a reverse proxy's routes and clusters (`reverse_routes`), admin, command line), every secret `[redacted]`: tunnel tokens among them; `destination_policy` lists the allowances (`permit_all`, `allowed_cidrs`, `allowed_hosts`) |
| `/certs` | GET | JSON: the TLS listener's certificates in use (file, subject, serial number, names, days until expiry), the CAs of its clients, when the files were read (`last_loaded`), and why the last reload failed (`reload_failure`, else `null`); never a key |
| `/reload_certs` | POST | reads the listener's [certificate files](../guides/forward-proxy.md#renewed-certificates) again now: `200`, or `500` and the reason when one cannot be used, and what it held stays in use; `400` when the listener has none |
| `/reload_config` | POST | reads the `--config` file again now and takes [what changed](../guides/reloading.md), all of it or nothing (JSON): `200`, `409` if it was refused, `202` if it takes longer than a minute, or `400` without `--config` |
| `/tunnels` | GET | a relay's connected [reverse-tunnel](../guides/reverse-tunnels.md#observability) agents, a line per agent, `backend::agent_id::address::age_seconds=<s>::active_streams=<n>::requests=<n>`, then `::instance=<id>` for one that named its [instance](../guides/reverse-tunnels.md#affinity) and `::going_away` for one that takes no new streams; `::kind=inverting-proxy` marks an [agent of google/inverting-proxy](../guides/reverse-tunnels.md#agents-of-googleinverting-proxy); `?format=json` gives `{"backends": [{"name", "agents": [{"agent_id", "kind" (only for those), "instance" (only when named), "remote_address", "connected_at", "age_seconds", "active_streams", "requests", "going_away"}]}]}`. Empty on a proxy that is no relay |
| `/logging` | GET, POST | GET lists the proxy's loggers and their levels; `POST /logging?level=<level>` sets them all, `POST /logging?<logger>=<level>` one (and its children) |
| `/healthcheck/fail` | POST | fails the health check: `/ready` and the [health-check path](../observability/admin.md#lifecycle-draining-and-shutdown) answer `503`, and connections drain as their next request comes |
| `/healthcheck/ok` | POST | restores it |
| `/drain_listeners` | POST | stops accepting connections now (open ones are left alone); with `?graceful`, drains for the drain time first, still accepting; `?inboundonly` is accepted, every proxy listener being inbound |
| `/quitquitquit` | POST | stops the proxy gracefully, as `stop()` does |
| `/overload` | GET | JSON: the [overload manager](../guides/overload-manager.md#stats-and-the-admin-listener)'s monitors with their pressures, and its actions with their triggers, scales and whether each is active, all at the latest refresh (each monitor's details are the reading its pressure came from); `{"enabled": false, ...}` without one |

Reads are `GET` (and `HEAD`); what changes the proxy takes `POST` only, so that a link or a
prefetch cannot change it; any other method gets `405` with an `Allow` header. An unknown path
gets `404` and the list. Envoy's other paths (`/certs`, `/memory`, `/runtime`,
`/stats/recentlookups`, `/reset_counters`, `/heap_dump`, `/hot_restart_version`, ...) are not
served: MicroProxy has no runtime-overridable settings, hot restarts or certificates to list.

## Stats filter

`?filter=` keeps the metrics whose name contains a match of a regular expression:

```bash
curl -sG localhost:9901/stats --data-urlencode 'filter=^cluster\..*_rq_(total|5xx)$'
```

The syntax is RE2's, as in Envoy: `.`, `[a-z]`, `^`, `$`, `|`, groups, `*`, `+`, `?` and `{2,5}`. A filter that is not
valid or too large gets `400` and the reason.

**Asked too often, `/stats` answers `503`.** Two answers are made at once, and up to 16 requests wait. One more gets `503`
at once. So does one that has waited for 2 seconds. The time runs from when the listener has read the request's head.
Health checks are not held up.

<details markdown>
<summary>Syntax and limits</summary>

- **Also supported:** `[^.]`, `[[:digit:]]`, `\d`, `\w`, `\s`, `\b`, `(?i)` and `\Q...\E`.
- **Not supported:** lookaround, backreferences, possessive repetitions, classes within classes, `\p{...}`, `\x2e` and
  characters outside ASCII, which no metric's name has.
- **Size:** 1024 characters, groups nested 100 deep, and repetitions of up to 1000. Repetitions count as if written out,
  up to about 10,000 characters: `(abc){1000}` is fine, `((abc){1000}){4}` is not.
- **Time:** a request with a filter gets `503` if its answer is not made within those 2 seconds, the wait
  included. One without a filter takes what it takes, once it has begun.

</details>

## Stats listener

The admin listener can drain and stop the proxy, so it belongs on loopback, and it fails closed:
an admin address that is not loopback, with no token, makes startup fail with an
`IllegalStateException` (the launcher prints the message and exits with status 2) before anything
binds. A wildcard address (`0.0.0.0`, `::`), any other interface address and a host name that
resolves to a non-loopback address all count as not loopback. Give it a token, or pass
`--admin-insecure` (`withAdminInsecure(true)`, `admin_insecure`) to run it unauthenticated, which
logs a warning that names the address. The stats listener below is exempt: it serves no path that
changes the proxy. Prometheus and the
kubelet's probes connect to the pod's address. The stats listener (`withStatsListener`,
`--stats-port`, `--stats-address`) serves only `/stats`, `/stats/prometheus`, `/ready` and
`/live` (and `/`, their list), with `GET` and `HEAD`: nothing it answers changes the proxy, it
needs no token, and it never reads a request's body. Any other path gets `404`, any other method
`405`. It can run alongside the admin listener or alone, and turns metrics on.

`--stats-port` listens on `127.0.0.1`. For Prometheus or a kubelet that connects from elsewhere, use `--stats-address
0.0.0.0:9902` or one address. Whoever can reach it can read the stats, so the proxy logs [a
warning](../security.md#settings-that-weaken-a-protection).

`withStatsListenerPaths` (`--stats-paths`, `stats_paths`) adds paths that answer as one of those
four, so that the listener fits the layout the platform expects; for Spring Boot Actuator's:

```
--stats-port 9902 --stats-paths /metrics=/stats/prometheus,/health=/ready,/health/liveness=/live,/health/readiness=/ready
```

`withReadinessCheck(BooleanSupplier)` adds an embedder's condition to `/ready` on both listeners
(`503 NOT_READY` while it is false or throws). It is asked on every `/ready`; it changes neither
the proxy's state nor its health-check path nor `/live`.

## Slow and stalled clients

Both listeners cut off clients that keep them waiting, by closing the connection:

| A client | Has |
|---|---|
| sending a request's head | 5 seconds from its first byte, however steadily bytes come |
| reading an answer, or sending a body it announced | 10 seconds |

Each listener serves 64 requests at once. When one more comes, it cuts off the first client that has yet to send its
request's head. If there is none, it cuts off the first one it waits for otherwise. So clients that stall do not keep
health checks from an answer.

**This is no protection against a flood.** Let only your monitoring reach these ports.

<details markdown>
<summary>What a flood can still do</summary>

- **Slow down or cut off honest requests.** With 64 clients that stall after their head, the next one can cut off a
  scrape that is being made or read. Enough new connections at once can cut off a request whose head is on its way.
- **Get scrapes refused.** Many requests for `/stats` make others get `503`.
- **Use up file descriptors.** A connection that sends nothing uses no thread, and is closed after 30 to 40 seconds. But
  their number is not limited, and the whole proxy shares the descriptors. `-Djdk.httpserver.maxConnections=1000` limits
  it for every `com.sun.net.httpserver` server in the process. Connections past it are closed at once, health checks
  among them.
- **Take the place of idle connections.** Java's server keeps 200 idle connections open after an answer. Others are
  closed after theirs, so a client has to connect again.
- **When all 64 are being worked on,** such as by a readiness check that hangs, a new connection is closed.

</details>

## Flags and properties

| flag | property | meaning |
|---|---|---|
| `--admin-port <port>` | `admin_port` | serve the admin API on this port of `127.0.0.1` (0 for any free port) |
| `--admin-address <host:port>` | `admin_address` | on another address, such as `0.0.0.0:9901` or `[::1]:9901` |
| `--admin-token <token>` | `admin_token` | require the token on every path but `/ready`; needed when the address is not loopback |
| `--admin-token-file <file>` | | the same, from the file's first line (kept out of the process list) |
| `--admin-insecure` | `admin_insecure` | start with an admin address that is not loopback and no token, with a warning (`withAdminInsecure(true)`); `/config_dump` shows it as `admin.insecure` |
| `--stats-port <port>` | `stats_port` | serve the read-only [stats listener](#stats-listener) on this port of `127.0.0.1` (0 for any free port) |
| `--stats-address <host:port>` | `stats_address` | on this address, with a warning if it is not loopback |
| `--stats-paths <paths>` | `stats_paths` | more paths for it, `<path>=<stats path>` pairs, comma-separated |
| `--drain-time <seconds>` | `drain_time` | how long a drain lasts, and how long stopping lets exchanges finish (default 10) |
| `--drain-strategy <strategy>` | `drain_strategy` | `gradual` (the default) or `immediate` |
| `--health-check-path <path>` | `health_check_path` | answer health checks on the proxy's listener |
| `--health-check-pass-through` | `health_check_pass_through` | forward a healthy health check to the server instead |
| `--overload-fail-readiness` | `overload.fail_readiness` | `/ready` answers `503 OVERLOADED` while the overload manager's `stop_accepting_requests` is saturated; needs a trigger for that action |
