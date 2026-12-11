# Overload manager

Watch the proxy's resources (heap, client connections, requests in progress) and, as one nears
its limit, shed load in steps rather than run out of memory: Envoy's overload manager. Use this
page to configure the monitors and the actions' thresholds, and to read the pressures from the
stats and the admin listener.

```sh
java -Xmx1g -jar microproxy.jar --port 8080 --admin-port 9901 \
    --overload-heap-max 90% \
    --overload-action reduce_timeouts=0.8:0.95 \
    --overload-action stop_accepting_requests=0.95 \
    --overload-fail-readiness

curl -s localhost:9901/overload
```

```java
HttpProxyServer proxy = MicroProxy.bootstrap()
        .withGlobalDownstreamMaxConnections(10_000)
        .withOverloadManager(OverloadManager.builder()
                .heapMonitorFraction(0.9)                       // full at 90% of -Xmx
                .connectionsMonitor()                           // against the 10 000 above
                .action(OverloadAction.REDUCE_TIMEOUTS, Trigger.scaled(0.8, 0.95))
                .action(OverloadAction.STOP_ACCEPTING_REQUESTS, Trigger.threshold(0.95).on("heap"))
                .action(OverloadAction.REJECT_INCOMING_CONNECTIONS, Trigger.threshold(1).on("connections"))
                .failReadinessOnStopAcceptingRequests(true)
                .build())
        .start();
```

## Resource monitors

Each monitor measures a pressure: 0 for idle, 1 for full. It can pass 1 when the resource goes
over the maximum the monitor was given.

| monitor | name | pressure |
|---|---|---|
| heap (`heapMonitor()`, `--overload-heap-max`) | `envoy.resource_monitors.fixed_heap` | the heap in use after the most recent garbage collection, over a maximum: the JVM's (`-Xmx`), a share of it (`90%`), or a fixed size (`1g`, as Envoy's `max_heap_size_bytes`) |
| client connections (`connectionsMonitor()`, `--overload-connections`) | `envoy.resource_monitors.global_downstream_max_connections` | the client connections open over `--global-downstream-max-connections` (see [Client connection limits](../security.md#client-connection-limits)), which this monitor needs |
| active requests (`activeRequestsMonitor(max)`, `--overload-max-active-requests`) | `microproxy.resource_monitors.active_requests` | the requests in progress (HTTP/1, HTTP/2 and HTTP/3 exchanges, tunnels included) over `max`; Envoy has no such monitor |
| your own (`monitor(name, supplier)`) | the name you give | whatever the `DoubleSupplier` returns |

The heap is sampled when the JVM reports that a garbage collection has ended (a listener on every
`GarbageCollectorMXBean`), and that sample stands until the next collection. The sample is the
heap in use at the end of the collection, as the notification records it (the heap pools' usage
after the collection, `GcInfo.getMemoryUsageAfterGc()`), not the heap in use when the notification
arrives, by which time the application has allocated again. Between collections the heap in use
also holds garbage, so reading it then would report pressure that the next collection removes.
Until the first collection, the heap in use now counts. After a young collection,
old-generation garbage still counts, until a mixed or full collection clears it.

With a concurrent collector (ZGC, Shenandoah), only the end of a collection cycle counts. Their
pause notifications record no heap usage and are ignored, since nothing has been reclaimed at a
pause. The sample at the end of a cycle includes what the application allocated while the cycle
ran, so under a high allocation rate it sits above the live data.

Every refresh interval (1 second by default, as Envoy's; `refreshInterval`,
`--overload-refresh-interval`) and after each garbage collection, the proxy measures every
monitor and works out every action's scale. A refresh is a few arithmetic operations, on a daemon
thread of its own or on the JVM's notification thread. Your own monitors run there too, so they
must be quick and must not block. One that throws keeps its last pressure and counts
`overload.<name>.failed_updates`.

The proxy refuses to start when a monitor cannot work: the connections monitor without a global
connection limit, or the heap monitor against the JVM's maximum when the JVM reports none.

## Actions and triggers

An action has one trigger per monitor it watches, or one for every monitor (it then takes the
highest pressure). Its scale, from 0 to 1, is the highest its triggers give:

- **Threshold** (`Trigger.threshold(0.95)`, `stop_accepting_requests=0.95`): 1 once the pressure is
  at the threshold or above it, 0 below. A pressure exactly at the threshold counts as over it, as
  in Envoy.
- **Scaled** (`Trigger.scaled(0.8, 0.95)`, `reduce_timeouts=0.8:0.95`): 0 at or below the scaling
  threshold, 1 at the saturation threshold or above it, and in between a straight line: at a
  pressure of 0.875 the scale is 0.5.

`@<monitor>` after a trigger (`0.95@heap`, `1@connections`, `0.5@active_requests`, or one of your
own monitors' names) makes it watch that monitor only. An action is **active** (saturated) while
its scale is 1.

| action | Envoy name | what it is for |
|---|---|---|
| `reduce_timeouts` | `envoy.overload_actions.reduce_timeouts` | shorten the idle connection timeout, the request head timeout and `stream_idle_timeout` towards their minimums as the scale rises, so that slow clients holding memory are dropped in seconds |
| `disable_http_keepalive` | `envoy.overload_actions.disable_http_keepalive` | close connections after their response: HTTP/1 `Connection: close`, HTTP/2 and HTTP/3 GOAWAY |
| `stop_accepting_requests` | `envoy.overload_actions.stop_accepting_requests` | answer new requests `503` with the `OM` response flag |
| `stop_accepting_connections` | `envoy.overload_actions.stop_accepting_connections` | stop accepting client connections; they wait in the listener's backlog |
| `reject_incoming_connections` | `envoy.overload_actions.reject_incoming_connections` | accept client connections and close them at once |

**Status:** the overload manager measures the pressures, works out each action's scale, and
reports both in the stats and on `/overload`; with `failReadinessOnStopAcceptingRequests` it also
fails `/ready`. The actions' effects on timeouts, keep-alive, requests and connections, as the
table describes them, are not applied by the proxy yet.

## Readiness

With `failReadinessOnStopAcceptingRequests(true)` (`--overload-fail-readiness`,
`overload.fail_readiness=true`), the admin's `/ready`, and the stats listener's, answer
`503 OVERLOADED` while `stop_accepting_requests` is active, so that a load balancer sends traffic
elsewhere. It needs a trigger for `stop_accepting_requests`: without one the proxy refuses to
start, since `/ready` would never fail. A failed health check (`HEALTH_CHECK_FAILED`) and the server's state (`DRAINING`, ...)
are reported first. `/live` is not affected. Envoy has no such option.

## Stats and the admin listener

With metrics on (the admin listener turns them on), the gauges have Envoy's names:

```
overload.envoy.resource_monitors.fixed_heap.pressure: 42
overload.envoy.overload_actions.reduce_timeouts.active: 0
overload.envoy.overload_actions.reduce_timeouts.scale_percent: 0
overload.envoy.overload_actions.stop_accepting_requests.active: 0
overload.envoy.overload_actions.stop_accepting_requests.scale_percent: 0
```

`pressure` is a percentage, rounded. `scale_percent` runs from 0 to 99 while an action scales and
is 100 only when it is saturated. Only configured actions have gauges. See the
[stats reference](../reference/stats.md).

`GET /overload` on the admin listener shows the same at the latest refresh, as JSON. Each
monitor's details (`used_bytes`, `current`, ...) are the reading its pressure was worked out from
at that refresh:

```json
{
  "enabled": true,
  "refresh_interval": "PT1S",
  "fail_readiness_on_stop_accepting_requests": true,
  "readiness_failed": false,
  "monitors": [
    {"name": "envoy.resource_monitors.fixed_heap", "pressure": 0.4213, "pressure_percent": 42,
     "used_bytes": 452354048, "max_bytes": 1073741824, "sampled_after_gc": true}
  ],
  "actions": [
    {"name": "envoy.overload_actions.reduce_timeouts", "triggers": ["0.8:0.95"], "scale": 0.0,
     "scale_percent": 0, "active": false}
  ]
}
```

The connections monitor adds `current` and `limit`, and the active requests monitor `current` and
`max`. Without an overload manager, `/overload` answers `{"enabled": false, "monitors": [],
"actions": []}`. The configuration shows in `/config_dump` under `overload_manager`.

## Configuration

| bootstrap | flag | property |
|---|---|---|
| `withOverloadManager(OverloadManager)` | | |
| `heapMonitor()`, `heapMonitor(maxBytes)`, `heapMonitorFraction(f)`, `heapMonitor("90%")` | `--overload-heap-max <bytes\|percent>` | `overload.heap_max` |
| `connectionsMonitor()` | `--overload-connections` | `overload.connections=true` |
| `activeRequestsMonitor(max)` | `--overload-max-active-requests <n>` | `overload.max_active_requests` |
| `monitor(name, supplier)` | | |
| `action(OverloadAction, Trigger)` | `--overload-action <action>=<threshold>[:<saturation>][@<monitor>]` (repeatable) | `overload.action.<action>` |
| `refreshInterval(Duration)` | `--overload-refresh-interval <millis>` | `overload.refresh_interval` |
| `failReadinessOnStopAcceptingRequests(true)` | `--overload-fail-readiness` | `overload.fail_readiness=true` |

Flags add to the overload manager a properties file (`--config`) sets up. A flag's trigger joins
the file's triggers for that action, or replaces the file's trigger on the same action and monitor
(`--overload-action stop_accepting_requests=0.9@heap` over
`overload.action.stop_accepting_requests=0.95@heap`). Two flags on the same action and monitor are
refused. A flag's refresh interval replaces the file's. A server and its clones each run
their own monitors on the same configuration; a clone's connections monitor weighs the
connections they share (see [Client connection limits](../security.md#client-connection-limits)).
