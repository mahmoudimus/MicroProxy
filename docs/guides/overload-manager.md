# Overload manager

Shed load in steps as the proxy nears its limits, instead of running out of memory. It watches the heap, the client
connections and the requests in progress, and acts when one gets close to full, as Envoy's overload manager does.

```sh
java -Xmx1g -jar microproxy.jar --port 8080 --admin-port 9901 \
    --overload-heap-max 90% \
    --overload-action reduce_timeouts=0.8:0.95 \
    --overload-action stop_accepting_requests=0.95 \
    --overload-fail-readiness
```

Here "full" is a heap at 90% of `-Xmx`. As it fills up:

| Heap, of that maximum | What clients see |
|---|---|
| below 80% | nothing |
| from 80% | slow and idle clients are dropped sooner and sooner |
| from 95% | new requests get `503`, and `/ready` fails so that the load balancer goes elsewhere |

Without any such option the launcher has `--overload-connections --overload-action reduce_timeouts=0.8:0.95`: slow and idle
clients go sooner when the [client connections](../security.md#client-connection-limits) near their limit. Options of yours
replace that. The heap is not watched by default: a healthy one may be nearly full just before a collection.

`curl -s localhost:9901/overload` shows where you are now. Refused requests have the flag `OM` in the
[access log](../observability/access-logs.md).

## What to watch

<a id="resource-monitors"></a>

A monitor measures a pressure: 0 is idle, 1 is full.

| Monitor | Flag | Full when |
|---|---|---|
| `heap` | `--overload-heap-max 90%`, or a size such as `1g` | the heap in use after a garbage collection reaches it |
| `connections` | `--overload-connections` | the clients reach the [limit on connections or on their memory](../security.md#client-connection-limits) |
| `active_requests` | `--overload-max-active-requests <n>` | `n` requests and tunnels are in progress |
| your own, in Java | `monitor(name, supplier)` | your `DoubleSupplier` returns 1 |

Pressures are measured every second and after each garbage collection.

<details markdown>
<summary>How the heap is measured, and rules for your own monitors</summary>

- The heap counts as it was at the end of the last garbage collection, since between collections it also holds garbage.
  Until the first one, the heap in use now counts.
- After a young collection, garbage in the old generation still counts until a mixed or full collection.
- With ZGC and Shenandoah only the end of a cycle counts. It includes what was allocated during the cycle, so it reads
  above the live data under a high allocation rate.
- `--overload-refresh-interval` (`refreshInterval`) sets how often pressures are measured.
- A pressure passes 1 when the resource goes over its maximum.
- Your own monitor must be quick and must not block. One that throws keeps its last pressure and counts
  `overload.<name>.failed_updates`.
- The proxy refuses to start when a monitor cannot work, such as `connections` with a global limit of `0`.
- Full names, as stats and `/overload` show them: `envoy.resource_monitors.fixed_heap`,
  `envoy.resource_monitors.global_downstream_max_connections` and `microproxy.resource_monitors.active_requests`. Envoy has
  no such monitor for the last.

</details>

## What to do about it

<a id="actions-and-triggers"></a>
<a id="actions-in-the-data-path"></a>

From gentle to drastic:

| Action | Effect |
|---|---|
| `reduce_timeouts` | [idle and slow clients](#timeouts-that-reduce_timeouts-scales) are dropped sooner |
| `disable_http_keepalive` | each connection closes after its response, so clients have to reconnect |
| `stop_accepting_requests` | new requests get `503`, before authentication and filters. Connections stay open |
| `stop_accepting_connections` | new connections wait in the backlog until it clears |
| `reject_incoming_connections` | new connections are closed at once |

Say when with `--overload-action <action>=<trigger>`, once for each:

| Trigger | The action |
|---|---|
| `stop_accepting_requests=0.95` | is on from a pressure of 0.95 |
| `reduce_timeouts=0.8:0.95` | grows from 0.8 to its full effect at 0.95 |
| `stop_accepting_requests=0.95@heap` | watches that monitor only. Without `@`, the highest pressure counts |

With a growing trigger, `stop_accepting_requests` and `disable_http_keepalive` hit a share of the requests: one in four, a
quarter of the way up. The two connection actions act only at the full effect.

Agents that connect on a [relay](reverse-tunnels.md#limits-and-upstream-resilience)'s `--tunnel-port` are exempt from the
connection actions.

<details markdown>
<summary>What each action does on each protocol, and where it is counted</summary>

| Action | Counted in |
|---|---|
| `stop_accepting_requests` | `http.<name>.downstream_rq_overload_close` |
| `disable_http_keepalive` | `http.<name>.downstream_cx_overload_disable_keepalive`, once per connection |
| `reject_incoming_connections` | `listener.<address>.downstream_cx_overload_reject` |

- `stop_accepting_requests` sets the response code details `overload`, and answers before the health check too.
- `disable_http_keepalive` sends `Connection: close` on HTTP/1 and GOAWAY on HTTP/2 and HTTP/3. Streams in progress end in
  their own time, with no `drain_timeout`. Later ones get `REFUSED_STREAM` or `H3_REQUEST_REJECTED`.
- `stop_accepting_connections` leaves the last accepted connection waiting, unread. The rest wait in the kernel's backlog,
  or in the QUIC listener's queue, and are served in order.
- `reject_incoming_connections` closes TCP connections before any read, and QUIC ones with `H3_EXCESSIVE_LOAD`. It comes
  before the client connection limits.
- Envoy's names are the same, prefixed with `envoy.overload_actions.`.
- **On a relay** with `--tunnel-same-listener`, agents are exempt from the connection actions once their upgrade is
  accepted. Agents on `--tunnel-port` always are, and have [places of their own](../security.md#client-connection-limits).
- **On an [agent](reverse-tunnels.md#agent):** `disable_http_keepalive` and the `idle_connection` timer leave the tunnels to
  the relay alone.

</details>

### Timeouts that `reduce_timeouts` scales

At the full effect each timeout is down to its minimum, 2 seconds unless you set one. Halfway up, it is halfway there.

| Timer | The timeout |
|---|---|
| `idle_connection` | of a client connection with nothing in progress |
| `request_head` | for a whole HTTP/1 request head, 30 seconds by default |
| `stream_idle` | while an HTTP/2 or HTTP/3 request body is read (`stream_idle_timeout`) |

```sh
--overload-timer-minimum request_head=1000 --overload-timer-minimum stream_idle=10%
```

A minimum is a time in milliseconds, or a share of the configured timeout.

While `reduce_timeouts` acts, an HTTP/1 client that takes nothing of a response for `idle_connection_timeout` (70 seconds) loses its
connection. At other times the proxy waits for it. Such a client may only be slow: Linux tells the proxy of progress in steps of
some 100 KB, so one that takes less than that in each `idle_connection_timeout` may be cut. With 70 seconds that is 1.5 KB a second;
think of it before you set a short timeout. HTTP/2 and HTTP/3 clients have that limit at all times.

<details markdown>
<summary>When a new timeout applies, HTTP/3 connections, and what is not scaled</summary>

- A timeout `t` with the minimum `m` becomes `t - s × (t - m)` at scale `s`. One already below its minimum, or turned off
  (`0`), stays as it is.
- A wait in progress keeps its timeout. HTTP/2 idle timers are checked at least once a second.
- `idle_connection` also covers a new connection's first bytes, and the reads of an HTTP/1 request.
- `stream_idle` scales the idle connection timeout when `stream_idle_timeout` is unset, or a filter's choice when it makes
  one.
- Not scaled: waits for servers, tunnels (`CONNECT`, WebSockets), and the idle timeout inside opened HTTPS on an HTTP/2 or
  HTTP/3 stream.
- Envoy's timers are `HTTP_DOWNSTREAM_CONNECTION_IDLE` and `HTTP_DOWNSTREAM_STREAM_IDLE`. It has none for the request head,
  and no default minimum: a timer without one is not scaled. Its `min_timeout` and `min_scale` are the two forms above.

**HTTP/3** follows the scale at once, for connections that are idle already too:

- The client is not told of the shorter timeout. The proxy closes with `CONNECTION_CLOSE`, `H3_NO_ERROR` and the reason
  `idle`, with no `GOAWAY` first. A request that crosses it on the way fails.
- A connection with a request stream open keeps the timeout agreed in the handshake (`max_idle_timeout`). So does one with
  a tunnel or WebSocket.
- Any packet from the client starts the time again, a PING too.
- The timeout is never below three times QUIC's probe timeout, which grows with the round-trip time.
- Trackers (`connectionTimedOut`) and the stats see a timeout.

</details>

## Readiness

With `--overload-fail-readiness`, `/ready` answers `503 OVERLOADED` while `stop_accepting_requests` is fully on. The load
balancer then sends traffic elsewhere. `/live` is not affected, so nothing restarts the proxy.

It needs a trigger for `stop_accepting_requests`, or the proxy refuses to start. `HEALTH_CHECK_FAILED` and `DRAINING` are
reported first. The [stats listener](../reference/admin-api.md#stats-listener)'s `/ready` does the same. Envoy has no such
option.

## Stats and the admin listener

`GET /overload` shows the latest measurement:

```json
{
  "enabled": true,
  "refresh_interval": "PT1S",
  "fail_readiness_on_stop_accepting_requests": true,
  "readiness_failed": false,
  "monitors": [
    {"name": "envoy.resource_monitors.fixed_heap", "pressure": 0.4213,
     "pressure_percent": 42, "used_bytes": 452354048, "max_bytes": 1073741824,
     "sampled_after_gc": true}
  ],
  "actions": [
    {"name": "envoy.overload_actions.reduce_timeouts", "triggers": ["0.8:0.95"],
     "scale": 0.0, "scale_percent": 0, "active": false}
  ]
}
```

For alerts, use the gauges:

| Gauge | Value |
|---|---|
| `overload.envoy.resource_monitors.fixed_heap.pressure` | the pressure, in percent |
| `overload.envoy.overload_actions.<action>.scale_percent` | how far the action is on, from 0 to 100 |
| `overload.envoy.overload_actions.<action>.active` | 1 while it is fully on |

<details markdown>
<summary>Other fields, and when it is off</summary>

- The connections monitor adds `current`, `limit`, `charged_bytes` and `max_bytes`, the active requests monitor `current` and `max`.
- Without an overload manager the answer is `{"enabled": false, "monitors": [], "actions": []}`.
- `scale_percent` is 100 only when the action is fully on. Only configured actions have gauges.
- `/config_dump` has the configuration under `overload_manager`.

</details>

## Configuration

In Java:

```java
MicroProxy.bootstrap()
        .withGlobalDownstreamMaxConnections(10_000)
        .withOverloadManager(OverloadManager.builder()
                .heapMonitorFraction(0.9)
                .connectionsMonitor()                    // against the 10 000 above
                .action(OverloadAction.REDUCE_TIMEOUTS, Trigger.scaled(0.8, 0.95))
                .action(OverloadAction.STOP_ACCEPTING_REQUESTS,
                        Trigger.threshold(0.95).on("heap"))
                .action(OverloadAction.REJECT_INCOMING_CONNECTIONS,
                        Trigger.threshold(1).on("connections"))
                .timerMinimum(Timer.REQUEST_HEAD, Duration.ofSeconds(1))
                .timerMinimum(Timer.STREAM_IDLE, TimerMinimum.ofShare(0.1))
                .failReadinessOnStopAcceptingRequests(true)
                .build())
        .start();
```

<details markdown>
<summary>Every setting, as a flag, a property and in Java</summary>

| Flag | Property | Java |
|---|---|---|
| `--overload-heap-max <bytes\|percent>` | `overload.heap_max` | `heapMonitor()`, `heapMonitor(maxBytes)`, `heapMonitor("90%")`, `heapMonitorFraction(f)` |
| `--overload-connections` | `overload.connections=true` | `connectionsMonitor()` |
| `--overload-max-active-requests <n>` | `overload.max_active_requests` | `activeRequestsMonitor(max)` |
| `--overload-action <action>=<trigger>` | `overload.action.<action>` | `action(OverloadAction, Trigger)` |
| `--overload-timer-minimum <timer>=<millis\|percent%>` | `overload.timer_minimum.<timer>` | `timerMinimum(Timer, Duration)`, `timerMinimum(Timer, TimerMinimum)` |
| `--overload-refresh-interval <millis>` | `overload.refresh_interval` | `refreshInterval(Duration)` |
| `--overload-fail-readiness` | `overload.fail_readiness=true` | `failReadinessOnStopAcceptingRequests(true)` |

- Flags add to what a `--config` file sets up. A trigger for the same action and monitor replaces the file's, and so do a
  timer minimum and the refresh interval.
- Two flags for the same action and monitor are refused.
- A server and its clones each run their own monitors. A clone's `connections` monitor weighs the connections they share.

</details>
