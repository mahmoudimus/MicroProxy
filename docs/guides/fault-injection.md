# Fault injection

Make a share of requests slow or failing on purpose, to see how your clients and services cope. It works from the command
line, from Java or from a script, as Envoy's fault filter does.

```bash
java -jar microproxy.jar --port 8080 --fault-delay 10:500 --fault-abort 5:503
```

Now 10% of requests wait 500 ms, and 5% are answered `503` without reaching the server. The
[access log](../observability/access-logs.md) marks them:

| Flag in the log | The request was |
|---|---|
| `DI` | delayed, then sent on as usual |
| `FI` | answered by the proxy, with the body `fault filter abort` |

## Settings

| Flag | Property | Does |
|---|---|---|
| `--fault-delay <percent>:<millis>` | `fault_delay` | delays that share of requests |
| `--fault-abort <percent>:<status>` | `fault_abort` | answers that share with a status, 200 to 599 |
| `--fault-header-control` | `fault_header_control=true` | lets [request headers](#header-control) add faults |

A percentage may be a fraction, such as `0.5`. A flag changes what a `--config` file sets up.

## From Java

`FaultInjection` is a [filter source](filters.md) that can also pick the requests and cap the damage:

```java
FaultInjection faults = FaultInjection.builder()
        .delay(10, Duration.ofMillis(500))     // 10% of requests wait 500 ms
        .abort(5, 503)                         // 5% are answered 503
        .when((request, flow) -> HttpUtil.normalizedPath(request).map(p -> p.startsWith("/api/")).orElse(false))
        .maxActiveFaults(100)                  // default: no limit
        .build();
MicroProxy.bootstrap().plusFiltersSource(faults).start();
```

- `maxActiveFaults(n)` caps the faulty requests in progress. One beyond the cap gets no fault.
- `random(new Random(seed))` makes a run repeatable.
- With a `ConcurrencyLimiter`, add the faults after it: `HttpFiltersChain.of(limiter, faults)`. A delayed request then
  holds its place, as a slow server would.

<details markdown>
<summary>Which requests get faults, and in what order</summary>

- Every request may, `CONNECT`s and those inside opened HTTPS included. A client refused with `407` gets none.
- The delay is drawn first, then the abort. A request that draws both is answered after the delay, with both flags.
- A `CONNECT` is never aborted with a `2xx`, which would tell the client that its tunnel is open.
- A delay holds only its own request, or its own HTTP/1 connection.
- `204`, `205` and `304` go out without a body. The response code details of an abort are `fault_filter_abort`.
- On the command line the order is: `--max-concurrent-per-client`, [external authorization](external-authorization.md),
  then the faults. A refused request gets no fault.

</details>

## Header control

With `--fault-header-control` (`headerControl(true)`), one request can ask for its own fault:

```bash
curl -x http://127.0.0.1:8080 -H 'x-envoy-fault-abort-request: 429' http://example.com/
```

| Header | Value |
|---|---|
| `x-envoy-fault-delay-request` | the delay, in milliseconds |
| `x-envoy-fault-abort-request` | the status to answer with, 200 to 599 |
| `x-envoy-fault-delay-request-percentage` | delay only this share of such requests, 0 to 100 (default 100) |
| `x-envoy-fault-abort-request-percentage` | abort only this share, 0 to 100 (default 100) |

> **Only for trusted clients.** Header control is off by default. With it, any client can make the proxy hold its requests
> for as long as it asks. Limit it with `when`, for example on `flow.getClientDetails().getUserName()`, and bound it with
> `maxActiveFaults`.

<details markdown>
<summary>When a request draws both a configured fault and a header's</summary>

- Headers only add faults. They never remove or change the configured ones.
- With two delays, the longer one counts. With two aborts, the configured status is sent.
- Values out of range are ignored. The headers reach the server as they came.

</details>

## From a Starlark script

A script can decide with any rule it likes. `ctx.add_response_flag("FI")` marks its answers as faults in the access log
and in `downstream_rq_response_flag.FI`. This one fails a share of the API's requests:

```python
load("@stdlib//random", "random")

# FAULT_PERCENT and FAULT_STATUS, from --script-var(-file): "10" and "503"
PERCENT = float(FAULT_PERCENT)
STATUS = int(FAULT_STATUS)

def on_request(req, ctx):
    if (req.normalized_path or "").startswith("/api/") and random.random() * 100 < PERCENT:
        ctx.add_response_flag("FI")
        return response(STATUS, "fault filter abort\n")
    return None
```

```bash
java -jar microproxy.jar --script faults.star \
    --script-var FAULT_PERCENT=10 --script-var FAULT_STATUS=503
```

Scripts need the [all jar](../getting-started/install.md#the-self-contained-all-jar). A script cannot wait, so use
`--fault-delay` for delays. Its answers have the response code details `filter`.

To give a route faults of its own, return them from [`filter_config`](scripting.md#per-route-filter-config):
`"fault": {"abort": "5:503"}`, or `False` for none. In Java that is `FaultInjection.PerRoute`.

## Stats

With [metrics](../observability/metrics.md) on:

| Stat | In Java | Counts |
|---|---|---|
| `fault.delays_injected` | `delaysInjected()` | requests delayed |
| `fault.aborts_injected` | `abortsInjected()` | requests aborted |
| `fault.active_faults` | `activeFaults()` | faults active now |
| `fault.faults_overflow` | `faultsOverflow()` | requests spared because `maxActiveFaults` was reached |

A second filter counts under `fault_2`.

<details markdown>
<summary>Differences from Envoy</summary>

- There are fixed delays and HTTP statuses only: no rate limit (`x-envoy-fault-throughput-response`) and no gRPC status
  (`x-envoy-fault-abort-grpc-request`).
- `when` replaces the settings by downstream node.
- Header faults add to the configured ones instead of replacing them, and their percentage has no cap.
- A route's config replaces the delay and abort. The filter's `when` does not apply to it, and header control stays off
  for a route set to `False`.
- A fault stops being active once its response is sent, not when the stream ends. `maxActiveFaults` is Envoy's
  `max_active_faults`, and `0` injects none.

</details>
