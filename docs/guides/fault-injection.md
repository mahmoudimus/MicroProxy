# Fault injection

Delay a percentage of requests by a fixed time, or answer a percentage with an error status, as
Envoy's fault filter does, with Envoy's `DI` and `FI` response flags and stats. Use this page to
test how clients and services cope with a slow or failing dependency, from Java, the command line
or a Starlark script.

`org.microproxy.extras.FaultInjection` is a filters source. It delays requests before they go on,
and answers others itself instead of forwarding them:

```java
FaultInjection faults = FaultInjection.builder()
        .delay(10, Duration.ofMillis(500))     // 10% of requests wait 500 ms
        .abort(5, 503)                          // 5% are answered 503
        .when((request, flow) -> request.uri().contains("/api/"))
        .maxActiveFaults(100)                   // default: no limit
        .build();
MicroProxy.bootstrap().plusFiltersSource(faults).start();
```

- **Delay:** `delay(percent, Duration)` sleeps the exchange's virtual thread in
  `clientToProxyRequest`, so only that exchange (that HTTP/2 or HTTP/3 stream, or that HTTP/1
  connection) waits. The request then goes on as usual. It gets the `DI` flag.
- **Abort:** `abort(percent, status)` answers the request with the status (200 to 599) and a
  plain-text `fault filter abort` body, as Envoy does (no body with `204`, `205` or `304`, which
  RFC 9110 forbids one). It gets the `FI` flag and the response code details
  `fault_filter_abort`.
- **Both:** the delay is drawn first, then the abort, each with its own percentage. A request
  that draws both is answered once the delay has passed, with both flags.
- **Which requests:** every request by default, `CONNECT`s and the requests inside intercepted
  sessions included; `when((request, flow) -> ...)` narrows them. The filter runs after proxy
  authentication, so clients refused with `407` are never delayed. A `CONNECT` is never aborted
  with a 2xx status, which would tell the client its tunnel is open (RFC 9110 section 9.3.6); it
  can still be delayed, or aborted with another status.
- **At most so many at once:** `maxActiveFaults(n)` (Envoy's `max_active_faults`) caps the
  faults active at once: exchanges that got a fault and whose response has not been sent yet. A
  request that draws a fault beyond the cap gets none and counts in `faults_overflow`. `0`
  injects none.
- **Repeatable runs:** percentages are drawn from each thread's `ThreadLocalRandom`;
  `random(new Random(seed))` draws them from a generator of your own instead.
- **Order:** add it after a `ConcurrencyLimiter` (`HttpFiltersChain.of(limiter, faults, ...)`),
  so a delayed request holds its permit as a slow server would. The filter reads request heads
  only, so bodies keep the fast path.

## From the command line

| Flag | Property | |
|---|---|---|
| `--fault-delay <percent>:<millis>` | `fault_delay` | delay that percentage of requests by that many milliseconds |
| `--fault-abort <percent>:<status>` | `fault_abort` | answer that percentage of requests with that status |
| `--fault-header-control` | `fault_header_control=true` | let the request headers below add faults |

```bash
java -jar microproxy.jar --fault-delay 10:500 --fault-abort 5:503
```

The flags change a fault filter that a properties file (`--config`) set up, else add one after
the concurrency limiter of `--max-concurrent-per-client` and the
[external authorization](external-authorization.md) filter, or first among the filters. Wherever
the settings come from, the command line or the properties file, the order is the same: the
limiter, then the authorization check, then the faults, so a refused request gets no fault.

## Header control

With `headerControl(true)` (`--fault-header-control`), a request can add faults of its own with
Envoy's headers:

| Header | Value |
|---|---|
| `x-envoy-fault-delay-request` | the delay, in milliseconds (above 0) |
| `x-envoy-fault-delay-request-percentage` | the percentage of such requests to delay, an integer from 0 to 100 (default 100) |
| `x-envoy-fault-abort-request` | the status to answer with, from 200 to 599 |
| `x-envoy-fault-abort-request-percentage` | the percentage of such requests to abort, an integer from 0 to 100 (default 100) |

The headers only add faults. The configured faults are drawn first, exactly as without header
control, and no header removes or changes them: a header percentage of `0`, a delay of `0` or
another status leaves a request the configured faults hit with those faults. A request that draws
both a configured and a header delay waits the longer one; one the configured abort hits gets the
configured status. Values that are not numbers in range are ignored. The headers reach the server
as they came.

```bash
curl -x http://127.0.0.1:8080 -H 'x-envoy-fault-abort-request: 429' http://example.com/
```

Header control is off by default, as in Envoy: with it, any client can make the proxy hold its
requests for as long as it asks. Turn it on only for trusted clients (with `when`, for example on
`flow.getClientDetails().getUserName()`) and bound it with `maxActiveFaults`.

## Flags and stats

The access log's `%RESPONSE_FLAGS%` shows `DI` and `FI` (see
[Response flags](../reference/response-flags.md#response-flags-and-details)), and
`%RESPONSE_CODE_DETAILS%` shows `fault_filter_abort` for an abort. A proxy with metrics
registers the filter's stats under `fault` (`fault_2` for a second filter), with Envoy's names:

| Stat | Type | |
|---|---|---|
| `fault.delays_injected` | counter | requests delayed |
| `fault.aborts_injected` | counter | requests aborted |
| `fault.faults_overflow` | counter | requests that drew a fault while `maxActiveFaults` were active |
| `fault.active_faults` | gauge | faults active now |

The same numbers are on the filter: `delaysInjected()`, `abortsInjected()`, `faultsOverflow()`
and `activeFaults()`.

## From a Starlark script

A script can inject faults of its own, with any rule it likes, and mark them `FI` with
`ctx.add_response_flag` so that access logs and `downstream_rq_response_flag.FI` count them as
Envoy's tools expect. This one fails a share of the API's requests:

```python
load("@stdlib//random", "random")

# FAULT_PERCENT and FAULT_STATUS, from --script-var(-file): "10" and "503"
PERCENT = float(FAULT_PERCENT)
STATUS = int(FAULT_STATUS)

def on_request(req, ctx):
    if req.path.startswith("/api/") and random.random() * 100 < PERCENT:
        ctx.add_response_flag("FI")
        return response(STATUS, "fault filter abort\n")
    return None
```

```bash
java -jar microproxy-starlark/target/microproxy-starlark-${MICROPROXY_VERSION}-all.jar --script faults.star --script-var FAULT_PERCENT=10 --script-var FAULT_STATUS=503
```

The script's answer has the response code details `filter`, as any script answer does. A
script cannot wait (hooks run under a time budget), so use `--fault-delay` or `FaultInjection`
for delays; both work alongside a script.

## Differences from Envoy

- Only fixed delays and HTTP aborts: no response rate limit (`x-envoy-fault-throughput-response`),
  no gRPC status aborts (`x-envoy-fault-abort-grpc-request`), and no downstream-node settings
  (`when` covers those). Per-route faults come from a script's
  [`filter_config`](scripting.md#per-route-filter-config) (`"fault": {"abort": "5:503"}`, or `False`
  for none, header control included), or `FaultInjection.PerRoute` from Java. They replace the
  filter's delay and abort, and the filter's `when` does not apply to them.
- Percentages are of 100; a configured one may be fractional (`0.5`).
- Header control adds the headers' faults to the configured faults instead of replacing them,
  as two Envoy fault filters would (one with the configured faults, one with `header_delay` and
  `header_abort` at 100%): the configured faults apply to every request, with the headers or
  without, and a header percentage is not capped by the configured one.
- A fault stops counting as active once its response has been sent, rather than when the stream
  is destroyed.
