# OpenTelemetry

Trace each request through the proxy, and send traces, metrics and access logs to an OpenTelemetry collector. From there
they go to Jaeger, Tempo, Prometheus or a vendor.

```sh
OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318 OTEL_SERVICE_NAME=edge \
    java -jar microproxy.jar --port 8080
```

Setting the endpoint is enough to turn it on. Each request then shows as two spans in one trace, between the client's and
the server's own:

```text
client  ->  GET (SERVER, the proxy's)  ->  GET (CLIENT, one per attempt)  ->  server
```

This needs the `microproxy-otel` module. The [all jar](../getting-started/install.md#the-self-contained-all-jar) has it. In
an application, add `io.github.mahmoudimus:microproxy-otel`. It needs nothing but the JDK.

## Setup with an OpenTelemetry Collector

A collector that sends traces to Jaeger, and prints the rest:

```yaml
# otel-collector.yaml
receivers:
  otlp:
    protocols:
      http:
        endpoint: 0.0.0.0:4318
exporters:
  debug:
    verbosity: detailed
  otlp/jaeger:
    endpoint: jaeger:4317
    tls:
      insecure: true
service:
  pipelines:
    traces: {receivers: [otlp], exporters: [otlp/jaeger, debug]}
    metrics: {receivers: [otlp], exporters: [debug]}
    logs: {receivers: [otlp], exporters: [debug]}
```

```sh
docker run -p 4318:4318 -v $PWD/otel-collector.yaml:/etc/otelcol/config.yaml \
    otel/opentelemetry-collector
```

The proxy speaks OTLP over HTTP, not gRPC: use port 4318, not 4317.

## Settings

Use the standard `OTEL_*` variables, or flags, which win over them:

<div class="mp-tabs" markdown>

**Command line**

```sh
java -jar microproxy.jar --port 8080 \
    --otel --otel-endpoint http://localhost:4318 \
    --otel-sampler parentbased_traceidratio:0.1 \
    --otel-propagators tracecontext,b3multi
```

**Java**

```java
Telemetry otel = Telemetry.fromEnvironment()     // the OTEL_* variables, then:
        .serviceName("edge")
        .sampler(Sampler.parentBased(Sampler.traceIdRatio(0.1)))
        .propagators(List.of(Propagators.TRACE_CONTEXT, Propagators.B3_MULTI))
        .header("authorization", "Bearer " + token)
        .build();
HttpProxyServer proxy = otel.install(MicroProxy.bootstrap().withPort(8080)).start();
```

</div>

| To set | Flag | Variable | Default |
|---|---|---|---|
| the collector | `--otel-endpoint <url>` | `OTEL_EXPORTER_OTLP_ENDPOINT` | `http://localhost:4318` |
| the service's name | `--otel-service-name <name>` | `OTEL_SERVICE_NAME` | `microproxy` |
| a header, such as a login | `--otel-header <k=v>` | `OTEL_EXPORTER_OTLP_HEADERS` | none |
| what is sent | `--otel-signals traces,metrics,logs` | `OTEL_{TRACES,METRICS,LOGS}_EXPORTER`, `otlp` or `none` | all three |
| which requests are traced | [`--otel-sampler`](#sampling) | `OTEL_TRACES_SAMPLER`, `OTEL_TRACES_SAMPLER_ARG` | all new ones |
| what spans leave out | [`--otel-redact-query`](#keep-secrets-out) and others | | nothing |
| the trace headers | [`--otel-propagators <list>`](#propagation) | `OTEL_PROPAGATORS` | `tracecontext` |

<details markdown>
<summary>Every other flag and variable</summary>

| To set | Flag | Variable | Default |
|---|---|---|---|
| the encoding, `http/protobuf` or `http/json` | `--otel-protocol <p>` | `OTEL_EXPORTER_OTLP_PROTOCOL` | `http/protobuf` |
| compression, `gzip` or `none` | `--otel-compression <c>` | `OTEL_EXPORTER_OTLP_COMPRESSION` | `none` |
| time for one export, in ms | | `OTEL_EXPORTER_OTLP_TIMEOUT` | `10000` |
| one signal's full URL | | `OTEL_EXPORTER_OTLP_{TRACES,METRICS,LOGS}_ENDPOINT` | the endpoint and `/v1/traces`, `/v1/metrics` or `/v1/logs` |
| more resource attributes | `--otel-resource <k=v,...>` | `OTEL_RESOURCE_ATTRIBUTES` | none |
| time between metric exports, in ms | `--otel-metric-interval <ms>` | `OTEL_METRIC_EXPORT_INTERVAL` | `60000` |
| the text of log records | `--otel-log-format <format>` | | Envoy's default format |
| a header that forces tracing | `--otel-force-trace-header <h>` | | none |
| `X-Request-Id`: `keep`, `replace` or `off` | `--otel-request-id` | | `keep` |
| turn it on, or all off | `--otel` | `OTEL_SDK_DISABLED=true` | |

Queues and limits have variables only:

| Variable | Default |
|---|---|
| `OTEL_BSP_SCHEDULE_DELAY`, `OTEL_BSP_MAX_QUEUE_SIZE`, `OTEL_BSP_MAX_EXPORT_BATCH_SIZE` (spans) | `5000`, `2048`, `512` |
| `OTEL_BLRP_SCHEDULE_DELAY`, `OTEL_BLRP_MAX_QUEUE_SIZE`, `OTEL_BLRP_MAX_EXPORT_BATCH_SIZE` (logs) | `1000`, `2048`, `512` |
| `OTEL_SPAN_ATTRIBUTE_COUNT_LIMIT`, `OTEL_SPAN_ATTRIBUTE_VALUE_LENGTH_LIMIT` | `128`, `4096` |
| `OTEL_SPAN_EVENT_COUNT_LIMIT`, `OTEL_EVENT_ATTRIBUTE_COUNT_LIMIT` | `128`, `128` |

- The limits also read the general `OTEL_ATTRIBUTE_*` variables. Header values in a variable are percent-decoded.
- `OTEL_SDK_DISABLED=true` wins over `--otel`. `grpc` as the protocol is refused.
- Without traces, the proxy still passes trace headers on.
- With the plain jars: `java -cp microproxy.jar:microproxy-otel.jar org.microproxy.Launcher`.
- In Java, `forceTraceHeader(...)` is the header that forces tracing. A tracer of your own implements `FlowTracer`, and
  `withTracer` installs it.
- `install` also turns metrics on when they are exported. The proxy sends what is queued when it stops.

</details>

## Sampling

| `--otel-sampler` | Traces |
|---|---|
| `parentbased_always_on`, the default | what the client traces, and every request that comes without a trace |
| `parentbased_traceidratio:0.1` | what the client traces, and a tenth of the others |
| `traceidratio:0.1` | a tenth, whatever the client does |
| `always_on`, `always_off`, `parentbased_always_off` | all, none, or only what the client traces |

`--otel-force-trace-header x-envoy-force-trace` traces every request that has that header. A request that is not traced still
passes on ids, marked as not sampled, so the servers behind decide alike.

## Propagation

The proxy reads the client's trace headers and writes its own to the server:

| Propagator | Headers |
|---|---|
| `tracecontext` | `traceparent`, `tracestate` |
| `b3`, `b3multi` | `b3`, or `X-B3-*` |
| `jaeger` | `uber-trace-id` |
| `baggage` | leaves `baggage` as it is |

**Clients you do not trust:** `--otel-ignore-incoming` (`trustIncoming(false)`) starts a new trace for each request.

**Servers that should not learn of the trace:** `--strip-tracing-headers --otel-when-stripped none` sends them no trace
headers. The trace is still recorded. With `own`, the default, they get the proxy's context, whose trace id continues
the client's. See [Removing tracing headers](../guides/forward-proxy.md#removing-tracing-headers).

**One id everywhere:** the proxy adds an `X-Request-Id` when the client sent none. The server, the span
(`guid:x-request-id`) and the [access log](access-logs.md) (`%REQ(X-REQUEST-ID)%`, `%UNIQUE_ID%`) show the same one.
`%TRACE_ID%` and `%SPAN_ID%` put the trace in the log too.

<details markdown>
<summary>Several contexts in one request, invalid headers, and reverse tunnels</summary>

- When a request carries several contexts, the last propagator in the list that finds a valid one decides. With
  `b3multi,tracecontext`, `traceparent` wins.
- Every propagator in the list writes its headers to the server, in place of the client's.
- Two `traceparent` headers start a new trace. An invalid `tracestate` is dropped, and the `traceparent` kept.
- `b3` accepts 64-bit trace ids. `uber-trace-id` is read URL-encoded or not.
- `own` sends the trace id, the proxy's span id and the sampled flag, without the client's `tracestate` or `baggage`. In
  Java: `whenStripped(WhenStripped.NONE)`. Add `--otel-ignore-incoming` to keep the client's trace id inside too.
- Across a [reverse tunnel](../guides/reverse-tunnels.md) the trace goes on from relay to agent, for requests and for
  `CONNECT` tunnels. With `--otel-when-stripped none` on the relay, the agent starts a new one.

</details>

## What is traced

| Span | Kind | Name |
|---|---|---|
| a request | SERVER | its method, such as `GET` |
| each attempt to reach the server | CLIENT | the method |
| a tunnel, SOCKS client, WebSocket or UDP flow, until it closes | INTERNAL | `tunnel example.com:443`, `websocket ...` |
| a call into a [script](../guides/scripting.md) | INTERNAL | `starlark on_request` |

Requests inside opened HTTPS are requests of their own. A span is an error on a `5xx`, or when the server or the proxy
failed. A client that left is not an error.

Filters add their own data with `ctx.trace().setAttribute(key, value)` and `addEvent(name, attributes)`. Scripts use the
[`trace` module](../reference/starlark-api.md).

<details markdown>
<summary>Every attribute</summary>

They follow OpenTelemetry's HTTP conventions where those have a name.

| Attribute | On | Value |
|---|---|---|
| `http.request.method` | all | the method. An unknown one is `_OTHER`, with the original in `http.request.method_original` |
| `http.response.status_code` | all | what the client got. On CLIENT, what the server sent |
| `error.type` | all | the status of a `5xx`, or the failure: `connect_failed`, `server_timeout`, `unresolved_host`, `tls_failed` (with a server or chained proxy), `downstream_tls_failed` ([with a client](../guides/mitm.md#when-a-client-rejects-the-certificate)), `stale_connection` and others. On CLIENT a `4xx` too |
| `url.full` | CLIENT, and SERVER for proxy requests | the URL. Left out on a relay's CLIENT span |
| `url.scheme`, `url.path`, `url.query` | SERVER | the request's target |
| `server.address`, `server.port` | all | the target. Left out on a relay's CLIENT span |
| `client.address`, `client.port` | SERVER, INTERNAL | the client, or the PROXY protocol's source |
| `user_agent.original` | SERVER | `User-Agent` |
| `network.protocol.name`, `network.protocol.version` | SERVER, CLIENT | `http`, and `1.1`, `2` or `3`: the client's, or the server's |
| `http.request.body.size`, `http.response.body.size` | SERVER | body bytes from and to the client |
| `http.request.resend_count` | CLIENT | which attempt this is, for a request sent again |
| `response_flags`, `upstream_cluster`, `upstream_address`, `guid:x-request-id` | as Envoy's tags | the [flags](../reference/response-flags.md), the server or chained proxy, its address, the request id |
| `microproxy.response_source`, `microproxy.response_code_details`, `microproxy.flow` | SERVER, INTERNAL | as `%MP_RESPONSE_SOURCE%`, `%RESPONSE_CODE_DETAILS%` and `%MP_FLOW%` |
| `microproxy.connection_id`, `microproxy.stream_id`, `microproxy.socks_version` | SERVER, INTERNAL | the client's connection and stream, and its SOCKS version |
| `microproxy.chained_proxy` | CLIENT | the chained proxy of the attempt |
| `microproxy.mitm_server_handshake` | SERVER, INTERNAL | `DEFERRED` or `EAGER`, as `%MP_SERVER_HANDSHAKE%`, for opened HTTPS |
| `microproxy.upstream_protocol` | SERVER, INTERNAL | as `%MP_UPSTREAM_PROTOCOL%` |
| `microproxy.tunnel.backend`, `microproxy.tunnel.agent` | on a relay and agent | as `%MP_TUNNEL_BACKEND%` and `%MP_TUNNEL_AGENT%` (`FlowContext.tunnelBackend()`, `tunnelAgent()`) |
| `network.transport`, `microproxy.bytes_received`, `microproxy.bytes_sent`, `microproxy.upstream_bytes_sent`, `microproxy.upstream_bytes_received` | INTERNAL | `tcp` or `udp`, and the bytes each way |
| `starlark.hook`, `starlark.script`, `starlark.steps`, `starlark.alloc_bytes`, `starlark.budget_exceeded` | script calls | the call and what it used |

The scheme in a CLIENT span's `url.full` is `https` when the proxy itself speaks TLS to the server, whatever the port.

</details>

<details markdown>
<summary>Events, errors and more spans</summary>

- **Events:** `dns_lookup`, `connect` and `tls_handshake`, each with `microproxy.duration_ms`, then `request_sent` and
  `first_byte`. `downstream_tls_handshake` is the client's. They come from the request's
  [timings](activity-tracking.md#observability).
- **Errors:** the flags `UF`, `UT`, `UR`, `UC`, `UO`, `NR`, `URX`, `UPE` and `DF`, among others, make a SERVER span an
  error. The response code details are its message. A CLIENT span is one on a `4xx`, a `5xx` or a failed attempt. `DC` and
  `DR` are not errors.
- **Attempts:** each chained proxy tried is a CLIENT span, and so is each request sent again. A tunnel's lasts as long as
  the tunnel.
- **QUIC:** a relayed or opened flow is a span of its own, `quic_relay ...` or `quic ...`. Others are `socks ...` and
  `udp ...`.
- **Limits:** past the span limits, attributes and events are dropped and counted (`droppedAttributesCount`), and strings
  are cut.

</details>

## Keep secrets out

**Spans show the names in a URL's query, not the values**: `?token=██&page=██`. They show the `User-Agent`. To leave out more:

<div class="mp-tabs" markdown>

**Command line**

```sh
java -jar microproxy.jar --port 8080 --otel \
    --otel-redact-query --otel-redact-user-agent
```

**Java**

```java
Telemetry otel = Telemetry.fromEnvironment()
        .redactQuery(true)
        .redactUserAgent(true)
        .build();
```

</div>

| Flag | Java | What it does |
|---|---|---|
| `--otel-redact-query` | `redactQuery(true)` | leaves out the whole query, names too |
| `--log-query-values` | `showQueryValues(true)` | shows the values, in all other logs too; logs a [warning](../security.md#settings-that-weaken-a-protection) |
| `--otel-redact-query-params <list>` | `redactQueryParams(names...)` | with the option above, writes `██` for the values of these parameters, in any case |
| `--otel-redact-user-agent` | `redactUserAgent(true)` | leaves out `user_agent.original` |

They cover every span, and the attributes of log records.

A name and password in a URL or a `Host` (`user:password@`) are never in them, whatever you set. If
a refused target is ambiguous, all up to its last `@` is left out.

**These are still sent:**

- The path, `url.path`, as it is. In `//user:password@host/x`, sent as a path, that is all of it.
- The text of log records. By default it has the query's names, the `User-Agent` and the `Host`, with a name and password in
  it. Choose another with `--otel-log-format`, such as `'%REQ(:METHOD)% %RESPONSE_CODE% %DURATION%'`, or send no logs with
  `--otel-signals traces,metrics`.
- What your filters and scripts add to spans, and the message of a script's error.

## Export

If the collector is down or slow, requests are never held up: new spans and log records are dropped once the queue is full.
With [metrics](metrics.md) on, watch `otel.spans_dropped` and `otel.spans_failed`.

| Signal | What arrives |
|---|---|
| traces | the spans above |
| metrics | the [stats](metrics.md), named as `envoy.cluster.upstream_rq_xx`, with their tags as attributes |
| logs | one record per access-log line, tied to its span. `4xx` is WARN, an error ERROR, the rest INFO |

<details markdown>
<summary>Batches, retries, the resource and the encoding</summary>

- A batch leaves when it is full or after the schedule delay. `429`, `502`, `503`, `504` and failed connections are tried up
  to five times. The waits are 1 to 5 seconds, or up to 30 when `Retry-After` says so. Other answers fail the batch.
- **Stats:** `otel.spans_exported`, `otel.spans_dropped`, `otel.spans_failed`, `otel.spans_queued` and
  `otel.spans_export_retries`. The same exist for `otel.logs_*`, and there are `otel.metrics_exports` and
  `otel.metrics_failed`.
- **Resource:** `service.name`, `service.version`, `host.name`, `process.pid`, `process.runtime.name`,
  `process.runtime.version`, `process.runtime.description` and `telemetry.sdk.*`. The instrumentation scope is
  `org.microproxy`.
- **Metrics:** counters are monotonic cumulative sums. Histograms are cumulative too, with
  [Envoy's buckets](metrics.md#names-and-tags). Units are `ms`, `us` or `By`.
- **Logs:** the attributes are the span's, with `microproxy.duration_ms`.
- **Encoding:** the tests read both encodings back with OpenTelemetry's own `opentelemetry-proto` classes.

</details>

## Overhead

Off, it costs nothing. On, a request that is not sampled costs its ids and the headers sent to the server. Only sampled
requests make spans, and they are encoded and sent on other threads.

## Limitations

- OTLP over gRPC is not supported. Use the collector's OTLP/HTTP receiver.
- Metrics are cumulative only, without exemplars. Spans have no links.
- Baggage is passed on, not read.

<details markdown>
<summary>Smaller ones</summary>

- The partial-success part of a collector's answer is not read.
- A span starts once the request head is read, a few microseconds after its first byte.

</details>
