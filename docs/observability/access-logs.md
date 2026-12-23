# Access logs

Write one line for each request the proxy handles: what was asked, what was answered, how long it took and why it failed.
The format is Envoy's, so tools that read Envoy's logs read these.

<a id="access-logs-envoy-compatible"></a>

```sh
java -jar microproxy.jar --port 8080 --access-log access.log
```

```text
[2026-10-08T12:34:56.789Z] "GET / HTTP/1.1" 200 - 0 512 42 - "-" "curl/8.7.1" "-" "10.0.0.8" "10.0.0.8:80"
[2026-10-08T12:34:57.102Z] "GET / HTTP/1.1" 502 UF 0 11 173 - "-" "curl/8.7.1" "-" "10.0.0.9" "-"
```

After the status comes the [response flag](../reference/response-flags.md), which says why a request failed. `UF` is a
server that could not be reached. `--access-log -` writes to standard output.

## Choose what a line says

<div class="mp-tabs" markdown>

**Text**

```sh
java -jar microproxy.jar --access-log - --access-log-format \
    '%START_TIME% %REQ(:METHOD)% %MP_URL% %RESPONSE_CODE% %RESPONSE_CODE_DETAILS%'
```

**JSON**

```sh
java -jar microproxy.jar --access-log access.jsonl --access-log-json \
    '{"start":"%START_TIME%","status":"%RESPONSE_CODE%","ms":"%DURATION%"}'
# {"start":"2026-10-08T12:34:56.789Z","status":504,"ms":10003}
```

**Java**

```java
MicroProxy.bootstrap()
        .plusActivityTracker(ActivityLogger.builder()
                .format(LogFormat.envoy("%START_TIME% %RESPONSE_CODE% %DURATION%ms"))
                .filter(AccessLogFilter.parse("status>=500 || response_flag"))
                .sink(AccessLogWriter.open(Path.of("access.log")))
                .build())
        .start();
```

</div>

`--access-log-format` also takes a preset's name, such as `clf` or `json`. The [format
reference](../reference/access-log-format.md) lists every operator and preset.

## Log only some requests

```sh
java -jar microproxy.jar --access-log access.log \
    --access-log-filter 'not_health_check && (status>=400 || duration>=1s)'
```

Repeat the flag to add conditions: a line must pass them all. See the [filter
syntax](../reference/access-log-format.md#filters).

<details markdown>
<summary>When a line is written, properties, and the default sink</summary>

- **Requests:** a line once the response is written, or the request was given up, with the flag that says why.
- **Tunnels and flows:** a line when it closes, with its bytes and duration. That covers `CONNECT`, SOCKS, WebSocket,
  TCP-hook tunnels, CONNECT-UDP and transparent QUIC.
- **Opened HTTPS:** a line for the `CONNECT`, which ends when the session inside starts, and one for each request inside.
- **Properties:** `access_log`, `access_log_format`, `access_log_json` and `access_log_filter`.
- The file is appended to, and each line is flushed.
- From Java without a sink, lines go to the `System.Logger` named `org.microproxy.extras.ActivityLogger`.
- Your own tracker gets the same records from `ActivityTracker.flowEnded(FlowRecord)`
  ([activity tracking](activity-tracking.md)).

</details>

## Choosing a record of traffic

| You want | Use |
|---|---|
| one line per request, cheap enough to leave on | access logs |
| whole messages, and what the proxy changed, for debugging | [request logging](request-logging.md) (`HttpLogger`) |
| a complete archive to replay, with nothing redacted | [WARC recording](../guides/warc.md) (`WarcRecorder`) |
