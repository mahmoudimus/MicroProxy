# Request/response logging

See whole requests and responses as they pass, and what the proxy and your filters changed in them. Use it to debug. For one
line per request, use [access logs](access-logs.md).

<a id="logging-whole-messages-with-httplogger"></a>

```sh
java -jar microproxy.jar --port 8080 --log-http headers
```

```text
[conn 3 #1] --> POST http://api.example.com/items?page=2 HTTP/1.1
[conn 3 #1] Content-Length: 17
[conn 3 #1] Host: api.example.com
[conn 3 #1] Authorization: ██
[conn 3 #1] Proxy-Connection: Keep-Alive
[conn 3 #1] --> forwarded as POST /items?page=2 HTTP/1.1
[conn 3 #1] - Proxy-Connection: Keep-Alive
[conn 3 #1] + Via: 1.1 gateway
[conn 3 #1] --> END POST (17-byte body)
[conn 3 #1] <-- 201 Created http://api.example.com/items?page=2 (48 ms, ttfb 47 ms, source=server)
[conn 3 #1] Content-Type: application/json
[conn 3 #1] Content-Length: 25
[conn 3 #1] <-- delivered as HTTP/1.1 201 Created
[conn 3 #1] + Via: 1.1 gateway
[conn 3 #1] <-- END HTTP (25-byte body)
```

`forwarded as` and `delivered as` show what changed on the way: `-` was removed, `+` was added. `[conn 3 #1]` is the first
request on client connection 3.

## Pick a level

In Java the levels are `HttpLogger.Level.BASIC`, `HEADERS` and `BODY`.

| Level | Logs |
|---|---|
| `basic` | the request line, the status, the time and the sizes |
| `headers` | the headers too |
| `body` | the bodies too, decompressed, up to 4096 bytes each |

> **`BODY` logs payloads.** Bodies carry passwords, tokens, session data and personal data, and redaction does not touch
> them. Use `BODY` while developing, or narrowed with `only(...)` to the traffic you are debugging. Do not use it in
> production without deciding where the logs go and who can read them.
>
> `HEADERS` also logs URLs and every header that is not redacted.

| Flag | Property | Does |
|---|---|---|
| `--log-http basic\|headers\|body` | `log_http` | turns it on |
| `--log-http-json` | `log_http_format=json` | writes [one JSON object per message](#json) |
| `--log-http-view auto` | `log_http_view` | shows bodies through [content views](../guides/content-views.md#content-views): protobuf, gRPC, JSON and more |
| `--proto-descriptors api.desc` | `proto_descriptors` | gives protobuf fields their names |

## Redact, and pick requests

`HttpLogger` in Java has the rest:

```java
HttpLogger logger = HttpLogger.builder()
        .level(HttpLogger.Level.HEADERS)
        .redact("X-Api-Key")
        .only((request, ctx) -> HttpUtil.normalizedPath(request).map(p -> p.startsWith("/api/")).orElse(true))
        .build();
MicroProxy.bootstrap().plusFiltersSource(logger).start();
```

The values in URLs' queries are shown as `██`, and the names stay: `/reset?token=██`. `showQueryValues(true)`, or
`--log-query-values`, shows them, but for those you name with `redactQueryParams("token", "api_key")`.

`Authorization`, `Cookie`, `Set-Cookie` and `Proxy-Authorization` are shown as `██` without asking. `redact(...)` adds
headers, and `redactNothing()` turns redaction off. Bodies are never redacted.

<details markdown>
<summary>More builder options</summary>

| Option | Does |
|---|---|
| `maxBodyBytes(n)` | keeps `n` bytes of each body, 4096 by default. The rest is counted, and what is forwarded does not change |
| `sink(line -> ...)` | takes each message as one string, instead of the `System.Logger` |
| `contentViews(ContentViews.defaults())`, `contentView("auto")` | shows bodies through content views. A named view, such as `"hex"`, renders every body it can |
| `webSocketFrames(true)` | at `BODY`, logs each WebSocket frame. Off by default, as the proxy must then parse every frame |

</details>

## With your own filters

Put the logger first in a chain: `HttpFiltersChain.of(logger, rewriter, script)`. With filters made from lambdas, add it to
the builder, so that their changes show in the log:

```java
HttpFiltersBuilder.Built filters = HttpFilters.builder()
        .log(logger)
        .beforeSending(req -> { req.headers().set("X-Trace", traceId()); return null; })
        .build();
MicroProxy.bootstrap().withFiltersSource(filters).start();
```

One built instance can serve every connection. Return it directly: wrapped in a filter of your own, it logs nothing, and a
warning says so once.

## Send the log elsewhere

Messages go to the `System.Logger` named `org.microproxy.http`, at INFO. By default they appear on standard error, with a
date line before each. To write only the messages, or to a file, pass
`-Djava.util.logging.config.file=http-logging.properties`:

```properties
handlers = java.util.logging.ConsoleHandler
java.util.logging.ConsoleHandler.level = ALL
.level = WARNING
org.microproxy.http.level = INFO
# just the message: one block, or one JSON object per line
java.util.logging.SimpleFormatter.format = %5$s%n
# or write them to a file instead of the console:
# org.microproxy.http.handlers = java.util.logging.FileHandler
# org.microproxy.http.useParentHandlers = false
# java.util.logging.FileHandler.pattern = http-%u.log
# java.util.logging.FileHandler.formatter = java.util.logging.SimpleFormatter
```

With SLF4J or Log4j, configure the logger `org.microproxy.http` there.

## JSON

With `--log-http-json` each message is one line. The two lines of the example above, wrapped here:

```json
{"type":"request","conn":3,"seq":1,"time":"2026-10-09T02:44:26.372Z","method":"POST",
 "url":"http://api.example.com/items?page=2","version":"HTTP/1.1",
 "headers":[["Content-Length","17"],["Host","api.example.com"],["Authorization","██"]],
 "forwarded":{"method":"POST","uri":"/items?page=2","version":"HTTP/1.1",
              "removed":[],"added":[["Via","1.1 gateway"]]},
 "body_bytes":17}
{"type":"response","conn":3,"seq":1,"time":"2026-10-09T02:44:26.372Z","status":201,
 "reason":"Created","url":"http://api.example.com/items?page=2","version":"HTTP/1.1",
 "source":"SERVER","upstream_status":201,"ttfb_ms":47.112,"total_ms":48.003,
 "headers":[["Content-Type","application/json"],["Content-Length","25"]],
 "delivered":{"status":201,"reason":"Created","version":"HTTP/1.1",
              "removed":[],"added":[["Via","1.1 gateway"]]},
 "body_bytes":25}
```

<details markdown>
<summary>More JSON fields</summary>

- At `BODY`: `body`, or `null` with a `body_note` when it is binary or cannot be decoded. `body_remarks` says what was done
  to it (`gzip-decoded`, `first 4096 bytes shown`).
- `trailers`, and `body_view` for the content view used.
- `stream` for an HTTP/2 stream.
- WebSocket frames are `{"type":"websocket","from":"client","opcode":"text","fin":true,"bytes":4,"payload":"ping",...}`.

</details>

<details markdown>
<summary>What is shown when, and what it costs</summary>

- A request is logged once it was sent, or answered without the server. A response is logged once delivered in full, so one
  that failed half-way is not.
- `source=` is `server`, `proxy`, `filter`, `cache` or `replay`. `upstream=` adds the server's status when something else
  answered or changed it. `ttfb` is the wait for the server's first byte.
- An HTTP/2 stream shows as `[conn 3 #2 stream 5]`, with `HTTP/2.0` in its request line and `HTTP/1.1` in `forwarded as`.
- Requests inside opened HTTPS are numbered after their `CONNECT`.
- A request body is shown as the client sent it, a response body as the server sent it. If a filter replaced the response,
  the delivered body is shown too.
- `gzip`, `deflate`, `br` and `zstd` are decoded. A binary body shows as `<1000 bytes of image/png>`. Trailers follow the
  body.
- With content views, `grpc-status`, `grpc-message` and `grpc-status-details-bin` are explained. The `END` line names the
  view (`grpc view`). A cut gRPC body shows its complete messages: raise the cap for long streams.
- Compressed WebSocket frames are logged as such, since frames are only watched.
- **Two-way streams:** at `body`, the request body is sent whole before the response is read. A bidirectional gRPC stream
  then waits for the client to finish. Unary and server-streaming calls do not change.
- **Cost:** `basic` and `headers` leave bodies fast. If the logger is off at INFO, and there is no sink, nothing runs.
- A sink that throws is reported once, to `org.microproxy.extras.HttpLogger`, and never reaches the proxy.
- A logger elsewhere in a chain still sees requests as sent and responses as delivered. It reads server responses and
  request bodies as they reach it.

</details>
