# Scripting with Starlark

Answer, change and route traffic with a script, without building anything. Scripts are written in
[Starlark](https://github.com/bazelbuild/starlark/blob/master/spec.md), a small dialect of Python. New to them? Start with
[Your first Starlark script](../getting-started/first-script.md).

## Running a script

```python
# proxy.star
BLOCKED = ["ads.example.com", "tracker.example.net"]

def on_request(req, ctx):
    if req.host in BLOCKED:
        return response(403, "blocked\n")
    req.headers["X-Client"] = ctx.client_ip

def on_response(req, res, ctx):
    if res.text != None:
        res.text = res.text.replace("Example Domain", "Scripted Domain")

def allow_mitm(req, ctx):
    return not req.host.endswith(".bank.example")   # leave banks' HTTPS closed
```

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --mitm --script proxy.star
```

**Java**

```java
ScriptedProxy script = ScriptedProxy.builder(Path.of("proxy.star")).build();
HttpProxyServerBootstrap bootstrap = MicroProxy.bootstrap()
        .withFiltersSource(script)         // the HTTP hooks
        .withChainProxyManager(script);    // upstream
if (script.definesAuthenticate()) bootstrap.withProxyAuthenticator(script);
bootstrap.start();
```

</div>

Scripts cannot reach files, the network or other programs. Each call may take 5 seconds, 10 million steps and 256 MiB of
values; [the limits can be changed](../reference/starlark-api.md#script-budgets). From Java, scripts need the
[`microproxy-starlark`](../getting-started/install.md#modules-and-artifacts) module.

## Hooks at a glance

A script defines only the functions it needs. Each hook links to a tested example:

| To | Hooks |
|---|---|
| answer or change requests and responses | [`on_request`](../reference/starlark-examples.md#on_request), [`on_response`](../reference/starlark-examples.md#on_response) |
| [read whole bodies](#hiding-data-in-responses) | [`buffer_request`](../reference/starlark-examples.md#buffer_request), [`buffer_response`](../reference/starlark-examples.md#buffer_response) |
| send a request through another proxy | [`upstream`](../reference/starlark-examples.md#upstream) |
| [choose which HTTPS to open](#deciding-by-the-clienthello) | [`allow_mitm`](../reference/starlark-examples.md#allow_mitm), [`on_client_hello`](../reference/starlark-examples.md#on_client_hello) |
| [write your own error pages](#answering-failures) | [`on_failure`](../reference/starlark-examples.md#on_failure) |
| [set retries and time limits](#per-request-retries-and-limits) | [`upstream_policy`](../reference/starlark-examples.md#upstream_policy) |
| [change rate limits, compression and others for one request](#per-route-filter-config) | [`filter_config`](../reference/starlark-examples.md#filter_config) |
| [decide who may use the proxy](#authenticating-clients) | [`authenticate`](../reference/starlark-examples.md#authenticate) |
| [change WebSocket traffic](#websocket-examples) | [`on_websocket_message`](../reference/starlark-examples.md#on_websocket_message), [`on_websocket_frame`](../reference/starlark-examples.md#on_websocket_frame) |
| [change HTTP/2 and HTTP/3 frames](#frames) | [`on_frame`](../reference/starlark-examples.md#on_frame) |
| [change raw TCP](#tcp-hooks) | [`on_tcp_message`](../reference/starlark-examples.md#on_tcp_message) |
| [change UDP](#udp-hooks) | [`on_udp_message`](../reference/starlark-examples.md#on_udp_message) |
| [change QUIC that is not HTTP/3](#quic-hooks) | [`on_quic_message`](../reference/starlark-examples.md#on_quic_message), [`on_quic_stream_data`](../reference/starlark-examples.md#on_quic_stream_data), [`on_quic_datagram`](../reference/starlark-examples.md#on_quic_datagram) |

The [Starlark API](../reference/starlark-api.md) says when each one runs and what it returns. It also lists the
[objects](../reference/starlark-api.md#objects), the [functions](../reference/starlark-api.md#built-ins) and the
[Python modules](../reference/starlark-api.md#standard-library) a script can use. A script can keep
[its own metrics](../observability/metrics.md#script-stats) too.

A proxy that `upstream` returns needs [`--allow-internal`](../security.md#which-servers-clients-can-reach-ssrf) when it is on
your own machine or network.

## Hiding data in responses

Ask for the body with `buffer_response`, then change it in `on_response`:

```python
def on_request(req, ctx):
    req.headers.remove("Range")  # whole answers only: a part could begin within a number

def buffer_response(req, res, ctx):
    return "json" in res.headers.get("Content-Type", "")

def on_response(req, res, ctx):
    if res.text != None:  # None: not JSON, so not asked for
        res.text = re.sub(r"\b[0-9]{13,16}\b", "[card]", res.text)
```

A body over 10 MiB that the hook asked for is refused with a `502`, so none passes unmasked. To let large ones pass as they
are, return `"if_fits"` instead of `True`.

> **Take `Range` away from requests, or refuse a `206`.** A client can ask for an answer in parts. The script sees each part,
> also of a body that is too large as a whole, but finds no number that is split across two of them.

> **Without `buffer_response`, a large response passes unmasked.** Text is then read by itself, but a body over 10 MiB goes
> to the client as it is, with a warning in the log. [Large bodies](../reference/starlark-api.md#large-bodies) has the details.

## Deciding by the ClientHello

`allow_mitm` runs when a client asks for a tunnel. `on_client_hello` runs a moment later, once the client has said which site
it wants. Return `False` to leave the connection closed:

```python
def on_client_hello(hello, ctx):
    # Banks keep their own certificates: tunnel them untouched.
    return not (hello.sni or "").endswith(".bank.example")

def on_request(req, ctx):
    hello = ctx.client_hello
    if hello != None:
        req.headers["X-Client-Alpn"] = ",".join(hello.alpn)
```

Later hooks see the same data in `ctx.client_hello`.

## Answering failures

`on_failure` replaces the proxy's own error answers, such as the `502` for a server that cannot be reached:

```python
def on_failure(req, failure, ctx):
    if failure.kind in ["unresolved_host", "connect_failed"]:
        return response(502, "%s is unreachable: %s\n" % (failure.host, failure.message),
                        headers={"Retry-After": "30"})
    if failure.kind == "server_timeout":
        return response(504, json.encode({"error": "timeout", "host": failure.host}),
                        content_type="application/json")
    return None  # the FailureResponder's answer, or the proxy's default
```

`failure.kind` is one of [these](../reference/starlark-api.md#failure). Return `None` to leave the answer to the
[`FailureResponder`](filters.md#failure-responses) or the proxy.

## Per-request retries and limits

`upstream_policy` sets how one request is [retried](upstream-resilience.md#retry-policy) and how long it may take. It runs
once, before `on_request`:

```python
def upstream_policy(req, ctx):
    if req.path.startswith("/api/"):
        # Idempotent API calls: retry 5xx and resets twice, two seconds per try.
        return {"retry_on": "5xx,reset", "num_retries": 2, "per_try_timeout_ms": 2000,
                "max_stream_duration_ms": 10000}
    if req.path.startswith("/events/"):
        # Server-sent events: never retried, no duration limit.
        return {"retry_on": "", "max_stream_duration_ms": 0}
    return None  # the proxy's settings
```

- Requests with a method that is not idempotent, such as `POST`, are never retried this way.
- A dict with a retry key replaces the proxy's whole retry policy. What you leave out takes Envoy's default: one retry, with
  a wait of 25 to 250 ms.
- A mistake in the dict is logged, and the request keeps the proxy's settings.

<details markdown>
<summary>All keys, and what still applies</summary>

- Retries: `retry_on` (`""` for none), `num_retries`, `per_try_timeout_ms`, `retriable_status_codes`.
- Limits: `max_stream_duration_ms` and `stream_idle_timeout_ms`, as in the
  [protocol policy](protocol-policies.md#max_stream_duration). `0` turns a limit off.
- The proxy's [retry budget](upstream-resilience.md#retry-budget) stays in force. A body too large to be sent again rules a
  retry out.

</details>

## Per-route filter config

`filter_config` changes the settings of five filters for one request: the [rate limit](rate-limiting.md),
[fault injection](fault-injection.md), [compression](compression.md), [mirroring](mirroring.md) and
[external authorization](external-authorization.md). It runs once, before any filter sees the request:

```python
def filter_config(req, ctx):
    route = ctx.route                      # the reverse route the request matched, or None
    if req.path == "/health" or req.path.startswith("/health/"):
        return {"ext_authz": False, "local_rate_limit": False, "compression": False}
    if route != None and route["cluster"] == "api":
        return {
            "local_rate_limit": {"name": "api", "rate": "100/1s", "burst": 200,
                                 "key": "header:x-api-key", "headers": True},
            "fault": {"delay": "1:200"},                   # 1% of API calls wait 200 ms
            "mirror": {"target": "127.0.0.1:8081", "percent": 10},
        }
    if req.path.startswith("/static/"):
        return {"compression": {"min_content_length": 1024,
                                "content_types": ["text/css", "application/javascript"]}}
    return None                            # every filter's own config
```

A key left out, or `None`, keeps the filter's own settings. `False` turns the filter off for this request. A dict changes it:

| Key | In the dict |
|---|---|
| `local_rate_limit` | `name` and `rate` (required), `burst`, `key`, `status`, `shadow`, `headers` |
| `fault` | `delay` (`<percent>:<millis>`), `abort` (`<percent>:<status>`) |
| `compression` | `min_content_length`, `content_types` |
| `mirror` | `target`, `percent`. Also `True`, or a target alone, as [`req.mirror`](mirroring.md#per-request-from-filters-and-scripts) takes |
| `ext_authz` | nothing: only `False` is accepted |

**Before you turn a check off:**

- `"ext_authz": False` sends the request to the server unchecked. A script that returns it for a path clients choose opens
  that path to every client. Keep the condition narrow.
- Compare whole path segments, as the example does. `startswith("/health")` also takes `/healthz` and `/health-admin`.
- A script with this hook answers `400` to paths that a server may read as another one, such as `/health/..;/admin`.
- `--script-allow-ambiguous-paths` lets those paths through. `/health//../admin` may then pass as `/health/` and be `/admin`
  to the server. Use it only when no check or limit is loosened by path, or when every server reads paths as the proxy does.
- Errors fail closed. If the hook fails or returns a dict with a mistake, nothing is applied and the client gets `500`.

<details markdown>
<summary>Settings of each filter: formats, defaults and what is refused</summary>

A filter that gets a dict (or `True`, for `mirror`) applies whatever its `when` says. A key for a filter the proxy does not
run is ignored.

| Key | Details | Refused |
|---|---|---|
| `local_rate_limit` | `rate`: `100/1s`; `key`: `client` (default), `host`, `user` or `header:<name>`; `status`: 4xx or 5xx (default `429`) | `max_keys`, `when` |
| `fault` | a fault left out is not injected | `max_active_faults`, `header_control`, `when` |
| `compression` | keys left out keep the filter's own values. The request then bypasses the [cache](caching.md) | `codings`, `compression_level`, `brotli_quality`, `brotli_window_bits`, `zstd_window_bits` |
| `mirror` | `percent` is 100 when left out; `target` is each mirror's own | `buffer_bytes`, `max_in_flight`, `timeout_ms`, `host_suffix`, `when` |
| `ext_authz` | | `service`, `timeout`, `failure_mode_allow`, the headers, the cache, `when` |

Rate limits:

- What you leave out takes the defaults, not the filter's own values. `burst` is at least the tokens of `rate`.
- Each `name` with its settings has buckets of its own. Changed settings start with full buckets.
- Make `name` a constant of 1 to 64 characters. A name taken from the request gives each value its own buckets.
- The buckets count toward the filter's `max_keys`, and the requests in its `local_rate_limit.*` stats.

Other rules:

- `req.mirror`, set in `on_request`, wins over `mirror` here. Set to `None`, it goes back to this choice.
- Each request with `ext_authz` off counts in `ext_authz.disabled_by_route`. `ExternalAuthorization` logs it at `DEBUG`.
- There is no `{"disabled": True}`: use `False`.

</details>

<details markdown>
<summary>Which path the hook sees, which paths get 400, and ctx.route</summary>

`req` is read-only and as the client sent it, except for the path. That is normalized: `/health/%7E` is `/health/~`. The
server still gets the client's spelling, unless a route rewrites the path.

These paths get `400`, because servers differ in how they read them:

| In the path | Example | Some servers read |
|---|---|---|
| `%2F`, `%5C` or a backslash | `/health%2F..%2Fadmin` | `/admin` |
| an empty segment | `/health//../admin` | `/admin` |
| a `;` | `/health/..;/admin` | `/admin` |
| a `%` without two hex digits | `/health%2%46..%2%46admin` | `/admin` |
| `.` or `..`, plain or escaped | `/health/%2E%2E/admin` | `/admin` |

- [`--normalize-path`](reverse-proxy.md#path-normalization) removes `.` and `..` first, for the hook and the server, so
  those requests go on.
- Servlet containers put `;` in paths: `/app;jsessionid=...`. `--script-allow-ambiguous-paths` is for them. In Java it is
  `ScriptedProxy.Builder.allowAmbiguousPathsInFilterConfig(true)`.
- A request that no [route](reverse-proxy.md#several-upstreams-routes-and-clusters) may take gets `400` before the hook.

`ctx.route` is the route the request matched as the client sent it, or `None`. It is a dict:

- `route`: the route's text;
- `clusters`: the names of its clusters;
- `cluster`: the only cluster's name, or `None` for a weighted split. The split is drawn later, when the request is sent.

Filters may change the request, so routes are matched once more after them.

</details>

<details markdown>
<summary>The same from Java, and timing</summary>

In a filters source's `filterRequest`, call `flow.setFilterConfig(type, config)`:

| Type | Make one with |
|---|---|
| `LocalRateLimiter.PerRoute` | `PerRoute.builder(name, rate)` |
| `FaultInjection.PerRoute` | `PerRoute.of(delay, abort)` |
| `ResponseCompressor.PerRoute` | `PerRoute.of(min, types)` |
| `RequestMirror.Choice` | `share(10)`, `copyTo(target, 10)`, `COPY` |
| `ExternalAuthorization.PerRoute` | `PerRoute.DISABLED` |

- Each has a `DISABLED` constant, except `RequestMirror.Choice`, where it is `SKIP`.
- Call it only from `filterRequest`. Later it throws `IllegalStateException`. The order of the filters does not matter.
- The settings last for one exchange, its retries included. A retry does not call the hook again.
- A `CONNECT` calls the hook too.
- When the script fails, filters before it, such as `ext_authz`, have already run with their own settings.

</details>

## Authenticating clients

`authenticate` decides who may use the proxy. Return a user name to accept, or a response to refuse:

```python
# TOKENS = "alice:<sha256 of alice's token>,bob:<sha256 of bob's token>", from --script-var(-file)
USERS = [entry.split(":") for entry in TOKENS.split(",")]

def authenticate(req, ctx):
    value = req.headers.get("Proxy-Authorization", "")
    if value.startswith("Bearer "):
        presented = digest.sha256(value[len("Bearer "):].strip())
        for user, expected in USERS:
            if digest.equal(expected, presented):
                return user
    return response(407, "a valid token is required\n",
                    headers={"Proxy-Authenticate": 'Bearer realm="proxy"'})
```

This checks bearer tokens. The script holds no secret: it gets SHA-256 digests of the tokens as a [constant](#constants), and
compares them with `digest.equal`, in constant time.

```bash
DIGEST=$(printf %s "$ALICE_TOKEN" | sha256sum | cut -d' ' -f1)
echo "TOKENS=alice:$DIGEST" > tokens.properties
java -jar microproxy.jar --script auth.star --script-var-file tokens.properties
```

- It fails closed: an error, a timeout, an empty name or any other value gets the default `407` and is logged. If you remove
  `authenticate` and the script reloads, every request is refused.
- One accepted request is enough for its connection. To check every request, set `AUTHENTICATE_EVERY_REQUEST = True`.
- Only this hook sees `Proxy-Authorization`. The others get the accepted name in `ctx.user`.

<details markdown>
<summary>What the hook gets</summary>

`req` is read-only. `ctx.user` is the user the connection had before, if any. `ctx.vars` is not shared with the other hooks.
See [Proxy authentication](authentication.md) for authenticators without a script.

</details>

## Constants

Pass in what a script should not contain, such as tokens and host lists. The script reads them as global names:

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --script auth.star --script-var SITE=example.com \
    --script-var-file secrets.properties
```

**Java**

```java
ScriptedProxy script = ScriptedProxy.builder(Path.of("auth.star"))
        .constants(Map.of("TOKENS", System.getenv("PROXY_TOKENS"), "MAX_BODY", 1 << 20,
                "ALLOWED", List.of("example.com", "example.org")))
        .build();
```

</div>

Put secrets in a file: other users of the machine can see `--script-var` in `ps`.

<details markdown>
<summary>Types, names and reloading</summary>

- On the command line every value is a string. Later options win. `--script-var` can be repeated.
- From Java: strings, ints, booleans, and lists and dicts of these.
- A script cannot assign a constant, or load when it uses one that nobody set.
- A name must be an identifier, and not one of a built-in (`len`, `json`, `Request`, ...).
- Constants are kept when the script reloads.

</details>

## WebSocket examples

<a id="websocket-message-examples"></a>

`on_websocket_message` sees whole messages, already joined and decompressed. Change `msg.text` or `msg.payload` to send
something else:

```python
def on_websocket_message(msg, ctx):
    if msg.type != "text" or not msg.from_client or not msg.text.startswith("{"):
        return None
    data = json.decode(msg.text)
    if data.get("room") == "staging":
        data["room"] = "production"
        msg.text = json.encode(data)
```

Return `False` to drop a message, or a list to send others in its place. Each goes the way its `from_client` says, so a script
can answer by itself:

```python
MAX_UPLOAD = 64 * 1024

def on_websocket_message(msg, ctx):
    if msg.type == "binary" and msg.length > MAX_UPLOAD:
        log.warn("dropped a %d-byte upload from %s" % (msg.length, ctx.client_ip))
        return [websocket_message('{"error": "upload too large"}', from_client=False)]
    return None
```

<details markdown>
<summary>A typed example, single frames, limits and errors</summary>

Log a chat as plain text:

```python
def on_request(req: Request, ctx: Context) -> Response | None:
    ctx.vars["chat"] = req.path
    return None

def on_websocket_message(msg: WebSocketMessage, ctx: Context) -> None:
    if msg.type == "text":
        sender = "client" if msg.from_client else "server"
        log.info("%s %s: %s" % (ctx.vars["chat"], sender, cast(str, msg.text)))
    return None
```

- `ctx.vars` is shared with `on_request` and lasts as long as the connection. This hook does not get the request, so keep what
  you need there.
- [`on_websocket_frame`](../reference/starlark-examples.md#on_websocket_frame) gets the request and each frame, pings included.
  With both hooks, frames go through it first.
- A frame over `withMaxWebSocketFrameBufferSize` (1 MiB) arrives without its content and with `truncated` set. A script can
  forward or drop it, not change it.
- A message over `withMaxWebSocketMessageSize` (16 MiB) closes the connection with code 1009.
- If the hook fails, that is logged and the message goes on unchanged.

More in [WebSocket frames and messages](websockets.md#websocket-frames-and-messages).

</details>

<a id="frames"></a>

## HTTP/2 and HTTP/3 frames

`on_frame` sees the single frames of HTTP/2 and HTTP/3 connections, in both directions. Change the frame in place:

```python
def on_frame(frame, ctx):
    if frame.type == "HEADERS" and frame.direction == "from_client":
        frame.headers["user-agent"] = "MicroProxy"
        frame.headers.remove("x-debug")
```

Return `False` to drop a frame, or a list to send others in its place. The [fields of a
frame](../reference/starlark-api.md#frame-in-on_frame) are in the reference, and [Frame interception](frame-interception.md) says
which changes the proxy accepts.

A script without `on_frame` costs nothing per frame. If you add the hook to a running script, restart the proxy.

<details markdown>
<summary>More examples: redact, drop, log, add frames, HTTP/3</summary>

Hide card numbers in both directions. A number split over two frames is not found:

```python
def on_frame(frame, ctx):
    if frame.type == "HEADERS":
        frame.headers.remove("content-length")  # redacting changes the body's length
    elif frame.type == "DATA" and frame.text != None:
        frame.text = re.sub(r"\b[0-9]{13,16}\b", "<card>", frame.text)
```

Drop `PRIORITY` and extension frames:

```python
def on_frame(frame, ctx):
    if frame.type in ("PRIORITY", "UNKNOWN"):
        return False
```

Log what servers say about their connections:

```python
def on_frame(frame, ctx):
    if frame.direction != "from_server":
        return None
    if frame.type == "SETTINGS" and not frame.ack:
        log.info("%s settings: %s" % (ctx.server, frame.settings))
    elif frame.type == "GOAWAY":
        log.warn("%s goes away: %s after stream %d (%s)" % (
            ctx.server, frame.error, frame.last_stream_id, frame.debug_data))
```

Add trailers and an extension frame at the end of each response:

```python
def on_frame(frame, ctx):
    # Trailers after the last DATA frame of every response, and a hint before it.
    if frame.type == "DATA" and frame.direction == "to_client" and frame.end_stream:
        hint = h2.unknown(0xf0, 0, "checked")
        return [frame, hint, h2.headers(frame.stream_id, {"x-proxied-by": "MicroProxy"})]
```

HTTP/3, on a reverse proxy that serves it (`--http3`):

```python
def on_frame(frame, ctx):
    if frame.protocol != "h3":
        return None
    if frame.type == "HEADERS" and frame.direction == "from_client" and ":method" in frame.headers:
        frame.headers["x-from-frame"] = "stream %d" % ctx.stream_id
    elif frame.type == "HEADERS" and frame.direction == "to_client" and ":status" in frame.headers:
        frame.headers.remove("content-length")  # the DATA below changes the body's length
        frame.headers["x-h3-frame"] = "edited"
    elif frame.type == "DATA" and frame.direction == "to_client" and frame.text != None:
        frame.text = frame.text.replace("secret", "[redacted]")
```

With types. `headers`, `settings` and `payload` can be `None`, so typed code casts them:

```python
def on_frame(frame: Frame, ctx: FrameContext) -> list[Frame] | bool | None:
    if frame.type == "UNKNOWN":
        return False
    if frame.type == "HEADERS" and frame.direction == "from_client":
        headers = cast(Headers, frame.headers)
        headers["x-stream"] = str(ctx.stream_id)
    return None
```

</details>

<details markdown>
<summary>From Java, recorded HTTP/3 streams, and errors</summary>

With `script.definesFrameHook()`, add `bootstrap.withFrameInterceptor(script.frameInterceptor())`. HTTP/3 that you relay
yourself goes through an [`Http3FramePipeline`](frame-interception.md#http3-frame-interception):

```java
ScriptedProxy script = ScriptedProxy.builder(Path.of("frames.star")).build();
Http3FramePipeline pipeline =
        Http3FramePipeline.builder(script.frameInterceptor()).build();
pipeline.requestStream(0, capturedRequestStream, rewritten);
```

```python
def on_frame(frame, ctx):
    if frame.protocol != "h3":
        return None
    if frame.type == "HEADERS" and ":method" in frame.headers:
        frame.headers["x-seen-by"] = "MicroProxy"
    elif frame.type == "DATA" and frame.text != None:
        return [frame, h3.data(" (checked)")]
    elif frame.type == "SETTINGS":
        frame.settings["MAX_FIELD_SECTION_SIZE"] = 16384
```

- If the hook fails, or returns something the protocol does not allow, that is logged and the frame goes on unchanged.
- Calls for different streams and directions run at the same time. There is no `ctx.vars`.
- If you remove the hook and the script reloads, frames pass unchanged.

</details>

## TCP hooks

These see the bytes of [tunnels that carry no HTTP](tcp-hooks.md#raw-tcp-streams), decrypted if the proxy opened their TLS.
Change a mail server's greeting:

```python
def on_tcp_message(msg, ctx):
    # The server's first message is its greeting.
    if not msg.from_client and not ctx.vars.get("greeted"):
        ctx.vars["greeted"] = True
        if msg.text != None:
            return msg.text.replace("ESMTP", "ESMTP (via MicroProxy)")
```

Return `None` to pass the bytes on, `False` to drop them, or text or bytes to send instead.

**TCP has no messages.** A call gets what one read returned: half a line, or several.

`ctx.send(from_client, data)` adds bytes as if that side had sent them. With `True` they go to the server. Answer a command in
the server's place:

```python
def on_tcp_message(msg, ctx):
    # Never let a POP3 client delete mail: answer DELE in the server's place.
    if msg.from_client and msg.text != None and msg.text.upper().startswith("DELE "):
        ctx.send(False, "-ERR deleting is disabled here\r\n")
        return False
```

<details markdown>
<summary>More examples, from Java, and errors</summary>

Log a protocol made of lines (POP3, SMTP, IMAP, Redis), however the reads cut them:

```python
def on_tcp_start(ctx):
    log.info("%s opened by %s (tls %s, sni %s)" % (ctx.server, ctx.client_ip, ctx.tls, ctx.sni))

def on_tcp_message(msg, ctx):
    # TCP has no message boundaries: keep a line's start until its end arrives.
    side = "C" if msg.from_client else "S"
    lines = (ctx.vars.get(side, "") + (msg.text or "")).split("\n")
    for line in lines[:-1]:
        log.info("%s: %s" % (side, line.rstrip("\r")))
    ctx.vars[side] = lines[-1]

def on_tcp_end(ctx):
    log.info("%s closed%s" % (ctx.server, "" if ctx.error == None else ": " + ctx.error))
```

With types:

```python
def on_tcp_message(msg: TcpMessage, ctx: TcpContext) -> TcpMessage | str | bool | None:
    if msg.text == None:
        return None
    text = cast(str, msg.text)
    if msg.from_client:
        return msg.with_text(text.upper())
    ctx.vars["lines"] = ctx.vars.get("lines", 0) + text.count("\n")
    return text + "!"
```

- From Java, with `script.definesTcpHooks()`: `bootstrap.withTcpInterceptor(script.tcpInterceptor())`.
- The hooks must be in the script when it starts. Without them, tunnels stay on their fast path.
- The hooks of one tunnel run one at a time.
- If `on_tcp_message` fails or returns something else, that is logged and the bytes go on unchanged.
- The fields of `msg` and `ctx` are in the [reference](../reference/starlark-api.md#tcp-udp-and-quic).

</details>

## UDP hooks

These see each datagram of a [CONNECT-UDP flow](masque.md). They return what the TCP hooks return:

```python
def on_udp_start(ctx):
    log.info("UDP flow to %s (%s) from %s" % (ctx.server, ctx.address, ctx.client_ip))

def on_udp_message(msg, ctx):
    # Drop the client's datagrams that mention "blocked"; tag the target's answers.
    if msg.text == None:
        return None
    if msg.from_client and "blocked" in msg.text:
        return False
    if not msg.from_client:
        return msg.text + " (via MicroProxy)"
```

From Java, with `script.definesUdpHooks()`: `bootstrap.withUdpInterceptor(script.udpInterceptor())`.

## QUIC hooks

These see [QUIC that is not HTTP/3](quic-hooks.md), stream by stream. The proxy opens such QUIC only when the script has one
of these hooks when it starts.

| Hook | Gets |
|---|---|
| `on_quic_message` | one whole message, on streams [cut into messages](quic-hooks.md#quic-message-framing): DNS over QUIC, and what `--quic-framing` names |
| `on_quic_stream_data` | the bytes of one read, on other streams. As with TCP, that may be half a message |
| `on_quic_datagram` | one datagram |

Answer blocked names in DNS over QUIC with `0.0.0.0`:

```python
BLOCKED = ["ads.example", "tracker.example"]

def on_quic_message(msg, ctx):
    # DNS over QUIC (ALPN doq): one DNS message each way on each stream.
    if ctx.alpn != "doq":
        return None
    m = dns.decode(msg.data)
    q = m["questions"][0]
    if msg.from_client:
        log.info("%s asks for %s %s" % (ctx.client_ip, q["name"], q["type"]))
    elif q["name"].lower() in BLOCKED:
        for answer in m["answers"]:
            if answer["type"] == "A":
                answer["data"] = "0.0.0.0"
                answer["ttl"] = 60
        msg.data = dns.encode(m)
```

<details markdown>
<summary>More examples: streams and datagrams, a protocol of your own</summary>

```python
def on_quic_start(ctx):
    log.info("QUIC %s to %s for %s" % (ctx.alpn, ctx.server, ctx.client_ip))

def on_quic_stream_data(msg, ctx):
    # A stream is a byte stream, as TCP is: a message is whatever one read returned.
    if not msg.from_client and msg.text != None:
        return msg.text.replace("secret", "******")

def on_quic_datagram(msg, ctx):
    if msg.from_client and msg.text == "blocked":
        return False
```

`--quic-framing myproto=varint,chat=lf` names the framing of other protocols. For one of your own, use
`--quic-framing tiny=script` and define `quic_message_length`. It gets the bytes so far and returns the length of the first
message, or `None` until it can tell:

```python
def quic_message_length(data):
    # Each message: a byte with the length of what follows, then that many bytes.
    return 1 + data[0]

def on_quic_message(msg, ctx):
    # The message as quic_message_length cut it, its length byte included.
    if msg.from_client and msg.text != None:
        return msg.text.upper()
```

If this function fails, the stream is reset. The message keeps its own prefix, and what you return is sent as it is.

</details>

<details markdown>
<summary>Answering, limits, from Java, and errors</summary>

- `on_quic_message` returns what `on_websocket_message` does. `msg.with_from_client(False)` answers the client on the same
  stream. The proxy writes the length prefix of what you return.
- `ctx.send(from_client, data)` adds bytes to the stream, unframed. `ctx.send_datagram(from_client, data)` adds a datagram.
- A message over `--quic-max-message-size` (1 MiB) resets the stream, with the code in `--quic-message-error-code` (2).
- The hooks of one connection run one at a time. If one fails, that is logged and the bytes go on unchanged.
- From Java, with `script.definesQuicHooks()`: `bootstrap.withQuicInterceptor(script.quicInterceptor())`. It overrides
  `streamMessage` only when the script defines `on_quic_message`.

</details>

## Typed scripts

Add types to find mistakes when the script loads, not when a request arrives:

```python
def on_request(req: Request, ctx: Context) -> Response | None:
    req.headers["X-Client"] = ctx.client_ip
    return None

def on_response(req: Request, res: Response, ctx: Context) -> None:
    if res.text != None:
        text = cast(str, res.text)   # needed: the checker still sees `str | None`
        res.text = text.replace("http://", "https://")
```

A misspelt field, such as `req.hots`, or a value of the wrong type stops the script from loading, with the line and column.
Functions without types are not checked, so you can add them one at a time.

<details markdown>
<summary>Type names, and what can be None</summary>

- `Request`, `Response`, `Headers`, `Context`, `ClientHello`, `Failure`, `Timings`, `WebSocketFrame`, `WebSocketMessage`,
  `Frame`, `FrameContext`, `TcpMessage`, `TcpContext`, `UdpMessage`, `UdpContext`, `QuicMessage`, `QuicContext`.
- `str | None`: `text`, `ctx.user`, `res.source`, `failure.host`. `bytes | None`: `body`. `int | None`:
  `res.upstream_status`. `float | None`: the fields of `ctx.timings`.
- An argument of the wrong type fails the call.

</details>

## Errors and reloading

A hook that fails is logged with its stack trace. Then:

| Hook | What happens |
|---|---|
| `on_request`, `on_response`, `buffer_request`, `buffer_response`, `filter_config` | the client gets a `500` that says nothing about the script |
| `upstream` | the client gets a `502` |
| `authenticate` | the request is refused |
| `allow_mitm`, `on_client_hello` | the connection stays closed |
| `on_failure` | the `FailureResponder` or the proxy answers |
| `upstream_policy` | the proxy's settings apply |
| WebSocket, frame, TCP, UDP and QUIC hooks | the data goes on unchanged |

- The script is read again when the file changes, checked at most once a second. If the new version does not compile, that is
  logged and the old one stays. `--script-no-reload` turns this off.
- `if` and `for` must be inside functions, and global values cannot change once the file has loaded.
