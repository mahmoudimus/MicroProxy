# Starlark API

Every hook a MicroProxy Starlark script can define, the objects it gets and the functions it can call.
[Scripting with Starlark](../guides/scripting.md) shows how to run a script.

## Hooks

Define only what you need. Every hook has a tested [example](starlark-examples.md).

<div class="mp-explorer-source" markdown data-search="Search hooks, such as websocket or retry">

### Requests and responses

| Hook | Runs | Return | Example |
|---|---|---|---|
| `on_request(req, ctx)` | for every request, `CONNECT` and requests inside opened HTTPS included | `None` to go on, `response(...)` to answer | [example](starlark-examples.md#on_request) |
| `on_response(req, res, ctx)` | for every response from a server | `None`, or `response(...)` to replace it | [example](starlark-examples.md#on_response) |
| `buffer_request(req, ctx)` | before `on_request`, if there is a body | `True` to read it into `req.body`. Without this hook it is not read | [example](starlark-examples.md#buffer_request) |
| `buffer_response(req, res, ctx)` | before `on_response` | `True` to read the body into `res.body`, and refuse a [larger one](#large-bodies); `"if_fits"` to let that pass. Without this hook, text is read, except `text/event-stream` | [example](starlark-examples.md#buffer_response) |
| `on_failure(req, failure, ctx)` | when the proxy must answer itself ([failures](../guides/filters.md#failure-responses)) | `response(...)`, or `None` for the usual answer | [example](starlark-examples.md#on_failure) |

> **Compare `req.host`, not `req.url`.** `ADS.example.com.` is the same host as `ads.example.com`, and `req.host` is
> `ads.example.com` for both. `req.url` and `req.headers["host"]` keep the client's spelling.

### Large bodies

A script can read a body of up to 10 MiB, counted as it is sent, so compressed. In Java, `maxBodySize(n)` sets another limit.
What happens to a larger one depends on how it was asked for:

| Asked for by | A larger body |
|---|---|
| `buffer_request` returns `True` | the client gets a `413` |
| `buffer_response` returns `True` | the client gets a `502` and nothing of the body |
| `buffer_response` returns `"if_fits"` | it goes to the client as it is, unless `on_response` reads `res.body` or `res.text`: that fails, and the client gets a `500`. The log has a line at info level |
| no `buffer_response`, for text | the same, but the log line is a warning. Define the hook to choose |

> **A script that hides data needs `buffer_response` with `True`.** With `"if_fits"`, a large response passes with everything in
> it when the script asks `has_body` first. It must [take `Range` away](../guides/scripting.md#hiding-data-in-responses) from requests too.

<details markdown>
<summary>What the 502 means for the other hooks, logs and streams</summary>

- `on_response` does not run. `on_failure` does: `failure.kind` is `"bad_server_response"`, and
  `ctx.response_code_details` is `"proxy_failure:response_too_large"`. The [response flag](response-flags.md) is `UPE`.
- The log has a warning with the server and the limit.
- If `buffer_request` or `buffer_response` itself fails, the client gets a `500` and nothing of the body goes on, as when
  `on_request` or `on_response` fails.
- If a [retry policy](../guides/upstream-resilience.md#retry-policy) or another filter holds the request's body, that
  `500`, and any answer from `on_request`, waits for it, and a client that stalls gets a `408` first. A retry policy
  stops reading once the body is over `retry_max_replay_bytes`, and reads nothing of one declared larger. A filter that
  needs the whole body answers one over its limit with `413`.
- A response whose `Content-Length` is over the limit is refused before its body is read. Any other is held until it ends or
  is too large, so the client gets nothing before that. The connection to the server is closed.
- Every true value but `"if_fits"` counts as `True`.
- The cache does not answer with an old response in its place.
- Do not ask for bodies that never end, such as `text/event-stream`: the client waits, and then gets the `502`.
- A compressed body may unpack to 64 MiB. Reading `res.body` or `res.text` of a larger one fails the hook, which is a `500`.
- When another filter holds the response with a larger limit, the script sees the body up to that limit.

</details>

### Routing, HTTPS and access

| Hook | Runs | Return | Example |
|---|---|---|---|
| `upstream(req, ctx)` | when a connection to a server is needed | `None` for the usual route, `"DIRECT"`, a proxy URL, or a list to try in order | [example](starlark-examples.md#upstream) |
| `allow_mitm(req, ctx)` | for a `CONNECT`, with `--mitm` | `True` to open the HTTPS | [example](starlark-examples.md#allow_mitm) |
| `on_client_hello(hello, ctx)` | after `allow_mitm`, once the client has said which site it wants | `False` to leave the connection closed, `True` or `None` to open it | [example](starlark-examples.md#on_client_hello) |
| `authenticate(req, ctx)` | before the others, for clients not accepted yet | a user name or `True`; `False` or `None` for a `407`; or `response(...)` to refuse | [example](starlark-examples.md#authenticate) |

### Settings for one request

| Hook | Runs | Return | Example |
|---|---|---|---|
| `upstream_policy(req, ctx)` | once, before `on_request` | `None`, or a dict of [retries and limits](../guides/scripting.md#per-request-retries-and-limits) | [example](starlark-examples.md#upstream_policy) |
| `filter_config(req, ctx)` | once, before any filter sees the request | `None`, or a dict of [filter settings](../guides/scripting.md#per-route-filter-config) | [example](starlark-examples.md#filter_config) |

### WebSockets, frames, TCP, UDP and QUIC

| Hook | Runs | Return | Example |
|---|---|---|---|
| `on_websocket_message(msg, ctx)` | for each whole WebSocket message, both ways | a [message result](#what-message-hooks-return) | [example](starlark-examples.md#on_websocket_message) |
| `on_websocket_frame(req, frame, ctx)` | for each WebSocket frame, before the message hook | `None` to send it, `False` to drop it | [example](starlark-examples.md#on_websocket_frame) |
| `on_frame(frame, ctx)` | for each [HTTP/2 or HTTP/3 frame](../guides/scripting.md#frames) | a [message result](#what-message-hooks-return) | [example](starlark-examples.md#on_frame) |
| `on_tcp_start(ctx)` | when a [raw TCP](../guides/scripting.md#tcp-hooks) tunnel opens | | [example](starlark-examples.md#on_tcp_start) |
| `on_tcp_message(msg, ctx)` | for the bytes of each read | a [bytes result](#what-message-hooks-return) | [example](starlark-examples.md#on_tcp_message) |
| `on_tcp_end(ctx)` | when it ends | | [example](starlark-examples.md#on_tcp_end) |
| `on_udp_start(ctx)` | when a [CONNECT-UDP](../guides/scripting.md#udp-hooks) flow opens | | [example](starlark-examples.md#on_udp_start) |
| `on_udp_message(msg, ctx)` | for each datagram | a [bytes result](#what-message-hooks-return) | [example](starlark-examples.md#on_udp_message) |
| `on_udp_end(ctx)` | when it ends | | [example](starlark-examples.md#on_udp_end) |
| `on_quic_start(ctx)` | when a [QUIC](../guides/scripting.md#quic-hooks) connection that is not HTTP/3 is opened | | [example](starlark-examples.md#on_quic_start) |
| `on_quic_stream_data(msg, ctx)` | for the bytes of each read of a stream | a [bytes result](#what-message-hooks-return) | [example](starlark-examples.md#on_quic_stream_data) |
| `on_quic_message(msg, ctx)` | for each whole message of a [framed stream](../guides/quic-hooks.md#quic-message-framing), instead of `on_quic_stream_data` | a [message result](#what-message-hooks-return) | [example](starlark-examples.md#on_quic_message) |
| `on_quic_datagram(msg, ctx)` | for each datagram | a [bytes result](#what-message-hooks-return) | [example](starlark-examples.md#on_quic_datagram) |
| `on_quic_end(ctx)` | when it ends | | [example](starlark-examples.md#on_quic_end) |
| `quic_message_length(data)` | on streams that `--quic-framing` gives to `script` | the first message's length, or `None` until it can tell | [example](starlark-examples.md#quic_message_length) |

</div>

### What message hooks return

| | Message result | Bytes result |
|---|---|---|
| send it, with your changes | `None`, or the message | `None`, `True`, or the message |
| drop it | `False` or `[]` | `False` |
| send something else | another message, or a list of them | bytes, a string or another message |

<details markdown>
<summary>Exact timing, and rarer cases</summary>

- `on_response` runs when the head arrives, or when the whole response is there if it is buffered.
- `upstream` takes `http://`, `https://`, `socks4://` and `socks5://` URLs.
- `on_client_hello` runs after the host rules too, over TCP and for [transparent
  QUIC](../guides/transparent-mode.md#transparent-quic).
- `authenticate` runs only when the script is the proxy's authenticator, as `--script` makes it. With
  `AUTHENTICATE_EVERY_REQUEST = True` it runs for every request.
- `upstream_policy` and `filter_config` also run for a `CONNECT`, and not again for a retry. `upstream_policy` takes
  `retry_on` as text with commas or as a list, and `retriable_status_codes` as ints or as text.
- `on_quic_message` also takes bytes or a string as a result.
- `on_frame` and the TCP, UDP and QUIC hooks must be in the script when the proxy starts.
- What happens when a hook fails: [Errors](../guides/scripting.md#errors-and-reloading).

</details>

## Objects

### req

| Field | |
|---|---|
| `url`, `scheme`, `host`, `port`, `path`, `query` | parts of the address, read-only. `host` is a [name to compare](#host-names) |
| `normalized_path` | the path to decide by, read-only: `None` if servers may read it in different ways ([below](#paths-to-decide-by)) |
| `server`, `server_verified` | the `host:port` that the request goes to, or `None` where it is not known, and whether that is the one it names. Read-only |
| `method` | to read and assign |
| `uri` | assign it to change the path, or to send the request to another server |
| `headers` | [headers](#headers), to read and change |
| `body`, `text` | the decoded body as bytes or text, to read and assign. [Reading it fails](../guides/scripting.md#reading-what-is-not-there) if it was not buffered, is [too large](#large-bodies) or cannot be decoded |
| `has_body`, `has_text` | whether the script holds the body (or there is none), and whether it is text |
| `http_version` | what the client speaks: `"HTTP/1.0"`, `"HTTP/1.1"`, `"HTTP/2"` or `"HTTP/3"` |
| `mirror` | assign it in `on_request` to decide about [mirroring](../guides/mirroring.md#per-request-from-filters-and-scripts): `True`, `False`, a target or `None` |

<details markdown>
<summary>Scheme and version</summary>

- `scheme` is that of an absolute URI, and `https` for a request the proxy sends over
  [TLS of its own](../guides/forward-proxy.md#tls-origination-https-uris-without-connect). Otherwise it is the client
  connection's. It stays the same in `on_response` and `on_failure`.
- The version towards the server can differ: see `http2_upstream` and `http3_upstream`.

</details>

### Which server

`req.host` is what the client calls the server. A client that opens a session with an address can write any name there, and its request goes
to that address all the same. So decide by the server that is reached:

| To | Ask |
|---|---|
| send something that is for one server only, such as a token | `req.server_verified and req.server == "api.example.com:443"` |
| the same on every port of the host | `req.server_verified and req.host == "api.example.com"` |
| block a server | `req.server == None or req.server in BLOCKED or req.host in BLOCKED_HOSTS` |

**Where the proxy cannot tell the server, `req.server` is `None` and `server_verified` is `False`.** `None in BLOCKED` is `False`, so a rule that blocks has to
refuse `None` by itself. That is so in a tunnel that a session's server opened, in QUIC inside a CONNECT-UDP flow, behind routes or a relay, and always in the
hooks `authenticate` and `upstream`: do not block by `req.server` there. Its host is in the [spelling to compare](#host-names), as
`req.host` is, and its port is always there.

### Host names

A host that a script gets in a field of its own is in one spelling, to compare: `req.host`, `failure.host`, `hello.sni`,
`ctx.forwarded_via`, and `ctx.host`, `ctx.server` and `ctx.sni` for frames, TCP, UDP and QUIC.

- **A name** is in lower case and without its final dot. One dot goes: `x.example..` is not a valid name, and keeps one.
- **An IPv6 address** is in its shortest form, `::1`, without brackets unless a port follows. One that stands for an IPv4
  address (`::ffff:192.0.2.1`) is that address. The zone of a link-local one follows a `%`: `fe80::1%eth0`.
- **`failure.host`** is the backend's name, in lower case, for `no_tunnel_agent` and `unknown_backend`.

`req.uri`, the `Host` header and `:authority` are as the client wrote them. `req.url` keeps the client's spelling of the host,
but has a lower-case scheme and no user information or fragment. The server gets what the client wrote, unless the script
assigns `req.uri` or changes the header.

> **To refuse an address, use [`--deny-destination`](../security.md#which-servers-clients-can-reach-ssrf), not a script.** An
> address has more spellings, such as `127.1` for `127.0.0.1`, and a name can lead to it. The destination policy judges the
> address that the proxy connects to.

#### Paths to decide by

**Compare `req.normalized_path`, not `req.path`.** `req.path` is what the client wrote, if the proxy does not normalize paths
([a forward proxy does not](../security.md#paths-that-hide-from-your-rules)). So a rule on `/admin` is passed with
`/x/../admin` or `/%61dmin`.

```python
def on_request(req, ctx):
    path = req.normalized_path
    if path == None or path.startswith("/admin"):
        return response(403)
```

`None` stands for a path that servers read in different ways: one with `.` or `..` segments, `//`, `;`, a backslash, `%2F`,
`%5C`, or a `%` without two hex digits. Refuse it where a rule forbids something. A request without a path, such as a
`CONNECT`, has `""`.

### res

| Field | |
|---|---|
| `status`, `reason` | to read and assign |
| `headers`, `body`, `text`, `has_body`, `has_text` | as in `req` |
| `source`, `upstream_status` | [where the response came from](#where-a-response-came-from-and-how-long-it-took) |

Assigning `body` or `text` compresses it again as it was.

### headers

Names match in any case. `h["name"]` is the first value; `h["name"] = v` and `"name" in h` work too. Methods: `get`, `get_all`,
`set`, `add`, `remove`, `keys`, `items`.

### ctx

| Field | |
|---|---|
| `client_ip`, `client_port` | the client |
| `user` | the name it authenticated with |
| `vars` | a dict for your own values. It lasts for one request, or for a WebSocket's connection |
| `client_hello` | what the client said when its opened HTTPS session began: a [`hello`](#hello), or `None` |
| `client_cert` | the [certificate the client presented](../guides/forward-proxy.md#client-certificates): a dict of `subject`, `issuer`, `serial` (hex), `fingerprint_256`, `dns_names` and `uris`, or `None`. Compare whole names, not parts of the subject |
| `timings` | [how long each phase took](#where-a-response-came-from-and-how-long-it-took) |
| `route` | the [reverse route](../guides/reverse-proxy.md#several-upstreams-routes-and-clusters) the request matched: a dict of `route`, `clusters` and `cluster`, or `None` |
| `identity` | who sent the request, by a [token the proxy verified](../guides/jwt.md): a dict of `id`, `provider`, `subject` and `claims`, or `None` |
| `failure` | why the proxy must answer itself: a [`failure`](#failure), or `None` |
| `protocol` | `"http1"`, `"http2"` or `"http3"`, towards the client |
| `tls`, `connection_id` | whether the request came over TLS, and the client connection's number |

**`ctx.early_data`** is true for an HTTP/3 request sent as 0-RTT. An attacker may have
[replayed it](../guides/http3.md#session-resumption-and-0-rtt).

<details markdown>
<summary>More fields: logging, tracing, SOCKS, chained proxies, tunnels</summary>

| Field | |
|---|---|
| `response_flags`, `response_code_details` | the [response flags](response-flags.md#response-flags-and-details) so far (`["UF"]`), and the details (`"proxy_failure:connect_failed"`) or `None` |
| `script_stats` | what earlier calls for this request used: `calls`, `time_ms`, `steps`, `alloc_bytes` ([limits](#script-budgets)) |
| `trace_id`, `span_id` | [the trace](#the-exchanges-trace), or `None` |
| `socks_version` | `5` or `4` for a [SOCKS client](../guides/socks.md#socks5-mode), else `None` |
| `forwarded_via` | the client's own [HTTP or HTTPS proxy](../guides/chained-proxies.md#in-front-of-an-http-or-https-proxy) the request goes through (`host:port`), else `None` |
| `transparent_quic` | whether the client came in over [transparent QUIC](../guides/transparent-mode.md#transparent-quic) |
| `tunnel_backend` | on a [relay](../guides/reverse-tunnels.md#routing), the backend that routing picked, else the one a script asked for |

- `ctx.add_response_flag("FI")` adds a flag for `%RESPONSE_FLAGS%` and `downstream_rq_response_flag.<flag>`. It takes a short
  code, long name (`"FaultInjected"`) or constant name, in any case. Mark
  [faults you inject](../guides/fault-injection.md#from-a-starlark-script) with `FI`.
- `ctx.tunnel_backend = "grafana"` sends the request to that backend, on a relay with `--tunnel-routes flow`. Set it in
  `on_request` or `authenticate`; `None` takes it back. Names have `a-z`, `0-9`, `-` and `_`.
- Neither works in `upstream`. There, and with an unknown flag or a bad name, the hook fails.
- `route` is as the client sent the request. `cluster` is `None` for a weighted split.
- `protocol` tells which [protocol policy](../guides/protocol-policies.md) applies.

</details>

### hello

`sni` (or `None`), `alpn` (in the client's order), `versions` (`"TLSv1.3"`, ...) and `cipher_suites` (numbers). Its type is
`ClientHello`.

### failure

| Field | |
|---|---|
| `kind` | `"unresolved_host"`, `"connect_failed"`, `"tls_failed"`, `"server_timeout"`, `"bad_server_response"`, `"no_route"`, `"no_connection_available"`, `"no_healthy_upstream"`, `"no_tunnel_agent"`, `"unknown_backend"`, `"bad_request"`, `"request_too_large"`, `"destination_denied"` |
| `status` | the status of the usual answer |
| `host` | the server's name, or the backend's for `no_tunnel_agent` and `unknown_backend`. `None` when there is none, as for `bad_request` and `request_too_large` |
| `message` | the reason, such as `Connection refused` |

`"tls_failed"` is always TLS with a server or chained proxy. No hook runs after a
[client rejects the proxy's certificate](../guides/mitm.md#when-a-client-rejects-the-certificate), so scripts never see
that failure.

### WebSocket msg and frame

| | Fields |
|---|---|
| `msg` | `type` (`"text"` or `"binary"`), `from_client`, `length`, `has_text`, and `text` and `payload`, to assign |
| `frame` | the same, and `opcode`, `fin`, `truncated`. `type` can also be `"continuation"`, `"close"`, `"ping"` or `"pong"` |

Reading `text` fails if the content is not UTF-8: `has_text` tells. A truncated frame has neither `text` nor `payload`, and
reading them fails. The types are
`WebSocketMessage` and `WebSocketFrame`.

### frame in on_frame

<details markdown>
<summary>Fields of an HTTP/2 or HTTP/3 frame and its ctx</summary>

| Field | |
|---|---|
| `protocol` | `"h2"` or `"h3"` |
| `type`, `type_code` | `"DATA"`, `"HEADERS"`, `"PRIORITY"`, `"RST_STREAM"`, `"SETTINGS"`, `"PUSH_PROMISE"`, `"PING"`, `"GOAWAY"`, `"WINDOW_UPDATE"`, `"CANCEL_PUSH"`, `"MAX_PUSH_ID"`, or `"UNKNOWN"` for extension frames |
| `direction` | `"from_client"`, `"to_client"`, `"from_server"` or `"to_server"`. `None` for frames the script made |
| `stream_id`, `end_stream`, `ack` | |
| `payload`, `text`, `has_text` | of `DATA` and extension frames, to assign. Reading `text` fails if it is not UTF-8 |
| `headers` | of `HEADERS`: [headers](#headers), with `:method` and the like. Names are set in lower case |
| `settings` | of `SETTINGS`: a dict to change, by name (`"MAX_CONCURRENT_STREAMS"`) or `"0x..."` |
| `error_code`, `error` | of `RST_STREAM` and `GOAWAY`: the number, to assign, and its name |
| `debug_data`, `last_stream_id` | of `GOAWAY`. `debug_data` can be assigned |

A field the frame does not have is `None`. `ctx` has `protocol`, `connection_id`, `stream_id`, `client_ip`, `client_port` and
`server` (`host:port`, `None` on the client's side). The types are `Frame` and `FrameContext`.

</details>

### TCP, UDP and QUIC

<details markdown>
<summary>Fields of msg and ctx</summary>

| `msg` | |
|---|---|
| `data`, `text`, `has_text` | bytes and text, to assign. Reading `text` fails if it is not UTF-8: `has_text` tells |
| `from_client`, `timestamp` | who sent it, and when, in seconds since the epoch |
| `with_data(data)`, `with_text(text)` | a changed copy |
| `stream_id`, `with_from_client(bool)` | QUIC only. `stream_id` is `None` for a datagram |

| `ctx` | |
|---|---|
| `connection_id`, `client_ip`, `client_port`, `host`, `port`, `server` | `server` is `host:port` |
| `vars` | a dict that lasts as long as the tunnel, flow or connection. The streams of a QUIC connection share it |
| `send(from_client, data)` | adds bytes as if that side had sent them. `True` sends them to the server |
| `address` | UDP and QUIC: the address the proxy connected to |
| `sni`, `alpn` | TCP and QUIC, or `None` |
| `tls` | TCP: whether the proxy opened the client's TLS |
| `error` | TCP and QUIC, in the end hook: why it failed, or `None` |
| `masque` | QUIC: whether it came inside a CONNECT-UDP flow |
| `stream_id`, `bidirectional`, `client_initiated` | QUIC, in `on_quic_stream_data`; `None` elsewhere |
| `send_datagram(from_client, data)` | QUIC: adds a datagram |

What you `send` in the direction of the message being handled goes after it. The types are `TcpMessage`, `TcpContext`,
`UdpMessage`, `UdpContext`, `QuicMessage` and `QuicContext`.

</details>

## Built-ins

These need no `load`. Everything in the Starlark language is there too, `json.encode` and `json.decode` included.

| Function | |
|---|---|
| `response(status=200, body="", headers=None, content_type=None)` | an answer to return |
| `websocket_message(content, from_client=...)` | a message for `on_websocket_message` to return. `from_client=True` sends it to the server |
| `log.debug`, `log.info`, `log.warn`, `log.error`, `print` | write to the proxy's log |
| `re.match`, `search`, `fullmatch`, `findall`, `sub`, `split`, `escape` | regular expressions, in Java's syntax and with `(?P<name>...)` |
| `digest.sha256`, `md5`, `sha1`, `sha512`, `hmac_sha256` | hashes, as hex |
| `digest.equal(a, b)` | compares in constant time |
| `base64.encode`, `decode` | `urlsafe=True` for the URL alphabet |
| `codecs.encode`, `decode` | text to bytes and back |
| `url.quote`, `unquote`, `parse_query`, `encode_query` | URLs |
| `time.now`, `time.monotonic` | seconds |
| `protobuf`, `grpc`, `dns` | [messages as dicts](#protobuf-and-grpc) |
| `h2`, `h3` | frames for `on_frame` to return (below) |
| `trace`, `stats` | [the trace](#the-exchanges-trace) and [your own metrics](../observability/metrics.md#script-stats) |

**Compare secrets with `digest.equal`, not `==`.** `==` stops at the first difference. Its timing tells an attacker how much of
a guess was right. Compare digests of both sides, so that the length does not leak either.

<details markdown>
<summary>Making frames, and regular expressions</summary>

- `h2.data(stream_id, payload, end_stream=False)`, `h2.headers(stream_id, headers, end_stream=False)`,
  `h2.unknown(type, stream_id, payload, flags=0)`.
- `h3.data(payload)`, `h3.headers(headers)`, `h3.unknown(type, payload)`.
- `headers` is a dict, a list of `(name, value)` pairs or a `Headers`. `payload` is bytes or a string.
- `re.sub` takes a template or a function. A match that takes too long is stopped when the call's time is up.

</details>

## Protobuf and gRPC

`protobuf.decode` turns a message into a dict by field number, without a schema. `protobuf.encode` turns it back:

```python
def buffer_response(req, res, ctx):
    return res.headers.get("content-type", "").startswith("application/grpc")

def on_response(req, res, ctx):
    if not res.has_body:
        return None
    encoding = res.headers.get("grpc-encoding")
    messages = grpc.decode(res.body, encoding=encoding)
    for m in messages:
        m[1] = m[1].upper()
        m[2] = m[2] + 41
    res.body = grpc.encode(messages, encoding=encoding)
    return None
```

A streaming call that is buffered like this waits for the whole stream.

| Function | |
|---|---|
| `protobuf.decode(data, type=None)`, `encode(fields, type=None)` | bytes to a dict and back |
| `grpc.decode(body, encoding=None, type=None)`, `encode(dicts, ...)` | a gRPC body to a list of dicts and back |
| `grpc.messages(body, encoding=None)`, `frame(messages, ...)` | a gRPC body to a list of bytes and back |
| `grpc.status(details)`, `status_details(code, message, details=[])` | `grpc-status-details-bin` to a dict and back |
| `grpc.code_name(code)` | `INVALID_ARGUMENT` for 3 |
| `protobuf.render(data, type=None)` | YAML, as the [protobuf view](../guides/content-views.md#protobuf-without-a-schema) shows it |

<details markdown>
<summary>Field names from a schema, value types, packed fields</summary>

With `ScriptedProxy.builder(path).protoSchema(ProtoSchema.load(Path.of("api.desc")))` in Java, pass a type:
`protobuf.decode(data, type="shop.Order")` has field and enum names, and `encode` takes them.

- Varints are ints, negative when the top bit is set. Text is `str`, other bytes `bytes`, a nested message a dict. A field that
  occurs more than once is a list.
- Fixed-width values are `ProtoFixed` (`.value`, `.signed`, `.float`, `.bits`), groups `ProtoGroup` (`.fields`). They encode
  back as they were. Make new ones with `protobuf.fixed32(x)`, `fixed64(x)` and `group(fields)`.
- A float encodes as a `fixed64` double.
- `protobuf.pack(ints)` and `unpack(data)` are for packed fields, `zigzag_encode(n)` and `zigzag_decode(n)` for `sint32` and
  `sint64`.
- `encoding` is `gzip` or `deflate`. A status dict has `code`, `name`, `message` and `details`.
- For requests, use `buffer_request` and `on_request`. In `on_frame`, the same functions work on a frame's bytes.

</details>

## DNS

`dns.decode(data)` turns a DNS message into a dict and `dns.encode(m)` turns it back. `dns.render(data)` is text like `dig`'s.
Use them for DNS over QUIC, DNS over HTTPS and UDP flows ([example](../guides/scripting.md#quic-hooks)).

| Key | Value |
|---|---|
| `questions` | dicts with `name`, `type` and `class` |
| `answers`, `authorities`, `additionals` | dicts with `name`, `type`, `class`, `ttl` and `data` |
| `id`, `flags` | numbers |
| `response`, `opcode`, `authoritative`, `truncated`, `recursion_desired`, `recursion_available`, `rcode` | the flags by name. They win over `flags` |

<details markdown>
<summary>Types, the data of each record type, and defaults</summary>

Names have no final dot. A type is a name, such as `"A"` or `"TYPE65280"`; `encode` takes numbers too.

| Records | `data` |
|---|---|
| A, AAAA | the address |
| NS, CNAME, PTR, DNAME | the name |
| TXT | a list of strings |
| MX | a dict of `preference`, `exchange` |
| SRV | a dict of `priority`, `weight`, `port`, `target` |
| SOA | a dict of `mname`, `rname`, `serial`, `refresh`, `retry`, `expire`, `minimum` |
| others, `OPT` included | bytes |

`encode` takes bytes for any type. What you leave out is `id` 0, `class` 1 (IN), `ttl` 0 and no flags.

</details>

## Where a response came from, and how long it took

```python
def on_response(req, res, ctx):
    t = ctx.timings
    if t.ttfb_ms == None:
        return None
    if t.ttfb_ms > 1000:
        log.warn("%s: first byte after %d ms (dns %s, connect %s, tls %s), %s from the %s" % (
            req.url, t.ttfb_ms, t.dns_ms, t.connect_ms, t.tls_ms, res.upstream_status, res.source))
    res.headers["Server-Timing"] = "upstream;dur=%d" % t.ttfb_ms
    return None
```

- `res.source` is `"server"`, `"proxy"`, `"cache"`, `"filter"` or `None` when it cannot be told.
- `res.upstream_status` is the status the server sent, or `None`.
- `ctx.timings` has `dns_ms`, `connect_ms`, `tls_ms` (to the server), `client_tls_ms`, `ttfb_ms` (to the server's first byte) and
  `total_ms`. Each is a float, or `None` if that phase did not happen or is not over.

<details markdown>
<summary>When each value is known</summary>

- `"proxy"` is the `200` that opens a `CONNECT` and the `101` that accepts a CONNECT-UDP flow. Other answers of the proxy go
  to `on_failure`.
- `"filter"` is a response whose status an earlier filter changed, or one made by `response(...)`.
- `"cache"` appears only when an `HttpCache` runs before the script in a filter chain. `--cache-dir` puts it last.
- Both fields describe the response as the hook got it. Later filters may replace it; the
  [access log](../observability/access-logs.md#access-logs-envoy-compatible) has the final source.
- In `on_request` only `client_tls_ms` can be known. `total_ms` is known only in `on_websocket_frame`.
- A request on a reused connection has no `dns_ms`, `connect_ms` or `tls_ms`. Inside an opened HTTPS session they belong to the
  `CONNECT`. See [timings](../observability/activity-tracking.md#observability).

</details>

## The exchange's trace

With [OpenTelemetry](../observability/opentelemetry.md) on, a script can add to the request's span:

```python
def on_request(req, ctx):
    trace.set_attribute("tenant", req.headers.get("x-tenant", "none"))
    if trace.is_recording() and (req.normalized_path or "").startswith("/admin"):
        trace.add_event("admin.access", {"user": ctx.user or "anonymous"})
    req.headers["X-Trace-Id"] = ctx.trace_id or "untraced"
```

| | |
|---|---|
| `ctx.trace_id`, `ctx.span_id` | hex, or `None` without a tracer |
| `trace.set_attribute(key, value)` | a string, bool, int, float or a list of them |
| `trace.add_event(name, attributes={})` | |
| `trace.is_recording()` | `False` when the request is not sampled and the calls do nothing |

<details markdown>
<summary>Spans of the hook calls, and other hooks</summary>

- Each hook call of a sampled request is also a span, `starlark <hook>`. It has `starlark.hook`, `starlark.script`,
  `starlark.steps` and `starlark.alloc_bytes`. When a [limit](#script-budgets) stopped it, `starlark.budget_exceeded` says which:
  `steps`, `memory` or `time`.
- What a script adds goes on the request's span, not on the call's. In TCP, UDP and QUIC hooks it goes on the tunnel's or
  flow's.
- In `upstream` and `quic_message_length` the calls do nothing.
- The span's [limits](../observability/opentelemetry.md) bound what a script adds.

</details>

## Standard library

`load()` gives a script modules that work like Python's. This one checks signed links, with `SECRET` as a
[constant](../guides/scripting.md#constants):

```python
load("@stdlib//hmac", "hmac")
load("@stdlib//urllib/parse", "parse")

# SECRET, from --script-var(-file), signs links as hmac_sha256(SECRET, path + expires)
def on_request(req, ctx):
    query = parse.parse_qs(req.query)
    expires = query.get("expires", ["0"])[0]
    signature = query.get("signature", [""])[0]
    expected = hmac.new(bytes(SECRET), bytes(req.path + expires), "sha256").hexdigest()
    if not hmac.compare_digest(signature, expected):
        return response(403, "bad signature\n")
    if int(expires) < time.now():
        return response(410, "link expired\n")
    return None
```

| Module | |
|---|---|
| `base64`, `binascii`, `codecs`, `struct`, `zlib` | bytes |
| `hashlib`, `hmac` | `md5`, `sha1`, `sha224`, `sha256`, `sha384`, `sha512`, `sha3_224` to `sha3_512`, `pbkdf2_hmac`; `hmac.compare_digest` |
| `json`, `csv`, `xml/etree/ElementTree` | formats |
| `re` | Python's `re`, with match objects, flags, `finditer` and `subn` |
| `urllib/parse`, `urllib/request` | `urlparse`, `urlsplit`, `urljoin`, `urlencode`, `quote`, `parse_qs`, ...; `Request` objects without network access |
| `collections`, `dicts`, `enum`, `functools`, `itertools`, `operator`, `sets`, `types` | containers and functions |
| `string`, `textwrap`, `reprlib`, `io` | text, `StringIO` and `BytesIO` |
| `math`, `random`, `uuid` | numbers. `random` and `uuid4` use `SecureRandom` and take no seed |
| `zipfile` | archives in memory |
| `builtins`, `larky`, `sys` | what Starlark lacks, such as `builtins.bytes(s, "latin-1")` |
| `@vendor//asserts`, `escapes`, `luhn`, `multidict`, `option/result`, `six` | helpers |

Loading a module twice costs nothing: each runs once per process. A script can load only these modules, not files of its own.

<details markdown>
<summary>How loading changes a script, and differences from Python</summary>

- A script that loads anything gets Python's string rules: all of `%5.2f`, Unicode-aware `upper()` and `isalpha()`, Python's
  bounds for `find` and `count`, and its codec names.
- A loaded name can hide a built-in. `load("@stdlib//json", py_json="json")` keeps both.
- Library calls count against the hook's limits. A module's own start is limited to 200 million steps and 60 seconds.
- To the type checker, library values are `Any`.
- `json` has `dumps`, `loads`, `encode`, `decode` and `indent`, and sorts keys. It takes None, bool, int, float, str, dict, list
  and tuple; others go to `default=` or fail.
- `zlib` reads gzip and raw deflate too. `hashlib.new(name)`, `sha512_224` and `sha512_256` work.
- `random.randbytes` and `urandom` give at most 16 MiB per call.
- `zipfile` reads and writes stored and deflated entries. `bz2` is a stub.
- `larky` has `struct` and `mutablestruct`. `option/result` has `Ok` and `Error`.

`re` uses Java's engine:

- Look-around, backreferences, atomic groups and possessive quantifiers work. `(?(1)a|b)` does not.
- `\d`, `\w`, `\s` and `\b` know Unicode in text, unless `re.ASCII` is set. Only `\n` ends a line.
- A slow pattern is stopped at the call's time limit: `re.error: regular expression ran past the deadline`.
- Matches in bytes come back as Latin-1 text.

The modules are a port of [starlarky](https://github.com/verygoodsecurity/starlarky) 1.4.1. The
[`VENDORED.md`](https://github.com/mahmoudimus/MicroProxy/blob/main/microproxy-starlark/src/main/java/org/microproxy/thirdparty/larky/VENDORED.md)
file says where each one came from. Not included:

- cryptography, JOSE/JWT, OpenSSL, OpenPGP and XML signatures (`Crypto`, `cryptography`, `jose`, `OpenSSL`, `OpenPGP`, `xmlsig`,
  `lxml`);
- `iso8583` and `jks`;
- BLAKE2 and SHAKE in `hashlib`, which fail with `unsupported hash type`.

</details>

<a id="script-budgets"></a>

## Budgets and measurements

Each hook call has three limits:

| Limit | Flag | Default | In `StarlarkScript.Limits` |
|---|---|---|---|
| steps | `--script-max-steps <n>` | 10000000 | `maxSteps` |
| time | `--script-max-time <time>`: `250ms`, `5s`, `1m` | `5s` | `timeout` |
| bytes of values created | `--script-max-alloc <bytes>`: `512k`, `64m`, `1g` | `256m` | `maxAllocBytes` |

`0` turns the time or the bytes limit off. A call over a limit stops and [counts as
failed](../guides/scripting.md#errors-and-reloading). The script cannot catch that.

The default leaves room to copy a 10 MiB body several times.

<details markdown>
<summary>What counts as bytes, error texts, stats and logs</summary>

The bytes are an estimate of what a call creates, not of what it keeps or of the heap. Values that are no longer used still
count.

- A string counts two bytes a character (half if it is Latin-1), a dict about 48 bytes an entry. Numbers and booleans are
  free. What `json`, `re`, `base64` and the other functions return counts too.
- A size known in advance is checked first, so `"x" * 10**9` fails at once.
- Steps are checked at each one, time every 64 steps and inside long functions such as `hashlib.pbkdf2_hmac`. No thread is
  killed.
- The errors are `too many steps`, `past expiration date` and `memory budget exceeded`.

Where to see the use:

- Metrics: `hooks.starlark.<script>.<hook>.*` ([Metrics](../observability/metrics.md#metrics-envoy-compatible-stats)), with
  `invocations`, `errors`, `latency_us`, `steps`, `alloc_bytes` and `budget_exceeded.steps`, `.memory` and `.time`.
- `--script-name <name>` (`ScriptedProxy.Builder.statsName`) names the script there. Otherwise it is the file name without
  `.star`.
- Access log: `%MP_SCRIPT_CALLS%`, `%MP_SCRIPT_TIME%` (milliseconds), `%MP_SCRIPT_STEPS%`, `%MP_SCRIPT_ALLOC%`.
- In a script: `ctx.script_stats`. In Java: `FlowContext.scriptStats()`.
- A `ScriptCallObserver` sees each call start and end. Set it with `HttpProxyServerBootstrap.withScriptCallObserver` or
  `ScriptedProxy.Builder.observer`.

</details>
