# Request mirroring

Copy a share of requests to a second server and throw its replies away, as Envoy's
`request_mirror_policies`. Use this page to try a new version of a service on real traffic: the
clients only ever see the real server's answers, and a slow or broken mirror never slows or breaks
their exchanges. `--mirror` turns it on from the command line.

`org.microproxy.extras.RequestMirror` is a filters source; `withRequestMirror` installs it after
the other filters, whichever order they were configured in, and before the [cache](caching.md):

```java
RequestMirror mirror = RequestMirror.builder()
        .target(URI.create("http://staging.internal:8080"))   // or .target("staging.internal:8080")
        .percent(10)                                           // default 100
        .when((request, flow) -> !request.method().equals(HttpMethod.DELETE))
        .build();
MicroProxy.bootstrap().withRequestMirror(mirror).start();
```

On the command line, or as `mirror=` in a [properties file](../reference/properties.md):

```bash
microproxy --mirror http://staging.internal:8080,10
```

`--mirror <url>[,<percent>]` takes an `http://host[:port]` URL (or `host:port`) and the share of
requests to copy, `0` to `100` (default `100`). It sets the bootstrap's mirror
(`withRequestMirror`), and replaces a mirror from the properties file.

## What the mirror gets

- **The request**, as it leaves the filters for the server (`proxyToServerRequest`), over HTTP/1.1
  on a connection of its own (`Connection: close`), in origin form (`POST /upload?x=1 HTTP/1.1`).
  Hop-by-hop headers (`Connection` and the headers it names, `Keep-Alive`, `Proxy-Connection`,
  `Proxy-Authorization`, `TE`, `Trailer`, `Upgrade`, `Expect`, `HTTP2-Settings`) are not copied.
  End-to-end headers such as `Authorization` and, on a
  [reverse-tunnel relay](reverse-tunnels.md#user-identity), the relay-set `MicroProxy-User`
  header are copied.
- **At once.** The copy starts when the proxy is about to contact the server, before it connects,
  and its head goes to the mirror straight away. A request without a body is complete then, so it
  is copied whether or not the server can be reached, as Envoy starts its shadow request on its
  own.
- **`Host` with `-shadow`** after the host name and before any port, as Envoy does:
  `api.example.com` becomes `api.example.com-shadow`, `api.example.com:8443` becomes
  `api.example.com-shadow:8443`. `hostSuffix(false)` keeps the `Host` as it is (Envoy's
  `disable_shadow_host_suffix_append`).
- **The body, as it streams.** Each piece is copied when the proxy reads it from the client for
  the server and sent to the mirror when it arrives, so the mirror sees the start of a long upload
  while the client is still sending the rest. A known `Content-Length` is kept; otherwise a body is
  sent chunked, with its trailers. The proxy reads a request body only while it sends it to the
  server (it does not buffer it first, as Envoy does): when the server cannot be reached, or
  answers before the body (an early `413`, or a final answer to `Expect: 100-continue`), the copy
  has its head but not its whole body, and is dropped.
- **Nothing it says reaches the client.** The mirror's response is read and discarded.

`CONNECT` requests and upgrades (WebSocket) are never copied. The requests inside an
[intercepted](mitm.md) session are, one by one, decrypted: see [Limits](#limits).

## A mirror never slows the real exchange

The client connection's thread only hands body pieces to the copy's own virtual thread; it never
waits for the mirror. Every copy is bounded:

| Setting | Default | When it is exceeded |
|---|---|---|
| `bufferBytes(n)` | 1 MiB (Envoy's per-connection buffer limit) | the body bytes the mirror has not taken yet: when a piece would go over, the copy is abandoned (its connection to the mirror closed) and counted in `mirror.dropped`; the real exchange goes on |
| `maxInFlight(n)` | 1024 (Envoy's default `max_requests` for a cluster) | copies in flight at once: a request over it is not copied (`mirror.dropped`) |
| `timeout(d)` | 15 s (Envoy's route timeout) | connecting, each read, and from the end of the request to the end of the mirror's response: a copy without a response head by then counts in `mirror.failed` |

A copy is also dropped when the proxy does not read the whole request body: the client went away
half-way through it, or the request was answered before its body was read (above). A mirror that
refuses the connection, breaks it off or answers with something that is not HTTP counts in
`mirror.failed`. None of these change anything for the client.

## Which requests are copied

- `percent(p)`: the share of requests, drawn per request (Envoy's `runtime_fraction`). `0`
  copies none, `100` all. `0` with per-request choices (below) copies only what filters or
  scripts pick.
- `when((request, flow) -> ...)`: only requests the condition accepts, asked first with the head
  as the client sent it. A condition that throws is logged and the request is not copied.
- `random(generator)`: the numbers the share is drawn from (default `ThreadLocalRandom`); a
  seeded generator makes the choice repeatable in tests.

A request that is not copied keeps the proxy's fast path for its body, and so does a copied request
without a body. A copied request with a body has it read piece by piece; its response keeps the
fast path. Requests answered before the proxy contacts a server are not copied: those a filter
answers, and [cache](caching.md) hits, as in Envoy, where the cache filter runs before the router.

### Per request, from filters and scripts

Envoy sets its mirror policies per route. Here a filter or a script decides for one request, before
it leaves the filters for the server; the choice comes before every mirror's share and condition,
and lasts that exchange only:

```java
// in a filter's clientToProxyRequest, with the flow its source's filterRequest was given
RequestMirror.choose(flow, RequestMirror.Choice.COPY);                        // copy it
RequestMirror.choose(flow, RequestMirror.Choice.SKIP);                        // do not
RequestMirror.choose(flow, RequestMirror.Choice.copyTo("http://canary:8080")); // copy it there
```

A script's [`filter_config`](scripting.md#per-route-filter-config) chooses the same way, before
any filter sees the request, and may copy a share of a route's requests:

- `"mirror": True`, `False`, a target, or `{"target": "canary:8080", "percent": 10}`;
- from Java, `RequestMirror.Choice.share(10)` or `copyTo(target, 10)`, given with
  `flow.setFilterConfig(RequestMirror.Choice.class, choice)`.

A choice made with `choose` or `req.mirror` comes after it. Taking that choice back (`choose(flow,
null)`, `req.mirror = None`) returns the request to the route's config, or to the mirrors' share
and condition when it has none.

In a [Starlark script](scripting.md), assign `req.mirror` in `on_request`: `True`, `False`, a
target (`"http://canary:8080"` or `"canary:8080"`), or `None` to leave it to the route's
`filter_config` choice, or without one to the mirrors. It reads back as set (`"http://canary:8080"` for a target):

```python
def on_request(req, ctx):
    if req.path.startswith("/checkout"):
        req.mirror = False                    # never copy payments
    elif req.headers.get("X-Canary") == "1":
        req.mirror = "http://canary:8080"
```

## Stats

With metrics on, the proxy registers the mirror's stats under `mirror` (a second mirror's under
`mirror_2`, as any [`StatsSource`](../reference/stats.md)); `sent()`, `dropped()`, `failed()` and
`active()` read them from Java:

| Stat | Type | Meaning |
|---|---|---|
| `mirror.sent` | counter | copies sent in full whose response head arrived |
| `mirror.dropped` | counter | copies abandoned: the buffer filled, too many were in flight, or the proxy did not read the whole request body (the client went away, or the request was answered before its body was read) |
| `mirror.failed` | counter | copies the mirror refused, broke off or did not answer in time |
| `mirror.active` | gauge | copies in flight |

## Limits

- The target is plain HTTP/1.1 (`http://`); a TLS or HTTP/2 mirror is not supported yet.
- **Intercepted HTTPS and relay identity headers are mirrored in cleartext.** With
  [interception](mitm.md) on, requests inside a decrypted session are copied over plain HTTP;
  on a [reverse-tunnel relay](reverse-tunnels.md#user-identity), mirrored copies also carry
  the relay-set `MicroProxy-User` header alongside any client `Cookie` and `Authorization`
  headers. Keep the mirror on a trusted network (loopback, or the same host), or exclude
  sensitive requests with `when(...)` or a per-request `SKIP` (`req.mirror = False`).
- Copies go straight to the target, not through [chained proxies](chained-proxies.md).
- One mirror per proxy from the command line and `withRequestMirror`; in Java, add more
  `RequestMirror`s with `plusFiltersSource` to copy to more than one server. A per-request choice
  applies to every mirror.
