# Request mirroring

Copy a share of requests to a second server and throw its replies away, as Envoy's
`request_mirror_policies`. Use this page to try a new version of a service on real traffic: the
clients only ever see the real server's answers, and a slow or broken mirror never slows or breaks
their exchanges. `--mirror` turns it on from the command line.

`org.microproxy.extras.RequestMirror` is a filters source:

```java
RequestMirror mirror = RequestMirror.builder()
        .target(URI.create("http://staging.internal:8080"))   // or .target("staging.internal:8080")
        .percent(10)                                           // default 100
        .when((request, flow) -> !request.method().equals(HttpMethod.DELETE))
        .build();
MicroProxy.bootstrap().plusFiltersSource(mirror).start();
```

On the command line, or as `mirror=` in a [properties file](../reference/properties.md):

```bash
microproxy --mirror http://staging.internal:8080,10
```

`--mirror <url>[,<percent>]` takes an `http://host[:port]` URL (or `host:port`) and the share of
requests to copy, `0` to `100` (default `100`). It puts the mirror last among the filters, and
replaces a mirror from the properties file.

## What the mirror gets

- **The request**, as it leaves the filters before the mirror, over HTTP/1.1 on a connection of
  its own (`Connection: close`), in origin form (`POST /upload?x=1 HTTP/1.1`). Hop-by-hop headers
  (`Connection` and the headers it names, `Keep-Alive`, `Proxy-Connection`, `Proxy-Authorization`,
  `TE`, `Trailer`, `Upgrade`, `Expect`, `HTTP2-Settings`) are not copied.
- **`Host` with `-shadow`** after the host name and before any port, as Envoy does:
  `api.example.com` becomes `api.example.com-shadow`, `api.example.com:8443` becomes
  `api.example.com-shadow:8443`. `hostSuffix(false)` keeps the `Host` as it is (Envoy's
  `disable_shadow_host_suffix_append`).
- **The body, as it streams.** Each piece is copied when the proxy reads it from the client and
  sent to the mirror when it arrives, so the mirror sees the start of a long upload while the
  client is still sending the rest. A known `Content-Length` is kept; otherwise a body is sent
  chunked, with its trailers.
- **Nothing it says reaches the client.** The mirror's response is read and discarded.

`CONNECT` requests and upgrades (WebSocket) are never copied; the requests inside an
[intercepted](mitm.md) session are, one by one.

## A mirror never slows the real exchange

The client connection's thread only hands body pieces to the copy's own virtual thread; it never
waits for the mirror. Every copy is bounded:

| Setting | Default | When it is exceeded |
|---|---|---|
| `bufferBytes(n)` | 1 MiB (Envoy's per-connection buffer limit) | the body bytes the mirror has not taken yet: when a piece would go over, the copy is abandoned (its connection to the mirror closed) and counted in `mirror.dropped`; the real exchange goes on |
| `maxInFlight(n)` | 1024 (Envoy's default `max_requests` for a cluster) | copies in flight at once: a request over it is not copied (`mirror.dropped`) |
| `timeout(d)` | 15 s (Envoy's route timeout) | connecting, each read, and from the end of the request to the end of the mirror's response: a copy without a response head by then counts in `mirror.failed` |

A copy is also dropped when the client's request never completes (the client went away half-way
through its body). A mirror that refuses the connection, breaks it off or answers with something
that is not HTTP counts in `mirror.failed`. None of these change anything for the client.

## Which requests are copied

- `percent(p)`: the share of requests, drawn per request (Envoy's `runtime_fraction`). `0`
  copies none, `100` all.
- `when((request, flow) -> ...)`: only requests the condition accepts, asked first with the head
  as the client sent it. A condition that throws is logged and the request is not copied.
- `random(generator)`: the numbers the share is drawn from (default `ThreadLocalRandom`); a
  seeded generator makes the choice repeatable in tests.

A request that is not copied gets no mirror filters at all, so its body keeps the proxy's fast
path. A copied request has its request body read piece by piece; its response keeps the fast
path. Place the mirror last among the filters (as `--mirror` does): it then copies the request as
the server gets it, and requests that earlier filters answer themselves are not copied.

## Stats

With metrics on, the proxy registers the mirror's stats under `mirror` (a second mirror's under
`mirror_2`, as any [`StatsSource`](../reference/stats.md)); `sent()`, `dropped()`, `failed()` and
`active()` read them from Java:

| Stat | Type | Meaning |
|---|---|---|
| `mirror.sent` | counter | copies sent in full whose response head arrived |
| `mirror.dropped` | counter | copies abandoned: the buffer filled, too many were in flight, or the client's request never completed |
| `mirror.failed` | counter | copies the mirror refused, broke off or did not answer in time |
| `mirror.active` | gauge | copies in flight |

## Limits

- The target is plain HTTP/1.1 (`http://`); a TLS or HTTP/2 mirror is not supported yet.
- Copies go straight to the target, not through [chained proxies](chained-proxies.md).
- One mirror per proxy from the command line; in Java, chain several `RequestMirror`s to copy to
  more than one server.
