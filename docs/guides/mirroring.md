# Request mirroring

Copy a share of requests to a second server and throw its answers away. Use it to try a new version of a service on real
traffic: clients only see the real server's answers, even when the mirror is slow or down.

## Turn it on

**Copies travel over plain HTTP**, also those of requests inside opened HTTPS. They carry the client's `Cookie` and
`Authorization` headers, and on a [relay](reverse-tunnels.md#user-identity) `MicroProxy-User`. Keep the mirror on a trusted
network, such as the same host, or [leave sensitive requests out](#per-request-from-filters-and-scripts).

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --mirror http://staging.internal:8080,10   # 10% of requests
```

**Properties file**

```properties
mirror=http://staging.internal:8080,10
```

**Java**

```java
RequestMirror mirror = RequestMirror.builder()
        .target("staging.internal:8080")
        .percent(10)                       // default 100
        .when((request, flow) -> !request.method().equals(HttpMethod.DELETE))
        .build();
MicroProxy.bootstrap().withRequestMirror(mirror).start();
```

</div>

A copy is sent when the proxy is about to contact the server. So requests answered by a filter or the [cache](caching.md) are not
copied. `CONNECT` and WebSocket upgrades never are.

## What the mirror gets

- The request as the filters left it, with its body.
- `Host` with `-shadow` added, as Envoy does: `api.example.com-shadow`. `hostSuffix(false)` leaves it as it is.

<details markdown>
<summary>Protocol, headers, and how the body is copied</summary>

- Copies use HTTP/1.1 with a connection each (`Connection: close`) and a path as the target. TLS or HTTP/2 to the mirror is not
  supported.
- `-shadow` goes before a port: `api.example.com-shadow:8443`.
- Left out: `Connection` and what it names, `Keep-Alive`, `Proxy-Connection`, `Proxy-Authorization`, `TE`, `Trailer`, `Upgrade`,
  `Expect` and `HTTP2-Settings`, and what `--strip-request-headers` and `--strip-tracing-headers` keep from servers.
- The body is copied while the client sends it. A known `Content-Length` is kept, otherwise the copy is chunked, with the
  trailers that the server gets. A body that a filter had read whole goes with its length, without trailers.
- The proxy reads a body only while it sends it to the server. If the server is down or answers early, the copy lacks its end and is
  dropped. A request without a body is copied in any case.
- Copies go straight to the mirror, not through [chained proxies](chained-proxies.md).

</details>

## Per request, from filters and scripts

A script or filter can decide about one request. That comes before the share and `when`:

<div class="mp-tabs" markdown>

**Script**

```python
def on_request(req, ctx):
    if (req.normalized_path or "").startswith("/checkout"):
        req.mirror = False                    # never copy payments
    elif req.headers.get("X-Canary") == "1":
        req.mirror = "http://canary.example.com:8080"   # copy it there
```

**Java**

```java
// in clientToProxyRequest, with the flow that filterRequest was given
RequestMirror.choose(flow, RequestMirror.Choice.COPY);
RequestMirror.choose(flow, RequestMirror.Choice.SKIP);
RequestMirror.choose(flow, RequestMirror.Choice.copyTo("http://canary.example.com:8080"));
```

</div>

With a share of `0`, only requests chosen this way are copied. A target chosen here needs
[`--allow-internal`](../security.md#which-servers-clients-can-reach-ssrf) when it is on an internal network; otherwise no copy is
made. The target of `--mirror` does not.

<details markdown>
<summary>A share for one route, taking a choice back, several mirrors</summary>

- A script's [`filter_config`](scripting.md#per-route-filter-config) takes `"mirror": True`, `False`, a target, or
  `{"target": "canary:8080", "percent": 10}`.
- In Java that is `flow.setFilterConfig(RequestMirror.Choice.class, choice)`, with `RequestMirror.Choice.share(10)` or
  `copyTo(target, 10)`.
- `req.mirror` and `choose` win over it. `req.mirror = None` or `choose(flow, null)` goes back to it, or else to the share and
  `when`.
- `req.mirror` reads back as set, a target as `"http://canary:8080"`.
- `when` sees the request as the client sent it. If it throws, that is logged and nothing is copied.
- `--mirror` and `withRequestMirror` set one mirror, and the flag replaces the property. In Java, add more with
  `plusFiltersSource`. A choice applies to all of them.
- `random(generator)` makes the share repeatable in tests.

</details>

## A mirror never slows the real exchange

The proxy never waits for the mirror. Each copy has limits, and one that goes over is given up:

| Setting | Default | Limits |
|---|---|---|
| `bufferBytes(n)` | 1 MiB | body bytes the mirror has not taken yet |
| `maxInFlight(n)` | 1024 | copies at once; further requests are not copied |
| `timeout(d)` | 15 seconds | connecting, each read, and the wait for the answer |

These defaults are Envoy's. A copied request with a body leaves the fastest path for bodies; its response does not.

## Stats

| Stat | Counts |
|---|---|
| `mirror.sent` | copies that the mirror answered |
| `mirror.dropped` | copies given up: a limit was reached, the client left, or the server answered early |
| `mirror.failed` | copies the mirror refused, broke off or did not answer in time |
| `mirror.active` | copies in progress (a gauge) |

A second mirror's are under `mirror_2` ([all stats](../reference/stats.md)). In Java: `sent()`, `dropped()`, `failed()`,
`active()`.
