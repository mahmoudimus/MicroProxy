# Rate limiting

Limit how many requests each client, user, host or any key may send over time, with a token
bucket per key, `429` answers, optional `x-ratelimit-*` headers, a shadow mode and Envoy's stats.
Use this page to cap request rates; `--local-rate-limit` turns it on from the command line. To cap
the requests in progress at once instead, see [Concurrency limiting](concurrency-limiting.md); to
cap bandwidth, see [Throttling](forward-proxy.md#throttling).

`org.microproxy.extras.LocalRateLimiter` is a filters source that works like Envoy's
[local rate limit filter](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/local_rate_limit_filter):

```java
LocalRateLimiter limiter = LocalRateLimiter.builder()
        .maxTokens(100)                         // the burst: each key's bucket starts full
        .tokensPerFill(10)                      // default: maxTokens
        .fillInterval(Duration.ofSeconds(1))
        .key(LocalRateLimiter.byUser())          // default: byClientIp()
        .when((request, flow) -> request.uri().contains("/api/"))   // default: every request
        .responseHeaders(true)                  // default: false, as in Envoy
        .build();
MicroProxy.bootstrap().plusFiltersSource(limiter).start();
```

- **Bucket:** each key has a bucket of `maxTokens` tokens, full when the key is first seen. Every
  `fillInterval` it gains `tokensPerFill` tokens, up to `maxTokens`. A request takes one token; a
  request that finds none is over the limit.
- **Key:** `byClientIp()` (the default), `byHost()` (the `CONNECT` target, absolute URI host or
  `Host` header, lower-cased and without the port), `byUser()` (the authenticated user, or the
  client's IP address without one), `byHeader(name)` (the header's value; requests without it are
  not limited), or any `(request, flow) -> String`. A `null` key leaves the request unlimited.
- **Scope:** `when((request, flow) -> ...)` limits only the requests it accepts, as a per-route
  limit does in Envoy; the others are not counted. For different limits on different routes, give
  each route a [per-route config](scripting.md#per-route-filter-config) from a script's
  `filter_config` (or `LocalRateLimiter.PerRoute` from Java), with buckets of its own, or use one
  limiter per route.
- **Over the limit:** the answer is `429 Too Many Requests` (`status(int)` changes it, 4xx or 5xx)
  with the body `local_rate_limited`, the `RL` [response flag](../reference/response-flags.md)
  and `local_rate_limited` in the response code details.
- **Headers:** with `responseHeaders(true)`, every response to a counted request, refused or not,
  carries `x-ratelimit-limit` (the bucket size), `x-ratelimit-remaining` (tokens left) and
  `x-ratelimit-reset` (seconds until the next fill).
- **Shadow mode:** `shadow(true)` counts requests over the limit (`rate_limited`) but lets them
  through, without the `RL` flag, to try a limit out before enforcing it.
- **Memory:** at most `maxKeys` keys are tracked (default 100000). When a new key would pass that,
  the buckets that are full again are dropped first (a key that comes back gets the full bucket it
  would have had), then the least recently used. A key dropped while its bucket was not full
  starts again with a full one. A key longer than 64 characters (a long header value or host) is
  kept as its SHA-256 digest, so the tracked keys take at most about `maxKeys` x 64 characters
  however long the keys clients send.

The limiter reads request heads only, so bodies keep the fast path. A `CONNECT` is one request,
and the requests inside an intercepted session are counted one by one.

## Where it goes among the filters

The limiter decides in `clientToProxyRequest`, after proxy authentication (requests refused with
`407` are never counted) and after the filters before it in the chain. That order matters for a
key a filter computes:

- **A computed key:** a filter or script that sets a header for `byHeader` to read must come
  **before** the limiter: `HttpFiltersChain.of(keyFilter, limiter)`. `FlowContext` has no
  attribute map, so a header is how a filter hands the limiter a key.
- **Cheap refusals:** a filter that answers a request itself before the limiter means the limiter
  never sees that request.

This differs from the `ConcurrencyLimiter`, which goes first so that other filters do no work for
refused requests. The launcher places the limiter of `--local-rate-limit` (or `local_rate_limit`
from `--config`) after its scripts and before the addons that answer requests (`--map-local`,
`--server-replay`, ...), so a script can compute the key:

```python
# key.star: one bucket per tenant, named by the first path segment
def on_request(req, ctx):
    req.headers["x-rl-key"] = req.path.split("/")[1]
```

```sh
java -jar microproxy-starlark/target/microproxy-starlark-${MICROPROXY_VERSION}-all.jar \
    --script key.star --local-rate-limit 100/1m,key=header:x-rl-key,headers
```

## Command line and properties

`--local-rate-limit <spec>` (or the `local_rate_limit` property) takes `<tokens>/<interval>`
followed by optional comma-separated options:

| Part | Meaning |
|---|---|
| `<tokens>/<interval>` | `tokens` tokens every `interval`, which is also the bucket size: `100/1s`, `100/s`, `5/500ms`, `6000/m`, `1000/1h`; a number without a unit is seconds |
| `key=client` | per client IP address (the default) |
| `key=host` | per target host |
| `key=user` | per authenticated user, or client IP address |
| `key=header:<name>` | per value of the request header `<name>`; requests without it are not limited |
| `burst=<n>` | a bucket of `n` tokens (at least `tokens`) |
| `headers` | add the `x-ratelimit-*` headers |

`--local-rate-limit-shadow` (or `local_rate_limit_shadow=true`) turns on shadow mode, for the
limiter of `--local-rate-limit` or of `local_rate_limit` from `--config`. A `--local-rate-limit`
replaces a `local_rate_limit` from `--config`.

## Stats

A proxy with metrics registers each limiter among its filters under `http_local_rate_limit` (a
second one under `http_local_rate_limit_2`, and so on), with Envoy's names:

| Stat | Meaning |
|---|---|
| `http_local_rate_limit.enabled` | requests the limiter decided on |
| `http_local_rate_limit.ok` | requests that had a token |
| `http_local_rate_limit.rate_limited` | requests that had none, refused or let through in shadow mode |
| `http_local_rate_limit.enforced` | requests refused |

`enabledCount()`, `okCount()`, `rateLimitedCount()` and `enforcedCount()` return the same counts
without metrics.
