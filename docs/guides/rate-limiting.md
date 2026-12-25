# Rate limiting

Limit how many requests each client, user, host or other key may send over time. Requests over the limit get a `429`.

```sh
java -jar microproxy.jar --port 8080 --local-rate-limit 100/1m,headers
```

Each client IP address may now send 100 requests a minute. The next one is refused:

```text
HTTP/1.1 429 Too Many Requests
x-ratelimit-limit: 100
x-ratelimit-remaining: 0
x-ratelimit-reset: 60

local_rate_limited
```

The [access log](../observability/access-logs.md) shows it with the flag `RL`. To cap what runs at once instead, see
[Concurrency limiting](concurrency-limiting.md). To cap bandwidth, see [Throttling](forward-proxy.md#throttling).

## Try a limit first

Shadow mode counts the requests a limit would refuse, and lets them through. Watch `http_local_rate_limit.rate_limited`
in the [stats](#stats) before you enforce it:

```sh
java -jar microproxy.jar --local-rate-limit 100/1m --local-rate-limit-shadow \
    --admin-port 9901
```

## Set the limit

Give `--local-rate-limit`, or the property `local_rate_limit`, a rate and then options, separated by commas:

| Part | Meaning |
|---|---|
| `100/1s`, `5/500ms`, `6000/m`, `1000/1h` | requests per interval, which is also the burst. No unit means seconds |
| `burst=<n>` | allow a burst of `n`, at least the rate |
| `key=client` | per client IP address, the default |
| `key=user` | per authenticated user, or per IP address without one |
| `key=jwt:<provider>.<claim>` | per value of a claim of a [verified token](jwt.md), such as `jwt:corp.sub`, or per IP address without one |
| `key=host` | per target host; in a session, the one it was opened to. Another name for the same address is another host |
| `key=header:<name>` | per value of a request header. Requests without it are not limited |
| `headers` | add the `x-ratelimit-*` headers to every counted response |

The property for shadow mode is `local_rate_limit_shadow=true`. A flag replaces the limit of a `--config` file.

## From Java

`LocalRateLimiter` is a [filter source](filters.md), with the rate split in three and more to choose:

```java
LocalRateLimiter limiter = LocalRateLimiter.builder()
        .maxTokens(100)                          // the burst
        .tokensPerFill(10)                       // default: maxTokens
        .fillInterval(Duration.ofSeconds(1))
        .key(LocalRateLimiter.byUser())          // default: byClientIp()
        .when((request, flow) -> HttpUtil.normalizedPath(request).map(p -> p.startsWith("/api/")).orElse(true))
        .responseHeaders(true)
        .build();
MicroProxy.bootstrap().plusFiltersSource(limiter).start();
```

| Method | Sets |
|---|---|
| `key(...)` | `byClientIp()`, `byUser()`, `byHost()`, `byHeader(name)`, `byVerifiedClaim("corp.sub")`, or your own `(request, flow) -> String`. A `null` key is not limited |
| `when(...)` | which requests are counted at all |
| `status(int)` | another answer than `429`, from 400 to 599 |
| `shadow(true)` | [shadow mode](#try-a-limit-first) |
| `maxKeys(n)` | keys remembered at once, 100000 by default |

For different limits on different routes, use a limiter for each, or a
[per-route config](scripting.md#per-route-filter-config): `filter_config` in a script, `LocalRateLimiter.PerRoute` in Java.

## Limit by something you compute

Set a header in a script, and key on it:

```python
# key.star: one bucket per tenant, named by the first path segment
def on_request(req, ctx):
    req.headers["x-rl-key"] = (req.normalized_path or "/ambiguous").split("/")[1]
```

```sh
java -jar microproxy.jar --script key.star \
    --local-rate-limit 100/1m,key=header:x-rl-key,headers
```

Scripts need the [all jar](../getting-started/install.md#the-self-contained-all-jar). In Java, put the filter that sets the
header before the limiter: `HttpFiltersChain.of(keyFilter, limiter)`.

<details markdown>
<summary>How the bucket works, order among filters, and memory</summary>

- **Bucket:** it starts full with `maxTokens` tokens and gains `tokensPerFill` every `fillInterval`. A request takes one,
  and one that finds none is over the limit.
- **Headers:** `x-ratelimit-limit` is the bucket's size, `x-ratelimit-remaining` the tokens left, `x-ratelimit-reset` the
  seconds to the next fill.
- **What counts:** a `CONNECT` is one request, and each request inside opened HTTPS is one. Requests refused with `407`, or
  answered by an earlier filter, are not counted.
- **Order:** the command line puts the limiter after scripts and before what answers requests, such as `--map-local` and
  `--server-replay`.
- **Hosts:** `byHost()` takes the `CONNECT` target, the URL's host or the `Host` header, without the
  port. `X.example.` is the same host as `x.example`.
- **Memory:** past `maxKeys`, full buckets are dropped first, then the least recently used. A key dropped before its
  bucket was full starts again with a full one.
- A key longer than 64 characters is kept as its SHA-256 digest.
- The response code details are `local_rate_limited`. Bodies are not read, so they stay fast.
- It works like Envoy's [local rate limit
  filter](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/local_rate_limit_filter).

</details>

## Stats

With [metrics](../observability/metrics.md) on:

| Stat | In Java | Requests |
|---|---|---|
| `http_local_rate_limit.enabled` | `enabledCount()` | the limiter decided on |
| `http_local_rate_limit.ok` | `okCount()` | within the limit |
| `http_local_rate_limit.rate_limited` | `rateLimitedCount()` | over it, refused or let through in shadow mode |
| `http_local_rate_limit.enforced` | `enforcedCount()` | refused |

A second limiter counts under `http_local_rate_limit_2`, and so on.
