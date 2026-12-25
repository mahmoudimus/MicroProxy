# Concurrency limiting

Cap how many requests one client, user or host may have in progress at once, so that no one can take over the proxy.
Requests over the cap get a `429`, or wait their turn first.

```sh
java -jar microproxy.jar --port 8080 --max-concurrent-per-client 20
```

Each client IP address may now have 20 requests in progress. The next one gets `429 Too Many Requests` with
`Retry-After: 1`, and the [access log](../observability/access-logs.md) shows the flag `RL`. An open tunnel counts for as
long as it is open. The property is `max_concurrent_per_client`.

To limit requests over time instead, see [Rate limiting](rate-limiting.md).

## Queue, and other keys

For anything more, use `ConcurrencyLimiter` from Java:

```java
ConcurrencyLimiter limiter = ConcurrencyLimiter.builder()
        .key(ConcurrencyLimiter.byUser())       // or byClientIp(), byTargetHost(), byVerifiedClaim("corp.sub")
        .permits(8)                             // for each key
        .permits(user -> user.equals("batch") ? 32 : null)   // null: the 8 above
        .queue(16, Duration.ofSeconds(2))       // up to 16 wait up to 2 seconds
        .build();
MicroProxy.bootstrap()
        .withFiltersSource(HttpFiltersChain.of(limiter, myFilters))
        .start();
```

Put it first among the filters, so that the others do no work for refused requests.

| Method | Sets | Default |
|---|---|---|
| `key(...)` | what to count by, or your own `(request, flow) -> String`. A `null` key is not limited | `byClientIp()` |
| `permits(...)` | how many at once, for all keys or by key | `16` |
| `queue(n, wait)` | how many may wait, and how long | refuse at once |
| `shadow(true)` | only count what is over the limit, to try it out | off |
| `countTunnels(false)` | do not count `CONNECT` tunnels, nor a WebSocket once it is open | counted |

<details markdown>
<summary>Your own answer, a callback, and the safety timeout</summary>

| Method | Sets | Default |
|---|---|---|
| `retryAfter(...)` | the `Retry-After` of the `429`, or `null` for none | 1 second |
| `response(...)` | a whole answer of your own | a plain-text `429` |
| `onReject(...)` | code to run for each request over the limit | none |
| `permitTimeout(...)` | when a permit that was never given back is taken back. Keep it above your slowest request | 10 minutes |

</details>

## Stats

With [metrics](../observability/metrics.md) on, watch `concurrency_limit.in_use` and `concurrency_limit.rq_blocked`.

<details markdown>
<summary>All its stats, and the same from Java</summary>

| Stat | Meaning |
|---|---|
| `concurrency_limit.in_use`, `waiting` | requests in progress and waiting now |
| `acquired` | requests let in |
| `rq_blocked` | requests over the limit, refused or let through in shadow mode |
| `reclaimed` | permits taken back after `permitTimeout` |

In Java, `snapshot()` returns the same, for each busy key too.

</details>

<details markdown>
<summary>When a request counts, and what waiting costs</summary>

- A request counts from `clientToProxyRequest`, after authentication, so a `407` is never counted.
- It stops counting once, in `HttpFilters.exchangeEnded`: when the response is written or the request was given up.
- The `CONNECT` of opened HTTPS counts only until interception starts. The requests inside count one by one.
- A permit taken back after `permitTimeout` is logged at `WARNING`. Open tunnels are exempt.
- Waiting holds only the client connection's virtual thread. Bodies are not read, so they stay fast.
- A key is forgotten once nothing of it is in progress.
- Combine the limiter with lambda-built filters in a chain, not inside their builder.

</details>
