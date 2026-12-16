# External authorization

Ask an HTTP authorization service whether each request may proceed, as Envoy's `ext_authz`
filter does with an HTTP service: a `200` lets the request through and can add headers to it, and
any other answer is what the client gets. Use this page to keep access decisions in one service
for several proxies, with a timeout, fail open or fail closed, and a cache of answers.

`org.microproxy.extras.ExternalAuthorization` is a filters source. It calls the service with the
request's head (no body) and acts on the answer:

```java
ExternalAuthorization authz = ExternalAuthorization.builder()
        .service(URI.create("http://authz.internal:9000/check"))
        .allowedRequestHeaders("authorization", "cookie")   // sent to the service; default none
        .allowedUpstreamHeaders("x-user", "x-tenant")       // copied from a 200 onto the request
        .timeout(Duration.ofMillis(200))                    // Envoy's default
        .failureModeAllow(false)                            // Envoy's default: fail closed
        .cacheKeyHeaders("authorization")                   // answers depend on this header only
        .cacheTtl(Duration.ofSeconds(30))
        .when((request, flow) -> !request.uri().startsWith("/public/"))   // default: every request
        .build();
MicroProxy.bootstrap().plusFiltersSource(authz).start();
```

## What the service is sent

- **Method:** the client's. A `CONNECT` is sent as `GET`, because the JDK's HTTP client cannot
  send `CONNECT`; `X-Forwarded-Method` has the real one.
- **Path:** the service URI's path followed by the client's path and query: with
  `http://authz:9000/check`, a request for `/orders?id=1` is checked at `/check/orders?id=1`. A
  `CONNECT` (or `OPTIONS *`) is checked at the service path alone. The client's path has its dot
  segments removed first (also `%2e` and `..;params`), so `/../admin` is checked at
  `/check/admin`, never outside the service path; `X-Forwarded-Uri` keeps the target as the client
  sent it. The origin still gets the path as the client sent it.
- **Headers:** `X-Forwarded-Method`, `X-Forwarded-Host` (the client's `Host`, which the JDK's
  client cannot set), `X-Forwarded-Uri` (the client's request target) and `X-Forwarded-For` (the
  client's address), as Traefik's `forwardAuth` and nginx's `auth_request` send them. Then the
  client's headers named in `allowedRequestHeaders`, and no others. Envoy sends `Authorization`
  by default; here, as with every header, the service gets it only when you name it.
- **No body.** The service URI is `http` or `https`, with no query. Redirects are not followed,
  and no proxy is used. To trust a private CA, pass your own `HttpClient` with `httpClient(...)`.

## The answer

| the service answers | the request | response flag | details | stat |
|---|---|---|---|---|
| `200` | proceeds, with the `allowedUpstreamHeaders` of the answer set on it (the client's copies removed, whether or not the answer has them) | none | as the exchange ends | `ext_authz.ok` |
| any other status below `500` (`401`, `403`, a `302` to a login page, ...) | the client gets that status, its headers and body; the request goes no further | `UAEX` | `ext_authz_denied` | `ext_authz.denied` |
| no answer within the timeout, a connection failure, an answer body over 1 MiB, or a `5xx` | the client gets `403 Forbidden` | `UAEX` | `ext_authz_error` | `ext_authz.error` |
| the same, with `failureModeAllow(true)` | proceeds, without the client's `allowedUpstreamHeaders` | none | as the exchange ends | `ext_authz.error` and `ext_authz.failure_mode_allowed` |
| nothing: the check cannot carry the client's request (a control character in a header sent to the service or in `Host`) | the client gets `400 Bad Request`, with or without `failureModeAllow` | `DPE` | `ext_authz_invalid_request` | none |

A `5xx` from the service counts as an error, not a denial, as in Envoy: a failing service does
not show its error pages to clients, and `failureModeAllow` covers it. Envoy's default answer to
an error, `403`, is kept.

A client can send the headers in `allowedUpstreamHeaders` itself, so the filter removes the
client's copies from every request it lets through: after a `200` (whether or not the answer has
the header), with failure mode allow, and for requests `when` skips. Only the service's values
reach the origin. Envoy keeps the client's value when the answer lacks the header; here it never
passes. Do not list these headers in `--strip-request-headers`: that runs after every filter and
would remove the service's values too.

A request with a header value the check cannot carry is bad input, not a failure of the service:
it never reaches the service, gets `400`, and does not count in `ext_authz.error`, so failure
mode allow does not let it through.

## Where the service may be

The service is the operator's own configuration, so it needs no `--allow-internal`: a service on
loopback or a private network is called as it is (a name, at any address it resolves to). The one
exception is instance metadata: a service, named or written as an IP literal, at a link-local
address, `fd00:ec2::/32`, `168.63.129.16` or another provider's metadata address is not called unless the proxy's
[destination policy](../security.md#which-servers-clients-can-reach-ssrf) allows that block by
CIDR. Pass the proxy's policy with `ExternalAuthorization.builder().destinationPolicy(policy)` (the
command line and the properties file use the proxy's own). The JDK's HTTP client connects by
itself, so this is checked from a lookup just before each call; the client never follows a
redirect, so no other destination is connected to.

## Timeout and failure mode

The timeout (200 ms by default, Envoy's) runs from sending the check to the end of the answer,
and is also the connect timeout of the HTTP client the filter makes. The exchange's virtual
thread waits for the answer, so a slow service delays only the requests it is checking.
`failureModeAllow(true)` fails open: requests proceed when the service cannot answer.

## Cache

With `cacheKeyHeaders` and a `cacheTtl`, answers are kept for the TTL, keyed by the values of those
headers alone (an absent header is a value of its own). Requests with the same values are then
answered without calling the service, whatever their path or other headers, so cache only when
the service's answer depends on nothing else, as with a bearer token. Denials are cached; errors
are not. `cacheMaxEntries` (10000 by default) bounds the cache, and the least recently used answer
goes first. Cache hits count as `ok` or `denied`, and in `ext_authz.cache_hits`.

## Which requests are checked

Every request is checked in `clientToProxyRequest`, after proxy authentication, unless `when`
says otherwise. Requests refused with `407` are never sent to the service. A `CONNECT` is checked
like any request, and so are the requests inside an intercepted session. The filter reads request
heads only, so bodies keep the proxy's fast path. Put it first among your filters, or after a
[concurrency limiter](concurrency-limiting.md), so that the others do no work for refused
requests; `authz.placeIn(filters)` does that for you. The command line and properties file place
it so, in any mix of the two: after the limiter of `max_concurrent_per_client`, before the
[fault injection](fault-injection.md) filter of `--fault-*`.

## Command line and properties

| flag | property | meaning |
|---|---|---|
| `--ext-authz <url>` | `ext_authz` | the service; turns the filter on |
| `--ext-authz-timeout <millis>` | `ext_authz_timeout` | default `200` |
| `--ext-authz-failure-mode-allow` | `ext_authz_failure_mode_allow` | let requests through when the service fails (default `false`) |
| `--ext-authz-allowed-headers <names>` | `ext_authz_allowed_headers` | client headers sent to the service, comma-separated |
| `--ext-authz-allowed-upstream-headers <names>` | `ext_authz_allowed_upstream_headers` | headers of a `200` set on the request, comma-separated |
| `--ext-authz-cache-key-headers <names>` | `ext_authz_cache_key_headers` | cache answers keyed by these headers |
| `--ext-authz-cache-ttl <millis>` | `ext_authz_cache_ttl` | how long a cached answer is used (default `0`: no cache) |
| `--ext-authz-cache-max-entries <n>` | `ext_authz_cache_max_entries` | default `10000` |

```sh
microproxy --ext-authz http://127.0.0.1:9000/check \
    --ext-authz-allowed-headers authorization --ext-authz-allowed-upstream-headers x-user
```

Flags change a filter from the `--config` file, keeping the rest of its settings.

## Stats and access logs

A proxy with metrics registers `ext_authz.ok`, `ext_authz.denied`, `ext_authz.error`,
`ext_authz.failure_mode_allowed` (Envoy's names) and `ext_authz.cache_hits`; a second filter's go
under `ext_authz_2`. `authz.stats()` returns the same counts. Refused requests carry the `UAEX`
[response flag](../reference/response-flags.md) and the details `ext_authz_denied` or
`ext_authz_error` (`DPE` and `ext_authz_invalid_request` for a request the check cannot carry),
so `%RESPONSE_FLAGS%` and `%RESPONSE_CODE_DETAILS%` in access logs show them.

Not done yet: Envoy's gRPC `Authorization` service, and changing the check per request from a
Starlark script.
