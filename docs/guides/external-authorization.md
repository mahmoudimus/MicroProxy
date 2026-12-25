# External authorization

Ask a service of yours, over HTTP or Envoy's gRPC protocol, whether each request may go on. Use it to keep access decisions
in one place for several proxies.

## Ask a service

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --ext-authz http://127.0.0.1:9000/check \
    --ext-authz-allowed-headers authorization \
    --ext-authz-allowed-upstream-headers x-user
```

**Java**

```java
ExternalAuthorization authz = ExternalAuthorization.builder()
        .service(URI.create("http://authz.internal:9000/check"))
        .allowedRequestHeaders("authorization", "cookie")   // sent to the service
        .allowedUpstreamHeaders("x-user", "x-tenant")       // copied from its 200
        .when((request, flow) -> !HttpUtil.normalizedPath(request).map(p -> p.startsWith("/public/")).orElse(false))
        .build();
MicroProxy.bootstrap().plusFiltersSource(authz).start();
```

</div>

| The service answers | The request |
|---|---|
| `200` | goes on, with the headers you allowed |
| any other status below `500`, such as `401` or a `302` to a login page | is answered with that status, headers and body |
| a `5xx`, nothing within 200 ms, more than 1 MiB, or cannot be reached | gets `403`, or goes on if you [fail open](#timeout-and-failure-mode) |

- **The service gets only the headers you name**, `Authorization` included. None are sent by default.
- **Clients cannot fake the headers the service sets.** Their own copies of `allowedUpstreamHeaders` are removed from every
  request, even when the service sends none, and from its trailers.
- Do not list those headers in `--strip-request-headers`. That runs last, and would remove the service's values.

> **Turn on [path normalization](../security.md#paths-that-hide-from-your-rules) if the service decides by path.** The
> server gets the path as the client wrote it. A service that reads it another way approves something else.

## Settings

The property is the flag's name with underscores: `ext_authz_timeout`. Flags change what `--config` sets.

| Flag | Builder | Meaning |
|---|---|---|
| `--ext-authz <url>` | `service` | the service: `http`, `https`, `grpc` or `grpcs`. This turns the check on. |
| `--ext-authz-allowed-headers <names>` | `allowedRequestHeaders` | client headers the service gets |
| `--ext-authz-allowed-upstream-headers <names>` | `allowedUpstreamHeaders` | headers of its answer that the server gets |
| `--ext-authz-timeout <millis>` | `timeout` | wait at most this long, 200 by default |
| `--ext-authz-failure-mode-allow` | `failureModeAllow` | let requests through when the service fails. Off by default. |
| `--ext-authz-cache-key-headers <names>` | `cacheKeyHeaders` | [keep answers](#cache), by these headers |
| `--ext-authz-cache-ttl <millis>` | `cacheTtl` | keep them this long. 0 by default: nothing is kept |
| `--ext-authz-cache-max-entries <n>` | `cacheMaxEntries` | keep this many, 10000 by default |

<details markdown>
<summary>All the properties</summary>

`ext_authz`, `ext_authz_timeout`, `ext_authz_failure_mode_allow`, `ext_authz_allowed_headers`,
`ext_authz_allowed_upstream_headers`, `ext_authz_cache_key_headers`, `ext_authz_cache_ttl`, `ext_authz_cache_max_entries`.

</details>

## What the service is sent

For a client's `GET /orders?id=1` and a service at `http://authz:9000/check`:

```http
GET /check/orders?id=1 HTTP/1.1
X-Forwarded-Method: GET
X-Forwarded-Host: shop.example.com
X-Forwarded-Uri: /orders?id=1
X-Forwarded-For: 203.0.113.9
Authorization: Bearer ...
```

The last line is there because it is in `allowedRequestHeaders`. The body is never sent.

**`X-Forwarded-Host` is the server that the request goes to.** A client can open a session with a server of its own by its address, and
name another in the `Host` of the requests inside it. The service then gets:

```http
X-Forwarded-Host: 192.0.2.7:80
MicroProxy-Requested-Host: shop.example.com
```

- `MicroProxy-Requested-Host` is what the client wrote in `Host`, and the name in its request target if that is another. It is there only if the client did not
  name the server that it reaches. Do not decide by it.
- `X-Forwarded-Host` is `unknown.invalid` if the proxy cannot tell the server: in a tunnel that a session's server opened, and in QUIC inside
  a CONNECT-UDP flow. Refuse it.
- A gRPC service gets them as `attributes.request.http.host` and as `requested_host` in `attributes.context_extensions`.
- `X-Forwarded-Uri` has only the path and the query then, also if the client sent a whole URL.

<details markdown>
<summary>CONNECT, dot segments and the connection</summary>

- A `CONNECT` is sent as a `GET` to the service's own path. `X-Forwarded-Method` has the real method. `OPTIONS *` also goes
  to that path.
- Dot segments are removed first, `%2e` and `..;params` too, so `/../admin` is checked at `/check/admin`.
  `X-Forwarded-Uri` has the target as the client sent it.
- The service's URI has no query. No redirect is followed and no proxy is used.
- To trust a private CA, pass your own `HttpClient` with `httpClient(...)`. It must not follow redirects.
- The three `X-Forwarded-*` names and `X-Forwarded-For` are those of Traefik's `forwardAuth` and nginx's `auth_request`.

</details>

## Timeout and failure mode

The timeout covers the whole check, up to the end of the answer. A slow service delays only the requests it checks.

> **`failureModeAllow(true)` lets every request through while the service is down or slow.** The default refuses them with
> `403`. Watch `ext_authz.failure_mode_allowed` if you turn it on.

An HTTP service cannot be asked about a request with a control character in its `Host` or in a header to be sent. Such a
request gets `400` in either mode.

## Which requests are checked

Every request is, after [proxy authentication](authentication.md): `CONNECT`s, and the requests inside opened HTTPS
sessions too. `when` leaves some out, and those reach the server unchecked.

Put the check first among your filters, so that the others do no work for refused requests. `authz.placeIn(filters)` does
it, after a [concurrency limiter](concurrency-limiting.md).

> **A script can turn the check off for a request**, with `"ext_authz": False` in its
> [`filter_config`](scripting.md#per-route-filter-config). That is a hole as wide as the condition that opens it. Each such
> request counts in `ext_authz.disabled_by_route`.

<details markdown>
<summary>Order on the command line, and turning it off from Java</summary>

- The command line and the properties file put the check after `max_concurrent_per_client` and before
  [fault injection](fault-injection.md) (`--fault-*`).
- From Java, the per-request switch is `ExternalAuthorization.PerRoute.DISABLED`. Nothing else can change per request. Each
  is logged at `DEBUG`.
- Only heads are read, so bodies keep the fast path.

</details>

## Cache

```java
.cacheKeyHeaders("authorization")
.cacheTtl(Duration.ofSeconds(30))
```

> **An answer is kept for the server and these headers, not for the method or the path.** `GET /mine` and `DELETE /admin` at the same server get the
> same answer. Cache only if the service does not look at them.

The server is the one that the request goes to, with its scheme and port.

Set both, or neither. Refusals are kept too, and failures are not. Access that you revoke lasts until the time is up.

<details markdown>
<summary>Keys, eviction and stats</summary>

An absent header is a value of its own. When the cache is full, the answer used least recently goes. A hit counts as `ok` or
`denied`, and in `ext_authz.cache_hits`.

</details>

## A gRPC service

Give a `grpc` or `grpcs` URI for a service that implements `envoy.service.auth.v3.Authorization`. The settings mean the
same.

```bash
java -jar microproxy.jar --ext-authz grpc://127.0.0.1:9191 \
    --ext-authz-allowed-headers authorization
```

It needs the `http2-codec` module. `grpc` is clear text on port 80 unless you name one, `grpcs` is TLS on port 443. The URI
has a host and a port only.

| The service answers | The request |
|---|---|
| `status` `OK` | goes on, with the headers you allowed |
| another `status`, or a `denied_response` | gets its status (`403` by default), headers and body |
| an error, a broken answer, or nothing in time | fails as [above](#timeout-and-failure-mode) |

> **Decide by the header `X-MicroProxy-Normalized-Path`, not by the path.** The path is what the server will get, `..`
> included. The header has the one path that every server reads in it. It is not there if servers may read the path in
> different ways: refuse such a request. HTTP and gRPC services get it, and a client's own is never passed on.

> **`headers_to_remove` is applied without a list of yours.** The service can remove any header from the request but `Host`
> and those of the connection and the body's length.

<details markdown>
<summary>The CheckRequest</summary>

Under `attributes`:

- `source` and `destination`: the client's address, and the proxy's that it connected to
- `request.time`, and in `request.http`: `id`, `method`, `path`, `host`, `scheme`, `protocol`, `size` and `headers`

Then:

- `id` is the tracer's request id, else a random UUID. `size` is the `Content-Length`, or `-1`.
- A `CONNECT` has no `path` or `scheme`, and its `host` is the target.
- Header names are in lower case. Several values are joined with `,`, those of `cookie` with `; `.
- Bytes that are not UTF-8 become `!`, so no request gets `400` here.
- The body, the TLS session, the certificate's principal and context extensions are not sent.

</details>

<details markdown>
<summary>The CheckResponse</summary>

An answer without `status` but with an `ok_response` counts as `OK`. A failure is any of:

- a `grpc-status` other than 0, or none, or an `error_response`
- a message that is malformed, compressed, over 1 MiB, or has neither `status` nor `ok_response`
- a stream or connection that is reset or closed

Of an `ok_response`:

- `headers` that you allowed are set, and the client's copies removed. One with `append` is added to those of this answer,
  never to the client's. `append_action` is ignored. A value with a line break is a failure.
- `headers_to_remove` are removed after that, but for `Host`, `Content-Length`, `Transfer-Encoding`, `Connection` and the
  like.
- Other `headers`, `response_headers_to_add` and query parameters are not applied, with a warning the first time.
  `dynamic_metadata` is ignored.

Of a `denied_response`, a status that is not from 200 to 599 becomes `403`. Headers that are invalid, or of the connection
or the body's length, are left out.

Envoy applies every header, appends to the client's values, and accepts an answer without any status. MicroProxy does not.

</details>

<details markdown>
<summary>Connections</summary>

- A connection is kept for a minute, with one check at a time on each.
- A check that fails on a kept connection before any answer is made once more on a new one, within the same timeout.
- The certificate of a `grpcs` service must be valid for the URI's host. For a private CA, pass an `HttpClient` with its
  `sslContext`. Only its TLS context, protocols and cipher suites are used.

</details>

## Where the service may be

Anywhere, internal addresses included: you configured it, so it needs no `--allow-internal`.

The exception is [instance metadata](../security.md#which-servers-clients-can-reach-ssrf). The check fails if the service is
at such an address, unless the destination policy allows the block. In Java, pass the proxy's policy with
`destinationPolicy(policy)`.

For an HTTP service, the address is looked up just before each call. A name that changes its answer in that moment is not
caught.

<details markdown>
<summary>How the address is checked</summary>

The metadata addresses are link-local ones, `fd00:ec2::/32`, `168.63.129.16` and those of other providers. For an HTTP
service, the address comes from a lookup just before each call, as Java's client connects by itself. A gRPC service is connected to at the very addresses that were checked.

</details>

## Stats and access logs

| Result | Stat | Flag | Details |
|---|---|---|---|
| let through | `ext_authz.ok` | | |
| refused | `ext_authz.denied` | `UAEX` | `ext_authz_denied` |
| failed | `ext_authz.error` | `UAEX` | `ext_authz_error` |
| failed, and let through | `ext_authz.error`, `ext_authz.failure_mode_allowed` | | |
| could not be checked, `400` | none | `DPE` | `ext_authz_invalid_request` |

The [flag](../reference/response-flags.md) is `%RESPONSE_FLAGS%` in access logs, the details `%RESPONSE_CODE_DETAILS%`. In
Java, `authz.stats()` has the counts. A second check counts under `ext_authz_2`.
