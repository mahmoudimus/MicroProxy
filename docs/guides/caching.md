# HTTP cache

Keep responses in memory or on disk, to answer repeated requests faster or to browse without a network. The cache follows the
HTTP caching standard, RFC 9111.

## Turn it on

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --cache-dir ~/.microproxy-cache --cache-size 2048    # in MB
java -jar microproxy.jar --cache-dir ~/.microproxy-cache --offline            # no servers
```

**Java**

```java
HttpCache cache = HttpCache.builder()
        .store(new DiskCacheStore(Path.of("cache"), 2L << 30))   // or MemoryCacheStore
        .build();
MicroProxy.bootstrap().withHttpCache(cache).start();
```

</div>

`--cache-memory <MB>` keeps it in memory instead. Add `--mitm` to cache HTTPS too. In a
[properties file](../reference/properties.md), use `cache_dir`, `cache_max_mb`, `cache_memory_mb` and `offline`.

The response header `Cache-Status` tells what happened: `MicroProxy; hit; ttl=42`, or `MicroProxy; fwd=stale; fwd-status=304`.

## What is stored

Complete `GET` responses up to 8 MiB that a cache for several users may keep. These are not stored:

- `no-store`, `private` and `Vary: *`;
- answers to requests with `Cookie`, a relay's `MicroProxy-User` or a [verified token](jwt.md), unless marked `public` or
  `s-maxage`, and to requests with `Authorization`, unless marked one of these or `must-revalidate`. Such requests are not answered from the cache either, on
  the same terms;
- responses that set cookies, even with `public`. The standard allows those, but every client would get the same cookie;
- responses that say nothing of caching: no `max-age` or `Expires`, no `Last-Modified` and no `ETag`. In a reverse proxy the last
  two are not enough, as the server [is told the client's address](#behind-a-load-balancer);
- what was fetched with a [destination allowance](../security.md#which-servers-clients-can-reach-ssrf), because others may not be
  allowed to reach that server;
- responses with neither a `Content-Length` nor `chunked` from an HTTP/1 server. They end when the connection does, and nothing
  tells whether they are whole;
- answers to a `GET` with a body, or with a request header that begins with `X-`, or `Forwarded`, `True-Client-IP` and a few like
  them. Many servers answer by these and do not say so. Such requests are not answered from the cache either
  (`detail=unkeyed-request`). Headers that only name a request, such as `X-Request-Id` and those of tracing systems, do not count;
- what a filter sent somewhere of its own: to an address it chose (`resolveWith`), with a TLS identity it chose, or with a path
  or `Host` it changed in `proxyToServerRequest`.

### One person's cache

`--cache-single-user` (`cache_single_user`, or `shared(false)` in Java) is for a proxy that only you use, for example to read
sites offline. It also keeps pages that belong to a login or a cookie. **Every client of the proxy gets them.**

The proxy does not start with it when it listens beyond loopback without a login, when its login has several users, as an agent
of a relay, or with `--accept-proxy-protocol`. The log has a warning at start. A shared cache in the same directory does not
see these pages.

**Loopback serves every account of the machine.** On a machine with several, give the proxy a login too.

```bash
java -jar microproxy.jar --mitm --cache-dir ~/.microproxy-cache --cache-single-user
```

### Whose answer it is

The cache keeps a response for the server that sent it. Inside an opened session that is the server the client connected to,
with its port, whatever the `Host` says. Where the proxy cannot tell, the request goes past the cache:

- the client connected to an IP address, and the `Host` is another name;
- the request has no `Host`, or an empty one;
- the client sent the server a request as to a proxy (`GET http://...`), or opened a tunnel through it.

Such a request finds nothing in the cache, adds nothing and removes nothing. Its response says
`Cache-Status: MicroProxy; fwd=bypass; detail=not-shared`. Clients that look up names themselves, such as SOCKS clients
with `socks5://`, are not served from the cache for this reason. `socks5h://` leaves the lookup to the proxy.

A `--cache-dir` from a version without this rule starts empty: its entries are removed at start, with a line in the log.
Files in the directory that are not the cache's stay as they are.

### Who may have it

A client gets nothing from the cache that it could not fetch. The [destination policy](../security.md#which-servers-clients-can-reach-ssrf)
and the [credential's binding](../security.md#credential-binding) are asked first, about the server's name and port.

- A credential bound to addresses (`upstream=203.0.113.0/24`) goes past the cache with every request. What others fetched may
  be from another address of the name.
- **The cache looks up no names.** If you block an address with `--deny-destination`, delete an older `--cache-dir`: a page
  stored from there is served as long as it is fresh.

## How long it is used

For `s-maxage`, `max-age` or until `Expires`. Without these, for 10% of the time since `Last-Modified`, a day at most. After that
the proxy asks the server whether it changed. On `304` the client gets the stored response.

| When | The client gets |
|---|---|
| no connection to the server can be made | the old response, unless it says `must-revalidate`, `proxy-revalidate`, `no-cache` or `s-maxage`, or has only an `ETag` |
| the server hangs up or is too slow | the error: this request may be why |
| the server answers `5xx` | the old response, only within `stale-if-error`, and with the same exceptions |
| `--offline` is on | whatever is stored, however old, else `504` |
| after a `POST`, `PUT` or `DELETE` that worked | a new response: the stored one is removed |

With `--mitm`, HTTPS sites work from the cache too when their server is down.

<details markdown>
<summary>Request directives, variants, weak ETags and invalidation</summary>

- The 8 MiB limit is `cache_max_entry_mb`, or `maxEntrySize(bytes)` in Java.
- A request can say `max-age`, `min-fresh`, `max-stale`, `no-cache` (or `Pragma: no-cache`), `no-store` and `only-if-cached`.
- `only-if-cached` gets `504` when the cache has no answer, also for `Range` and for methods other than `GET` and `HEAD`.
- A `304` that says `no-store`, `private` or `Vary: *` removes the response. One that changes `Vary` makes it a response for the
  request that asked. One with another `ETag` than the stored response removes it as well.
- A `HEAD` that goes to the server updates the response, or removes it if the status, `ETag`, `Last-Modified` or length is
  another. Other variants of the URL are asked for when they are needed.
- What was asked for before a `POST` or the like, and is answered after it, is not stored.
- A URL can have several responses, by `Vary`: at most 16, of which the least recently used goes first. `HEAD` is answered
  from a stored `GET`.
- `Age` and the time the response took count toward its age.
- `HTTP://Example.com:80` and `http://example.com/` are one URL. Paths and queries count as they are written.
- `POST` and the like also remove the URLs in `Location` and `Content-Location` on the same site.
- An entry with a weak `ETag` keeps it after a `304`, and takes no `Digest`, `Content-MD5` or `Accept-Ranges` from it. The proxy may
  have compressed the entry.
- `proxyToServerAllowOfflineMitm` is the filter hook that opens HTTPS to a dead server.

</details>

## Behind a load balancer

A reverse proxy [tells the server itself](../security.md#what-your-servers-are-told) who the client is, and the cache knows what
it says there:

- **The address** does not choose a page. Your server may show one to an administrator's address alone, so a page is kept only if
  the server says `public`, `s-maxage`, `max-age` or `Expires`. With one of these it goes to every client: a page that depends
  on the address needs `private`.
- **`http` and `https`** have a page each, and so has each host that the server is told.

A load balancer that you named with `--trusted-proxies` may send more, such as `X-Forwarded-Port`. Nothing is cached then, as the
cache does not know whether the balancer or a client wrote it. The same goes for a forward proxy, for `--forwarded-headers keep`, and
for any other header that begins with `X-`. You have two ways out:

```bash
# your servers do not need it: a filter removes it
java -jar microproxy.jar --reverse http://127.0.0.1:9000 --cache-memory 64 --trusted-proxies 10.0.0.0/8 \
    --modify-headers '|X-Forwarded-Port|'
# your balancer sets it itself
java -jar microproxy.jar --reverse http://127.0.0.1:9000 --cache-memory 64 --trusted-proxies 10.0.0.0/8 \
    --cache-harmless-headers X-Forwarded-Port
```

**Name a header only if the balancer writes over what the client sent.** Many pass a client's own on. If your server answers by such
a header, any client can then have a page of its making stored for all.

`X-Request-Id`, `X-Correlation-Id` and the headers of tracing systems count as harmless from the start. A server that prints one
in its pages has the value of whoever asked first in the stored page. Remove it with a filter, or do not print it.

## With filters, compression and relays

The cache runs after all filters and scripts. They see each request first, and the cache stores what they made of the response.

- A request with [compression settings of its own](scripting.md#per-route-filter-config) bypasses the cache. `Cache-Status` says
  `MicroProxy; fwd=bypass; detail=route-compression`.
- A [relay](reverse-tunnels.md#routing) whose routes look at a header cannot have a cache: responses are stored by URL, which does
  not name the backend.
- **`Vary` is the server's job.** If its answers depend on `Origin`, `User-Agent`, `Accept` or `Accept-Language`, it must name
  them in `Vary`. The cache does not guess.
- **Headers that your filters set are taken into account.** If a filter or script adds a request header or changes one, such as the
  user's name or group, each value has pages of its own. A header with the same value for all costs nothing.
- **A URL gets pages for 8 such values in an hour.** More are passed on and not kept: `Cache-Status` says
  `detail=many-variants`, and the log has one warning. A value that has its page gets it renewed all the same. So these set-ups
  have few hits or none:
    - a filter that adds the client's address;
    - a user's name or group, with more than 8 of them for one URL;
    - a time, or a signature with the time in it.

  Two ways out. If your server's pages do not depend on the header, name it with `--cache-harmless-headers`. Or set it in
  `proxyToServerRequest`, after the cache looked, and have the server send `private` where a page depends on it.
  `X-Request-Id`, `traceparent` and the like count as harmless from the start.
- **After a restart** such pages are fetched again, also with `--cache-dir`: they are found by a hash with a key that is
  never written down, as such a header may be a password.
- **What else picks the answer must be in the URL.** The cache cannot tell when a chained proxy manager makes the server answer
  differently, or a header that a filter sets only in `proxyToServerRequest`, after the cache looked. Have the server send `private`
  or `Vary`, or have a filter set `Cache-Control: no-store, no-cache` on the request in `clientToProxyRequest`.
- **The cache answers before an address is looked up.** A page that is still fresh is served also to a request that
  `resolveWith` or `proxyToServerTlsIdentity` would send elsewhere. For such requests, have a filter set
  `Cache-Control: no-store, no-cache` on the request in `clientToProxyRequest`.
- `HttpCache.stats()` counts hits, misses, stores, revalidations and old responses served.

Not included: `stale-while-revalidate`, and caching of `Range` requests and `POST` responses.
