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
- answers to requests with `Authorization`, unless marked `public`, `s-maxage` or `must-revalidate`;
- responses that set cookies, unless `public`;
- what was fetched with a [destination allowance](../security.md#which-servers-clients-can-reach-ssrf), because others may not be
  allowed to reach that server.

## How long it is used

For `s-maxage`, `max-age` or until `Expires`. Without these, for 10% of the time since `Last-Modified`, a day at most. After that
the proxy asks the server whether it changed. On `304` the client gets the stored response.

| When | The client gets |
|---|---|
| the server cannot be reached | the old response, unless it says `must-revalidate`, `proxy-revalidate`, `no-cache` or `s-maxage` |
| the server answers `5xx` | the old response, only within `stale-if-error` |
| `--offline` is on | whatever is stored, however old, else `504` |
| after a `POST`, `PUT` or `DELETE` that worked | a new response: the stored one is removed |

With `--mitm`, HTTPS sites work from the cache too when their server is down.

<details markdown>
<summary>Request directives, variants, weak ETags and invalidation</summary>

- The 8 MiB limit is `cache_max_entry_mb`, or `maxEntrySize(bytes)` in Java.
- A request can say `max-age`, `min-fresh`, `max-stale`, `no-cache` (or `Pragma: no-cache`), `no-store` and `only-if-cached`.
- `only-if-cached` gets `504` when the cache has no answer, also for `Range` and for methods other than `GET` and `HEAD`.
- A URL can have several responses, by `Vary`. `HEAD` is answered from a stored `GET`.
- `Age` and the time the response took count toward its age.
- `POST` and the like also remove the URLs in `Location` and `Content-Location` on the same site.
- An entry with a weak `ETag` keeps it after a `304`, and takes no `Digest`, `Content-MD5` or `Accept-Ranges` from it. The proxy may
  have compressed the entry.
- `proxyToServerAllowOfflineMitm` is the filter hook that opens HTTPS to a dead server.

</details>

## With filters, compression and relays

The cache runs after all filters and scripts. They see each request first, and the cache stores what they made of the response.

- A request with [compression settings of its own](scripting.md#per-route-filter-config) bypasses the cache. `Cache-Status` says
  `MicroProxy; fwd=bypass; detail=route-compression`.
- A [relay](reverse-tunnels.md#routing) whose routes look at a header cannot have a cache: responses are stored by URL, which does
  not name the backend.
- `HttpCache.stats()` counts hits, misses, stores, revalidations and old responses served.

Not included: `stale-while-revalidate`, and caching of `Range` requests and `POST` responses.
