# Rewriting bodies

Change what is in a request or response: with rules, or in a filter of your own. MicroProxy handles compression, charset and
length for you.

## With rules

`RewriteRules` replaces text and headers in responses whose URL matches:

```java
bootstrap.withFiltersSource(RewriteRules.builder()
        .add(RewriteRules.Rule.matching("https://example\\.com/.*")
                .replaceInBody("Example Domain", "Rewritten Domain")
                .removeResponseHeader("Content-Security-Policy"))
        .build());
```

Rules can also change request headers. Only text responses that match are read whole; everything else streams through. On the
command line, use [`--modify-body`](addons.md).

A rule is tried on the URL as the client sent it, and on [the one spelling](addons.md#filter-expressions) that filter
expressions see. So a rule for `https://example.com/admin` also matches `HTTPS://Example.com.:443/%61dmin` and
`/x/../admin`.

## In a filter

Ask for the whole body, then read and set it as text:

```java
HttpFilters filters = HttpFilters.builder()
        .bufferResponses(10 << 20)                       // bodies up to 10 MiB
        .beforeSending(req -> {
            HttpBodies.restrictAcceptEncoding(req);      // only what we can read
            return null;
        })
        .onResponse(res -> {
            if (!(res instanceof FullHttpResponse full)) return res;   // too large
            if (!HttpBodies.isText(full) || !HttpBodies.canDecode(full)) return res;
            try {
                HttpBodies.setText(full, HttpBodies.text(full).replace("cat", "dog"));
            } catch (IOException e) {
                // not valid in its coding: send it as it came
            }
            return full;
        })
        .build();
```

| `HttpBodies` | |
|---|---|
| `text`, `setText` | the body as text, in the charset of its `Content-Type`, else UTF-8 |
| `decoded`, `setDecoded` | the same as bytes |
| `canDecode` | whether the proxy can read this compression |
| `restrictAcceptEncoding` | keeps the server from using one it cannot read. Rules and scripts with `on_response` do this by themselves |

It reads `gzip`, `deflate`, `br` and, with the `zstd-decoder` module, `zstd`.

**A body too large for the buffer** streams through unchanged if it is a response. A request gets `413`, because part of it has
already been read. To decide for each message, override `responseBufferSizeInBytes(response)` or
`requestBufferSizeInBytes(request)`.

> **A filter that hides data must refuse what it cannot see.** Let `refusesResponseOverBuffer(response)` return `true` too: a
> larger response then gets a `502`, and nothing of it reaches the client. Remove `Range` from requests, so that no value is
> split across two parts. A filter that wraps another passes both methods on.

<details markdown>
<summary>What changes in a rewritten message, limits, and broken bodies</summary>

- The body is compressed again as it was. `zstd` becomes `gzip`, which every client takes.
- `ETag` and `Content-MD5` are removed, since they no longer match. `Content-Length` is corrected.
- Decoding stops at 64 MiB, against compression bombs. All bodies held at a time have
  [a limit together](../security.md#bodies-held-whole) besides.
- A filter may replace a response whose body is still coming in. The client gets the new one within 100 ms, and the rest is not
  waited for: the connection to the server is closed, unless little is left (64 KiB, within 100 ms).
- `gzip` includes `x-gzip`. `deflate` may be raw or in the zlib format. The dictionary codings `dcb` and `dcz` cannot be read.
- A `br` body must be one complete stream with nothing after it. Otherwise decoding throws an `IOException` ("corrupt brotli
  data").
- `Accept-Encoding` keeps its q-values when it is restricted.
- `br` is written at quality 5 (`HttpBodies.BROTLI_QUALITY`), in the smallest window that holds the body.

</details>

## Brotli speed and size

`br` comes from [jaybrotli](https://github.com/mahmoudimus/jaybrotli), in pure Java. For six of seven test bodies its
output was 1 to 13% smaller than `gzip`'s; for one it was 2% larger. `gzip` was 2.4 to 5 times as fast.

<details markdown>
<summary>Measurements</summary>

Median MB/s, with the minimum and maximum in brackets. Measured on a shared 4-vCPU Xeon at 2.1 GHz with OpenJDK 21, in one JVM.
Compare within a row. The bodies are documentation pages, ISO code tables and an npm lock file.

Decoding, through `HttpBodies.decode`, of streams from the reference encoder:

| Body, at quality 5 / 11 | Google's Java decoder | jaybrotli |
|---|---:|---:|
| HTML 11 KB | 153 (110–172) / 156 (138–168) | 175 (145–194) / 172 (154–189) |
| HTML 170 KB | 435 (368–497) / 379 (119–394) | 431 (393–504) / 425 (363–480) |
| HTML 293 KB | 155 (141–182) / 154 (128–165) | 185 (144–206) / 157 (137–193) |
| HTML 1 MB | 153 (139–166) / 172 (131–175) | 172 (155–186) / 177 (155–204) |
| JSON 17 KB | 240 (197–264) / 176 (171–192) | 273 (231–295) / 215 (160–226) |
| JSON 498 KB | 340 (279–397) / 322 (247–360) | 319 (255–368) / 294 (228–344) |
| JSON 558 KB | 318 (265–341) / 255 (227–269) | 359 (287–376) / 289 (272–308) |

Size in bytes after encoding, with `GZIPOutputStream` and `HttpBodies.encode`:

| Body | `gzip` | `br` |
|---|---:|---:|
| HTML 11 KB | 3,280 | 2,842 (−13%) |
| HTML 170 KB | 14,343 | 13,093 (−9%) |
| HTML 293 KB | 79,369 | 77,515 (−2%) |
| HTML 1 MB | 264,641 | 260,475 (−2%) |
| JSON 17 KB | 2,956 | 2,918 (−1%) |
| JSON 498 KB | 60,190 | 61,098 (+2%) |
| JSON 558 KB | 102,506 | 92,590 (−10%) |

Encoding speed:

| Body | `gzip` MB/s | `br` MB/s |
|---|---:|---:|
| HTML 11 KB | 51 (35–54) | 12 (11–12) |
| HTML 170 KB | 87 (75–92) | 35 (33–40) |
| HTML 293 KB | 23 (21–25) | 9.5 (8.8–10.8) |
| HTML 1 MB | 29 (27–30) | 11 (10–11) |
| JSON 17 KB | 120 (100–136) | 24 (23–27) |
| JSON 498 KB | 76 (64–79) | 22 (22–25) |
| JSON 558 KB | 63 (59–67) | 18 (17–20) |

</details>
