# Response compression

Compress text responses that servers send uncompressed, with Brotli, gzip, deflate or Zstandard, to save bandwidth to clients.
The rules are those of Envoy's compressor filter.

## Turn it on

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --compress-responses
```

**Properties file**

```properties
compress_responses=true
```

**Java**

```java
MicroProxy.bootstrap()
        // last among the filters
        .plusFiltersSource(ResponseCompressor.builder().build())
        .start();
```

</div>

Clients that do not ask for compression (`Accept-Encoding`) get responses as before. Bodies are compressed piece by piece as they
arrive, so slow streams are not held back.

## Settings

| Flag | Property | Builder | Default |
|---|---|---|---|
| `--compress-responses 256` | `compress_responses_min_length` | `minContentLength(int)` | `30` bytes |
| `--compress-responses-codings zstd,br,gzip` | `compress_responses_codings` | `codings(String...)` | `br`, `gzip`, `deflate`, `zstd` |
| | | `contentTypes(Collection<String>)` | [text types](#which-responses-are-compressed) |

The codings flag and both properties need compression to be on.

A script can change the length and the types, or turn compression off, [for one
request](scripting.md#per-route-filter-config).

**The order of the codings** decides when a client likes several equally, as browsers do. They get `br`, or `gzip` over plain
HTTP. Put `zstd` first to use it wherever a client takes it: it is [the fastest](#speed-and-size).

`zstd` needs the `zstd-encoder` module, which `microproxy.jar` has. Without it, `zstd` is left out of the default, and naming it
stops the start.

<details markdown>
<summary>Levels, windows and memory</summary>

| Builder | Meaning | Default |
|---|---|---|
| `compressionLevel(int)` | for `gzip` and `deflate`: 1 to 9, or -1 for zlib's own (6) | `-1` |
| `brotliQuality(int)` | 0 to 11 | `3` |
| `brotliWindowBits(int)` | 10 to 24 | `18` |
| `zstdWindowBits(int)` | 10 to 23 (8 MiB) | `18` |

- The defaults are Envoy's. A body whose `Content-Length` fits a smaller window gets the smaller one.
- `gzip` and `deflate` always use a 32 KiB window. Envoy's default is 4 KiB.
- At the default window, each response compressed with `zstd` takes about 2.2 MiB: twice the window, tables of up to 1 MiB, and the
  buffers of a block. A larger window takes up to twice its size.
- A response that another filter buffered also holds its whole output, twice for a moment. An 8 MiB body that does not shrink can
  take 16 MiB more.
- For one request in Java: `ResponseCompressor.PerRoute`, with `PerRoute.DISABLED` to turn it off. The response then gets no
  `Vary`.

</details>

## Which responses are compressed

All of these must hold:

- the client accepts one of the codings;
- the response has a body, no `Content-Encoding` yet, and is not a `206`;
- `Content-Length` is at least the minimum, or is missing;
- the type is `text/*`, JSON, JavaScript, XML or SVG;
- `Cache-Control` does not say `no-transform`.

<details markdown>
<summary>Exact types, how the coding is chosen, and empty bodies</summary>

- Types: `text/*`, `application/javascript`, `application/x-javascript`, `application/ecmascript`, `application/json`,
  `application/x-json`, `application/xml`, `application/xhtml+xml`, `image/svg+xml` (`ResponseCompressor.DEFAULT_CONTENT_TYPES`).
  Envoy lists fewer. `type/*` covers all of a kind. Parameters and case do not count.
- A response without `Content-Type` is left alone; Envoy compresses it.
- Answers to `HEAD` and `CONNECT`, `1xx`, `204` and `304` are left alone. So is a `Transfer-Encoding` besides `chunked`. A
  `Content-Encoding: identity` does not count as one.
- The coding with the highest quality value wins. `q=0` refuses one, `*` stands for all not named, `x-gzip` is `gzip`. A
  malformed value is ignored.
- Without a `Content-Length`, the head waits for the first bytes of the body, and an empty body is sent as it is. So the head of
  an event stream arrives with the first event. After a single first byte, the head waits for the next piece.

</details>

## What changes in a compressed response

| Header | |
|---|---|
| `Content-Encoding` | the coding |
| `Content-Length` | removed |
| `Vary` | gets `Accept-Encoding` |
| `ETag` | made weak: `"v1"` becomes `W/"v1"` |
| `Content-MD5`, `Digest`, `Content-Digest`, `Repr-Digest`, `Accept-Ranges` | removed, as they describe the uncompressed body |

A response that is not compressed only because the client did not ask gets `Vary: Accept-Encoding` too, so caches keep both forms
apart.

<details markdown>
<summary>304 responses, body framing and flushing</summary>

- A `304` may renew a compressed response in a cache. So for a client that accepts a coding, its strong `ETag` is made weak and the
  same headers are removed. This is skipped if its own headers rule compression out: `no-transform`, a `Content-Encoding`, a
  `Content-Length` below the minimum or another type. Envoy passes a `304` unchanged.
- HTTP/1.1 clients get a chunked body, HTTP/1.0 clients one that ends with the connection.
- Each piece is flushed, which costs a few bytes. `gzip` ends with its checksum, `deflate` is in the zlib format, `zstd` has no
  checksum.
- A response another filter buffered is compressed whole and gets a `Content-Length`.
- Responses that are not compressed keep the fastest path for bodies.

</details>

## With filters and the cache

Filters after the compressor see compressed bodies, so put it last. The command line does. `--modify-body` and scripts then work
on plain text.

The [cache](caching.md) stores the compressed response, one for each `Accept-Encoding`. A response it can store is compressed whole,
not streamed. A request with compression settings of its own bypasses the cache.

The client's `Accept-Encoding` reaches the server unchanged. If the server compresses, its response is left alone.

## Speed and size

Bytes after compression, and MB/s on one core, with the default settings in pieces of 16 KiB. Measured with JDK 21 on x86-64;
other machines and data differ.

| Body | `br` | `gzip` | `zstd` |
|---|---|---|---|
| a Java source file, 499,554 bytes | 126,689, 36 MB/s | 115,580, 45 MB/s | 121,064, 170 MB/s |
| Markdown, 1,237,340 bytes | 439,534, 25 MB/s | 416,400, 31 MB/s | 418,431, 128 MB/s |
| JSON, 24,409 bytes | 5,517, 45 MB/s | 5,562, 88 MB/s | 5,705, 143 MB/s |

## Stats

For each coding, such as `compressor.gzip.compressed` ([all stats](../reference/stats.md)):

| Stat | Counts |
|---|---|
| `compressor.<coding>.compressed` | responses compressed |
| `compressor.<coding>.not_compressed` | responses left alone although the client preferred this coding |
| `compressor.<coding>.total_uncompressed_bytes`, `total_compressed_bytes` | bytes before and after |

<details markdown>
<summary>Two more, and reading them without metrics</summary>

- `compressor.no_accept_header`: requests without `Accept-Encoding`, whatever the type, unless the response has no body or is too
  short.
- `compressor.content_length_too_small`: responses under the minimum, whatever the client accepts.
- A `304` counts as not compressed. All follow Envoy's rules.
- A second compressor's stats are under `compressor_2`. `snapshot()` returns the counts without metrics.

</details>

## Not included

- To decompress requests, see [Request decompression](request-decompression.md).
- Bodies that filters rewrite are not sent as `zstd` but as `gzip` ([Rewriting bodies](rewriting-bodies.md)).
