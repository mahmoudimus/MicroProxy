# Response compression

Compress text responses that servers send uncompressed, with Brotli, gzip, deflate or Zstandard, as the
body streams through the proxy. Use this page to save bandwidth to clients, for example in front
of an origin that does not compress, with Envoy's compressor filter rules.

`org.microproxy.extras.ResponseCompressor` is a filters source. Add it last among the filters:

```java
ResponseCompressor compressor = ResponseCompressor.builder()
        .codings("br", "gzip", "deflate", "zstd")  // the default, in order of preference
        .minContentLength(30)                      // the default, as Envoy
        .contentTypes(ResponseCompressor.DEFAULT_CONTENT_TYPES)
        .build();
MicroProxy.bootstrap().plusFiltersSource(compressor).start();
```

On the command line, `--compress-responses` turns it on with the defaults, and
`--compress-responses 256` sets the minimum length. In a properties file, use
`compress_responses=true` and optionally `compress_responses_min_length=256`.
`--compress-responses-codings zstd,br,gzip` (`compress_responses_codings`) sets the codings and their order.

## Which responses are compressed

The coding is the one the request's `Accept-Encoding` gives the highest quality value, of `br`,
`gzip`, `deflate` and `zstd`. When two have the same quality, the earlier one in `codings(...)` wins:
`br`, then `gzip`, then `deflate`, then `zstd` by default. In the header:

- `q=0` refuses a coding;
- `*` stands for every coding the header does not name;
- `x-gzip` counts as `gzip`;
- a malformed quality value makes the proxy ignore that element.

A request without `Accept-Encoding` gets nothing compressed.

`zstd` needs the [`zstd-encoder`](https://github.com/mahmoudimus/MicroProxy/blob/main/zstd-encoder/README.md) jar on the
class path (the `-all` jar has it). Without it, the default is the other three, and naming `zstd` fails at startup. It is
last by default, and browsers give all codings the same quality, so they get `br` (`gzip` over plain HTTP) as before; only a
client that prefers `zstd`, or takes nothing else, gets it. Put it first to use it for every client that takes it: see
[Speed and size](#speed-and-size).

A response is compressed only when all of these hold:

| condition | default |
|---|---|
| the request is not `HEAD` or `CONNECT` | |
| the status is not `206`, and the response has a body (`1xx`, `204` and `304` have none) | |
| there is no `Content-Encoding`, or only `identity` | |
| `Cache-Control` has no `no-transform` | |
| `Transfer-Encoding` names no coding but `chunked` | |
| `Content-Length`, when present, is at least the minimum and not `0`; a body without one is compressed whatever its size, unless it is empty | `30` (Envoy's `min_content_length`) |
| the media type, compared without parameters and case, is listed; `type/*` covers a whole top-level type | `text/*`, `application/javascript`, `application/x-javascript`, `application/ecmascript`, `application/json`, `application/x-json`, `application/xml`, `application/xhtml+xml`, `image/svg+xml` |

The default types are Envoy's defaults plus every other `text/*` type and a few synonyms. A
response without `Content-Type` is left alone, where Envoy would compress it.

A response without `Content-Length` is held until its first body bytes arrive, as Envoy does
(`compressor_skip_empty_body`). When the body turns out to be empty, the response is sent
without a coding, with `Vary: Accept-Encoding` added. The head of a server-sent events stream
therefore reaches the client with the first event. When the server sends a single byte first,
the head waits for the next piece or the end of the body.

## Speed and size

Bytes after compression and MB/s on one core with the default settings, in pieces of 16 KiB (JDK 21, x86-64;
other machines and data differ):

| body | bytes | `br` | `gzip` | `zstd` |
|---|---|---|---|---|
| a Java source file | 499,554 | 126,689, 36 MB/s | 115,580, 45 MB/s | 121,064, 170 MB/s |
| Markdown documents | 1,237,340 | 439,534, 25 MB/s | 416,400, 31 MB/s | 418,431, 128 MB/s |
| a JSON document | 24,409 | 5,517, 45 MB/s | 5,562, 88 MB/s | 5,705, 143 MB/s |

`zstd` takes the least time for about the same size.

## What changes in a compressed response

- `Content-Length` is removed. The proxy then ends the body the way the client's protocol
  allows. HTTP/1.1 clients get chunked coding. HTTP/1.0 clients get a body that ends when the
  connection closes. On HTTP/2 and HTTP/3 the stream ends the body.
- `Content-Encoding` is set to the coding.
- `Vary: Accept-Encoding` is added, unless `Vary` already lists `Accept-Encoding` or is `*`.
- A strong `ETag` becomes weak (`"v1"` becomes `W/"v1"`), as Envoy does with
  `weaken_etag_on_compress` (without it, Envoy removes a strong `ETag`). A weak one stays as it is.
- `Content-MD5`, `Digest`, `Content-Digest`, `Repr-Digest` and `Accept-Ranges` are removed. They
  described the uncompressed bytes, and the proxy does not serve ranges of the compressed body.

A response that would have been compressed if the client had accepted a coding still gets
`Vary: Accept-Encoding`, so that caches keep the compressed and uncompressed versions apart.
This also matches Envoy.

A `304 Not Modified` has no body to compress, but it may revalidate a response that was
compressed. For a client that accepts a coding, a strong `ETag` in the `304` is made weak too,
and the same headers are removed, so that a cache that merges the `304` into its stored
compressed response keeps the weak `ETag`. A `304` rarely says what it revalidates, so this
happens unless its own headers rule compression out: `no-transform`, a `Content-Encoding`, a
`Content-Length` below the minimum, or a `Content-Type` that is not listed. Envoy passes the `304`
unchanged. This is judged by the compressor's own settings, so the proxy's [cache](caching.md) is
not used by an exchange given compression settings of its own by a script's `filter_config`.

## Streaming

The body is compressed piece by piece as the server sends it, and it is never buffered whole:

- **gzip and deflate:** `java.util.zip.Deflater` flushes each piece with `SYNC_FLUSH`. gzip
  writes the RFC 1952 trailer (CRC-32 and length) after the last piece. deflate is zlib-wrapped
  (RFC 1950).
- **br:** the bundled jaybrotli encoder flushes after each piece and closes the stream after the
  last one.
- **zstd:** `zstd-encoder` ends a block after each piece, and the frame after the last one. The frame has no
  checksum, as libzstd writes by default.

So every piece goes on to the client as soon as it arrives, and the client can decode
everything it has received so far. A server that sends a long response slowly is not held back.
The flushes cost a few bytes per piece.

The compressor's filters implement `SelectiveFilters`: only the responses it compresses leave
the proxy's raw-relay fast path. A response that another filter buffered (a `FullHttpResponse`)
is compressed whole, and its `Content-Length` is set to the compressed size.

## Settings

| builder method | meaning | default |
|---|---|---|
| `codings(String...)` | the codings produced, in order of preference for equal quality values | `br`, `gzip`, `deflate`, and `zstd` if its module is there |
| `minContentLength(int)` | the smallest `Content-Length` compressed | `30` |
| `contentTypes(Collection<String>)` | the media types compressed | `DEFAULT_CONTENT_TYPES` |
| `compressionLevel(int)` | zlib level for gzip and deflate, 1 to 9, or -1 for zlib's default (6) | `-1`, as Envoy's `DEFAULT_COMPRESSION` |
| `brotliQuality(int)` | Brotli quality, 0 to 11 | `3`, as Envoy |
| `brotliWindowBits(int)` | Brotli window, 10 to 24 bits; a body whose `Content-Length` fits a smaller window gets the smaller one | `18`, as Envoy |
| `zstdWindowBits(int)` | zstd window, 10 to 23 bits (8 MiB, the most RFC 9659 allows); a body whose `Content-Length` fits a smaller window gets the smaller one. A response being compressed takes up to twice the window, its tables (1 MiB at most) and the buffers of a block: about 1 MiB more at the default window (literals 128 KiB, sequences about 384 KiB, their codes 96 KiB, about 385 KiB to write the block in), so about 2.1 MiB of the encoder's working memory at 18 bits (the matcher 1.1 MiB, the block 1 MiB), plus up to a block (128 KiB) of output waiting to be written: about 2.2 MiB. A buffered (full) response also holds its whole compressed output, in a `ByteArrayOutputStream` and in the copy `toByteArray()` makes of it, so an incompressible 8 MiB body can need about 16 MiB more. The compressor's output buffer keeps its largest size from one piece to the next | `18` |

`Deflater` has no window setting, so gzip and deflate always use zlib's 32 KiB window. Envoy's
gzip compressor defaults to a 4 KiB window (`window_bits` 12).

A request may have its own `minContentLength` and `contentTypes`, as Envoy's `CompressorPerRoute`
does. They come from a script's [`filter_config`](scripting.md#per-route-filter-config)
(`"compression": {"min_content_length": 1024}`) or from `ResponseCompressor.PerRoute` in Java, and
the settings left out stay the compressor's. `False` (`PerRoute.DISABLED`) leaves that request's
response as it is, without `Vary`. The codings and the encoders' settings are the compressor's
alone.

## Order among the filters

Filters that come after the compressor see compressed bodies. Put it last. The launcher moves a
compressor from a properties file to the end of the chain, after the filters its flags add.
Filters that rewrite bodies, such as `--modify-body` and scripts, then work on plain text before
it is compressed.

With the [HTTP cache](caching.md) on, the cache runs after every filter. It buffers the
responses it can store, so those are compressed whole rather than streamed. It stores the
compressed response with its `Vary: Accept-Encoding`, so a client that sends a different
`Accept-Encoding` gets its own variant. A cached response that is already compressed is not
compressed again.

The proxy forwards the client's `Accept-Encoding` to the server unchanged. A server that
compresses on its own sends `Content-Encoding`, and the compressor leaves that response alone.

## Stats

With metrics on, the proxy registers the compressor's stats under `compressor` (see
[Stats](../reference/stats.md)). A second compressor's stats go under `compressor_2`, and so on.
For each coding, such as `compressor.gzip.*`:

| stat | meaning |
|---|---|
| `compressor.<coding>.compressed` | responses compressed with the coding |
| `compressor.<coding>.not_compressed` | responses left uncompressed although the client preferred this coding |
| `compressor.<coding>.total_uncompressed_bytes` | bytes of the compressed bodies before compression |
| `compressor.<coding>.total_compressed_bytes` | the same bodies' bytes after compression |

Two stats are not per coding:

- `compressor.no_accept_header`: responses to requests without `Accept-Encoding` that have a
  body and no `Content-Length` below the minimum, whatever their type.
- `compressor.content_length_too_small`: responses whose `Content-Length` is below the minimum,
  whatever the request's `Accept-Encoding`.

Both follow Envoy's rules for its stats of the same names. A `304` counts as not compressed for
the client's coding, as in Envoy.

`snapshot()` returns the same counts without metrics.

## Not included

- Request decompression (Envoy's decompressor filter).
- zstd for bodies that filters rewrite: those that came as zstd are sent as gzip (see
  [Rewriting bodies](rewriting-bodies.md)).
