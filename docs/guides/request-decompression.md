# Request decompression

Decompress request bodies that clients send with a `Content-Encoding`, so that filters, mirrors and
the server get them plain, as Envoy's decompressor filter does for requests. Use this page for a
server that cannot read compressed uploads, or to inspect bodies, with limits against decompression
bombs.

It is off by default:

```java
MicroProxy.bootstrap()
        .withRequestDecompression(RequestDecompression.builder()
                .maxDecompressedBytes(16 << 20)     // default 64 MiB
                .maxRatio(50)                       // default 100
                .codings("gzip", "br")              // default every one that can be decoded
                .build())
        .start();
```

| flag | property | meaning |
|---|---|---|
| `--decompress-requests` | `decompress_requests` | turn it on |
| `--decompress-requests-max-bytes <n>` | `decompress_requests_max_bytes` | the largest body when decompressed (default `67108864`) |
| `--decompress-requests-max-ratio <n>` | `decompress_requests_max_ratio` | how many times its compressed size a body may become, past its first 64 KiB (default `100`; `0` for any) |
| `--decompress-requests-ignore-no-transform` | `decompress_requests_ignore_no_transform` | decompress also when `Cache-Control` says `no-transform` (default `false`) |

## Which bodies are decompressed

`gzip` (and `x-gzip`), `deflate` (zlib's format, or raw as some clients send it) and `br` are decoded, and
`zstd` when the `zstd-decoder` module is on the class path. A body with several codings, such as
`Content-Encoding: gzip, br`, has all of them removed; Envoy removes one for each filter.

A request goes on as it came, body and head, when:

- one of its codings is not decoded, or is not among `codings(...)`;
- it has more than three codings;
- its body is in a transfer coding besides `chunked`, such as `Transfer-Encoding: gzip, chunked`;
- it has a `Content-Range`, since its body is then a part of the compressed bytes;
- its `Cache-Control` says `no-transform`, unless `ignoreNoTransform(true)`.

These count in `request_decompressor.not_decompressed`. A filter that must see every body plain has to refuse
the requests that still have a `Content-Encoding`: a client chooses these headers.

gRPC messages are compressed one by one, which `Content-Encoding` does not tell; they are not changed.

## What the server gets

The head is rewritten before the filters see it, external authorization among them. It loses `Content-Encoding`, `Content-Length`, and the digests of the
compressed bytes: `Content-MD5`, `Digest`, `Content-Digest` and `Repr-Digest`. The length of the plain body
is not known yet, so an HTTP/1.1 server gets it with `Transfer-Encoding: chunked` (an HTTP/1.0 request becomes an HTTP/1.1 one); over HTTP/2 and HTTP/3 the stream
ends it. Trailers follow it as they came. This is the same whichever protocol the client speaks.

A signature over the body or over one of these headers no longer matches.

## Bad bodies and bombs

| the body | the client gets | details | stat |
|---|---|---|---|
| is not in the coding it names, is cut short, has a wrong checksum, or goes on after its end | `400` | `proxy_failure:bad_request` | `request_decompressor.malformed` |
| is over `maxDecompressedBytes` or `maxRatio` when decompressed | `413` | `proxy_failure:request_too_large` | `request_decompressor.too_large` |

Both have the `DPE` response flag, and the client's connection (its stream, over HTTP/2 and HTTP/3) is then closed. The body is sent on
as it is decompressed, so the server may have a part of it by then. It never gets the end: its connection is closed, or its stream reset.
If the server has begun to answer by then, the client's connection is closed (its stream reset) without the rest of the answer. A
body without any bytes is an empty one, not a malformed one.

The limits hold for what each of several codings yields, too. A body is decompressed only as fast as it is read, in pieces, so a
bomb takes no more memory than the decoders' windows: 32 KiB for `gzip` and `deflate`, up to 16 MiB for `br` and up to 8 MiB
for `zstd`, of which only as much is taken as the body fills. The first 64 KiB are free of the ratio, since short repetitive bodies compress well.

## With other features

- **Filters** see the plain body, in pieces or buffered; a filter's buffer limit is for the plain size, and a body over it gets `413`.
- **[Retries](upstream-resilience.md)** keep the plain body, so `maxReplayBytes` is for the plain size. The body is not decompressed again for
  a retry. A body that has to be kept is read in full, and refused if it is bad, before the server gets any of it.
- **[Mirrors](mirroring.md)** get the plain body. The copy of a bad one is broken off.
- **Trackers and access logs** have the request's head as the client sent it, and `%BYTES_RECEIVED%` counts the compressed bytes.
- **[Reverse tunnels](reverse-tunnels.md)**: decompress at the relay or at the agent. A relay that does sends plain bodies over the tunnel.
- Responses are not decompressed, and `Accept-Encoding` is not changed. [Response compression](compression.md) is the other way round.

## Stats

`request_decompressor.decompressed`, `not_decompressed`, `malformed`, `too_large`, `total_compressed_bytes` and `total_uncompressed_bytes`
([reference](../reference/stats.md)).
