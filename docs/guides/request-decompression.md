# Request decompression

Decompress request bodies that clients send with a `Content-Encoding`, so that filters and the server get them plain. Use it for
a server that cannot read compressed uploads, or to inspect them. It is off by default.

## Turn it on

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --decompress-requests
```

**Properties file**

```properties
decompress_requests=true
```

**Java**

```java
MicroProxy.bootstrap()
        .withRequestDecompression(RequestDecompression.builder()
                .maxDecompressedBytes(16 << 20)     // default 64 MiB
                .maxRatio(50)                       // default 100
                .codings("gzip", "br")              // default: all it can read
                .build())
        .start();
```

</div>

| Flag | Property | Meaning | Default |
|---|---|---|---|
| `--decompress-requests-max-bytes <n>` | `decompress_requests_max_bytes` | the largest body once decompressed | `67108864` |
| `--decompress-requests-max-ratio <n>` | `decompress_requests_max_ratio` | how many times its size a body may grow, after the first 64 KiB. `0` for any | `100` |
| `--decompress-requests-ignore-no-transform` | `decompress_requests_ignore_no_transform` | also when `Cache-Control` says `no-transform` | `false` |

## Which bodies are decompressed

It reads `gzip`, `deflate`, `br` and, with the `zstd-decoder` module, `zstd`. Several at once work too, up to three:
`Content-Encoding: gzip, br`.

**Some requests stay compressed.** A client chooses these headers. A filter that must see every body plain has to refuse
requests that still have a `Content-Encoding`. They are the ones with:

- a coding it cannot read or that you left out of `codings(...)`, or more than three;
- a `Transfer-Encoding` besides `chunked`;
- a `Content-Range`;
- `Cache-Control: no-transform`, unless you set the flag above or `ignoreNoTransform(true)`.

gRPC compresses single messages, not the body. Those are not changed.

## What the server gets

Filters and external authorization see the changed request too. It has no `Content-Encoding` and no `Content-Length`, so an
HTTP/1.1 server gets the body as `Transfer-Encoding: chunked`.

`Content-MD5`, `Digest`, `Content-Digest` and `Repr-Digest` are removed. **A signature over the body or these headers no longer
matches.**

## Bad bodies and bombs

| The body | The client gets | Counted in |
|---|---|---|
| is broken: another coding, cut short, a wrong checksum, or data after its end | `400` | `request_decompressor.malformed` |
| is too large once decompressed, or grows too much | `413` | `request_decompressor.too_large` |

**The server may already have part of such a body**, because bodies are passed on while they are decompressed. It never gets the
end: its connection is closed. The client's connection is closed as well.

A bomb takes little memory, since a body is decompressed only as fast as it is read.

<details markdown>
<summary>Memory, log details, and answers that had begun</summary>

- Decoders take 32 KiB for `gzip` and `deflate`, up to 16 MiB for `br` and 8 MiB for `zstd`. Small bodies take less.
- With several codings, the limits hold for the output of each.
- The response flag is `DPE`, the details `proxy_failure:bad_request` or `proxy_failure:request_too_large`.
- Over HTTP/2 and HTTP/3 only the stream is reset. If the server had begun to answer, the client does not get the rest.
- An empty body is not a broken one. `x-gzip` is `gzip`. `deflate` may be raw or in the zlib format.
- An HTTP/1.0 request becomes HTTP/1.1. Trailers stay.
- Envoy's filter removes one coding; this removes all.

</details>

## With other features

| Feature | |
|---|---|
| Filters | their buffer limits count the plain size; a larger body gets `413` |
| [Retries](upstream-resilience.md) | `maxReplayBytes` counts the plain size. A body kept for retries is checked in full before the server gets any of it |
| [Mirrors](mirroring.md) | get the plain body |
| Access logs, trackers | show the request as the client sent it. `%BYTES_RECEIVED%` counts compressed bytes |
| [Reverse tunnels](reverse-tunnels.md) | decompress at the relay or at the agent. A relay then sends plain bodies through the tunnel |

Responses are not decompressed. To compress them, see [Response compression](compression.md).

## Stats

`request_decompressor.` with `decompressed`, `not_decompressed`, `malformed`, `too_large`, `total_compressed_bytes` and
`total_uncompressed_bytes` ([all stats](../reference/stats.md)).
