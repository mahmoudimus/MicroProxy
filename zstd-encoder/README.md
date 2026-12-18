# zstd-encoder

A pure-Java [Zstandard](https://datatracker.ietf.org/doc/html/rfc8878) encoder for JDK 21 and newer: no
dependencies, no `Unsafe`, no native code. It was written from RFC 8878 for [MicroProxy](../README.md), which
uses it to send `Content-Encoding: zstd` bodies, and it has no dependency on the proxy, so it can live on its
own. Its counterpart is [`zstd-decoder`](../zstd-decoder/README.md).

```java
byte[] compressed = ZstdCompressor.create().compress(data);

try (ZstdOutputStream out = ZstdCompressor.withWindowBits(18).outputStream(socket.getOutputStream())) {
    out.write(first);
    out.flush();    // the other side can decode everything up to here
    out.write(second);
}
```

## What it does

- **One level.** It finds repeats as the reference encoder does at its default level 3 (two hash tables, and
  the first match is taken), and writes each block with whichever tables take the fewest bits: new, predefined
  or the last ones, for literals and for sequences. Blocks that do not get smaller are stored as they are.
- **Streaming.** `ZstdOutputStream` keeps at most one block (128 KiB) back. `flush()` ends the block, and
  `finish()` ends the frame and leaves the underlying stream open. Small blocks can use the tables and the
  data of earlier ones, so flushing costs little.
- **Windows** of 1 KiB to 8 MiB (`withWindowBits`, 10 to 23), 2 MiB by default. 8 MiB is the most that a
  `zstd` content coding may use ([RFC 9659](https://datatracker.ietf.org/doc/html/rfc9659)).
- **Frame headers.** `compress` writes the length of the data. A stream does not know it and writes the window.

Not supported: dictionaries, content checksums (the reference library leaves them out by default too, though
its command writes them), other levels and threads.

## Memory

A stream takes memory as its frame grows, up to twice the window plus one block (at most 128 KiB), two hash
tables, and the buffers of one block. Each table has a quarter as many entries as the window has bytes, of 4
bytes each, and at most 131,072. With a window of 256 KiB (18 bits) that is 640 KiB of data and 512 KiB of
tables. Nothing is kept outside the heap, so an abandoned stream needs no clean-up.

## Size and speed

Bytes after compression and MB/s on one core, in pieces of 16 KiB that are each flushed, as a proxy sends
them (JDK 21, x86-64; other machines and data differ):

| data | bytes | 18-bit window | 21-bit window | `Deflater` level 6 | `Deflater` level 1 |
|---|---|---|---|---|---|
| a Java source file | 499,554 | 121,064, 170 MB/s | 119,270, 159 MB/s | 115,580, 45 MB/s | 148,692, 132 MB/s |
| Markdown documents | 1,237,340 | 418,431, 128 MB/s | 405,861, 125 MB/s | 416,400, 31 MB/s | 496,697, 101 MB/s |
| Java class files | 5,239,512 | 1,800,827, 125 MB/s | 1,737,917, 128 MB/s | 1,867,219, 38 MB/s | 2,105,578, 85 MB/s |
| a JSON document | 24,409 | 5,705, 143 MB/s | 5,705, 143 MB/s | 5,562, 88 MB/s | 6,215, 213 MB/s |

## Tests

- `RoundTripTest` reads everything back with `zstd-decoder`: text, noise, runs, skewed bytes and mixtures of them
  from 0 bytes to 5 MB, in windows from 1 KiB to 8 MiB, whole and as streams. A stream that is flushed at random
  has to decode up to every flush.
- `ReferenceDecoderTest` reads the same data back with the `zstd` command, when it is installed.
- `FrameTest` covers the headers, the limits of the window, the stream API and the memory kept.

## License

Apache License 2.0.
