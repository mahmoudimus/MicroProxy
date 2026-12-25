package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.management.HotSpotDiagnosticMXBean;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.zip.CRC32;
import java.util.zip.Deflater;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.RequestDecompression;
import org.microproxy.TestSupport;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpBodies;
import org.microproxy.http.HttpContent;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpVersion;
import org.microproxy.http.LastHttpContent;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.thirdparty.jaybrotli.Encoder;
import org.microproxy.thirdparty.jaybrotli.config.EncoderOptions;

/** The decoders of request bodies: what they yield, whatever pieces it comes in, and what they refuse. */
class DecompressedBodyTest {

    private final ProtocolStats.RequestDecompressorStats stats = new ProtocolStats.RequestDecompressorStats(StatsRegistry.builder().build());

    /** A body that arrives in pieces of {@code piece} bytes, then fails with {@code failure} or ends. */
    private static final class Arriving implements MessageBody {
        final byte[] data;
        final int piece;
        IOException failure;
        int at;
        int reads;

        Arriving(byte[] data, int piece) {
            this.data = data;
            this.piece = piece;
        }

        @Override
        public boolean hasBody() {
            return true;
        }

        @Override
        public long declaredLength() {
            return data.length;
        }

        @Override
        public boolean isDone() {
            return at == data.length;
        }

        @Override
        public HttpContent next() {
            throw new AssertionError("read as bytes");
        }

        @Override
        public int read(byte[] dst, int off, int len) throws IOException {
            reads++;
            if (at == data.length) {
                if (failure != null) throw failure;
                return -1;
            }
            int n = Math.min(Math.min(len, piece), data.length - at);
            System.arraycopy(data, at, dst, off, n);
            at += n;
            return n;
        }

        @Override
        public void awaitInput() {}

        @Override
        public HttpHeaders trailers() {
            HttpHeaders trailers = new HttpHeaders();
            if (at == data.length) trailers.add("x-trailer", "1");
            return trailers;
        }

        @Override
        public boolean hasBufferedInput() {
            return at < data.length;
        }
    }

    private static HttpRequest request(String... headers) {
        HttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.POST, "/");
        for (int i = 0; i < headers.length; i += 2) request.headers().add(headers[i], headers[i + 1]);
        return request;
    }

    private MessageBody body(String codings, MessageBody body, RequestDecompression settings) {
        return DecompressedBody.of(body, request("Content-Encoding", codings), settings, stats);
    }

    private byte[] decode(String codings, byte[] data, int piece) throws IOException {
        return read(body(codings, new Arriving(data, piece), RequestDecompression.create()), 1000);
    }

    private static byte[] read(MessageBody body, int size) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[size + 1];
        int n;
        while ((n = body.read(buf, 1, size)) >= 0) out.write(buf, 1, n);
        assertEquals(-1, body.read(buf, 0, size), "ended for good");
        assertTrue(body.isDone());
        return out.toByteArray();
    }

    // ---- what is sent ---------------------------------------------------------------------------------

    private static byte[] plain(int size) {
        byte[] data = new byte[size];
        Random random = new Random(93);
        // Runs, repeats and noise.
        for (int i = 0; i < size; i++) data[i] = (byte) (i % 5000 < 2500 ? random.nextInt() : i % 5000 < 4000 ? 'a' : data[i - 3000]);
        return data;
    }

    private static byte[] encode(String coding, byte[] data) {
        try {
            return switch (coding) {
                case "zstd" -> zstdRaw(data);
                case "raw" -> {
                    Deflater deflater = new Deflater(9, true);
                    deflater.setInput(data);
                    deflater.finish();
                    byte[] out = new byte[data.length + 100];
                    int n = deflater.deflate(out);
                    deflater.end();
                    yield Arrays.copyOf(out, n);
                }
                default -> HttpBodies.encode(coding, data);
            };
        } catch (IOException e) {
            throw new AssertionError(e);
        }
    }

    /** A {@code zstd} frame of blocks that are not compressed. (There is no encoder.) */
    private static byte[] zstdRaw(byte[] data) {
        ByteBuffer out = ByteBuffer.allocate(data.length + 100).order(ByteOrder.LITTLE_ENDIAN);
        out.putInt(0xFD2FB528).put((byte) 0xA0).putInt(data.length);
        int at = 0;
        do {
            int n = Math.min(100_000, data.length - at);
            int header = n << 3 | (at + n == data.length ? 1 : 0);
            out.put((byte) header).put((byte) (header >> 8)).put((byte) (header >> 16)).put(data, at, n);
            at += n;
        } while (at < data.length);
        return Arrays.copyOf(out.array(), out.position());
    }

    /** A {@code zstd} frame of {@code blocks} blocks of 128 KiB of one byte, with a window of {@code 1 << log} bytes. */
    private static byte[] zstdRuns(int blocks, int log) {
        ByteBuffer out = ByteBuffer.allocate(6 + 4 * blocks).order(ByteOrder.LITTLE_ENDIAN);
        out.putInt(0xFD2FB528).put((byte) 0).put((byte) (log - 10 << 3));
        for (int i = 1; i <= blocks; i++) {
            int header = (128 << 10) << 3 | 1 << 1 | (i == blocks ? 1 : 0);
            out.put((byte) header).put((byte) (header >> 8)).put((byte) (header >> 16)).put((byte) 'z');
        }
        return out.array();
    }

    /** {@code size} zeros as {@code br}: a few bytes for each 16 MiB. */
    private static byte[] brotliZeros(int size) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Encoder encoder = new Encoder().onCompressed(b -> {
            while (b.hasRemaining()) out.write(b.get());
        });
        byte[] zeros = new byte[1 << 20];
        for (int left = size; left > 0; left -= zeros.length) {
            encoder.receive(ByteBuffer.wrap(zeros, 0, Math.min(left, zeros.length)));
        }
        encoder.close();
        return out.toByteArray();
    }

    // ---- decoding ------------------------------------------------------------------------------------

    @ParameterizedTest
    @ValueSource(strings = {"gzip", "x-gzip", "deflate", "raw", "br", "zstd"})
    void everyCodingIsDecodedInWhateverPiecesItArrives(String coding) throws Exception {
        String name = coding.equals("raw") ? "deflate" : coding;
        for (int size : new int[] {0, 1, 100, 70_000, 400_000}) {
            byte[] data = plain(size);
            byte[] encoded = encode(coding, data);
            for (int piece : size > 1000 ? new int[] {1000, 1 << 20} : new int[] {1, 2, 1 << 20}) {
                assertArrayEquals(data, decode(name, encoded, piece), size + " in " + piece);
            }
        }
    }

    @Test
    void codingsAreRemovedFromTheLast() throws Exception {
        byte[] data = plain(100_000);
        byte[] encoded = encode("zstd", encode("br", encode("gzip", data)));
        assertArrayEquals(data, decode("GZIP, br,identity, zstd", encoded, 5000));
    }

    @Test
    void aBodyWithoutBytesIsEmpty() throws Exception {
        for (String coding : HttpBodies.DECODABLE) assertEquals(0, decode(coding, new byte[0], 1).length, coding);
    }

    @Test
    void gzipMembersAndZstdFramesFollowEachOther() throws Exception {
        for (String coding : List.of("gzip", "zstd")) {
            byte[] one = encode(coding, "one ".getBytes(StandardCharsets.US_ASCII));
            byte[] two = encode(coding, "two".getBytes(StandardCharsets.US_ASCII));
            for (int piece : new int[] {1, one.length, 1000}) {
                assertEquals("one two", new String(decode(coding, concat(one, two), piece), StandardCharsets.US_ASCII), coding);
            }
        }
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] both = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, both, a.length, b.length);
        return both;
    }

    /** A member with the fields of {@code flags} in its header. */
    private static byte[] gzipWith(int flags) {
        byte[] plain = encode("gzip", "fields".getBytes(StandardCharsets.US_ASCII));
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(plain, 0, 10);
        if ((flags & 4) != 0) out.writeBytes(new byte[] {3, 0, 1, 2, 3});
        if ((flags & 8) != 0) out.writeBytes("name\0".getBytes(StandardCharsets.US_ASCII));
        if ((flags & 16) != 0) out.writeBytes("comment\0".getBytes(StandardCharsets.US_ASCII));
        byte[] header = out.toByteArray();
        header[3] = (byte) flags;
        out.reset();
        out.writeBytes(header);
        if ((flags & 2) != 0) {
            CRC32 crc = new CRC32();
            crc.update(header);
            out.write((int) crc.getValue());
            out.write((int) crc.getValue() >> 8);
        }
        out.write(plain, 10, plain.length - 10);
        return out.toByteArray();
    }

    @Test
    void gzipHeadersMayHaveMoreFields() throws Exception {
        for (int flags = 0; flags < 32; flags++) {
            assertEquals("fields", new String(decode("gzip", gzipWith(flags), 1), StandardCharsets.US_ASCII), "flags " + flags);
        }
        int[] reserved = {32, 64, 128};
        for (int flags : reserved) assertMalformed("gzip", gzipWith(flags));
        // The checksum of the header, in its last two bytes.
        for (int flags = 2; flags < 32; flags++) {
            if ((flags & 2) == 0) continue;
            byte[] member = gzipWith(flags);
            int end = member.length - (encode("gzip", "fields".getBytes(StandardCharsets.US_ASCII)).length - 10);
            for (int at : new int[] {4, end - 2, end - 1}) {
                byte[] changed = member.clone();
                changed[at] ^= 1;
                assertMalformed("gzip", changed);
            }
        }
    }

    // ---- what is refused -----------------------------------------------------------------------------

    private RequestDecodeException assertMalformed(String coding, byte[] data) {
        long before = stats.malformed.value();
        MessageBody body = body(coding, new Arriving(data, 7), RequestDecompression.create());
        RequestDecodeException e = assertThrows(RequestDecodeException.class, () -> read(body, 100), coding);
        assertFalse(e.tooLarge());
        assertFalse(body.isDone());
        assertSame(e, assertThrows(IOException.class, () -> body.read(new byte[1], 0, 1)), "it stays failed");
        assertEquals(before + 1, stats.malformed.value());
        return e;
    }

    @ParameterizedTest
    @ValueSource(strings = {"gzip", "deflate", "raw", "br", "zstd"})
    void aBodyCutShortOrWithMoreAfterItIsMalformed(String coding) {
        String name = coding.equals("raw") ? "deflate" : coding;
        byte[] encoded = encode(coding, plain(300));
        for (int length = 1; length < encoded.length; length++) assertMalformed(name, Arrays.copyOf(encoded, length));
        assertMalformed(name, concat(encoded, new byte[] {0}));
        assertMalformed(name, concat(encoded, "more than that".getBytes(StandardCharsets.US_ASCII)));
    }

    @Test
    void whatIsNotInTheCodingIsMalformed() {
        for (String coding : HttpBodies.DECODABLE) {
            assertMalformed(coding, "{\"plain\": \"text\"}".getBytes(StandardCharsets.US_ASCII));
        }
        byte[] gzip = encode("gzip", plain(300));
        for (int at : new int[] {0, 1, 2, gzip.length - 1, gzip.length - 4, gzip.length - 5, gzip.length - 8}) {
            byte[] changed = gzip.clone();
            changed[at] ^= 0x10;
            assertMalformed("gzip", changed);
        }
        byte[] out = new byte[100];
        Deflater deflater = new Deflater();
        deflater.setDictionary("plain text".getBytes(StandardCharsets.US_ASCII));
        deflater.setInput("plain text".getBytes(StandardCharsets.US_ASCII));
        deflater.finish();
        int n = deflater.deflate(out);
        deflater.end();
        assertEquals("the body needs a preset dictionary", assertMalformed("deflate", Arrays.copyOf(out, n)).getMessage());
    }

    private RequestDecodeException tooLarge(String codings, byte[] data, RequestDecompression settings) {
        long before = stats.tooLarge.value();
        MessageBody body = body(codings, new Arriving(data, 100), settings);
        RequestDecodeException e = assertThrows(RequestDecodeException.class, () -> read(body, 5000), codings);
        assertTrue(e.tooLarge(), e.getMessage());
        assertEquals(before + 1, stats.tooLarge.value());
        return e;
    }

    @Test
    void theSizeIsLimitedToTheByte() throws Exception {
        byte[] data = plain(50_000);
        for (String coding : List.of("gzip", "deflate", "br", "zstd")) {
            byte[] encoded = encode(coding, data);
            RequestDecompression exact = RequestDecompression.builder().maxDecompressedBytes(50_000).build();
            assertEquals(50_000, read(body(coding, new Arriving(encoded, 1000), exact), 5000).length);
            assertEquals(49_999, tooLarge(coding, encoded,
                    RequestDecompression.builder().maxDecompressedBytes(49_999).build()).limit());
        }
    }

    @Test
    void theRatioIsLimitedAfterTheFirstBytes() throws Exception {
        RequestDecompression tenfold = RequestDecompression.builder().maxRatio(10).build();
        byte[] free = encode("gzip", new byte[RequestDecompression.RATIO_FREE_BYTES]);
        assertEquals(RequestDecompression.RATIO_FREE_BYTES, read(body("gzip", new Arriving(free, 100), tenfold), 5000).length);
        tooLarge("gzip", encode("gzip", new byte[RequestDecompression.RATIO_FREE_BYTES + 5000]), tenfold);
        tooLarge("zstd", zstdRuns(10, 17), tenfold);
        tooLarge("br", brotliZeros(1 << 20), tenfold);
        // 3 to 1, and more than ten times the free bytes
        byte[] data = plain(1_000_000);
        byte[] encoded = encode("gzip", data);
        assertArrayEquals(data, read(body("gzip", new Arriving(encoded, 1000), tenfold), 5000));
        // Without the limit, any.
        RequestDecompression any = RequestDecompression.builder().maxRatio(0).build();
        assertEquals(10 * (128 << 10), read(body("zstd", new Arriving(zstdRuns(10, 17), 1000), any), 5000).length);
    }

    /** What one coding yields for the next is limited too, or little could come of a lot of work. */
    @Test
    void theLimitsHoldBetweenCodings() {
        // Empty stored blocks: five bytes each, which yield nothing.
        byte[] blocks = new byte[5 * 200_000 + 2];
        for (int i = 0; i + 5 < blocks.length; i += 5) {
            blocks[i + 3] = (byte) 0xff;
            blocks[i + 4] = (byte) 0xff;
        }
        blocks[blocks.length - 2] = 3; // the last block, empty too
        byte[] outer = encode("gzip", blocks);
        assertTrue(outer.length < blocks.length / 100, "compresses to " + outer.length);
        tooLarge("deflate, gzip", outer, RequestDecompression.create());
        tooLarge("deflate, gzip", outer, RequestDecompression.builder().maxRatio(0).maxDecompressedBytes(500_000).build());
    }

    /** Half a gigabyte of zeros in a few kilobytes is decoded only as far as it is read. */
    @Test
    void aBombIsDecodedNoFurtherThanItIsRead() throws Exception {
        byte[] bomb = brotliZeros(512 << 20);
        assertTrue(bomb.length < 200_000, "compresses to " + bomb.length);
        RequestDecompression any = RequestDecompression.builder().maxRatio(0).maxDecompressedBytes(Long.MAX_VALUE).build();
        MessageBody body = body("br", new Arriving(bomb, bomb.length), any);
        byte[] buf = new byte[64 << 10];
        long total = 0;
        int n;
        while ((n = body.read(buf, 0, buf.length)) >= 0) {
            for (int i = 0; i < n; i += 4096) assertEquals(0, buf[i]);
            total += n;
        }
        assertEquals(512L << 20, total);
    }

    /** The decoder goes on in its own thread, but not before what it yielded was copied: it uses the space again. */
    @Test
    void whatIsYieldedIsCopiedBeforeTheDecoderGoesOn() throws Exception {
        byte[] data = plain(4 << 20);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        // With the smallest window the space is used again soonest.
        Encoder encoder = new Encoder(EncoderOptions.defaults().withWindowBits(10)).onCompressed(b -> {
            while (b.hasRemaining()) out.write(b.get());
        });
        encoder.receive(ByteBuffer.wrap(data));
        encoder.close();
        assertArrayEquals(data, read(body("br", new Arriving(out.toByteArray(), 1 << 20), RequestDecompression.create()), 100));
    }

    @Test
    void zstdWindowsAreAsLargeAsAContentCodingMayUse() throws Exception {
        RequestDecompression any = RequestDecompression.builder().maxRatio(0).build();
        assertEquals(128 << 10, read(body("zstd", new Arriving(zstdRuns(1, 23), 100), any), 5000).length);
        assertMalformed("zstd", zstdRuns(1, 24));
    }

    @Test
    void theRatioIsLimitedToTheByte() throws Exception {
        RequestDecompression settings = RequestDecompression.builder().maxRatio(10_000).build();
        byte[] most = zstdRun(100_000);
        assertEquals(10, most.length);
        assertEquals(100_000, read(body("zstd", new Arriving(most, 100), settings), 5000).length);
        assertEquals(100_000, tooLarge("zstd", zstdRun(100_001), settings).limit());
    }

    /** A {@code zstd} frame of one block that repeats a byte {@code size} times: ten bytes. */
    private static byte[] zstdRun(int size) {
        byte[] frame = zstdRuns(1, 17);
        int header = size << 3 | 1 << 1 | 1;
        frame[6] = (byte) header;
        frame[7] = (byte) (header >> 8);
        frame[8] = (byte) (header >> 16);
        return frame;
    }

    // ---- what several codings cost -------------------------------------------------------------------

    /** The names of the virtual threads of brotli decoders that are still there. */
    private static int brotliThreads(Path dir) {
        try {
            Path file = dir.resolve("threads-" + System.nanoTime());
            ManagementFactory.getPlatformMXBean(HotSpotDiagnosticMXBean.class)
                    .dumpThreads(file.toString(), HotSpotDiagnosticMXBean.ThreadDumpFormat.TEXT_PLAIN);
            return (int) Files.readAllLines(file).stream().filter(line -> line.contains("\"brotli-request-body\"")).count();
        } catch (IOException e) {
            throw new AssertionError(e);
        }
    }

    @Test
    void everyDecoderIsReleasedHoweverTheBodyEnds(@TempDir Path dir) throws Exception {
        byte[] data = plain(100_000);
        for (String codings : List.of("br", "gzip, br", "deflate, br", "br, br", "zstd, br", "br, gzip", "br, br, br")) {
            int before = brotliThreads(dir);
            byte[] encoded = data;
            for (String coding : codings.split(", ")) encoded = encode(coding, encoded);
            assertArrayEquals(data, decode(codings, encoded, 1000), codings);
            // Cut short, and left by a client before its end.
            MessageBody cut = body(codings, new Arriving(Arrays.copyOf(encoded, encoded.length - 10), 1000), RequestDecompression.create());
            assertThrows(RequestDecodeException.class, () -> read(cut, 1000), codings);
            DecompressedBody left = (DecompressedBody) body(codings, new Arriving(encoded, 1000), RequestDecompression.create());
            assertTrue(left.read(new byte[100], 0, 100) > 0);
            assertTrue(brotliThreads(dir) > before, "seen while it decodes: " + codings);
            left.close();
            TestSupport.eventually("the threads to end: " + codings, () -> brotliThreads(dir) <= before);
        }
    }

    /** What one coding yields is read by the next in pieces: a byte at a time, this takes over a hundred times as long. */
    @Test
    void whatLiesBetweenCodingsIsReadInPieces() {
        byte[] blocks = new byte[5 * (12 << 20) + 2]; // empty stored blocks, as of 60 MiB
        for (int i = 0; i + 5 < blocks.length; i += 5) blocks[i + 3] = blocks[i + 4] = (byte) 0xff;
        blocks[blocks.length - 2] = 3;
        byte[] encoded = encode("gzip", blocks);
        RequestDecompression any = RequestDecompression.builder().maxRatio(0).build();
        assertTimeoutPreemptively(Duration.ofSeconds(5), () -> assertEquals(0,
                read(body("deflate, gzip", new Arriving(encoded, 1 << 20), any), 5000).length));
    }

    // ---- the client's own failures --------------------------------------------------------------------

    @Test
    void theClientsFailureIsPassedOnAsItIs() {
        for (String coding : HttpBodies.DECODABLE) {
            Arriving arriving = new Arriving(Arrays.copyOf(encode(coding, plain(300)), 20), 1000);
            arriving.failure = new SocketTimeoutException("slow");
            MessageBody body = body(coding, arriving, RequestDecompression.create());
            assertSame(arriving.failure, assertThrows(IOException.class, () -> read(body, 100)), coding);
            assertEquals(0, stats.malformed.value());
        }
    }

    // ---- the message ---------------------------------------------------------------------------------

    @Test
    void piecesEndWithTheTrailers() throws Exception {
        byte[] data = plain(40_000);
        Arriving arriving = new Arriving(encode("gzip", data), 1000);
        MessageBody body = body("gzip", arriving, RequestDecompression.create());
        assertEquals(0, arriving.reads, "nothing is read before it is asked for");
        assertTrue(body.hasBody());
        assertFalse(body.hasBufferedInput());
        assertEquals(-1, body.declaredLength());
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        HttpContent piece;
        while (!((piece = body.next()) instanceof LastHttpContent)) {
            assertTrue(piece.contentLength() > 0);
            out.writeBytes(piece.content());
        }
        assertArrayEquals(data, out.toByteArray());
        assertEquals("1", assertInstanceOf(LastHttpContent.class, piece).trailingHeaders().get("x-trailer"));
        assertNull(body.next());
        assertEquals(1, stats.decompressed.value());
        assertEquals(arriving.data.length, stats.compressedBytes.value());
        assertEquals(40_000, stats.uncompressedBytes.value());
    }

    @Test
    void theHeadIsThatOfAPlainBodyOfUnknownLength() {
        HttpRequest request = request("Content-Encoding", "gzip", "Content-Length", "9", "Content-MD5", "a", "Digest", "a",
                "Content-Digest", "a", "Repr-Digest", "a", "Content-Type", "text/plain");
        DecompressedBody.of(new Arriving(new byte[9], 9), request, RequestDecompression.create(), stats);
        assertEquals(2, request.headers().size(), request.headers().toString());
        assertEquals("chunked", request.headers().get("Transfer-Encoding"));
        assertEquals("text/plain", request.headers().get("Content-Type"));
        // Chunked already: once is enough.
        HttpRequest chunked = request("Transfer-Encoding", "chunked", "Content-Encoding", "gzip");
        DecompressedBody.of(new Arriving(new byte[9], 9), chunked, RequestDecompression.create(), stats);
        assertEquals(List.of("chunked"), chunked.headers().getAll("Transfer-Encoding"));
    }

    @Test
    void otherBodiesAreLeftAlone() {
        Map<HttpRequest, Integer> left = new LinkedHashMap<>();
        left.put(request(), 0);
        left.put(request("Content-Encoding", "identity"), 0);
        left.put(request("Content-Encoding", "gzip, dcz"), 1);
        left.put(request("Content-Encoding", "aes128gcm"), 1);
        left.put(request("Content-Encoding", "gzip, gzip, gzip, gzip"), 1);
        left.put(request("Content-Encoding", "gzip", "Content-Range", "bytes 0-9/20"), 1);
        left.put(request("Content-Encoding", "gzip", "Cache-Control", "max-age=0, No-Transform"), 1);
        left.put(request("Content-Encoding", "br"), 1);
        // The body is in a transfer coding still, which is not taken off.
        left.put(request("Content-Encoding", "gzip", "Transfer-Encoding", "gzip, chunked"), 1);
        left.put(request("Content-Encoding", "gzip", "Transfer-Encoding", "x-any", "Transfer-Encoding", "chunked"), 1);
        RequestDecompression settings = RequestDecompression.builder().codings("gzip").build();
        left.forEach((request, counted) -> {
            String before = request.headers().toString();
            long notBefore = stats.notDecompressed.value();
            MessageBody body = new Arriving(new byte[9], 9);
            assertSame(body, DecompressedBody.of(body, request, settings, stats), before);
            assertEquals(before, request.headers().toString());
            assertEquals(notBefore + counted, stats.notDecompressed.value(), before);
        });
        assertEquals(0, stats.decompressed.value());
        RequestDecompression any = RequestDecompression.builder().codings("gzip").ignoreNoTransform(true).build();
        for (String coding : List.of("gzip", "x-gzip", "gzip, gzip, gzip")) {
            HttpRequest request = request("Content-Encoding", coding, "Cache-Control", "no-transform");
            assertInstanceOf(DecompressedBody.class, DecompressedBody.of(new Arriving(new byte[9], 9), request, any, stats));
        }
    }

    @Test
    void settingsAreChecked() {
        for (String bad : List.of("compress", "", "identity")) {
            assertThrows(IllegalArgumentException.class, () -> RequestDecompression.builder().codings(bad), bad);
        }
        assertThrows(IllegalArgumentException.class, () -> RequestDecompression.builder().codings());
        assertThrows(IllegalArgumentException.class, () -> RequestDecompression.builder().maxDecompressedBytes(0));
        assertThrows(IllegalArgumentException.class, () -> RequestDecompression.builder().maxRatio(-1));
        RequestDecompression settings = RequestDecompression.builder().codings("br").maxRatio(7).maxDecompressedBytes(8)
                .ignoreNoTransform(true).build();
        assertEquals(settings.toString(), settings.toBuilder().build().toString());
        assertEquals("RequestDecompression[maxDecompressedBytes=8, maxRatio=7, codings=[br], ignoreNoTransform=true]",
                settings.toString());
    }
}
