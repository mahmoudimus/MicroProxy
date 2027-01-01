package org.microproxy.impl;

import io.github.mahmoudimus.zstd.ZstdDecompressor;
import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.PushbackInputStream;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.Semaphore;
import java.util.concurrent.SynchronousQueue;
import java.util.zip.CRC32;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;
import org.microproxy.RequestDecompression;
import org.microproxy.http.DefaultHttpContent;
import org.microproxy.http.DefaultLastHttpContent;
import org.microproxy.http.HttpBodies;
import org.microproxy.http.HttpContent;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpUtil;
import org.microproxy.thirdparty.jaybrotli.BrotliException;
import org.microproxy.thirdparty.jaybrotli.Decoder;
import org.microproxy.thirdparty.jaybrotli.config.DecoderOptions;
import org.microproxy.thirdparty.jaybrotli.config.Limits;
import org.microproxy.thirdparty.jaybrotli.config.TrailingData;

/**
 * A request body with its content codings removed ({@link RequestDecompression}). Nothing is read ahead of
 * what is asked for but a buffer of compressed bytes, so what is held is the decoders' windows (32 KiB for {@code
 * gzip} and {@code deflate}, up to 16 MiB for {@code br}, 8 MiB for {@code zstd}), whatever the body is made of.
 *
 * <p>A body ends where its coding does: one cut short, one with anything after it (but another {@code gzip}
 * member or {@code zstd} frame) and one whose checksum is wrong are malformed. So is raw {@code deflate} that starts
 * as zlib's format does, with bits set where every encoder leaves zeros. One without any bytes is empty.
 */
final class DecompressedBody implements MessageBody {

    private static final int PIECE = 16 << 10;
    /** What {@code zstd}'s decoder holds from its start, before any window. */
    private static final int ZSTD_BUFFERS = 400 << 10;

    private final MessageBody body;
    private final RequestDecompression settings;
    private final ProtocolStats.RequestDecompressorStats stats;
    private final Source source = new Source();
    /** The body after the last of its codings. */
    private final InputStream decoded;
    private long produced;
    /** What the decoders hold is taken from it, until {@link #close}; null for no limit. */
    private final HeldBytes.Share held = HeldBytes.currentOrNone();
    private long taken;
    private boolean ended;
    private boolean lastSent;
    private boolean settled;
    private IOException failure;

    private DecompressedBody(MessageBody body, List<String> codings, RequestDecompression settings,
            ProtocolStats.RequestDecompressorStats stats) {
        this.body = body;
        this.settings = settings;
        this.stats = stats;
        InputStream in = new BufferedInputStream(source, 8 << 10);
        // (The coding named last was applied last.)
        for (int i = codings.size() - 1; i >= 0; i--) {
            InputStream decoder = decoder(codings.get(i), in);
            in = new Limited(decoder, codings.get(i));
            // (A decoder reads single bytes of its input, and only as much at once as is there.)
            if (i > 0) in = new BufferedInputStream(in, 8 << 10);
        }
        this.decoded = in;
    }

    /**
     * {@code body} with its codings removed, and the head of {@code request} rewritten to match; {@code body}
     * itself, and the head as it was, if it has none or is to be left alone.
     */
    static MessageBody of(MessageBody body, HttpRequest request, RequestDecompression settings,
            ProtocolStats.RequestDecompressorStats stats) {
        if (!body.hasBody()) return body;
        List<String> codings = HttpBodies.contentEncodings(request);
        if (codings.isEmpty()) return body;
        HttpHeaders headers = request.headers();
        if (codings.size() > RequestDecompression.MAX_CODINGS || !settings.codings().containsAll(codings)
                || headers.contains("Content-Range") || inAnotherTransferCoding(headers)
                || !settings.ignoreNoTransform() && noTransform(headers)) {
            stats.notDecompressed.inc();
            return body;
        }
        stats.decompressed.inc();
        headers.remove(HttpHeaderNames.CONTENT_ENCODING);
        for (String name : List.of("Content-MD5", "Digest", "Content-Digest", "Repr-Digest")) headers.remove(name);
        // As for a body that came without its length: an HTTP/1.1 server gets it chunked.
        HttpUtil.setTransferEncodingChunked(request, true);
        return new DecompressedBody(body, codings, settings, stats);
    }

    /** Whether the chunks hold the body in a transfer coding still, which would have to be taken off first. */
    static boolean inAnotherTransferCoding(HttpHeaders headers) {
        for (String coding : headers.getAllElements(HttpHeaderNames.TRANSFER_ENCODING)) {
            if (!coding.strip().equalsIgnoreCase("chunked")) return true;
        }
        return false;
    }

    private static boolean noTransform(HttpHeaders headers) {
        for (String directive : headers.getAllElements("Cache-Control")) {
            if (directive.strip().equalsIgnoreCase("no-transform")) return true;
        }
        return false;
    }

    private static InputStream decoder(String coding, InputStream in) {
        return switch (coding) {
            case "gzip", "x-gzip" -> new Inflated(in, true);
            case "deflate" -> new Inflated(in, false);
            case "br" -> new Brotli(in);
            case "zstd" -> Zstd.open(in);
            default -> throw new IllegalArgumentException(coding);
        };
    }

    /** {@return the body as it arrives} */
    MessageBody compressed() {
        return body;
    }

    @Override
    public boolean hasBody() {
        return true;
    }

    @Override
    public long declaredLength() {
        return -1;
    }

    @Override
    public boolean isDone() {
        return ended;
    }

    @Override
    public HttpContent next() throws IOException {
        if (lastSent) return null;
        byte[] piece = new byte[PIECE];
        int n = read(piece, 0, piece.length);
        if (n < 0) {
            lastSent = true;
            return new DefaultLastHttpContent(new byte[0], trailers());
        }
        return new DefaultHttpContent(n == piece.length ? piece : Arrays.copyOf(piece, n));
    }

    @Override
    public int read(byte[] dst, int off, int len) throws IOException {
        if (failure != null) throw failure;
        if (ended) return -1;
        int n;
        try {
            n = decoded.read(dst, off, len);
        } catch (IOException | RuntimeException e) {
            // The client's failure (it left, or its trailers were refused) is not the coding's.
            failure = source.failure;
            if (failure == null) {
                RequestDecodeException bad = RequestDecodeException.in(e);
                if (bad == null) bad = RequestDecodeException.malformed("the body is not valid for its Content-Encoding", e);
                // (One without room is counted there.)
                if (!bad.withoutRoom()) (bad.tooLarge() ? stats.tooLarge : stats.malformed).inc();
                failure = bad;
            }
            close();
            throw failure;
        }
        if (n < 0) {
            // (Each decoder reads its input to the end, so the trailers have arrived.)
            ended = true;
            close();
        } else {
            produced += n;
        }
        return n;
    }

    @Override
    public HttpHeaders trailers() {
        return body.trailers();
    }

    /** Waits for nothing, as {@link #hasBufferedInput()} says why: a read may wait with its buffer in hand. */
    @Override
    public void awaitInput() {}

    /** Always false: whether more comes without waiting for the client is not known before it is decoded. */
    @Override
    public boolean hasBufferedInput() {
        return false;
    }

    /** Releases the decoders and counts the bytes. No more may be read. */
    void close() {
        if (settled) return;
        settled = true;
        stats.compressedBytes.add(source.count);
        stats.uncompressedBytes.add(produced);
        try {
            decoded.close();
        } catch (IOException e) {
            // none of them throws it
        }
        if (held != null) held.give(taken);
        taken = 0;
    }

    /** The compressed body, counted. */
    private final class Source extends InputStream {
        long count;
        IOException failure;

        @Override
        public int read() throws IOException {
            byte[] one = new byte[1];
            return read(one, 0, 1) < 0 ? -1 : one[0] & 0xff;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            try {
                int n = body.read(b, off, len);
                if (n > 0) count += n;
                return n;
            } catch (IOException e) {
                failure = e;
                throw e;
            }
        }
    }

    /** What a decoder yields, up to the limits. */
    private final class Limited extends InputStream {
        private final InputStream in;
        private final String coding;
        private long total;
        /** What was taken for the decoder. */
        private long holds;

        Limited(InputStream in, String coding) {
            this.in = in;
            this.coding = coding;
        }

        /** What the decoder holds: what it has produced, up to its window. */
        private long holding() {
            return switch (coding) {
                case "br" -> Math.min(total, ((Brotli) in).window);
                // (Any later frame may have a larger window than the one before, so the largest is assumed.)
                case "zstd" -> ZSTD_BUFFERS + Math.min(total, Zstd.MAX_WINDOW);
                default -> Math.min(total, 32 << 10);
            };
        }

        @Override
        public int read() throws IOException {
            byte[] one = new byte[1];
            return read(one, 0, 1) < 0 ? -1 : one[0] & 0xff;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            int n = in.read(b, off, len);
            if (n <= 0) return n;
            total += n;
            long more = holding() - holds;
            if (held != null && more > 0) {
                if (!held.offer(more)) throw RequestDecodeException.withoutRoom(held.limit());
                holds += more;
                taken += more;
            }
            if (total > settings.maxDecompressedBytes()) throw RequestDecodeException.tooLarge(settings.maxDecompressedBytes());
            if (settings.maxRatio() > 0 && total > RequestDecompression.RATIO_FREE_BYTES
                    && (total - 1) / settings.maxRatio() >= source.count) {
                throw RequestDecodeException.tooLarge(source.count * settings.maxRatio());
            }
            return n;
        }

        @Override
        public void close() throws IOException {
            in.close();
        }
    }

    /** {@code gzip} (RFC 1952), one member after another, or {@code deflate}: zlib's format or, as some send it, raw. */
    private static final class Inflated extends InputStream {
        private final PushbackInputStream in;
        private final boolean gzip;
        private final byte[] input = new byte[4096];
        private int inputLength;
        private final CRC32 crc = new CRC32();
        /** Null between members, before the first and after the last. */
        private Inflater inflater;
        private boolean ended;

        Inflated(InputStream in, boolean gzip) {
            this.in = new PushbackInputStream(in, input.length);
            this.gzip = gzip;
        }

        @Override
        public int read() throws IOException {
            byte[] one = new byte[1];
            return read(one, 0, 1) < 0 ? -1 : one[0] & 0xff;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            while (!ended) {
                if (inflater == null && !begin()) {
                    ended = true;
                    break;
                }
                int n;
                try {
                    n = inflater.inflate(b, off, len);
                } catch (DataFormatException e) {
                    throw RequestDecodeException.malformed("the body is not valid deflate data", e);
                }
                if (n > 0) {
                    crc.update(b, off, n);
                    return n;
                }
                if (inflater.finished()) {
                    end();
                } else if (inflater.needsDictionary()) {
                    throw RequestDecodeException.malformed("the body needs a preset dictionary", null);
                } else {
                    // (No more than is there, if anything: it would wait for the rest.)
                    inputLength = in.read(input, 0, Math.clamp(in.available(), 1, input.length));
                    if (inputLength < 0) throw cutShort();
                    inflater.setInput(input, 0, inputLength);
                }
            }
            return -1;
        }

        /** Reads a header, if there is one. */
        private boolean begin() throws IOException {
            int first = in.read();
            if (first < 0) return false;
            crc.reset();
            if (!gzip) {
                int second = in.read();
                if (second >= 0) in.unread(second);
                in.unread(first);
                boolean zlib = (first & 0x0f) == 8 && (first << 8 | second) % 31 == 0;
                inflater = new Inflater(!zlib);
                return true;
            }
            crc.update(first);
            if (first != 0x1f || header() != 0x8b || header() != 8) {
                throw RequestDecodeException.malformed("the body is not gzip data", null);
            }
            int flags = header();
            if ((flags & 0xe0) != 0) throw RequestDecodeException.malformed("the body has reserved gzip flags", null);
            skip(6); // when, how and where it was made
            if ((flags & 4) != 0) skip(header() | header() << 8); // extra field
            if ((flags & 8) != 0) while (header() != 0) { } // file name
            if ((flags & 16) != 0) while (header() != 0) { } // comment
            if ((flags & 2) != 0) {
                int sum = (int) crc.getValue() & 0xffff;
                if ((one() | one() << 8) != sum) {
                    throw RequestDecodeException.malformed("the body's gzip header checksum is wrong", null);
                }
            }
            crc.reset();
            inflater = new Inflater(true);
            return true;
        }

        /** Checks what follows the compressed data. */
        private void end() throws IOException {
            int left = inflater.getRemaining();
            long size = inflater.getBytesWritten();
            in.unread(input, inputLength - left, left);
            inflater.end();
            inflater = null;
            if (gzip) {
                long sum = one() | one() << 8 | one() << 16 | (long) one() << 24;
                long length = one() | one() << 8 | one() << 16 | (long) one() << 24;
                if (sum != crc.getValue() || length != (size & 0xffffffffL)) {
                    throw RequestDecodeException.malformed("the body's gzip checksum is wrong", null);
                }
                return;
            }
            if (in.read() >= 0) throw RequestDecodeException.malformed("the body goes on after its deflate data", null);
            ended = true;
        }

        private int one() throws IOException {
            int b = in.read();
            if (b < 0) throw cutShort();
            return b;
        }

        /** A byte of a header, which the header's checksum is over. */
        private int header() throws IOException {
            int b = one();
            crc.update(b);
            return b;
        }

        private void skip(int n) throws IOException {
            for (int i = 0; i < n; i++) header();
        }

        private static RequestDecodeException cutShort() {
            return RequestDecodeException.malformed("the body's compressed data is cut short", null);
        }

        @Override
        public void close() throws IOException {
            ended = true;
            if (inflater != null) inflater.end();
            in.close();
        }
    }

    /**
     * {@code br} (RFC 7932). Its decoder hands over all that its input yields, which a few bytes can make many
     * megabytes; so it runs on a thread of its own, which waits while a piece of it is being read. That
     * thread never reads the body itself.
     */
    private static final class Brotli extends InputStream {
        /** The decoder took all of the input, or has nothing more. */
        private enum Step { MORE, END }

        private final InputStream in;
        private final SynchronousQueue<ByteBuffer> input = new SynchronousQueue<>();
        /** Pieces, {@link Step}s and a {@link Throwable}. */
        private final SynchronousQueue<Object> output = new SynchronousQueue<>();
        private final Semaphore taken = new Semaphore(0);
        private Thread thread;
        private ByteBuffer piece;
        /** The decoder has input it has not finished with. */
        private boolean decoding;
        private boolean ended;
        /** The most it holds of what it produced, which the first byte says (RFC 7932 section 9.1). */
        private int window;

        private static int window(byte first) {
            if ((first & 1) == 0) return 1 << 16;
            int bits = first >> 1 & 7;
            if (bits != 0) return 1 << 17 + bits;
            bits = first >> 4 & 7;
            // (1 is no valid value: it fails at once, or is a window as large as any.)
            return bits == 0 ? 1 << 17 : bits == 1 ? 1 << 24 : 1 << 8 + bits;
        }

        Brotli(InputStream in) {
            this.in = in;
        }

        private void decode() {
            try {
                Decoder decoder = new Decoder(DecoderOptions.defaults()
                        .withLimits(Limits.defaults().withMaxTotalOutput(Long.MAX_VALUE))
                        .withTrailingData(TrailingData.REJECT));
                decoder.onContent((data, last) -> {
                    if (!data.hasRemaining()) return;
                    try {
                        output.put(data);
                        // (The buffer is the decoder's own, and valid until this returns.)
                        taken.acquire();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        throw new BrotliException("closed", e);
                    }
                });
                while (true) {
                    ByteBuffer compressed = input.take();
                    try {
                        if (compressed.hasRemaining()) decoder.receive(compressed);
                        else decoder.close();
                    } catch (Throwable e) {
                        decoder.abort();
                        output.put(e);
                        return;
                    }
                    output.put(compressed.limit() > 0 ? Step.MORE : Step.END);
                }
            } catch (InterruptedException e) {
                // closed
            }
        }

        @Override
        public int read() throws IOException {
            byte[] one = new byte[1];
            return read(one, 0, 1) < 0 ? -1 : one[0] & 0xff;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            try {
                while (piece == null && !ended) step();
                if (piece == null) return -1;
                int n = Math.min(len, piece.remaining());
                piece.get(b, off, n);
                if (!piece.hasRemaining()) {
                    piece = null;
                    taken.release();
                }
                return n;
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new InterruptedIOException("interrupted while decompressing a request body");
            }
        }

        private void step() throws IOException, InterruptedException {
            if (!decoding) {
                byte[] chunk = new byte[8 << 10];
                int n = in.read(chunk);
                if (thread == null) {
                    if (n < 0) {
                        ended = true;
                        return;
                    }
                    if (n > 0) window = window(chunk[0]);
                    thread = Thread.ofVirtual().name("brotli-request-body").start(this::decode);
                }
                input.put(ByteBuffer.wrap(chunk, 0, Math.max(0, n)));
                decoding = true;
            }
            switch (output.take()) {
                case ByteBuffer data -> piece = data;
                case Step s -> {
                    decoding = false;
                    ended = s == Step.END;
                }
                case Throwable e -> throw RequestDecodeException.malformed("the body is not valid brotli data", e);
                default -> throw new IllegalStateException();
            }
        }

        @Override
        public void close() throws IOException {
            ended = true;
            piece = null;
            if (thread != null) thread.interrupt();
            in.close();
        }
    }

    /** Only loaded when the optional {@code zstd-decoder} module is there, which {@link HttpBodies#DECODABLE} tells. */
    private static final class Zstd {
        /** The largest window a content coding may use (RFC 9659). */
        private static final int MAX_WINDOW = 8 << 20;

        static InputStream open(InputStream in) {
            return ZstdDecompressor.builder().maxWindowSize(MAX_WINDOW).build().inputStream(in);
        }
    }
}
