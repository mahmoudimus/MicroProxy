package io.github.mahmoudimus.zstd.encoder;

import java.io.IOException;
import java.io.OutputStream;
import java.util.Objects;

/**
 * Compresses what is written to it into one Zstandard frame. A block of up to 128 KiB is kept until it is
 * full; {@link #flush} ends it early, so that everything written so far can be decoded, which costs 3 bytes
 * and some of the compression. {@link #close}, or {@link #finish}, ends the frame.
 */
public final class ZstdOutputStream extends OutputStream {

    private static final int KEPT = 64 << 10;

    private final OutputStream out;
    private final FrameEncoder encoder;
    private boolean finished;
    private boolean closed;

    /**
     * Encodes with the default window.
     *
     * @param out where the frame goes; closing this stream also closes it
     */
    public ZstdOutputStream(OutputStream out) {
        this(out, ZstdCompressor.DEFAULT_WINDOW_BITS);
    }

    ZstdOutputStream(OutputStream out, int windowBits) {
        this.out = Objects.requireNonNull(out);
        this.encoder = new FrameEncoder(windowBits, -1, new Output(256));
    }

    @Override
    public void write(int b) throws IOException {
        write(new byte[] {(byte) b}, 0, 1);
    }

    @Override
    public void write(byte[] b, int off, int len) throws IOException {
        Objects.checkFromIndexSize(off, len, b.length);
        if (finished) throw new IOException("the frame has ended");
        while (len > 0) {
            // (A block at a time, so as not to keep what can go on.)
            int n = Math.min(len, BlockEncoder.MAX_BLOCK);
            encoder.write(b, off, n);
            if (encoder.out.size >= KEPT) drain();
            off += n;
            len -= n;
        }
    }

    /**
     * Writes out everything written so far, and flushes the stream it goes to. Once closed, it does
     * nothing: the stream it went to is closed.
     *
     * @throws IOException if that stream fails
     */
    @Override
    public void flush() throws IOException {
        if (closed) return;
        if (!finished) encoder.flush();
        drain();
        out.flush();
    }

    /**
     * Ends the frame and leaves the stream it goes to open. Nothing more may be written.
     *
     * @throws IOException if that stream fails
     */
    public void finish() throws IOException {
        if (!finished) {
            finished = true;
            encoder.end();
        }
        drain();
    }

    private void drain() throws IOException {
        int size = encoder.out.size;
        encoder.out.size = 0;
        out.write(encoder.out.bytes, 0, size);
    }

    /**
     * Ends the frame and closes the stream it goes to.
     *
     * @throws IOException if that stream fails
     */
    @Override
    public void close() throws IOException {
        if (closed) return;
        closed = true;
        try (out) {
            finish();
        }
    }
}
