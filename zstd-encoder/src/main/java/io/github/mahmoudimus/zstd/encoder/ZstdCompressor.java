package io.github.mahmoudimus.zstd.encoder;

import java.io.OutputStream;

/**
 * Encodes data as Zstandard frames (RFC 8878). Instances are immutable and thread-safe; the streams they
 * create are not.
 *
 * <pre>{@code
 * byte[] compressed = ZstdCompressor.create().compress(data);
 * try (OutputStream out = ZstdCompressor.create().outputStream(socketOut)) { ... }
 * }</pre>
 *
 * <p>There is one level, about the reference encoder's level 3 in method and a little behind it in
 * size. Frames have no checksum and no dictionary.
 */
public final class ZstdCompressor {

    /** The default window, 2 MiB. */
    public static final int DEFAULT_WINDOW_BITS = 21;

    /** The smallest window the format has, 1 KiB. */
    public static final int MIN_WINDOW_BITS = 10;

    /** The largest window, 8 MiB: what every decoder has to take, and the most in a content coding (RFC 9659). */
    public static final int MAX_WINDOW_BITS = 23;

    private static final ZstdCompressor DEFAULT = new ZstdCompressor(DEFAULT_WINDOW_BITS);

    private final int windowBits;

    private ZstdCompressor(int windowBits) {
        this.windowBits = windowBits;
    }

    /**
     * Returns a compressor with the default window.
     *
     * @return the shared, immutable default compressor
     */
    public static ZstdCompressor create() {
        return DEFAULT;
    }

    /**
     * Returns a compressor whose frames repeat data from at most {@code 1 << windowBits} bytes back. Both
     * sides keep that much: an encoder up to twice the window, and up to 1 MiB of tables.
     *
     * @param windowBits the window's size as a power of two, {@link #MIN_WINDOW_BITS} to {@link #MAX_WINDOW_BITS}
     * @return a compressor
     * @throws IllegalArgumentException if it is out of range
     */
    public static ZstdCompressor withWindowBits(int windowBits) {
        if (windowBits < MIN_WINDOW_BITS || windowBits > MAX_WINDOW_BITS) {
            throw new IllegalArgumentException("windowBits must be " + MIN_WINDOW_BITS + " to " + MAX_WINDOW_BITS + ": "
                    + windowBits);
        }
        return new ZstdCompressor(windowBits);
    }

    /** {@return the window's size as a power of two} */
    public int windowBits() {
        return windowBits;
    }

    /**
     * Encodes {@code data} as one frame, which says how long the data is.
     *
     * @param data the data
     * @return the frame
     */
    public byte[] compress(byte[] data) {
        Output out = new Output(64 + data.length / 2);
        FrameEncoder encoder = new FrameEncoder(windowBits, data.length, out);
        encoder.write(data, 0, data.length);
        encoder.end();
        return java.util.Arrays.copyOf(out.bytes, out.size);
    }

    /**
     * Creates a stream that encodes what is written to it as one frame, of a length not known before.
     *
     * @param out where the frame goes; closing the returned stream also closes it
     * @return a new stream
     */
    public ZstdOutputStream outputStream(OutputStream out) {
        return new ZstdOutputStream(out, windowBits);
    }
}
