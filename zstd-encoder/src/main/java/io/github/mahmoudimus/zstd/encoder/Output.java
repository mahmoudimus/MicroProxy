package io.github.mahmoudimus.zstd.encoder;

import java.util.Arrays;

/** Bytes written so far. */
final class Output {
    /** (A JVM may not make an array of a few elements more.) */
    private static final int LONGEST = Integer.MAX_VALUE - 8;

    byte[] bytes;
    int size;

    Output(int capacity) {
        bytes = new byte[capacity];
    }

    /** {@return {@link #bytes} with room for {@code n} more} */
    byte[] reserve(int n) {
        if (n > bytes.length - size) bytes = Arrays.copyOf(bytes, grown(size, n));
        return bytes;
    }

    /**
     * The length to grow to from {@code size} bytes, for {@code n} more: by half at least, so that few are
     * copied often, up to the longest array there is.
     */
    static int grown(int size, int n) {
        long needed = (long) size + n;
        if (needed > LONGEST) throw new OutOfMemoryError("more compressed data than an array holds");
        return (int) Math.clamp(size + (long) (size >> 1), needed, LONGEST);
    }

    void write(byte[] from, int n) {
        System.arraycopy(from, 0, reserve(n), size, n);
        size += n;
    }

    void writeLittleEndian(long value, int n) {
        BlockEncoder.littleEndian(reserve(n), size, value, n);
        size += n;
    }
}
