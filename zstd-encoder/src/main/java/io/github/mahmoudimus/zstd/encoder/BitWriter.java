package io.github.mahmoudimus.zstd.encoder;

import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.nio.ByteOrder;

/**
 * Writes bits from the least significant up, into an array that its user has made large enough: the
 * entropy coded streams, which are read from their end (RFC 8878 section 4.1.1), and table descriptions,
 * which are read from their start.
 */
final class BitWriter {

    static final VarHandle LONG = MethodHandles.byteArrayViewVarHandle(long[].class, ByteOrder.LITTLE_ENDIAN);

    private final byte[] out;
    private int position;
    private long bits;
    private int count;

    /** {@code out} needs 8 bytes more than what is written from {@code position} on. */
    BitWriter(byte[] out, int position) {
        this.out = out;
        this.position = position;
    }

    /** Adds the {@code n} low bits of {@code value}, at most 56 between two calls of {@link #flush}. */
    void add(long value, int n) {
        bits |= (value & (1L << n) - 1) << count;
        count += n;
    }

    /** Writes the whole bytes; at most 7 bits stay. */
    void flush() {
        LONG.set(out, position, bits);
        int bytes = count >>> 3;
        position += bytes;
        bits >>>= bytes << 3;
        count &= 7;
    }

    /** Writes the rest with zeros up to a whole byte; returns the position after it. */
    int end() {
        add(0, 7);
        flush();
        return position;
    }

    /** Ends a stream that is read backwards: a 1 bit marks where it starts. */
    int endBackward() {
        add(1, 1);
        return end();
    }
}
