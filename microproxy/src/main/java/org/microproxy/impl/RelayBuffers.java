package org.microproxy.impl;

/**
 * The buffers that bodies nobody looks at are relayed through. One is held while bytes are moving, and that is
 * as long as their receiver likes: a client that reads nothing of a response, or a server nothing of a request.
 * So each relay begins with a small one, that a request is charged for, and gets a large one once there is more
 * than that at a time, charged to its client's memory ({@link DownstreamConnectionLimits.Permit#takeSpare}).
 * Without room it goes on with a small one, more slowly.
 */
final class RelayBuffers {

    static final int SMALL = 4096;
    static final int LARGE = 65_536;

    private final BufferPool small = new BufferPool(SMALL, 512);
    private final BufferPool large = new BufferPool(LARGE, 64);

    /**
     * A buffer.
     *
     * @param more whether the last one was too small, or was a large one that was of use ({@link #more})
     * @param permit what a large one is charged to; null for a connection that no limit counts
     */
    byte[] take(boolean more, DownstreamConnectionLimits.Permit permit) {
        if (!more || permit != null && !permit.takeSpare(LARGE)) return small.take();
        try {
            return large.take();
        } catch (Throwable t) {
            if (permit != null) permit.give(LARGE);
            throw t;
        }
    }

    /** Whether the next read may well fill more than a small buffer, as {@code n} bytes came with the last. */
    static boolean more(int n) {
        return n >= SMALL;
    }

    /** Returns {@code buf} from {@link #take}, with the same {@code permit}; null is nothing. */
    void give(byte[] buf, DownstreamConnectionLimits.Permit permit) {
        if (buf == null) return;
        if (buf.length == SMALL) {
            small.give(buf);
            return;
        }
        large.give(buf);
        if (permit != null) permit.give(LARGE);
    }

    /** Buffers lent out and not yet given back. */
    int outstanding() {
        return small.outstanding() + large.outstanding();
    }

    /** Their bytes. */
    long bytes() {
        return (long) small.outstanding() * SMALL + largeBytes();
    }

    /** Those of the large ones. */
    long largeBytes() {
        return (long) large.outstanding() * LARGE;
    }
}
