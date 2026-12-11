/*
 * Ported from quinn-proto src/connection/streams/send.rs (Apache-2.0).
 */
package io.github.mahmoudimus.quic.connection;

import java.nio.ByteBuffer;

/** The sending part of a stream. Owned by {@link StreamsState}; not thread-safe. */
final class Send {

    /** The peer's stream-level flow control limit (MAX_STREAM_DATA). */
    long maxData;
    SendState state = SendState.READY;
    final SendBuffer pending = new SendBuffer();
    int priority;
    /** Whether the application finished the stream. */
    boolean finished;
    /** Whether the FIN has been acknowledged. */
    boolean finishAcked;
    /** Whether a frame with the FIN bit must be sent, even without new data. */
    boolean finPending;
    /** Whether the stream is on {@link StreamsState}'s list of streams blocked by the connection. */
    boolean connectionBlocked;
    /** The {@code maxData} a STREAM_DATA_BLOCKED was last queued for, or -1. */
    long dataBlockedLimit = -1;
    /** The error code of a STOP_SENDING received, or -1. */
    long stopReason = -1;
    /** Whether the stream was reset automatically in response to STOP_SENDING (RFC 9000 section 3.5). */
    boolean stoppedReset;
    /**
     * The Reliable Size of the application's reset (draft-ietf-quic-reliable-stream-reset-11): the
     * prefix still delivered, 0 for RESET_STREAM, -1 before any reset. It only decreases.
     */
    long reliableSize = -1;
    /** The application error code of the reset, or -1 before one. */
    long resetErrorCode = -1;
    /** The final size the reset carries: the bytes written when it was first made, or -1 before. */
    long resetFinalSize = -1;
    /** Whether the peer acknowledged a reset frame carrying the current {@link #reliableSize}. */
    boolean resetFrameAcked;

    Send(long maxData) {
        this.maxData = maxData;
    }

    /** Whether the application reset the stream, with RESET_STREAM or RESET_STREAM_AT. */
    boolean isReset() {
        return reliableSize >= 0;
    }

    /** Whether the stream was reset with a reliable prefix that is still sent and retransmitted. */
    boolean retainsPrefix() {
        return reliableSize > 0;
    }

    /** The stream's final size: the bytes written, fixed by a reset. */
    long finalSize() {
        return resetFinalSize >= 0 ? resetFinalSize : pending.offset();
    }

    /** Whether the application may still write: open, not finished and not reset. */
    boolean isWritable() {
        return !finished && !isReset();
    }

    void finish() throws StreamException {
        if (stoppedReset) {
            throw new StreamException(StreamException.Kind.STOPPED, stopReason);
        }
        if (!isWritable()) {
            throw new StreamException(StreamException.Kind.CLOSED_STREAM);
        }
        if (stopReason >= 0) {
            throw new StreamException(StreamException.Kind.STOPPED, stopReason);
        }
        finished = true;
        finPending = true;
    }

    /**
     * Takes data from a source, up to the stream's flow control credit and {@code limit}.
     *
     * @return {bytes, whole chunks consumed}
     */
    long[] write(Source source, long limit) throws StreamException {
        if (stoppedReset) {
            throw new StreamException(StreamException.Kind.STOPPED, stopReason);
        }
        if (!isWritable()) {
            throw new StreamException(StreamException.Kind.CLOSED_STREAM);
        }
        if (stopReason >= 0) {
            throw new StreamException(StreamException.Kind.STOPPED, stopReason);
        }
        long budget = maxData - pending.offset();
        if (budget == 0) {
            throw new StreamException(StreamException.Kind.BLOCKED);
        }
        long remaining = Math.min(limit, budget);
        long bytes = 0;
        long chunks = 0;
        while (true) {
            ByteBuffer chunk = source.popChunk((int) Math.min(remaining, Integer.MAX_VALUE));
            chunks += source.lastConsumed();
            if (!chunk.hasRemaining()) {
                break;
            }
            bytes += chunk.remaining();
            remaining -= chunk.remaining();
            pending.write(chunk);
        }
        return new long[] {bytes, chunks};
    }

    /**
     * Resets the stream, or lowers the Reliable Size of an earlier RESET_STREAM_AT. Data before
     * {@code reliableSize} is kept to be sent, retransmitted and acknowledged; the rest is released.
     * The sending part is in {@link SendState#DATA_SENT} while a prefix remains to deliver
     * (draft-ietf-quic-reliable-stream-reset-11 section 5.3), and {@link SendState#RESET_SENT}
     * for a Reliable Size of 0. The caller checks the arguments.
     *
     * @param errorCode the application error code
     * @param reliableSize the bytes to deliver, at most those written and the current Reliable Size
     */
    void reset(long errorCode, long reliableSize) {
        if (resetFinalSize < 0) {
            resetFinalSize = pending.offset();
        }
        resetErrorCode = errorCode;
        this.reliableSize = reliableSize;
        resetFrameAcked = false;
        finPending = false;
        if (reliableSize == 0) {
            state = SendState.RESET_SENT;
            pending.discard();
        } else {
            state = SendState.DATA_SENT;
            pending.truncate(reliableSize);
        }
    }

    /** Handles STOP_SENDING; true if this frame stopped the stream. */
    boolean tryStop(long errorCode) {
        if (stopReason < 0) {
            stopReason = errorCode;
            return true;
        }
        return false;
    }

    /** Handles an acknowledged frame; true if the stream is finished and fully acknowledged. */
    boolean ack(StreamMeta frame) {
        pending.ack(frame.start(), frame.end());
        if (finished && !isReset()) {
            finishAcked |= frame.fin();
            return finishAcked && pending.isFullyAcked();
        }
        return false;
    }

    /** Handles a raised MAX_STREAM_DATA; true if the stream was blocked by the old limit. */
    boolean increaseMaxData(long offset) {
        if (offset <= maxData || !isWritable()) {
            return false;
        }
        boolean wasBlocked = pending.offset() == maxData;
        maxData = offset;
        return wasBlocked;
    }

    long offset() {
        return pending.offset();
    }

    boolean isPending() {
        return pending.hasUnsentData() || finPending;
    }

    /** A source of data for {@link #write}, consumed a chunk at a time. */
    interface Source {

        /** The next chunk of at most {@code limit} bytes, empty when exhausted or at the limit. */
        ByteBuffer popChunk(int limit);

        /** How many whole source chunks the last {@link #popChunk} consumed. */
        int lastConsumed();
    }

    /** Copies from one buffer, so the caller may reuse it; ported from quinn's {@code ByteSlice}. */
    static final class CopyingSource implements Source {
        private final ByteBuffer data;
        private int consumed;

        CopyingSource(ByteBuffer data) {
            this.data = data;
        }

        @Override
        public ByteBuffer popChunk(int limit) {
            int n = Math.min(limit, data.remaining());
            consumed = 0;
            if (n == 0) {
                return ByteBuffer.allocate(0);
            }
            byte[] copy = new byte[n];
            data.get(copy);
            consumed = data.hasRemaining() ? 0 : 1;
            return ByteBuffer.wrap(copy);
        }

        @Override
        public int lastConsumed() {
            return consumed;
        }
    }

    /**
     * Takes views of caller-owned chunks without copying; a partly taken chunk is advanced. Ported
     * from quinn's {@code BytesArray}.
     */
    static final class ChunksSource implements Source {
        private final ByteBuffer[] chunks;
        private int index;
        private int consumed;

        ChunksSource(ByteBuffer[] chunks) {
            this.chunks = chunks;
        }

        @Override
        public ByteBuffer popChunk(int limit) {
            consumed = 0;
            // Skips empty chunks while still counting them as consumed
            while (index < chunks.length) {
                ByteBuffer chunk = chunks[index];
                if (chunk.remaining() <= limit) {
                    ByteBuffer view = chunk.slice();
                    chunk.position(chunk.limit());
                    index++;
                    consumed++;
                    if (!view.hasRemaining()) {
                        continue;
                    }
                    return view;
                } else if (limit > 0) {
                    ByteBuffer view = chunk.slice(chunk.position(), limit);
                    chunk.position(chunk.position() + limit);
                    return view;
                } else {
                    break;
                }
            }
            return ByteBuffer.allocate(0);
        }

        @Override
        public int lastConsumed() {
            return consumed;
        }
    }
}
