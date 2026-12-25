package org.microproxy.impl;

import java.io.IOException;
import java.util.Arrays;
import org.microproxy.http.HttpContent;
import org.microproxy.http.HttpHeaders;

/**
 * A relay's streamed user request body that keeps a copy of the bytes read from it, up to a limit,
 * so the request can go again on another tunnel when an agent leaves its stream unprocessed
 * ({@code REFUSED_STREAM}, or above a {@code GOAWAY}'s last stream id; RFC 9113 section 8.7):
 * after {@link #rewind()}, reads return the copy, then the rest of the body from the user.
 *
 * <p>Once more than the limit has been read, or the body is read piece by piece ({@link #next()},
 * as for filters that see its content, which have seen those pieces already), the copy is dropped
 * and the body cannot go again ({@link #replayable()} false).
 *
 * <p>Read by one thread at a time; {@link #reading()} may be asked from any.
 */
final class ReplayableBody implements MessageBody {

    private final MessageBody body;
    private final int limit;
    /** The bytes read so far, the first {@link #length} of them; null once dropped. */
    private volatile byte[] copy = new byte[0];
    private int length;
    /** Where reads are in {@link #copy}: below {@link #length} after a {@link #rewind()}. */
    private int position;
    /** The user's body has ended: {@link #body} returned -1. */
    private boolean ended;
    /** A read from the user's body is in progress. */
    private volatile boolean reading;

    /**
     * @param body the user's body
     * @param limit the most bytes kept
     */
    ReplayableBody(MessageBody body, int limit) {
        this.body = body;
        this.limit = limit;
    }

    /** {@return whether the body can be read again from its start: all that was read of it is kept} */
    boolean replayable() {
        return copy != null;
    }

    /** {@return whether some of the body has been read} */
    boolean started() {
        return length > 0 || ended;
    }

    /** {@return whether a read is waiting for the user's body now} */
    boolean reading() {
        return reading;
    }

    /**
     * Makes the next reads return the body from its start again.
     *
     * @throws IllegalStateException if the body is not {@linkplain #replayable() replayable}
     */
    void rewind() {
        if (copy == null) throw new IllegalStateException("the request body was not kept");
        position = 0;
    }

    @Override
    public boolean hasBody() {
        return body.hasBody();
    }

    @Override
    public long declaredLength() {
        return body.declaredLength();
    }

    @Override
    public boolean isDone() {
        return position >= length && (ended || body.isDone());
    }

    @Override
    public HttpContent next() throws IOException {
        if (position < length) throw new IllegalStateException("the request body was read as bytes");
        // Filters see each piece once: these are not sent again.
        copy = null;
        return body.next();
    }

    @Override
    public int read(byte[] dst, int off, int len) throws IOException {
        if (position < length) {
            int n = Math.min(len, length - position);
            System.arraycopy(copy, position, dst, off, n);
            position += n;
            return n;
        }
        if (ended) return -1;
        int n;
        reading = true;
        try {
            n = body.read(dst, off, len);
        } finally {
            reading = false;
        }
        if (n < 0) {
            ended = true;
            return n;
        }
        keep(dst, off, n);
        return n;
    }

    @Override
    public void awaitInput() throws IOException {
        if (position < length || ended) return;
        reading = true;
        try {
            body.awaitInput();
        } finally {
            reading = false;
        }
    }

    private void keep(byte[] src, int off, int n) {
        if (copy == null || n == 0) return;
        if (length + n > limit) {
            copy = null;
            length = 0;
            position = 0;
            return;
        }
        if (length + n > copy.length) {
            copy = Arrays.copyOf(copy, Math.min(limit, Math.max(length + n, Math.max(1024, copy.length * 2))));
        }
        System.arraycopy(src, off, copy, length, n);
        length += n;
        position = length;
    }

    @Override
    public HttpHeaders trailers() {
        return body.trailers();
    }

    @Override
    public boolean hasBufferedInput() {
        return position < length || body.hasBufferedInput();
    }
}
