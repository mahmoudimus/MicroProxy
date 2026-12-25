package org.microproxy.impl;

import java.io.IOException;

/**
 * A compressed request body ({@link DecompressedBody}) is not what its coding says, or is larger than it may be. The
 * client gets {@code 400} or {@code 413} if its response has not started.
 */
final class RequestDecodeException extends IOException {

    private static final long serialVersionUID = 1L;

    /** The limit it passed; -1 when it is malformed. */
    private final long limit;

    private boolean withoutRoom;

    private RequestDecodeException(String message, long limit, Throwable cause) {
        super(message, cause);
        this.limit = limit;
    }

    static RequestDecodeException malformed(String message, Throwable cause) {
        return new RequestDecodeException(message, -1, cause);
    }

    static RequestDecodeException tooLarge(long limit) {
        return new RequestDecodeException("the decompressed body is over " + limit + " bytes", limit, null);
    }

    /** There is no room for what its decoder holds, among the {@code limit} bytes of bodies held whole. */
    static RequestDecodeException withoutRoom(long limit) {
        RequestDecodeException e = new RequestDecodeException("no room to decompress the body (max_held_body_bytes)", limit, null);
        e.withoutRoom = true;
        return e;
    }

    /** Whether it is the proxy that has no room for it. */
    boolean withoutRoom() {
        return withoutRoom;
    }

    /** Whether it passed a limit, rather than being malformed. */
    boolean tooLarge() {
        return limit >= 0;
    }

    /** The limit it passed, in bytes. */
    long limit() {
        return limit;
    }

    /** The {@link RequestDecodeException} that {@code e} is, or was caused by; null if none. */
    static RequestDecodeException in(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause() == t ? null : t.getCause()) {
            if (t instanceof RequestDecodeException bad) return bad;
        }
        return null;
    }
}
