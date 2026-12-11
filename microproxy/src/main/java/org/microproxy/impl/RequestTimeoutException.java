package org.microproxy.impl;

import java.net.SocketTimeoutException;

/**
 * A read of a client's request passed one of its deadlines: the whole request's ({@link
 * org.microproxy.ProtocolPolicy#requestTimeout()}, Envoy's {@code request_timeout}), counted from
 * the request head's first byte, or, on an HTTP/2 or HTTP/3 stream, how long the client may leave
 * the stream idle ({@link org.microproxy.ProtocolPolicy#streamIdleTimeout()}, Envoy's {@code
 * stream_idle_timeout}). A request whose response has not started is answered {@code 408}; one
 * whose response has started is reset (or, on HTTP/1, its connection closed).
 *
 * <p>It is a {@link SocketTimeoutException}, as the reads it ends would otherwise fail with, so
 * code that treats a read timeout as an idle peer (a tunnel's relay) still does.
 */
@SuppressWarnings("serial")
final class RequestTimeoutException extends SocketTimeoutException {

    private final boolean streamIdle;

    private RequestTimeoutException(String message, boolean streamIdle) {
        super(message);
        this.streamIdle = streamIdle;
    }

    /** The whole request did not arrive within {@code request_timeout}. */
    static RequestTimeoutException wholeRequest() {
        return new RequestTimeoutException("request not complete before its request_timeout", false);
    }

    /** The whole request did not arrive within {@code request_timeout}; {@code cause} is the read that timed out. */
    static RequestTimeoutException wholeRequest(Throwable cause) {
        RequestTimeoutException e = wholeRequest();
        e.initCause(cause);
        return e;
    }

    /** An HTTP/2 or HTTP/3 stream's client sent nothing for its stream idle timeout. */
    static RequestTimeoutException streamIdle(String message) {
        return new RequestTimeoutException(message, true);
    }

    /** Whether the stream idle timeout expired, rather than the whole request's. */
    boolean streamIdle() {
        return streamIdle;
    }

    /** The access log's response code details for it, as Envoy's. */
    String details() {
        return streamIdle ? "stream_idle_timeout" : "request_overall_timeout";
    }

    /** The {@link RequestTimeoutException} that {@code e} is, or was caused by; null if none. */
    static RequestTimeoutException in(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause() == t ? null : t.getCause()) {
            if (t instanceof RequestTimeoutException timeout) return timeout;
        }
        return null;
    }
}
