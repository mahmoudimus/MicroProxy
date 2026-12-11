package org.microproxy.impl;

import java.io.IOException;
import org.microproxy.http.HttpResponseStatus;

/** A malformed or oversized HTTP message. Carries the status to answer the peer with. */
final class HttpParseException extends IOException {

    private final HttpResponseStatus status;
    private final String details;

    HttpParseException(HttpResponseStatus status, String message) {
        this(status, message, null);
    }

    /** With the response code details the access log gives the answer ({@code http1.too_many_headers}). */
    HttpParseException(HttpResponseStatus status, String message, String details) {
        super(message);
        this.status = status;
        this.details = details;
    }

    HttpParseException(String message) {
        this(HttpResponseStatus.BAD_REQUEST, message);
    }

    HttpResponseStatus status() {
        return status;
    }

    /** The response code details for the access log, or null for {@code downstream_protocol_error}. */
    String details() {
        return details;
    }
}
