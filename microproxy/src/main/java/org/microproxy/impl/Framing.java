package org.microproxy.impl;

import java.util.List;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpMessage;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;

/** How the end of a message body is determined (RFC 9112 section 6). */
// @value-candidate: becomes a value class in the valhalla build profile
record Framing(Kind kind, long length) {

    enum Kind {
        /** No body at all. */
        NONE,
        /** {@code Content-Length} bytes. */
        LENGTH,
        /** {@code Transfer-Encoding: chunked}. */
        CHUNKED,
        /** Everything until the connection closes (responses only). */
        UNTIL_CLOSE
    }

    static final Framing NONE = new Framing(Kind.NONE, 0);
    static final Framing CHUNKED = new Framing(Kind.CHUNKED, -1);
    static final Framing UNTIL_CLOSE = new Framing(Kind.UNTIL_CLOSE, -1);

    boolean hasBody() {
        return kind != Kind.NONE && !(kind == Kind.LENGTH && length == 0);
    }

    /**
     * Determines and normalizes the framing of a request. Requests with both {@code
     * Transfer-Encoding} and {@code Content-Length}, conflicting lengths, or a transfer coding
     * other than a final {@code chunked} are rejected, closing the usual request smuggling holes.
     */
    static Framing forRequest(HttpRequest request) throws HttpParseException {
        return forRequest(request, false);
    }

    /**
     * {@link #forRequest(HttpRequest)}, except that with {@code allowChunkedLength} an HTTP/1.1
     * request with both {@code Transfer-Encoding} and {@code Content-Length} is accepted as RFC
     * 9112 section 6.1 allows, if its transfer coding is otherwise sound: {@code chunked} once,
     * last; a {@code Content-Length} that would be valid on its own (no conflicting values); and
     * neither a {@code CONNECT} nor an {@code Upgrade}, whose connection would not close.
     * The {@code Content-Length} is removed, and the body is framed by the chunked coding alone;
     * the caller closes the connection after the response, as the RFC requires.
     */
    static Framing forRequest(HttpRequest request, boolean allowChunkedLength) throws HttpParseException {
        HttpHeaders headers = request.headers();
        if (headers.contains(HttpHeaderNames.TRANSFER_ENCODING)) {
            List<String> codings = headers.getAllElements(HttpHeaderNames.TRANSFER_ENCODING);
            if (headers.contains(HttpHeaderNames.CONTENT_LENGTH)) {
                if (!allowChunkedLength) {
                    throw new HttpParseException("both Transfer-Encoding and Content-Length present");
                }
                if (!HttpVersion.HTTP_1_1.equals(request.protocolVersion())) {
                    throw new HttpParseException("Transfer-Encoding in a request older than HTTP/1.1");
                }
                if (request.method().equals(HttpMethod.CONNECT) || headers.contains(HttpHeaderNames.UPGRADE)) {
                    // The connection would go on as a tunnel rather than close after the response.
                    throw new HttpParseException("both Transfer-Encoding and Content-Length on a tunnel or upgrade");
                }
                // A malformed or conflicting length is refused even though it is about to be dropped.
                contentLength(request);
                long chunked = codings.stream().filter(c -> c.equalsIgnoreCase("chunked")).count();
                if (chunked != 1 || !codings.getLast().equalsIgnoreCase("chunked")) {
                    throw new HttpParseException("Transfer-Encoding with Content-Length must end with a single chunked");
                }
                headers.remove(HttpHeaderNames.CONTENT_LENGTH);
                normalizeCodings(headers, codings);
                return CHUNKED;
            }
            if (codings.isEmpty() || !codings.getLast().equalsIgnoreCase("chunked")) {
                throw new HttpParseException("request transfer coding must end with chunked");
            }
            normalizeCodings(headers, codings);
            if (codings.stream().filter(c -> c.equalsIgnoreCase("chunked")).count() != 1) {
                // RFC 9112 section 6.1: chunked is never applied twice. A parser that counts the
                // second one as a coding to undo frames the body differently.
                throw new HttpParseException("chunked applied more than once");
            }
            if (!HttpVersion.HTTP_1_1.equals(request.protocolVersion()) && request.protocolVersion().majorVersion() == 1) {
                // RFC 9112 section 6.1: a message that claims HTTP/1.0 and carries Transfer-Encoding
                // was probably forwarded by something that did not understand the coding.
                throw new HttpParseException("Transfer-Encoding in a request older than HTTP/1.1");
            }
            return CHUNKED;
        }
        long length = contentLength(request);
        if (length < 0) {
            return NONE;
        }
        return length == 0 ? NONE : new Framing(Kind.LENGTH, length);
    }

    /** Determines the framing of a response to a request with {@code requestMethod}. */
    static Framing forResponse(HttpResponse response, HttpMethod requestMethod)
            throws HttpParseException {
        int code = response.status().code();
        if (requestMethod.equals(HttpMethod.HEAD)
                || (code >= 100 && code < 200)
                || code == HttpResponseStatus.NO_CONTENT.code()
                || code == HttpResponseStatus.NOT_MODIFIED.code()
                || (requestMethod.equals(HttpMethod.CONNECT) && code >= 200 && code < 300)) {
            return NONE;
        }
        HttpHeaders headers = response.headers();
        if (headers.contains(HttpHeaderNames.TRANSFER_ENCODING)) {
            List<String> codings = headers.getAllElements(HttpHeaderNames.TRANSFER_ENCODING);
            if (!codings.isEmpty() && codings.getLast().equalsIgnoreCase("chunked")) {
                if (codings.stream().filter(c -> c.equalsIgnoreCase("chunked")).count() != 1) {
                    throw new HttpParseException(HttpResponseStatus.BAD_GATEWAY, "chunked applied more than once");
                }
                headers.remove(HttpHeaderNames.CONTENT_LENGTH);
                normalizeCodings(headers, codings);
                return CHUNKED;
            }
            headers.remove(HttpHeaderNames.CONTENT_LENGTH);
            if (codings.isEmpty()) headers.remove(HttpHeaderNames.TRANSFER_ENCODING);
            else normalizeCodings(headers, codings);
            return UNTIL_CLOSE;
        }
        long length = contentLength(response);
        if (length < 0) {
            return UNTIL_CLOSE;
        }
        return length == 0 ? new Framing(Kind.LENGTH, 0) : new Framing(Kind.LENGTH, length);
    }

    /**
     * Rewrites {@code Transfer-Encoding} as the codings it lists, comma and space separated, in one
     * field: a trailing or empty element ({@code chunked,}) or a second field with none ({@code
     * Transfer-Encoding: ,}) is something one parser reads past and another does not.
     */
    private static void normalizeCodings(HttpHeaders headers, List<String> codings) {
        String joined = String.join(", ", codings);
        List<String> fields = headers.getAll(HttpHeaderNames.TRANSFER_ENCODING);
        if (fields.size() != 1 || !fields.getFirst().equals(joined)) {
            headers.set(HttpHeaderNames.TRANSFER_ENCODING, joined);
        }
    }

    /** Whether a body may be written for this response at all. */
    static boolean responseMayHaveBody(HttpResponse response, HttpMethod requestMethod) {
        int code = response.status().code();
        return !requestMethod.equals(HttpMethod.HEAD)
                && !(code >= 100 && code < 200)
                && code != 204
                && code != 304;
    }

    /**
     * Parses {@code Content-Length}, collapsing identical repeated values.
     *
     * @return the length, or -1 if absent
     */
    private static long contentLength(HttpMessage message) throws HttpParseException {
        HttpHeaders headers = message.headers();
        int fields = headers.count(HttpHeaderNames.CONTENT_LENGTH);
        if (fields == 0) return -1;
        if (fields == 1) {
            String single = headers.get(HttpHeaderNames.CONTENT_LENGTH);
            if (single.indexOf(',') < 0) return parseLength(HttpHeaders.trimOws(single));
        }
        List<String> values = message.headers().getAllElements(HttpHeaderNames.CONTENT_LENGTH);
        if (values.isEmpty()) {
            // A list with no element ("Content-Length: ,"): no length at all, which a parser that
            // reads the first element reads as zero.
            throw new HttpParseException("empty Content-Length list");
        }
        long length = -1;
        for (String v : values) {
            long parsed = parseLength(v);
            if (length >= 0 && parsed != length) {
                throw new HttpParseException("conflicting Content-Length values");
            }
            length = parsed;
        }
        // One field with one number is left as it came; anything else (a list, a trailing or leading
        // comma, several fields) is rewritten as the one number it was, so that no parser further on
        // reads it differently.
        message.headers().set(HttpHeaderNames.CONTENT_LENGTH, length);
        return length;
    }

    private static long parseLength(String v) throws HttpParseException {
        if (v.isEmpty() || v.length() > 18) {
            throw new HttpParseException("invalid Content-Length");
        }
        for (int i = 0; i < v.length(); i++) {
            if (v.charAt(i) < '0' || v.charAt(i) > '9') {
                throw new HttpParseException("invalid Content-Length");
            }
        }
        return Long.parseLong(v);
    }
}
