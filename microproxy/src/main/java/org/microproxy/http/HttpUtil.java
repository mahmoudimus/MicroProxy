package org.microproxy.http;

import java.util.List;
import java.util.Optional;
import org.microproxy.extras.FlowFilter;

/** Helpers for connection management, framing headers and paths. */
public final class HttpUtil {

    private HttpUtil() {}

    /**
     * Whether the sender of {@code message} wants the connection kept open afterwards, following
     * the {@code Connection} header and the protocol version's default.
     *
     * @param message the message whose connection preference is inspected
     * @return whether the connection should remain open after the message
     */
    public static boolean isKeepAlive(HttpMessage message) {
        HttpHeaders headers = message.headers();
        if (headers.containsValue(HttpHeaderNames.CONNECTION, "close", true)) {
            return false;
        }
        if (message.protocolVersion().isKeepAliveDefault()) {
            return true;
        }
        return headers.containsValue(HttpHeaderNames.CONNECTION, "keep-alive", true);
    }

    /**
     * Sets the {@code Connection} header so that {@link #isKeepAlive} returns {@code keepAlive}.
     *
     * @param message the message whose Connection header is updated
     * @param keepAlive whether the connection should remain open
     */
    public static void setKeepAlive(HttpMessage message, boolean keepAlive) {
        HttpHeaders headers = message.headers();
        if (keepAlive) {
            if (message.protocolVersion().isKeepAliveDefault()) {
                headers.remove(HttpHeaderNames.CONNECTION);
            } else {
                headers.set(HttpHeaderNames.CONNECTION, "keep-alive");
            }
        } else {
            headers.set(HttpHeaderNames.CONNECTION, "close");
        }
    }

    /**
     * Whether the final transfer coding is {@code chunked}.
     *
     * @param message the message whose transfer codings are inspected
     * @return whether chunked is the final transfer coding
     */
    public static boolean isTransferEncodingChunked(HttpMessage message) {
        if (!message.headers().contains(HttpHeaderNames.TRANSFER_ENCODING)) return false;
        List<String> codings = message.headers().getAllElements(HttpHeaderNames.TRANSFER_ENCODING);
        return !codings.isEmpty() && codings.getLast().equalsIgnoreCase("chunked");
    }

    /**
     * Makes {@code chunked} the final transfer coding (keeping any other codings) and removes
     * {@code Content-Length}, or removes {@code chunked} again when {@code chunked} is false.
     *
     * @param message the message whose framing headers are updated
     * @param chunked whether to append chunked or remove it from the transfer codings
     */
    public static void setTransferEncodingChunked(HttpMessage message, boolean chunked) {
        HttpHeaders headers = message.headers();
        List<String> codings = headers.getAllElements(HttpHeaderNames.TRANSFER_ENCODING);
        codings.removeIf(c -> c.equalsIgnoreCase("chunked"));
        if (chunked) {
            codings.add("chunked");
            headers.remove(HttpHeaderNames.CONTENT_LENGTH);
        }
        if (codings.isEmpty()) {
            headers.remove(HttpHeaderNames.TRANSFER_ENCODING);
        } else {
            headers.set(HttpHeaderNames.TRANSFER_ENCODING, String.join(", ", codings));
        }
    }

    /**
     * The {@code Content-Length} value, or {@code defaultValue} if absent or invalid.
     *
     * @param message the message whose Content-Length is inspected
     * @param defaultValue the fallback for an absent or unparsable value
     * @return the parsed long value, or defaultValue
     */
    public static long getContentLength(HttpMessage message, long defaultValue) {
        String value = message.headers().get(HttpHeaderNames.CONTENT_LENGTH);
        if (value == null) return defaultValue;
        try {
            return Long.parseLong(HttpHeaders.trimOws(value));
        } catch (NumberFormatException e) {
            return defaultValue;
        }
    }

    /**
     * Sets the Content-Length field to the supplied decimal value.
     *
     * @param message the message whose Content-Length is updated
     * @param length the length value to write in decimal
     */
    public static void setContentLength(HttpMessage message, long length) {
        message.headers().set(HttpHeaderNames.CONTENT_LENGTH, length);
    }

    /**
     * Whether the request carries {@code Expect: 100-continue}.
     *
     * @param request the request whose version and Expect header are inspected
     * @return whether persistence is the protocol default and the request expects 100-continue
     */
    public static boolean is100ContinueExpected(HttpRequest request) {
        return request.protocolVersion().isKeepAliveDefault()
                && request.headers().containsValue(HttpHeaderNames.EXPECT, "100-continue", true);
    }

    /**
     * The path of a request, to decide by: every spelling of a path that servers agree on is one
     * string here, and a path that they do not agree on is none. {@link HttpRequest#uri()} is what
     * the client wrote, so a rule on {@code /admin} that looks at it is passed with {@code
     * /a/../admin} or {@code /%61dmin}, in a forward proxy at least, which sends paths on as they
     * came.
     *
     * <p>Refuse what is empty, as in {@code normalizedPath(r).map(p -> p.startsWith("/admin")).orElse(true)}
     * for what a rule forbids, and {@code orElse(false)} for what one allows.
     *
     * @param request the request
     * @return the path without the query, with escapes of unreserved characters decoded and others
     *     in upper case; the empty string for a request without a path ({@code CONNECT}, {@code
     *     OPTIONS *}, or {@code OPTIONS http://host}, which is the same); and empty when servers may read the path as different ones: it has a dot
     *     segment, an empty segment ({@code //}), a {@code ;}, a backslash, an escaped slash or
     *     backslash, or a {@code %} without two hex digits
     */
    public static Optional<String> normalizedPath(HttpRequest request) {
        if (HttpMethod.CONNECT.equals(request.method())) return Optional.of("");
        String target = request.uri();
        // (A URL in a path's query is not the target's.)
        int scheme = target.startsWith("/") ? -1 : target.indexOf("://");
        boolean bare = scheme > 0 && target.indexOf('/', scheme + 3) < 0 && target.indexOf('?', scheme + 3) < 0;
        return bare && HttpMethod.OPTIONS.equals(request.method()) ? Optional.of("") : normalizedPath(target);
    }

    /**
     * {@link #normalizedPath(HttpRequest)} of a request target.
     *
     * @param target the target, not a {@code CONNECT}'s
     * @return its path; the empty string for {@code *}; empty when servers may read the path as
     *     different ones, or the target is neither a path nor a URL
     */
    public static Optional<String> normalizedPath(String target) {
        int start = 0;
        if (!target.startsWith("/")) {
            int scheme = target.indexOf("://");
            if (scheme <= 0) return target.equals("*") ? Optional.of("") : Optional.empty();
            start = scheme + 3;
            while (start < target.length() && "/?#".indexOf(target.charAt(start)) < 0) start++;
            if (start == target.length() || target.charAt(start) != '/') return Optional.of("/");
        }
        int end = start;
        while (end < target.length() && target.charAt(end) != '?' && target.charAt(end) != '#') end++;
        String path = target.substring(start, end);
        if (malformedEscape(path) || dotSegment(path) || ambiguous(path)) return Optional.empty();
        String normalized = FlowFilter.normalizedPath(path);
        return ambiguous(normalized) ? Optional.empty() : Optional.of(normalized);
    }

    /** Whether a segment of {@code path} is {@code .} or {@code ..}, with dots plain or escaped ({@code %2E}). */
    private static boolean dotSegment(String path) {
        if (path.indexOf('.') < 0 && path.indexOf('%') < 0) return false;
        for (String segment : path.split("/", -1)) {
            String dots = segment.replace("%2E", ".").replace("%2e", ".");
            if (dots.equals(".") || dots.equals("..")) return true;
        }
        return false;
    }

    private static boolean ambiguous(String path) {
        if (path.indexOf('\\') >= 0 || path.indexOf(';') >= 0 || path.contains("//")) return true;
        return path.contains("%2F") || path.contains("%2f") || path.contains("%5C") || path.contains("%5c");
    }

    /** Whether {@code path} has a {@code %} that two hex digits do not follow. */
    private static boolean malformedEscape(String path) {
        for (int i = path.indexOf('%'); i >= 0; i = path.indexOf('%', i + 1)) {
            if (i + 2 >= path.length() || Character.digit(path.charAt(i + 1), 16) < 0
                    || Character.digit(path.charAt(i + 2), 16) < 0) {
                return true;
            }
        }
        return false;
    }
}
