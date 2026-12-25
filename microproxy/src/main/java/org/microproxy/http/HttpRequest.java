package org.microproxy.http;

/** The head of an HTTP request. */
public sealed interface HttpRequest extends HttpMessage permits FullHttpRequest, DefaultHttpRequest {

    /** {@return the request method} */
    HttpMethod method();

    /**
     * Changes the request method.
     * @param method new request method
     * @return this request
     */
    HttpRequest setMethod(HttpMethod method);

    /**
     * The request-target exactly as it appears on the request line. Do not decide by its path what a
     * client may do: the same path has more spellings ({@code /x/../admin}, {@code /%61dmin}). Use
     * {@link HttpUtil#normalizedPath(HttpRequest)}.
     *
     * @return the request-target
     */
    String uri();

    /**
     * Changes the request-target.
     * @param uri new request-target, without whitespace or control characters
     * @return this request
     * @throws IllegalArgumentException if the target is empty or contains invalid characters
     */
    HttpRequest setUri(String uri);

    @Override
    HttpRequest setProtocolVersion(HttpVersion version);
}
