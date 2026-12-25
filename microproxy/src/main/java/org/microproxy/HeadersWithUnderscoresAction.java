package org.microproxy;

/**
 * What the proxy does with a client's request header whose name contains an underscore ({@code
 * x_forwarded_user}, say), which some servers and frameworks treat as the hyphenated name, so that
 * a client could pass a header the proxy never saw as such. A field of a {@link ProtocolPolicy}
 * ({@link ProtocolPolicy#headersWithUnderscoresAction()}), as Envoy's {@code
 * headers_with_underscores_action}. By default a reverse proxy and a relay drop such headers, since
 * the servers behind them are the operator's, and so are the rules on headers. Any other proxy
 * forwards them, as a request to somebody else's server keeps the fields the proxy does not know
 * (RFC 9110 section 5.1).
 *
 * <p>The proxy applies it to every client request, over HTTP/1, HTTP/2 and HTTP/3, before the
 * trackers, the proxy authenticator and the filters see the request, counting {@code
 * downstream_rq_headers_with_underscores_dropped} (per field removed) and {@code
 * downstream_rq_headers_with_underscores_rejected} (per request refused). HTTP/2 and HTTP/3
 * pseudo-headers are never affected. Request trailers get the same action once the body has been
 * read, before they go on: a refused request is cut off before its trailers and answered {@code
 * 400} unless its response has begun (then its stream or connection is reset).
 */
public enum HeadersWithUnderscoresAction {
    /** Such headers pass as any other. The default, but for a reverse proxy and a relay. */
    ALLOW,
    /**
     * Such headers are removed from the request before the trackers and the filters see it. The
     * default of a reverse proxy and a relay.
     */
    DROP_HEADER,
    /**
     * A request with such a header is answered {@code 400 Bad Request}, with the {@code DPE}
     * response flag and the details {@code unexpected_underscore}; over HTTP/1 the connection then
     * closes.
     */
    REJECT_REQUEST;

    /**
     * The value a configuration names: {@code allow}, {@code drop_header} (or {@code drop}) or
     * {@code reject_request} (or {@code reject}), in any case, {@code -} read as {@code _}.
     *
     * @param value the configuration value
     * @return the value it names
     * @throws IllegalArgumentException for any other value
     */
    public static HeadersWithUnderscoresAction parse(String value) {
        return switch (ProtocolPolicy.token(value)) {
            case "allow" -> ALLOW;
            case "drop", "drop_header" -> DROP_HEADER;
            case "reject", "reject_request" -> REJECT_REQUEST;
            default -> throw new IllegalArgumentException(
                    "headers_with_underscores_action must be allow, drop_header or reject_request: " + value.strip());
        };
    }
}
