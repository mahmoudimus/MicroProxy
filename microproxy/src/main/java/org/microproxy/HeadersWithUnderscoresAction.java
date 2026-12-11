package org.microproxy;

/**
 * What the proxy does with a client's request header whose name contains an underscore ({@code
 * x_forwarded_user}, say), which some servers and frameworks treat as the hyphenated name, so that
 * a client could pass a header the proxy never saw as such. A field of a {@link ProtocolPolicy}
 * ({@link ProtocolPolicy#headersWithUnderscoresAction()}), as Envoy's {@code
 * headers_with_underscores_action}, whose default is {@link #ALLOW} too.
 *
 * <p>Not enforced yet: epic #93's task T2b makes the proxy act on it, counting {@code
 * downstream_rq_headers_with_underscores_dropped} and {@code
 * downstream_rq_headers_with_underscores_rejected}.
 */
public enum HeadersWithUnderscoresAction {
    /** Such headers pass as any other. The default. */
    ALLOW,
    /** Such headers are removed from the request before the filters see it. */
    DROP_HEADER,
    /** A request with such a header is answered {@code 400 Bad Request}. */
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
