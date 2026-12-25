package org.microproxy;

/**
 * What a reverse proxy and a relay do with the request fields that tell a server who the client is:
 * {@code X-Forwarded-*}, {@code Forwarded} (RFC 7239) and {@code X-Real-IP}. Servers believe them, for
 * their own limits, logs, rules and links, and any client can write them ({@link
 * HttpProxyServerBootstrap#withForwardedHeaders}).
 *
 * <p>It is applied to every client request, and to its trailers, before the trackers and the filters see
 * it. What these set themselves goes on as they set it. The fields that carry a client's certificate
 * ({@code X-Forwarded-Client-Cert}) have a rule of their own, whatever is chosen here. An agent leaves
 * the fields as its relay sent them, and a forward proxy as its clients did.
 */
public enum ForwardedHeadersAction {
    /**
     * The proxy says who the client is, and passes on nothing that a client says of itself. The default.
     * {@code X-Forwarded-For} is the client's address and {@code X-Forwarded-Proto} its scheme; every other
     * such field of the client is removed. A {@linkplain HttpProxyServerBootstrap#withTrustedProxies trusted
     * hop} is believed as far as its addresses go: they stay, with its own address after them, and so do its
     * other {@code X-Forwarded-*} fields. If trusted hops write {@code Forwarded} ({@link
     * HttpProxyServerBootstrap#withTrustedProxyHeader}), that one is written, and no {@code X-Forwarded-*}.
     */
    SET,
    /**
     * The fields go on as they came, and the proxy adds none. A client can then claim any address, scheme
     * and host to the servers.
     */
    KEEP,
    /** The fields are removed, a trusted hop's too, and the proxy adds none. */
    NONE;

    /**
     * The value a configuration names: {@code set}, {@code keep} or {@code none}, in any case.
     *
     * @param value the configuration value
     * @return the value it names
     * @throws IllegalArgumentException for any other value
     */
    public static ForwardedHeadersAction parse(String value) {
        return switch (ProtocolPolicy.token(value)) {
            case "set" -> SET;
            case "keep" -> KEEP;
            case "none" -> NONE;
            default -> throw new IllegalArgumentException("forwarded_headers must be set, keep or none: " + value.strip());
        };
    }
}
