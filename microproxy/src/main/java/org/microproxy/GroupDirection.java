package org.microproxy;

import java.util.Locale;

/** Which way a proxy serves its {@linkplain HttpProxyServerBootstrap#withGroups groups}. One proxy serves one way. */
public enum GroupDirection {
    /** From outside to the groups' own servers, as a reverse proxy: the TLS server name says whose a connection is. */
    INBOUND,
    /** From the groups' clients to servers outside, as a forward proxy: the login says whose a connection is. */
    OUTBOUND;

    /**
     * The direction named {@code name}, in any case.
     *
     * @param name {@code inbound} or {@code outbound}
     * @return the direction
     * @throws IllegalArgumentException for another name
     */
    public static GroupDirection parse(String name) {
        return switch (name.strip().toLowerCase(Locale.ROOT)) {
            case "inbound" -> INBOUND;
            case "outbound" -> OUTBOUND;
            default -> throw new IllegalArgumentException("the direction of groups is inbound or outbound");
        };
    }
}
