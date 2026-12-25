package org.microproxy.impl;

/** An exchange that may be a relay's, for the cache. */
public interface RelayedUser {

    /**
     * Whether a relay serves the exchange, and knows its user. The server is told the name in {@code MicroProxy-User}
     * only as the request goes, and not at all if it cannot be sent as a header.
     */
    boolean hasRelayedUser();
}
