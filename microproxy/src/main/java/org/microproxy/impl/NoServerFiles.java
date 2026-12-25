package org.microproxy.impl;

import java.io.IOException;

/**
 * No connection to a server was made for a request: its client, or all clients together, hold as many file descriptors, or
 * as much memory, as they may ({@link DownstreamConnectionLimits.Permit#server}). Nothing was tried, so it is no failure of
 * the server's, nor of a chained proxy's.
 */
final class NoServerFiles extends IOException {

    /** The access log's details. */
    static final String DETAILS = "client_server_connections";

    NoServerFiles() {
        super("no room for another connection to a server");
    }
}
