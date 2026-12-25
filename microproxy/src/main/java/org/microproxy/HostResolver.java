package org.microproxy;

import java.net.InetSocketAddress;
import java.net.UnknownHostException;

/**
 * Resolves server host names. A lookup for a request runs on a platform thread of the proxy's, not
 * on the request's, so it may block. Requests that want the same host and port at the same time
 * share one lookup, and the number of lookups is limited, for each client and in all. A request waits
 * 10 seconds at most, or until its duration limit ({@link ProtocolPolicy#maxStreamDuration()}) if that
 * is sooner. Once no request waits for it, the lookup's thread is interrupted: a resolver that heeds
 * that leaves nothing behind.
 */
@FunctionalInterface
public interface HostResolver {

    /**
     * Resolves a host name and associates it with the requested port.
     *
     * @param host the destination host name
     * @param port the destination port
     * @return the resolved destination socket address
     * @throws UnknownHostException if the host cannot be resolved
     */
    InetSocketAddress resolve(String host, int port) throws UnknownHostException;
}
