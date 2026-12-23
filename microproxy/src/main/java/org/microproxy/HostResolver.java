package org.microproxy;

import java.net.InetSocketAddress;
import java.net.UnknownHostException;

/**
 * Resolves server host names. A lookup for a request with a duration limit ({@link
 * ProtocolPolicy#maxStreamDuration()}) runs on a virtual thread of its own, which is interrupted at the
 * limit; any other on the request's thread. A resolver that heeds the interrupt leaves nothing behind.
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
