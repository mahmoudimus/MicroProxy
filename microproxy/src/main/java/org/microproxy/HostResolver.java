package org.microproxy;

import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.List;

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

    /**
     * Resolves a host name to all its addresses, each with the requested port. The proxy tries them
     * in turn until one connects ({@link HttpProxyServerBootstrap#withHappyEyeballs}). The first
     * decides whether the {@link DestinationPolicy} lets the name be connected to; each of the others
     * is judged before it is tried. It also asks for them where it has to tell whether an address is one
     * of the name's.
     *
     * <p>The default is the one address of {@link #resolve}, which is what a resolver written as a
     * lambda expression gives. Not asked where only one address is used: {@link #resolve} is.
     *
     * @param host the destination host name
     * @param port the destination port
     * @return the addresses, at least one, the one to try first at the front: that of {@link #resolve}
     * @throws UnknownHostException if the host cannot be resolved
     */
    default List<InetSocketAddress> resolveAll(String host, int port) throws UnknownHostException {
        return List.of(resolve(host, port));
    }
}
