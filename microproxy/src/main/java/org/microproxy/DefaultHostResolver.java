package org.microproxy;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;

/** Resolves host names with {@link InetAddress#getByName} and {@link InetAddress#getAllByName}. */
public class DefaultHostResolver implements HostResolver {

    /** Creates a resolver using the JDK host-name lookup facilities. */
    public DefaultHostResolver() {}

    @Override
    public InetSocketAddress resolve(String host, int port) throws UnknownHostException {
        return new InetSocketAddress(InetAddress.getByName(host), port);
    }

    /**
     * {@inheritDoc}
     *
     * <p>In the order of {@link InetAddress#getAllByName}: IPv4 first, unless the system property
     * {@code java.net.preferIPv6Addresses} says otherwise. A subclass that does not override this
     * method has the one address of its {@link #resolve}.
     */
    @Override
    public List<InetSocketAddress> resolveAll(String host, int port) throws UnknownHostException {
        if (getClass() != DefaultHostResolver.class) return HostResolver.super.resolveAll(host, port);
        List<InetSocketAddress> all = new ArrayList<>();
        for (InetAddress address : InetAddress.getAllByName(host)) all.add(new InetSocketAddress(address, port));
        return all;
    }
}
