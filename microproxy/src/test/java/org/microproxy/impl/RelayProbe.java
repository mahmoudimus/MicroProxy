package org.microproxy.impl;

import java.net.InetSocketAddress;
import java.util.Objects;
import org.microproxy.HttpProxyServer;

/**
 * What a relay ({@code withRelay}) knows of its tunnels, for tests outside this package: the
 * address of its tunnel port and the agents its registry lists ({@link TunnelRegistry}). Tests
 * poll these instead of sleeping until an agent is up or gone.
 */
public final class RelayProbe {

    private RelayProbe() {}

    /**
     * {@return the address of {@code relay}'s tunnel port}
     *
     * @throws IllegalArgumentException if {@code relay} is no started relay with a tunnel port
     */
    public static InetSocketAddress tunnelAddress(HttpProxyServer relay) {
        InetSocketAddress address = listener(relay).address();
        if (address == null) throw new IllegalArgumentException("the relay's tunnel port is not open");
        return address;
    }

    /** {@return the tunnels of {@code backend} on {@code relay} that take new streams} */
    public static int agents(HttpProxyServer relay, String backend) {
        return registry(relay).tunnels(backend).size();
    }

    /** {@return the streams open or reserved now on {@code backend}'s tunnels on {@code relay}} */
    public static int activeStreams(HttpProxyServer relay, String backend) {
        return registry(relay).snapshot().stream().filter(a -> a.backend().equals(backend))
                .mapToInt(TunnelRegistry.Agent::activeStreams).sum();
    }

    private static TunnelRegistry registry(HttpProxyServer relay) {
        TunnelRegistry registry = server(relay).tunnels;
        if (registry == null) throw new IllegalArgumentException("not a relay: " + relay);
        return registry;
    }

    private static TunnelListener listener(HttpProxyServer relay) {
        if (!(server(relay).tunnel instanceof TunnelListener listener)) {
            throw new IllegalArgumentException("not a relay with a tunnel port: " + relay);
        }
        return listener;
    }

    private static DefaultHttpProxyServer server(HttpProxyServer relay) {
        return (DefaultHttpProxyServer) Objects.requireNonNull(relay, "relay");
    }
}
