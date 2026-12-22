package org.microproxy.impl;

import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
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

    /** {@return the address of {@code relay}'s port for inverting-proxy agents} */
    public static InetSocketAddress invertingProxyAddress(HttpProxyServer relay) {
        return listener(relay).invertingProxy().address();
    }

    /** {@return whether that port takes connections} */
    public static boolean invertingProxyAccepting(HttpProxyServer relay) {
        return listener(relay).invertingProxy().accepting();
    }

    /** {@return the polls open of {@code backend}'s inverting-proxy agents} */
    public static int invertingProxyPolls(HttpProxyServer relay, String backend) {
        return listener(relay).invertingProxy().exchanges().polls(backend);
    }

    /** {@return the requests that wait for one of them} */
    public static int invertingProxyWaiting(HttpProxyServer relay, String backend) {
        return listener(relay).invertingProxy().exchanges().waiting(backend);
    }

    /** {@return whether the request {@code id} is not over} */
    public static boolean invertingProxyHas(HttpProxyServer relay, String backend, String id) {
        return listener(relay).invertingProxy().exchanges().state(backend, id) != null;
    }

    /** {@return whether an agent is answering the request {@code id}} */
    public static boolean invertingProxyAnswering(HttpProxyServer relay, String backend, String id) {
        return listener(relay).invertingProxy().exchanges().state(backend, id) == InvertingProxyExchanges.State.ANSWERING;
    }

    /** {@return whether the answer to the request {@code id} waits for its user to read: nothing more of it is kept} */
    public static boolean invertingProxyHeld(HttpProxyServer relay, String backend, String id) {
        return listener(relay).invertingProxy().exchanges().held(backend, id);
    }

    /** Sets how long that port waits, as it closes, for answers whose users have all of them. */
    public static void invertingProxyCloseMillis(HttpProxyServer relay, long millis) {
        listener(relay).invertingProxy().closeMillis = millis;
    }

    /** {@return whether the port is waiting so} */
    public static boolean invertingProxyClosing(HttpProxyServer relay) {
        return listener(relay).invertingProxy().closing;
    }

    /**
     * Holds the next connection to that port as its handshake is over, until the port has closed those
     * it found past theirs.
     *
     * @return done once one is held
     */
    public static CompletableFuture<Void> invertingProxyHoldHandshake(HttpProxyServer relay) {
        InvertingProxyListener port = listener(relay).invertingProxy();
        CompletableFuture<Void> held = new CompletableFuture<>();
        CountDownLatch goOn = new CountDownLatch(1);
        port.handshaken = () -> {
            held.complete(null);
            try {
                goOn.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        };
        port.closedAll = () -> {
            goOn.countDown();
            org.microproxy.TestSupport.eventually("the connection goes on", port::noneHandshaking);
        };
        return held;
    }

    /** Has the agents' tunnels, and that port, close as a drain time that is up closes them; {@code during} runs meanwhile. */
    public static void closeTunnels(HttpProxyServer relay, Runnable during) {
        listener(relay).invertingProxy().closedAll = during;
        listener(relay).stop(Duration.ofMillis(1));
    }

    /** Stops the tunnels at once, as {@code abort()} does. */
    public static void stopTunnels(HttpProxyServer relay) {
        listener(relay).stop(Duration.ZERO);
    }

    /** {@return whether a call waits for another's closing of the tunnels} */
    public static boolean awaitsClose(HttpProxyServer relay) {
        return listener(relay).awaitsClose();
    }

    /** {@return whether {@code relay} has begun to stop} */
    public static boolean stopping(HttpProxyServer relay) {
        return server(relay).isStopping();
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
