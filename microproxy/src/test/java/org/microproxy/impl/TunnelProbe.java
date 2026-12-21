package org.microproxy.impl;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.time.Duration;
import java.util.List;
import java.util.function.IntFunction;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;

/**
 * The relay's side of the tunnel handshake ({@link TunnelHandshake}), and an agent whose waits
 * tests choose, for tests outside this package that play a relay to a real agent.
 */
public final class TunnelProbe {

    /** An agent's upgrade request as the relay read it; {@code instance} null when it named none. */
    public record Upgrade(String host, String backend, String bearerToken, String instance) {}

    private TunnelProbe() {}

    /**
     * Reads an agent's upgrade request at {@code path}, consuming exactly its head.
     *
     * @throws IOException if it is not a valid upgrade request
     */
    public static Upgrade readUpgrade(InputStream in, String path) throws IOException {
        TunnelHandshake.Head head = TunnelHandshake.readRequest(in, path, TunnelHandshake.MAX_HEAD_BYTES);
        return new Upgrade(head.host(), head.backend(), head.bearerToken(), head.instance());
    }

    /** Writes the relay's {@code 101}. */
    public static void accept(OutputStream out) throws IOException {
        TunnelHandshake.writeAccept(out);
    }

    /** Writes a refusal with {@code status}. */
    public static void refuse(OutputStream out, int status) throws IOException {
        TunnelHandshake.writeRefusal(out, status);
    }

    /**
     * Makes {@code b}'s agent wait {@code delays.apply(n)} after {@code n} failures in a row
     * instead of its backoff, recording each {@code n} in {@code failures}, and count a tunnel open
     * for {@code healthyAfter} as healthy.
     */
    public static HttpProxyServerBootstrap recordingBackoff(HttpProxyServerBootstrap b, List<Integer> failures,
            IntFunction<Duration> delays, Duration healthyAfter) {
        DefaultHttpProxyServerBootstrap d = (DefaultHttpProxyServerBootstrap) b;
        d.tunnelServiceForTests = server -> new TunnelAgent(server, d.agent, n -> {
            failures.add(n);
            return delays.apply(n);
        }, healthyAfter, TunnelAgent.KEEPALIVE, TunnelAgent.PING_ACK_TIMEOUT);
        return b;
    }

    /**
     * Makes {@code b}'s agent send a PING after {@code keepalive} without a frame from the relay,
     * and close the tunnel when {@code pingAckTimeout} more passes without one.
     */
    public static HttpProxyServerBootstrap keepalive(HttpProxyServerBootstrap b, Duration keepalive,
            Duration pingAckTimeout) {
        DefaultHttpProxyServerBootstrap d = (DefaultHttpProxyServerBootstrap) b;
        d.tunnelServiceForTests = server -> new TunnelAgent(server, d.agent, d.agent.backoff()::delay,
                TunnelAgent.HEALTHY_AFTER, keepalive, pingAckTimeout);
        return b;
    }

    /** {@return the port of {@code relay}'s tunnel listener, where its agents connect} */
    public static int tunnelPort(HttpProxyServer relay) {
        return ((TunnelListener) ((DefaultHttpProxyServer) relay).tunnel).address().getPort();
    }

    /** {@return the failed upgrades {@code relay} counts against {@code address} in its current window} */
    public static int failedUpgrades(HttpProxyServer relay, java.net.InetAddress address) {
        return ((TunnelListener) ((DefaultHttpProxyServer) relay).tunnel).failedUpgrades(address);
    }

    /** {@return the tunnels of {@code backend} that {@code relay}'s registry lists} */
    public static int agents(HttpProxyServer relay, String backend) {
        return ((TunnelListener) ((DefaultHttpProxyServer) relay).tunnel).registry().tunnels(backend).size();
    }

    /** {@return whether {@code relay}'s tunnels take new agents: false once it drains or its listeners stop} */
    public static boolean accepting(HttpProxyServer relay) {
        return ((TunnelListener) ((DefaultHttpProxyServer) relay).tunnel).accepting();
    }

    /** {@return whether {@code relay} has a tunnel of {@code backend} that takes new streams} */
    public static boolean hasAgents(HttpProxyServer relay, String backend) {
        return ((DefaultHttpProxyServer) relay).tunnels.hasAgents(backend);
    }
}
