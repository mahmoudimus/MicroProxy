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

    /** Has {@code agent}, a connection to a relay's tunnel port, upgraded to a tunnel of {@code backend}. */
    public static void upgrade(java.net.Socket agent, String backend, String token) throws IOException {
        TunnelHandshake.writeRequest(agent.getOutputStream(), "localhost", TunnelHandshake.PATH, backend, token);
        TunnelHandshake.readResponse(agent.getInputStream());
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

    /** {@return the upgrades in progress {@code relay} counts against {@code address}} */
    public static int upgradesInProgress(HttpProxyServer relay, java.net.InetAddress address) {
        return ((TunnelListener) ((DefaultHttpProxyServer) relay).tunnel).upgradesInProgress(address);
    }

    /** {@return whether {@code relay} has an upgrade under way whose tunnel is not listed yet} */
    public static boolean handshaking(HttpProxyServer relay) {
        return ((TunnelListener) ((DefaultHttpProxyServer) relay).tunnel).handshaking();
    }

    /** {@return the tunnels of {@code relay} that run on a stream of an HTTP/2 connection} */
    public static int streamTunnels(HttpProxyServer relay) {
        return ((TunnelListener) ((DefaultHttpProxyServer) relay).tunnel).registry().carried().size();
    }

    /** {@return {@code relay}'s tunnels listed and those admitted for {@code backend}} */
    public static List<Integer> counts(HttpProxyServer relay, String backend) {
        return java.util.Arrays.stream(((TunnelListener) ((DefaultHttpProxyServer) relay).tunnel).registry().counts(backend))
                .boxed().toList();
    }

    /** Asks for a tunnel of {@code backend} as an agent does over {@code tls}, which negotiated {@code h2}. */
    public static java.net.Socket openStream(java.net.Socket tls, String backend, String token) throws IOException {
        return TunnelHttp2.open(tls, TunnelDialer.Relay.of(java.net.URI.create("https://localhost:" + tls.getPort())),
                backend, token, null, 256 * 1024, 1024 * 1024, awaited -> { });
    }

    /** {@return whether frames that {@link #openStream}'s connection answers with wait to be written, or are being written} */
    public static boolean writes(java.net.Socket tunnel) {
        return !((TunnelHttp2) ((StreamSocket) tunnel).stream).handedIdle();
    }

    /** {@return the bytes of an agent's upgrade request} */
    public static byte[] upgradeRequest(String host, String backend, String token) throws IOException {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        TunnelHandshake.writeRequest(out, host, TunnelHandshake.PATH, backend, token, null);
        return out.toByteArray();
    }

    /** {@return the tunnels of {@code backend} that {@code relay}'s registry lists} */
    public static int agents(HttpProxyServer relay, String backend) {
        return ((TunnelListener) ((DefaultHttpProxyServer) relay).tunnel).registry().tunnels(backend).size();
    }

    /** Has another thread take the writer of {@code backend}'s one tunnel, until {@code release} counts down. */
    public static void takeWriter(HttpProxyServer relay, String backend, java.util.concurrent.CountDownLatch release) {
        Http2Probe.takeWriter(((TunnelListener) ((DefaultHttpProxyServer) relay).tunnel).registry().tunnels(backend).getFirst(),
                release);
    }

    /** {@return whether {@code relay}'s tunnels take new agents: false once it drains or its listeners stop} */
    public static boolean accepting(HttpProxyServer relay) {
        return ((TunnelListener) ((DefaultHttpProxyServer) relay).tunnel).accepting();
    }

    /** {@return whether {@code relay} has a tunnel of {@code backend} that takes new streams} */
    public static boolean hasAgents(HttpProxyServer relay, String backend) {
        return ((DefaultHttpProxyServer) relay).tunnels.hasAgents(backend);
    }

    private static TunnelListener listener(HttpProxyServer relay) {
        return (TunnelListener) ((DefaultHttpProxyServer) relay).tunnel;
    }

    private static java.util.stream.Stream<Http2Connection> http2(HttpProxyServer relay) {
        return java.util.stream.Stream.concat(((DefaultHttpProxyServer) relay).connections.stream(),
                listener(relay).http2Clients().stream()).map(c -> c.http2).filter(java.util.Objects::nonNull);
    }

    /** {@return the streams agents have open or ask on, on every HTTP/2 connection of {@code relay}} */
    public static int agentStreams(HttpProxyServer relay) {
        return http2(relay).mapToInt(Http2Connection::agentStreams).sum();
    }

    /** {@return the streams open on {@code relay}'s HTTP/2 connections} */
    public static int openStreams(HttpProxyServer relay) {
        return http2(relay).mapToInt(Http2Connection::openStreams).sum();
    }

    /** {@return the tunnels open on streams of {@code relay} whose window was seen to, raised or not} */
    public static int widened(HttpProxyServer relay) {
        return http2(relay).mapToInt(Http2Connection::widened).sum();
    }

    /** {@return whether a write to one of {@code relay}'s HTTP/2 clients has waited for a while} */
    public static boolean writeStalled(HttpProxyServer relay) {
        return http2(relay).anyMatch(TunnelProbe::stalled);
    }

    private static boolean stalled(Http2Endpoint e) {
        long since = e.writeStartedNanos;
        return since != 0 && System.nanoTime() - since > 300_000_000L;
    }

    /** {@return for each HTTP/2 connection to {@code relay}'s tunnel port, whether its time without a tunnel runs} */
    public static List<Boolean> headDeadlines(HttpProxyServer relay) {
        return listener(relay).headDeadlines();
    }

    /** Ends that time for each, as its timer does: for a connection with a tunnel, a timer that came late. */
    public static void headTimeout(HttpProxyServer relay) {
        listener(relay).headTimeout();
    }

    /** Runs the timer before that one, for each, as if it had been cancelled too late. */
    public static void cancelledHeadTimeout(HttpProxyServer relay) {
        listener(relay).cancelledHeadTimeout();
    }

    /** Ends the {@code max_connection_duration} of {@code relay}'s client connections, as its timer does. */
    public static void endLifetimes(HttpProxyServer relay) {
        ((DefaultHttpProxyServer) relay).connections.forEach(c -> c.retire(ClientConnection.Retirement.MAX_DURATION));
    }

    /** Ends the {@code drain_timeout} of {@code relay}'s client connections, as its timer does. */
    public static void endDrainTimeouts(HttpProxyServer relay) {
        ((DefaultHttpProxyServer) relay).connections.forEach(
                c -> c.drainTimedOut(ClientConnection.Retirement.MAX_DURATION));
    }

    /**
     * Has {@code claim} run as a drain timeout has decided what ends, which goes on once a stream has asked to be a
     * tunnel, and {@code goneBy} is through.
     */
    public static AutoCloseable claimsAmidADrain(Runnable claim, Runnable goneBy) {
        java.util.concurrent.CountDownLatch claimed = new java.util.concurrent.CountDownLatch(1);
        ClientConnection.agentClaimed = claimed::countDown;
        ClientConnection.drainDecided = () -> {
            claim.run();
            try {
                if (!claimed.await(20, java.util.concurrent.TimeUnit.SECONDS)) throw new AssertionError("no claim");
                // (Refused, the stream is closed by who asked, before the drain comes to it.)
                goneBy.run();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        };
        return () -> {
            ClientConnection.agentClaimed = null;
            ClientConnection.drainDecided = null;
        };
    }

    /** Closes the tunnels on streams, as a stop of {@code relay} does first. */
    public static void closeCarried(HttpProxyServer relay) {
        listener(relay).closeCarried();
    }

    /** Sets how long {@link #closeCarried} has. */
    public static void closeCarriedWithin(HttpProxyServer relay, Duration limit) {
        listener(relay).closeCarriedMillis = limit.toMillis();
    }

    /** {@return whether a tunnel of {@code backend} is writing something its agent gives no window for} */
    public static boolean closing(HttpProxyServer relay, String backend) {
        return listener(relay).registry().carried().stream().anyMatch(c -> c.writeStartedNanos != 0);
    }
}
