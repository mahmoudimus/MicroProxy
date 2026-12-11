package org.microproxy.impl;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.LockSupport;
import org.microproxy.TunnelPrincipal;

/**
 * A relay's reverse tunnels, by backend: the agents' connections the relay took over as the
 * HTTP/2 client ({@link #adopt}), and the streams user requests take on them ({@link #stream}).
 *
 * <p>The connections are kept in an {@link Http2Origins} of the relay's own ({@link
 * Http2Origins#forTunnels}), under the backend's key ({@link #key}): a stream goes to the agent of
 * its backend with the fewest streams that has room, and never to another backend's. Nothing
 * makes a connection on demand, so a request for a backend that has no agent gets no stream at
 * once, and one whose agents are all full waits a while for a stream to end ({@link #stream(String,
 * ServerConnection, ClientFlowContext, String, boolean, long)}): {@link #hasAgents} tells the two
 * apart.
 *
 * <p>Thread-safe.
 */
final class TunnelRegistry {

    /**
     * One connected agent, for the admin's listing.
     *
     * @param backend the backend its tunnel serves
     * @param agentId who the agent is, as its {@link org.microproxy.TunnelAuthenticator} said
     * @param remoteAddress where the agent connected from
     * @param connectedAt when the relay took the tunnel over
     * @param activeStreams the streams reserved or open on the tunnel now
     * @param goingAway whether the tunnel takes no new streams (the agent sent GOAWAY, or it is
     *     closing) while its streams finish
     */
    record Agent(String backend, String agentId, InetSocketAddress remoteAddress, Instant connectedAt,
            int activeStreams, boolean goingAway) {}

    /** What the registry knows of a connection besides what the connection itself does. */
    private record Entry(TunnelPrincipal principal, InetSocketAddress remoteAddress, Instant connectedAt) {}

    /** How long a request waiting for a stream first pauses before it looks again, in nanoseconds. */
    static final long FIRST_PAUSE_NANOS = TimeUnit.MILLISECONDS.toNanos(1);
    /** The longest pause between two looks, in nanoseconds: how late a waiting request may see a free stream. */
    static final long MAX_PAUSE_NANOS = TimeUnit.MILLISECONDS.toNanos(20);

    private final Http2Origins origins;
    /** The requests waiting for a stream now (for tests). */
    private final AtomicInteger waiting = new AtomicInteger();
    /** The tunnels taken over and not yet seen closed. */
    private final Map<Http2UpstreamConnection, Entry> agents = new ConcurrentHashMap<>();

    /**
     * @param keepalive how long a tunnel goes between PINGs
     * @param pingAckTimeout how long a PING may go unanswered before the tunnel closes
     */
    TunnelRegistry(DefaultHttpProxyServer server, Duration keepalive, Duration pingAckTimeout) {
        this.origins = Http2Origins.forTunnels(server, keepalive, pingAckTimeout);
    }

    /** {@return the key a backend's tunnels are kept under, which no other backend's equals} */
    static Http2Origins.Key key(String backend) {
        return new Http2Origins.Key(Http2Origins.TUNNEL_ISOLATION, hostAndPort(backend));
    }

    /** {@return how a backend's tunnels name their server: {@code tunnel:<backend>}} */
    static String hostAndPort(String backend) {
        return "tunnel:" + backend;
    }

    /**
     * Takes over {@code carrier}, an agent's connection the relay answered {@code 101} on: starts
     * HTTP/2 on it as the client and keeps it for the streams of {@code principal}'s backend.
     *
     * @param remoteAddress where the agent connected from
     * @throws IOException if HTTP/2 could not be started, or the relay is stopping (the carrier is
     *     closed)
     */
    Http2UpstreamConnection adopt(ServerConnection carrier, TunnelPrincipal principal, InetSocketAddress remoteAddress)
            throws IOException {
        Http2UpstreamConnection c = origins.adoptTunnel(carrier, key(principal.backend()));
        agents.keySet().removeIf(Http2UpstreamConnection::isClosed);
        agents.put(c, new Entry(principal, remoteAddress, Instant.now()));
        return c;
    }

    /**
     * A stream for a user request on a tunnel of {@code backend}: on the one with the fewest
     * streams that has room. Never waits.
     *
     * @param flow the user's exchange
     * @param log the exchange's log prefix
     * @param headRequest whether the request is a {@code HEAD}
     * @return the stream, or null if the backend has no tunnel with room: none at all ({@link
     *     #hasAgents} false), or all at the agents' SETTINGS_MAX_CONCURRENT_STREAMS
     * @throws IOException if the relay is stopping
     */
    ServerConnection stream(String backend, ClientFlowContext flow, String log, boolean headRequest) throws IOException {
        Http2Origins.Key key = key(backend);
        ServerConnection stream = origins.stream(key, null, flow, hostAndPort(backend), log, headRequest, 0);
        // No stream claims the making of a connection, which never comes for a tunnel: given
        // back at once, so no other request waits for it.
        if (stream == null) origins.connectFailed(key);
        return stream;
    }

    /**
     * A stream for a user request on a tunnel of {@code backend}: on the one with the fewest
     * streams that has room, other than {@code avoid}'s unless no other has room. When the backend
     * has agents but every one is at its SETTINGS_MAX_CONCURRENT_STREAMS, waits up to {@code
     * waitMillis} for a stream to end (or an agent to connect), looking again after pauses that
     * grow from {@link #FIRST_PAUSE_NANOS} to {@link #MAX_PAUSE_NANOS}: a tunnel says nothing when
     * one of its streams ends. Gives up at once when the backend has no agent left.
     *
     * @param avoid the carrier of a tunnel that left the request unprocessed ({@code
     *     REFUSED_STREAM}, or a {@code GOAWAY} below its stream), to use only when no other has
     *     room; null for none
     * @param flow the user's exchange
     * @param log the exchange's log prefix
     * @param headRequest whether the request is a {@code HEAD}
     * @param waitMillis how long to wait for room, 0 not to
     * @return the stream, or null if the backend has no agent ({@link #hasAgents} false), or none
     *     had room within {@code waitMillis}
     * @throws IOException if the relay is stopping, or the thread is interrupted while it waits
     */
    ServerConnection stream(String backend, ServerConnection avoid, ClientFlowContext flow, String log,
            boolean headRequest, long waitMillis) throws IOException {
        Http2Origins.Key key = key(backend);
        String hostAndPort = hostAndPort(backend);
        ServerConnection stream = origins.tunnelStream(key, avoid, flow, hostAndPort, log, headRequest);
        if (stream != null || waitMillis <= 0) return stream;
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(waitMillis);
        long pause = FIRST_PAUSE_NANOS;
        waiting.incrementAndGet();
        try {
            while (hasAgents(backend)) {
                long left = deadline - System.nanoTime();
                if (left <= 0) return null;
                LockSupport.parkNanos(Math.min(pause, left));
                if (Thread.interrupted()) {
                    Thread.currentThread().interrupt();
                    throw new java.io.InterruptedIOException("interrupted waiting for a tunnel stream to " + backend);
                }
                stream = origins.tunnelStream(key, avoid, flow, hostAndPort, log, headRequest);
                if (stream != null) return stream;
                pause = Math.min(pause * 2, MAX_PAUSE_NANOS);
            }
            return null;
        } finally {
            waiting.decrementAndGet();
        }
    }

    /**
     * The identity of the agent whose tunnel {@code stream} is on ({@link
     * org.microproxy.TunnelPrincipal#agentId()}), for the flow of the request it carries.
     *
     * @param stream a stream {@link #stream} returned
     * @return the agent's identity, or null if the stream is not on a tunnel of this registry's
     */
    String agentId(ServerConnection stream) {
        if (!(stream instanceof Http2UpstreamStream s)) return null;
        Entry entry = agents.get(s.connection());
        return entry == null ? null : entry.principal().agentId();
    }

    /** {@return the requests waiting for a stream now (for tests)} */
    int waiting() {
        return waiting.get();
    }

    /** {@return whether {@code backend} has a tunnel that takes new streams, full or not} */
    boolean hasAgents(String backend) {
        return !origins.connections(key(backend)).isEmpty();
    }

    /** {@return the tunnels of {@code backend} that take new streams, full or not} */
    List<Http2UpstreamConnection> tunnels(String backend) {
        return origins.connections(key(backend));
    }

    /** {@return the connected agents, by backend, then oldest first; closed tunnels are left out} */
    List<Agent> snapshot() {
        List<Agent> out = new ArrayList<>();
        for (Map.Entry<Http2UpstreamConnection, Entry> e : agents.entrySet()) {
            Http2UpstreamConnection c = e.getKey();
            if (c.isClosed()) {
                agents.remove(c, e.getValue());
                continue;
            }
            Entry entry = e.getValue();
            out.add(new Agent(entry.principal().backend(), entry.principal().agentId(), entry.remoteAddress(),
                    entry.connectedAt(), c.streamCount(), !c.usable()));
        }
        out.sort(Comparator.comparing(Agent::backend).thenComparing(Agent::connectedAt));
        return out;
    }

    /** {@return the tunnels' connections, by backend key (for tests)} */
    Http2Origins origins() {
        return origins;
    }

    /** Closes every tunnel (GOAWAY, then the connection): streams still open fail. */
    void close() {
        origins.closeAll();
        agents.clear();
    }
}
