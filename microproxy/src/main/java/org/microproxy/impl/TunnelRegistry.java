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
import org.microproxy.TunnelPrincipal;

/**
 * A relay's reverse tunnels, by backend: the agents' connections the relay took over as the
 * HTTP/2 client ({@link #adopt}), and the streams user requests take on them ({@link #stream}).
 *
 * <p>The connections are kept in an {@link Http2Origins} of the relay's own ({@link
 * Http2Origins#forTunnels}), under the backend's key ({@link #key}): a stream goes to the agent of
 * its backend with the fewest streams that has room, and never to another backend's. Nothing
 * makes a connection on demand, so a request for a backend whose agents are all full, or that has
 * none, gets no stream and does not wait: {@link #hasAgents} tells the two apart.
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

    private final Http2Origins origins;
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
