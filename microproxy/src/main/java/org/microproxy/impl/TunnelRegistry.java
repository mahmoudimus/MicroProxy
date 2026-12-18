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
import java.util.concurrent.atomic.LongAdder;
import java.util.concurrent.locks.LockSupport;
import java.util.function.Consumer;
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
 * apart. An agent that allows no streams (SETTINGS_MAX_CONCURRENT_STREAMS 0, sent while its
 * backend is unhealthy) counts as none, and one that sent GOAWAY is out of the registry at once,
 * while its streams in flight finish.
 *
 * <p>It counts the relay's {@code reverse_tunnel.<backend>.*} stats ({@link
 * ProtocolStats.ReverseTunnelStats}): the tunnels it takes over, the streams it hands out, and the
 * requests that find no agent; the gauges read the tunnels it lists ({@link #snapshot}).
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
     * @param requests the streams the relay opened on the tunnel for user requests, retries included
     */
    record Agent(String backend, String agentId, InetSocketAddress remoteAddress, Instant connectedAt,
            int activeStreams, boolean goingAway, long requests) {}

    /**
     * What the registry knows of a connection besides what the connection itself does.
     *
     * @param requests the streams handed out on it
     */
    private record Entry(TunnelPrincipal principal, InetSocketAddress remoteAddress, Instant connectedAt,
            LongAdder requests) {}

    /** How long a request waiting for a stream first pauses before it looks again, in nanoseconds. */
    static final long FIRST_PAUSE_NANOS = TimeUnit.MILLISECONDS.toNanos(1);
    /** The longest pause between two looks, in nanoseconds: how late a waiting request may see a free stream. */
    static final long MAX_PAUSE_NANOS = TimeUnit.MILLISECONDS.toNanos(20);

    private final Http2Origins origins;
    /** The requests waiting for a stream now (for tests). */
    private final AtomicInteger waiting = new AtomicInteger();
    /** The tunnels taken over and not yet seen closed. */
    private final Map<Http2UpstreamConnection, Entry> agents = new ConcurrentHashMap<>();
    /** The relay's {@code reverse_tunnel.<backend>.*} stats. */
    private final ProtocolStats.ReverseTunnels stats;
    /**
     * Runs in {@link #adopt} once the tunnel can take streams, with its connection; null for
     * nothing. Replaceable by tests, to see what the registry shows at that moment.
     */
    volatile Consumer<Http2UpstreamConnection> afterAdopt;

    /**
     * @param keepalive how long a tunnel goes between PINGs
     * @param pingAckTimeout how long a PING may go unanswered before the tunnel closes
     */
    TunnelRegistry(DefaultHttpProxyServer server, Duration keepalive, Duration pingAckTimeout) {
        this.origins = Http2Origins.forTunnels(server, keepalive, pingAckTimeout);
        this.stats = server.stats.reverseTunnels;
        stats.relay(new ProtocolStats.ReverseTunnels.Live() {
            @Override
            public long tunnels(ProtocolStats.ReverseTunnelStats counted) {
                return live(counted, false);
            }

            @Override
            public long streams(ProtocolStats.ReverseTunnelStats counted) {
                return live(counted, true);
            }
        });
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
        agents.keySet().removeIf(Http2UpstreamConnection::isClosed);
        // Made before the origins' lock is taken: the stats have a lock of their own.
        ProtocolStats.ReverseTunnelStats counted = stats.backend(principal.backend());
        // Listed and counted before the tunnel can take a stream, so its agent's requests miss none.
        Http2UpstreamConnection c = origins.adoptTunnel(carrier, key(principal.backend()), adopted -> {
            agents.put(adopted, new Entry(principal, remoteAddress, Instant.now(), new LongAdder()));
            counted.cxTotal.inc();
        });
        Consumer<Http2UpstreamConnection> hook = afterAdopt;
        if (hook != null) hook.accept(c);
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
        ServerConnection stream = origins.stream(key, null, null, flow, hostAndPort(backend), log, headRequest, 0);
        // No stream claims the making of a connection, which never comes for a tunnel: given
        // back at once, so no other request waits for it.
        if (stream == null) origins.connectFailed(key);
        return counted(backend, stream);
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
        try {
            return counted(backend, awaitStream(backend, avoid, flow, log, headRequest, waitMillis));
        } catch (IOException e) {
            counted(backend, null); // a relay that is stopping has no agent left: 503, UH
            throw e;
        }
    }

    /**
     * Counts what {@link #stream} gives {@code backend}: a stream in {@code rq_total} (and in its
     * agent's {@link Agent#requests()}), none in {@code no_agent} when the backend has no agent, as
     * the request is then answered {@code 503} ({@code UH}).
     */
    private ServerConnection counted(String backend, ServerConnection stream) {
        if (stream == null) {
            if (!hasAgents(backend)) stats.backend(backend).noAgent.inc();
            return null;
        }
        stats.backend(backend).rqTotal.inc();
        if (stream instanceof Http2UpstreamStream s) {
            ServerConnection carrier = s.carrier();
            for (Map.Entry<Http2UpstreamConnection, Entry> e : agents.entrySet()) {
                if (e.getKey().carrier == carrier) {
                    e.getValue().requests().increment();
                    break;
                }
            }
        }
        return stream;
    }

    /** {@link #stream(String, ServerConnection, ClientFlowContext, String, boolean, long)}, uncounted. */
    private ServerConnection awaitStream(String backend, ServerConnection avoid, ClientFlowContext flow, String log,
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

    /**
     * {@return whether {@code backend} has a tunnel that takes new streams, full or not} A tunnel
     * whose agent allows no streams at all (SETTINGS_MAX_CONCURRENT_STREAMS 0, its backend
     * unhealthy) does not count: a backend whose agents have all paused has no agent to wait for.
     */
    boolean hasAgents(String backend) {
        for (Http2UpstreamConnection c : origins.connections(key(backend))) {
            if (!c.refusesStreams()) return true;
        }
        return false;
    }

    /**
     * {@return whether {@code backend} has a tunnel connected that has not gone away, paused or
     * not} Unlike {@link #hasAgents}, a tunnel whose agent allows no streams now
     * (SETTINGS_MAX_CONCURRENT_STREAMS 0, its backend unhealthy) counts: routing ({@link
     * TunnelRouter}) knows its backend by it, whose requests then get {@code 503} ({@code UH}),
     * not {@code 404}.
     */
    boolean connected(String backend) {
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
                    entry.connectedAt(), c.streamCount(), !c.usable(), entry.requests().sum()));
        }
        out.sort(Comparator.comparing(Agent::backend).thenComparing(Agent::connectedAt));
        return out;
    }

    /**
     * The tunnels open now of the backends that count in {@code counted}, or with {@code streams}
     * the streams reserved or open on them: what the {@code cx_active} and {@code rq_active}
     * gauges show. Forgets the tunnels it finds closed.
     */
    private long live(ProtocolStats.ReverseTunnelStats counted, boolean streams) {
        long n = 0;
        for (Map.Entry<Http2UpstreamConnection, Entry> e : agents.entrySet()) {
            Http2UpstreamConnection c = e.getKey();
            if (c.isClosed()) {
                agents.remove(c, e.getValue());
            } else if (stats.counted(e.getValue().principal().backend()) == counted) {
                n += streams ? c.streamCount() : 1;
            }
        }
        return n;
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
