package org.microproxy.impl;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.LongSupplier;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import org.microproxy.ChainedProxy;
import org.microproxy.Group;
import org.microproxy.FullFlowContext;

/**
 * The proxy's HTTP/2 connections to origin servers ({@link Http2UpstreamConnection}), by key, and
 * the streams on them that exchanges take ({@link #stream}).
 *
 * <p>A {@link Key} names everything that must match for two exchanges to share a connection: the
 * target's authority, and its isolation: the route (direct, or which chained proxy), the MITM
 * manager that set up its TLS, and, unless the connection may serve every client (the shared pool
 * is on, and nothing about the connection is particular to one client), the client connection it
 * belongs to. So connections that carry a PROXY protocol header, or whose TLS a MITM manager set up
 * for one client, are never shared.
 *
 * <p>Connections are indexed by isolation, then by the authorities they serve: the one each was
 * made for and, with connection coalescing on ({@link
 * org.microproxy.Http2Options#coalesceConnections()}), the others found to share it ({@link
 * Http2Coalescing}). An exchange with an {@link Http2Coalescing.Request} that finds no connection
 * with room for its authority looks at the other connections of its isolation, never beyond: each
 * one that may serve the authority (by its certificate, TLS context, and address or ORIGIN frame)
 * is indexed under it from then on, so later exchanges find it at once. An exchange without one
 * takes only connections made for its own authority: a dedicated connection, such as the one a
 * request answered {@code 421} on a coalesced connection is sent again on.
 *
 * <p>Exchanges for a key share its connections, each up to the server's
 * SETTINGS_MAX_CONCURRENT_STREAMS; when all are full (or there are none), the exchange makes a new
 * connection, which offers {@code h2} with ALPN. While one connection is being made for a key,
 * other exchanges for it wait for that one (once) instead of making their own, so a burst of
 * streams shares one connection from the start. Servers that answer the handshake without {@code
 * h2} are remembered, so their exchanges do not wait for each other again.
 *
 * <p>A connection made for an intercepted {@code CONNECT} waits for its client's ClientHello
 * before its TLS handshake ({@link #awaitingClientHello}). Others wait for such a connection only
 * for {@link #CLIENT_HELLO_GRACE_NANOS} from when that wait began: a client that is slow to send
 * its ClientHello, or never sends one, does not hold up other clients for longer.
 *
 * <p>The proxy keeps a second instance for its HTTP/2 connections to chained proxies ({@link
 * #forChainedProxies}), which carry its {@code CONNECT} tunnels and plain-HTTP proxy requests to
 * any server: there a key's authority is the chained proxy's, its isolation the proxy itself (its
 * TLS, credentials and local address), and connections are never coalesced.
 *
 * <p>A relay keeps a third ({@link #forTunnels}) for its reverse tunnels: connections it accepted
 * from agents and took over as the HTTP/2 client ({@link #adoptTunnel}), never made by an
 * exchange. There a key is a backend's ({@link #TUNNEL_ISOLATION}, {@code tunnel:<backend>}), an
 * exchange takes a stream on the connection with the fewest streams, and connections are never
 * coalesced, closed for being idle, or made on demand.
 *
 * <p>A connection many of whose streams were reset lately is tired ({@link
 * Http2UpstreamConnection#tiredFor}): with only tired ones to take a stream on, an exchange makes a
 * connection, until there are {@link #MAX_TIRED}. It is the only one to try while they are tired:
 * others share them meanwhile, and so does it if it fails.
 *
 * <p>A connection whose making is interrupted by its exchange's duration limit is closed, though others
 * may wait for it. The next exchange to make one for the key, if it comes soon, makes it to the end
 * ({@link #toTheEnd}), whatever its own limit: with limits shorter than a server takes to connect, there
 * would never be one.
 *
 * <p>All state is guarded by {@link #lock}, which may be held while taking a connection's state
 * lock (or its {@link Http2Coalescing.Peer}'s), never the other way round.
 */
final class Http2Origins {

    /** With so many tired connections for a key, exchanges share them rather than make another. */
    static final int MAX_TIRED = 3;

    /** Keys remembered as reaching servers that chose HTTP/1.1. */
    private static final int MAX_HTTP1_KEYS = 4096;

    /**
     * How long others wait for a connection whose making waits for its client's ClientHello:
     * enough for a client that sends it right after the {@code CONNECT}'s answer.
     */
    static final long CLIENT_HELLO_GRACE_NANOS = TimeUnit.MILLISECONDS.toNanos(200);

    /**
     * The isolation of a relay's tunnels ({@link #forTunnels}), whose authorities are backend
     * names ({@code tunnel:<backend>}) and kept exactly as given: as a {@code host:port}, {@code
     * tunnel:0443} would normalize to {@code tunnel:443}, another backend's.
     */
    static final String TUNNEL_ISOLATION = "tunnel|relay";

    /**
     * What an exchange's HTTP/2 connection must match: the server's {@code authority} and its
     * {@code isolation}, everything else that keeps connections apart (mode, route or hop, MITM
     * manager, owning client connection). Connections are coalesced only within one isolation.
     *
     * @param isolation what besides the authority two exchanges must have in common to share a
     *     connection
     * @param group whose the exchanges are; null without groups
     * @param authority the server's {@code host:port}, kept as {@link Http2Coalescing#authority}
     *     normalizes it (the host in lower case); in {@link #TUNNEL_ISOLATION}, a backend's {@code
     *     tunnel:<backend>}, kept as it is
     */
    record Key(String isolation, Group group, String authority) {

        /** One without groups. */
        Key(String isolation, String authority) {
            this(isolation, null, authority);
        }

        /** What two connections have in common that may serve each other's authority: the isolation alone without groups. */
        Object apart() {
            return group == null ? isolation : new Apart(isolation, group);
        }

        Key {
            if (!TUNNEL_ISOLATION.equals(isolation)) {
                String normalized = Http2Coalescing.authority(authority);
                authority = normalized != null ? normalized : authority.toLowerCase(Locale.ROOT);
            }
        }

        @Override
        public String toString() {
            return (group == null ? "" : "group " + group + "|") + isolation + "|" + authority;
        }
    }

    /** The {@link Key}s whose connections may serve each other's authorities: no others are ever looked through. */
    private record Apart(String isolation, Group group) {}

    private final DefaultHttpProxyServer server;
    /** Whether the connections go to chained proxies ({@link #forChainedProxies}), not to origin servers. */
    final boolean chainedProxies;
    /** Whether the connections are a relay's tunnels to its agents ({@link #forTunnels}). */
    final boolean tunnels;
    /** With {@link #tunnels}: how long a tunnel goes between PINGs, in nanoseconds; else 0. */
    final long keepaliveNanos;
    /** With {@link #tunnels}: how long a tunnel's PING may go unanswered before it closes, in nanoseconds; else 0. */
    final long pingAckTimeoutNanos;
    /** With {@link #tunnels}: told of each tunnel once it is no longer listed, and once closed; else null. */
    private final Consumer<Http2UpstreamConnection> forgotten;
    /**
     * Runs in {@link #adoptTunnel} once the tunnel has started, before it is listed; null for
     * nothing. Replaceable by tests.
     */
    volatile Consumer<Http2UpstreamConnection> afterTunnelStart;
    /** Run as a stream is about to be reserved, with {@link Tls#TEST_HOOKS}. */
    volatile Runnable reserving;
    /** Run once HTTP/2 has started on a connection that nobody can find yet, with {@link Tls#TEST_HOOKS}. */
    volatile Runnable started;
    final ReentrantLock lock = new ReentrantLock();
    /** Signalled when a connection is made, or making one ended. */
    private final Condition changed = lock.newCondition();
    /**
     * Open connections by isolation, then by the authorities they serve: each under the one it
     * was made for, and under those coalesced onto it.
     */
    private final Map<Object, Map<String, List<Http2UpstreamConnection>>> open = new HashMap<>();
    /** Keys a connection is being made for, and by which thread. */
    private final Map<Key, Thread> connecting = new HashMap<>();
    /**
     * Keys whose connection is made but waits for its client's ClientHello before its TLS
     * handshake, and since when ({@link System#nanoTime()}).
     */
    private final Map<Key, Long> awaitingClient = new HashMap<>();
    private final Map<Key, Boolean> http1Only = new LinkedHashMap<>(64, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<Key, Boolean> eldest) {
            return size() > MAX_HTTP1_KEYS;
        }
    };
    /** Keys the making of whose last connection a duration limit interrupted, and when ({@link #clock}). */
    private final Map<Key, Long> cutShort = new LinkedHashMap<>(16, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<Key, Long> eldest) {
            return size() > MAX_HTTP1_KEYS;
        }
    };
    /** The clock for {@link #cutShort}; replaceable by tests. */
    volatile LongSupplier clock = System::nanoTime;
    private boolean closed;
    /** The threads that read or close the connections, listed here or not. */
    final ClosingThreads closing = new ClosingThreads();

    Http2Origins(DefaultHttpProxyServer server) {
        this(server, false);
    }

    private Http2Origins(DefaultHttpProxyServer server, boolean chainedProxies) {
        this.server = server;
        this.chainedProxies = chainedProxies;
        this.tunnels = false;
        this.forgotten = null;
        this.keepaliveNanos = 0;
        this.pingAckTimeoutNanos = 0;
    }

    private Http2Origins(DefaultHttpProxyServer server, Duration keepalive, Duration pingAckTimeout,
            Consumer<Http2UpstreamConnection> forgotten) {
        this.server = server;
        this.chainedProxies = false;
        this.tunnels = true;
        this.forgotten = forgotten;
        this.keepaliveNanos = keepalive.toNanos();
        this.pingAckTimeoutNanos = pingAckTimeout.toNanos();
    }

    /**
     * The HTTP/2 connections to chained proxies ({@link org.microproxy.ChainedProxy#http2()}),
     * whose streams are the {@code CONNECT} tunnels and proxy requests of exchanges with any
     * server; never coalesced.
     */
    static Http2Origins forChainedProxies(DefaultHttpProxyServer server) {
        return new Http2Origins(server, true);
    }

    /**
     * A relay's reverse tunnels: the connections agents opened and upgraded, which the relay took
     * over as the HTTP/2 client ({@link #adoptTunnel}), keyed by backend ({@link
     * #TUNNEL_ISOLATION}). An exchange takes a stream on the one with the fewest streams that has
     * room. They are never coalesced, never closed for being idle, and PINGed every {@code
     * keepalive}; one whose PING goes unanswered for {@code pingAckTimeout} is closed.
     *
     * @param keepalive how long a tunnel goes between PINGs, positive
     * @param pingAckTimeout how long a PING may go unanswered, positive
     * @param forgotten told of each tunnel once it is no longer listed (GOAWAY, closed), and again
     *     once it has closed, under the lock that reserves streams, maybe more than once; of those
     *     {@link #closeAll} closes, only once closed
     */
    static Http2Origins forTunnels(DefaultHttpProxyServer server, Duration keepalive, Duration pingAckTimeout,
            Consumer<Http2UpstreamConnection> forgotten) {
        return new Http2Origins(server, keepalive, pingAckTimeout, forgotten);
    }

    /**
     * Which of a backend's tunnels a request takes first ({@link #tunnelStream}), asked under the
     * lock that reserves the stream.
     */
    interface TunnelPreference {
        /**
         * {@return the tunnels to try first, from {@code tunnels} (those that take new streams):
         * empty for none, or null to reserve nothing, {@link #tunnelStream} then giving null}
         */
        Set<Http2UpstreamConnection> pick(List<Http2UpstreamConnection> tunnels);

        /**
         * {@return whether to reserve nothing after none of {@code picked} had room, {@link
         * #tunnelStream} then giving null, rather than go on to the other tunnels}
         */
        boolean retryAfterMiss(Set<Http2UpstreamConnection> picked);
    }

    /**
     * A stream for an exchange on an open connection for {@code key} with room for it, or on the
     * connection another exchange is making for it, waited for up to {@code waitMillis} (once).
     * With {@code coalescing}, before waiting, one on a connection of the same isolation made for
     * another authority that may serve this one; without, only one on a connection made for
     * {@code key}.
     *
     * @param coalescing what lets the exchange take a connection made for another authority, or
     *     null to take only one made for its own
     * @param proxy the chained proxy picked for the exchange, whose {@link ChainedProxy#filterRequest}
     *     it gets: not always the one the connection was made with, which may be another object for
     *     the same proxy; null for the connection's
     * @param waitMillis how long to wait at most; 0 for only a connection there is: then null claims
     *     the making of none, and there is nothing to report
     * @return the stream, or null: the caller connects itself, then reports with {@link #adopt},
     *     {@link #negotiatedHttp1} or {@link #connectFailed}
     */
    ServerConnection stream(Key key, Http2Coalescing.Request coalescing, ChainedProxy proxy, ClientFlowContext flow,
            String hostAndPort, String log, boolean headRequest, long waitMillis) throws IOException {
        return stream(key, coalescing, proxy, flow, hostAndPort, log, headRequest, waitMillis, null, false, false);
    }

    /**
     * As {@link #stream(Key, Http2Coalescing.Request, ChainedProxy, ClientFlowContext, String, String,
     * boolean, long)}, on a connection {@code eligible} accepts (null: any), checked as the stream is
     * reserved, after any wait and among coalesced connections too. One it refuses is passed over as
     * if it were not there: the caller may make a connection of its own. With {@code retireRefused},
     * one refused with no streams is retired, if it has none then, checked and marked under its
     * reservation lock: no request would take it again, and it would only wait to time out. With
     * {@code tired}, a tired connection is taken if no other has room, however few there are.
     */
    ServerConnection stream(Key key, Http2Coalescing.Request coalescing, ChainedProxy proxy, ClientFlowContext flow,
            String hostAndPort, String log, boolean headRequest, long waitMillis,
            java.util.function.Predicate<Http2UpstreamConnection> eligible, boolean retireRefused, boolean tired)
            throws IOException {
        List<Http2UpstreamConnection> refused = new ArrayList<>();
        java.util.function.Predicate<Http2UpstreamConnection> check = eligible == null ? null : c -> {
            if (eligible.test(c)) return true;
            if (retireRefused && c.streamCount() == 0 && !refused.contains(c)) refused.add(c);
            return false;
        };
        Function<List<Http2UpstreamConnection>, ServerConnection> take = list -> reserve(
                check == null ? list : list.stream().filter(check).toList(), key, proxy, flow, hostAndPort, log,
                headRequest, tired);
        try {
            return stream(key, coalescing, take, waitMillis);
        } finally {
            // (Each on its own: a chained proxy's disconnected() that throws as one closes leaves the
            // others, and the stream reserved is returned.)
            ServerConnection.forEachOnItsOwn(refused,
                    c -> c.retireUnused("not on the route the chained proxy manager gives"));
        }
    }

    private ServerConnection stream(Key key, Http2Coalescing.Request coalescing,
            Function<List<Http2UpstreamConnection>, ServerConnection> take, long waitMillis) throws IOException {
        if (coalescing != null) {
            ServerConnection coalesced = coalesce(key, coalescing, take);
            if (coalesced != null) return coalesced;
        }
        return find(key, coalescing == null, waitMillis, take);
    }

    /**
     * The TLS session of an open connection for {@code key} (or, with {@code coalescing}, of one
     * that may serve it), waiting (once) for one being made: an intercepted {@code CONNECT} needs
     * no connection of its own when its requests will take streams on that one.
     *
     * @return the session, or null: the caller connects itself, then reports as for {@link #stream}
     */
    SSLSession session(Key key, Http2Coalescing.Request coalescing, long waitMillis) throws IOException {
        Function<List<Http2UpstreamConnection>, SSLSession> take = list -> list.isEmpty()
                || !(list.getFirst().carrier.socket instanceof SSLSocket tls) ? null : tls.getSession();
        if (coalescing != null) {
            SSLSession coalesced = coalesce(key, coalescing, take);
            if (coalesced != null) return coalesced;
        }
        return find(key, coalescing == null, waitMillis, take);
    }

    /**
     * What {@code take} finds among the connections that serve {@code key}'s authority, then among
     * the other connections of its isolation that may serve it by {@code request}'s checks (each
     * indexed under the authority from then on); null if none does. The TLS context and the
     * address are looked up outside the lock, once, and only when a connection needs them.
     */
    private <T> T coalesce(Key key, Http2Coalescing.Request request, Function<List<Http2UpstreamConnection>, T> take)
            throws IOException {
        List<Http2UpstreamConnection> toCheck = new ArrayList<>();
        boolean needsAddress = false;
        lock.lock();
        try {
            if (closed) throw new IOException("the proxy is stopping");
            ClientWaits.check();
            T found = take.apply(served(key, false));
            if (found != null) return found;
            for (Http2UpstreamConnection c : members(key.apart())) {
                if (c.coalescing == null || c.coalescing.serves(key.authority())) continue;
                switch (c.coalescing.verdict(request)) {
                    case CHECK_TLS -> toCheck.add(c);
                    case CHECK_ADDRESS -> {
                        if (request.resolver() != null) {
                            toCheck.add(c);
                            needsAddress = true;
                        }
                    }
                    case SERVES, REFUSED -> {
                        // listed already (and tried above), or not to be
                    }
                }
            }
        } finally {
            lock.unlock();
        }
        if (toCheck.isEmpty()) return null;
        Http2Coalescing.Lookup lookup = Http2Coalescing.Lookup.of(request, needsAddress);
        lock.lock();
        try {
            if (closed) throw new IOException("the proxy is stopping");
            ClientWaits.check();
            List<Http2UpstreamConnection> admitted = new ArrayList<>();
            for (Http2UpstreamConnection c : toCheck) {
                if (c.usable() && c.coalescing.admit(request, lookup.context(), lookup.address())) {
                    index(c, key.authority());
                    admitted.add(c);
                }
            }
            return admitted.isEmpty() ? null : take.apply(admitted);
        } finally {
            lock.unlock();
        }
    }

    /**
     * What {@code take} finds among {@code key}'s usable connections (only those made for it when
     * {@code dedicated}), waiting (once) for a connection another thread is making; null when there
     * is nothing to wait for, after claiming the making of the connection for the calling thread
     * unless another thread has.
     */
    private <T> T find(Key key, boolean dedicated, long waitMillis, Function<List<Http2UpstreamConnection>, T> take)
            throws IOException {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(Math.max(0, waitMillis));
        Thread waitedFor = null;
        lock.lock();
        try {
            while (true) {
                if (closed) throw new IOException("the proxy is stopping");
                ClientWaits.check();
                T found = take.apply(served(key, dedicated));
                if (found != null) return found;
                if (waitMillis == 0) return null;
                boolean http1 = http1Only.containsKey(key);
                served(key, dedicated).forEach(Http2UpstreamConnection::otherTried);
                Thread maker = connecting.get(key);
                if (!http1 && (maker == null || !maker.isAlive())) {
                    ClientWaits.check();
                    connecting.put(key, Thread.currentThread());
                    return null;
                }
                // (While it is tried, or would speak HTTP/1.1, tired ones serve.)
                found = take.apply(served(key, dedicated));
                if (found != null) return found;
                if (http1 || maker == waitedFor || maker == Thread.currentThread()) return null;
                // Another exchange is making a connection for this key: wait for it, once, but not
                // for long while that connection waits for its client's ClientHello.
                long remaining = deadline - System.nanoTime();
                if (remaining <= 0) return null;
                while (connecting.get(key) == maker && remaining > 0 && !closed) {
                    long limit = remaining;
                    Long since = awaitingClient.get(key);
                    if (since != null) limit = Math.min(limit, since + CLIENT_HELLO_GRACE_NANOS - System.nanoTime());
                    if (limit <= 0) break;
                    ClientWaits.await(changed, limit);
                    remaining = deadline - System.nanoTime();
                }
                waitedFor = maker;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new InterruptedIOException("interrupted waiting for an HTTP/2 connection");
        } finally {
            lock.unlock();
        }
    }

    /**
     * A stream on one of {@code list}'s connections with room for it; null if none. The first in
     * the list with room, but with {@link #tunnels}, the one with the fewest streams (the first of
     * those). A tired one, the least tired first, only with {@code tired}, {@link #MAX_TIRED} of them,
     * or another tried in their place already. Holds lock.
     */
    private ServerConnection reserve(List<Http2UpstreamConnection> list, Key key, ChainedProxy proxy,
            ClientFlowContext flow, String hostAndPort, String log, boolean headRequest, boolean tired) {
        if (tunnels) list = leastLoadedFirst(list);
        Map<Http2UpstreamConnection, Long> tiredFor = tunnels ? Map.of() : tiredFor(list);
        if (!tiredFor.isEmpty()) {
            list = new ArrayList<>(list);
            if (tired || tiredFor.size() >= MAX_TIRED
                    || tiredFor.keySet().stream().allMatch(Http2UpstreamConnection::wasOtherTried)) {
                list.sort(Comparator.comparing(c -> tiredFor.getOrDefault(c, 0L)));
            } else {
                list.removeAll(tiredFor.keySet());
            }
        }
        for (Http2UpstreamConnection c : list) {
            boolean coalesced = !c.key.authority().equals(key.authority());
            ServerConnection stream = streamOn(c, false, coalesced, proxy, flow, hostAndPort, log, headRequest);
            if (stream != null) return stream;
        }
        return null;
    }

    /** The tired ones of {@code list}, and for how long each is. */
    private static Map<Http2UpstreamConnection, Long> tiredFor(List<Http2UpstreamConnection> list) {
        Map<Http2UpstreamConnection, Long> tiredFor = Map.of();
        for (Http2UpstreamConnection c : list) {
            long nanos = c.tiredFor();
            if (nanos <= 0) continue;
            if (tiredFor.isEmpty()) tiredFor = new HashMap<>();
            tiredFor.put(c, nanos);
        }
        return tiredFor;
    }

    /**
     * {@code list} by the streams each connection has (reserved or open), fewest first, in list
     * order among equals. The counts are taken once, so they cannot change during the sort.
     */
    private static List<Http2UpstreamConnection> leastLoadedFirst(List<Http2UpstreamConnection> list) {
        if (list.size() < 2) return list;
        int[] counts = new int[list.size()];
        Integer[] order = new Integer[list.size()];
        for (int i = 0; i < counts.length; i++) {
            counts[i] = list.get(i).streamCount();
            order[i] = i;
        }
        Arrays.sort(order, Comparator.comparingInt(i -> counts[i]));
        List<Http2UpstreamConnection> sorted = new ArrayList<>(list.size());
        for (int i : order) sorted.add(list.get(i));
        return sorted;
    }

    /**
     * A stream on {@code c} for an exchange with {@code hostAndPort}, if it has room; {@code
     * coalesced} when {@code c} was made for another authority. Holds lock.
     */
    private ServerConnection streamOn(Http2UpstreamConnection c, boolean first, boolean coalesced, ChainedProxy proxy,
            ClientFlowContext flow, String hostAndPort, String log, boolean headRequest) {
        if (proxy == null) proxy = c.carrier.chainedProxy;
        FullFlowContext context = new FullFlowContext(flow, hostAndPort, proxy, c.carrier.remoteAddress,
                () -> c.toProxy ? null : c.carrier.serverSslSession());
        Runnable hook = reserving;
        if (Tls.TEST_HOOKS && hook != null) hook.run();
        Http2UpstreamConnection.StreamState state = c.reserve(first, headRequest, log, context);
        if (state == null) return null;
        Http2UpstreamStream stream;
        try {
            stream = new Http2UpstreamStream(c, state, context, server.trackers, hostAndPort, coalesced, proxy);
        } catch (RuntimeException | Error e) {
            // (The reservation is given back: it would keep its place among the server's streams.)
            c.cancel(state);
            throw e;
        }
        if (coalesced) server.stats.http2Upstream.coalescedStreams.inc();
        return stream;
    }

    /**
     * Takes over {@code carrier}, a connection whose TLS handshake negotiated {@code h2}: starts
     * HTTP/2 on it and keeps it under {@code key} for other exchanges.
     *
     * @param lookupKey the key the connection was made for (by {@link #stream}), which may name
     *     another route than the one it took
     * @param owner the client connection a private connection belongs to, null if it is shared
     * @param flow the exchange to give the connection's first stream, or null for none
     * @param limitNanos how long starting HTTP/2 may take, 0 for no limit but the connection's own
     * @return that stream, or null without {@code flow}
     * @throws IOException if HTTP/2 could not be started, or the proxy is stopping (the carrier is closed)
     */
    ServerConnection adopt(ServerConnection carrier, Key lookupKey, Key key, Object owner, ClientFlowContext flow,
            String hostAndPort, String log, boolean headRequest, long limitNanos) throws IOException {
        return adopt(carrier, lookupKey, key, owner, flow, hostAndPort, log, headRequest, limitNanos, false, () -> Long.MAX_VALUE);
    }

    /** The exchange's limit was up once its connection was made: it gets no stream, and others have the connection. */
    static final class TooLate extends SocketTimeoutException {
        TooLate() {
            super("max_stream_duration reached as the connection was made");
        }
    }

    /**
     * As {@link #adopt(ServerConnection, Key, Key, Object, ClientFlowContext, String, String, boolean, long)},
     * for an exchange whose duration limit leaves it {@code left} nanoseconds, which bound the start only
     * as {@code limitNanos} says.
     *
     * @param bounded whether {@code limitNanos} minds what is left: a start that fails then may have been cut short
     * @throws TooLate if none are left once HTTP/2 has started: the connection is kept
     */
    ServerConnection adopt(ServerConnection carrier, Key lookupKey, Key key, Object owner, ClientFlowContext flow,
            String hostAndPort, String log, boolean headRequest, long limitNanos, boolean bounded, LongSupplier left)
            throws IOException {
        // (Before closed is looked at: a stopping proxy, which sets it first, waits for this thread, or
        // this starts nothing.)
        boolean added = closing.add(Thread.currentThread());
        try {
            return adopting(carrier, lookupKey, key, owner, flow, hostAndPort, log, headRequest, limitNanos, bounded, left);
        } finally {
            if (added) closing.remove(Thread.currentThread());
        }
    }

    boolean isClosed() {
        lock.lock();
        try {
            return closed;
        } finally {
            lock.unlock();
        }
    }

    private ServerConnection adopting(ServerConnection carrier, Key lookupKey, Key key, Object owner,
            ClientFlowContext flow, String hostAndPort, String log, boolean headRequest, long limitNanos,
            boolean bounded, LongSupplier left) throws IOException {
        Http2UpstreamConnection c = null;
        try {
            if (isClosed()) throw new IOException("the proxy is stopping");
            // (Over before anybody finds the connection: from then on no client's leaving closes it.)
            try (ClientWaits.Wait wait = ClientWaits.begin(carrier::closeAside)) {
                c = new Http2UpstreamConnection(server, this, carrier, key, owner);
                // The carrier now belongs to the HTTP/2 connection, not to a client or the pool's idle list.
                carrier.onDetach = null;
                carrier.perRequestLease = false;
                c.start(limitNanos);
                wait.done();
            }
        } catch (IOException | RuntimeException | Error e) {
            // However it fails, an Error too: no exchange waits for the connection, and the carrier
            // (which start closes) is closed, so that what it holds is given back.
            connectFailed(lookupKey, key.equals(lookupKey) ? bounded && left.getAsLong() <= 0 : null);
            if (c == null) carrier.close();
            else if (e instanceof ClientConnection.ClientFailure) c.shutdown("its client left");
            if (e instanceof IOException) ClientWaits.check();
            throw e;
        }
        ServerConnection first = null;
        boolean late = false;
        boolean kept = false;
        boolean tooLate = false;
        Runnable hook = started;
        if (Tls.TEST_HOOKS && hook != null) hook.run();
        boolean gone = false;
        boolean refused = false;
        boolean ownerGone = false;
        boolean ended = false;
        lock.lock();
        try {
            // (Looked at here: a stream reserved in vain would count against the connection's limits.)
            tooLate = flow != null && left.getAsLong() <= 0;
            // (Here: closeOwnedBy, which closes what is listed, comes after the owner is closed.)
            ownerGone = ClientConnection.ownerClosed(owner);
            // (Here: what ends it from now on takes it off the list, which needs this lock.)
            ended = !c.usable();
            gone = ClientWaits.overForStream();
            // (Its group is gone, or may not reach the server any more: nobody is to have the connection.)
            refused = ClientWaits.overForAll();
            if (flow != null && !tooLate && !gone && !ownerGone && !ended) {
                first = streamOn(c, true, false, null, flow, hostAndPort, log, headRequest);
            }
            c.startAge();
            late = closed;
            if (!late && !ownerGone && !ended && !refused) {
                index(c, key.authority());
                http1Only.remove(key);
                http1Only.remove(lookupKey);
                cutShort.remove(lookupKey);
            }
            kept = true;
        } finally {
            // (However this ends: no exchange is left waiting for the connection.)
            release(lookupKey);
            lock.unlock();
            if (!kept) c.shutdown("its first stream could not be made");
        }
        if (late || ownerGone || ended || refused) {
            c.shutdown(late ? "the proxy is stopping" : ownerGone ? "client connection closed"
                    : refused ? "not allowed any more" : "the server takes no streams on it");
        }
        // (Made for a strict DNS cluster's member that left as it was made, after the connections to
        // it were retired: retired too, taking no stream but the one it was made for. Kept first, so
        // that a member leaving after this look finds it among those it retires.)
        java.util.function.Predicate<String> member = carrier.stillMember;
        java.util.function.Predicate<ServerConnection> allowed = carrier.stillAllowed; // (by a reload meanwhile)
        if (!late && (member != null && !member.test(carrier.hostAndPort) || allowed != null && !allowed.test(carrier))) {
            c.retire(UpstreamConnectionLimits.Reason.REMOVED);
        }
        if (gone || ownerGone) throw ClientWaits.left();
        if (tooLate) throw new TooLate();
        if (ended) throw new IOException("the server ended the HTTP/2 connection as it started");
        if (flow != null && first == null) {
            ClientWaits.check();
            throw new IOException("the server allows no HTTP/2 streams (SETTINGS_MAX_CONCURRENT_STREAMS 0)");
        }
        return first;
    }

    /**
     * Takes over {@code carrier}, an agent's connection the relay answered {@code 101} on ({@link
     * #forTunnels}): starts HTTP/2 on it as the client, which reads the agent's SETTINGS, and keeps
     * it under {@code key} for exchanges.
     *
     * @param adopted told of the connection just before it is kept, under the lock no stream is
     *     handed out without, so whatever it records is there before the connection takes its
     *     first stream; not told when the relay is stopping. It must be quick and take no lock
     * @return the connection
     * @throws IOException if HTTP/2 could not be started, or the relay is stopping (the carrier is
     *     closed)
     */
    Http2UpstreamConnection adoptTunnel(ServerConnection carrier, Key key, Consumer<Http2UpstreamConnection> adopted)
            throws IOException {
        if (!tunnels) throw new IllegalStateException("not a relay's tunnels");
        Http2UpstreamConnection c = new Http2UpstreamConnection(server, this, carrier, key, null);
        // The agent's SETTINGS are read with a timeout per read, which an agent that sends a byte now
        // and then never reaches: all of the start has this long.
        java.time.Duration limit = server.http2Options.settingsAckTimeout();
        java.util.concurrent.ScheduledFuture<?> deadline = !limit.isPositive() ? null : Http2Endpoint.TIMERS.schedule(
                () -> Tls.cut(carrier.socket), limit.toMillis(), java.util.concurrent.TimeUnit.MILLISECONDS);
        try {
            // (start closes the carrier when it fails.)
            c.start();
        } finally {
            if (deadline != null) deadline.cancel(false);
        }
        Consumer<Http2UpstreamConnection> hook = afterTunnelStart;
        if (hook != null) hook.accept(c);
        boolean late;
        boolean gone;
        lock.lock();
        try {
            late = closed;
            // Its reader runs from start on: a GOAWAY or the end of the stream read before this
            // lock found nothing to forget, so a tunnel that takes no new streams is not listed.
            gone = !late && !c.usable();
            if (!late && !gone) {
                adopted.accept(c);
                index(c, key.authority());
            }
            changed.signalAll();
        } finally {
            lock.unlock();
        }
        if (late || gone) {
            c.shutdown(late ? "the relay is stopping" : "the agent went away");
            throw new IOException(late ? "the relay is stopping" : "the tunnel went away as it was taken over");
        }
        return c;
    }

    /**
     * A stream on one of {@code key}'s tunnels with room for it ({@link #forTunnels}): the one with
     * the fewest streams among those {@code preferred} picks, other than {@code avoid}'s; else the
     * one with the fewest streams of all, other than {@code avoid}'s; else {@code avoid}'s. Never
     * waits, and claims the making of no connection (nothing makes a tunnel on demand).
     *
     * @param avoid the carrier of a tunnel to use only as the last resort, or null
     * @param preferred picks the tunnels to try first, under the lock that reserves the stream, so
     *     that it sees what the reservation does; null for no preference
     * @return the stream, or null if no tunnel of {@code key} has room
     * @throws IOException if the relay is stopping
     */
    ServerConnection tunnelStream(Key key, ServerConnection avoid, TunnelPreference preferred,
            ClientFlowContext flow, String hostAndPort, String log, boolean headRequest) throws IOException {
        if (!tunnels) throw new IllegalStateException("not a relay's tunnels");
        lock.lock();
        try {
            if (closed) throw new IOException("the relay is stopping");
            List<Http2UpstreamConnection> list = served(key, true);
            Set<Http2UpstreamConnection> picked = preferred == null ? Set.of() : preferred.pick(list);
            if (picked == null) return null;
            List<Http2UpstreamConnection> avoided = new ArrayList<>(1);
            if (avoid != null) {
                list = new ArrayList<>(list);
                list.removeIf(c -> c.carrier == avoid && avoided.add(c));
            }
            if (!picked.isEmpty()) {
                List<Http2UpstreamConnection> first = new ArrayList<>(picked.size());
                for (Http2UpstreamConnection c : list) {
                    if (picked.contains(c)) first.add(c);
                }
                ServerConnection stream = reserve(first, key, null, flow, hostAndPort, log, headRequest, false);
                if (stream != null) return stream;
                // One gone unusable since the pick (a GOAWAY read meanwhile), the avoided one too, is
                // forgotten now, so a request that picks again sees the members without it.
                for (Http2UpstreamConnection c : picked) {
                    if (!c.usable()) forget(c);
                }
                if (preferred.retryAfterMiss(picked)) return null;
            }
            ServerConnection stream = reserve(list, key, null, flow, hostAndPort, log, headRequest, false);
            return stream != null ? stream : reserve(avoided, key, null, flow, hostAndPort, log, headRequest, false);
        } finally {
            lock.unlock();
        }
    }

    /** Whether a connection that serves {@code key} is tired. */
    boolean tired(Key key) {
        lock.lock();
        try {
            return !tiredFor(served(key, false)).isEmpty();
        } finally {
            lock.unlock();
        }
    }

    /** {@return the connections made for {@code key} that take new streams, full or not} */
    List<Http2UpstreamConnection> connections(Key key) {
        lock.lock();
        try {
            return served(key, true);
        } finally {
            lock.unlock();
        }
    }

    /** The connection made for {@code lookupKey} chose HTTP/1.1: its exchanges stop waiting for each other. */
    void negotiatedHttp1(Key lookupKey) {
        lock.lock();
        try {
            http1Only.put(lookupKey, Boolean.TRUE);
            cutShort.remove(lookupKey);
            release(lookupKey);
        } finally {
            lock.unlock();
        }
    }

    /**
     * The connection the calling thread is making for {@code key} waits for its client's
     * ClientHello before its TLS handshake: others wait for it only briefly.
     */
    void awaitingClientHello(Key key) {
        lock.lock();
        try {
            if (connecting.get(key) == Thread.currentThread()) awaitingClient.put(key, System.nanoTime());
        } finally {
            lock.unlock();
        }
    }

    /** The ClientHello for {@link #awaitingClientHello} has come: others may wait for the handshake. */
    void clientHelloArrived(Key key) {
        lock.lock();
        try {
            if (connecting.get(key) == Thread.currentThread() && awaitingClient.remove(key) != null) {
                changed.signalAll();
            }
        } finally {
            lock.unlock();
        }
    }

    /** Making a connection for {@code lookupKey} failed (or was given up); others may try. */
    void connectFailed(Key lookupKey) {
        connectFailed(lookupKey, null);
    }

    /**
     * As {@link #connectFailed(Key)}; {@code cut} says whether the exchange's duration limit interrupted the
     * attempt, so that the next is made {@link #toTheEnd}, or it failed by itself; null if there was none.
     */
    void connectFailed(Key lookupKey, Boolean cut) {
        lock.lock();
        try {
            if (connecting.get(lookupKey) == Thread.currentThread()) {
                if (Boolean.TRUE.equals(cut)) cutShort.put(lookupKey, clock.getAsLong());
                else if (cut != null) cutShort.remove(lookupKey);
            }
            release(lookupKey);
        } finally {
            lock.unlock();
        }
    }

    /** How long an attempt to connect may take: the connect timeout and {@code handshake}; without one of them, for ever. */
    static long attemptNanos(DefaultHttpProxyServer server, Duration handshake) {
        int connect = server.getConnectTimeout();
        return connect <= 0 || !handshake.isPositive() ? Long.MAX_VALUE
                : TimeUnit.MILLISECONDS.toNanos(connect) + ByteReader.nanos(handshake);
    }

    /**
     * Whether the calling thread, which claimed the making of {@code key}'s connection, makes it to the
     * end whatever its exchange's duration limit: that of the last one to try interrupted it, not longer
     * ago than an attempt may take.
     */
    boolean toTheEnd(Key key) {
        lock.lock();
        try {
            Long cut = cutShort.get(key);
            return cut != null && connecting.get(key) == Thread.currentThread()
                    && clock.getAsLong() - cut <= attemptNanos(server, server.tlsHandshakeTimeout);
        } finally {
            lock.unlock();
        }
    }

    /** Ends the calling thread's claim to make {@code key}'s connection. Holds lock. */
    private void release(Key key) {
        if (connecting.get(key) == Thread.currentThread()) {
            connecting.remove(key);
            awaitingClient.remove(key);
        }
        changed.signalAll();
    }

    /** How many keys' connections are being made now (claimed, {@link #release}), for tests. */
    int claims() {
        lock.lock();
        try {
            return connecting.size();
        } finally {
            lock.unlock();
        }
    }

    /** How many exchanges wait for a connection another makes ({@link #find}), for tests. */
    int waiting() {
        lock.lock();
        try {
            return lock.getWaitQueueLength(changed);
        } finally {
            lock.unlock();
        }
    }

    /** Forgets a connection that takes no new streams (GOAWAY, closed, idle). */
    void remove(Http2UpstreamConnection c) {
        lock.lock();
        try {
            forget(c);
            // (A tunnel forgotten at its GOAWAY is told again once it has closed.)
            if (forgotten != null && c.isClosed()) forgotten.accept(c);
        } finally {
            lock.unlock();
        }
    }

    /**
     * The server answered {@code 421 Misdirected Request} on {@code c}, a connection made for
     * another authority, to a request for {@code hostAndPort}: that authority is not coalesced
     * onto {@code c} again.
     */
    void misdirected(Http2UpstreamConnection c, String hostAndPort) {
        if (c.coalescing == null) return;
        lock.lock();
        try {
            c.coalescing.misdirected(hostAndPort);
            String authority = Http2Coalescing.authority(hostAndPort);
            if (authority != null && !authority.equals(c.key.authority())) unindex(c, authority);
        } finally {
            lock.unlock();
        }
    }

    /**
     * The server sent {@code c} an ORIGIN frame naming {@code origins}: from now on its origin set
     * says which authorities it serves ({@link Http2Coalescing.Peer#origins}).
     */
    void origins(Http2UpstreamConnection c, List<String> origins) {
        if (c.coalescing == null) return;
        lock.lock();
        try {
            c.coalescing.origins(origins);
            Map<String, List<Http2UpstreamConnection>> group = open.get(c.key.apart());
            if (group == null) return;
            for (String authority : List.copyOf(group.keySet())) {
                if (!c.coalescing.serves(authority)) unindex(c, authority);
            }
        } finally {
            lock.unlock();
        }
    }

    /** Closes the connections private to {@code owner}, a client connection that is closing. */
    void closeOwnedBy(Object owner) {
        List<Http2UpstreamConnection> owned = new ArrayList<>();
        lock.lock();
        try {
            for (Http2UpstreamConnection c : all()) {
                if (c.owner == owner) owned.add(c);
            }
        } finally {
            lock.unlock();
        }
        // (Each on its own: one whose chained proxy's disconnected() throws leaves none of the others open.)
        ServerConnection.forEachOnItsOwn(owned, c -> c.shutdown("client connection closed"));
    }

    /**
     * {@code hostsAndPorts} left their clusters: the connections made for them there are now are
     * chosen, and the returned action has them take no new streams, and close once their streams
     * are done.
     */
    Runnable retiring(ClusterDns.Gone hostsAndPorts) {
        // (By authority, as the keys have it.)
        ClusterDns.Gone authorities = hostsAndPorts.mapAddresses(h -> new Key("", h).authority());
        return retiringOf(c -> authorities.of(c.key.authority(), c.key.isolation()));
    }

    /** As {@link #retiring(ClusterDns.Gone)}, of those whose connection is to {@code leave}. */
    Runnable retiring(java.util.function.Predicate<ServerConnection> leave) {
        return retiringOf(c -> leave.test(c.carrier));
    }

    private Runnable retiringOf(java.util.function.Predicate<Http2UpstreamConnection> leave) {
        List<Http2UpstreamConnection> gone = new ArrayList<>();
        lock.lock();
        try {
            for (Http2UpstreamConnection c : all()) {
                if (!TUNNEL_ISOLATION.equals(c.key.isolation()) && leave.test(c)) gone.add(c);
            }
        } finally {
            lock.unlock();
        }
        return () -> ServerConnection.forEachOnItsOwn(gone, c -> c.retire(UpstreamConnectionLimits.Reason.REMOVED));
    }

    /** The proxy is stopping: every connection is sent GOAWAY and closed. */
    void closeAll() {
        // (For good: nothing is listed after. A relay's forgotten is told of each as it closes.)
        List<Http2UpstreamConnection> all;
        lock.lock();
        try {
            closed = true;
            all = all();
            open.clear();
            changed.signalAll();
        } finally {
            lock.unlock();
        }
        // (Together: each may wait for a peer that reads nothing, up to its bounds.)
        Http2UpstreamConnection.shutdownAll(all, "the proxy is stopping");
    }

    /** The open connections for every key (for tests). */
    List<Http2UpstreamConnection> connections() {
        lock.lock();
        try {
            return all();
        } finally {
            lock.unlock();
        }
    }

    // ---------------------------------------------------------------------------------------
    // The index; every method holds lock
    // ---------------------------------------------------------------------------------------

    /**
     * The connections that take new streams and serve {@code key}'s authority (only those made
     * for it when {@code dedicated}), forgetting any that take no new streams.
     */
    private List<Http2UpstreamConnection> served(Key key, boolean dedicated) {
        Map<String, List<Http2UpstreamConnection>> group = open.get(key.apart());
        List<Http2UpstreamConnection> list = group == null ? null : group.get(key.authority());
        if (list == null) return List.of();
        for (Http2UpstreamConnection c : List.copyOf(list)) {
            if (!c.usable()) forget(c);
        }
        List<Http2UpstreamConnection> served = new ArrayList<>(list.size());
        for (Http2UpstreamConnection c : list) {
            if (!dedicated || c.key.equals(key)) served.add(c);
        }
        return served;
    }

    /** The usable connections of {@code isolation}, each once. */
    private List<Http2UpstreamConnection> members(Object apart) {
        List<Http2UpstreamConnection> members = new ArrayList<>();
        Map<String, List<Http2UpstreamConnection>> group = open.get(apart);
        if (group != null) addOwn(group, members);
        members.removeIf(c -> !c.usable());
        return members;
    }

    /** Every connection, once. */
    private List<Http2UpstreamConnection> all() {
        List<Http2UpstreamConnection> all = new ArrayList<>();
        for (Map<String, List<Http2UpstreamConnection>> group : open.values()) addOwn(group, all);
        return all;
    }

    /** Adds the connections of {@code group} to {@code out}, each from the list of its own authority. */
    private static void addOwn(Map<String, List<Http2UpstreamConnection>> group, List<Http2UpstreamConnection> out) {
        for (Map.Entry<String, List<Http2UpstreamConnection>> e : group.entrySet()) {
            for (Http2UpstreamConnection c : e.getValue()) {
                if (c.key.authority().equals(e.getKey())) out.add(c);
            }
        }
    }

    /** Lists {@code c} under {@code authority}, in its isolation. */
    private void index(Http2UpstreamConnection c, String authority) {
        List<Http2UpstreamConnection> list = open.computeIfAbsent(c.key.apart(), k -> new HashMap<>())
                .computeIfAbsent(authority, k -> new ArrayList<>());
        if (!list.contains(c)) list.add(c);
    }

    /** Stops listing {@code c} under {@code authority}. */
    private void unindex(Http2UpstreamConnection c, String authority) {
        Map<String, List<Http2UpstreamConnection>> group = open.get(c.key.apart());
        List<Http2UpstreamConnection> list = group == null ? null : group.get(authority);
        if (list == null || !list.remove(c) || !list.isEmpty()) return;
        group.remove(authority);
        if (group.isEmpty()) open.remove(c.key.apart());
    }

    /** Stops listing {@code c} anywhere, telling {@link #forgotten} of a tunnel that was listed. */
    private void forget(Http2UpstreamConnection c) {
        Map<String, List<Http2UpstreamConnection>> group = open.get(c.key.apart());
        if (group == null) return;
        boolean[] listed = {false};
        group.values().removeIf(list -> {
            boolean removed = list.remove(c);
            listed[0] |= removed;
            return removed && list.isEmpty();
        });
        if (group.isEmpty()) open.remove(c.key.apart());
        if (listed[0] && forgotten != null) forgotten.accept(c);
    }

    /** {@return what {@code f} gives, run under the lock that reserves streams} */
    <T> T locked(java.util.function.Supplier<T> f) {
        lock.lock();
        try {
            return f.get();
        } finally {
            lock.unlock();
        }
    }
}
