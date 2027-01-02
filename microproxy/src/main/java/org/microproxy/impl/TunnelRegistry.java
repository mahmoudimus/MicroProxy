package org.microproxy.impl;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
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
 * <p>A backend balanced by hash ({@link org.microproxy.RelayOptions#hashPolicies}) sends a request
 * with a hash to a member of a ring of its agents ({@link #member}): an agent instance's tunnels
 * ({@link org.microproxy.AgentOptions#instance()}), or one tunnel whose agent named none; on the
 * member's tunnel with the fewest streams, or as without a hash when the member has none with room.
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
     * @param instance the instance the agent named ({@link org.microproxy.AgentOptions#instance()}),
     *     or null
     * @param remoteAddress where the agent connected from
     * @param connectedAt when the relay took the tunnel over
     * @param activeStreams the streams reserved or open on the tunnel now
     * @param goingAway whether the tunnel takes no new streams (the agent sent GOAWAY, or it is
     *     closing) while its streams finish
     * @param requests the streams the relay opened on the tunnel for user requests, retries included
     */
    record Agent(String backend, String agentId, String instance, InetSocketAddress remoteAddress, Instant connectedAt,
            int activeStreams, boolean goingAway, long requests) {}

    /**
     * What the registry knows of a connection besides what the connection itself does.
     *
     * @param member the ring member it belongs to ({@link #memberKey})
     * @param requests the streams handed out on it
     */
    private record Entry(TunnelPrincipal principal, InetSocketAddress remoteAddress, Instant connectedAt,
            String member, LongAdder requests) {}

    /**
     * A backend's ring of members, made for its members ({@code keys}, sorted) as they were at
     * {@code version} ({@link Members#version}), and kept while they stay; no table when none.
     */
    private record Ring(long version, List<String> keys, HashTable table) {}

    /**
     * A backend's members and its tunnels' count. A tunnel is a member from when it is listed
     * ({@link #adopt}) until it takes no new streams (GOAWAY, closed: {@link #forgotten}), and
     * counts from when its upgrade is admitted ({@link #admit}) until it closes. Kept while
     * anything counts ({@link #prune}). Guarded by the origins' lock; {@link #version} is also
     * read without it, and {@link #ring} is not under it.
     */
    private static final class Members {
        /**
         * Changed with every change of the members, to a value no backend's had before ({@link
         * #versions}): a ring of members since dropped never passes for one of those kept next.
         */
        volatile long version;
        /** The newest ring made, or null; made under this object's monitor, one at a time. */
        volatile Ring ring;
        /** Each member's tunnels listed now, by member, sorted. */
        final TreeMap<String, Set<Http2UpstreamConnection>> byKey = new TreeMap<>();
        /** The tunnels listed and not closed, going away included. */
        int tunnels;
        /** The upgrades admitted whose tunnels are not listed yet. */
        int pending;
    }

    /**
     * Each member's points on a ring, whatever the number of members (as ketama's 160): a member
     * that joins takes keys from the others and one that leaves gives its own back, but no key
     * moves between two members that stay. 160 points keep a member's share of the keys within
     * about 8% (one standard deviation, {@code 1/sqrt(160)}) of an even one.
     */
    static final int POINTS_PER_MEMBER = 160;

    /** How long a request waiting for a stream first pauses before it looks again, in nanoseconds. */
    static final long FIRST_PAUSE_NANOS = TimeUnit.MILLISECONDS.toNanos(1);
    /** The longest pause between two looks, in nanoseconds: how late a waiting request may see a free stream. */
    static final long MAX_PAUSE_NANOS = TimeUnit.MILLISECONDS.toNanos(20);

    private final Http2Origins origins;
    /** The requests waiting for a stream now (for tests). */
    private final AtomicInteger waiting = new AtomicInteger();
    /** The tunnels taken over and not yet seen closed. */
    private final Map<Http2UpstreamConnection, Entry> agents = new ConcurrentHashMap<>();
    /** The relay's limits on tunnels. */
    private final org.microproxy.RelayOptions options;
    /** The members of each backend with a tunnel not closed or an upgrade admitted. */
    private final Map<String, Members> members = new ConcurrentHashMap<>();
    /** The tunnels listed and not closed, with what was listed of each; guarded by the origins' lock. */
    private final Map<Http2UpstreamConnection, Entry> listed = new HashMap<>();
    /** Of {@link #listed}, those still members; guarded by the origins' lock. */
    private final Set<Http2UpstreamConnection> membered = new HashSet<>();
    /**
     * Each agent identity's tunnels, over all backends: listed and not closed, or admitted and
     * not yet listed. Guarded by the origins' lock.
     */
    private final Map<String, Integer> perAgent = new HashMap<>();
    /** The last version given to a backend's members, over all backends. Guarded by the origins' lock. */
    private long versions;
    /** The rings made (for tests). */
    final AtomicInteger ringsMade = new AtomicInteger();
    /**
     * Runs in {@link #ring} once it has looked its backend's members up, before it looks at them;
     * null for nothing. Replaceable by tests, to have them all leave and others join meanwhile.
     */
    volatile Runnable afterLookup;
    /**
     * Runs in {@link #ring} once it has taken its snapshot of the members, before it looks at the
     * published ring; null for nothing. Replaceable by tests, to change the members meanwhile.
     */
    volatile Runnable afterSnapshot;
    /**
     * Runs each time a request with a hash looks for its ring; null for nothing. Replaceable by
     * tests, to change the members first.
     */
    volatile Runnable beforeRing;
    /**
     * Runs once a request with a hash has its ring, before it picks its member's tunnels; null for
     * nothing. Replaceable by tests, to change the members meanwhile.
     */
    volatile Runnable afterRing;
    /**
     * Runs under the origins' lock once a request has picked its member's tunnels, before it
     * reserves a stream; null for nothing. Replaceable by tests.
     */
    volatile Runnable afterPick;
    /** Numbers the tunnels whose agents name no instance, each a member of its own. */
    private final AtomicInteger unnamed = new AtomicInteger();
    /** The relay's {@code reverse_tunnel.<backend>.*} stats. */
    private final ProtocolStats.ReverseTunnels stats;
    /**
     * Runs in {@link #adopt} once the tunnel can take streams, with its connection; null for
     * nothing. Replaceable by tests, to see what the registry shows at that moment.
     */
    volatile Consumer<Http2UpstreamConnection> afterAdopt;

    /**
     * @param options the relay's options: its PINGs ({@link org.microproxy.RelayOptions#keepaliveInterval},
     *     {@link org.microproxy.RelayOptions#pingAckTimeout}) and its limits on tunnels
     */
    TunnelRegistry(DefaultHttpProxyServer server, org.microproxy.RelayOptions options) {
        this.options = options;
        this.origins = Http2Origins.forTunnels(server, options.keepaliveInterval(), options.pingAckTimeout(),
                this::forgotten);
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
        return adopt(carrier, principal, remoteAddress, null, null, () -> { });
    }

    /**
     * {@link #adopt(ServerConnection, TunnelPrincipal, InetSocketAddress)} for an agent that named
     * its instance.
     *
     * @param instance the agent's instance ({@link org.microproxy.AgentOptions#instance()}), or
     *     null for none: the tunnel is then a ring member of its own
     * @param admission the place {@link #admit} gave the upgrade, which the tunnel takes; null
     *     for none (the tunnel is counted all the same). Given back if this fails.
     * @param onListed runs as the tunnel is listed, from when {@link #close} closes it, under the
     *     origins' lock; not run if this fails before
     */
    Http2UpstreamConnection adopt(ServerConnection carrier, TunnelPrincipal principal, InetSocketAddress remoteAddress,
            String instance, Admission admission, Runnable onListed) throws IOException {
        String member = memberKey(principal, instance);
        agents.keySet().removeIf(Http2UpstreamConnection::isClosed);
        // Made before the origins' lock is taken: the stats have a lock of their own.
        ProtocolStats.ReverseTunnelStats counted = stats.backend(principal.backend());
        // Listed and counted before the tunnel can take a stream, so its agent's requests miss none.
        Http2UpstreamConnection c;
        try {
            c = origins.adoptTunnel(carrier, key(principal.backend()), adopted -> {
                Entry entry = new Entry(principal, remoteAddress, Instant.now(), member, new LongAdder());
                agents.put(adopted, entry);
                list(adopted, entry, admission);
                counted.cxTotal.inc();
                onListed.run();
            });
        } finally {
            if (admission != null) admission.release(); // (Nothing once the tunnel took it.)
        }
        Consumer<Http2UpstreamConnection> hook = afterAdopt;
        if (hook != null) hook.accept(c);
        return c;
    }

    /**
     * A place for one more tunnel of an agent's backend, which {@link #admit} gave its upgrade and
     * {@link #adopt} hands to its tunnel, or which goes back ({@link #release}).
     */
    final class Admission {
        private final TunnelPrincipal principal;
        /** Whether it is still held: neither taken by a tunnel nor given back. Guarded by the origins' lock. */
        private boolean held = true;

        private Admission(TunnelPrincipal principal) {
            this.principal = principal;
        }

        /** Gives the place back, unless a tunnel took it; once. */
        void release() {
            origins.locked(() -> {
                if (held) {
                    held = false;
                    Members m = members.get(principal.backend());
                    m.pending--;
                    prune(principal.backend(), m);
                    uncount(principal.agentId());
                }
                return null;
            });
        }
    }

    /**
     * A place for one more tunnel of {@code principal}'s backend, if the relay's limits leave one:
     * its backend's tunnels ({@link org.microproxy.RelayOptions#maxTunnels}) and its agent
     * identity's over all backends ({@link org.microproxy.RelayOptions#maxTunnelsPerAgent}), each
     * counting those not closed and those admitted and not yet listed. None is counted in {@code
     * cx_overflow}.
     *
     * @return the place, to give {@link #adopt} or {@linkplain Admission#release back}; null when
     *     a limit leaves none
     */
    Admission admit(TunnelPrincipal principal) {
        String backend = principal.backend();
        Admission admission = origins.locked(() -> {
            Members m = members.get(backend);
            int perBackend = options.maxTunnels(backend);
            int perIdentity = options.maxTunnelsPerAgent();
            if (perBackend > 0 && m != null && m.tunnels + m.pending >= perBackend
                    || perIdentity > 0 && perAgent.getOrDefault(principal.agentId(), 0) >= perIdentity) {
                return null;
            }
            members(backend).pending++;
            perAgent.merge(principal.agentId(), 1, Integer::sum);
            return new Admission(principal);
        });
        if (admission == null) stats.backend(backend).cxOverflow.inc();
        return admission;
    }

    /** {@return {@code backend}'s members, made empty when none are kept}, under the origins' lock */
    private Members members(String backend) {
        return members.computeIfAbsent(backend, b -> {
            Members m = new Members();
            m.version = ++versions;
            return m;
        });
    }

    /** Drops {@code backend}'s members, and their ring, once nothing counts; under the origins' lock. */
    private void prune(String backend, Members m) {
        if (m.tunnels == 0 && m.pending == 0) members.remove(backend, m);
    }

    /** Lists a tunnel taken over in its member, under the origins' lock, taking its admission. */
    private void list(Http2UpstreamConnection c, Entry entry, Admission admission) {
        Members m = members(entry.principal().backend());
        if (admission != null && admission.held) {
            admission.held = false;
            m.pending--;
        } else {
            perAgent.merge(entry.principal().agentId(), 1, Integer::sum);
        }
        listed.put(c, entry);
        membered.add(c);
        m.tunnels++;
        m.byKey.computeIfAbsent(entry.member(), k -> new HashSet<>()).add(c);
        m.version = ++versions;
    }

    /**
     * A tunnel is no longer listed (GOAWAY, closed), or has closed; under the origins' lock. Once
     * it takes no new streams it leaves its member, at once; once it has closed, its streams over,
     * it no longer counts towards the limits. Each happens once, however often this is told.
     */
    private void forgotten(Http2UpstreamConnection c) {
        Entry entry = listed.get(c);
        if (entry == null) return;
        Members m = members.get(entry.principal().backend());
        if (membered.remove(c)) {
            Set<Http2UpstreamConnection> tunnels = m.byKey.get(entry.member());
            if (tunnels != null && tunnels.remove(c) && tunnels.isEmpty()) m.byKey.remove(entry.member());
            m.version = ++versions;
        }
        if (c.isClosed()) {
            listed.remove(c);
            m.tunnels--;
            prune(entry.principal().backend(), m);
            uncount(entry.principal().agentId());
        }
    }

    private void uncount(String agentId) {
        perAgent.computeIfPresent(agentId, (k, n) -> n > 1 ? n - 1 : null);
    }

    /**
     * {@return the ring member a tunnel belongs to} An instance's is {@code <instance>@<agent>},
     * the same for every tunnel of the instance whenever it connects; a tunnel without one has a
     * number of its own, {@code #<n>}, which no instance's key can be (an instance has no
     * {@code @}, and a number no {@code @}).
     */
    private String memberKey(TunnelPrincipal principal, String instance) {
        return instance != null ? instance + "@" + principal.agentId() : "#" + unnamed.incrementAndGet();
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
        return stream(backend, avoid, flow, log, headRequest, waitMillis, RequestHash.NONE);
    }

    /**
     * {@link #stream(String, ServerConnection, ClientFlowContext, String, boolean, long)} for a
     * request with a hash: on the tunnel with the fewest streams of the ring member {@code hash}
     * falls to ({@link #member}), counted in {@code affinity_hit}; when the member has none with
     * room, on the backend's tunnel with the fewest streams, counted in {@code affinity_miss}.
     *
     * @param hash the request's hash by its backend's policies; {@link RequestHash#NONE} (or one
     *     not {@linkplain RequestHash#present() present}) for none, counted in neither
     */
    ServerConnection stream(String backend, ServerConnection avoid, ClientFlowContext flow, String log,
            boolean headRequest, long waitMillis, RequestHash hash) throws IOException {
        try {
            return counted(backend, awaitStream(backend, avoid, flow, log, headRequest, waitMillis, hash));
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

    /** {@link #stream(String, ServerConnection, ClientFlowContext, String, boolean, long, RequestHash)}, uncounted. */
    private ServerConnection awaitStream(String backend, ServerConnection avoid, ClientFlowContext flow, String log,
            boolean headRequest, long waitMillis, RequestHash hash) throws IOException {
        Http2Origins.Key key = key(backend);
        String hostAndPort = hostAndPort(backend);
        ServerConnection stream = tunnelStream(backend, key, avoid, flow, hostAndPort, log, headRequest, hash);
        if (stream != null || waitMillis <= 0) return stream;
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(waitMillis);
        long pause = FIRST_PAUSE_NANOS;
        waiting.incrementAndGet();
        try {
            while (hasAgents(backend)) {
                long left = deadline - System.nanoTime();
                if (left <= 0) return null;
                LockSupport.parkNanos(Math.min(pause, left));
                ClientWaits.check();
                if (Thread.interrupted()) {
                    Thread.currentThread().interrupt();
                    throw new java.io.InterruptedIOException("interrupted waiting for a tunnel stream to " + backend);
                }
                stream = tunnelStream(backend, key, avoid, flow, hostAndPort, log, headRequest, hash);
                if (stream != null) return stream;
                pause = Math.min(pause * 2, MAX_PAUSE_NANOS);
            }
            return null;
        } finally {
            waiting.decrementAndGet();
        }
    }

    /**
     * A stream on a tunnel of {@code backend} with room, never waiting: on one of the member's
     * that {@code hash} falls to when it has a hash, counted then as a hit or a miss. The member is
     * picked under the lock that reserves the stream; if the members changed since the ring was
     * made, or a tunnel of the member went away before it could take the stream, the ring is made
     * again and the member picked once more, outside that lock. Affinity is best effort: while the
     * members change, a request may land elsewhere.
     */
    private ServerConnection tunnelStream(String backend, Http2Origins.Key key, ServerConnection avoid,
            ClientFlowContext flow, String hostAndPort, String log, boolean headRequest, RequestHash hash)
            throws IOException {
        if (!hash.present()) return origins.tunnelStream(key, avoid, null, flow, hostAndPort, log, headRequest);
        for (int attempt = 0; ; attempt++) {
            Runnable hook = beforeRing;
            if (hook != null) hook.run();
            Ring ring = ring(backend);
            hook = afterRing;
            if (hook != null) hook.run();
            if (ring == null) return origins.tunnelStream(key, avoid, null, flow, hostAndPort, log, headRequest);
            Choice choice = new Choice(backend, ring, hash.hash(), attempt > 0);
            ServerConnection stream = origins.tunnelStream(key, avoid, choice, flow, hostAndPort, log, headRequest);
            if (choice.stale && attempt == 0) continue;
            if (stream instanceof Http2UpstreamStream s) {
                ProtocolStats.ReverseTunnelStats counted = stats.backend(backend);
                (choice.member.contains(s.connection()) ? counted.affinityHit : counted.affinityMiss).inc();
            }
            return stream;
        }
    }

    /**
     * Picks the tunnels of the member a hash falls to on a ring, under the origins' lock. When the
     * members changed since the ring was made (their version), or a tunnel it picked went away
     * before it had room, it is {@link #stale} and reserves nothing, unless it is {@code lenient},
     * when the request goes as without a hash. A member none of whose tunnels has room (full, or
     * paused at SETTINGS_MAX_CONCURRENT_STREAMS 0) gives way to the backend's other tunnels.
     */
    private final class Choice implements Http2Origins.TunnelPreference {
        private final String backend;
        private final Ring ring;
        private final long hash;
        private final boolean lenient;
        /** The member's tunnels, as picked; empty when none was. */
        Set<Http2UpstreamConnection> member = Set.of();
        /** Whether the members had changed. */
        boolean stale;

        Choice(String backend, Ring ring, long hash, boolean lenient) {
            this.backend = backend;
            this.ring = ring;
            this.hash = hash;
            this.lenient = lenient;
        }

        @Override
        public Set<Http2UpstreamConnection> pick(List<Http2UpstreamConnection> tunnels) {
            Members m = members.get(backend);
            if (m == null || m.version != ring.version()) {
                stale = true;
                return lenient ? Set.of() : null;
            }
            member = Set.copyOf(m.byKey.get(ring.keys().get(ring.table().member(hash))));
            Runnable hook = afterPick;
            if (hook != null) hook.run();
            return member;
        }

        @Override
        public boolean retryAfterMiss(Set<Http2UpstreamConnection> picked) {
            // (Http2Origins has forgotten the picked tunnels gone unusable: a new version then.)
            Members m = members.get(backend);
            if (lenient || m != null && m.version == ring.version()) return false;
            stale = true;
            return true;
        }
    }

    /**
     * The ring of {@code backend}'s members now, or null when it has none: the published one when
     * it is of their version, else one made for them, outside the lock that reserves streams (the
     * reservation checks the version under that lock, {@link Choice}).
     *
     * <p>A backend's rings are made one at a time, each from a snapshot of the members and their
     * version. A snapshot older than the published ring's makes none and gives the published one,
     * which is newer: so an older ring never replaces a newer. The backend's members are looked up
     * again under the lock: those read without it may have been dropped ({@link #prune}) and others
     * kept in their place since, and then say nothing of the members now. Each member has {@link
     * #POINTS_PER_MEMBER} points (Envoy's ring hash, {@link HashTable.Ring}, every member weighing
     * the same), so a ring has at most that many times {@link org.microproxy.RelayOptions#maxTunnels}.
     */
    private Ring ring(String backend) {
        Members seen = members.get(backend);
        if (seen == null) return null;
        Runnable hook = afterLookup;
        if (hook != null) hook.run();
        Ring ring = seen.ring;
        // (That there are none is believed only under the lock.)
        if (ring != null && ring.table() != null && ring.version() == seen.version) return ring;
        record Snapshot(Members members, long version, List<String> keys) {}
        Snapshot now = origins.locked(() -> {
            Members m = members.get(backend);
            return m == null ? null : new Snapshot(m, m.version, List.copyOf(m.byKey.keySet()));
        });
        if (now == null) return null;
        hook = afterSnapshot;
        if (hook != null) hook.run();
        Members m = now.members();
        synchronized (m) {
            ring = m.ring;
            if (ring == null || ring.version() < now.version()) {
                int n = now.keys().size();
                HashTable table = null;
                if (n > 0) {
                    int[] weights = new int[n];
                    java.util.Arrays.fill(weights, 1);
                    int points = POINTS_PER_MEMBER * n;
                    table = new HashTable.Ring(now.keys(), weights, points, points);
                    ringsMade.incrementAndGet();
                }
                ring = new Ring(now.version(), now.keys(), table);
                m.ring = ring;
            }
            return ring.table() == null ? null : ring;
        }
    }

    /**
     * The tunnels of the ring member of {@code backend} that {@code hash} falls to (for tests).
     *
     * @return the member's tunnels listed now; empty when the backend has none
     */
    Set<Http2UpstreamConnection> member(String backend, long hash) {
        Ring ring = ring(backend);
        if (ring == null) return Set.of();
        Choice choice = new Choice(backend, ring, hash, true);
        origins.locked(() -> choice.pick(List.of()));
        return choice.member;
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

    /** {@return the instance in an entry's member key, or null for a tunnel of its own} */
    private static String instance(Entry entry) {
        String member = entry.member();
        int at = member.indexOf('@');
        return at < 0 ? null : member.substring(0, at);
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
        InvertingProxyExchanges inverting = invertingProxy;
        if (inverting != null && inverting.serves(backend)) return inverting.hasAgents(backend);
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
        InvertingProxyExchanges inverting = invertingProxy;
        if (inverting != null && inverting.serves(backend)) return inverting.hasAgents(backend);
        return !origins.connections(key(backend)).isEmpty();
    }

    /** The requests of backends that inverting-proxy agents serve, which have no tunnels; null for a relay without any. */
    volatile InvertingProxyExchanges invertingProxy;

    /** Whether inverting-proxy agents serve {@code backend}. */
    boolean invertingProxyServes(String backend) {
        InvertingProxyExchanges inverting = invertingProxy;
        return inverting != null && inverting.serves(backend);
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
            out.add(new Agent(entry.principal().backend(), entry.principal().agentId(), instance(entry),
                    entry.remoteAddress(),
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

    /** {@return the tunnels not closed that run on a stream of an HTTP/2 connection} */
    List<Http2UpstreamConnection> carried() {
        return origins.locked(() -> listed.keySet().stream().filter(c -> c.carrier.socket instanceof StreamSocket).toList());
    }

    /**
     * Stops for good: closes every tunnel (GOAWAY, then the connection), streams still open
     * failing, and takes none after ({@link Http2Origins#closeAll}). Each is counted out as it
     * closes ({@link #forgotten}).
     */
    void close() {
        origins.closeAll();
        // Those the origins no longer list, the agent having sent GOAWAY, whose streams go on.
        List<Http2UpstreamConnection> leaving = origins.locked(() -> List.copyOf(listed.keySet()));
        Http2UpstreamConnection.shutdownAll(leaving, "the proxy is stopping");
        agents.clear();
    }

    /** {@return {@code backend}'s tunnels that are members now, as they are kept (for tests)} */
    Set<Http2UpstreamConnection> membersNow(String backend) {
        return origins.locked(() -> {
            Set<Http2UpstreamConnection> all = new HashSet<>();
            Members m = members.get(backend);
            if (m != null) m.byKey.values().forEach(all::addAll);
            return all;
        });
    }

    /** {@return the backends whose members are kept now (for tests)} */
    Set<String> backendsKept() {
        return Set.copyOf(members.keySet());
    }

    /** {@return {@code backend}'s tunnels listed now and admitted not yet listed (for tests)} */
    int[] counts(String backend) {
        return origins.locked(() -> {
            Members m = members.get(backend);
            return m == null ? new int[2] : new int[] {m.tunnels, m.pending};
        });
    }
}
