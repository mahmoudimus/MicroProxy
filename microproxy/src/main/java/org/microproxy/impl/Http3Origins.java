package org.microproxy.impl;

import io.github.mahmoudimus.quic.QuicClient;
import io.github.mahmoudimus.quic.QuicConnection;
import io.github.mahmoudimus.quic.QuicConnectionException;
import io.github.mahmoudimus.quic.connection.ClientConfig;
import io.github.mahmoudimus.quic.connection.ConnectionError;
import io.github.mahmoudimus.quic.connection.EndpointConfig;
import io.github.mahmoudimus.quic.connection.SessionCache;
import io.github.mahmoudimus.quic.connection.TransportConfig;
import io.github.mahmoudimus.quic.tls.TlsConfig;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.lang.System.Logger.Level;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongSupplier;
import java.util.regex.Pattern;
import javax.net.ssl.X509TrustManager;
import org.microproxy.Http3Options;
import org.microproxy.http.HttpHeaders;
import org.microproxy.tls.SslContexts;

/**
 * The proxy's HTTP/3 connections to origin servers ({@link Http3UpstreamConnection}), by key, the
 * streams on them that exchanges take ({@link #stream}), and what the proxy knows about which
 * servers speak HTTP/3, as {@link Http2Origins} is for HTTP/2.
 *
 * <p>A server is reached over HTTP/3 once it is known to speak it: one of its responses over TLS
 * advertised {@code h3} on its own host in {@code Alt-Svc} ({@link #learn}; remembered for the
 * advertisement's {@code ma}, forgotten on {@code Alt-Svc: clear}), or its {@code host:port}
 * matches a configured pattern. The key names everything that must match for two exchanges to
 * share a connection: the server and the trust its certificate is checked with. Unlike TCP
 * connections, nothing about a QUIC connection is particular to one client (no PROXY header goes
 * over it, and it never runs through a chained proxy), so every client shares it.
 *
 * <p>Making a connection is happy eyeballs, lite: the exchange that needs one makes it, and others
 * for the same key wait for it (once) rather than make their own. A QUIC handshake that fails, or
 * takes longer than {@link Http3Options#upstreamHandshakeTimeout()}, sends the waiting exchanges
 * over TCP, and keeps the server on TCP for {@link Http3Options#upstreamFailureTimeout()}.
 *
 * <p>Session tickets and NEW_TOKEN tokens the servers send are kept in a {@link SessionCache}, so a
 * new connection to a server resumes the last session (and skips its Retry). There is one for each
 * trust manager: a session that resumes shows no certificate, so it takes the check of its first
 * connection for its own ({@link Trust}).
 * With {@link Http3Options#upstreamZeroRtt()}, an exchange that makes a connection for a request
 * that is safe to replay sends it as 0-RTT data when the ticket allows; other exchanges wait on the
 * connection's handshake before using it ({@link Http3UpstreamConnection#open}).
 *
 * <p>All state is guarded by {@link #lock}; nothing blocks while holding it except waiting on
 * {@link #changed}.
 */
final class Http3Origins {

    private static final System.Logger LOG = System.getLogger(Http3Origins.class.getName());

    /** Servers remembered, as speaking HTTP/3 or as failing to, at most. */
    private static final int MAX_ENTRIES = 4096;

    /**
     * An HTTP/3 alternative learned for an origin: its UDP port, until when ({@link #clock}), and whether the server
     * itself said so, or only a client went there ({@link #spoke}).
     */
    private record Alternative(int port, long expiresNanos, boolean advertised) {}

    /** How to make a connection's address: resolving the server's name, as filters see it. */
    @FunctionalInterface
    interface Resolver {
        InetSocketAddress resolve() throws IOException;
    }

    /** In a connection's key, between its server and the number of its {@link Trust}. */
    private static final String TRUST = "|trust";

    private final DefaultHttpProxyServer server;
    private final Http3Options options;
    private final List<Pattern> forced;
    final ReentrantLock lock = new ReentrantLock();
    /** Signalled when a connection is made, or making one ended. */
    private final Condition changed = lock.newCondition();
    private final Map<String, Http3UpstreamConnection> open = new HashMap<>();
    /**
     * Connections that are no longer in {@link #open} and go on for the streams they have: tired or
     * full ones that gave their place to another, and those a server's GOAWAY ended for new requests.
     * (Not those one of the upstream limits retired: there are as many as the operator's limits make.)
     */
    private final List<Http3UpstreamConnection> replaced = new ArrayList<>();
    /** Keys a connection is being made for, and by which thread. */
    private final Map<String, Thread> connecting = new HashMap<>();
    /**
     * Keys whose QUIC handshake failed, until when they stay on TCP. What does not depend on the check
     * of the server's certificate (no answer in time, no stream allowed) is under the key without the
     * trust: a manager that makes another trust manager for each call would wait for it each time.
     */
    private final Map<String, Long> brokenUntil = lru();
    /** Keys whose QUIC handshake a duration limit interrupted, and when: the next is made to the end, as in {@link Http2Origins}. */
    private final Map<String, Long> cutShort = lru();
    /** Since when the thread that makes a key's connection waits for its filters to agree to it. */
    private final Map<String, Long> deciding = new java.util.HashMap<>();
    /** What came of the filters' decisions, for each key: one for each that took too long, two for each connection refused. */
    private final Map<String, Long> undecided = lru();
    /** How many exchanges wait for a connection that another makes (for tests). */
    private int waiting;
    /** Origins ({@code host:port}) that advertised HTTP/3. */
    private final Map<String, Alternative> alternatives = lru();
    /** What was made for each trust manager, by the object, not its {@code equals}. */
    private final Map<X509TrustManager, Trust> trusts = new java.util.IdentityHashMap<>();
    /** Those of {@link #trusts}, the one used longest ago first. */
    private final java.util.LinkedHashSet<Trust> byUse = new java.util.LinkedHashSet<>();
    /** Trusts that are forgotten but for connections that have streams, or are being made. */
    private final java.util.Set<Trust> leaving = new java.util.HashSet<>();
    private long lastTrust;
    private boolean closed;

    /**
     * The most trust managers remembered: a MITM manager may make another for each call. One used
     * longest ago gives its place to a new one, and its connections end once their streams have.
     */
    static final int MAX_TRUSTS = 64;

    /** What goes with one way to check servers' certificates, and never with another. */
    static final class Trust {
        /** Its trust manager; null for the JDK's default. */
        final X509TrustManager manager;
        final long id;
        /** The session tickets and tokens of servers that it checked. */
        final SessionCache sessions = SessionCache.memory();
        // Guarded by the lock:
        QuicClient ipv4;
        QuicClient ipv6;
        /** Its connections, on those endpoints or on ones of their own. */
        final List<Http3UpstreamConnection> connections = new ArrayList<>();
        /** Connections being made with it. */
        int connecting;

        Trust(X509TrustManager manager, long id) {
            this.manager = manager;
            this.id = id;
        }

        void close() {
            if (ipv4 != null) ipv4.close();
            if (ipv6 != null) ipv6.close();
        }
    }

    /** The clock for expiry; replaceable by tests. */
    volatile LongSupplier clock = System::nanoTime;

    Http3Origins(DefaultHttpProxyServer server, List<String> forcedHosts) {
        this.server = server;
        this.options = server.http3Options;
        this.forced = HostRules.compile(forcedHosts);
        ProxyStats stats = server.stats;
        if (stats.enabled) {
            stats.registry.gauge("http3.alt_svc_origins", "Origins remembered as offering HTTP/3 in Alt-Svc", this::learnedOrigins);
        }
    }

    /** How many origins are remembered as offering HTTP/3. */
    private long learnedOrigins() {
        lock.lock();
        try {
            return alternatives.size();
        } finally {
            lock.unlock();
        }
    }

    private static <V> Map<String, V> lru() {
        return new LinkedHashMap<>(64, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, V> eldest) {
                return size() > MAX_ENTRIES;
            }
        };
    }

    private static String origin(String hostAndPort) {
        return hostAndPort.toLowerCase(Locale.ROOT);
    }

    // ---------------------------------------------------------------------------------------
    // What servers speak
    // ---------------------------------------------------------------------------------------

    /**
     * Learns from a response that {@code hostAndPort} sent over TLS: an {@code h3} alternative on
     * its own host, until its {@code ma}; {@code clear} or {@code ma=0} forgets it. Called before
     * the advertisement is removed for the client.
     */
    void learn(String hostAndPort, HttpHeaders headers) {
        if (!headers.contains(AltSvc.NAME)) return;
        HostAndPort target;
        try {
            target = HostAndPort.parse(hostAndPort, 443);
        } catch (IllegalArgumentException e) {
            return;
        }
        AltSvc.Http3Alternative h3 = AltSvc.http3(headers, target.host());
        if (h3 == null) return;
        String key = origin(hostAndPort);
        lock.lock();
        try {
            if (h3 == AltSvc.CLEAR || h3.maxAgeSeconds() == 0) {
                alternatives.remove(key);
            } else {
                long ttl = TimeUnit.SECONDS.toNanos(Math.min(h3.maxAgeSeconds(), TimeUnit.DAYS.toSeconds(365)));
                Alternative previous = alternatives.put(key, new Alternative(h3.port(), clock.getAsLong() + ttl, true));
                if (previous == null) LOG.log(Level.DEBUG, hostAndPort + " advertises HTTP/3 on UDP port " + h3.port());
            }
        } finally {
            lock.unlock();
        }
    }

    /**
     * Learns that a client just spoke HTTP/3 to {@code hostAndPort}, on its own port: the
     * transparent QUIC listener intercepted the client's QUIC to it. Remembered for a day unless
     * the server's own advertisement says otherwise, and forgotten once a connection to it fails:
     * no server said so, and each further attempt would cost another client its handshake timeout.
     */
    void spoke(String hostAndPort) {
        int port;
        try {
            port = HostAndPort.parse(hostAndPort, 443).port();
        } catch (IllegalArgumentException e) {
            return;
        }
        String key = origin(hostAndPort);
        lock.lock();
        try {
            Alternative known = alternatives.get(key);
            if (known == null || known.expiresNanos() - clock.getAsLong() <= 0) {
                alternatives.put(key, new Alternative(port, clock.getAsLong() + TimeUnit.DAYS.toNanos(1), false));
                LOG.log(Level.DEBUG, "a client spoke HTTP/3 to " + hostAndPort);
            }
        } finally {
            lock.unlock();
        }
    }

    /**
     * HTTP/3 to {@code hostAndPort} failed, which was tried by what was known then, {@code by}: forgets that, unless the
     * server said so itself. What was learned since stays. Holds lock.
     */
    private void failed(String hostAndPort, Alternative by) {
        String key = origin(hostAndPort);
        // (The very one: another may say the same.)
        if (by != null && !by.advertised() && alternatives.get(key) == by) alternatives.remove(key);
    }

    /**
     * Whether a failed connection says of the server that it does not speak HTTP/3 here. Not so if its certificate was
     * refused, which another client's trust may take, nor if nothing was sent to it, as its name or address was refused.
     */
    private static boolean isServers(Exception e, boolean connected) {
        if (connected) return true;
        if (!(e instanceof QuicConnectionException q) || q.error() == null) return false;
        long alert = q.error().code() - 0x100; // (RFC 9001 section 4.8: a TLS alert as an error code.)
        boolean certificate = alert >= 42 && alert <= 48 && alert != 47; // bad_certificate to unknown_ca, not illegal_parameter
        return q.error().kind() != ConnectionError.Kind.TRANSPORT_ERROR || !certificate;
    }

    /** What is known of {@code hostAndPort}, but for configured patterns; null for nothing. */
    private Alternative known(String hostAndPort) {
        lock.lock();
        try {
            return alternatives.get(origin(hostAndPort));
        } finally {
            lock.unlock();
        }
    }

    /**
     * The UDP port to reach {@code hostAndPort} at over HTTP/3, or -1 when it is not known to speak
     * HTTP/3 (or its advertisement has expired).
     */
    int http3Port(String hostAndPort) {
        String key = origin(hostAndPort);
        lock.lock();
        try {
            Alternative a = alternatives.get(key);
            if (a != null) {
                if (a.expiresNanos() - clock.getAsLong() > 0) return a.port();
                alternatives.remove(key);
            }
        } finally {
            lock.unlock();
        }
        for (Pattern p : forced) {
            if (p.matcher(hostAndPort).find()) {
                try {
                    return HostAndPort.parse(hostAndPort, 443).port();
                } catch (IllegalArgumentException e) {
                    return -1;
                }
            }
        }
        return -1;
    }

    /** Whether the QUIC handshake with {@code key}'s server failed recently. Holds lock. */
    private boolean broken(String key) {
        Long until = brokenUntil.get(key);
        if (until == null) return false;
        if (until - clock.getAsLong() > 0) return true;
        brokenUntil.remove(key);
        return false;
    }

    // ---------------------------------------------------------------------------------------
    // Streams
    // ---------------------------------------------------------------------------------------

    /**
     * A stream for an exchange on the HTTP/3 connection to {@code hostAndPort}, making the
     * connection if there is none; null when the server is not known to speak HTTP/3, its QUIC
     * handshake failed (now or recently), or it takes no new streams: the exchange goes over TCP.
     *
     * @param key what must match for exchanges to share a connection, beyond the server
     * @param trust how the server's certificate is checked; null for the JDK's default trust store
     * @param replaySafe whether the request may go as 0-RTT data: safe to repeat, without a body
     * @param resolve the server's address (its port is replaced by the HTTP/3 one)
     * @throws TimedLookups.TooManyLookups if the server's name was not looked up, as too many are
     * @throws IOException if the proxy is stopping
     */
    Http3UpstreamStream stream(String key, String hostAndPort, X509TrustManager trust, ClientFlowContext flow, String log,
            boolean headRequest, boolean replaySafe, Resolver resolve) throws IOException {
        return stream(key, hostAndPort, trust, flow, log, headRequest, replaySafe, resolve, null, Long.MAX_VALUE, () -> Long.MAX_VALUE,
                made -> {}, made -> {});
    }

    /**
     * As {@link #stream(String, String, X509TrustManager, ClientFlowContext, String, boolean,
     * boolean, Resolver)}, for a request routed to the reverse proxy's cluster {@code routed}
     * (null for none): a connection it opens counts in that cluster's stats. It waits (for the
     * connection, made here or by another, for a stream on it) no longer than {@code left}, in
     * nanoseconds ({@link Long#MAX_VALUE} for no limit), asked before each wait; and for a stream no
     * longer than {@code waitNanos}. Then a server that has allowed streams is busy, and the request
     * waits as long for one on another connection, which takes the place of the first for all; one
     * that never allowed any is reached over TCP, as if the connection had failed.
     *
     * @param approve given a connection it opens, before any exchange has it: one that this throws for is closed, and what
     *     it threw is thrown here
     * @param published given a connection it opened, once exchanges have it, whether or not this one gets a stream on it
     * @throws Http3UpstreamConnection.NoStream if the exchange has waited so and goes over TCP: it is not to ask again
     */
    Http3UpstreamStream stream(String key, String hostAndPort, X509TrustManager trust, ClientFlowContext flow, String log,
            boolean headRequest, boolean replaySafe, Resolver resolve, String routed, long waitNanos, LongSupplier left,
            java.util.function.Consumer<Http3UpstreamConnection> approve,
            java.util.function.Consumer<Http3UpstreamConnection> published) throws IOException {
        int port = http3Port(hostAndPort);
        if (port < 0) return null;
        Alternative triedBy = known(hostAndPort);
        String serverKey = key + "|" + port;
        Http3UpstreamConnection waitedOn = null;
        Http3UpstreamConnection.NoStream waited = null;
        // (A stream is taken with the connection: nobody else comes between. But a connection may be
        // retired by new settings until it is opened: once, another.)
        for (int attempt = 0; ; attempt++) {
            // (A connection serves the exchanges whose own trust checked its server. While this one waited
            // for a stream, its trust may have been forgotten, and nobody else looks under that key.)
            String connectionKey = serverKey + TRUST + trust(trust, false).id;
            Http3UpstreamConnection c;
            try {
                c = find(serverKey, connectionKey, waitedOn, left);
            } catch (Http3UpstreamConnection.NoStream e) {
                LOG.log(Level.DEBUG, log + e.getMessage() + "; going over TCP");
                return tcpFallback(left, e);
            }
            Http3UpstreamConnection made = null;
            // (Where this one has a stream that it has not asked to open yet.)
            Http3UpstreamConnection taken = c;
            try {
                if (c == null) {
                    if (!claimed(connectionKey)) return tcpFallback(left, waited);
                    // (One that takes a working one's place has its handshake done first: no 0-RTT data.)
                    LongSupplier limit = left.getAsLong() < Long.MAX_VALUE && toTheEnd(connectionKey) ? () -> Long.MAX_VALUE : left;
                    Made its;
                    try (ClientWaits.Scope others = ClientWaits.forOthers()) {
                        its = server.lookups.within(limit).call(() -> connect(serverKey, connectionKey, hostAndPort, port,
                                triedBy, trust, resolve, log, replaySafe && usable(connectionKey) == null,
                                routed, limit, left, approve, flow.place()));
                    }
                    if (its != null) {
                        made = its.connection();
                        if (its.taken()) taken = made;
                        published.accept(made);
                    }
                    // (Too late for this exchange. If it took the only stream, nobody else gets the connection.)
                    if (made != null && taken == null || left.getAsLong() <= 0 || ClientWaits.over()) return null;
                    // (If it was to replace a tired one, that one goes on.)
                    if (made == null) taken = takeOn(connectionKey, waitedOn);
                    if (taken == null) return tcpFallback(left, waited);
                    c = taken;
                }
                java.util.function.Consumer<Http3UpstreamConnection> about = found;
                if (Tls.TEST_HOOKS && about != null) about.accept(c);
                try {
                    taken = null;
                    Http3UpstreamStream stream = c.open(flow, log, headRequest, replaySafe, waitNanos, left);
                    stream.newConnection = made != null;
                    return stream;
                } catch (ClientConnection.ClientFailure e) {
                    throw e;
                } catch (Http3UpstreamConnection.NoStream e) {
                    waited = e;
                    if (e.busy && waitedOn == null) {
                        LOG.log(Level.DEBUG, log + e.getMessage() + "; on another connection");
                        waitedOn = c;
                        continue;
                    }
                    if (e.never) {
                        Runnable hook = foundNone;
                        if (Tls.TEST_HOOKS && hook != null) hook.run();
                        allowsNone(serverKey, c, e);
                    }
                    LOG.log(Level.DEBUG, log + e.getMessage() + "; going over TCP");
                    return tcpFallback(left, waited);
                } catch (Http3UpstreamConnection.Unprocessed e) {
                    if (attempt == 0 && c.retired()) {
                        LOG.log(Level.DEBUG, log + e.getMessage() + "; on a new connection");
                        continue;
                    }
                    LOG.log(Level.DEBUG, log + e.getMessage() + "; going over TCP");
                    return tcpFallback(left, waited);
                } catch (IOException e) {
                    LOG.log(Level.DEBUG, log + "no HTTP/3 stream to " + hostAndPort + ": " + e.getMessage() + "; going over TCP");
                    return tcpFallback(left, waited);
                }
            } finally {
                if (taken != null) taken.giveBack();
                if (made != null) settled(made);
            }
        }
    }

    /** The exchange that {@code c} was made for has its stream on it, or none. */
    private static void settled(Http3UpstreamConnection c) {
        c.startAge();
        c.settled();
        // (Nobody else can find it: it closes once that stream is done.)
        if (c.alone) c.retire(UpstreamConnectionLimits.Reason.ALONE);
    }

    private Http3UpstreamStream tcpFallback(LongSupplier left, Http3UpstreamConnection.NoStream waited) throws IOException {
        tcpFallback(left);
        if (waited != null) throw waited;
        return null;
    }

    /** The server of {@code c} never allowed a stream on it: a failure to connect, so TCP for a while. */
    private void allowsNone(String serverKey, Http3UpstreamConnection c, IOException e) {
        lock.lock();
        try {
            open.remove(c.key, c);
            // (Unless another connection works. This one may have been nobody else's: with one request for each.)
            if (open.values().stream().noneMatch(other -> other.key.startsWith(serverKey + TRUST) && other.usable())) {
                brokenUntil.put(serverKey, clock.getAsLong() + options.upstreamFailureTimeout().toNanos());
                failed(c.hostAndPort, (Alternative) c.madeBy);
            }
        } finally {
            lock.unlock();
        }
        c.cluster.connectFailed(e);
        c.shutdown("no stream was allowed on it");
    }

    /** {@code timeout} (null for none), or what {@code left} gives if that is sooner. */
    static Duration within(Duration timeout, LongSupplier left) {
        long nanos = left.getAsLong();
        return nanos == Long.MAX_VALUE || timeout != null && timeout.compareTo(Duration.ofNanos(nanos)) <= 0 ? timeout
                : Duration.ofNanos(nanos);
    }

    /** An exchange for a server known to speak HTTP/3 goes over TCP: counted (unless its time is up), and no stream. */
    private Http3UpstreamStream tcpFallback(LongSupplier left) {
        if (left.getAsLong() > 0) server.stats.http3Upstream.tcpFallback.inc();
        return null;
    }

    /**
     * The usable connection for {@code key}, one of {@code serverKey}'s, with a stream
     * {@linkplain Http3UpstreamConnection#take taken} on it for the caller, waiting (once, up to the
     * handshake timeout) for one another exchange is making; null when there is none, after claiming the making of one for
     * the calling thread unless the key is broken or another thread kept the claim. So too when
     * the one there is {@linkplain Http3UpstreamConnection#tired tired}, but one thread at a time
     * and up to {@link Http2Origins#MAX_TIRED} connections: it serves the others. And so for an
     * exchange that found no stream on it ({@code waitedOn}), which is not given it again.
     */
    private Http3UpstreamConnection find(String serverKey, String key, Http3UpstreamConnection waitedOn, LongSupplier left)
            throws IOException {
        long deadline = System.nanoTime() + within(options.upstreamHandshakeTimeout().plusMillis(100), left).toNanos();
        Thread waitedFor = null;
        long before = -1;
        lock.lock();
        try {
            while (true) {
                if (closed) throw new IOException("the proxy is stopping");
                ClientWaits.check();
                Http3UpstreamConnection c = open.get(key);
                if (c != null && !c.usable()) {
                    left(c);
                    c = null;
                }
                // (Null, without the claim to make another: over TCP.)
                Http3UpstreamConnection other = c == waitedOn ? null : c;
                // (One that refuses to be taken is not usable any more: looked at again, it is none.)
                if (other != null && !c.tired()) {
                    if (other.take()) return other;
                    continue;
                }
                if (broken(key) || broken(serverKey)) {
                    if (other == null || other.take()) return other;
                    continue;
                }
                if (c == null && replaced(key) >= Http2Origins.MAX_TIRED) return null;
                Thread maker = connecting.get(key);
                // (No more is waited for, nor made, once one was refused or two took too long: that could go on with each in
                // turn. All that waited but the next go over TCP then, at once, and do not ask again.)
                if (maker != null && before >= 0 && undecided.getOrDefault(key, 0L) - before >= 2) {
                    if (other != null) {
                        if (other.take()) return other;
                        continue;
                    }
                    throw new Http3UpstreamConnection.NoStream("no HTTP/3 connection that filters agreed to in time", false, false);
                }
                // (One whose filters take their time over it is not waited for: another is made meanwhile.)
                if (maker != null && deciding.containsKey(key) && decisionLeft(key) <= 0) {
                    connecting.remove(key);
                    deciding.remove(key);
                    undecided.merge(key, 1L, Long::sum);
                    maker = null;
                }
                if (c != null && (maker != null && maker.isAlive() && other != null || !mayReplace(key))) {
                    if (other == null || other.take()) return other;
                    continue;
                }
                if (maker == null || !maker.isAlive()) {
                    connecting.put(key, Thread.currentThread());
                    return null;
                }
                if (maker == waitedFor || maker == Thread.currentThread()) return null;
                if (before < 0) before = undecided.computeIfAbsent(key, k -> 0L);
                long remaining;
                waiting++;
                try {
                    while (connecting.get(key) == maker && (remaining = Math.min(deadline - System.nanoTime(), decisionLeft(key))) > 0
                            && !closed) {
                        ClientWaits.await(changed, remaining);
                    }
                } finally {
                    waiting--;
                }
                // (The one that still decides then loses its claim, above.)
                if (connecting.get(key) != maker || decisionLeft(key) > 0) waitedFor = maker;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new InterruptedIOException("interrupted waiting for an HTTP/3 connection");
        } finally {
            lock.unlock();
        }
    }

    /** How long, in nanoseconds, the maker of {@code key}'s connection still has for its filters to decide. Holds lock. */
    private long decisionLeft(String key) {
        Long since = deciding.get(key);
        return since == null ? Long.MAX_VALUE : since + decisionNanos() - System.nanoTime();
    }

    /**
     * How long others wait for one exchange's filters to agree to a connection that they could share: much longer than such a
     * hook takes, but no filter of one client's keeps the others waiting.
     */
    static final long DECISION_NANOS = TimeUnit.MILLISECONDS.toNanos(250);
    /** That in tests, with {@link Tls#TEST_HOOKS}. */
    static volatile long decisionNanos = DECISION_NANOS;

    /** How long filters have to decide while others wait. */
    private static long decisionNanos() {
        return Tls.TEST_HOOKS ? decisionNanos : DECISION_NANOS;
    }

    /**
     * Asks {@code approve} for {@code c}, which nobody has yet; others wait for {@link #DECISION_NANOS} at most.
     *
     * @return whether it took longer than that
     */
    private boolean approve(String key, Http3UpstreamConnection c, java.util.function.Consumer<Http3UpstreamConnection> approve) {
        claimDecides(key);
        long began = System.nanoTime();
        boolean agreed = false;
        try {
            approve.accept(c);
            agreed = true;
        } finally {
            lock.lock();
            try {
                if (connecting.get(key) == Thread.currentThread()) deciding.remove(key);
                if (!agreed) undecided.merge(key, 2L, Long::sum);
            } finally {
                lock.unlock();
            }
        }
        return System.nanoTime() - began >= decisionNanos();
    }

    private void claimDecides(String key) {
        lock.lock();
        try {
            if (connecting.get(key) != Thread.currentThread()) return;
            deciding.put(key, System.nanoTime());
            // (Those that wait already look at the time they have again.)
            changed.signalAll();
        } finally {
            lock.unlock();
        }
    }

    /** Whether {@code key}'s tired connection may give its place to another: not when many have. Holds lock. */
    private boolean mayReplace(String key) {
        return replaced(key) < Http2Origins.MAX_TIRED - 1;
    }

    /** How many of {@code key}'s connections go on for the streams they have. Holds lock. */
    private long replaced(String key) {
        return replaced.stream().filter(c -> c.key.equals(key)).count();
    }

    /** Takes {@code c}, which takes no new streams, from {@link #open}. Holds lock. */
    private void left(Http3UpstreamConnection c) {
        if (open.remove(c.key, c) && !c.closed && c.leftByServer()) replaced.add(c);
    }

    /** The connection for {@code key}, if there is one that takes new streams; null if not. */
    private Http3UpstreamConnection usable(String key) {
        lock.lock();
        try {
            Http3UpstreamConnection c = open.get(key);
            return c != null && c.usable() ? c : null;
        } finally {
            lock.unlock();
        }
    }

    /** The connection for {@code key}, with a stream {@linkplain Http3UpstreamConnection#take taken} on it; null if there is none, or it is {@code but}. */
    private Http3UpstreamConnection takeOn(String key, Http3UpstreamConnection but) throws ClientConnection.ClientFailure {
        lock.lock();
        try {
            Http3UpstreamConnection c = open.get(key);
            return c != null && c != but && c.take() ? c : null;
        } finally {
            lock.unlock();
        }
    }

    /** As {@link Http2Origins#toTheEnd}, for the thread that claimed {@code key}. */
    private boolean toTheEnd(String key) {
        lock.lock();
        try {
            Long cut = cutShort.get(key);
            return cut != null
                    && clock.getAsLong() - cut <= Http2Origins.attemptNanos(server, options.upstreamHandshakeTimeout());
        } finally {
            lock.unlock();
        }
    }

    /** Whether the calling thread holds the claim to make {@code key}'s connection. */
    private boolean claimed(String key) {
        lock.lock();
        try {
            return connecting.get(key) == Thread.currentThread();
        } finally {
            lock.unlock();
        }
    }

    /** A connection, and whether the exchange that made it has a stream taken on it: not one that came too late, or whose client left. */
    private record Made(Http3UpstreamConnection connection, boolean taken) {}

    /**
     * Makes the connection for {@code key}, which the calling thread claimed; null if it failed.
     * The exchange has a stream {@linkplain Http3UpstreamConnection#take taken} on it before others
     * can find it, unless its own time, {@code exchanges}, is up or its client has left: it would count against the
     * connection's limits.
     * For a request safe to replay, it returns as soon as the connection can send 0-RTT data, when
     * the server's ticket allows that.
     */
    private Made connect(String serverKey, String key, String hostAndPort, int port,
            Alternative triedBy, X509TrustManager trust, Resolver resolve, String log, boolean replaySafe, String routed, LongSupplier left,
            LongSupplier exchanges, java.util.function.Consumer<Http3UpstreamConnection> approve,
            DownstreamConnectionLimits.Permit place) throws TimedLookups.TooManyLookups {
        Http3UpstreamConnection c = null;
        QuicClient own = null;
        DownstreamConnectionLimits.Server file = null;
        boolean begun = false;
        Trust trusted = null;
        try {
            InetSocketAddress tcp = resolve.resolve();
            begun = left.getAsLong() > 0;
            InetSocketAddress remote = new InetSocketAddress(tcp.getAddress(), port);
            // The address the QUIC handshake goes to (on the Alt-Svc port, which may be another), judged here.
            server.destinations.verifyDatagrams(remote, HostAndPort.parse(hostAndPort, 443).host());
            String host = HostAndPort.parse(hostAndPort, 443).host();
            org.microproxy.tls.BrowserProfile browser = options.upstreamProfile();
            // a browser's empty source connection IDs need a UDP socket per connection
            trusted = trust(trust, true);
            if (browser != null && place != null) {
                file = place.server(true, false);
                // (Over TCP the request may find a connection that is there; or it is refused then.)
                if (file == null) return null;
            }
            if (browser != null) own = ownClient(trusted, remote.getAddress() instanceof Inet6Address, browser);
            QuicClient client = own != null ? own : client(trusted, remote.getAddress() instanceof Inet6Address);
            long started = ClientFlowContext.now();
            Duration timeout = within(options.upstreamHandshakeTimeout(), left);
            long by = System.nanoTime() + timeout.toNanos();
            QuicConnection quic = replaySafe && options.upstreamZeroRtt()
                    ? client.connectEarly(remote, host, timeout, trusted.sessions)
                    : client.connect(remote, host, timeout, trusted.sessions);
            c = new Http3UpstreamConnection(server, this, quic, key, hostAndPort, routed);
            c.ownedClient = own;
            c.file(file);
            c.madeBy = triedBy;
            c.trust = trusted;
            lock.lock();
            try {
                // (closeAll closes what is there.)
                if (closed) throw new IOException("the proxy is stopping");
                // (Counted before anybody finds it, who may close it: that is counted once, if it was.)
                if (c.cluster.enabled) {
                    c.countedAt = ClientFlowContext.now();
                    c.cluster.connected(c.countedAt - started);
                    c.cluster.cxHttp3.inc();
                }
                trusted.connections.add(c);
            } finally {
                lock.unlock();
            }
            Runnable kept = registered;
            if (Tls.TEST_HOOKS && kept != null) kept.run();
            // (Its first streams may have to wait until the server allows them: within the same time.)
            Http3UpstreamConnection starting = c;
            try (Tls.TimeLimit limit = new Tls.TimeLimit(() -> Thread.ofVirtual().start(
                    () -> starting.shutdown("it did not start in time")), Math.max(1, by - System.nanoTime()))) {
                c.begin();
                limit.kept("the HTTP/3 connection did not start in time");
            }
            LOG.log(Level.DEBUG, log + "HTTP/3 to " + hostAndPort + " (" + remote + ")"
                    + (quic.isZeroRtt() ? ", sending 0-RTT data" : quic.isResumed() ? ", resumed" : ""));
            java.util.function.Consumer<Http3UpstreamConnection> hook = made;
            if (Tls.TEST_HOOKS && hook != null) hook.accept(c);
            if (!c.usable()) throw new IOException("it takes no streams already");
            boolean slow = approve(key, c, approve);
            Made made = publish(key, c, exchanges);
            if (made == null) {
                if (!slow) throw new IOException("it takes no streams already");
                // (It ended while the filters took long to decide: that says nothing of the server.)
                LOG.log(Level.DEBUG, log + "HTTP/3 to " + hostAndPort + " ended before the filters agreed to it");
                c.shutdown("it ended before the filters agreed to it");
                return null;
            }
            return made;
        } catch (TimedLookups.TooManyLookups e) {
            throw e; // (It says nothing of the server, and over TCP the name would be asked for again.)
        } catch (RefusedByHook | Error e) {
            // (Nor does this: the next exchange may make one, which its own hooks are asked about.)
            if (c != null) c.shutdown("refused by a hook");
            else if (own != null) own.close();
            throw e;
        } catch (IOException | RuntimeException e) {
            // (Cut short by the exchange's own limit, it says nothing of the server.)
            boolean cut = left.getAsLong() <= 0;
            LOG.log(Level.DEBUG, log + "HTTP/3 to " + hostAndPort + " failed (" + e.getMessage() + ")"
                    + (cut ? "" : "; TCP for " + options.upstreamFailureTimeout().toSeconds() + " s"));
            boolean servers = isServers(e, c != null);
            if (c == null) server.stats.cluster(null, hostAndPort, routed).connectFailed(e);
            if (c != null) c.shutdown("starting HTTP/3 failed");
            else if (own != null) own.close();
            c = null;
            lock.lock();
            try {
                if (cut) {
                    if (begun) cutShort.put(key, clock.getAsLong());
                    return null;
                }
                cutShort.remove(key);
                boolean unanswered = e instanceof QuicConnectionException q && q.error() != null
                        && q.error().kind() == ConnectionError.Kind.TIMED_OUT;
                brokenUntil.put(unanswered ? serverKey : key, clock.getAsLong() + options.upstreamFailureTimeout().toNanos());
                if (servers) failed(hostAndPort, triedBy);
            } finally {
                lock.unlock();
            }
            return null;
        } finally {
            // (No connection has it, which would give it back.)
            if (c == null && file != null) file.release();
            lock.lock();
            try {
                if (connecting.get(key) == Thread.currentThread()) connecting.remove(key);
                changed.signalAll();
            } finally {
                lock.unlock();
            }
            if (trusted != null) made(trusted);
        }
    }

    /**
     * Lets exchanges find {@code c}, in place of the tired connection for {@code key} if there is
     * one, once the calling one has its own stream on it, if it has time left ({@code exchanges}) and its
     * client is still there: if that is the only one it may have, nobody else finds it. Null if {@code c} has ended,
     * or takes no streams (the server's GOAWAY came).
     */
    private Made publish(String key, Http3UpstreamConnection c, LongSupplier exchanges) {
        Http3UpstreamConnection tired = null;
        boolean late;
        boolean taking;
        java.util.function.Consumer<LongSupplier> hook = publishing;
        if (Tls.TEST_HOOKS && hook != null) hook.accept(exchanges);
        lock.lock();
        try {
            late = closed;
            // (Under this lock, which its removal takes too: one that ended is not kept after that.)
            // (Asked here: the lock may have been waited for.)
            taking = !late && exchanges.getAsLong() > 0;
            if (taking) {
                try {
                    if (!c.take()) return null;
                } catch (ClientConnection.ClientFailure e) {
                    taking = false;
                }
            }
            if (!late && !taking && !c.usable()) return null;
            if (!late && connecting.get(key) != Thread.currentThread()) {
                // (Another makes one for all, or has, since this one's filters took long. This one serves its exchange alone,
                // see settled: the other's would take its place, perhaps before the exchange has its stream.)
                c.alone = true;
                return new Made(c, taking);
            }
            if (!late) cutShort.remove(key);
            if (!late && c.usable()) {
                tired = open.get(key);
                open.put(key, c);
                if (tired != null) replaced.add(tired);
            }
        } finally {
            lock.unlock();
        }
        // (It ends once its streams have.)
        if (tired != null) {
            tired.retire(tired.full() ? UpstreamConnectionLimits.Reason.FULL : UpstreamConnectionLimits.Reason.CANCELS);
        }
        if (late) c.shutdown("the proxy is stopping");
        // (Made by settings that others have replaced since: kept first, so that a change after this look finds it.)
        else if (!server.keeps(c)) c.retire(UpstreamConnectionLimits.Reason.REMOVED);
        return new Made(c, taking);
    }

    /** Has the connections that the settings in use do not allow take no new requests: they end once their streams have. */
    void retireLeft() {
        java.util.Set<Http3UpstreamConnection> all;
        lock.lock();
        try {
            all = new java.util.LinkedHashSet<>(open.values());
            all.addAll(replaced);
        } finally {
            lock.unlock();
        }
        ServerConnection.forEachOnItsOwn(List.copyOf(all), c -> {
            if (!server.keeps(c)) c.retire(UpstreamConnectionLimits.Reason.REMOVED);
        });
    }

    /** Run as a connection has been registered, which others may close from then on, with {@link Tls#TEST_HOOKS}. */
    static volatile Runnable registered;

    /** Told of each connection that has started, before exchanges can find it, with {@link Tls#TEST_HOOKS}. */
    static volatile java.util.function.Consumer<Http3UpstreamConnection> made;

    /** Told of the time that an exchange has left as others are about to find the connection it made, with {@link Tls#TEST_HOOKS}. */
    static volatile java.util.function.Consumer<LongSupplier> publishing;

    /** Told of the connection that an exchange has made or found, before it opens its stream there, with {@link Tls#TEST_HOOKS}. */
    static volatile java.util.function.Consumer<Http3UpstreamConnection> found;

    /** Run as a connection's server was found to allow no streams, before it is closed for that, with {@link Tls#TEST_HOOKS}. */
    static volatile Runnable foundNone;

    /**
     * What goes with {@code manager}, which is used last from now on. A new one takes the place of the
     * one used longest ago, if there are {@link #MAX_TRUSTS}.
     *
     * @param making whether a connection is about to be made with it: it stays until {@link #made}
     */
    Trust trust(X509TrustManager manager, boolean making) throws IOException {
        Trust forgotten = null;
        List<Http3UpstreamConnection> retiring = List.of();
        try {
            lock.lock();
            try {
                if (closed) throw new IOException("the proxy is stopping");
                // (One that left takes no other's place.)
                ClientWaits.check();
                Trust trust = trusts.get(manager);
                if (trust == null) {
                    if (trusts.size() >= MAX_TRUSTS) {
                        forgotten = byUse.removeFirst();
                        trusts.remove(forgotten.manager);
                        retiring = List.copyOf(forgotten.connections);
                        leaving.add(forgotten);
                    }
                    trust = new Trust(manager, ++lastTrust);
                    trusts.put(manager, trust);
                } else {
                    byUse.remove(trust);
                }
                byUse.add(trust);
                if (making) trust.connecting++;
                return trust;
            } finally {
                lock.unlock();
            }
        } finally {
            for (Http3UpstreamConnection c : retiring) c.retire(UpstreamConnectionLimits.Reason.FORGOTTEN);
            if (forgotten != null) closeIfLeft(forgotten);
        }
    }

    /** The connection being made with {@code trust} was made, or not. */
    private void made(Trust trust) {
        lock.lock();
        try {
            trust.connecting--;
        } finally {
            lock.unlock();
        }
        closeIfLeft(trust);
    }

    /** Closes the endpoints of {@code trust} if it is forgotten and has no connection any more. */
    private void closeIfLeft(Trust trust) {
        lock.lock();
        try {
            if (trust.connecting > 0 || !trust.connections.isEmpty() || !leaving.remove(trust)) return;
        } finally {
            lock.unlock();
        }
        trust.close();
    }

    /** The QUIC client endpoint for {@code trusted} and an address family, made on first use. */
    private QuicClient client(Trust trusted, boolean ipv6) throws IOException {
        X509TrustManager trust = trusted.manager;
        lock.lock();
        try {
            if (closed) throw new IOException("the proxy is stopping");
            QuicClient existing = ipv6 ? trusted.ipv6 : trusted.ipv4;
            if (existing != null) return existing;
            TlsConfig.Builder tls = TlsConfig.builder().alpnProtocols("h3").earlyData(options.upstreamZeroRtt());
            if (trust != null && SslContexts.trustsAll(trust)) {
                tls.trustAllCertificates(true);
            } else if (trust != null) {
                tls.trustManager(trust);
            }
            int idle = server.idleTimeoutMillis();
            TransportConfig transport = TransportConfig.builder()
                    .maxIdleTimeout(idle > 0 ? Duration.ofMillis(idle) : Duration.ZERO)
                    // A server opens no request streams; its unidirectional streams are a few.
                    .maxConcurrentBidiStreams(0)
                    .maxConcurrentUniStreams(16)
                    .streamReceiveWindow(options.streamReceiveWindow())
                    .receiveWindow(options.connectionReceiveWindow())
                    .sendWindow(Http3Listener.SEND_WINDOW)
                    .congestionControl(Http3Listener.congestionControl(options))
                    .qlog(QlogWriter.sink(server, false))
                    .build();
            ClientConfig config = ClientConfig.builder(tls.build()).transport(transport).build();
            InetSocketAddress local = server.localAddress;
            InetSocketAddress bind = local != null && (local.getAddress() instanceof Inet6Address) == ipv6
                    ? new InetSocketAddress(local.getAddress(), 0)
                    : new InetSocketAddress(InetAddress.getByName(ipv6 ? "::" : "0.0.0.0"), 0);
            QuicClient client = QuicClient.create(config, bind, EndpointConfig.defaults());
            QuicStats.of(server, QuicStats.UPSTREAM).observe(client);
            if (ipv6) trusted.ipv6 = client;
            else trusted.ipv4 = client;
            return client;
        } finally {
            lock.unlock();
        }
    }

    /** A QUIC client of its own for one connection presenting {@code browser}'s fingerprint. */
    private QuicClient ownClient(Trust trusted, boolean ipv6, org.microproxy.tls.BrowserProfile browser)
            throws IOException {
        X509TrustManager trust = trusted.manager;
        io.github.mahmoudimus.quic.QuicClientProfile quic = browser.quicProfile();
        TlsConfig.Builder tls = TlsConfig.builder().alpnProtocols("h3").earlyData(options.upstreamZeroRtt());
        if (trust != null && SslContexts.trustsAll(trust)) {
            tls.trustAllCertificates(true);
        } else if (trust != null) {
            tls.trustManager(trust);
        }
        quic.applyTo(tls, org.microproxy.tls.BrowserProfile.certificateDecompressor());
        TransportConfig transport = quic.applyTo(TransportConfig.builder()
                        .sendWindow(Http3Listener.SEND_WINDOW)
                        .congestionControl(Http3Listener.congestionControl(options))
                        .qlog(QlogWriter.sink(server, false)), ipv6)
                .build();
        ClientConfig config = quic.applyTo(ClientConfig.builder(tls.build()).transport(transport).sessionCache(trusted.sessions)).build();
        InetSocketAddress local = server.localAddress;
        InetSocketAddress bind = local != null && (local.getAddress() instanceof Inet6Address) == ipv6
                ? new InetSocketAddress(local.getAddress(), 0)
                : new InetSocketAddress(InetAddress.getByName(ipv6 ? "::" : "0.0.0.0"), 0);
        QuicClient client = QuicClient.create(config, bind, quic.endpointConfig());
        QuicStats.of(server, QuicStats.UPSTREAM).observe(client);
        return client;
    }

    /** Forgets a connection that takes no new streams (GOAWAY, closed). */
    void remove(Http3UpstreamConnection c) {
        lock.lock();
        try {
            left(c);
            if (!c.closed) return;
            replaced.remove(c);
            if (c.trust != null) c.trust.connections.remove(c);
        } finally {
            lock.unlock();
        }
        if (c.trust != null) closeIfLeft(c.trust);
    }

    /** The proxy is stopping: every connection and client endpoint is closed. */
    void closeAll() {
        java.util.Set<Http3UpstreamConnection> all;
        List<Trust> endpoints;
        lock.lock();
        try {
            closed = true;
            all = new java.util.LinkedHashSet<>(open.values());
            all.addAll(replaced);
            open.clear();
            endpoints = new ArrayList<>(byUse);
            endpoints.addAll(leaving);
            // (Those that filters still decide about, or that serve one exchange alone, too.)
            for (Trust trust : endpoints) all.addAll(trust.connections);
            trusts.clear();
            byUse.clear();
            leaving.clear();
            changed.signalAll();
        } finally {
            lock.unlock();
        }
        all.forEach(c -> c.shutdown("the proxy is stopping"));
        endpoints.forEach(Trust::close);
    }

    /** The trust managers there is anything for, those forgotten that still have connections included (for tests). */
    int trusts() {
        lock.lock();
        try {
            return trusts.size() + leaving.size();
        } finally {
            lock.unlock();
        }
    }

    /** The session caches, one for each trust manager known (for tests). */
    List<SessionCache> sessions() {
        lock.lock();
        try {
            return byUse.stream().map(t -> t.sessions).toList();
        } finally {
            lock.unlock();
        }
    }

    /** How many exchanges wait for a connection that another makes (for tests). */
    int waiting() {
        lock.lock();
        try {
            return waiting;
        } finally {
            lock.unlock();
        }
    }

    /** Has those that wait look again at how long they may (for tests). */
    void lookAgain() {
        lock.lock();
        try {
            changed.signalAll();
        } finally {
            lock.unlock();
        }
    }

    /** How many connections that have ended are kept all the same (for tests). */
    int endedKept() {
        lock.lock();
        try {
            return (int) java.util.stream.Stream.concat(open.values().stream(), replaced.stream()).filter(c -> c.closed).count();
        } finally {
            lock.unlock();
        }
    }

    /** How many connections that gave their place to another are still open (for tests). */
    int replacedOpen() {
        lock.lock();
        try {
            return replaced.size();
        } finally {
            lock.unlock();
        }
    }

    /** The open connections (for tests). */
    List<Http3UpstreamConnection> connections() {
        lock.lock();
        try {
            return new ArrayList<>(open.values());
        } finally {
            lock.unlock();
        }
    }
}
