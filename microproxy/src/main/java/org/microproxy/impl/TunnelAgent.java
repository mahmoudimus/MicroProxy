package org.microproxy.impl;

import java.io.IOException;
import java.io.OutputStream;
import java.lang.System.Logger.Level;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.IntFunction;
import java.util.function.Supplier;
import javax.net.ssl.SSLSocket;
import org.microproxy.AgentOptions;
import org.microproxy.Http2Options;

/**
 * An agent's reverse tunnels ({@link AgentOptions}): it keeps {@link AgentOptions#connections()}
 * tunnels open, each on a loop of its own (a virtual thread) that dials a relay ({@link
 * TunnelDialer}), upgrades the connection ({@link TunnelHandshake}), or opens a stream on it when it
 * negotiated HTTP/2 ({@link TunnelHttp2}), and then serves it as a
 * connection accepted by the server: the relay is the HTTP/2 client, the agent the server. The
 * server is a reverse proxy to the agent's target with an h2c-only listener ({@link
 * DefaultHttpProxyServerBootstrap#agentDefaults}), so each stream the relay opens is served as a
 * reverse-mode request to the target, whatever {@code :authority} or {@code :path} it names, with
 * the server's filters, scripts, cache and logs.
 *
 * <p>Loop {@code i} belongs to relay {@code i % relays}, its home: it dials its home relay, and
 * after a failed dial the next relays in turn, so a relay that is down does not cost the agent a
 * tunnel. While a loop serves a tunnel on another relay than its home, it dials its home at the
 * backoff's pace, and once the home relay answers, the tunnel elsewhere gets GOAWAY (its streams
 * finish) and the loop serves the new one: tunnels spread over the relays again after one comes
 * back. After a tunnel closes or a dial fails (refusals included: a wrong token gets 401 again and
 * again), the loop waits as the {@linkplain AgentOptions#backoff() backoff} says for the failures
 * in a row, and dials again. A tunnel that stayed open longer than {@link #HEALTHY_AFTER} starts
 * the count again; one that closes sooner counts as a failure, so a relay that accepts and closes
 * at once is not dialed in a busy loop. A token the upgrade cannot carry is a configuration error,
 * logged at {@code WARNING}, and nothing is dialed with it.
 *
 * <p>The agent watches its tunnels itself: after {@link #KEEPALIVE} without a frame from the
 * relay it sends a PING, and when {@link #PING_ACK_TIMEOUT} more passes without one, it closes the
 * tunnel and dials again, whatever the idle timeout and whether streams are open ({@link
 * Http2Connection#keepalive}).
 *
 * <p>With a {@linkplain AgentOptions#healthCheck() health check}, the agent subscribes to its
 * target's {@link BackendHealth}: while the target is unhealthy every tunnel, open or opened
 * meanwhile, advertises SETTINGS_MAX_CONCURRENT_STREAMS 0 ({@link ClientConnection#limitTunnelStreams}),
 * so the relay sends it no new streams and routes them to the backend's other agents, while those
 * in flight finish; once healthy, the tunnels advertise the configured limit again. A tunnel stays
 * connected throughout: GOAWAY would end it for good.
 *
 * <p>A plain {@code CONNECT} stream from the relay ({@code CONNECT <backend>:<port>}) opens a TCP
 * connection to that port of the agent's TCP host, when {@link AgentOptions#tcpPorts()} lists it
 * ({@link TunnelTcp}); any other {@code CONNECT} is answered {@code 403}.
 *
 * <p>Stopping sends GOAWAY on every tunnel, whose streams in flight finish, and dials no more.
 *
 * <p>It counts the agent's {@code reverse_tunnel.<backend>.*} stats ({@link
 * ProtocolStats.ReverseTunnelStats}): {@code cx_active} (the tunnels it serves now), {@code
 * cx_total} and {@code reconnects}.
 */
final class TunnelAgent implements TunnelService {

    private static final System.Logger LOG = System.getLogger(TunnelAgent.class.getName());

    /** How long a tunnel must stay open for the failures before it to be forgotten. */
    static final Duration HEALTHY_AFTER = Duration.ofSeconds(10);

    /**
     * How long a tunnel may carry no frame from the relay before the agent sends a PING. A relay
     * pings more often by default ({@code RelayOptions.keepaliveInterval}, 20 s), so a healthy
     * relay's tunnel never needs it.
     */
    static final Duration KEEPALIVE = Duration.ofSeconds(30);

    /** How long after its PING the agent waits for a frame from the relay before it closes the tunnel. */
    static final Duration PING_ACK_TIMEOUT = Duration.ofSeconds(10);

    /** A cap on the failures counted, far past where every backoff reaches its maximum. */
    private static final int MAX_FAILURES = 1000;

    private final DefaultHttpProxyServer server;
    private final AgentOptions options;
    private final TunnelDialer dialer;
    private final List<TunnelDialer.Relay> relays;
    /** The wait after {@code n} failures in a row: the backoff's, or a test's. */
    private final IntFunction<Duration> delays;
    private final long healthyAfterNanos;
    private final Duration keepalive;
    private final Duration pingAckTimeout;
    /** The TCP the relay's {@code CONNECT} streams may reach. */
    private final TunnelTcp tcp;

    private final ReentrantLock lock = new ReentrantLock();
    /** Signalled when the loops must stop waiting: dialing has stopped. */
    private final Condition stopped = lock.newCondition();
    /** Under {@link #lock}: whether {@link #start} has run. */
    private boolean started;
    /** Under {@link #lock}: whether the loops dial (until a stop, or stopAccepting). */
    private boolean dialing;
    /** Under {@link #lock}: whether {@link #stop} has been called; tunnels opened from now on are closed. */
    private boolean stopping;
    /** Under {@link #lock}: when every tunnel closes ({@link System#nanoTime}), once a stop has set it. */
    private long closeAtNanos;
    /** Under {@link #lock}: whether every tunnel has been closed; later calls do nothing. */
    private boolean closed;

    /** The sockets being dialed and upgraded, which a stop closes: they would be new tunnels. */
    private final Set<Socket> dialingSockets = ConcurrentHashMap.newKeySet();
    /** The relays that chose HTTP/1.1 though offered HTTP/2, each logged once. */
    private final Set<TunnelDialer.Relay> http1Relays = ConcurrentHashMap.newKeySet();
    /** The tunnels being served. */
    final Set<ClientConnection> tunnels = ConcurrentHashMap.newKeySet();
    /** The agent's {@code reverse_tunnel.<backend>.*} stats. */
    private final ProtocolStats.ReverseTunnelStats stats;
    /** The target's health checks, or null without {@link AgentOptions#healthCheck()}. */
    private final BackendHealth health;
    /**
     * Orders a new tunnel's stream limit with the health's changes: a tunnel is added and given
     * the limit of the moment under it, and a change is made and the tunnels listed under it.
     */
    private final ReentrantLock healthLock = new ReentrantLock();
    /** Under {@link #healthLock}: whether the target is healthy as the health checks last said. */
    private boolean targetHealthy = true;

    TunnelAgent(DefaultHttpProxyServer server, AgentOptions options) {
        this(server, options, options.backoff()::delay, HEALTHY_AFTER, KEEPALIVE, PING_ACK_TIMEOUT);
    }

    /**
     * For tests: {@code delays} gives the wait after {@code n} failures in a row instead of the
     * backoff, a tunnel open for {@code healthyAfter} starts the count again, and a tunnel is
     * pinged after {@code keepalive} without a frame from the relay and closed {@code
     * pingAckTimeout} later.
     */
    TunnelAgent(DefaultHttpProxyServer server, AgentOptions options, IntFunction<Duration> delays,
            Duration healthyAfter, Duration keepalive, Duration pingAckTimeout) {
        this.server = Objects.requireNonNull(server, "server");
        this.options = Objects.requireNonNull(options, "options");
        this.delays = Objects.requireNonNull(delays, "delays");
        this.healthyAfterNanos = healthyAfter.toNanos();
        this.keepalive = Objects.requireNonNull(keepalive, "keepalive");
        this.pingAckTimeout = Objects.requireNonNull(pingAckTimeout, "pingAckTimeout");
        this.dialer = new TunnelDialer(options);
        this.relays = options.relays().stream().map(TunnelDialer.Relay::of).toList();
        // One backend: every tunnel it serves counts in that backend's stats.
        server.stats.reverseTunnels.agent(new ProtocolStats.ReverseTunnels.Live() {
            @Override
            public long tunnels(ProtocolStats.ReverseTunnelStats counted) {
                return tunnels.size();
            }

            @Override
            public long streams(ProtocolStats.ReverseTunnelStats counted) {
                return 0; // not counted by the agent
            }
        });
        this.stats = server.stats.reverseTunnels.backend(options.backend());
        this.tcp = TunnelTcp.of(options, server.reverseProxy);
        AgentOptions.HealthCheck check = options.healthCheck();
        org.microproxy.ReverseProxyMode target = options.target() != null ? options.target() : server.reverseProxy;
        this.health = check == null || target == null ? null
                : new BackendHealth(check, BackendHealth.http(server, target, check.path()), this::healthChanged,
                        server.name);
    }

    /**
     * The target turned healthy or unhealthy ({@link BackendHealth}, on its thread, one change at
     * a time): every tunnel advertises the stream limit that goes with it.
     */
    void healthChanged(boolean healthy) {
        List<ClientConnection> open;
        healthLock.lock();
        try {
            targetHealthy = healthy;
            open = List.copyOf(tunnels);
        } finally {
            healthLock.unlock();
        }
        int limit = streamLimit(healthy);
        LOG.log(healthy ? Level.INFO : Level.WARNING, "{0} {1} {2} tunnel(s) of backend {3}: the target is {4}",
                server.name, healthy ? "resumes" : "pauses", open.size(), options.backend(),
                healthy ? "healthy again" : "unhealthy");
        for (ClientConnection c : open) c.limitTunnelStreams(limit);
    }

    /** The stream limit a tunnel advertises while the target is {@code healthy} or not. */
    private int streamLimit(boolean healthy) {
        return healthy ? server.http2Options.maxConcurrentStreams() : 0;
    }

    /** Adds {@code connection}, not started yet, to the tunnels, with the stream limit the target's health says. */
    private void addTunnel(ClientConnection connection) {
        healthLock.lock();
        try {
            tunnels.add(connection);
            // (Before the tunnel starts nothing is sent: its preface carries the limit.)
            if (health != null && !targetHealthy) connection.limitTunnelStreams(streamLimit(false));
        } finally {
            healthLock.unlock();
        }
    }

    /** {@return the target's health checks, or null (for tests)} */
    BackendHealth health() {
        return health;
    }

    @Override
    public void start() {
        lock.lock();
        try {
            if (started) return;
            started = true;
            dialing = true;
        } finally {
            lock.unlock();
        }
        if (health != null) health.start();
        for (int i = 0; i < options.connections(); i++) {
            int home = i % relays.size();
            int index = i;
            Thread.ofVirtual().name(server.name + "-tunnel-" + i).start(() -> dialLoop(index, home));
        }
        LOG.log(Level.INFO, "{0} agent for backend {1} keeps {2} tunnel(s) open to {3}", server.name,
                options.backend(), options.connections(), relays);
    }

    @Override
    public void stopAccepting() {
        lock.lock();
        try {
            if (!started || !dialing) return;
            dialing = false;
            stopped.signalAll();
        } finally {
            lock.unlock();
        }
        // A tunnel being opened would be a new one.
        dialingSockets.forEach(Tls::closeQuietly);
    }

    @Override
    public void stop(Duration drain) {
        long now = System.nanoTime();
        long nanos = drain.isNegative() ? 0 : saturatedNanos(drain);
        long closeAt;
        boolean closeNow;
        lock.lock();
        try {
            if (!started || closed) return;
            dialing = false;
            stopped.signalAll();
            boolean first = !stopping;
            stopping = true;
            // (Capped, at 73 years, so deadlines compare by subtraction without overflowing.)
            closeAt = now + Math.min(nanos, Long.MAX_VALUE / 4);
            if (!first && closeAt - closeAtNanos >= 0) return; // an earlier deadline stands
            closeAtNanos = closeAt;
            closeNow = nanos == 0;
            if (closeNow) closed = true;
        } finally {
            lock.unlock();
        }
        if (health != null) health.stop();
        dialingSockets.forEach(Tls::closeQuietly);
        if (closeNow) {
            ClientConnection.closeAll(tunnels);
            return;
        }
        // GOAWAY: the relay opens no new streams on the tunnels, and those in flight finish.
        ClientConnection.stopAll(tunnels);
        Thread.ofVirtual().name(server.name + "-tunnel-drain").start(() -> closeAt(closeAt));
    }

    /** Closes every tunnel at {@code deadline}, unless an earlier one has been set since (which closes them). */
    private void closeAt(long deadline) {
        lock.lock();
        try {
            long left;
            while (!closed && closeAtNanos == deadline && (left = deadline - System.nanoTime()) > 0) {
                stopped.awaitNanos(left);
            }
            if (closed || closeAtNanos != deadline) return;
            closed = true;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return;
        } finally {
            lock.unlock();
        }
        ClientConnection.closeAll(tunnels);
    }

    private boolean dialing() {
        lock.lock();
        try {
            return dialing;
        } finally {
            lock.unlock();
        }
    }

    /**
     * One tunnel's loop: dial, upgrade, serve until it closes, wait, again; until dialing stops.
     * It dials relay {@code home} first, and after each failed dial the next relay in turn.
     * {@code index} numbers the loop among the agent's, for the flows of its tunnels' requests.
     */
    private void dialLoop(int index, int home) {
        int failures = 0;
        int next = home;
        // Whether the loop has opened a tunnel: each one it opens after that is a reconnect.
        boolean opened = false;
        while (dialing()) {
            TunnelDialer.Relay relay = relays.get(next);
            long openedNanos = 0;
            try {
                Socket socket = open(relay);
                openedNanos = System.nanoTime();
                if (opened) stats.reconnects.inc();
                opened = true;
                serve(relay, socket, index, home);
            } catch (TunnelHandshake.RefusedException e) {
                LOG.log(Level.WARNING, "{0} relay {1} refused the tunnel for backend {2} with status {3}{4}",
                        server.name, relay, options.backend(), e.status(),
                        e.status() == 401 || e.status() == 403 ? " (check the agent's token)" : "");
            } catch (UnsendableException e) {
                logUnsendable(relay, e);
            } catch (TunnelDialer.ProxyRefusedException e) {
                LOG.log(Level.WARNING, "{0} no tunnel to relay {1}: {2}{3}", server.name, relay, e.getMessage(),
                        e.status() == 407 ? " (check the credentials in the agent's proxy URI)"
                                : e.status() == 0 ? " (check that the agent's proxy URI names an HTTP proxy)" : "");
            } catch (IOException | RuntimeException e) {
                if (dialing()) {
                    LOG.log(Level.INFO, "{0} no tunnel to relay {1}: {2}", server.name, relay, e.toString());
                    LOG.log(Level.DEBUG, "tunnel to relay " + relay + " failed", e);
                }
            }
            if (!dialing()) break;
            // After a tunnel, the home relay again; after a failed dial, the next one.
            next = openedNanos != 0 ? home : (next + 1) % relays.size();
            boolean healthy = openedNanos != 0 && System.nanoTime() - openedNanos > healthyAfterNanos;
            failures = healthy ? 1 : Math.min(failures + 1, MAX_FAILURES);
            if (!awaitDelay(delays.apply(failures))) break;
        }
    }

    /** Waits {@code delay}, or until dialing stops; false if the thread was interrupted meanwhile. */
    private boolean awaitDelay(Duration delay) {
        long nanos = saturatedNanos(delay);
        lock.lock();
        try {
            while (dialing && nanos > 0) nanos = stopped.awaitNanos(nanos);
            return true;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        } finally {
            lock.unlock();
        }
    }

    /**
     * Dials {@code relay} and upgrades the connection: on return the relay has answered {@code
     * 101} (or {@code 200} to a stream's {@code CONNECT}), and the next byte from it is the tunnel's
     * HTTP/2's.
     */
    private Socket open(TunnelDialer.Relay relay) throws IOException {
        // A request that could not be sent is not dialed for: the token is asked for first.
        String token = token();
        try {
            TunnelHandshake.writeRequest(OutputStream.nullOutputStream(), relay.hostHeader(), relay.path(),
                    options.backend(), token, options.instance());
        } catch (IllegalArgumentException e) {
            throw new UnsendableException(e.getMessage());
        }
        // The TCP socket under the TLS one: closing it ends a dial or a handshake at once.
        Socket[] plain = new Socket[1];
        Socket socket = null;
        try {
            socket = dialer.dial(relay, server.getConnectTimeout(), server.tlsHandshakeTimeout, s -> {
                plain[0] = s;
                dialingSockets.add(s);
                if (!dialing()) Tls.closeQuietly(s); // stopped meanwhile: no new tunnel
            });
            if (!dialing()) throw new IOException("the agent is stopping");
            long nanos = TunnelDialer.answerNanos(server.tlsHandshakeTimeout, server.getConnectTimeout());
            int timeout = TunnelDialer.socketMillis(nanos);
            socket.setSoTimeout(timeout);
            if (socket instanceof SSLSocket tls && "h2".equals(tls.getApplicationProtocol())) {
                return openStream(relay, tls, token, timeout);
            }
            if (options.http2() && http1Relays.add(relay)) {
                LOG.log(Level.INFO, "{0} relay {1} chose HTTP/1.1: its tunnels are upgraded HTTP/1.1 connections",
                        server.name, relay);
            }
            // (In all, as over HTTP/2: an answer that comes a byte at a time has no more time.)
            try (Tls.TimeLimit limit = new Tls.TimeLimit(plain[0], nanos)) {
                try {
                    TunnelHandshake.writeRequest(socket.getOutputStream(), relay.hostHeader(), relay.path(),
                            options.backend(), token, options.instance());
                    TunnelHandshake.readResponse(socket.getInputStream());
                    limit.kept("the relay did not answer within " + timeout + " ms");
                } catch (IOException e) {
                    throw limit.failure(e, "the relay did not answer within " + timeout + " ms");
                }
            }
            return socket;
        } catch (IOException | RuntimeException e) {
            Tls.closeQuietly(socket);
            Tls.closeQuietly(plain[0]);
            throw e;
        } finally {
            if (plain[0] != null) dialingSockets.remove(plain[0]);
        }
    }

    /**
     * Opens the tunnel on a stream of {@code tls}, which negotiated HTTP/2 ({@link TunnelHttp2}),
     * all of it within {@code timeout} ms (0 for no limit): a relay that sends a frame now and then
     * but no answer holds the dial no longer than a silent one.
     */
    private Socket openStream(TunnelDialer.Relay relay, SSLSocket tls, String token, int timeout) throws IOException {
        AtomicBoolean late = new AtomicBoolean();
        java.util.concurrent.atomic.AtomicReference<String> awaited = new java.util.concurrent.atomic.AtomicReference<>();
        ScheduledFuture<?> deadline = timeout <= 0 ? null : Http2Endpoint.TIMERS.schedule(() -> {
            late.set(true);
            Tls.cut(tls);
        }, timeout, TimeUnit.MILLISECONDS);
        try {
            tls.setSoTimeout(0);
            Http2Options windows = server.http2Options;
            Socket tunnel = TunnelHttp2.open(tls, relay, options.backend(), token, options.instance(),
                    windows.initialWindowSize(), windows.connectionWindowSize(), awaited::set);
            if (deadline == null || deadline.cancel(false)) return tunnel;
            throw new IOException("closed");
        } catch (IOException e) {
            if (!late.get()) throw e;
            throw new SocketTimeoutException("the relay did not answer within " + timeout + " ms: still waiting for "
                    + awaited.get());
        } finally {
            if (deadline != null) deadline.cancel(false);
        }
    }

    /**
     * An upgrade request that cannot be sent as configured (a token that is not {@code token68}):
     * a configuration error, found before anything is dialed. Its message names the field, never
     * its value.
     */
    private static final class UnsendableException extends RuntimeException {
        UnsendableException(String message) {
            super(message, null, false, false);
        }
    }

    private void logUnsendable(TunnelDialer.Relay relay, UnsendableException e) {
        LOG.log(Level.WARNING, "{0} cannot ask relay {1} for a tunnel for backend {2}: {3}; nothing is dialed"
                + " until the configuration (or the token supplier) gives a valid one", server.name, relay,
                options.backend(), e.getMessage());
    }

    /** The token to send, asked of the supplier for each tunnel; null for none. */
    private String token() {
        Supplier<String> supplier = options.token();
        if (supplier == null) return null;
        String token = supplier.get();
        return token == null || token.isBlank() ? null : token.strip();
    }

    /**
     * Serves the upgraded {@code socket} as a client connection of the server's, until it closes:
     * among the server's connections and on its executor, as an accepted one is, so the server's
     * drain and graceful stop wait for its streams. A tunnel on another relay than the loop's
     * {@code home} is served until the home relay answers again ({@link #returnHome}); then this
     * one gets GOAWAY and finishes on its own, and the new one is served instead.
     */
    private void serve(TunnelDialer.Relay relay, Socket socket, int index, int home) {
        ClientConnection connection = new ClientConnection(server, socket);
        connection.keepTunnelAlive(keepalive, pingAckTimeout);
        connection.agentTunnelName(tunnelName(index, relay));
        connection.agentTcp(tcp);
        addTunnel(connection);
        boolean handedOver = false;
        try {
            lock.lock();
            try {
                // Stopped since the upgrade: the tunnel is not served.
                if (stopping || !dialing) return;
            } finally {
                lock.unlock();
            }
            Future<?> run = server.serveTunnel(connection);
            if (run == null) return;
            stats.cxTotal.inc();
            LOG.log(Level.INFO, "{0} tunnel to relay {1} open for backend {2}", server.name, relay, options.backend());
            TunnelDialer.Relay homeRelay = relays.get(home);
            Socket back = relay == homeRelay ? null : returnHome(run, homeRelay);
            if (back == null) {
                awaitQuietly(run);
                LOG.log(Level.INFO, "{0} tunnel to relay {1} closed", server.name, relay);
                return;
            }
            LOG.log(Level.INFO, "{0} relay {1} answers again: the tunnel to relay {2} goes away", server.name,
                    homeRelay, relay);
            handedOver = true;
            connection.stopGracefully();
            Thread.ofVirtual().name(server.name + "-tunnel-handover").start(() -> {
                try {
                    awaitQuietly(run);
                    LOG.log(Level.INFO, "{0} tunnel to relay {1} closed", server.name, relay);
                } finally {
                    tunnels.remove(connection);
                    Tls.closeQuietly(socket);
                }
            });
            serve(homeRelay, back, index, home);
        } finally {
            if (!handedOver) {
                tunnels.remove(connection);
                // (Closed already when the connection ran; closed here when it never did.)
                Tls.closeQuietly(socket);
            }
        }
    }

    /**
     * While {@code run}, a tunnel on another relay than the loop's own, is served: dials {@code
     * home} as the backoff says for the tries in a row, and returns the upgraded connection once
     * it answers; null if the tunnel closed first or dialing stopped.
     */
    private Socket returnHome(Future<?> run, TunnelDialer.Relay home) {
        int tries = 0;
        while (true) {
            tries = Math.min(tries + 1, MAX_FAILURES);
            try {
                run.get(saturatedNanos(delays.apply(tries)), TimeUnit.NANOSECONDS);
                return null;
            } catch (TimeoutException e) {
                // Still open: time to try the home relay.
            } catch (ExecutionException | CancellationException e) {
                return null;
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return null;
            }
            if (!dialing()) return null;
            try {
                return open(home);
            } catch (UnsendableException e) {
                logUnsendable(home, e);
            } catch (IOException | RuntimeException e) {
                LOG.log(Level.DEBUG, "{0} relay {1} still has no tunnel: {2}", server.name, home, e.toString());
            }
        }
    }

    /**
     * The name of loop {@code index}'s tunnel to {@code relay} on the flows of its requests
     * ({@link org.microproxy.FlowContext#tunnelAgent()}): {@code tunnel-<index>@<relay URI>}.
     */
    static String tunnelName(int index, TunnelDialer.Relay relay) {
        return "tunnel-" + index + "@" + relay;
    }

    private static void awaitQuietly(Future<?> run) {
        try {
            run.get();
        } catch (ExecutionException e) {
            // The connection's own failure, logged by it.
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (CancellationException e) {
            // The executor was shut down.
        }
    }

    private static long saturatedNanos(Duration d) {
        try {
            return d.toNanos();
        } catch (ArithmeticException e) {
            return Long.MAX_VALUE;
        }
    }

    /** For tests: how many tunnels are being served now. */
    int openTunnels() {
        return tunnels.size();
    }

    @Override
    public String toString() {
        return "TunnelAgent[backend=" + options.backend() + ", relays=" + relays + ", connections="
                + options.connections() + "]";
    }
}
