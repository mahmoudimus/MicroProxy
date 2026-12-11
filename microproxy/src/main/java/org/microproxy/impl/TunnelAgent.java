package org.microproxy.impl;

import java.io.IOException;
import java.lang.System.Logger.Level;
import java.net.Socket;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.IntFunction;
import java.util.function.Supplier;
import org.microproxy.AgentOptions;

/**
 * An agent's reverse tunnels ({@link AgentOptions}): it keeps {@link AgentOptions#connections()}
 * tunnels open, each on a loop of its own (a virtual thread) that dials a relay ({@link
 * TunnelDialer}), upgrades the connection ({@link TunnelHandshake}), and then serves it as a
 * connection accepted by the server: the relay is the HTTP/2 client, the agent the server. The
 * server is a reverse proxy to the agent's target with an h2c-only listener ({@link
 * DefaultHttpProxyServerBootstrap#agentDefaults}), so each stream the relay opens is served as a
 * reverse-mode request to the target, whatever {@code :authority} or {@code :path} it names, with
 * the server's filters, scripts, cache and logs.
 *
 * <p>Each new tunnel goes to the next relay in turn. After a tunnel closes or a dial fails
 * (refusals included: a wrong token gets 401 again and again), the loop waits as the {@linkplain
 * AgentOptions#backoff() backoff} says for the failures in a row, and dials again. A tunnel that
 * stayed open longer than {@link #HEALTHY_AFTER} starts the count again; one that closes sooner
 * counts as a failure, so a relay that accepts and closes at once is not dialed in a busy loop.
 *
 * <p>Stopping sends GOAWAY on every tunnel, whose streams in flight finish, and dials no more.
 */
final class TunnelAgent implements TunnelService {

    private static final System.Logger LOG = System.getLogger(TunnelAgent.class.getName());

    /** How long a tunnel must stay open for the failures before it to be forgotten. */
    static final Duration HEALTHY_AFTER = Duration.ofSeconds(10);

    /** A cap on the failures counted, far past where every backoff reaches its maximum. */
    private static final int MAX_FAILURES = 1000;

    private final DefaultHttpProxyServer server;
    private final AgentOptions options;
    private final TunnelDialer dialer;
    private final List<TunnelDialer.Relay> relays;
    /** The wait after {@code n} failures in a row: the backoff's, or a test's. */
    private final IntFunction<Duration> delays;
    private final long healthyAfterNanos;
    private final AtomicInteger nextRelay = new AtomicInteger();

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
    /** The tunnels being served. */
    private final Set<ClientConnection> tunnels = ConcurrentHashMap.newKeySet();

    TunnelAgent(DefaultHttpProxyServer server, AgentOptions options) {
        this(server, options, options.backoff()::delay, HEALTHY_AFTER);
    }

    /**
     * For tests: {@code delays} gives the wait after {@code n} failures in a row instead of the
     * backoff, and a tunnel open for {@code healthyAfter} starts the count again.
     */
    TunnelAgent(DefaultHttpProxyServer server, AgentOptions options, IntFunction<Duration> delays,
            Duration healthyAfter) {
        this.server = Objects.requireNonNull(server, "server");
        this.options = Objects.requireNonNull(options, "options");
        this.delays = Objects.requireNonNull(delays, "delays");
        this.healthyAfterNanos = healthyAfter.toNanos();
        this.dialer = new TunnelDialer(options);
        this.relays = options.relays().stream().map(TunnelDialer.Relay::of).toList();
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
        for (int i = 0; i < options.connections(); i++) {
            Thread.ofVirtual().name(server.name + "-tunnel-" + i).start(this::dialLoop);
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
        dialingSockets.forEach(Tls::closeQuietly);
        if (closeNow) {
            tunnels.forEach(ClientConnection::close);
            return;
        }
        // GOAWAY: the relay opens no new streams on the tunnels, and those in flight finish.
        tunnels.forEach(ClientConnection::stopGracefully);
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
        tunnels.forEach(ClientConnection::close);
    }

    private boolean dialing() {
        lock.lock();
        try {
            return dialing;
        } finally {
            lock.unlock();
        }
    }

    /** One tunnel's loop: dial, upgrade, serve until it closes, wait, again; until dialing stops. */
    private void dialLoop() {
        int failures = 0;
        while (dialing()) {
            TunnelDialer.Relay relay = relays.get(Math.floorMod(nextRelay.getAndIncrement(), relays.size()));
            long openedNanos = 0;
            try {
                Socket socket = open(relay);
                openedNanos = System.nanoTime();
                serve(relay, socket);
            } catch (TunnelHandshake.RefusedException e) {
                LOG.log(Level.WARNING, "{0} relay {1} refused the tunnel for backend {2} with status {3}{4}",
                        server.name, relay, options.backend(), e.status(),
                        e.status() == 401 || e.status() == 403 ? " (check the agent's token)" : "");
            } catch (IOException | RuntimeException e) {
                if (dialing()) {
                    LOG.log(Level.INFO, "{0} no tunnel to relay {1}: {2}", server.name, relay, e.toString());
                    LOG.log(Level.DEBUG, "tunnel to relay " + relay + " failed", e);
                }
            }
            if (!dialing()) break;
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
     * 101}, and the next byte from it is HTTP/2's.
     */
    private Socket open(TunnelDialer.Relay relay) throws IOException {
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
            Duration handshakeTimeout = server.tlsHandshakeTimeout;
            int timeout = handshakeTimeout.isPositive() ? (int) Math.min(Integer.MAX_VALUE, handshakeTimeout.toMillis())
                    : server.getConnectTimeout();
            socket.setSoTimeout(Math.max(0, timeout));
            TunnelHandshake.writeRequest(socket.getOutputStream(), relay.hostHeader(), relay.path(), options.backend(),
                    token());
            TunnelHandshake.readResponse(socket.getInputStream());
            return socket;
        } catch (IOException | RuntimeException e) {
            Tls.closeQuietly(socket);
            Tls.closeQuietly(plain[0]);
            throw e;
        } finally {
            if (plain[0] != null) dialingSockets.remove(plain[0]);
        }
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
     * drain and graceful stop wait for its streams.
     */
    private void serve(TunnelDialer.Relay relay, Socket socket) {
        ClientConnection connection = new ClientConnection(server, socket);
        tunnels.add(connection);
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
            LOG.log(Level.INFO, "{0} tunnel to relay {1} open for backend {2}", server.name, relay, options.backend());
            awaitQuietly(run);
            LOG.log(Level.INFO, "{0} tunnel to relay {1} closed", server.name, relay);
        } finally {
            tunnels.remove(connection);
            // (Closed already when the connection ran; closed here when it never did.)
            Tls.closeQuietly(socket);
        }
    }

    private static void awaitQuietly(Future<?> run) {
        try {
            run.get();
        } catch (ExecutionException e) {
            // The connection's own failure, logged by it.
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (java.util.concurrent.CancellationException e) {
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
