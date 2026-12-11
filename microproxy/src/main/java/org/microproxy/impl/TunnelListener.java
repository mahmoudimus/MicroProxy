package org.microproxy.impl;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.lang.System.Logger.Level;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import org.microproxy.ClientDetails;
import org.microproxy.FlowContext;
import org.microproxy.FullFlowContext;
import org.microproxy.RelayOptions;
import org.microproxy.SslContextSource;
import org.microproxy.TunnelHello;
import org.microproxy.TunnelPrincipal;

/**
 * A relay's tunnel port ({@link RelayOptions#tunnelPort()}): where agents connect, ask to upgrade
 * ({@link TunnelHandshake}) and, once their {@link org.microproxy.TunnelAuthenticator} accepts
 * them, hand the relay their connection, which it takes over as the HTTP/2 client ({@link
 * TunnelRegistry#adopt}).
 *
 * <p>Each connection, on a virtual thread of its own:
 *
 * <ol>
 *   <li>runs the TLS handshake as the server, with {@link RelayOptions#tls()} or else the proxy
 *       listener's {@link SslContextSource} (plaintext only with {@link
 *       RelayOptions#allowPlaintextForTests()}: without either, the relay does not start);
 *   <li>reads the upgrade request, one byte at a time so that nothing after its head is consumed;
 *   <li>refuses with {@code 429}, without asking the authenticator, an address that has failed
 *       {@link RelayOptions#maxUpgradeAttemptsPerAddress()} upgrades within a minute; otherwise
 *       asks the authenticator, and refuses with {@code 401} when it returns null or throws, and
 *       with {@code 403} when the agent it vouches for serves another backend than the request
 *       names;
 *   <li>answers {@code 101}, and hands the connection to the registry.
 * </ol>
 *
 * <p>Everything before the {@code 101} (the TLS handshake included) must be done within the
 * request head timeout ({@link org.microproxy.HttpProxyServerBootstrap#withRequestHeadTimeout}),
 * or the connection is closed: an agent that connects and says nothing, or says it slowly, holds
 * nothing for longer. Every upgrade that fails, but for a {@code 429} or a relay that is stopping
 * ({@code 503}), counts as a failed attempt of its address: refused, malformed, too slow, or a
 * failed TLS handshake.
 */
final class TunnelListener implements TunnelService {

    private static final System.Logger LOG = System.getLogger(TunnelListener.class.getName());

    /** How long the failed upgrades of an address are counted against its limit. */
    static final long ATTEMPT_WINDOW_NANOS = TimeUnit.MINUTES.toNanos(1);

    /** Addresses with failed upgrades above which expired ones are dropped when another fails. */
    private static final int MAX_TRACKED_ADDRESSES = 4096;

    private static final AtomicLong IDS = new AtomicLong();

    private final DefaultHttpProxyServer server;
    private final RelayOptions options;
    private final TunnelRegistry registry;
    /** The TLS agents connect with; null for plaintext, which only a test allows. */
    private final SslContextSource tls;
    private final Attempts attempts = new Attempts(System::nanoTime);
    /** Connections not yet upgraded, closed when the relay stops. */
    private final Set<Socket> handshaking = ConcurrentHashMap.newKeySet();
    private final AtomicBoolean accepting = new AtomicBoolean();
    private volatile ServerSocket serverSocket;
    private volatile InetSocketAddress address;
    /** Whether {@link #start} succeeded: the calls that stop do nothing otherwise. */
    private volatile boolean started;
    /** When the tunnels close ({@link System#nanoTime}), once a stop set it; guarded by this. */
    private long closeDeadline;
    private ScheduledFuture<?> closeTimer;
    private boolean tunnelsClosed;

    /**
     * @throws IllegalStateException if neither the options nor the proxy's listener have TLS and
     *     plaintext is not allowed for tests
     */
    TunnelListener(DefaultHttpProxyServer server, RelayOptions options) {
        this.server = server;
        this.options = options;
        this.tls = options.tls() != null ? options.tls() : server.sslContextSource;
        if (tls == null && !options.allowPlaintextForTests()) {
            throw new IllegalStateException("a relay takes agents' credentials only inside TLS: give the listener TLS"
                    + " (withSslContextSource) or the tunnel port its own (RelayOptions.Builder.tls)");
        }
        this.registry = new TunnelRegistry(server, options.keepaliveInterval(), options.pingAckTimeout());
    }

    /** {@return the tunnels, for the relay's user requests} */
    TunnelRegistry registry() {
        return registry;
    }

    /** {@return the failed upgrades counted against {@code address} in its current window (for tests)} */
    int failedUpgrades(InetAddress address) {
        return attempts.failures(address);
    }

    /** {@return the address of the tunnel port, once started; null before} */
    InetSocketAddress address() {
        return address;
    }

    // ---------------------------------------------------------------------------------------
    // TunnelService
    // ---------------------------------------------------------------------------------------

    /** Binds the tunnel port, on the address the proxy's listener has, and starts accepting. */
    @Override
    public void start() {
        InetSocketAddress listener = server.getListenAddress();
        InetAddress host = listener != null ? listener.getAddress() : null;
        ServerSocket socket = null;
        try {
            socket = new ServerSocket();
            socket.setReuseAddress(true);
            server.socketBuffers.listener(socket);
            socket.bind(new InetSocketAddress(host, options.tunnelPort()), 1024);
        } catch (IOException e) {
            Tls.closeQuietly(socket);
            throw new UncheckedIOException("unable to bind the relay's tunnel port " + options.tunnelPort(), e);
        }
        serverSocket = socket;
        address = new InetSocketAddress(socket.getInetAddress(), socket.getLocalPort());
        accepting.set(true);
        started = true;
        ServerSocket accepted = socket;
        Thread.ofVirtual().name(server.name + "-tunnel-acceptor").start(() -> acceptLoop(accepted));
        LOG.log(Level.INFO, "{0} accepting reverse-tunnel agents on {1}{2}", server.name, address,
                tls == null ? " without TLS (allowPlaintextForTests)" : "");
    }

    @Override
    public void stopAccepting() {
        if (!started || !accepting.compareAndSet(true, false)) return;
        Tls.closeQuietly(serverSocket);
    }

    @Override
    public void stop(Duration drain) {
        if (!started) return;
        stopAccepting();
        // Upgrades not yet answered are not waited for.
        handshaking.forEach(Tls::closeQuietly);
        long nanos = Math.max(0, drain.toNanos());
        synchronized (this) {
            if (tunnelsClosed) return;
            long deadline = System.nanoTime() + nanos;
            if (closeTimer != null) {
                if (deadline - closeDeadline >= 0) return; // an earlier deadline stands
                closeTimer.cancel(false);
                closeTimer = null;
            }
            if (nanos > 0) {
                closeDeadline = deadline;
                closeTimer = Http2Endpoint.TIMERS.schedule(() -> Thread.ofVirtual().start(this::closeTunnels),
                        nanos, TimeUnit.NANOSECONDS);
                return;
            }
        }
        closeTunnels();
    }

    /** Closes every tunnel, once. */
    private void closeTunnels() {
        synchronized (this) {
            if (tunnelsClosed) return;
            tunnelsClosed = true;
            if (closeTimer != null) closeTimer.cancel(false);
        }
        registry.close();
    }

    // ---------------------------------------------------------------------------------------
    // Accepting
    // ---------------------------------------------------------------------------------------

    private void acceptLoop(ServerSocket socket) {
        while (accepting.get()) {
            Socket s;
            try {
                s = socket.accept();
            } catch (IOException e) {
                if (accepting.get()) LOG.log(Level.WARNING, server.name + " tunnel port stopped accepting: " + e);
                return;
            }
            long id = IDS.incrementAndGet();
            Thread.ofVirtual().name(server.name + "-tunnel-" + id).start(() -> upgrade(s, id));
        }
    }

    /** Takes one agent's connection through the upgrade; closes it unless the registry took it. */
    private void upgrade(Socket plain, long id) {
        InetSocketAddress remote = plain.getRemoteSocketAddress() instanceof InetSocketAddress a ? a : null;
        String logPrefix = "[tunnel " + id + " " + remote + "] ";
        handshaking.add(plain);
        if (!accepting.get()) handshaking.remove(plain); // stopping already: not tracked, closed below
        Duration headTimeout = server.policy(1).requestHeadTimeout();
        long headMillis = headTimeout.isPositive() ? Math.max(1, headTimeout.toMillis()) : 0;
        AtomicBoolean timedOut = new AtomicBoolean();
        // The read timeout alone does not bound the head: a byte now and then would keep it going.
        ScheduledFuture<?> deadline = headMillis == 0 ? null : Http2Endpoint.TIMERS.schedule(() -> {
            timedOut.set(true);
            Tls.closeQuietly(plain);
        }, headMillis, TimeUnit.MILLISECONDS);
        Socket socket = plain;
        boolean adopted = false;
        // Whether the upgrade was answered: a refusal is counted (or not) as it is sent, and a 101
        // is an upgrade that succeeded, which never counts.
        boolean answered = false;
        try {
            if (!accepting.get()) return;
            server.socketBuffers.client(plain);
            plain.setTcpNoDelay(true);
            if (headMillis > 0) plain.setSoTimeout((int) Math.min(Integer.MAX_VALUE, headMillis));
            SSLSession session = null;
            if (tls != null) {
                SSLSocket secure = Tls.serverHandshake(tls.getSslContext(), plain, new byte[0], false, server.tlsProtocols,
                        s -> tls.configure(s, false), server.tlsHandshakeTimeout,
                        new TlsLog.Peer(logPrefix, "agent", null));
                socket = secure;
                session = secure.getSession();
            }
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            TunnelHandshake.Head head;
            try {
                head = TunnelHandshake.readRequest(in, options.tunnelPath(), TunnelHandshake.MAX_HEAD_BYTES);
            } catch (HttpParseException e) {
                int status = attempts.blocked(remote) ? 429 : e.status().code();
                LOG.log(Level.DEBUG, logPrefix + "upgrade refused (" + status + "): " + e.getMessage());
                answered = true;
                refuse(out, remote, status);
                return;
            }
            if (attempts.blocked(remote)) {
                answered = true;
                refuse(out, remote, 429);
                return;
            }
            if (!accepting.get()) {
                answered = true;
                refuse(out, remote, 503);
                return;
            }
            TunnelPrincipal principal = authenticate(head, remote, session, logPrefix);
            int refusal = principal == null ? 401 : principal.backend().equals(head.backend()) ? 0 : 403;
            if (refusal != 0) {
                LOG.log(Level.DEBUG, logPrefix + "upgrade for backend " + head.backend() + " refused (" + refusal + ")"
                        + (refusal == 403 ? ": the agent " + principal.agentId() + " serves " + principal.backend() : ""));
                answered = true;
                refuse(out, remote, refusal);
                return;
            }
            answered = true;
            TunnelHandshake.writeAccept(out);
            if (deadline != null && !deadline.cancel(false)) return; // closed by the deadline meanwhile
            socket.setSoTimeout(0);
            ServerConnection carrier = carrier(socket, remote, session, principal);
            handshaking.remove(plain);
            if (!accepting.get()) {
                carrier.close();
                return;
            }
            registry.adopt(carrier, principal, remote);
            adopted = true;
            LOG.log(Level.INFO, "{0} tunnel for backend {1} from {2} (agent {3})", server.name, principal.backend(),
                    remote, principal.agentId());
        } catch (IOException | RuntimeException e) {
            boolean slow = timedOut.get() || e instanceof SocketTimeoutException;
            LOG.log(Level.DEBUG, logPrefix + "upgrade failed" + (slow ? " (request head timeout)" : "") + ": " + e);
            // A relay that stops is no agent's failure; anything else before an answer is.
            if (accepting.get() && !adopted && !answered) attempts.failed(remote);
        } finally {
            handshaking.remove(plain);
            if (deadline != null) deadline.cancel(false);
            if (!adopted) {
                Tls.closeQuietly(socket);
                Tls.closeQuietly(plain);
            }
        }
    }

    /**
     * Answers {@code status} and counts it against the address, but for {@code 429} and {@code
     * 503}, which are the relay's limits, not the agent's failures.
     */
    private void refuse(OutputStream out, InetSocketAddress remote, int status) throws IOException {
        if (status != 429 && status != 503) attempts.failed(remote);
        TunnelHandshake.writeRefusal(out, status);
    }

    /** Asks the authenticator; null if it refuses or fails (logged, never with the credential). */
    private TunnelPrincipal authenticate(TunnelHandshake.Head head, InetSocketAddress remote, SSLSession session,
            String logPrefix) {
        TunnelHello hello = new TunnelHello(head.backend(), head.headers().get("Authorization"), remote,
                session);
        try {
            return options.authenticator().authenticate(hello);
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, logPrefix + "the tunnel authenticator failed for " + hello, e);
            return null;
        }
    }

    /**
     * The upgraded connection as a server connection for {@link Http2UpstreamConnection} to run
     * over: to the {@code tunnel:<backend>} server, counted in its cluster, its flow the agent's.
     */
    private ServerConnection carrier(Socket socket, InetSocketAddress remote, SSLSession session,
            TunnelPrincipal principal) {
        String hostAndPort = TunnelRegistry.hostAndPort(principal.backend());
        ClientDetails details = new ClientDetails();
        details.setClientAddress(remote);
        details.setUserName(principal.agentId());
        FlowContext agent = new FlowContext(-IDS.incrementAndGet(), () -> remote, () -> session, details);
        FullFlowContext flow = new FullFlowContext(agent, hostAndPort, null, remote);
        ServerConnection carrier = new ServerConnection(Http2Origins.TUNNEL_ISOLATION + "|" + hostAndPort, hostAndPort,
                null, true, socket, null, null, remote, flow, server.trackers);
        carrier.http2 = true;
        ProxyStats.ClusterStats cluster = server.stats.cluster(null, hostAndPort);
        carrier.cluster = cluster;
        if (cluster.enabled) {
            carrier.countedAt = ClientFlowContext.now();
            cluster.connected(-1);
        }
        return carrier;
    }

    // ---------------------------------------------------------------------------------------
    // The limit on failed upgrades per address
    // ---------------------------------------------------------------------------------------

    /** Failed upgrades per address, counted in windows of {@link #ATTEMPT_WINDOW_NANOS} from the first. */
    final class Attempts {
        private final LongSupplier clock;
        private final Map<InetAddress, Window> windows = new ConcurrentHashMap<>();

        private static final class Window {
            final long start;
            int failures;

            Window(long start) {
                this.start = start;
            }
        }

        Attempts(LongSupplier clock) {
            this.clock = clock;
        }

        /** Whether {@code remote}'s address has used up its failed upgrades for the current window. */
        boolean blocked(InetSocketAddress remote) {
            if (remote == null) return false;
            Window w = windows.get(remote.getAddress());
            if (w == null) return false;
            synchronized (w) {
                return clock.getAsLong() - w.start < ATTEMPT_WINDOW_NANOS
                        && w.failures >= options.maxUpgradeAttemptsPerAddress();
            }
        }

        /** {@return the failed upgrades of {@code address} in its current window} */
        int failures(InetAddress address) {
            Window w = windows.get(address);
            if (w == null) return 0;
            synchronized (w) {
                return clock.getAsLong() - w.start < ATTEMPT_WINDOW_NANOS ? w.failures : 0;
            }
        }

        /** Counts a failed upgrade of {@code remote}'s address. */
        void failed(InetSocketAddress remote) {
            if (remote == null) return;
            long now = clock.getAsLong();
            if (windows.size() >= MAX_TRACKED_ADDRESSES) {
                windows.values().removeIf(w -> now - w.start >= ATTEMPT_WINDOW_NANOS);
            }
            windows.compute(remote.getAddress(), (address, w) -> {
                Window counted = w == null || now - w.start >= ATTEMPT_WINDOW_NANOS ? new Window(now) : w;
                synchronized (counted) {
                    counted.failures++;
                }
                return counted;
            });
        }
    }
}
