package org.microproxy.impl;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.lang.System.Logger.Level;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.IntSupplier;
import java.util.function.LongSupplier;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import org.microproxy.ClientDetails;
import org.microproxy.FlowContext;
import org.microproxy.FullFlowContext;
import org.microproxy.RelayOptions;
import org.microproxy.SslContextSource;
import org.microproxy.TunnelHello;
import org.microproxy.TunnelPrincipal;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponseStatus;

/**
 * A relay's tunnel port ({@link RelayOptions#tunnelPort()}): where agents connect, ask to upgrade
 * ({@link TunnelHandshake}) and, once their {@link org.microproxy.TunnelAuthenticator} accepts
 * them, hand the relay their connection, which it takes over as the HTTP/2 client ({@link
 * TunnelRegistry#adopt}).
 *
 * <p>An address ({@link #key}: an IPv6 address's {@code /64}) may have at most {@link
 * RelayOptions#maxUpgradeAttemptsPerAddress()} upgrades in progress: a connection beyond them is
 * closed as it is accepted, before its TLS handshake, and is not counted. Each other connection,
 * on a virtual thread of its own:
 *
 * <ol>
 *   <li>runs the TLS handshake as the server, with {@link RelayOptions#tls()} or else the proxy
 *       listener's {@link SslContextSource} (plaintext only with {@link
 *       RelayOptions#allowPlaintextForTests()}: without either, the relay does not start); with
 *       {@link RelayOptions#agentTrust()} it asks the agent for a client certificate, verified
 *       against those CAs, and requires one when {@link RelayOptions#agentCertificateRequired()};
 *   <li>reads the upgrade request, one byte at a time so that nothing after its head is consumed;
 *   <li>refuses with {@code 429}, without asking the authenticator, an address that has used up
 *       its {@link RelayOptions#maxUpgradeAttemptsPerAddress()} attempts for the minute: its
 *       failed upgrades, and those being authenticated, each of which takes an attempt before
 *       the authenticator is asked (and gives it back if it succeeds), so that concurrent
 *       upgrades cannot ask more often than that; otherwise asks the authenticator, and refuses
 *       with {@code 401} when it returns null or throws, and with {@code 403} when the agent it
 *       vouches for serves another backend than the request names;
 *   <li>answers {@code 101}, and hands the connection to the registry.
 * </ol>
 *
 * <p>Everything before the {@code 101} (the TLS handshake included) must be done within the
 * request head timeout ({@link org.microproxy.HttpProxyServerBootstrap#withRequestHeadTimeout}),
 * or the connection is closed: an agent that connects and says nothing, or says it slowly, holds
 * nothing for longer. Every upgrade that fails, but for a {@code 429} or a relay that is stopping
 * ({@code 503}), counts as a failed attempt of its address: refused, malformed, too slow, or a
 * failed TLS handshake.
 *
 * <p>An agent that negotiates HTTP/2 (ALPN {@code h2}) asks with an extended {@code CONNECT} on a
 * stream instead ({@link #acceptStream}, {@link TunnelHandshake#checkStream}), and its tunnel runs in
 * that stream's DATA. Each such stream is an upgrade as above, {@code 200} in place of {@code 101}; the
 * tunnel port's HTTP/2 connections serve nothing else ({@link PortConnection}).
 *
 * <p>Agents may also upgrade on the proxy's user listener ({@link RelayOptions#sameListener()}),
 * whose HTTP/1.1 parser reads the request and hands it here ({@link #acceptUpgraded}) to be
 * answered as on the tunnel port, with the same limits on attempts per address: the
 * listener's own TLS, and its request head timeout, came first. A client certificate the listener
 * took is a user's, never shown to the authenticator ({@link PeerlessSession}).
 *
 * <p>The server builds one for a relay with a tunnel port, agents on its user listener, or both
 * ({@code DefaultHttpProxyServer.tunnelService}); its user requests take the {@link #registry()}'s
 * streams.
 */
final class TunnelListener implements TunnelService {

    private static final System.Logger LOG = System.getLogger(TunnelListener.class.getName());

    /** How long the failed upgrades of an address are counted against its limit. */
    static final long ATTEMPT_WINDOW_NANOS = TimeUnit.MINUTES.toNanos(1);

    /**
     * The addresses whose attempts are tracked at most: one more forgets the one tracked longest.
     * At about 100 bytes each, a few MB.
     */
    static final int MAX_TRACKED_ADDRESSES = 16_384;

    private static final AtomicLong IDS = new AtomicLong();

    private final DefaultHttpProxyServer server;
    private final RelayOptions options;
    private final TunnelRegistry registry;
    /** The port of inverting-proxy agents ({@link RelayOptions#invertingProxy()}), or null. */
    private final InvertingProxyListener invertingProxy;
    /** The TLS agents connect with; null for plaintext, which only a test allows. */
    private final SslContextSource tls;
    /**
     * The context of the TLS handshakes when agents are asked for client certificates ({@link
     * RelayOptions#agentTrust()}): {@link #tls}'s certificate, the agents' CAs; null otherwise,
     * when {@link #tls}'s own context is used.
     */
    private final SSLContext agentContext;
    private final Attempts attempts = new Attempts(System::nanoTime);
    /** Upgrades whose tunnel is not listed yet, closed when the relay stops. */
    private final Set<Door> handshaking = ConcurrentHashMap.newKeySet();
    /** The tunnel port's HTTP/2 connections, which close once the relay has stopped its tunnels. */
    private final Set<PortConnection> http2Connections = ConcurrentHashMap.newKeySet();
    private final AtomicBoolean accepting = new AtomicBoolean();
    private final AcceptLoop<Socket> accepts;
    private volatile ServerSocket serverSocket;
    private volatile InetSocketAddress address;
    /** Whether {@link #start} succeeded: the calls that stop do nothing otherwise. */
    private volatile boolean started;
    /** Guards the fields below. */
    private final ReentrantLock closeLock = new ReentrantLock();
    /** When the tunnels close ({@link System#nanoTime}), once a stop set it. */
    private long closeDeadline;
    private ScheduledFuture<?> closeTimer;
    private boolean tunnelsClosed;
    /** The thread in {@link #closeTunnels}, until it is through. */
    private Thread closer;
    /** Signalled once it is. */
    private final Condition tunnelsGone = closeLock.newCondition();

    /**
     * @throws IllegalStateException if neither the options nor the proxy's listener have TLS and
     *     plaintext is not allowed for tests, or the options have {@link RelayOptions#agentTrust()}
     *     and the TLS has no key material or there is none
     */
    TunnelListener(DefaultHttpProxyServer server, RelayOptions options) {
        this.server = server;
        this.accepts = new AcceptLoop<>(server.name + " tunnel port", accepting::get, server::acceptFailed);
        this.options = options;
        this.tls = options.tls() != null ? options.tls() : server.sslContextSource;
        if (tls == null && !options.allowPlaintextForTests()) {
            throw new IllegalStateException("a relay takes agents' credentials only inside TLS: give the listener TLS"
                    + " (withSslContextSource) or the tunnel port its own (RelayOptions.Builder.tls)");
        }
        if (options.agentTrust().isEmpty()) {
            this.agentContext = null;
        } else if (tls == null) {
            throw new IllegalStateException("agents' client certificates (RelayOptions.Builder.agentTrust) need TLS on"
                    + " the tunnel port (RelayOptions.Builder.tls, or the listener's withSslContextSource)");
        } else {
            this.agentContext = TunnelTls.relayContext(tls, options.agentTrust());
        }
        this.registry = new TunnelRegistry(server, options);
        this.invertingProxy = options.invertingProxy() == null ? null
                : new InvertingProxyListener(server, options, attempts, this::secured);
        if (invertingProxy != null) registry.invertingProxy = invertingProxy.exchanges();
    }

    /** {@return the port of inverting-proxy agents, or null for a relay without one} */
    InvertingProxyListener invertingProxy() {
        return invertingProxy;
    }

    /** {@return {@code plain}, inside the TLS agents connect with (itself without)} */
    private Socket secured(Socket plain, String logPrefix) throws IOException {
        if (tls == null) return plain;
        SSLContext context = agentContext != null ? agentContext : tls.getSslContext();
        return Tls.serverHandshake(context, plain, new byte[0], false, server.tlsProtocols, this::configure,
                server.tlsHandshakeTimeout, new TlsLog.Peer(logPrefix, "agent", null));
    }

    /** {@return the tunnels, for the relay's user requests} */
    TunnelRegistry registry() {
        return registry;
    }

    /** {@return whether new agents are taken: from {@link #start} until {@link #stopAccepting} or {@link #stop}} */
    boolean accepting() {
        return accepting.get();
    }

    /** {@return the thread that accepts on the tunnel port (for tests); null before it does} */
    Thread acceptThread() {
        return accepts.thread();
    }

    /** Whether the tunnel port, if there is one, accepts, and its last accept worked. */
    boolean portAccepts() {
        return accepting.get() && !accepts.failing();
    }

    /** {@link #portAccepts}, and the same of the port for agents of google/inverting-proxy. */
    boolean portsAccept() {
        return portAccepts() && (invertingProxy == null || invertingProxy.portAccepts());
    }

    /** {@return the failed upgrades counted against {@code address} in its current window (for tests)} */
    int failedUpgrades(InetAddress address) {
        return attempts.failures(address);
    }

    /** The upgrades in progress counted against {@code address} (for tests). */
    int upgradesInProgress(InetAddress address) {
        return attempts.inProgress(address);
    }

    /** Whether an upgrade is under way whose tunnel is not listed yet (for tests). */
    boolean handshaking() {
        return !handshaking.isEmpty();
    }

    /**
     * The address that upgrade attempts from {@code address} count against: an IPv4 address
     * itself, an IPv6 address's {@code /64}, which one host or site usually has to itself, so
     * that it cannot take a fresh limit with each address of its own.
     */
    static InetAddress key(InetAddress address) {
        if (!(address instanceof Inet6Address)) return address;
        byte[] bytes = address.getAddress();
        Arrays.fill(bytes, 8, 16, (byte) 0);
        try {
            return InetAddress.getByAddress(bytes);
        } catch (UnknownHostException e) {
            throw new AssertionError(e); // 16 bytes are an address
        }
    }

    /** {@return the address of the tunnel port, once started; null before} */
    InetSocketAddress address() {
        return address;
    }

    /** {@return whether agents connect with TLS: false only for {@link RelayOptions#allowPlaintextForTests()}} */
    boolean tls() {
        return tls != null;
    }

    // ---------------------------------------------------------------------------------------
    // TunnelService
    // ---------------------------------------------------------------------------------------

    /**
     * Starts accepting: binds the tunnel port, if the relay has one, on the address the proxy's
     * listener has; the user listener's upgrades are taken from now on too.
     */
    @Override
    public void start() {
        if (invertingProxy != null) invertingProxy.start();
        if (options.tunnelPort() < 0) {
            // Agents on the user listener only (acceptUpgraded): nothing to bind.
            accepting.set(true);
            started = true;
            if (options.sameListener()) {
                LOG.log(Level.INFO, "{0} accepting reverse-tunnel agents on its listener at {1}{2}", server.name,
                        options.tunnelPath(), tls == null ? " without TLS (allowPlaintextForTests)" : "");
            }
            return;
        }
        InetSocketAddress listener = server.getListenAddress();
        InetAddress host = listener != null ? listener.getAddress() : null;
        ServerSocket socket = null;
        try {
            socket = server.newServerSocket("tunnel");
            socket.setReuseAddress(true);
            server.socketBuffers.listener(socket);
            socket.bind(new InetSocketAddress(host, options.tunnelPort()), 1024);
        } catch (IOException e) {
            Tls.closeQuietly(socket);
            if (invertingProxy != null) invertingProxy.close();
            throw new UncheckedIOException("unable to bind the relay's tunnel port " + options.tunnelPort(), e);
        }
        serverSocket = socket;
        address = new InetSocketAddress(socket.getInetAddress(), socket.getLocalPort());
        accepting.set(true);
        started = true;
        ServerSocket accepted = socket;
        // (No virtual one: its interrupt would close the port, and closing the port could leave it open. See AcceptLoop.)
        Thread.ofPlatform().daemon().name(server.name + "-tunnel-acceptor").start(() -> acceptLoop(accepted));
        LOG.log(Level.INFO, "{0} accepting reverse-tunnel agents on {1}{2}", server.name, address,
                tls == null ? " without TLS (allowPlaintextForTests)" : "");
    }

    @Override
    public void stopAccepting() {
        if (!started || !accepting.compareAndSet(true, false)) return;
        if (serverSocket != null) Tls.closeQuietly(serverSocket);
        accepts.awaitEnd();
        // (Not the inverting-proxy agents' port: each request in progress takes them new calls.)
    }

    @Override
    public void stop(Duration drain) {
        if (!started) return;
        stopAccepting();
        // Upgrades not answered, or whose agent has not sent its SETTINGS, are not waited for.
        handshaking.forEach(Door::stop);
        http2Connections.forEach(PortConnection::closeUnlessTunnels);
        long nanos = Math.max(0, drain.toNanos());
        closeLock.lock();
        try {
            if (tunnelsClosed) {
                awaitClosed();
                return;
            }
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
        } finally {
            closeLock.unlock();
        }
        closeTunnels();
    }

    /** Whether a call waits for another's {@link #closeTunnels} (for tests). */
    boolean awaitsClose() {
        closeLock.lock();
        try {
            return closeLock.hasWaiters(tunnelsGone);
        } finally {
            closeLock.unlock();
        }
    }

    /** Closes every tunnel, once. A call that finds another's under way returns when that is through. */
    private void closeTunnels() {
        closeLock.lock();
        try {
            if (tunnelsClosed) {
                awaitClosed();
                return;
            }
            tunnelsClosed = true;
            closer = Thread.currentThread();
            if (closeTimer != null) closeTimer.cancel(false);
        } finally {
            closeLock.unlock();
        }
        try {
            closeCarried();
            ClientConnection.closeAll(http2Clients());
            if (invertingProxy != null) invertingProxy.close();
            registry.close();
        } finally {
            closeLock.lock();
            try {
                closer = null;
                tunnelsGone.signalAll();
            } finally {
                closeLock.unlock();
            }
        }
    }

    /**
     * Waits for the {@link #closeTunnels} under way, if any: each of its steps has a bound of its own,
     * and it runs trackers, one of which may be what calls this. Holds closeLock.
     */
    private void awaitClosed() {
        boolean interrupted = false;
        long left = CLOSE_WAIT_NANOS;
        while (closer != null && closer != Thread.currentThread() && left > 0) {
            try {
                left = tunnelsGone.awaitNanos(left);
            } catch (InterruptedException e) {
                interrupted = true;
            }
        }
        if (interrupted) Thread.currentThread().interrupt();
    }

    /** How long a stop waits for the close another call began, for trackers that never return. */
    private static final long CLOSE_WAIT_NANOS = TimeUnit.SECONDS.toNanos(5);

    /** Guards the fields below; taken before the registry's lock, never after it. */
    private final ReentrantLock carriedLock = new ReentrantLock();
    /** Signalled when one of {@link #closingCarried} is done. */
    private final Condition carriedClosed = carriedLock.newCondition();
    /** The tunnels {@link #closeCarried} has closed, or tried to. */
    private final Set<Http2UpstreamConnection> closedCarried = new HashSet<>();
    /** How many of them are being closed still. */
    private int closingCarried;
    /** When {@link #closeCarried} waits no longer ({@link Http2Endpoint#nanoTime()}); 0 before its first tunnel. */
    private long carriedDeadline;

    /** How long closing the tunnels on HTTP/2 streams may take, their GOAWAYs included, at most. */
    static final long CLOSE_CARRIED_MILLIS = 500;

    /** {@link #CLOSE_CARRIED_MILLIS}, for tests to change. */
    volatile long closeCarriedMillis = CLOSE_CARRIED_MILLIS;

    /**
     * Closes the tunnels that run on streams of HTTP/2 connections, each with its GOAWAY, before
     * those connections close under them. Each has a thread of its own, since its GOAWAY waits for
     * window its agent may never give, and all together have {@link #CLOSE_CARRIED_MILLIS} from when
     * the first was closed. A stop comes here more than once, on several threads at times: each call
     * waits until all are closed, or for that same deadline, so none closes the connections under
     * GOAWAYs another's still writes; an interrupted one too, whose thread is interrupted again as
     * this returns. Does nothing without such tunnels.
     */
    void closeCarried() {
        boolean interrupted = false;
        carriedLock.lock();
        try {
            for (Http2UpstreamConnection c : registry.carried()) {
                if (!closedCarried.add(c)) continue;
                if (carriedDeadline == 0) {
                    long end = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(closeCarriedMillis);
                    carriedDeadline = end == 0 ? 1 : end;
                }
                Thread.ofVirtual().name(server.name + "-tunnel-close").start(() -> {
                    try {
                        c.shutdown("the proxy is stopping");
                    } finally {
                        carriedDone();
                    }
                });
                closingCarried++;
            }
            while (closingCarried > 0) {
                long left = carriedDeadline - System.nanoTime();
                if (left <= 0) return;
                try {
                    carriedClosed.awaitNanos(left);
                } catch (InterruptedException e) {
                    interrupted = true;
                }
            }
        } finally {
            carriedLock.unlock();
            if (interrupted) Thread.currentThread().interrupt();
        }
    }

    private void carriedDone() {
        carriedLock.lock();
        try {
            closingCarried--;
            carriedClosed.signalAll();
        } finally {
            carriedLock.unlock();
        }
    }

    // ---------------------------------------------------------------------------------------
    // Accepting
    // ---------------------------------------------------------------------------------------

    private void acceptLoop(ServerSocket socket) {
        AcceptLoop.run(accepts, socket, this::accepted);
    }

    private void accepted(Socket s) {
        if (!server.admitAgent(s)) return;
        InetSocketAddress remote = s.getRemoteSocketAddress() instanceof InetSocketAddress a ? a : null;
        Attempts.Attempt attempt = attempts.admit(remote);
        if (attempt == null) {
            // As many of its address's upgrades in progress as it may fail: not even a handshake.
            LOG.log(Level.DEBUG, "[tunnel {0}] closed: {1} upgrades of its address in progress already", remote,
                    options.maxUpgradeAttemptsPerAddress());
            Tls.closeQuietly(s);
            return;
        }
        long id = IDS.incrementAndGet();
        try {
            Thread.ofVirtual().name(server.name + "-tunnel-" + id)
                    .start(() -> upgrade(new PortDoor(s), id, remote, attempt));
        } catch (RuntimeException | Error e) {
            attempt.done();
            throw e;
        }
    }

    /**
     * Takes an agent's upgrade that the proxy's user listener read ({@link
     * RelayOptions#sameListener()}): a request that upgrades to {@code microproxy-tunnel/1} ({@link
     * TunnelHandshake#isUpgrade}), at any path, before anything else saw the request. It is
     * answered as on the tunnel port: validated ({@code 404} at another path than the tunnel
     * path, {@code 405} for another method than {@code GET}), refused ({@code 429}) when its
     * address used up its attempts, authenticated, then {@code 101} and the connection goes to the
     * registry; and counted as a failed attempt as there. It is refused with {@code 400} when bytes
     * followed its head ({@code pipelined}), which the listener's parser has read already; with
     * {@code 429}, not counted, when its address has {@link
     * RelayOptions#maxUpgradeAttemptsPerAddress()} upgrades in progress; with {@code 403}, not
     * counted, without TLS unless {@link RelayOptions#allowPlaintextForTests()}; and with {@code
     * 503} when the relay is stopping. Authentication must be done within the request head
     * timeout from now, or the connection is closed. The authenticator gets the listener's TLS
     * session without its peer ({@link PeerlessSession}): a client certificate the listener asked
     * for was verified against the users' trust, not {@link RelayOptions#agentTrust()}, so it
     * authenticates no agent here.
     *
     * @param socket the client's connection, as the listener reads it: TLS, or the accepted socket
     * @param request the request the listener's parser read
     * @param pipelined whether bytes followed the request head
     * @param remote the client's address (a PROXY header's source when it had one), whose
     *     attempts the upgrade counts against
     * @param session the listener's TLS session with the client, or null without TLS
     * @param claim whether the connection is still to be a tunnel, asked right before the {@code
     *     101}, as {@link Door#claim}: -1 once the proxy closed it (its lifetime ended while the agent was
     *     authenticated, say), 503 without a place for it
     * @return whether the registry took the connection, which the caller then must neither read,
     *     write nor close; when false, the upgrade was refused (or failed) and the connection is
     *     closed
     */
    boolean acceptUpgraded(Socket socket, HttpRequest request, boolean pipelined, InetSocketAddress remote,
            SSLSession session, IntSupplier claim) {
        long id = IDS.incrementAndGet();
        Attempts.Attempt attempt = attempts.admit(remote);
        if (attempt == null) {
            LOG.log(Level.DEBUG, "[tunnel {0} {1}] refused (429): {2} upgrades of its address in progress already", id,
                    remote, options.maxUpgradeAttemptsPerAddress());
            try {
                TunnelHandshake.writeRefusal(socket.getOutputStream(), 429);
            } catch (IOException e) {
                // closed below
            }
            Tls.closeQuietly(socket);
            return false;
        }
        return upgrade(new ListenerDoor(socket, request, pipelined, session, claim), id, remote, attempt);
    }

    /**
     * Takes an agent's request for a tunnel on a stream of an HTTP/2 connection (an extended {@code
     * CONNECT}, RFC 8441), on the stream's thread, which it keeps until the tunnel ends: answered as
     * {@link #acceptUpgraded} answers an upgrade ({@code 200} for its {@code 101}), with the same
     * limits on its address's attempts, each stream being one (the first on a connection to the
     * tunnel port is the connection's own: {@link PortConnection}).
     *
     * @param stream the stream
     * @param path the request's {@code :path}, or null without one
     * @param headers the request's fields, its {@code :authority} as {@code Host}
     * @param client the connection the stream is on: the proxy's user listener's, or the tunnel port's
     * @param tooLarge whether the request was over the limits on headers, and is refused with {@code
     *     431} (its path and fields are not known then)
     * @return whether it was refused for a failing of its own, or as its address has too many
     */
    boolean acceptStream(Http2StreamChannel stream, String path, HttpHeaders headers, ClientConnection client,
            boolean tooLarge) {
        long id = IDS.incrementAndGet();
        InetSocketAddress remote = client.clientAddress();
        PortConnection port = client.onTunnelPort() ? portConnection(client) : null;
        StreamDoor door = new StreamDoor(stream, path, headers, client, port, tooLarge);
        Attempts.Attempt attempt = port != null ? port.ask() : attempts.admit(remote);
        if (attempt == null) {
            LOG.log(Level.DEBUG, "[tunnel {0} {1}] refused (429): {2} upgrades of its address in progress already", id,
                    remote, options.maxUpgradeAttemptsPerAddress());
            try {
                door.refuse(429);
            } catch (IOException e) {
                // closed below
            }
            door.close();
            return true;
        }
        if (!upgrade(door, id, remote, attempt)) return door.refused >= 400 && door.refused < 500;
        try {
            door.awaitEnd();
        } finally {
            if (port != null) port.ended();
        }
        return false;
    }

    private PortConnection portConnection(ClientConnection client) {
        for (PortConnection c : http2Connections) {
            if (c.client == client) return c;
        }
        return null;
    }

    /** How an agent's request for a tunnel arrives and is answered. */
    private abstract static class Door implements Closeable {
        /** The agent's TLS session, as its authenticator may see it; null without TLS. */
        SSLSession session;

        /** Whether the agent has asked already as the upgrade starts: a relay that stops then answers it. */
        abstract boolean asked();

        /** Takes the connection to where its request can be read: its TLS handshake, on the tunnel port. */
        void open(long headMillis, String logPrefix) throws IOException {}

        /** Whether agents may ask here without TLS: only where a test allows it. */
        boolean needsTls() {
            return true;
        }

        abstract TunnelHandshake.Head head() throws IOException;

        /** The agent has its tunnel ({@link PlaceSocket#agent}). */
        void agent() {}

        /** Answers with a refusal. */
        abstract void refuse(int status) throws IOException;

        /**
         * Takes the connection for the tunnel, right before the attempt is given back and the tunnel
         * accepted.
         *
         * @return 0 when it may be accepted; the status to refuse it with, a failure of its agent's, or 503 if there
         *     is no place for it;
         *     or -1 when the proxy or the agent ended it meanwhile
         */
        int claim() {
            return 0;
        }

        /** Accepts the tunnel; returns the connection it runs on. */
        abstract Socket accept() throws IOException;

        /** Ends the upgrade for its deadline's timer, which this never holds up. */
        abstract void cut();

        /** Ends the upgrade as the relay stops. */
        void stop() {
            close();
        }

        /** The upgrade is over, its tunnel {@code adopted} by the registry or not: ends its attempt. */
        void done(Attempts.Attempt attempt, boolean adopted) {
            attempt.done();
        }

        @Override
        public abstract void close();
    }

    /** An agent's connection, HTTP/1.1 on it. */
    private abstract class SocketDoor extends Door {
        /** The accepted socket. */
        final Socket plain;
        /** What the request is read from: {@link #plain}, or TLS over it. */
        Socket socket;

        SocketDoor(Socket plain) {
            this.plain = plain;
            this.socket = plain;
        }

        @Override
        void refuse(int status) throws IOException {
            TunnelHandshake.writeRefusal(socket.getOutputStream(), status);
        }

        @Override
        Socket accept() throws IOException {
            TunnelHandshake.writeAccept(socket.getOutputStream());
            return socket;
        }

        @Override
        void cut() {
            Tls.cut(plain);
        }

        @Override
        void agent() {
            PlaceSocket.agent(plain);
        }

        @Override
        public void close() {
            Tls.closeQuietly(socket);
            Tls.closeQuietly(plain);
        }
    }

    /** A connection to the tunnel port, from its TLS handshake on. */
    private final class PortDoor extends SocketDoor {
        /** The connection is HTTP/2, and its attempt its {@link PortConnection}'s alone. */
        private boolean attemptTaken;

        PortDoor(Socket plain) {
            super(plain);
        }

        @Override
        boolean asked() {
            return false;
        }

        @Override
        void open(long headMillis, String logPrefix) throws IOException {
            server.socketBuffers.client(plain);
            plain.setTcpNoDelay(true);
            if (headMillis > 0) plain.setSoTimeout((int) Math.min(Integer.MAX_VALUE, headMillis));
            if (!(secured(plain, logPrefix) instanceof SSLSocket secure)) return;
            socket = secure;
            session = secure.getSession();
        }

        /** Whether the agent chose HTTP/2 in the handshake. */
        boolean http2() {
            return socket instanceof SSLSocket s && "h2".equals(s.getApplicationProtocol());
        }

        @Override
        void done(Attempts.Attempt attempt, boolean adopted) {
            if (!attemptTaken) attempt.done();
        }

        @Override
        boolean needsTls() {
            return false; // (without TLS there is none only where the relay allows it)
        }

        @Override
        TunnelHandshake.Head head() throws IOException {
            return TunnelHandshake.readRequest(socket.getInputStream(), options.tunnelPath(), TunnelHandshake.MAX_HEAD_BYTES);
        }
    }

    /**
     * An upgrade the user listener read ({@link #acceptUpgraded}): its request, whether bytes
     * followed it, and the listener's TLS session (null without TLS).
     */
    private final class ListenerDoor extends SocketDoor {
        private final HttpRequest request;
        private final boolean pipelined;
        private final IntSupplier claim;

        ListenerDoor(Socket socket, HttpRequest request, boolean pipelined, SSLSession session, IntSupplier claim) {
            super(socket);
            this.request = request;
            this.pipelined = pipelined;
            this.claim = claim;
            // The listener's client certificate, if it asked for one, is a user's (withAuthenticateSslClients),
            // verified against its own trust, never agentTrust: no credential of an agent's (PeerlessSession).
            this.session = PeerlessSession.of(session);
        }

        @Override
        boolean asked() {
            return true;
        }

        @Override
        void open(long headMillis, String logPrefix) throws IOException {
            if (headMillis > 0) plain.setSoTimeout((int) Math.min(Integer.MAX_VALUE, headMillis));
        }

        @Override
        TunnelHandshake.Head head() throws IOException {
            if (pipelined) throw new HttpParseException(HttpResponseStatus.BAD_REQUEST, "bytes after the upgrade's head");
            return TunnelHandshake.check(request.method().name(), request.uri(), request.protocolVersion().text(),
                    request.headers(), options.tunnelPath());
        }

        @Override
        int claim() {
            return claim.getAsInt();
        }
    }

    /** A stream of an HTTP/2 connection ({@link #acceptStream}). */
    private final class StreamDoor extends Door {
        private final Http2StreamChannel stream;
        private final ClientConnection client;
        private final String path;
        private final HttpHeaders headers;
        /** The connection to the tunnel port the stream is on; null on the user listener's. */
        private final PortConnection port;
        private final boolean tooLarge;
        /** Accepted, as far as {@link #port} goes. */
        private boolean accepted;
        private final java.util.concurrent.CountDownLatch over = new java.util.concurrent.CountDownLatch(1);
        /** The status it was refused with; 0 for none. */
        private int refused;

        StreamDoor(Http2StreamChannel stream, String path, HttpHeaders headers, ClientConnection client,
                PortConnection port, boolean tooLarge) {
            this.port = port;
            this.tooLarge = tooLarge;
            this.stream = stream;
            this.client = client;
            this.path = path;
            this.headers = headers;
            SSLSession s = client.clientSession();
            // (As ListenerDoor's: on the tunnel port the certificate is the agent's.)
            this.session = client.onTunnelPort() ? s : PeerlessSession.of(s);
        }

        @Override
        boolean asked() {
            return true;
        }

        @Override
        TunnelHandshake.Head head() throws IOException {
            if (tooLarge) {
                throw new HttpParseException(HttpResponseStatus.REQUEST_HEADER_FIELDS_TOO_LARGE, "over the limits on headers");
            }
            TunnelHandshake.Head head = TunnelHandshake.checkStream(stream.tunnelProtocol(), path, headers,
                    options.tunnelPath());
            // The agent sends nothing before the 200, as nothing before a 101 (see claim, too).
            if (stream.inputStarted()) {
                throw new HttpParseException(HttpResponseStatus.BAD_REQUEST, "bytes after the request's head");
            }
            return head;
        }

        @Override
        void refuse(int status) throws IOException {
            refused = status;
            stream.refuseAgent(status);
        }

        @Override
        int claim() {
            // (On the users' listener the connection has a client's place, which it keeps for its tunnels.)
            DownstreamConnectionLimits.Permit place = port == null ? client.permit() : null;
            if (place != null && !place.keep()) return -1;
            return stream.claimAgent();
        }

        @Override
        Socket accept() throws IOException {
            if (port != null) {
                if (!port.accepting()) throw new IOException("the connection went without a tunnel for too long");
                accepted = true;
            }
            return stream.acceptAgent(over::countDown);
        }

        @Override
        void cut() {
            stream.cutTunnel();
        }

        /** As {@link #cut}: what {@link #close} writes would wait for a client that stopped reading. */
        @Override
        void stop() {
            cut();
        }

        @Override
        void done(Attempts.Attempt attempt, boolean adopted) {
            if (port != null) port.done(attempt, accepted, adopted);
            else attempt.done();
        }

        @Override
        void agent() {
            if (port != null) PlaceSocket.agent(port.plain);
        }

        @Override
        public void close() {
            stream.close();
        }

        /** Waits until the tunnel's socket has closed: the stream's thread ends the stream only then. */
        void awaitEnd() {
            boolean interrupted = false;
            while (true) {
                try {
                    over.await();
                    break;
                } catch (InterruptedException e) {
                    interrupted = true;
                }
            }
            if (interrupted) Thread.currentThread().interrupt();
        }
    }

    /**
     * An HTTP/2 connection to the tunnel port. It must have a tunnel within the request head timeout
     * of its handshake, and again within that of its last tunnel's end, or it is closed. While it has
     * none, it is an upgrade in progress of its address, whatever its streams ask: the first stream
     * that asks uses the connection's own attempt, those that ask meanwhile each take another, and
     * the last to be refused leaves its attempt to the connection. The attempt ends with a tunnel; the
     * connection takes a new one once its last tunnel has ended, or closes when its address has none
     * left. One on which no agent ever asked counts as a failed upgrade when its time is up.
     */
    private final class PortConnection {
        final ClientConnection client;
        private final Socket plain;
        private final InetSocketAddress remote;
        private final long headMillis;
        /** Guards the fields below. (The attempts' lock is taken under it.) */
        private final ReentrantLock lock = new ReentrantLock();
        /** The connection's own attempt; null while a stream uses it, or the connection has a tunnel. */
        private Attempts.Attempt own;
        /** A stream has asked. */
        private boolean asked;
        /** The streams that ask now. */
        private int asking;
        /** Those of them that were accepted, their tunnel not listed yet. */
        private int accepted;
        /** The tunnels listed. */
        private int tunnels;
        private boolean over;
        /** The relay stops: the connection closes once it has no tunnel, nor one accepted. */
        private boolean stopping;
        private ScheduledFuture<?> deadline;
        /**
         * Which {@link #deadline} counts: one that ran as it was cancelled may be waiting for this
         * connection's lock, and must not end what a later one times.
         */
        private int armed;

        PortConnection(ClientConnection client, Socket plain, InetSocketAddress remote, Attempts.Attempt attempt,
                long headMillis) {
            this.client = client;
            this.plain = plain;
            this.remote = remote;
            this.own = attempt;
            this.headMillis = headMillis;
        }

        /** Starts the time the connection may go without a tunnel. */
        void arm() {
            lock.lock();
            try {
                if (over || headMillis == 0 || accepted + tunnels > 0) return;
                disarm();
                int current = armed;
                deadline = Http2Endpoint.TIMERS.schedule(() -> late(current), headMillis, TimeUnit.MILLISECONDS);
            } finally {
                lock.unlock();
            }
        }

        private void disarm() {
            armed++;
            if (deadline != null) deadline.cancel(false);
        }

        boolean armed() {
            lock.lock();
            try {
                return deadline != null && !deadline.isDone();
            } finally {
                lock.unlock();
            }
        }

        /** The {@code timer}-th deadline is up. */
        void late(int timer) {
            lock.lock();
            try {
                if (timer != armed || over || accepted + tunnels > 0) return;
                if (!asked && own != null) own.failed();
                end();
            } finally {
                lock.unlock();
            }
        }

        /** Closes the connection without waiting for its agent; it accepts no more. */
        private void end() {
            over();
            Tls.cut(plain);
        }

        /** A stream asks: {@return its attempt, or null when its address has too many in progress} */
        Attempts.Attempt ask() {
            lock.lock();
            try {
                asked = true;
                Attempts.Attempt attempt = own != null ? own : attempts.admit(remote);
                own = null;
                if (attempt != null) asking++;
                return attempt;
            } finally {
                lock.unlock();
            }
        }

        /** A stream that asked is to be accepted: false if the connection's time was up before. */
        boolean accepting() {
            lock.lock();
            try {
                if (over) return false;
                accepted++;
                disarm();
                return true;
            } finally {
                lock.unlock();
            }
        }

        /** The upgrade of a stream that asked is over: its tunnel is {@code listed}, or it has none. */
        void done(Attempts.Attempt attempt, boolean accepted, boolean listed) {
            lock.lock();
            try {
                asking--;
                if (accepted) this.accepted--;
                if (listed) tunnels++;
                if (over || tunnels > 0 || asking > 0) attempt.done();
                else own = attempt;
                if (closesAsStopping()) return;
                if (accepted) arm();
            } finally {
                lock.unlock();
            }
        }

        /** A tunnel that was listed has ended. */
        void ended() {
            lock.lock();
            try {
                tunnels--;
                if (over || tunnels > 0 || closesAsStopping()) return;
                if (asking == 0) {
                    own = attempts.admit(remote);
                    if (own == null) {
                        LOG.log(Level.DEBUG,
                                "[tunnel {0}] closed after its last tunnel: {1} upgrades of its address in progress", remote,
                                options.maxUpgradeAttemptsPerAddress());
                        end();
                        return;
                    }
                }
                arm();
            } finally {
                lock.unlock();
            }
        }

        /**
         * The relay stops: closes the connection now, or once it has no tunnel left. One accepted
         * but not listed yet is stopped as an upgrade in progress is, unless it is listed first.
         */
        void closeUnlessTunnels() {
            lock.lock();
            try {
                stopping = true;
                if (accepted + tunnels == 0) end();
            } finally {
                lock.unlock();
            }
        }

        /** Closes the connection if the relay stops and it has neither a tunnel nor one accepted. */
        private boolean closesAsStopping() {
            if (!stopping || over || accepted + tunnels > 0) return false;
            over();
            // (Not here: a close waits for the write under way, and its last tunnel's end may be one.)
            Thread.ofVirtual().name(server.name + "-tunnel-close").start(client::close);
            return true;
        }

        /** The connection has ended. */
        void over() {
            lock.lock();
            try {
                over = true;
                disarm();
                if (own != null) own.done();
                own = null;
            } finally {
                lock.unlock();
            }
        }
    }

    /** {@return the HTTP/2 connections to the tunnel port} */
    List<ClientConnection> http2Clients() {
        return http2Connections.stream().map(c -> c.client).toList();
    }

    /** {@return for each HTTP/2 connection to the tunnel port, whether its {@link PortConnection#arm} runs (for tests)} */
    List<Boolean> headDeadlines() {
        return http2Connections.stream().map(PortConnection::armed).toList();
    }

    /** Runs what that timer runs, for each (for tests). */
    void headTimeout() {
        http2Connections.forEach(c -> c.late(c.armed));
    }

    /** Runs what the timer before that one runs, for each: one that was cancelled too late (for tests). */
    void cancelledHeadTimeout() {
        http2Connections.forEach(c -> c.late(c.armed - 1));
    }

    /** Serves an HTTP/2 connection to the tunnel port, on this thread, until it ends. */
    private void serveHttp2(PortDoor door, InetSocketAddress remote, Attempts.Attempt attempt, long headMillis)
            throws IOException {
        door.plain.setSoTimeout(0);
        ClientConnection client = new ClientConnection(server, door.socket);
        PortConnection connection = new PortConnection(client, door.plain, remote, attempt, headMillis);
        door.attemptTaken = true;
        http2Connections.add(connection);
        try {
            if (!accepting.get()) return;
            connection.arm();
            client.serveTunnelPort(this, (SSLSocket) door.socket, remote);
        } finally {
            connection.over();
            http2Connections.remove(connection);
        }
    }

    /** Told of each agent's socket whose head deadline was armed, with {@link Tls#TEST_HOOKS}. */
    volatile java.util.function.Consumer<Socket> headDeadlineArmed = socket -> {};

    /**
     * Takes one agent through the upgrade, from its TLS handshake on the tunnel port, or from the
     * request the user listener or an HTTP/2 connection read; closes it unless the registry took it.
     *
     * @return whether the registry took it
     */
    private boolean upgrade(Door door, long id, InetSocketAddress remote, Attempts.Attempt attempt) {
        String logPrefix = "[tunnel " + id + " " + remote + (door instanceof ListenerDoor ? " listener"
                : door instanceof StreamDoor ? " stream" : "") + "] ";
        AtomicBoolean timedOut = new AtomicBoolean();
        ScheduledFuture<?> deadline = null;
        boolean adopted = false;
        // Whether the upgrade was answered: a refusal is counted (or not) as it is sent, and a 101
        // is an upgrade that succeeded, which never counts.
        boolean answered = false;
        // Whether the upgrade holds one of its address's attempts (from before the authenticator
        // is asked): counted already, unless given back.
        boolean charged = false;
        // The place the relay's limits on tunnels gave the upgrade, until its tunnel takes it.
        TunnelRegistry.Admission admission = null;
        try {
            handshaking.add(door);
            if (!accepting.get()) handshaking.remove(door); // stopping already: not tracked, closed below
            Duration headTimeout = server.policy(1).requestHeadTimeout();
            long headMillis = headTimeout.isPositive() ? Math.max(1, headTimeout.toMillis()) : 0;
            // The read timeout alone does not bound the head: a byte now and then would keep it going.
            if (headMillis > 0) {
                deadline = Http2Endpoint.TIMERS.schedule(() -> {
                    timedOut.set(true);
                    door.cut();
                }, headMillis, TimeUnit.MILLISECONDS);
                if (Tls.TEST_HOOKS && door instanceof SocketDoor s) headDeadlineArmed.accept(s.plain);
            }
            if (!accepting.get()) {
                // Only an agent that has asked is answered: the tunnel port's has said nothing yet.
                if (door.asked()) {
                    answered = true;
                    door.refuse(503);
                }
                return false;
            }
            door.open(headMillis, logPrefix);
            if (door instanceof PortDoor port && port.http2()) {
                if (deadline != null && !deadline.cancel(false)) return false;
                handshaking.remove(door);
                answered = true; // (each of its streams is an upgrade of its own)
                serveHttp2(port, remote, attempt, headMillis);
                return false;
            }
            if (door.needsTls() && door.session == null && !options.allowPlaintextForTests()) {
                // Credentials only inside TLS; the relay's configuration, not the agent's failure.
                LOG.log(Level.DEBUG, logPrefix + "upgrade refused (403): no TLS on the listener");
                answered = true;
                door.refuse(403);
                return false;
            }
            TunnelHandshake.Head head;
            try {
                head = door.head();
            } catch (HttpParseException e) {
                // A 429 is the relay's limit, not counted; any other refusal is a failed attempt.
                int status = attempt.blocked() ? 429 : e.status().code();
                LOG.log(Level.DEBUG, logPrefix + "upgrade refused (" + status + "): " + e.getMessage());
                if (status != 429) attempt.failed();
                answered = true;
                door.refuse(status);
                return false;
            }
            if (!accepting.get()) {
                // A relay that stops is no agent's failure.
                answered = true;
                door.refuse(503);
                return false;
            }
            if (!attempt.charge()) {
                answered = true;
                door.refuse(429);
                return false;
            }
            charged = true;
            TunnelPrincipal principal = authenticate(head, remote, door.session, logPrefix);
            // (Inverting-proxy agents' backends are theirs alone.)
            int refusal = principal == null ? 401 : principal.backend().equals(head.backend())
                    && !registry.invertingProxyServes(head.backend()) ? 0 : 403;
            if (refusal != 0) {
                LOG.log(Level.DEBUG, logPrefix + "upgrade for backend " + head.backend() + " refused (" + refusal + ")"
                        + (refusal == 403 ? ": the agent " + principal.agentId() + " serves " + principal.backend() : ""));
                answered = true;
                door.refuse(refusal); // counted: it keeps its attempt
                return false;
            }
            admission = registry.admit(principal);
            if (admission == null) {
                // The relay's limit, not the agent's failure: its attempt is given back.
                LOG.log(Level.DEBUG, logPrefix + "upgrade for backend " + head.backend() + " refused (503): the agent "
                        + principal.agentId() + " or its backend has as many tunnels as the relay takes");
                answered = true;
                attempt.refund();
                charged = false;
                door.refuse(503);
                return false;
            }
            int late = door.claim();
            answered = true;
            if (late == 503) {
                LOG.log(Level.DEBUG, logPrefix + "upgrade refused (503): no place left for the agent's connection");
                attempt.refund(); // the relay's limit, as above
                charged = false;
                door.refuse(503);
                return false;
            }
            if (late > 0) {
                LOG.log(Level.DEBUG, logPrefix + "upgrade refused (" + late + "): bytes, or the end, before the answer");
                door.refuse(late); // counted: it keeps its attempt
                return false;
            }
            attempt.refund(); // an upgrade that succeeds does not count
            charged = false;
            if (late < 0) return false; // closed by the proxy, or reset, meanwhile
            Socket socket = door.accept();
            if (deadline != null && !deadline.cancel(false)) return false; // closed by the deadline meanwhile
            socket.setSoTimeout(0);
            ServerConnection carrier = carrier(socket, remote, door.session, principal);
            if (!accepting.get()) {
                carrier.close();
                return false;
            }
            // A stop closes the socket while the relay waits for the agent's SETTINGS; from when
            // the tunnel is listed, the registry closes it, with a GOAWAY and after the drain.
            registry.adopt(carrier, principal, remote, head.instance(), admission, () -> handshaking.remove(door));
            adopted = true;
            door.agent();
            LOG.log(Level.INFO, "{0} tunnel for backend {1} from {2} (agent {3})", server.name, principal.backend(),
                    remote, principal.agentId());
        } catch (IOException | RuntimeException e) {
            boolean slow = timedOut.get() || e instanceof SocketTimeoutException;
            LOG.log(Level.DEBUG, logPrefix + "upgrade failed" + (slow ? " (request head timeout)" : "") + ": " + e);
            // A relay that stops is no agent's failure; anything else before an answer is.
            if (!accepting.get()) {
                if (charged && !answered) attempt.refund();
            } else if (!adopted && !answered && !charged) {
                attempt.failed();
            }
        } finally {
            door.done(attempt, adopted);
            handshaking.remove(door);
            if (deadline != null) deadline.cancel(false);
            if (admission != null) admission.release(); // (Nothing once its tunnel took it.)
            if (!adopted) door.close();
        }
        return adopted;
    }

    /**
     * Configures an agent's TLS socket as the TLS source says, then asks for a client certificate
     * when agents may present one: on this socket's own parameters, so the user listener, which
     * may share the source, is not changed.
     */
    private void configure(SSLSocket socket) {
        tls.configure(socket, false);
        ClientConnection.offerHttp2(socket); // (an agent that offers no ALPN speaks HTTP/1.1)
        if (agentContext == null) return;
        SSLParameters params = socket.getSSLParameters();
        if (options.agentCertificateRequired()) params.setNeedClientAuth(true);
        else params.setWantClientAuth(true);
        socket.setSSLParameters(params);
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
    // The limit on upgrade attempts per address
    // ---------------------------------------------------------------------------------------

    /**
     * Upgrade attempts per address ({@link #key}): those in progress, and the failed ones, counted
     * in windows of {@link #ATTEMPT_WINDOW_NANOS} from the first. An address may have at most
     * {@code maxUpgradeAttemptsPerAddress} of each. An attempt counts as failed from when it takes
     * one of its address's attempts ({@link Attempt#charge}, before the authenticator is asked)
     * unless it gives it back ({@link Attempt#refund}): concurrent upgrades see each other's.
     *
     * <p>Each call takes the lock, and costs time in proportion to the windows that ended since
     * the last (they are kept oldest first, and dropped from the front), so no call scans the
     * table. Past {@link #MAX_TRACKED_ADDRESSES} addresses the one tracked longest is forgotten:
     * an address that comes back then starts afresh. That takes that many addresses (IPv4
     * addresses, or IPv6 {@code /64}s) failing within a minute.
     */
    final class Attempts {
        private final LongSupplier clock;
        /** Oldest window first (a new window is moved to the end); guarded by this. */
        private final LinkedHashMap<InetAddress, Entry> entries = new LinkedHashMap<>();

        /** One address's attempts; guarded by the {@link Attempts}. */
        private static final class Entry {
            final InetAddress key;
            /** When the window started: at the first failure, or when tracking started. */
            long start;
            /** Failed or charged attempts in the window. */
            int failures;
            /** Upgrades in progress. */
            int inProgress;

            Entry(InetAddress key, long start) {
                this.key = key;
                this.start = start;
            }
        }

        /**
         * One upgrade's view of its address's attempts, from {@link #admit} to {@link #done}. Its
         * entry may be forgotten meanwhile, past {@link #MAX_TRACKED_ADDRESSES}: it then counts
         * for nobody else.
         */
        final class Attempt {
            private final Entry entry;
            /** The window {@link #charge} counted in, to give back to that one only. */
            private long chargedIn;
            private boolean charged;
            private boolean done;

            private Attempt(Entry entry) {
                this.entry = entry;
            }

            /** Whether its address has used up its attempts for the window. */
            boolean blocked() {
                if (entry == null) return false;
                synchronized (Attempts.this) {
                    prune(clock.getAsLong());
                    return entry.failures >= options.maxUpgradeAttemptsPerAddress();
                }
            }

            /**
             * Takes one of its address's attempts, which counts as failed unless {@link #refund
             * given back}.
             *
             * @return false, taking nothing, if the address has used them up for the window
             */
            boolean charge() {
                if (entry == null) return true;
                synchronized (Attempts.this) {
                    long now = clock.getAsLong();
                    prune(now);
                    if (entry.failures >= options.maxUpgradeAttemptsPerAddress()) return false;
                    count(entry, now);
                    chargedIn = entry.start;
                    charged = true;
                    return true;
                }
            }

            /** Gives back the attempt {@link #charge} took: the upgrade succeeded, or the relay stopped. */
            void refund() {
                if (entry == null) return;
                synchronized (Attempts.this) {
                    if (!charged) return;
                    charged = false;
                    if (entry.start == chargedIn && entry.failures > 0) entry.failures--;
                }
            }

            /** Counts a failure that took no attempt before: a malformed head, a timeout, a failed handshake. */
            void failed() {
                if (entry == null) return;
                synchronized (Attempts.this) {
                    long now = clock.getAsLong();
                    prune(now);
                    count(entry, now);
                }
            }

            /** Ends the upgrade's time in progress; once only. */
            void done() {
                if (entry == null) return;
                synchronized (Attempts.this) {
                    if (done) return;
                    done = true;
                    entry.inProgress--;
                    if (entry.inProgress == 0 && entry.failures == 0 && entries.get(entry.key) == entry) {
                        entries.remove(entry.key);
                    }
                }
            }
        }

        Attempts(LongSupplier clock) {
            this.clock = clock;
        }

        /**
         * Starts an upgrade of {@code remote}'s address.
         *
         * @return the upgrade's attempt, or null if its address has {@code
         *     maxUpgradeAttemptsPerAddress} upgrades in progress already
         */
        Attempt admit(InetSocketAddress remote) {
            if (remote == null) return new Attempt(null);
            synchronized (this) {
                long now = clock.getAsLong();
                prune(now);
                Entry e = entry(key(remote.getAddress()), now);
                if (e.inProgress >= options.maxUpgradeAttemptsPerAddress()) return null;
                // (Made before it is counted: were there no memory for it, nobody would give it back.)
                Attempt attempt = new Attempt(e);
                e.inProgress++;
                return attempt;
            }
        }

        /** Whether {@code remote}'s address has used up its attempts for the current window. */
        boolean blocked(InetSocketAddress remote) {
            if (remote == null) return false;
            synchronized (this) {
                prune(clock.getAsLong());
                Entry e = entries.get(key(remote.getAddress()));
                return e != null && e.failures >= options.maxUpgradeAttemptsPerAddress();
            }
        }

        /** {@return the upgrades of {@code address} in progress} */
        int inProgress(InetAddress address) {
            synchronized (this) {
                Entry e = entries.get(key(address));
                return e == null ? 0 : e.inProgress;
            }
        }

        /** {@return the failed upgrades of {@code address} in its current window} */
        int failures(InetAddress address) {
            synchronized (this) {
                prune(clock.getAsLong());
                Entry e = entries.get(key(address));
                return e == null ? 0 : e.failures;
            }
        }

        /** Counts a failed upgrade of {@code remote}'s address, not in progress (for tests). */
        void failed(InetSocketAddress remote) {
            if (remote == null) return;
            synchronized (this) {
                long now = clock.getAsLong();
                prune(now);
                count(entry(key(remote.getAddress()), now), now);
            }
        }

        /** {@return how many addresses are tracked (for tests)} */
        synchronized int tracked() {
            return entries.size();
        }

        /** The entry of {@code key}, tracked from {@code now} if it was not; may forget the oldest. */
        private Entry entry(InetAddress key, long now) {
            Entry e = entries.get(key);
            if (e != null) return e;
            if (entries.size() >= MAX_TRACKED_ADDRESSES) {
                Iterator<Entry> oldest = entries.values().iterator();
                oldest.next();
                oldest.remove();
            }
            e = new Entry(key, now);
            entries.put(key, e);
            return e;
        }

        /** Counts a failure of {@code e}'s address, which starts its window if it has none. */
        private void count(Entry e, long now) {
            if (e.failures == 0) restart(e, now);
            e.failures++;
        }

        /** Starts {@code e}'s window afresh, at {@code now}: last in the order of windows. */
        private void restart(Entry e, long now) {
            e.start = now;
            e.failures = 0;
            if (entries.get(e.key) == e) {
                entries.remove(e.key);
                entries.put(e.key, e);
            }
        }

        /**
         * Ends the windows that are over, oldest first, up to the first that is not: an address with
         * upgrades in progress gets a fresh window, any other is forgotten.
         */
        private void prune(long now) {
            List<Entry> going = null;
            for (Iterator<Entry> it = entries.values().iterator(); it.hasNext(); ) {
                Entry e = it.next();
                if (now - e.start < ATTEMPT_WINDOW_NANOS) break;
                it.remove();
                if (e.inProgress > 0) {
                    if (going == null) going = new ArrayList<>();
                    going.add(e);
                }
            }
            if (going == null) return;
            for (Entry e : going) {
                e.start = now;
                e.failures = 0;
                entries.put(e.key, e);
            }
        }
    }
}
