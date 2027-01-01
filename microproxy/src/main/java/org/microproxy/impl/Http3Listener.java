package org.microproxy.impl;

import io.github.mahmoudimus.quic.QuicConnection;
import io.github.mahmoudimus.quic.QuicServer;
import io.github.mahmoudimus.quic.SendWindowBudget;
import io.github.mahmoudimus.quic.connection.EndpointConfig;
import io.github.mahmoudimus.quic.connection.ServerConfig;
import io.github.mahmoudimus.quic.connection.TransportConfig;
import io.github.mahmoudimus.quic.tls.CertifiedKey;
import io.github.mahmoudimus.quic.tls.ClientAuth;
import io.github.mahmoudimus.quic.tls.EarlyDataPolicy;
import io.github.mahmoudimus.quic.tls.Ticketer;
import io.github.mahmoudimus.quic.tls.TlsConfig;
import java.io.IOException;
import java.lang.System.Logger.Level;
import java.net.InetSocketAddress;
import java.nio.channels.ClosedChannelException;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.locks.ReentrantLock;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import javax.net.ssl.X509TrustManager;
import org.microproxy.Http3Options;
import org.microproxy.KeyMaterial;
import org.microproxy.tls.CertificateFiles;

/**
 * The proxy's HTTP/3 listener: a {@link QuicServer} on the UDP port with the TCP listener's
 * number, offering ALPN {@code h3}, with the certificate of the proxy's TLS listener (or, for a
 * reverse proxy, one its MITM manager's CA issues, see {@link DefaultHttpProxyServer}). A reverse
 * proxy's clients send it requests for its upstream; a forward proxy's send it proxy requests,
 * {@code CONNECT} and CONNECT-UDP (MASQUE), whose UDP payloads may travel in QUIC DATAGRAM frames,
 * which only this listener accepts. Each established QUIC connection is a client connection of its
 * own ({@link ClientConnection#serveHttp3}), served on the server's connection executor, so a
 * graceful stop waits for it as for TCP clients.
 */
final class Http3Listener implements AutoCloseable {

    private static final System.Logger LOG = System.getLogger(Http3Listener.class.getName());

    /** Unidirectional streams a client may have open: control, QPACK encoder and decoder, and room for extensions. */
    private static final int MAX_UNI_STREAMS = 16;
    /** Guards the making of a proxy's ticket key and anti-replay record. */
    private static final ReentrantLock TICKETER_LOCK = new ReentrantLock();

    /**
     * The data a QUIC connection of the proxy's holds for a peer that has acknowledged nothing. A client's place among
     * the connections covers it; what more its acknowledgements let in is charged ({@link #growSendWindow}).
     */
    static final long SEND_WINDOW = 64 * 1024;
    /** The most it holds: 100 ms at 800 Mbit/s. */
    static final long MOST_SENT = 10_000_000;

    /** Has {@code quic} hold more for its peer as that acknowledges, at the expense of {@code permit}; null for none, which gets no more. */
    static void growSendWindow(QuicConnection quic, DownstreamConnectionLimits.Permit permit) {
        quic.growSendWindow(MOST_SENT, new SendWindowBudget() {
            @Override
            public long hold(long stream, long held, long wanted) {
                if (permit == null) return 0;
                return wanted > held ? held + permit.takeWindow(held, wanted - held) : Math.min(wanted, permit.windowKept(held));
            }

            @Override
            public void give(long stream, long bytes) {
                if (permit != null) permit.give(bytes);
            }
        });
    }

    /** QUIC DATAGRAM payloads buffered per connection before the oldest are dropped, where they are accepted. */
    private static final int DATAGRAM_BUFFER = 1024 * 1024;

    private final DefaultHttpProxyServer server;
    final QuicServer quic;
    private final Thread acceptor;
    private final AcceptLoop<QuicConnection> accepts;
    /** {@link #close} was called. While a drain refuses connections the loop goes on, to refuse them. */
    private volatile boolean closed;

    /** Gives the connections their places, from their first datagram. */
    final QuicAdmissions admissions;

    private Http3Listener(DefaultHttpProxyServer server, QuicServer quic, QuicAdmissions admissions) {
        this.server = server;
        this.quic = quic;
        this.admissions = admissions;
        // (Started once the proxy goes live, as its TCP listener's acceptor is: see startAccepting.)
        this.accepts = new AcceptLoop<>(server.name + " HTTP/3 listener", () -> !closed, server::acceptFailed);
        this.acceptor = Thread.ofVirtual().name(server.name + "-h3-acceptor").unstarted(this::acceptLoop);
    }

    /**
     * Starts taking the connections, once everything the proxy waits for before it accepts has
     * started (the clusters' first lookups and health checks among them): until then they wait,
     * as on a TCP listener's backlog.
     */
    void startAccepting() {
        synchronized (acceptor) {
            if (acceptor.getState() == Thread.State.NEW) acceptor.start();
        }
    }

    /** {@return whether it takes connections: it has started to, and has not stopped} */
    boolean accepting() {
        return acceptor.isAlive();
    }

    /** {@return the loop that accepts (for tests)} */
    AcceptLoop<QuicConnection> accepts() {
        return accepts;
    }

    /** Whether the acceptor runs, if started, and accepts. */
    boolean acceptWorks() {
        return !accepts.failing() && (acceptor.isAlive() || acceptor.getState() == Thread.State.NEW);
    }

    /**
     * Binds the listener; it accepts connections once {@link #startAccepting} is called.
     *
     * @param keys the certificate to present for a server name (null when the client sent none)
     * @throws IOException if the UDP port cannot be bound
     */
    static Http3Listener start(DefaultHttpProxyServer server, InetSocketAddress address, Function<String, KeyMaterial> keys)
            throws IOException {
        // A forward proxy's clients may send UDP payloads in QUIC DATAGRAM frames (RFC 9297).
        CertificateFiles files = server.sslContextSource instanceof CertificateFiles f ? f : null;
        QuicAdmissions admissions = new QuicAdmissions(server, (window, retry, named) ->
                serverConfig(server, keys, server.reverseProxy == null, server.http3ClientTrust, files,
                        window, retry, named));
        QuicServer quic = QuicServer.bind(address, admissions.config(), EndpointConfig.defaults(), admissions);
        QuicStats.of(server, QuicStats.DOWNSTREAM).observe(server, quic, admissions);
        admissions.start(quic);
        return new Http3Listener(server, quic, admissions);
    }

    /** The QUIC congestion controller the options choose, for connections to clients and to servers. */
    static TransportConfig.CongestionControl congestionControl(Http3Options options) {
        return switch (options.quicCongestionControl()) {
            case CUBIC -> TransportConfig.CongestionControl.CUBIC;
            case NEW_RENO -> TransportConfig.CongestionControl.NEW_RENO;
            case BBR -> TransportConfig.CongestionControl.BBR;
        };
    }

    /**
     * How the proxy's QUIC servers accept clients: ALPN {@code h3}, the certificate {@code keys}
     * gives for the client's SNI, session tickets sealed with the proxy's ticket key (so that its
     * QUIC servers resume each other's sessions: the HTTP/3 listener, the transparent QUIC listener
     * and the one that intercepts HTTP/3 inside CONNECT-UDP flows), 0-RTT if the options turn it on,
     * with one anti-replay record for all of them, the HTTP/3 options' stream limits, windows and
     * congestion controller, the proxy's idle timeout, and Retry if the options ask for it.
     */
    static ServerConfig serverConfig(DefaultHttpProxyServer server, Function<String, KeyMaterial> keys) {
        return serverConfig(server, keys, false, null, null, server.http3Options.connectionReceiveWindow(),
                server.http3Options.retry());
    }

    static ServerConfig serverConfig(DefaultHttpProxyServer server, Function<String, KeyMaterial> keys,
            boolean datagrams, X509TrustManager clientTrust, CertificateFiles files, long window, boolean retry) {
        return serverConfig(server, keys, datagrams, clientTrust, files, window, retry, null);
    }

    /**
     * {@link #serverConfig(DefaultHttpProxyServer, Function)}, with a connection's receive window and
     * whether to ask for Retry in place of the options', accepting QUIC DATAGRAM frames (RFC
     * 9221, the {@code max_datagram_frame_size} transport parameter) when {@code datagrams}: only
     * where HTTP Datagrams have a use (CONNECT-UDP), since nothing else reads them.
     *
     * @param clientTrust what clients' certificates are verified with, each connection then needing
     *     one: tickets are neither given nor taken; null to ask for none
     * @param files the certificates to choose from by what the client can check, in place of {@code
     *     keys}; null for none
     * @param named takes the group that the handshake finds, where there are groups: without it nobody is let in. Nobody gets
     *     a ticket there, and none is taken: a session of before would be resumed without asking whose the name is now
     */
    private static ServerConfig serverConfig(DefaultHttpProxyServer server, Function<String, KeyMaterial> keys, boolean datagrams,
            X509TrustManager clientTrust, CertificateFiles files, long window, boolean retry, AtomicReference<GroupConnections.Named> named) {
        boolean groups = server.groupConnections != null;
        // (With groups each connection has one of these, made as it begins.)
        long until = System.nanoTime() + (server.tlsHandshakeTimeout.isPositive() ? server.tlsHandshakeTimeout : Duration.ofDays(1)).toNanos();
        Http3Options options = server.http3Options;
        TlsConfig.Builder tls = TlsConfig.builder()
                .alpnProtocols("h3")
                .certificateSelector(hello -> {
                    if (groups && !server.groupsLogIn) refuseNobodys(server, hello.serverName(), named, until);
                    KeyMaterial key = files == null ? keys.apply(hello.serverName())
                            : files.getKeyMaterial(hello.serverName(), its -> hello.signatureSchemes().stream()
                                    .anyMatch(scheme -> scheme.compatibleWith(its)));
                    return key == null ? null : new CertifiedKey(key.chain(), key.privateKey());
                })
                .sessionTickets(groups ? null : ticketer(server))
                .earlyData(options.zeroRtt() && !groups);
        if (clientTrust != null) tls.clientAuth(ClientAuth.REQUIRE).clientTrustManager(clientTrust);
        // A ticket's early data is accepted once by all the servers that take the ticket, not once by each
        if (options.zeroRtt() && !groups) tls.earlyDataPolicy(earlyDataPolicy(server));
        int idle = server.idleTimeoutMillis();
        TransportConfig transport = TransportConfig.builder()
                .maxIdleTimeout(idle > 0 ? Duration.ofMillis(idle) : Duration.ZERO)
                .maxConcurrentBidiStreams(options.maxConcurrentStreams())
                .maxConcurrentUniStreams(MAX_UNI_STREAMS)
                .streamReceiveWindow(options.streamReceiveWindow())
                .receiveWindow(window)
                .sendWindow(SEND_WINDOW)
                .datagramReceiveBufferSize(datagrams ? DATAGRAM_BUFFER : 0)
                .congestionControl(congestionControl(options))
                .qlog(QlogWriter.sink(server, true))
                .build();
        return ServerConfig.builder(tls.build()).transport(transport).retry(retry).maxConnections(maxConnections(server))
                .build();
    }

    /** {@link #refuseNobodys}: the same for all, as the client is told of it, with nothing of why. */
    private static final class Nobodys extends RuntimeException {
        Nobodys() {
            super(null, null, false, false);
        }

        @Override
        public String toString() {
            return "no certificate";
        }
    }

    /**
     * Ends the handshake of a client that asks for no group's name ({@link GroupConnections}), before it sees a certificate. Not by
     * choosing none: QUIC would tell a client without a name from one with a name that is nobody's. Nothing is waited for after
     * {@code until}, when the handshake's time is up.
     */
    private static void refuseNobodys(DefaultHttpProxyServer server, String serverName, AtomicReference<GroupConnections.Named> named,
            long until) {
        GroupConnections.Named its = named == null ? null : server.groupConnections.served(serverName, until);
        if (its != null && its.refusal() == null) {
            named.set(its);
            return;
        }
        if (its != null) {
            try {
                server.decisions.denied(DecisionLog.Kind.GROUP, its.refusal().code(), serverName == null ? null : DestinationGuard.printable(serverName),
                        null, "group", its.group() == null ? null : its.group().name(), "protocol", "http3");
            } catch (Throwable ignored) {
                // (A log that fails is not for the client to see.)
            }
        }
        throw new Nobodys();
    }

    /**
     * The most connections a QUIC server's endpoint holds: those the limits on client connections
     * allow, and as many as may be closing, which its peers may still ask about.
     */
    static int maxConnections(DefaultHttpProxyServer server) {
        int limit = server.downstreamLimits.limit();
        return limit == 0 ? Integer.MAX_VALUE : (int) Math.min(Integer.MAX_VALUE, limit + 4096L);
    }

    /** The proxy's ticket key, which rotates every few hours; made on first use. */
    private static Ticketer ticketer(DefaultHttpProxyServer server) {
        TICKETER_LOCK.lock();
        try {
            if (server.quicTicketer == null) {
                // Tickets of before a change of the listener's certificates are no good after it, as over
                // TCP: seen from this clock, two lifetimes have passed, and their key is gone.
                server.quicTicketer = Ticketer.create(Ticketer.DEFAULT_LIFETIME, () -> Instant.now().plus(
                        server.sslContextSource instanceof CertificateFiles files
                                ? Ticketer.DEFAULT_LIFETIME.multipliedBy(3 * files.changes()) : Duration.ZERO));
            }
            return (Ticketer) server.quicTicketer;
        } finally {
            TICKETER_LOCK.unlock();
        }
    }

    /** The proxy's anti-replay record of the tickets whose early data its QUIC servers accepted; made on first use. */
    private static EarlyDataPolicy earlyDataPolicy(DefaultHttpProxyServer server) {
        TICKETER_LOCK.lock();
        try {
            if (server.quicEarlyDataPolicy == null) server.quicEarlyDataPolicy = EarlyDataPolicy.antiReplay();
            return (EarlyDataPolicy) server.quicEarlyDataPolicy;
        } finally {
            TICKETER_LOCK.unlock();
        }
    }

    /** The UDP address the listener is bound to. */
    InetSocketAddress localAddress() {
        return quic.localAddress();
    }

    private void acceptLoop() {
        accepts.run(new AcceptLoop.Source<>() {
            private boolean gone;

            @Override
            public QuicConnection accept(int millis) throws IOException {
                try {
                    return millis == 0 ? quic.accept() : quic.accept(Duration.ofMillis(millis));
                } catch (ClosedChannelException e) {
                    gone = true;
                    throw e;
                }
            }

            @Override
            public void serve(QuicConnection connection) throws InterruptedException {
                // stop_accepting_connections: this one waits here, the rest in the queue, until it clears.
                server.overload.awaitAcceptingConnections(server::refusesNewConnections);
                if (server.refusesNewConnections()) {
                    connection.close(0x0100, "the proxy is stopping");
                } else {
                    server.acceptHttp3(connection, admissions.accepted(connection));
                }
            }

            @Override
            public void drop(QuicConnection connection) {
                connection.close();
            }

            @Override
            public boolean isClosed() {
                return gone;
            }
        });
    }

    /** Closes every connection and the socket. */
    @Override
    public void close() {
        closed = true;
        quic.close();
        try {
            acceptor.join(5000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
