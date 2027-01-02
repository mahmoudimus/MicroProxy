package org.microproxy.impl;

import java.io.Closeable;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import org.microproxy.ProxyFailure;
import org.microproxy.tls.NamedGroups;
import org.microproxy.tls.SslContexts;

/** Layers TLS over already-connected sockets. */
final class Tls {

    private Tls() {}

    /**
     * Starts a client handshake over {@code plain}, sending {@code host} as SNI when it is a name
     * SNI can carry.
     *
     * @param verifyHostname enable HTTPS endpoint identification against {@code host}
     * @param protocols the TLS versions to enable before {@code configurer} runs, or null for the
     *     context's defaults (see {@link #pinProtocols})
     * @param peer who the handshake is with, for the log lines ({@link TlsLog})
     */
    static SSLSocket clientHandshake(
            SSLContext context,
            Socket plain,
            String host,
            int port,
            boolean verifyHostname,
            String[] protocols,
            Consumer<SSLSocket> configurer,
            Duration deadline,
            TlsLog.Peer peer)
            throws IOException {
        return clientHandshake(context, plain, host, port, host, verifyHostname, protocols, configurer, deadline, peer);
    }

    /**
     * Starts a client handshake over {@code plain}, with a server name (SNI) that may differ from
     * the host the certificate is checked against.
     *
     * <p>The JDK's HTTPS endpoint identification accepts a certificate valid for either the SNI
     * name or the session's peer host, so when the two differ it is turned off and {@code host}
     * alone is checked once the handshake is done, before the socket is used ({@link
     * #checkServerName}). A configurer that turns endpoint identification off checks no name
     * either way.
     *
     * @param host the session's peer host: the host name (or IP address) the certificate must be
     *     valid for
     * @param serverName the name sent as SNI, or null to send none; an IP address or a name SNI
     *     cannot carry (an underscore, say) is not sent either
     * @param verifyHostname enable HTTPS endpoint identification against {@code host}
     * @param protocols the TLS versions to enable before {@code configurer} runs, or null for the
     *     context's defaults (see {@link #pinProtocols})
     * @param peer who the handshake is with, for the log lines ({@link TlsLog})
     */
    static SSLSocket clientHandshake(
            SSLContext context,
            Socket plain,
            String host,
            int port,
            String serverName,
            boolean verifyHostname,
            String[] protocols,
            Consumer<SSLSocket> configurer,
            Duration deadline,
            TlsLog.Peer peer)
            throws IOException {
        long start = System.nanoTime();
        ClientHelloSocket under = plain instanceof ClientHelloSocket hello ? hello : new ClientHelloSocket(plain, false);
        SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket(under, host, port, true);
        LAYERED.put(socket, plain);
        try {
            RECORDS.put(socket, under.records());
            socket.setUseClientMode(true);
            pinProtocols(socket, protocols);
            p256Last(socket, context);
            SSLParameters params = socket.getSSLParameters();
            SNIHostName sni = sniName(serverName);
            params.setServerNames(sni == null ? List.of() : List.of(sni));
            if (verifyHostname) {
                params.setEndpointIdentificationAlgorithm("HTTPS");
            }
            socket.setSSLParameters(params);
            if (configurer != null) {
                configurer.accept(socket);
            }
            String checkAfter = verifyHostname ? separateNameCheck(socket, host) : null;
            TlsLog.started(peer, plain, true, false);
            handshake(socket, plain, deadline);
            if (checkAfter != null) checkServerName(socket, checkAfter, context);
            TlsLog.succeeded(peer, plain, socket, true, start);
            return socket;
        } catch (IOException e) {
            closeQuietly(socket);
            TlsLog.failed(peer, plain, socket, true, e);
            throw e;
        } catch (RuntimeException e) {
            closeQuietly(socket);
            throw e;
        }
    }

    /**
     * Starts a client handshake with a chained proxy over {@code plain}. Its certificate is checked against the host
     * of {@code configured}, the address that the proxy was given by: never against what that was looked up to. The
     * {@code configurer} cannot turn this off.
     *
     * @param verifyHostname whether the certificate has to be for that host ({@link
     *     org.microproxy.ChainedProxy#verifiesHostName()})
     */
    static SSLSocket proxyHandshake(
            SSLContext context,
            Socket plain,
            InetSocketAddress configured,
            boolean verifyHostname,
            String[] protocols,
            Consumer<SSLSocket> configurer,
            Duration deadline,
            TlsLog.Peer peer)
            throws IOException {
        return clientHandshake(context, plain, certificateHost(configured.getHostString()), configured.getPort(), verifyHostname,
                protocols, s -> {
                    configurer.accept(s);
                    if (!verifyHostname) return;
                    SSLParameters params = s.getSSLParameters();
                    if ("HTTPS".equalsIgnoreCase(params.getEndpointIdentificationAlgorithm())) return;
                    params.setEndpointIdentificationAlgorithm("HTTPS");
                    s.setSSLParameters(params);
                }, deadline, peer);
    }

    /** {@code host} as a certificate names it: without the zone of an IPv6 address, or the dot at the end of a name. */
    private static String certificateHost(String host) {
        if (host.indexOf(':') >= 0) return UpstreamCircuitBreakers.withoutZone(host);
        return host.length() > 1 && host.endsWith(".") ? host.substring(0, host.length() - 1) : host;
    }

    /**
     * Starts a server handshake over {@code plain}.
     *
     * @param consumed bytes already read from {@code plain} that belong to the TLS stream
     * @param protocols the TLS versions to enable before {@code configurer} runs, or null for the
     *     context's defaults (see {@link #pinProtocols})
     * @param peer who the handshake is with, for the log lines ({@link TlsLog})
     */
    static SSLSocket serverHandshake(
            SSLContext context,
            Socket plain,
            byte[] consumed,
            boolean needClientAuth,
            String[] protocols,
            Consumer<SSLSocket> configurer,
            Duration deadline,
            TlsLog.Peer peer)
            throws IOException {
        long start = System.nanoTime();
        // (The JDK reads that stream to its end, here the connection's, before the socket's own.)
        DeadlineInput records = new DeadlineInput(plain, consumed);
        SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket(plain, records, true);
        LAYERED.put(socket, plain);
        RECORDS.put(socket, records);
        try {
            socket.setUseClientMode(false);
            pinProtocols(socket, protocols);
            p256Last(socket, context);
            if (needClientAuth) {
                socket.setNeedClientAuth(true);
            }
            if (configurer != null) {
                configurer.accept(socket);
            }
            TlsLog.started(peer, plain, false, socket.getNeedClientAuth());
            handshake(socket, plain, deadline);
            TlsLog.succeeded(peer, plain, socket, false, start);
            return socket;
        } catch (IOException e) {
            closeQuietly(socket);
            TlsLog.failed(peer, plain, socket, false, e);
            throw e;
        } catch (RuntimeException e) {
            closeQuietly(socket);
            throw e;
        }
    }

    /**
     * Enables exactly those of {@code pinned} that {@code socket}'s context supports, in the order
     * given. Configuration hooks run afterwards and may change them again.
     *
     * @throws SSLHandshakeException if the context supports none of them
     */
    static void pinProtocols(SSLSocket socket, String[] pinned) throws SSLHandshakeException {
        if (pinned == null) return;
        String[] supportedProtocols = socket.getSupportedProtocols();
        java.util.Set<String> supported = java.util.Set.of(supportedProtocols);
        String[] usable = java.util.Arrays.stream(pinned).filter(supported::contains).toArray(String[]::new);
        if (usable.length == 0) {
            throw new SSLHandshakeException("none of the TLS protocols " + String.join(", ", pinned)
                    + " allowed by withTlsProtocols (tls_protocols) is supported by this SSLContext, which supports "
                    + String.join(", ", supportedProtocols));
        }
        socket.setEnabledProtocols(usable);
    }

    /**
     * Whether a failed client handshake means the peer is not a TLS server at all: it answered
     * the ClientHello with bytes that are not a TLS record (a plain HTTP server's {@code 400}, say).
     * A peer that closes or resets the connection without answering says nothing about what it
     * speaks (a TLS server, or a chained proxy in front of one, does that too), so that is a
     * failed handshake ({@link org.microproxy.ProxyFailure.TlsFailed.Reason#CLOSED_DURING_HANDSHAKE}),
     * not a sign of plaintext. Certificate and protocol-version failures come from real TLS
     * servers and do not count either.
     */
    static boolean looksLikePlaintextPeer(SSLException e) {
        String message = String.valueOf(e.getMessage()).toLowerCase(java.util.Locale.ROOT);
        return message.contains("unrecognized ssl message") || message.contains("not an ssl");
    }

    /** {@code name} as SNI, or null when SNI cannot carry it (null, an IP address, an invalid name). */
    static SNIHostName sniName(String name) {
        if (name == null || isIpLiteral(name)) return null;
        try {
            return new SNIHostName(name);
        } catch (IllegalArgumentException e) {
            // Not a valid SNI name (e.g. contains an underscore); send no SNI.
            return null;
        }
    }

    /** Puts P-256 last in the named groups of a non-fingerprint socket; browser profiles keep their own. */
    private static void p256Last(SSLSocket socket, SSLContext context) {
        if (!SslContexts.isBrowserProfile(context)) NamedGroups.p256Last(socket, context);
    }

    /** The host name {@code socket} sends as SNI, or null. */
    static String sentServerName(SSLSocket socket) {
        List<SNIServerName> names = socket.getSSLParameters().getServerNames();
        if (names == null) return null;
        for (SNIServerName name : names) {
            if (name instanceof SNIHostName host) return host.getAsciiName();
        }
        return null;
    }

    /**
     * When {@code socket}'s HTTPS endpoint identification would check a certificate against an
     * SNI name other than {@code host}: turns it off and returns {@code host}, which {@link
     * #checkServerName} then checks; otherwise null, and the JDK checks {@code host} itself.
     */
    private static String separateNameCheck(SSLSocket socket, String host) {
        SSLParameters params = socket.getSSLParameters();
        if (!"HTTPS".equalsIgnoreCase(params.getEndpointIdentificationAlgorithm())) return null;
        String sent = sentServerName(socket);
        if (sent == null || sent.equalsIgnoreCase(host)) return null;
        params.setEndpointIdentificationAlgorithm(null);
        socket.setSSLParameters(params);
        return host;
    }

    /**
     * Checks that the certificate of {@code socket}'s server is valid for {@code host}, as HTTPS
     * endpoint identification does but with no fallback to the subject's common name ({@link
     * Http2Coalescing#certificateCovers}): its DNS (or, for an IP address, IP address) subject
     * alternative names. Contexts that trust every server ({@link SslContexts#trustAll()}) check no
     * names, as the JDK does not for them.
     *
     * @throws SSLHandshakeException if it is not, caused by a {@link CertificateException} as the
     *     JDK's own check throws one
     */
    static void checkServerName(SSLSocket socket, String host, SSLContext context) throws IOException {
        if (SslContexts.trustsAll(SslContexts.trustManagerOf(context))) return;
        Certificate[] chain = socket.getSession().getPeerCertificates();
        if (chain.length > 0 && chain[0] instanceof X509Certificate leaf && Http2Coalescing.certificateCovers(leaf, host)) {
            return;
        }
        CertificateException mismatch = new CertificateException("No subject alternative names matching "
                + (isIpLiteral(host) ? "IP address " : "DNS name ") + host + " found");
        SSLHandshakeException e = new SSLHandshakeException("the server's certificate is not valid for the verification host "
                + host + " (SNI " + sentServerName(socket) + ")");
        e.initCause(mismatch);
        throw e;
    }

    /**
     * Whether a failed client handshake ended with the server's {@code unrecognized_name} alert
     * (RFC 6066 section 3): its answer to a server name it does not recognize.
     */
    static boolean serverRejectedName(IOException e) {
        return "unrecognized_name".equals(ProxyFailure.TlsFailed.Reason.alertOf(e));
    }

    static boolean isIpLiteral(String host) {
        if (host.indexOf(':') >= 0) return true;
        for (int i = 0; i < host.length(); i++) {
            char c = host.charAt(i);
            if (c != '.' && (c < '0' || c > '9')) return false;
        }
        return true;
    }

    /**
     * The socket each TLS socket made here runs over (its {@code plain}), for {@link #cut}: what a
     * handshake's deadline closes may itself be TLS over another socket. Weak: a socket gone is
     * forgotten.
     */
    private static final Map<Socket, Socket> LAYERED = Collections.synchronizedMap(new WeakHashMap<>());

    /** What the proxy's TLS sockets read their records from. Weak, as {@link #LAYERED}. */
    private static final Map<Socket, DeadlineInput> RECORDS = Collections.synchronizedMap(new WeakHashMap<>());

    /** {@return what {@code socket} reads its records from, for its reads' deadlines; null if it is no TLS of the proxy's} */
    static DeadlineInput records(Socket socket) {
        return socket instanceof SSLSocket ? RECORDS.get(socket) : null;
    }

    /** Closes sockets whose handshake overran its deadline. One daemon thread serves the whole JVM. */
    private static final ScheduledThreadPoolExecutor DEADLINES = deadlines();

    /** Runs {@code task}, which must wait for nothing, on the deadlines' thread in {@code nanos} from now. */
    static ScheduledFuture<?> afterDelay(Runnable task, long nanos) {
        return DEADLINES.schedule(task, nanos, TimeUnit.NANOSECONDS);
    }

    private static ScheduledThreadPoolExecutor deadlines() {
        ScheduledThreadPoolExecutor timer = new ScheduledThreadPoolExecutor(1, r -> {
            Thread t = new Thread(r, "microproxy-tls-deadline");
            t.setDaemon(true);
            return t;
        });
        timer.setRemoveOnCancelPolicy(true);
        return timer;
    }

    /**
     * Whether the hooks tests observe deadlines by are called ({@code -Dmicroproxy.testHooks=true},
     * as the build's tests run): read once, so that otherwise they cost nothing.
     */
    static final boolean TEST_HOOKS = Boolean.getBoolean("microproxy.testHooks");

    /** Told of each plain socket whose handshake deadline was armed, with {@link #TEST_HOOKS}. */
    static volatile java.util.function.Consumer<Socket> deadlineArmed = socket -> {};

    /**
     * Runs the handshake, closing the underlying socket if it has not finished within {@code
     * deadline}. The read timeout alone does not bound a handshake: a peer sending a byte now and
     * then keeps it alive indefinitely.
     */
    private static void handshake(SSLSocket socket, Socket plain, Duration deadline) throws IOException {
        if (deadline == null || deadline.isZero() || deadline.isNegative()) {
            socket.startHandshake();
            return;
        }
        // Closing the plain socket, not the SSLSocket, avoids contending for the handshake's locks. (Never
        // once the handshake is done: the connection may serve another request by then.)
        try (TimeLimit limit = new TimeLimit(plain, ByteReader.nanos(deadline))) {
            if (TEST_HOOKS) deadlineArmed.accept(plain);
            try {
                socket.startHandshake();
            } catch (IOException e) {
                throw limit.keep() ? e : timedOut(deadline, e);
            }
            if (!limit.keep()) throw timedOut(deadline, null);
        }
    }

    private static SocketTimeoutException timedOut(Duration deadline, Throwable cause) {
        SocketTimeoutException e = new SocketTimeoutException("TLS handshake not finished within " + deadline.toMillis() + " ms");
        if (cause != null) e.initCause(cause);
        return e;
    }

    /**
     * Cuts a socket ({@link Tls#cut}) once a time has passed, unless the answer it is for is there before:
     * that has so long in all, however its bytes come. Either the socket is cut or it is kept, never both.
     */
    static final class TimeLimit implements AutoCloseable {

        private enum State { RUNNING, CUT, KEPT }

        /** Run on the timer's thread before it decides, with {@link #TEST_HOOKS}. */
        static volatile Runnable timeUp = () -> {};

        private final AtomicReference<State> state = new AtomicReference<>(State.RUNNING);
        private final ScheduledFuture<?> timer;

        /** @param nanos how long from now; 0 or less for no limit */
        TimeLimit(Socket socket, long nanos) {
            this(() -> cut(socket), nanos);
        }

        /** Runs {@code cut}, which must wait for nothing, instead of cutting a socket. */
        TimeLimit(Runnable cut, long nanos) {
            timer = nanos <= 0 ? null : DEADLINES.schedule(() -> {
                if (TEST_HOOKS) timeUp.run();
                if (state.compareAndSet(State.RUNNING, State.CUT)) cut.run();
            }, nanos, TimeUnit.NANOSECONDS);
        }

        /** The answer is there: the socket is not cut any more. Fails, with {@code what}, if it was. */
        void kept(String what) throws SocketTimeoutException {
            if (!keep()) throw new SocketTimeoutException(what);
        }

        /** {@code e}, or if the socket was cut, a timeout of that cause that says {@code what}. */
        IOException failure(IOException e, String what) {
            if (keep() || e instanceof SocketTimeoutException) return e;
            SocketTimeoutException late = new SocketTimeoutException(what);
            late.initCause(e);
            return late;
        }

        boolean keep() {
            if (state.compareAndSet(State.RUNNING, State.KEPT) && timer != null) timer.cancel(false);
            return state.get() == State.KEPT;
        }

        @Override
        public void close() {
            keep();
        }
    }

    /**
     * Ends {@code socket} at once, for its peer too, though a thread is blocked reading it: for a
     * deadline's timer. Closing a TCP socket a virtual thread reads defers the close until that
     * thread runs again, which may be long when other work holds every carrier; until then the
     * peer's bytes are still taken. Shutting both directions down is done here and now (the peer's
     * writes are refused). A stream's socket ({@link StreamSocket}) is cut ({@link StreamSocket#cut}):
     * closing it may wait for its connection's writer, which another stream's write may hold, and
     * one stalled timer would leave every other handshake without its deadline. Any other socket
     * is only closed.
     *
     * <p>Which is done to the transport {@code socket} runs over, under any TLS of the proxy's own
     * ({@link #LAYERED}): closing that TLS sends its close_notify, which may wait as a write does,
     * so it is closed on a thread of its own.
     */
    static void cut(Socket socket) {
        Socket tcp = socket;
        boolean tlsAbove = false;
        while (true) {
            if (tcp instanceof ClientHelloSocket hello) {
                tcp = hello.underlying();
                continue;
            }
            Socket under = LAYERED.get(tcp);
            if (under == null) break;
            tlsAbove = true;
            tcp = under;
        }
        if (tlsAbove) {
            try {
                cutTransport(tcp);
            } finally {
                Thread.ofVirtual().name("microproxy-tls-cut").start(() -> closeQuietly(socket));
            }
            return;
        }
        try {
            cutTransport(tcp);
        } finally {
            closeQuietly(socket);
        }
    }

    /**
     * Whether {@code socket} runs in a stream ({@link StreamSocket}), under any TLS, that the proxy
     * ended, or whose connection it did: what its reads fail with is not the peer's doing.
     */
    static boolean endedByProxy(Socket socket) {
        return carrierEndedBy(socket) == EndedBy.Side.PROXY;
    }

    /** Who ended the stream {@code socket} runs in; null while nobody has, or if it runs in none. */
    static EndedBy.Side carrierEndedBy(Socket socket) {
        StreamSocket.Stream stream = carrier(socket);
        return stream == null ? null : stream.endedBy();
    }

    /** The stream {@code socket} runs in, under any TLS, or null if in none. */
    static StreamSocket.Stream carrier(Socket socket) {
        Socket s = socket;
        while (s != null) {
            if (s instanceof StreamSocket stream) return stream.stream;
            s = s instanceof ClientHelloSocket hello ? hello.underlying() : LAYERED.get(s);
        }
        return null;
    }

    /**
     * Ends the output of the connection {@code socket}, or the TLS over it, writes to, at once: a write in
     * progress fails, and what the peer sent can still be read. A connection that cannot do that is closed.
     */
    static void endOutput(Socket socket) {
        Socket tcp = socket;
        while (true) {
            Socket under = tcp instanceof ClientHelloSocket hello ? hello.underlying() : LAYERED.get(tcp);
            if (under == null) break;
            tcp = under;
        }
        try {
            tcp.shutdownOutput();
        } catch (IOException | UnsupportedOperationException e) {
            closeQuietly(tcp);
        }
    }

    /** Ends {@code tcp} as {@link #cut} says, at once; closing it is left to the caller. */
    private static void cutTransport(Socket tcp) {
        try {
            if (tcp instanceof StreamSocket stream) {
                stream.cut();
            } else if (PlaceSocket.tcp(tcp)) {
                try {
                    tcp.shutdownInput();
                } catch (IOException | UnsupportedOperationException ignored) {
                    // closed or not connected: the close below is all there is to do
                }
                try {
                    tcp.shutdownOutput();
                } catch (IOException | UnsupportedOperationException ignored) {
                    // the same
                }
            }
        } finally {
            closeQuietly(tcp);
        }
    }

    /**
     * Closes {@code socket}, waiting for a stalled write no longer than {@link
     * HandedFrames#LAST_WRITE_MILLIS}:
     * closing TLS sends its close_notify, after the write another thread has under way, and closing a
     * stream's socket its connection's RST_STREAM. Past that the transport is {@link #cut}. Throws
     * what the close throws but an {@link IOException}, unless it takes longer.
     */
    static void closeSoon(Socket socket) {
        if (socket == null) return;
        if (PlaceSocket.tcp(socket)) {
            closeQuietly(socket);
            return;
        }
        java.util.concurrent.CountDownLatch done = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.atomic.AtomicReference<Throwable> thrown = new java.util.concurrent.atomic.AtomicReference<>();
        Thread.ofVirtual().name("microproxy-close").start(() -> {
            try {
                closeQuietly(socket);
            } catch (RuntimeException | Error e) {
                thrown.set(e);
            } finally {
                done.countDown();
            }
        });
        if (!HandedFrames.await(done, HandedFrames.lastWriteMillis)) {
            cut(socket);
            return;
        }
        if (thrown.get() instanceof RuntimeException e) throw e;
        if (thrown.get() instanceof Error e) throw e;
    }

    static void closeQuietly(Closeable c) {
        if (c == null) return;
        try {
            c.close();
        } catch (IOException ignored) {
            // nothing to do
        }
    }
}
