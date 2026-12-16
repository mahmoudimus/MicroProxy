package org.microproxy.impl;

import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http2.Frame;
import io.github.mahmoudimus.http2.FrameReader;
import io.github.mahmoudimus.http2.FrameWriter;
import io.github.mahmoudimus.http2.HeaderField;
import io.github.mahmoudimus.http2.HpackDecoder;
import io.github.mahmoudimus.http2.HpackEncoder;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.System.Logger.Level;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Queue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import org.microproxy.AgentOptions;
import org.microproxy.ChainedProxy;
import org.microproxy.ChainedProxyAdapter;
import org.microproxy.ChainedProxyType;
import org.microproxy.ClientDetails;
import org.microproxy.ReverseProxyMode;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpVersion;

/**
 * Checks an agent's target ({@link AgentOptions.HealthCheck}): a loop of its own (a virtual
 * thread) probes the target every interval, counts passes and failures in a row, and tells its
 * listener each time the target turns unhealthy or healthy again, on that thread, one change at a
 * time and in order. The target starts healthy.
 *
 * <p>A probe that takes longer than the check's timeout is a failure: its thread is interrupted,
 * which ends a socket's blocking I/O on a virtual thread, and the probe's own socket timeouts end
 * it otherwise.
 *
 * <p>Thread-safe.
 */
final class BackendHealth {

    private static final System.Logger LOG = System.getLogger(BackendHealth.class.getName());

    /** The {@code User-Agent} of the probes. */
    static final String USER_AGENT = "MicroProxy-health-check";

    /** One probe of the target. */
    @FunctionalInterface
    interface Probe {
        /**
         * Sends one request to the target and reads the status of its answer.
         *
         * @param timeout how long the probe may take
         * @return the answer's HTTP status
         * @throws IOException if there was no answer
         */
        int probe(Duration timeout) throws IOException;
    }

    /** Told each time the target's health changes. */
    @FunctionalInterface
    interface Listener {
        /**
         * The target turned healthy, or unhealthy.
         *
         * @param healthy whether it is healthy now
         */
        void healthChanged(boolean healthy);
    }

    private final AgentOptions.HealthCheck check;
    private final Probe probe;
    private final Listener listener;
    private final String name;

    private final ReentrantLock lock = new ReentrantLock();
    private final Condition stoppedCondition = lock.newCondition();
    /** Under {@link #lock}. */
    private boolean started;
    /** Under {@link #lock}. */
    private boolean stopped;
    private volatile boolean healthy = true;
    // The checking thread's (or a test's, which then runs no loop).
    private int failures;
    private int passes;

    /**
     * @param check what to probe, how often, and the thresholds
     * @param probe sends one probe
     * @param listener told of each change, on the checking thread
     * @param name names the thread and the log lines
     */
    BackendHealth(AgentOptions.HealthCheck check, Probe probe, Listener listener, String name) {
        this.check = Objects.requireNonNull(check, "check");
        this.probe = Objects.requireNonNull(probe, "probe");
        this.listener = Objects.requireNonNull(listener, "listener");
        this.name = Objects.requireNonNull(name, "name");
    }

    /** Starts the checking loop, once. */
    void start() {
        lock.lock();
        try {
            if (started || stopped) return;
            started = true;
        } finally {
            lock.unlock();
        }
        Thread.ofVirtual().name(name + "-health").start(this::loop);
    }

    /** Stops the checking loop; the listener is told nothing more. */
    void stop() {
        lock.lock();
        try {
            stopped = true;
            stoppedCondition.signalAll();
        } finally {
            lock.unlock();
        }
    }

    /** {@return whether the target is healthy, as the last checks found} */
    boolean healthy() {
        return healthy;
    }

    private boolean stopped() {
        lock.lock();
        try {
            return stopped;
        } finally {
            lock.unlock();
        }
    }

    private void loop() {
        long interval = saturatedNanos(check.interval());
        while (!stopped()) {
            long start = System.nanoTime();
            check();
            lock.lock();
            try {
                long left;
                while (!stopped && (left = start + interval - System.nanoTime()) > 0) {
                    stoppedCondition.awaitNanos(left);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            } finally {
                lock.unlock();
            }
        }
    }

    /**
     * Probes the target once, counts the result, and tells the listener if the health changed.
     * Called by the loop; tests call it directly, without {@link #start}.
     *
     * @return whether the probe passed
     */
    boolean check() {
        String failure = probeOnce();
        boolean passed = failure == null;
        Boolean changed = null;
        if (passed) {
            failures = 0;
            passes = Math.min(passes + 1, check.healthyThreshold());
            if (!healthy && passes >= check.healthyThreshold()) changed = Boolean.TRUE;
        } else {
            passes = 0;
            failures = Math.min(failures + 1, check.unhealthyThreshold());
            if (healthy && failures >= check.unhealthyThreshold()) changed = Boolean.FALSE;
            LOG.log(Level.DEBUG, "{0} health check of the target failed: {1}", name, failure);
        }
        if (changed != null && !stopped()) {
            healthy = changed;
            if (changed) {
                LOG.log(Level.INFO, "{0} target healthy again after {1} passed health check(s)", name,
                        check.healthyThreshold());
            } else {
                LOG.log(Level.WARNING, "{0} target unhealthy after {1} failed health check(s), the last: {2}", name,
                        check.unhealthyThreshold(), failure);
            }
            try {
                listener.healthChanged(changed);
            } catch (RuntimeException e) {
                LOG.log(Level.WARNING, name + " health listener failed", e);
            }
        }
        return passed;
    }

    /** Runs one probe within the check's timeout; null if it passed, else why it failed. */
    private String probeOnce() {
        Duration timeout = check.timeout();
        CompletableFuture<Integer> result = new CompletableFuture<>();
        Thread t = Thread.ofVirtual().name(name + "-health-probe").start(() -> {
            try {
                result.complete(probe.probe(timeout));
            } catch (Throwable e) {
                result.completeExceptionally(e);
            }
        });
        try {
            int status = result.get(saturatedNanos(timeout), TimeUnit.NANOSECONDS);
            return status >= 200 && status <= 299 ? null : "status " + status;
        } catch (TimeoutException e) {
            t.interrupt();
            return "no answer within " + timeout.toMillis() + " ms";
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            return cause instanceof SocketTimeoutException ? "no answer within " + timeout.toMillis() + " ms"
                    : String.valueOf(cause);
        } catch (InterruptedException e) {
            t.interrupt();
            Thread.currentThread().interrupt();
            return "interrupted";
        }
    }

    private static long saturatedNanos(Duration d) {
        try {
            return d.toNanos();
        } catch (ArithmeticException e) {
            return Long.MAX_VALUE;
        }
    }

    // ---------------------------------------------------------------------------------------
    // The probe of an agent's target
    // ---------------------------------------------------------------------------------------

    /**
     * The probe of {@code server}'s target: {@code GET path} with the target's {@code Host}, sent
     * the way the agent's own requests to the target go. The route is the chained proxy manager's
     * for that request (tried in order, a connection that fails falling over to the next, as a
     * request's does), else direct; a direct connection resolves the target with the proxy's
     * {@linkplain org.microproxy.HttpProxyServerBootstrap#withServerResolver resolver} and binds
     * its local address. Through an HTTP chained proxy, an {@code http} target gets the request in
     * absolute form and the others a tunnel ({@code CONNECT}); through a SOCKS one, a tunnel. A
     * PROXY protocol header goes first where the agent's requests send one. Then: HTTP/2 with
     * prior knowledge to an {@code h2c} target; TLS to an {@code https} one (the MITM manager's
     * context for servers, else the JVM's default), offering ALPN {@code h2} and {@code http/1.1}
     * when HTTP/2 to servers is on (none otherwise) and speaking whichever the target chose; and
     * HTTP/1.1 otherwise.
     */
    static Probe http(DefaultHttpProxyServer server, ReverseProxyMode target, String path) {
        Objects.requireNonNull(server, "server");
        Objects.requireNonNull(target, "target");
        Objects.requireNonNull(path, "path");
        return timeout -> {
            long deadline = System.nanoTime() + saturatedNanos(timeout);
            List<ChainedProxy> route = route(server, target, path);
            if (route.isEmpty()) throw new ConnectException("the chained proxy manager offers no route to " + target);
            IOException last = null;
            for (ChainedProxy candidate : route) {
                ChainedProxy proxy = candidate == ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION ? null : candidate;
                Socket socket;
                try {
                    socket = open(server, target, proxy, deadline);
                } catch (SocketTimeoutException e) {
                    throw e;
                } catch (IOException e) {
                    // The route failed: the next one, as a request's attempt fails over.
                    last = e;
                    continue;
                }
                try {
                    return exchange(target, path, proxy, socket);
                } finally {
                    Tls.closeQuietly(socket);
                }
            }
            throw last;
        };
    }

    /** The routes to the target that the chained proxy manager gives a {@code GET path} to it; direct without one. */
    private static List<ChainedProxy> route(DefaultHttpProxyServer server, ReverseProxyMode target, String path) {
        if (server.chainProxyManager == null) return List.of(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
        HttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, path);
        request.headers().set(HttpHeaderNames.HOST, target.hostHeader());
        request.headers().set(HttpHeaderNames.USER_AGENT, USER_AGENT);
        Queue<ChainedProxy> queue = new ArrayDeque<>();
        server.chainProxyManager.lookupChainedProxies(request, queue, new ClientDetails());
        return new ArrayList<>(queue);
    }

    /**
     * A connection to the target, directly or through {@code proxy}: past the proxy's TLS, its
     * {@code CONNECT} or SOCKS handshake, the PROXY header, and the TLS with an {@code https}
     * target, if any; or, through an HTTP proxy to an {@code http} target, to the proxy itself. A
     * failure here is the route's, which the next one takes over from.
     */
    private static Socket open(DefaultHttpProxyServer server, ReverseProxyMode target, ChainedProxy proxy,
            long deadline) throws IOException {
        // (The target of a health check is the operator's own: exempt in this scope, on this thread, for it alone.)
        try (DestinationGuard.Scope own = server.destinations.operator(target.host(), target.port())) {
            return openIn(server, target, proxy, deadline);
        }
    }

    private static Socket openIn(DefaultHttpProxyServer server, ReverseProxyMode target, ChainedProxy proxy,
            long deadline) throws IOException {
        InetSocketAddress remote;
        if (proxy == null) {
            remote = server.serverResolver.resolve(target.host(), target.port());
        } else {
            // The chained proxy resolves the target: its name and literal are judged here.
            server.destinations.checkDestination(target.host() + ":" + target.port(), true);
            remote = proxy.getChainedProxyAddress();
            if (remote == null) throw new ConnectException("chained proxy has no address");
            remote = server.resolveChainedProxy(remote);
        }
        Socket plain = new Socket(Proxy.NO_PROXY);
        try {
            InetSocketAddress local = proxy != null && proxy.getLocalAddress() != null ? proxy.getLocalAddress()
                    : server.localAddress;
            if (local != null) plain.bind(local);
            if (proxy == null) server.destinations.verifyConnect(remote, target.host());
            plain.connect(remote, remainingMillis(deadline));
            plain.setTcpNoDelay(true);
            plain.setSoTimeout(remainingMillis(deadline));
            Socket active = plain;
            if (proxy != null && proxy.requiresEncryption()) {
                SSLContext context = proxy.getSslContext();
                if (context == null) {
                    throw new ConnectException("chained proxy requires encryption but has no SSLContext");
                }
                active = Tls.clientHandshake(context, plain, remote.getHostString(), remote.getPort(), false,
                        server.tlsProtocols, s -> proxy.configure(s, true), remaining(deadline),
                        new TlsLog.Peer(logPrefix(server), "chained proxy", remote.getHostString()));
                active.setSoTimeout(remainingMillis(deadline));
            }
            ChainedProxyType type = proxy == null ? null : proxy.getChainedProxyType();
            if (type == ChainedProxyType.SOCKS4) {
                Socks.connect4(active.getInputStream(), active.getOutputStream(), target.host(), target.port(),
                        proxy.getUsername());
            } else if (type == ChainedProxyType.SOCKS5) {
                Socks.connect5(active.getInputStream(), active.getOutputStream(), target.host(), target.port(),
                        proxy.getUsername(), proxy.getPassword());
            } else if (type == ChainedProxyType.HTTP) {
                // A plain http target's request goes to the proxy itself, in absolute form.
                if (plainHttp(target)) return active;
                HttpRequest connect = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.CONNECT,
                        target.hostAndPort());
                connect.headers().set(HttpHeaderNames.HOST, target.hostAndPort());
                proxyAuthorization(connect, proxy);
                new HttpCodec.HttpWriter(new BufferedOutputStream(active.getOutputStream(), 1024))
                        .writeHead(connect, false);
                int status = TunnelDialer.readConnectResponse(active.getInputStream());
                if (status / 100 != 2) {
                    throw new ConnectException("chained proxy " + remote + " answered CONNECT with status " + status);
                }
            }
            if (server.sendProxyProtocol && (proxy == null || type == ChainedProxyType.HTTP)) {
                OutputStream out = active.getOutputStream();
                // From the probe's address to the connection's far end, as connectVia names a request's.
                out.write(ProxyProtocol.encodeV1((InetSocketAddress) plain.getLocalSocketAddress(), remote));
                out.flush();
            }
            if (target.tls()) active = targetTls(server, target, active, deadline);
            return active;
        } catch (IOException | RuntimeException e) {
            Tls.closeQuietly(plain);
            throw e;
        }
    }

    /**
     * TLS with the target over {@code socket}: the MITM manager's context for servers, else the
     * JVM's default, offering ALPN {@code h2} and {@code http/1.1} when HTTP/2 to servers is on,
     * as the agent's requests do, and nothing otherwise.
     */
    private static SSLSocket targetTls(DefaultHttpProxyServer server, ReverseProxyMode target, Socket socket,
            long deadline) throws IOException {
        String[] alpn = server.http2Origins != null ? new String[] {"h2", "http/1.1"} : null;
        SSLSocket tls = Tls.clientHandshake(tlsContext(server, target), socket, target.host(), target.port(), true,
                server.tlsProtocols, s -> {
                    if (alpn == null) return;
                    SSLParameters params = s.getSSLParameters();
                    params.setApplicationProtocols(alpn);
                    s.setSSLParameters(params);
                }, remaining(deadline), new TlsLog.Peer(logPrefix(server), "server", target.host()));
        tls.setSoTimeout(remainingMillis(deadline));
        return tls;
    }

    /** Sends {@code GET path} on {@code socket}, open to the target (or an HTTP proxy, see {@link #open}). */
    private static int exchange(ReverseProxyMode target, String path, ChainedProxy proxy, Socket socket)
            throws IOException {
        if (proxy != null && proxy.getChainedProxyType() == ChainedProxyType.HTTP && plainHttp(target)) {
            HttpRequest get = request(target, "http://" + target.hostHeader() + path);
            proxyAuthorization(get, proxy);
            return http1(socket, get);
        }
        if (target.h2c()) return h2(socket, target, path, "http");
        if (socket instanceof SSLSocket tls && "h2".equals(tls.getApplicationProtocol())) {
            return h2(socket, target, path, "https");
        }
        return http1(socket, target, path);
    }

    /** Whether {@code target} is a plain {@code http} one (neither TLS nor {@code h2c}). */
    private static boolean plainHttp(ReverseProxyMode target) {
        return !target.tls() && !target.h2c();
    }

    /** Adds {@code proxy}'s credentials to {@code request}, and lets the proxy filter it, as a request to it gets. */
    private static void proxyAuthorization(HttpRequest request, ChainedProxy proxy) {
        if (proxy.getUsername() != null && proxy.getPassword() != null) {
            String credentials = proxy.getUsername() + ":" + proxy.getPassword();
            request.headers().set(HttpHeaderNames.PROXY_AUTHORIZATION,
                    "Basic " + Base64.getEncoder().encodeToString(credentials.getBytes(StandardCharsets.UTF_8)));
        }
        proxy.filterRequest(request);
    }

    private static String logPrefix(DefaultHttpProxyServer server) {
        return "[" + server.name + " health] ";
    }

    private static Duration remaining(long deadline) {
        return Duration.ofNanos(Math.max(1, deadline - System.nanoTime()));
    }

    private static int remainingMillis(long deadline) throws SocketTimeoutException {
        long left = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
        if (left <= 0) throw new SocketTimeoutException("health check timed out");
        return (int) Math.min(Integer.MAX_VALUE, left);
    }

    private static SSLContext tlsContext(DefaultHttpProxyServer server, ReverseProxyMode target) throws IOException {
        try {
            return server.mitmManager != null ? server.mitmManager.serverSslContext(target.host(), target.port())
                    : SSLContext.getDefault();
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("default TLS context unavailable", e);
        }
    }

    /** {@code GET path} over HTTP/1.1 on {@code socket}; the status of the answer. */
    static int http1(Socket socket, ReverseProxyMode target, String path) throws IOException {
        return http1(socket, request(target, path));
    }

    /** The probe's {@code GET} of {@code uri} with the target's {@code Host}, over HTTP/1.1. */
    private static HttpRequest request(ReverseProxyMode target, String uri) {
        HttpRequest get = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, uri);
        get.headers().set(HttpHeaderNames.HOST, target.hostHeader());
        get.headers().set(HttpHeaderNames.USER_AGENT, USER_AGENT);
        get.headers().set("Accept", "*/*");
        get.headers().set(HttpHeaderNames.CONNECTION, "close");
        return get;
    }

    /** {@code get} over HTTP/1.1 on {@code socket}; the status of the answer. */
    private static int http1(Socket socket, HttpRequest get) throws IOException {
        new HttpCodec.HttpWriter(new BufferedOutputStream(socket.getOutputStream(), 1024)).writeHead(get, false);
        InputStream in = new BufferedInputStream(socket.getInputStream(), 1024);
        while (true) {
            String line = readLine(in);
            // "HTTP/1.x NNN reason": an interim 1xx answer is followed by the final one.
            if (!line.startsWith("HTTP/1.") || line.length() < 12 || line.charAt(8) != ' ') {
                throw new IOException("not an HTTP/1 answer");
            }
            int status;
            try {
                status = Integer.parseInt(line.substring(9, 12));
            } catch (NumberFormatException e) {
                throw new IOException("not an HTTP/1 status line");
            }
            if (status >= 200 || status == 101) return status;
            while (!readLine(in).isEmpty()) {
                // the interim answer's fields
            }
        }
    }

    /** A line without its CRLF, at most 8 KiB. */
    private static String readLine(InputStream in) throws IOException {
        StringBuilder sb = new StringBuilder();
        int c;
        while ((c = in.read()) >= 0) {
            if (c == '\n') {
                int n = sb.length();
                return n > 0 && sb.charAt(n - 1) == '\r' ? sb.substring(0, n - 1) : sb.toString();
            }
            if (sb.length() >= 8192) throw new IOException("answer line too long");
            sb.append((char) c);
        }
        throw new IOException("the target closed the connection before it answered");
    }

    /**
     * {@code GET path} over HTTP/2 on {@code socket}: with prior knowledge ({@code scheme} {@code
     * http}), or after TLS chose {@code h2} ({@code https}); the status of the answer.
     */
    static int h2(Socket socket, ReverseProxyMode target, String path, String scheme) throws IOException {
        OutputStream os = new BufferedOutputStream(socket.getOutputStream(), 4096);
        FrameWriter writer = new FrameWriter(os);
        FrameReader reader = new FrameReader(new BufferedInputStream(socket.getInputStream(), 16_384));
        HpackDecoder decoder = new HpackDecoder();
        writer.writeClientPreface();
        writer.writeSettings(Map.of());
        byte[] block = new HpackEncoder().encode(List.of(new HeaderField(":method", "GET"),
                new HeaderField(":scheme", scheme), new HeaderField(":authority", target.hostHeader()),
                new HeaderField(":path", path), new HeaderField("user-agent", USER_AGENT)));
        writer.writeHeaders(1, block, true);
        writer.flush();
        try {
            while (true) {
                Frame frame = reader.readFrame();
                if (frame == null) throw new IOException("the target closed the connection before it answered");
                switch (frame) {
                    case Frame.Settings s when !s.ack() -> {
                        writer.writeSettingsAck();
                        writer.flush();
                    }
                    case Frame.Headers h when h.streamId() == 1 -> {
                        int status = status(decoder.decode(1, h.fieldBlock()));
                        if (status >= 200) return status;
                    }
                    case Frame.RstStream r when r.streamId() == 1 ->
                        throw new IOException("the target reset the stream (" + ErrorCode.forCode(r.errorCode()) + ")");
                    case Frame.GoAway g -> throw new IOException("the target sent GOAWAY ("
                            + ErrorCode.forCode(g.errorCode()) + ")");
                    default -> {
                        // nothing to do
                    }
                }
            }
        } finally {
            try {
                writer.writeGoAway(0, ErrorCode.NO_ERROR, new byte[0]);
                writer.flush();
            } catch (IOException e) {
                // closing anyway
            }
        }
    }

    private static int status(List<HeaderField> fields) throws IOException {
        for (HeaderField f : fields) {
            if (f.name().equals(":status")) {
                try {
                    return Integer.parseInt(f.value());
                } catch (NumberFormatException e) {
                    throw new IOException("a malformed :status");
                }
            }
        }
        throw new IOException("an answer without :status");
    }
}
