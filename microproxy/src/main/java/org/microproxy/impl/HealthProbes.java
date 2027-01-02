package org.microproxy.impl;

import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http2.Frame;
import io.github.mahmoudimus.http2.FrameReader;
import io.github.mahmoudimus.http2.FrameWriter;
import io.github.mahmoudimus.http2.HeaderField;
import io.github.mahmoudimus.http2.HpackDecoder;
import io.github.mahmoudimus.http2.HpackEncoder;
import io.github.mahmoudimus.http2.Http2Settings;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ConnectException;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Queue;
import java.util.function.Supplier;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import org.microproxy.ChainedProxy;
import org.microproxy.ChainedProxyAdapter;
import org.microproxy.ChainedProxyType;
import org.microproxy.ClientDetails;
import org.microproxy.ReverseProxyMode;
import org.microproxy.DestinationPolicy;
import org.microproxy.TlsServerIdentity;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpVersion;
import org.microproxy.impl.ScopedState.Within;

/**
 * The health checks' connections and exchanges: an agent's of its target ({@link BackendHealth}),
 * and a cluster's of its members ({@link ClusterHealth}). Each check goes the way the proxy's own
 * requests to that server go: by the chained proxy manager's route for it (tried in order, a
 * connection that fails falling over to the next, as a request's does), else directly; with the
 * PROXY header where requests send one; with TLS as requests have it. Nothing of any client's goes
 * with a check: its request is made here, from what the check names.
 *
 * <p>What a check reads is bounded: an HTTP check reads the status line (and those of interim
 * answers), never the body; a TCP check at most {@link #MAX_RECEIVE} bytes; a gRPC check at most
 * {@link #MAX_GRPC_MESSAGE} bytes of message and {@link #MAX_GRPC_READ} in all; and all of it within
 * the check's deadline, by its sockets' timeouts. So is the lookup of a name (an endpoint given by
 * name in a static cluster, a chained proxy's), by {@link HealthLookups}: a check that could not
 * have one, as too many are in progress, fails with {@link HealthLookups.NoPlace}, and is skipped.
 */
final class HealthProbes {

    /** The {@code User-Agent} of the checks. */
    static final String USER_AGENT = "MicroProxy-health-check";

    /** The most bytes a TCP check reads, looking for what it expects. */
    static final int MAX_RECEIVE = 64 * 1024;

    /** The most bytes of answer heads an HTTP/1 check reads (interim answers' included). */
    static final int MAX_HEAD = 64 * 1024;

    /**
     * The most bytes of DATA a gRPC check reads on its stream: its one message with its 5-byte
     * prefix. Below HTTP/2's initial window, so the check never grants the server more.
     */
    static final int MAX_GRPC_MESSAGE = 16 * 1024;

    /** The most bytes of frames, their headers included, a gRPC check reads in all. */
    static final int MAX_GRPC_READ = 256 * 1024;

    /** The path of the gRPC health service's {@code Check}. */
    static final String GRPC_CHECK_PATH = "/grpc.health.v1.Health/Check";

    private HealthProbes() {}

    /**
     * Where a check goes.
     *
     * @param connect where its connection goes
     * @param named what its requests name: the {@code Host}, the TLS server name and the name the
     *     certificate is checked against (the name of a member a name was looked up to)
     * @param scope what the connection is judged with, as the operator's own destination
     * @param identity the TLS server name and the name the certificate is checked against, over
     *     those {@code named} gives; null for those
     */
    record Dial(ReverseProxyMode connect, ReverseProxyMode named, Supplier<Within> scope,
            TlsServerIdentity identity) {

        Dial {
            Objects.requireNonNull(connect, "connect");
            Objects.requireNonNull(named, "named");
            Objects.requireNonNull(scope, "scope");
        }

        /** Without an identity of its own: {@code named}'s. */
        Dial(ReverseProxyMode connect, ReverseProxyMode named, Supplier<Within> scope) {
            this(connect, named, scope, null);
        }

        /** {@return this, with {@code identity} for its TLS} */
        Dial withIdentity(TlsServerIdentity identity) {
            return new Dial(connect, named, scope, identity);
        }

        /** To {@code target}, the operator's own destination. */
        static Dial of(DefaultHttpProxyServer server, ReverseProxyMode target) {
            return new Dial(target, target, () -> server.destinations.operator(target.host(), target.port()));
        }

        /** To a cluster's member, as its requests go ({@link ClusterTarget}). */
        static Dial of(DefaultHttpProxyServer server, ClusterBalancer.Member member) {
            ReverseProxyMode mode = member.mode();
            if (member.name() == null) return of(server, mode);
            // (A member a name was looked up to has its requests' TLS identity: the name.)
            return new Dial(mode, member.named(),
                    () -> server.destinations.member(member.name(), mode.host(), mode.port()),
                    ClientConnection.memberIdentity(member.name()));
        }
    }

    /**
     * {@code GET path} with the {@code Host} {@code host} (the named server's when null), and the
     * status of the answer; no body is read, and no redirect followed. Then: HTTP/2 with prior
     * knowledge to an {@code h2c} server; TLS to an {@code https} one (the MITM manager's context
     * for servers, else the JVM's default), offering ALPN {@code h2} and {@code http/1.1} when
     * HTTP/2 to servers is on (none otherwise) and speaking whichever the server chose; and
     * HTTP/1.1 otherwise. Through an HTTP chained proxy, an {@code http} server gets the request
     * in absolute form and the others a tunnel ({@code CONNECT}); through a SOCKS one, a tunnel.
     *
     * @param deadline when the check must be done, on {@link System#nanoTime}'s clock
     */
    static int http(DefaultHttpProxyServer server, Dial dial, String path, String host, long deadline)
            throws IOException {
        return within(limit -> http(server, dial, path, host, deadline, limit));
    }

    /**
     * Opens a tunnel to {@code target}, {@code host:port}, through {@code proxy} alone, as a request's
     * {@code CONNECT} would be: over HTTP/2 if the proxy is spoken to in that, and with the proxy's
     * credentials. Then closes it: nothing is sent through it.
     *
     * @throws IOException if it does not stand by {@code deadline}
     */
    static void tunnel(DefaultHttpProxyServer server, ChainedProxy proxy, String target, long deadline) throws IOException {
        Dial dial = Dial.of(server, ReverseProxyMode.parse("http://" + target));
        within(limit -> {
            Tls.closeQuietly(dial.scope().get().call(() -> openIn(server, dial, proxy, deadline, limit, true, Alpn.ANY, null, true)));
            return null;
        });
    }

    /**
     * Whether the chained proxy {@code proxy} answers anything on a connection of its own, by {@code
     * deadline}: to an {@code OPTIONS *} that goes no further, or a SOCKS greeting. Nothing of any
     * client's goes with it, nor credentials: a refusal is an answer too, and so is a close, once
     * the connection (TCP, and TLS if it has it) is made. Not of a SOCKS5 proxy, though: it has to
     * answer a greeting.
     *
     * @throws IOException if there is no address to ask: that says nothing of the proxy
     */
    static boolean answers(DefaultHttpProxyServer server, ChainedProxy proxy, long deadline) throws IOException {
        InetSocketAddress configured = proxy.getChainedProxyAddress();
        if (configured == null) throw new ConnectException("chained proxy has no address");
        HappyEyeballs.Addresses addresses = server.resolveChainedProxy(configured);
        ChainedProxyType type = proxy.getChainedProxyType();
        InetSocketAddress local = proxy.getLocalAddress() != null ? proxy.getLocalAddress() : server.localAddress;
        SSLContext context = proxy.requiresEncryption() ? proxy.getSslContext() : null;
        // (As requests offer it: one that takes HTTP/2 only answers in it, which will do.)
        boolean http2 = type == ChainedProxyType.HTTP && server.http2Proxies != null && proxy.http2();
        // (All its addresses, as for a request: it answers if one of them does.)
        HappyEyeballs.Race race = race(server, addresses, null, configured, local);
        Socket plain;
        try {
            plain = race.connect(remainingMillis(deadline));
        } catch (IOException e) {
            return false;
        }
        InetSocketAddress remote = race.address();
        byte[] question = type != ChainedProxyType.HTTP ? Socks.question(type == ChainedProxyType.SOCKS5)
                : ("OPTIONS * HTTP/1.1\r\nHost: " + new HostAndPort(remote.getHostString(), remote.getPort())
                        + "\r\nMax-Forwards: 0\r\nUser-Agent: " + USER_AGENT + "\r\nConnection: close\r\n\r\n")
                        .getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
        try (Tls.TimeLimit limit = new Tls.TimeLimit(plain, Math.max(1, deadline - System.nanoTime()))) {
            Socket active = plain;
            try {
                plain.setSoTimeout(remainingMillis(deadline));
                if (context != null) {
                    boolean verify = proxy.verifiesHostName();
                    if (!verify) SecurityWarnings.anyProxyName(server, configured);
                    active = Tls.proxyHandshake(context, plain, configured, verify, server.tlsProtocols, s -> {
                                if (http2) ClientConnection.offerAlpn(s, List.of(org.microproxy.ClientHello.H2, org.microproxy.ClientHello.HTTP_1_1));
                                proxy.configure(s, true);
                            }, remaining(deadline),
                            new TlsLog.Peer(logPrefix(server), "chained proxy", remote.getHostString()));
                    active.setSoTimeout(remainingMillis(deadline));
                }
            } catch (IOException e) {
                return false;
            }
            try {
                active.getOutputStream().write(question);
                active.getOutputStream().flush();
                boolean closed = active.getInputStream().read() < 0;
                limit.kept(TIMED_OUT);
                return !closed || type != ChainedProxyType.SOCKS5;
            } catch (IOException e) {
                return !(limit.failure(e, TIMED_OUT) instanceof SocketTimeoutException) && type != ChainedProxyType.SOCKS5;
            } finally {
                Tls.closeQuietly(active);
            }
        } finally {
            Tls.closeQuietly(plain);
        }
    }

    /**
     * Connects to one of {@code addresses}: those of the server {@code host}, or of the chained proxy {@code
     * configured} (null for none); from {@code local}, if that is not null.
     */
    private static HappyEyeballs.Race race(DefaultHttpProxyServer server, HappyEyeballs.Addresses addresses, String host,
            InetSocketAddress configured, InetSocketAddress local) {
        return server.happyEyeballs.race(addresses, new HappyEyeballs.Dial() {
            @Override
            public Socket open() throws IOException {
                Socket socket = new Socket(Proxy.NO_PROXY);
                try {
                    if (local != null) socket.bind(local);
                    return socket;
                } catch (IOException | RuntimeException e) {
                    Tls.closeQuietly(socket);
                    throw e;
                }
            }

            @Override
            public boolean oneAtATime() {
                return local != null && local.getPort() != 0;
            }

            @Override
            public void judge(InetSocketAddress address) throws DestinationDeniedException {
                if (configured != null) {
                    server.judgeChainedProxy(configured, address);
                } else {
                    server.destinations.checkConnect(address, host);
                    server.destinations.verifyConnect(address, host);
                }
            }

            @Override
            public Within asHere() {
                return server.destinations.carry();
            }
        }, () -> false);
    }

    /**
     * What {@code provider}'s keys are fetched by: its own certificate authorities, else the JDK's,
     * and no client certificate. Never the MITM manager's, which may trust servers it should not:
     * whoever gives the proxy its keys can be anyone.
     *
     * @throws IllegalStateException if the file has no certificates
     */
    static SSLContext jwksTrust(org.microproxy.JwtProvider provider) {
        if (provider.remoteJwksCaFile().isEmpty()) return org.microproxy.tls.SslContexts.systemDefault();
        try {
            return org.microproxy.tls.SslContexts.trusting(TunnelSettings.loadCertificates(provider.remoteJwksCaFile().get())
                    .toArray(java.security.cert.X509Certificate[]::new));
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("the remote_jwks_ca_file of the JWT provider " + provider.name() + ": "
                    + e.getMessage(), e);
        }
    }

    /**
     * The body of the {@code 200} that {@code url}, an {@code https} one of the operator's, answers
     * a {@code GET} with, over HTTP/1.1: reached as a server is, by the operator's destination
     * rules, the chained proxies and what {@code trust} trusts, whatever the MITM manager does. A redirect is an answer like any
     * other status: a failure.
     *
     * @param max the longest body
     */
    static byte[] body(DefaultHttpProxyServer server, java.net.URI url, SSLContext trust, int max, long deadline) throws IOException {
        ReverseProxyMode target = ReverseProxyMode.parse("https://" + url.getHost() + ":"
                + (url.getPort() < 0 ? 443 : url.getPort()));
        String path = (url.getRawPath() == null || url.getRawPath().isEmpty() ? "/" : url.getRawPath())
                + (url.getRawQuery() == null ? "" : "?" + url.getRawQuery());
        return within(limit -> {
            Dial dial = Dial.of(server, target);
            IOException last = new ConnectException("the chained proxy manager offers no route to " + target);
            for (ChainedProxy candidate : route(server, HttpMethod.GET, target.hostHeader(), path)) {
                ChainedProxy proxy = candidate == ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION ? null : candidate;
                Socket socket;
                try {
                    socket = open(server, dial, proxy, deadline, limit, true, Alpn.HTTP_1_1, trust);
                } catch (SocketTimeoutException e) {
                    throw e;
                } catch (IOException e) {
                    last = e;
                    continue;
                }
                try {
                    HttpRequest get = request(target.hostHeader(), path);
                    get.headers().set(HttpHeaderNames.USER_AGENT, "MicroProxy");
                    get.headers().set("Accept", "application/json");
                    return body(socket, get, max);
                } finally {
                    Tls.closeQuietly(socket);
                }
            }
            throw last;
        });
    }

    private static int http(DefaultHttpProxyServer server, Dial dial, String path, String host, long deadline,
            Limit limit) throws IOException {
        String hostHeader = host != null ? host : dial.named().hostHeader();
        List<ChainedProxy> route = route(server, HttpMethod.GET, hostHeader, path);
        if (route.isEmpty()) throw new ConnectException("the chained proxy manager offers no route to " + dial.connect());
        IOException last = null;
        HealthLookups.NoPlace skipped = null; // (A route nothing was found out about: unless another tells.)
        for (ChainedProxy candidate : route) {
            ChainedProxy proxy = candidate == ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION ? null : candidate;
            Socket socket;
            try {
                socket = open(server, dial, proxy, deadline, limit, false, Alpn.ANY);
            } catch (SocketTimeoutException e) {
                throw skipped != null ? skipped : e;
            } catch (HealthLookups.NoPlace e) {
                skipped = e;
                continue;
            } catch (IOException e) {
                // The route failed: the next one, as a request's attempt fails over.
                last = e;
                continue;
            }
            try {
                return exchange(server, dial, path, hostHeader, proxy, socket);
            } finally {
                Tls.closeQuietly(socket);
            }
        }
        throw skipped != null ? skipped : last;
    }

    /**
     * A TCP check: a connection to the server (a tunnel through any chained proxy), past its TLS
     * for an {@code https} one; then, if given, {@code send} sent and the answer read until it
     * holds each of {@code receive}, in order, at most {@link #MAX_RECEIVE} bytes of it.
     *
     * @return null if it passed, else what the answer lacked
     * @throws IOException if there was no connection, or the answer was cut short
     */
    static String tcp(DefaultHttpProxyServer server, Dial dial, byte[] send, List<byte[]> receive, long deadline)
            throws IOException {
        return within(limit -> tcp(server, dial, send, receive, deadline, limit));
    }

    private static String tcp(DefaultHttpProxyServer server, Dial dial, byte[] send, List<byte[]> receive, long deadline,
            Limit limit) throws IOException {
        List<ChainedProxy> route = route(server, HttpMethod.GET, dial.named().hostHeader(), "/");
        if (route.isEmpty()) throw new ConnectException("the chained proxy manager offers no route to " + dial.connect());
        IOException last = null;
        HealthLookups.NoPlace skipped = null; // (A route nothing was found out about: unless another tells.)
        for (ChainedProxy candidate : route) {
            ChainedProxy proxy = candidate == ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION ? null : candidate;
            Socket socket;
            try {
                socket = open(server, dial, proxy, deadline, limit, true, Alpn.ANY);
            } catch (SocketTimeoutException e) {
                throw skipped != null ? skipped : e;
            } catch (HealthLookups.NoPlace e) {
                skipped = e;
                continue;
            } catch (IOException e) {
                last = e;
                continue;
            }
            try {
                if (send != null) {
                    OutputStream out = socket.getOutputStream();
                    out.write(send);
                    out.flush();
                }
                return receive.isEmpty() ? null : receive(socket, receive, deadline);
            } finally {
                Tls.closeQuietly(socket);
            }
        }
        throw skipped != null ? skipped : last;
    }

    /**
     * A gRPC check: {@code grpc.health.v1.Health/Check} for {@code serviceName} (the whole server
     * when null) over HTTP/2, on a connection as a TCP check's (a tunnel through any chained
     * proxy): with prior knowledge to an {@code h2c} server, else after TLS, offering ALPN {@code h2}
     * alone, which the server must choose. {@code :authority} is {@code authority}, else the named
     * server's.
     *
     * @return null if the server answered {@code SERVING} with {@code grpc-status} 0, else what it
     *     answered instead
     * @throws IOException if there was no connection, or no well-formed answer within the bounds
     */
    static String grpc(DefaultHttpProxyServer server, Dial dial, String serviceName, String authority, long deadline)
            throws IOException {
        return within(limit -> grpc(server, dial, serviceName, authority, deadline, limit));
    }

    private static String grpc(DefaultHttpProxyServer server, Dial dial, String serviceName, String authority,
            long deadline, Limit limit) throws IOException {
        if (!dial.connect().tls() && !dial.connect().h2c()) {
            throw new IllegalArgumentException("a gRPC health check needs HTTP/2: " + dial.connect());
        }
        String host = authority != null ? authority : dial.named().hostHeader();
        List<ChainedProxy> route = route(server, HttpMethod.POST, host, GRPC_CHECK_PATH);
        if (route.isEmpty()) throw new ConnectException("the chained proxy manager offers no route to " + dial.connect());
        IOException last = null;
        HealthLookups.NoPlace skipped = null; // (A route nothing was found out about: unless another tells.)
        for (ChainedProxy candidate : route) {
            ChainedProxy proxy = candidate == ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION ? null : candidate;
            Socket socket;
            try {
                socket = open(server, dial, proxy, deadline, limit, true, Alpn.H2);
            } catch (SocketTimeoutException e) {
                throw skipped != null ? skipped : e;
            } catch (HealthLookups.NoPlace e) {
                skipped = e;
                continue;
            } catch (IOException e) {
                last = e;
                continue;
            }
            try {
                // (Over TLS with the member: an h2c member's socket may be a TLS chained proxy's, whose ALPN is not its.)
                if (dial.connect().tls() && socket instanceof SSLSocket tls
                        && !"h2".equals(tls.getApplicationProtocol())) {
                    throw new IOException("the server did not choose HTTP/2 (ALPN h2) for a gRPC health check");
                }
                boolean tls = dial.connect().tls();
                String verdict = GrpcHealth.check(socket, host, tls ? "https" : "http", serviceName, deadline);
                // (Without TLS to the server it may be the proxy that answers.)
                return proxy == null || tls ? verdict : inOwnWords(verdict);
            } finally {
                Tls.closeQuietly(socket);
            }
        }
        throw skipped != null ? skipped : last;
    }

    /** What {@link GrpcHealth#check} said, without the texts of the peer that it quotes. */
    private static String inOwnWords(String verdict) {
        if (verdict == null) return null;
        if (verdict.startsWith("content-type ")) return "no gRPC content-type";
        int message = verdict.startsWith("grpc-status ") ? verdict.indexOf(':') : -1;
        return message < 0 ? verdict : verdict.substring(0, message);
    }

    /** Reads until the answer holds each block in order; null if it does, else why not. */
    private static String receive(Socket socket, List<byte[]> blocks, long deadline) throws IOException {
        InputStream in = socket.getInputStream();
        byte[] answer = new byte[MAX_RECEIVE];
        int length = 0;
        while (length < answer.length) {
            socket.setSoTimeout(remainingMillis(deadline));
            int n = in.read(answer, length, answer.length - length);
            if (n < 0) {
                return "the server closed the connection before its answer held what was expected (" + length
                        + " bytes)";
            }
            length += n;
            if (holds(answer, length, blocks)) return null;
        }
        return "the first " + MAX_RECEIVE + " bytes of the answer did not hold what was expected";
    }

    /** Whether the first {@code length} bytes of {@code answer} hold each block, each after the one before. */
    static boolean holds(byte[] answer, int length, List<byte[]> blocks) {
        int from = 0;
        for (byte[] block : blocks) {
            int at = indexOf(answer, from, length, block);
            if (at < 0) return false;
            from = at + block.length;
        }
        return true;
    }

    private static int indexOf(byte[] in, int from, int to, byte[] block) {
        for (int i = from; i + block.length <= to; i++) {
            if (Arrays.equals(in, i, i + block.length, block, 0, block.length)) return i;
        }
        return -1;
    }

    /** What TLS with a server offers to speak: what requests offer, or one protocol alone. */
    private enum Alpn { ANY, H2, HTTP_1_1 }

    /** What {@code get} is answered on {@code socket}, if that is a {@code 200} with at most {@code max} bytes. */
    private static byte[] body(Socket socket, HttpRequest get, int max) throws IOException {
        new HttpCodec.HttpWriter(new BufferedOutputStream(socket.getOutputStream(), 1024)).writeHead(get, false);
        HttpCodec.Limits limits = new HttpCodec.Limits(8192, MAX_HEAD, 8192, 100);
        ByteReader in = new ByteReader(socket.getInputStream(), 8192);
        HttpResponse response = HttpCodec.readResponse(in, limits);
        for (int interim = 0; response != null && response.status().code() / 100 == 1 && interim < 10; interim++) {
            response = HttpCodec.readResponse(in, limits);
        }
        if (response == null) throw new IOException("the server closed the connection before it answered");
        if (response.status().code() != 200) throw new IOException("status " + response.status().code());
        MessageBody body = new HttpCodec.BodyReader(in, Framing.forResponse(response, HttpMethod.GET), limits);
        byte[] bytes = new byte[max + 1];
        int length = 0;
        for (int n; length <= max && (n = body.read(bytes, length, bytes.length - length)) >= 0; ) length += n;
        if (length > max) throw new IOException("over " + max + " bytes");
        return java.util.Arrays.copyOf(bytes, length);
    }

    /** Ends the check's connection at the check's deadline: a server that answers a byte at a time has no more time. */
    static final class Limit implements AutoCloseable {
        private Tls.TimeLimit of;
        /** Whether a chained proxy was spoken to, which had its login by then. */
        private boolean proxied;

        void on(Socket plain, long deadline) {
            close(); // (of the route before)
            of = new Tls.TimeLimit(plain, Math.max(1, deadline - System.nanoTime()));
        }

        @Override
        public void close() {
            if (of != null) of.close();
        }
    }

    private static final String TIMED_OUT = "health check timed out";

    @FunctionalInterface
    interface Check<T> {
        T run(Limit limit) throws IOException;
    }

    /** What {@code check} says, or a timeout if its {@link Limit} has cut the connection by then, whatever it says. */
    static <T> T within(Check<T> check) throws IOException {
        try (Limit limit = new Limit()) {
            try {
                T result = check.run(limit);
                // (A connection that was cut may look like one the server closed.)
                if (limit.of != null) limit.of.kept(TIMED_OUT);
                return result;
            } catch (IOException e) {
                IOException failure = limit.of == null ? e : limit.of.failure(e, TIMED_OUT);
                throw limit.proxied ? inOwnWords(failure) : failure;
            }
        }
    }

    /**
     * {@code e}, or if its message or a cause's may quote what the peer sent, another without that: a chained proxy may
     * send back the login it was sent, and the admin listener shows why a check failed.
     */
    private static IOException inOwnWords(IOException e) {
        if (e instanceof SSLException) {
            return new SSLHandshakeException("no TLS: " + org.microproxy.ProxyFailure.TlsFailed.Reason.of(e).code());
        }
        for (Throwable t = e; t != null; t = t.getCause() == t ? null : t.getCause()) {
            if (t instanceof HttpParseException
                    || Http2Support.available() && t instanceof io.github.mahmoudimus.http2.Http2Exception) {
                return new java.net.ProtocolException("no valid answer");
            }
        }
        return e;
    }

    /** The routes the chained proxy manager gives a {@code method path} with {@code Host: hostHeader}; direct without one. */
    private static List<ChainedProxy> route(DefaultHttpProxyServer server, HttpMethod method, String hostHeader,
            String path) {
        // (Those of a reload, for what is checked before they are in use.)
        LiveSettings by = server.decisions.live();
        org.microproxy.ChainedProxyManager manager = (by != null ? by : server.live()).chainProxyManager;
        if (manager == null) return List.of(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
        HttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, method, path);
        request.headers().set(HttpHeaderNames.HOST, hostHeader);
        request.headers().set(HttpHeaderNames.USER_AGENT, USER_AGENT);
        Queue<ChainedProxy> queue = new ArrayDeque<>();
        // (No client's details: a check is the proxy's own.)
        manager.lookupChainedProxies(request, queue, new ClientDetails());
        List<ChainedProxy> route = new ArrayList<>(queue);
        return server.chainedProxyHealth == null ? route : server.chainedProxyHealth.order(route);
    }

    /**
     * A connection to the server, directly or through {@code proxy}: past the proxy's TLS, its
     * {@code CONNECT} or SOCKS handshake, the PROXY header, and the TLS with an {@code https}
     * server, if any; or, through an HTTP proxy to an {@code http} server and unless {@code
     * tunnel}, to the proxy itself. TLS offers {@code alpn}. A failure
     * here is the route's, which the next one takes over from.
     */
    private static Socket open(DefaultHttpProxyServer server, Dial dial, ChainedProxy proxy, long deadline, Limit limit,
            boolean tunnel, Alpn alpn) throws IOException {
        return open(server, dial, proxy, deadline, limit, tunnel, alpn, null);
    }

    /** As the other, but trusting an {@code https} server by {@code trust}, if that is not null. */
    private static Socket open(DefaultHttpProxyServer server, Dial dial, ChainedProxy proxy, long deadline, Limit limit,
            boolean tunnel, Alpn alpn, SSLContext trust) throws IOException {
        // (The server is the operator's own: exempt here, on this thread, for it alone.)
        return dial.scope().get().call(() -> openIn(server, dial, proxy, deadline, limit, tunnel, alpn, trust, false));
    }

    /** A chained proxy answered {@code CONNECT} with another status than a {@code 2xx}. */
    static final class Refused extends ConnectException {
        private static final long serialVersionUID = 1L;
        final int status;

        Refused(int status) {
            super("the chained proxy answered CONNECT with status " + status);
            this.status = status;
        }
    }

    /** With {@code only}, the tunnel is all that is wanted: nothing goes through it. */
    private static Socket openIn(DefaultHttpProxyServer server, Dial dial, ChainedProxy proxy, long deadline, Limit limit,
            boolean tunnel, Alpn alpn, SSLContext trust, boolean only) throws IOException {
        ReverseProxyMode target = dial.connect();
        HappyEyeballs.Addresses addresses;
        InetSocketAddress configured = proxy == null ? null : proxy.getChainedProxyAddress();
        if (proxy == null) {
            addresses = lookup(server, dial, false, target.host(), target.port(), deadline,
                    () -> server.resolve(target.host(), target.port()));
        } else {
            // The chained proxy resolves the server: its name and literal are judged here.
            server.destinations.checkDestination(target.hostAndPort(), true);
            if (configured == null) throw new ConnectException("chained proxy has no address");
            addresses = !configured.isUnresolved() ? server.resolveChainedProxy(configured)
                    : lookup(server, dial, true, configured.getHostString(), configured.getPort(), deadline,
                            () -> server.resolveChainedProxy(configured));
        }
        InetSocketAddress local = proxy != null && proxy.getLocalAddress() != null ? proxy.getLocalAddress()
                : server.localAddress;
        if (proxy == null) server.destinations.verifyConnect(addresses.first(), target.host());
        HappyEyeballs.Race race = race(server, addresses, target.host(), configured, local);
        Socket plain = race.connect(remainingMillis(deadline));
        InetSocketAddress remote = race.address();
        try {
            plain.setTcpNoDelay(true);
            plain.setSoTimeout(remainingMillis(deadline));
            limit.on(plain, deadline);
            Socket active = plain;
            limit.proxied |= proxy != null;
            if (proxy != null && proxy.requiresEncryption()) {
                SSLContext context = proxy.getSslContext();
                if (context == null) {
                    throw new ConnectException("chained proxy requires encryption but has no SSLContext");
                }
                boolean verify = proxy.verifiesHostName();
                if (!verify) SecurityWarnings.anyProxyName(server, configured);
                active = Tls.proxyHandshake(context, plain, configured, verify, server.tlsProtocols, s -> {
                            // (As a request offers it.)
                            if (spokenToInHttp2(server, proxy)) {
                                ClientConnection.offerAlpn(s, List.of(org.microproxy.ClientHello.H2, org.microproxy.ClientHello.HTTP_1_1));
                            }
                            proxy.configure(s, true);
                        }, remaining(deadline),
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
                // A plain http server's request goes to the proxy itself, in absolute form.
                if (plainHttp(target) && !tunnel) return active;
                HttpRequest connect = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.CONNECT,
                        target.hostAndPort());
                connect.headers().set(HttpHeaderNames.HOST, target.hostAndPort());
                proxyAuthorization(connect, proxy);
                int status;
                if (overHttp2(server, proxy, active)) {
                    try {
                        active = TunnelHttp2.through(active, connect);
                        status = 200;
                    } catch (TunnelHttp2.RefusedByProxy e) {
                        status = e.status;
                    }
                } else {
                    new HttpCodec.HttpWriter(new BufferedOutputStream(active.getOutputStream(), 1024))
                            .writeHead(connect, false);
                    status = TunnelDialer.readConnectResponse(active.getInputStream());
                }
                if (status / 100 != 2) {
                    throw new Refused(status);
                }
                active.setSoTimeout(remainingMillis(deadline));
            }
            if (only) return active;
            if (server.sendProxyProtocol && (proxy == null || type == ChainedProxyType.HTTP)) {
                OutputStream out = active.getOutputStream();
                // From the check's address to the connection's far end, as connectVia names a request's.
                out.write(ProxyProtocol.encodeV1((InetSocketAddress) plain.getLocalSocketAddress(), remote));
                out.flush();
            }
            if (target.tls()) active = serverTls(server, dial, active, deadline, alpn, trust);
            return active;
        } catch (IOException | RuntimeException e) {
            Tls.closeQuietly(plain);
            throw e;
        }
    }

    /**
     * What {@code lookup} finds for {@code host}: made here for a literal address, which nothing is
     * waited for, and else by {@link HealthLookups}, in the operator's scope of this thread.
     */
    private static HappyEyeballs.Addresses lookup(DefaultHttpProxyServer server, Dial dial, boolean chainedProxy, String host,
            int port, long deadline, HealthLookups.Lookup lookup) throws IOException {
        if (DestinationPolicy.parseLiteral(host) != null) return lookup.run();
        // (The operator's scope is the server's, by its port and by its name or address: a chained proxy on
        // another port is judged alike for every server, and looked up once.)
        String judgedFor = chainedProxy && port == dial.connect().port() ? dial.connect().host() : null;
        // (On another thread, which has to go by this one's settings: those of a reload are not in use yet.)
        LiveSettings by = server.decisions.live();
        Within settings = by == null ? Within.HERE : server.decisions.by(by);
        return server.healthLookups.resolve(new HealthLookups.Name(chainedProxy, host, port, judgedFor, by),
                () -> settings.and(dial.scope()).call(lookup::run), deadline);
    }

    /**
     * TLS with the server over {@code socket}, as requests have it: the MITM manager's context for
     * servers, else the JVM's default, and its socket settings ({@link
     * org.microproxy.MitmManager#configureServerSocket(SSLSocket)}: a check has no client's flow);
     * the dial's identity, else the named server's name, as SNI (unless SNI cannot carry it) and as
     * the name the certificate is checked against; offering ALPN {@code h2} and {@code http/1.1}
     * when HTTP/2 to servers is on, and nothing otherwise; {@code h2} alone, or nothing, if {@code offer} says so. With {@code trust}, that context, and nothing of the manager's.
     */
    private static SSLSocket serverTls(DefaultHttpProxyServer server, Dial dial, Socket socket, long deadline,
            Alpn offer, SSLContext trust) throws IOException {
        String[] alpn = offer == Alpn.H2 ? new String[] {"h2"} : offer == Alpn.HTTP_1_1 ? null
                : server.http2Origins != null ? new String[] {"h2", "http/1.1"} : null;
        String[] names = tlsNames(dial);
        String serverName = names[0];
        String verifyHost = names[1];
        org.microproxy.MitmManager manager = trust != null ? null : server.mitmManager;
        SSLSocket tls = Tls.clientHandshake(trust != null ? trust : tlsContext(server, dial.connect()), socket, verifyHost,
                dial.connect().port(), serverName, true, server.tlsProtocols, s -> {
                    if (alpn != null) {
                        SSLParameters params = s.getSSLParameters();
                        params.setApplicationProtocols(alpn);
                        s.setSSLParameters(params);
                    }
                    if (manager != null) manager.configureServerSocket(s);
                }, remaining(deadline), new TlsLog.Peer(logPrefix(server), "server", verifyHost));
        tls.setSoTimeout(remainingMillis(deadline));
        return tls;
    }

    /**
     * The TLS server name a check sends and the name it checks the certificate against, as a
     * request's are picked ({@code ClientConnection.serverTls}): the dial's identity's, each
     * defaulting to the named server's name, the second to the first.
     */
    static String[] tlsNames(Dial dial) {
        String name = dial.named().host();
        TlsServerIdentity identity = dial.identity();
        String serverName = identity != null && identity.serverName() != null ? identity.serverName() : name;
        String verifyHost = identity != null && identity.verificationHost() != null ? identity.verificationHost()
                : serverName;
        return new String[] {serverName, verifyHost};
    }

    /** Whether requests reach the chained proxy {@code proxy} over HTTP/2, if its TLS, where it has it, chooses that. */
    private static boolean spokenToInHttp2(DefaultHttpProxyServer server, ChainedProxy proxy) {
        return server.http2Proxies != null && proxy.getChainedProxyType() == ChainedProxyType.HTTP && proxy.http2();
    }

    /** Whether HTTP/2 is spoken on {@code socket}, a connection to {@code proxy}: its TLS chose it, or it is known to. */
    private static boolean overHttp2(DefaultHttpProxyServer server, ChainedProxy proxy, Socket socket) {
        return spokenToInHttp2(server, proxy) && (!(socket instanceof SSLSocket tls)
                || org.microproxy.ClientHello.H2.equals(tls.getApplicationProtocol()));
    }

    /** Sends {@code GET path} on {@code socket}, open to the server (or an HTTP proxy, see {@link #open}). */
    private static int exchange(DefaultHttpProxyServer server, Dial dial, String path, String hostHeader, ChainedProxy proxy, Socket socket)
            throws IOException {
        ReverseProxyMode target = dial.connect();
        if (proxy != null && proxy.getChainedProxyType() == ChainedProxyType.HTTP && plainHttp(target)) {
            // (The absolute form names where the connection goes, as a request's does.)
            HttpRequest get = request(hostHeader, "http://" + target.hostHeader() + path);
            proxyAuthorization(get, proxy);
            if (overHttp2(server, proxy, socket)) {
                // (The server's name is the authority, as a request to a proxy has it.)
                return h2(socket, target.hostHeader(), path, "http", TunnelHttp2.ownFields(get));
            }
            return http1(socket, get);
        }
        if (target.h2c()) return h2(socket, hostHeader, path, "http");
        if (socket instanceof SSLSocket tls && "h2".equals(tls.getApplicationProtocol())) {
            return h2(socket, hostHeader, path, "https");
        }
        return http1(socket, request(hostHeader, path));
    }

    /** A check's {@code GET} of {@code uri} with {@code Host: hostHeader}, over HTTP/1.1, and nothing else. */
    private static HttpRequest request(String hostHeader, String uri) {
        HttpRequest get = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, uri);
        get.headers().set(HttpHeaderNames.HOST, hostHeader);
        get.headers().set(HttpHeaderNames.USER_AGENT, USER_AGENT);
        get.headers().set("Accept", "*/*");
        get.headers().set(HttpHeaderNames.CONNECTION, "close");
        return get;
    }

    /** {@code get} over HTTP/1.1 on {@code socket}; the status of the answer. */
    static int http1(Socket socket, HttpRequest get) throws IOException {
        new HttpCodec.HttpWriter(new BufferedOutputStream(socket.getOutputStream(), 1024)).writeHead(get, false);
        InputStream in = new BufferedInputStream(socket.getInputStream(), 1024);
        int[] budget = {MAX_HEAD};
        while (true) {
            String line = readLine(in, budget);
            // "HTTP/1.x NNN reason": an interim 1xx answer is followed by the final one.
            if (!line.startsWith("HTTP/1.") || line.length() < 12 || !digit(line.charAt(7)) || line.charAt(8) != ' ') {
                throw new IOException("not an HTTP/1 answer");
            }
            int status;
            try {
                status = Integer.parseInt(line.substring(9, 12));
            } catch (NumberFormatException e) {
                throw new IOException("not an HTTP/1 status line");
            }
            if (status < 100 || line.length() > 12 && line.charAt(12) != ' ' || !reasonPhrase(line, 13)) {
                throw new IOException("not an HTTP/1 status line");
            }
            // (The whole head, through its blank line and within the budget, before its status counts.)
            String field;
            boolean afterField = false;
            while (!(field = readLine(in, budget)).isEmpty()) {
                // (A folded line goes on the field before it, as the proxy reads a response's: RFC 9112
                // section 5.2's obs-fold, which a server may still send.)
                boolean folded = field.charAt(0) == ' ' || field.charAt(0) == '\t';
                if (folded ? !afterField || !fieldValue(field, 0) : !fieldLine(field)) {
                    throw new IOException("not an HTTP/1 header field line");
                }
                afterField = true;
            }
            if (status >= 200 || status == 101) return status;
        }
    }

    /**
     * Whether {@code line} is a header field line: a name of token characters, a colon, and a value
     * of visible characters, spaces and tabs (RFC 9112 section 5; no line folding, no control
     * characters).
     */
    static boolean fieldLine(String line) {
        int colon = line.indexOf(':');
        if (colon <= 0) return false;
        for (int i = 0; i < colon; i++) {
            char c = line.charAt(i);
            if (c <= 0x20 || c >= 0x7f || "\"(),/:;<=>?@[\\]{}".indexOf(c) >= 0) return false;
        }
        return fieldValue(line, colon + 1);
    }

    /** Whether {@code line} from {@code from} is of a field's value: VCHAR, obs-text, SP and HTAB. */
    private static boolean fieldValue(String line, int from) {
        for (int i = from; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c != '\t' && (c < 0x20 || c == 0x7f)) return false;
        }
        return true;
    }

    /** Whether {@code line} from {@code from} is a reason phrase: HTAB, SP, VCHAR and obs-text (RFC 9112 section 4). */
    private static boolean reasonPhrase(String line, int from) {
        return fieldValue(line, from);
    }

    private static boolean digit(char c) {
        return c >= '0' && c <= '9';
    }

    /** A line without its CRLF, its LF included in what is left of {@code budget[0]} bytes. */
    private static String readLine(InputStream in, int[] budget) throws IOException {
        StringBuilder sb = new StringBuilder();
        int c;
        while ((c = in.read()) >= 0) {
            if (--budget[0] < 0) throw new IOException("the answer's head is longer than " + MAX_HEAD + " bytes");
            if (c == '\n') {
                int n = sb.length();
                return n > 0 && sb.charAt(n - 1) == '\r' ? sb.substring(0, n - 1) : sb.toString();
            }
            sb.append((char) c);
        }
        throw new IOException("the server closed the connection before it answered");
    }

    /**
     * {@code GET path} over HTTP/2 on {@code socket}: with prior knowledge ({@code scheme} {@code
     * http}), or after TLS chose {@code h2} ({@code https}); the status of the answer. It is sent once
     * the peer's SETTINGS allow a stream, and a GOAWAY that lets it go on does not end it. Frames are
     * read one at a time, no larger than HTTP/2's default largest, until the answer's head.
     */
    static int h2(Socket socket, String authority, String path, String scheme) throws IOException {
        return h2(socket, authority, path, scheme, List.of(new HeaderField("user-agent", USER_AGENT)));
    }

    /** {@link #h2(Socket, String, String, String)}, with {@code fields} after the request's own. */
    private static int h2(Socket socket, String authority, String path, String scheme, List<HeaderField> fields) throws IOException {
        OutputStream os = new BufferedOutputStream(socket.getOutputStream(), 4096);
        FrameWriter writer = new FrameWriter(os);
        FrameReader reader = new FrameReader(new BufferedInputStream(socket.getInputStream(), 16_384));
        HpackDecoder decoder = new HpackDecoder();
        writer.writeClientPreface();
        writer.writeSettings(Map.of());
        List<HeaderField> request = new ArrayList<>(List.of(new HeaderField(":method", "GET"),
                new HeaderField(":scheme", scheme), new HeaderField(":authority", authority),
                new HeaderField(":path", path)));
        request.addAll(fields);
        HpackEncoder encoder = new HpackEncoder();
        writer.flush();
        boolean sent = false;
        boolean settings = false; // (Whether the peer's first came: they allow streams unless they say otherwise.)
        try {
            while (true) {
                Frame frame = reader.readFrame();
                if (frame == null) throw new IOException("the server closed the connection before it answered");
                switch (frame) {
                    case Frame.Settings s when !s.ack() -> {
                        Long table = s.values().get(Http2Settings.HEADER_TABLE_SIZE);
                        if (table != null) encoder.setMaxHeaderTableSize(table);
                        writer.writeSettingsAck();
                        if (!sent && s.values().getOrDefault(Http2Settings.MAX_CONCURRENT_STREAMS, settings ? 0L : 1L) != 0) {
                            writer.writeHeaders(1, encoder.encode(request), true);
                            sent = true;
                        }
                        settings = true;
                        writer.flush();
                    }
                    case Frame.Ping p when !p.ack() -> {
                        writer.writePing(true, p.opaqueData());
                        writer.flush();
                    }
                    case Frame.Headers h when h.streamId() == 1 -> {
                        int status = status(decoder.decode(1, h.fieldBlock()));
                        if (status >= 200) return status;
                    }
                    case Frame.RstStream r when r.streamId() == 1 ->
                        throw new IOException("the server reset the stream (" + ErrorCode.forCode(r.errorCode()) + ")");
                    case Frame.GoAway g when g.lastStreamId() < 1 -> throw new IOException("the server sent GOAWAY ("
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

    static int remainingMillis(long deadline) throws SocketTimeoutException {
        return remainingMillis(deadline, System.nanoTime());
    }

    /**
     * The milliseconds from {@code now} to {@code deadline}, rounded up: a socket timeout of 0 would
     * be none, and less than a millisecond left is still time.
     *
     * @throws SocketTimeoutException if the deadline has passed
     */
    static int remainingMillis(long deadline, long now) throws SocketTimeoutException {
        long nanos = deadline - now;
        if (nanos <= 0) throw new SocketTimeoutException(TIMED_OUT);
        long millis = nanos / 1_000_000 + (nanos % 1_000_000 == 0 ? 0 : 1);
        return (int) Math.min(Integer.MAX_VALUE, millis);
    }

    private static SSLContext tlsContext(DefaultHttpProxyServer server, ReverseProxyMode target) throws IOException {
        try {
            return server.mitmManager != null ? server.mitmManager.serverSslContext(target.host(), target.port())
                    : SSLContext.getDefault();
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("default TLS context unavailable", e);
        }
    }
}
