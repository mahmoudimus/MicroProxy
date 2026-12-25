package org.microproxy.impl;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ProtocolException;
import java.net.Socket;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.Base64;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.X509TrustManager;
import org.microproxy.AgentOptions;
import org.microproxy.DefaultHostResolver;
import org.microproxy.NoProxyRules;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.tls.SslContexts;

/**
 * Opens the connections an agent's tunnels run on ({@link TunnelAgent}): TCP to a relay, then TLS
 * as a client with the agent's {@linkplain AgentOptions#trust() TLS context} (the JVM's default
 * without one), the relay's host as SNI, ALPN {@code http/1.1} (with {@link AgentOptions#http2()}
 * {@code h2} before it) and HTTPS endpoint identification,
 * so a relay must present a certificate valid for the host its URI names. With {@link
 * AgentOptions#clientKeyMaterial()} it presents that client certificate whenever the relay asks for
 * one ({@link TunnelTls#agentContext}), and checks the relay with the trust of the agent's context.
 * An {@code http://} relay
 * (allowed only by {@link AgentOptions#allowPlaintextForTests()}) gets the TCP connection alone.
 *
 * <p>With an outbound proxy ({@link AgentOptions#via()}), the TCP connection goes to the proxy
 * instead (TLS to it too for an {@code https://} proxy), which is asked for a tunnel with {@code
 * CONNECT host:port} and {@code Proxy-Authorization: Basic} when the proxy URI has credentials; the
 * relay's TLS then runs inside that tunnel, so the relay is checked as on a direct dial and the
 * proxy sees neither the token nor the requests. A relay whose host and port {@link
 * AgentOptions#noProxy()} matches is dialed directly. The proxy's answer is read one byte at a time
 * ({@link TunnelHandshake#readHead}), so the relay's first TLS byte stays in the stream; any answer
 * but {@code 2xx}, or one that is not HTTP/1, is a {@link ProxyRefusedException}. ({@code
 * ClientConnection} has a {@code CONNECT} writer for chained proxies, but it is part of a client
 * connection's exchange; this one stands alone, and the {@code upstream_proxy} settings, which are
 * for the requests the agent forwards, do not apply here.)
 *
 * <p>It is the one place an agent makes its sockets: a client certificate or a way out through an
 * outbound proxy changes this class and leaves the agent's loop as it is. The upgrade that follows
 * ({@link TunnelHandshake}) is the agent's.
 */
final class TunnelDialer {

    /**
     * A relay as the agent dials it.
     *
     * @param uri the relay's URI, as configured
     * @param host the host to connect to, an IPv6 address without its brackets
     * @param port the port, the scheme's default when the URI names none
     * @param tls whether the connection is TLS ({@code https})
     * @param hostHeader the upgrade's {@code Host}: the URI's authority
     * @param path the upgrade path: the URI's path, or {@link TunnelHandshake#PATH} when it is empty or {@code /}
     */
    record Relay(URI uri, String host, int port, boolean tls, String hostHeader, String path) {

        /** The relay {@code uri} names, which {@link AgentOptions.Builder#relays} has checked. */
        static Relay of(URI uri) {
            boolean tls = "https".equals(uri.getScheme().toLowerCase(Locale.ROOT));
            String host = uri.getHost();
            if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length() - 1);
            int port = uri.getPort() >= 0 ? uri.getPort() : tls ? 443 : 80;
            String path = uri.getRawPath();
            if (path == null || path.isEmpty() || path.equals("/")) path = TunnelHandshake.PATH;
            return new Relay(uri, host, port, tls, uri.getRawAuthority(), path);
        }

        @Override
        public String toString() {
            return uri.toString();
        }
    }

    /** The most bytes of the proxy's answer to {@code CONNECT} read, interim heads included. */
    static final int MAX_PROXY_HEAD_BYTES = 16384;

    /** How every head of the proxy's answer to {@code CONNECT} starts. */
    private static final byte[] HTTP1 = "HTTP/1.".getBytes(StandardCharsets.ISO_8859_1);

    private static final String NOT_HTTP = "the proxy did not answer CONNECT with an HTTP/1 status line";

    /**
     * An outbound proxy as the agent dials it ({@link AgentOptions#via()}).
     *
     * @param host the host to connect to, an IPv6 address without its brackets
     * @param port the port, the scheme's default when the URI names none
     * @param tls whether the connection to the proxy is TLS ({@code https})
     * @param authorization the {@code Proxy-Authorization} value, or null without credentials
     * @param display the proxy's URI with its credentials, if any, replaced by {@code ***}
     */
    record Via(String host, int port, boolean tls, String authorization, String display) {

        /** The proxy {@code uri} names, which {@link AgentOptions.Builder#via} has checked. */
        static Via of(URI uri) {
            boolean tls = "https".equals(uri.getScheme().toLowerCase(Locale.ROOT));
            String host = uri.getHost();
            if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length() - 1);
            int port = uri.getPort() >= 0 ? uri.getPort() : tls ? 443 : 80;
            String info = uri.getRawUserInfo();
            String authorization = null;
            String display = uri.getScheme() + "://" + uri.getRawAuthority();
            if (info != null) {
                int colon = info.indexOf(':');
                String user = decode(colon >= 0 ? info.substring(0, colon) : info);
                String password = colon >= 0 ? decode(info.substring(colon + 1)) : "";
                authorization = "Basic " + Base64.getEncoder().encodeToString(
                        (user + ":" + password).getBytes(StandardCharsets.UTF_8));
                display = display.replace(info + "@", "***@");
            }
            return new Via(host, port, tls, authorization, display);
        }

        private static String decode(String s) {
            return URLDecoder.decode(s.replace("+", "%2B"), StandardCharsets.UTF_8);
        }

        /** The proxy, its credentials masked: never the password. */
        @Override
        public String toString() {
            return display;
        }
    }

    /**
     * The proxy did not open a tunnel to the relay: it answered {@code CONNECT} with a status other
     * than {@code 2xx} ({@code 407} when it wants other credentials), or it answered, but not in
     * HTTP/1 (a SOCKS or SSH port, say), or with heads too long. A proxy that closes the connection
     * or stays silent is an ordinary {@link IOException}.
     */
    static final class ProxyRefusedException extends IOException {
        private static final long serialVersionUID = 1L;

        private final int status;

        ProxyRefusedException(Via via, String authority, int status) {
            super("proxy " + via + " answered CONNECT " + authority + " with status " + status);
            this.status = status;
        }

        /** The proxy's answer to {@code CONNECT authority} is not HTTP/1: {@code why} says how. */
        ProxyRefusedException(Via via, String authority, ProtocolException why) {
            super("proxy " + via + " gave no HTTP/1 answer to CONNECT " + authority + ": " + why.getMessage());
            this.status = 0;
        }

        /** The status the proxy answered with; 0 when its answer was not HTTP/1. */
        int status() {
            return status;
        }
    }

    private static final DefaultHostResolver RELAYS = new DefaultHostResolver();

    private final SSLContext context;
    /** Connects to the addresses of a relay, or of the proxy, which the system looks up: they are the operator's. */
    private final HappyEyeballs happyEyeballs;
    /** What is offered to a relay in TLS (ALPN). */
    private final String[] protocols;
    /** The outbound proxy, or null to dial every relay directly. */
    private final Via via;
    private final NoProxyRules noProxy;
    /** The TLS context for an {@code https://} proxy; null when there is none. */
    private final SSLContext viaContext;

    /**
     * @param options the agent's options, whose {@link AgentOptions#trust()} is the TLS context,
     *     whose {@link AgentOptions#clientKeyMaterial()} is the client certificate, and whose
     *     {@link AgentOptions#via()} is the way out, if any
     * @throws IllegalStateException if there is no TLS context of the agent's and the JVM has no
     *     default, or the trust of the context cannot be combined with a client certificate
     */
    TunnelDialer(AgentOptions options, HappyEyeballs happyEyeballs) {
        this.happyEyeballs = happyEyeballs;
        SSLContext trust = options.trust();
        if (trust == null) {
            try {
                trust = SSLContext.getDefault();
            } catch (NoSuchAlgorithmException e) {
                throw new IllegalStateException("an agent dials its relays with TLS, but the JVM has no default"
                        + " TLS context; give it one (AgentOptions.Builder.trust)", e);
            }
        }
        if (options.clientKeyMaterial() != null) {
            X509TrustManager relays = SslContexts.trustManagerOf(trust);
            if (relays == null && options.trust() == null) {
                throw new IllegalStateException("the JVM's default TLS context was set by the application"
                        + " (SSLContext.setDefault), and its trust cannot be read to combine with the agent's client"
                        + " certificate (AgentOptions.Builder.clientKeyMaterial); give the agent a context"
                        + " (AgentOptions.Builder.trust) made by SslContexts");
            }
            if (relays == null) {
                // AgentOptions.build refuses such a context of the agent's own.
                throw new IllegalStateException("the trust of the agent's TLS context cannot be combined with its client"
                        + " certificate (AgentOptions.Builder.clientKeyMaterial)");
            }
            trust = TunnelTls.agentContext(options.clientKeyMaterial(), relays);
        }
        this.context = trust;
        this.protocols = options.http2() ? new String[] {"h2", "http/1.1"} : new String[] {"http/1.1"};
        this.via = options.via() == null ? null : Via.of(options.via());
        this.noProxy = options.noProxy();
        this.viaContext = via != null && via.tls() ? viaContext(options.viaTrust()) : null;
    }

    /** The TLS context for an {@code https://} proxy: {@code given}, or the JVM's default. */
    private static SSLContext viaContext(SSLContext given) {
        if (given != null) return given;
        try {
            return SSLContext.getDefault();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("the agent's proxy is https://, but the JVM has no default TLS"
                    + " context; give it one (AgentOptions.Builder.viaTrust)", e);
        }
    }

    /** The proxy {@code relay} is dialed through, or null to dial it directly. */
    Via viaFor(Relay relay) {
        return via == null || noProxy.matches(relay.host(), relay.port()) ? null : via;
    }

    /**
     * Connects to {@code relay}, through the agent's proxy unless the relay bypasses it, and, for
     * {@code https}, completes the TLS handshake with the relay.
     *
     * @param relay the relay
     * @param connectTimeoutMillis how long the TCP connection may take, whatever number of the
     *     name's addresses it tries; 0 for no limit
     * @param handshakeTimeout how long each TLS handshake may take; zero for no limit. It also
     *     bounds the proxy's answer to {@code CONNECT} ({@link #answerNanos})
     * @param opening given each TCP socket before it connects, so that a stop can close it meanwhile;
     *     on any thread
     * @return the connection, TLS for {@code https}, ready for the upgrade
     * @throws ProxyRefusedException if the proxy answers {@code CONNECT} with a status other than
     *     {@code 2xx}, or not in HTTP/1
     * @throws IOException if the connection, the proxy's tunnel or a TLS handshake fails (the
     *     socket is closed)
     */
    Socket dial(Relay relay, int connectTimeoutMillis, Duration handshakeTimeout, Consumer<Socket> opening)
            throws IOException {
        Via through = viaFor(relay);
        Socket plain = connect(through == null ? relay.host() : through.host(),
                through == null ? relay.port() : through.port(), Math.max(0, connectTimeoutMillis), opening);
        try {
            Socket carrier = through == null ? plain
                    : tunnel(through, relay, plain, connectTimeoutMillis, handshakeTimeout);
            if (!relay.tls()) return carrier;
            return Tls.clientHandshake(context, carrier, relay.host(), relay.port(), true, null, s -> {
                SSLParameters params = s.getSSLParameters();
                params.setApplicationProtocols(protocols);
                s.setSSLParameters(params);
            }, handshakeTimeout, new TlsLog.Peer("[tunnel " + relay + "] ", "relay", relay.host()));
        } catch (IOException | RuntimeException e) {
            Tls.closeQuietly(plain);
            throw e;
        }
    }

    private Socket connect(String host, int port, int timeoutMillis, Consumer<Socket> opening) throws IOException {
        HappyEyeballs.Addresses addresses = HappyEyeballs.Addresses.of(host, port,
                RELAYS.resolveAll(host, port));
        return happyEyeballs.race(addresses, new HappyEyeballs.Dial() {
            @Override
            public Socket open() throws IOException {
                Socket socket = new Socket();
                opening.accept(socket);
                socket.setTcpNoDelay(true);
                return socket;
            }

            @Override
            public void judge(InetSocketAddress address) {
                // (The operator's own destination, as its first address is.)
            }
        }, () -> false).connect(timeoutMillis);
    }

    /**
     * Over {@code plain}, connected to the proxy {@code through}: TLS to the proxy for an {@code
     * https://} one, then {@code CONNECT} to {@code relay}. On return the proxy has answered
     * {@code 2xx} and the next byte from the returned socket is the relay's.
     */
    private Socket tunnel(Via through, Relay relay, Socket plain, int connectTimeoutMillis, Duration handshakeTimeout)
            throws IOException {
        String prefix = "[tunnel " + relay + "] ";
        Socket socket = plain;
        if (through.tls()) {
            socket = Tls.clientHandshake(viaContext, plain, through.host(), through.port(), true, null, s -> {
                SSLParameters params = s.getSSLParameters();
                params.setApplicationProtocols(new String[] {"http/1.1"});
                s.setSSLParameters(params);
            }, handshakeTimeout, new TlsLog.Peer(prefix, "proxy", through.host()));
        }
        int previous = socket.getSoTimeout();
        long nanos = answerNanos(handshakeTimeout, connectTimeoutMillis);
        int timeout = socketMillis(nanos);
        socket.setSoTimeout(timeout);
        String authority = authority(relay);
        int status;
        try (Tls.TimeLimit limit = new Tls.TimeLimit(plain, nanos)) {
            try {
                writeConnect(socket.getOutputStream(), authority, through.authorization());
                status = readConnectResponse(socket.getInputStream());
                limit.kept("the proxy did not answer CONNECT within " + timeout + " ms");
            } catch (ProtocolException e) {
                throw new ProxyRefusedException(through, authority, e);
            } catch (IOException e) {
                throw limit.failure(e, "the proxy did not answer CONNECT within " + timeout + " ms");
            }
        }
        if (status / 100 != 2) throw new ProxyRefusedException(through, authority, status);
        socket.setSoTimeout(previous);
        return socket;
    }

    /**
     * How long an answer may take: {@code handshakeTimeout}, or without one {@code
     * connectTimeoutMillis}, or without either as long as connecting does by default.
     */
    static long answerNanos(Duration handshakeTimeout, int connectTimeoutMillis) {
        return handshakeTimeout.isPositive() ? ByteReader.nanos(handshakeTimeout)
                : TimeUnit.MILLISECONDS.toNanos(connectTimeoutMillis > 0 ? connectTimeoutMillis
                        : DefaultHttpProxyServerBootstrap.CONNECT_TIMEOUT_MILLIS);
    }

    /** {@code nanos} as a socket's timeout, rounded up: less than a millisecond is not none. */
    static int socketMillis(long nanos) {
        return (int) Math.min(Integer.MAX_VALUE, nanos / 1_000_000 + (nanos % 1_000_000 == 0 ? 0 : 1));
    }

    /** {@code host:port} of {@code relay}, an IPv6 address in brackets: the {@code CONNECT} target. */
    static String authority(Relay relay) {
        String host = relay.host().indexOf(':') >= 0 ? "[" + relay.host() + "]" : relay.host();
        return host + ":" + relay.port();
    }

    /** Writes {@code CONNECT authority} with {@code Host} and, if not null, {@code Proxy-Authorization}, and flushes it. */
    static void writeConnect(OutputStream out, String authority, String authorization) throws IOException {
        StringBuilder sb = new StringBuilder(160)
                .append("CONNECT ").append(authority).append(" HTTP/1.1\r\n")
                .append("Host: ").append(authority).append("\r\n");
        if (authorization != null) sb.append("Proxy-Authorization: ").append(authorization).append("\r\n");
        sb.append("\r\n");
        out.write(sb.toString().getBytes(StandardCharsets.ISO_8859_1));
        out.flush();
    }

    /**
     * Reads the proxy's answer to {@code CONNECT}, consuming exactly its head (and the heads of
     * interim {@code 1xx} answers before it, which are skipped), and returns its status. A body
     * that comes with a refusal is not read. Each head must start with {@code HTTP/1.}, checked
     * byte by byte, so a server that speaks first in another protocol and then waits (an SSH
     * banner) fails at its first byte rather than at the read timeout.
     *
     * @throws ProtocolException if a status line is not {@code HTTP/1.x nnn}, or the heads are
     *     too long
     * @throws EOFException if the connection ends first
     */
    static int readConnectResponse(InputStream in) throws IOException {
        int remaining = MAX_PROXY_HEAD_BYTES;
        while (true) {
            if (remaining < 4 + HTTP1.length) throw new ProtocolException("the proxy's answer to CONNECT is too long");
            for (byte expected : HTTP1) {
                int b = in.read();
                if (b < 0) throw new EOFException("connection closed before the proxy's answer to CONNECT");
                if (b != expected) throw new ProtocolException(NOT_HTTP);
            }
            byte[] rest;
            try {
                rest = TunnelHandshake.readHead(in, remaining - HTTP1.length, HttpResponseStatus.BAD_GATEWAY);
            } catch (HttpParseException e) {
                throw new ProtocolException("the proxy's answer to CONNECT is too long");
            }
            byte[] head = new byte[HTTP1.length + rest.length];
            System.arraycopy(HTTP1, 0, head, 0, HTTP1.length);
            System.arraycopy(rest, 0, head, HTTP1.length, rest.length);
            remaining -= head.length;
            int status = status(head);
            // Interim answers (100, 103) come before the real one; a 101 is no answer to CONNECT.
            if (status / 100 == 1 && status != 101) continue;
            return status;
        }
    }

    /** The status of a head's {@code HTTP/1.0} or {@code HTTP/1.1} status line. */
    private static int status(byte[] head) throws ProtocolException {
        // "HTTP/1.x nnn", then a space and a reason, or the line's end.
        if (head.length < 14 || !new String(head, 0, 7, StandardCharsets.ISO_8859_1).equals("HTTP/1.")
                || (head[7] != '0' && head[7] != '1') || head[8] != ' '
                || (head[12] != ' ' && head[12] != '\r')) {
            throw new ProtocolException(NOT_HTTP);
        }
        int status = 0;
        for (int i = 9; i < 12; i++) {
            int c = head[i];
            if (c < '0' || c > '9') throw new ProtocolException(NOT_HTTP);
            status = status * 10 + (c - '0');
        }
        if (status < 100) throw new ProtocolException(NOT_HTTP);
        return status;
    }
}
