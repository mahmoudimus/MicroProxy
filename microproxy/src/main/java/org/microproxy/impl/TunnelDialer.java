package org.microproxy.impl;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.Locale;
import java.util.function.Consumer;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.X509TrustManager;
import org.microproxy.AgentOptions;
import org.microproxy.tls.SslContexts;

/**
 * Opens the connections an agent's tunnels run on ({@link TunnelAgent}): TCP to a relay, then TLS
 * as a client with the agent's {@linkplain AgentOptions#trust() TLS context} (the JVM's default
 * without one), the relay's host as SNI, ALPN {@code http/1.1} and HTTPS endpoint identification,
 * so a relay must present a certificate valid for the host its URI names. With {@link
 * AgentOptions#clientKeyMaterial()} it presents that client certificate whenever the relay asks for
 * one ({@link TunnelTls#agentContext}), and checks the relay with the trust of the agent's context.
 * An {@code http://} relay
 * (allowed only by {@link AgentOptions#allowPlaintextForTests()}) gets the TCP connection alone.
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

    private final SSLContext context;

    /**
     * @param options the agent's options, whose {@link AgentOptions#trust()} is the TLS context,
     *     and whose {@link AgentOptions#clientKeyMaterial()} is the client certificate
     * @throws IllegalStateException if there is no TLS context of the agent's and the JVM has no
     *     default, or the trust of the context cannot be combined with a client certificate
     */
    TunnelDialer(AgentOptions options) {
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
    }

    /**
     * Connects to {@code relay} and, for {@code https}, completes the TLS handshake.
     *
     * @param relay the relay
     * @param connectTimeoutMillis how long the TCP connection may take; 0 for no limit
     * @param handshakeTimeout how long the TLS handshake may take; zero for no limit
     * @param opening given the TCP socket before it connects, so that a stop can close it meanwhile
     * @return the connection, TLS for {@code https}, ready for the upgrade
     * @throws IOException if the connection or the TLS handshake fails (the socket is closed)
     */
    Socket dial(Relay relay, int connectTimeoutMillis, Duration handshakeTimeout, Consumer<Socket> opening)
            throws IOException {
        Socket plain = new Socket();
        opening.accept(plain);
        try {
            plain.setTcpNoDelay(true);
            plain.connect(new InetSocketAddress(relay.host(), relay.port()), Math.max(0, connectTimeoutMillis));
            if (!relay.tls()) return plain;
            return Tls.clientHandshake(context, plain, relay.host(), relay.port(), true, null, s -> {
                SSLParameters params = s.getSSLParameters();
                params.setApplicationProtocols(new String[] {"http/1.1"});
                s.setSSLParameters(params);
            }, handshakeTimeout, new TlsLog.Peer("[tunnel " + relay + "] ", "relay", relay.host()));
        } catch (IOException | RuntimeException e) {
            Tls.closeQuietly(plain);
            throw e;
        }
    }
}
