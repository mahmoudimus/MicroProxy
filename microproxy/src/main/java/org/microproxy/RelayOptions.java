package org.microproxy;

import java.time.Duration;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Makes the proxy a relay for reverse tunnels ({@link HttpProxyServerBootstrap#withRelay}): agents
 * next to backends that accept no inbound connections dial out to the relay, and the relay sends
 * its users' requests back down those connections. An agent opens TLS to the relay and asks to
 * upgrade:
 *
 * <pre>
 * GET /.well-known/microproxy-tunnel HTTP/1.1
 * Host: relay.example.com
 * Connection: Upgrade
 * Upgrade: microproxy-tunnel/1
 * Authorization: Bearer &lt;token&gt;
 * MicroProxy-Backend: notebooks
 * </pre>
 *
 * <p>The relay asks its {@link Builder#authenticator authenticator}, answers {@code 101 Switching
 * Protocols}, and from then on is the HTTP/2 client on that connection: it opens a stream for each
 * user request routed to the backend. A user request for a backend without a connected agent is
 * answered {@code 503} ({@link ProxyFailure.NoTunnelAgent}, response flag {@code UH}).
 *
 * <pre>{@code
 * MicroProxy.bootstrap()
 *         .withSslContextSource(new KeyStoreSslContextSource(Path.of("relay.p12"), password))
 *         .withRelay(RelayOptions.builder()
 *                 .authenticator(TunnelTokens.fromFile(Path.of("tunnel-tokens")))
 *                 .defaultBackend("notebooks")
 *                 .build())
 *         .start();
 * }</pre>
 *
 * <p>Starting fails when the relay has no TLS for its agents (neither {@link Builder#tls} nor the
 * listener's {@link HttpProxyServerBootstrap#withSslContextSource}) unless {@link
 * Builder#allowPlaintextForTests} is set, when the {@link #keepaliveInterval()} is not below the
 * {@linkplain HttpProxyServerBootstrap#withIdleConnectionTimeout idle timeout}, without the
 * {@code http2-codec} module, and with SOCKS, transparent mode or a {@linkplain
 * HttpProxyServerBootstrap#withReverseProxy reverse proxy} upstream, which a relay has no use for.
 *
 * <p>Instances are immutable and thread-safe.
 */
public final class RelayOptions {

    /** The path agents ask to upgrade at, unless {@link Builder#tunnelPath} names another. */
    public static final String DEFAULT_TUNNEL_PATH = "/.well-known/microproxy-tunnel";

    /** One or more {@code /segment}s of RFC 3986 path characters ({@code pchar}). */
    private static final Pattern PATH = Pattern.compile("(?:/[A-Za-z0-9\\-._~!$&'()*+,;=:@%]+)+");

    private final int tunnelPort;
    private final String tunnelPath;
    private final SslContextSource tls;
    private final TunnelAuthenticator authenticator;
    private final boolean allowPlaintextForTests;
    private final Duration keepaliveInterval;
    private final Duration pingAckTimeout;
    private final int maxUpgradeAttemptsPerAddress;
    private final String defaultBackend;

    private RelayOptions(Builder b) {
        tunnelPort = b.tunnelPort;
        tunnelPath = b.tunnelPath;
        tls = b.tls;
        authenticator = b.authenticator;
        allowPlaintextForTests = b.allowPlaintextForTests;
        keepaliveInterval = b.keepaliveInterval;
        pingAckTimeout = b.pingAckTimeout;
        maxUpgradeAttemptsPerAddress = b.maxUpgradeAttemptsPerAddress;
        defaultBackend = b.defaultBackend;
    }

    /**
     * Starts a builder with the default settings. {@link Builder#authenticator} has no default.
     *
     * @return a new builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Starts a builder initialized with these settings.
     *
     * @return a new builder initialized with these settings
     */
    public Builder toBuilder() {
        Builder b = new Builder();
        b.tunnelPort = tunnelPort;
        b.tunnelPath = tunnelPath;
        b.tls = tls;
        b.authenticator = authenticator;
        b.allowPlaintextForTests = allowPlaintextForTests;
        b.keepaliveInterval = keepaliveInterval;
        b.pingAckTimeout = pingAckTimeout;
        b.maxUpgradeAttemptsPerAddress = maxUpgradeAttemptsPerAddress;
        b.defaultBackend = defaultBackend;
        return b;
    }

    /**
     * The port agents connect to, or -1 (the default) when they connect on the proxy's own
     * listener, where the tunnel path is never routed to a backend. 0 is any free port.
     *
     * @return the tunnel port, 0 for any free one, or -1 for the proxy's listener
     */
    public int tunnelPort() {
        return tunnelPort;
    }

    /** {@return the path agents ask to upgrade at ({@link #DEFAULT_TUNNEL_PATH} by default)} */
    public String tunnelPath() {
        return tunnelPath;
    }

    /**
     * The TLS of the separate {@linkplain #tunnelPort() tunnel port}, or null for the listener's
     * ({@link HttpProxyServerBootstrap#withSslContextSource}).
     *
     * @return the tunnel port's TLS, or null for the listener's
     */
    public SslContextSource tls() {
        return tls;
    }

    /** {@return what decides whether an agent may open a tunnel, and for which backend} */
    public TunnelAuthenticator authenticator() {
        return authenticator;
    }

    /** {@return whether agents may upgrade without TLS, sending their credentials in the clear: for tests only} */
    public boolean allowPlaintextForTests() {
        return allowPlaintextForTests;
    }

    /** {@return how often the relay pings an agent on an idle tunnel (HTTP/2 {@code PING})} */
    public Duration keepaliveInterval() {
        return keepaliveInterval;
    }

    /** {@return how long the relay waits for a ping's answer before it closes the tunnel} */
    public Duration pingAckTimeout() {
        return pingAckTimeout;
    }

    /**
     * How many upgrades from one address may fail in a minute (refused by the authenticator, or
     * malformed); once that many have, the relay refuses that address's upgrades with {@code 429}
     * for the rest of the minute, without asking the authenticator.
     *
     * @return the failed upgrades allowed per address and minute
     */
    public int maxUpgradeAttemptsPerAddress() {
        return maxUpgradeAttemptsPerAddress;
    }

    /**
     * The backend of user requests that routing assigns none, or null (the default) when such
     * requests are answered {@code 502} ({@link ProxyFailure.NoRoute}).
     *
     * @return the default backend, or null
     */
    public String defaultBackend() {
        return defaultBackend;
    }

    @Override
    public String toString() {
        return "RelayOptions[tunnelPort=" + tunnelPort + ", tunnelPath=" + tunnelPath
                + ", tls=" + (tls == null ? "listener" : tls.getClass().getName())
                + ", authenticator=" + authenticator + ", allowPlaintextForTests=" + allowPlaintextForTests
                + ", keepaliveInterval=" + keepaliveInterval + ", pingAckTimeout=" + pingAckTimeout
                + ", maxUpgradeAttemptsPerAddress=" + maxUpgradeAttemptsPerAddress
                + ", defaultBackend=" + defaultBackend + "]";
    }

    /** Builds {@link RelayOptions}. */
    public static final class Builder {
        private int tunnelPort = -1;
        private String tunnelPath = DEFAULT_TUNNEL_PATH;
        private SslContextSource tls;
        private TunnelAuthenticator authenticator;
        private boolean allowPlaintextForTests;
        private Duration keepaliveInterval = Duration.ofSeconds(20);
        private Duration pingAckTimeout = Duration.ofSeconds(10);
        private int maxUpgradeAttemptsPerAddress = 10;
        private String defaultBackend;

        private Builder() {}

        /**
         * Agents connect on a port of their own instead of the proxy's listener (the default, -1).
         *
         * @param port the port, 0 for any free one, or -1 for the proxy's listener
         * @return this builder
         * @throws IllegalArgumentException if the port is below -1 or above 65535
         */
        public Builder tunnelPort(int port) {
            if (port < -1 || port > 65535) throw new IllegalArgumentException("invalid tunnel port: " + port);
            tunnelPort = port;
            return this;
        }

        /**
         * The path agents ask to upgrade at (default {@link #DEFAULT_TUNNEL_PATH}): one or more
         * {@code /segment}s of URI path characters, without a query, {@code .} or {@code ..}
         * segments. Requests for it are never routed to a backend.
         *
         * @param path the path, such as {@code /.well-known/microproxy-tunnel}
         * @return this builder
         * @throws IllegalArgumentException if the path is not such a path
         */
        public Builder tunnelPath(String path) {
            Objects.requireNonNull(path, "path");
            if (!PATH.matcher(path).matches()) {
                throw new IllegalArgumentException("the tunnel path must be /segment[/segment...] of URI path"
                        + " characters, without a query: \"" + path + "\"");
            }
            for (String segment : path.substring(1).split("/")) {
                if (segment.equals(".") || segment.equals("..")) {
                    throw new IllegalArgumentException("the tunnel path has a . or .. segment: \"" + path + "\"");
                }
            }
            tunnelPath = path;
            return this;
        }

        /**
         * The TLS of the separate {@linkplain #tunnelPort tunnel port}; null (the default) uses the
         * listener's ({@link HttpProxyServerBootstrap#withSslContextSource}). Starting fails when
         * this is set without a tunnel port.
         *
         * @param tls the tunnel port's TLS, or null
         * @return this builder
         */
        public Builder tls(SslContextSource tls) {
            this.tls = tls;
            return this;
        }

        /**
         * What decides whether an agent may open a tunnel, and for which backend: {@link
         * TunnelTokens}, or one of the embedder's. Required.
         *
         * @param authenticator the authenticator
         * @return this builder
         */
        public Builder authenticator(TunnelAuthenticator authenticator) {
            this.authenticator = Objects.requireNonNull(authenticator, "authenticator");
            return this;
        }

        /**
         * Lets agents upgrade without TLS (off by default), sending their credentials in the
         * clear: for tests that run a relay and an agent in one process without certificates.
         *
         * @param allow whether plaintext upgrades are accepted
         * @return this builder
         */
        public Builder allowPlaintextForTests(boolean allow) {
            allowPlaintextForTests = allow;
            return this;
        }

        /**
         * How often the relay pings an agent on a tunnel without other traffic (default 20
         * seconds), so that NATs and load balancers on the way keep the connection, and a dead
         * agent is noticed. Starting fails unless it is below the proxy's idle timeout.
         *
         * @param interval the interval, positive
         * @return this builder
         */
        public Builder keepaliveInterval(Duration interval) {
            keepaliveInterval = positive(interval, "keepaliveInterval");
            return this;
        }

        /**
         * How long the relay waits for the answer to a ping (default 10 seconds) before it closes
         * the tunnel and sends the backend's new requests to its other agents.
         *
         * @param timeout the timeout, positive
         * @return this builder
         */
        public Builder pingAckTimeout(Duration timeout) {
            pingAckTimeout = positive(timeout, "pingAckTimeout");
            return this;
        }

        /**
         * How many upgrades from one address may fail in a minute (default 10) before the relay
         * refuses that address's upgrades with {@code 429} for the rest of the minute. Upgrades
         * that succeed do not count.
         *
         * @param attempts the failed upgrades allowed per address and minute, at least 1
         * @return this builder
         */
        public Builder maxUpgradeAttemptsPerAddress(int attempts) {
            if (attempts < 1) throw new IllegalArgumentException("maxUpgradeAttemptsPerAddress must be positive: " + attempts);
            maxUpgradeAttemptsPerAddress = attempts;
            return this;
        }

        /**
         * The backend of user requests that routing assigns none; null (the default) answers them
         * {@code 502}.
         *
         * @param backend a backend name (see {@link TunnelPrincipal}), or null
         * @return this builder
         * @throws IllegalArgumentException if the name is not a valid backend name
         */
        public Builder defaultBackend(String backend) {
            defaultBackend = backend == null ? null : TunnelPrincipal.checkBackend(backend, "defaultBackend");
            return this;
        }

        /**
         * Builds the options.
         *
         * @return the options
         * @throws IllegalStateException if no {@link #authenticator} was given
         */
        public RelayOptions build() {
            if (authenticator == null) {
                throw new IllegalStateException("a relay needs a TunnelAuthenticator (RelayOptions.Builder.authenticator),"
                        + " such as TunnelTokens");
            }
            return new RelayOptions(this);
        }

        private static Duration positive(Duration d, String what) {
            Objects.requireNonNull(d, what);
            if (!d.isPositive()) throw new IllegalArgumentException(what + " must be positive: " + d);
            return d;
        }
    }
}
