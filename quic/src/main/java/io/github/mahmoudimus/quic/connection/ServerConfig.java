/*
 * Ported from quinn-proto src/config/mod.rs (ServerConfig and ValidationTokenConfig: the NEW_TOKEN
 * tokens sent per connection, their lifetime and the reuse log; migration and
 * preferred_address) (Apache-2.0).
 */
package io.github.mahmoudimus.quic.connection;

import io.github.mahmoudimus.quic.QuicVersion;
import io.github.mahmoudimus.quic.tls.TlsConfig;
import io.github.mahmoudimus.quic.token.BloomTokenLog;
import io.github.mahmoudimus.quic.token.TokenKey;
import io.github.mahmoudimus.quic.token.TokenLog;
import io.github.mahmoudimus.quic.token.TokenValidator;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetSocketAddress;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.InstantSource;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * How a server accepts connections: its TLS configuration (certificates, possibly selected per SNI,
 * ALPN, session tickets and 0-RTT), the transport settings, Retry-based address validation, the
 * NEW_TOKEN tokens that let returning clients skip the Retry, the connection cap, whether clients
 * may migrate, a preferred address, and compatible version negotiation. Immutable and shareable.
 */
public final class ServerConfig {

    final TlsConfig tls;
    final TransportConfig transport;
    final boolean retry;
    final TokenKey tokenKey;
    final Duration retryTokenLifetime;
    final int maxConnections;
    final InstantSource clock;
    final int newTokens;
    final Duration validationTokenLifetime;
    final boolean migration;
    final InetSocketAddress preferredIpv4;
    final InetSocketAddress preferredIpv6;
    final boolean compatibleVersionNegotiation;
    /** The Fully Deployed Versions (RFC 9368 section 5), or null for the endpoint's supported versions. */
    final List<QuicVersion> fullyDeployedVersions;

    private ServerConfig(Builder b) {
        this.tls = b.tls;
        this.transport = b.transport;
        this.retry = b.retry;
        this.tokenKey = b.tokenKey;
        this.retryTokenLifetime = b.retryTokenLifetime;
        this.maxConnections = b.maxConnections;
        this.clock = b.clock;
        this.newTokens = b.newTokens;
        this.validationTokenLifetime = b.validationTokenLifetime;
        this.migration = b.migration;
        this.preferredIpv4 = b.preferredIpv4;
        this.preferredIpv6 = b.preferredIpv6;
        this.compatibleVersionNegotiation = b.compatibleVersionNegotiation;
        this.fullyDeployedVersions = b.fullyDeployedVersions;
    }

    /**
     * Whether the server takes part in compatible version negotiation (RFC 9368, RFC 9369): see
     * {@link Builder#compatibleVersionNegotiation}.
     *
     * @return true if it sends {@code version_information} and may move a connection to a
     *     compatible version the client offered
     */
    public boolean compatibleVersionNegotiation() {
        return compatibleVersionNegotiation;
    }

    /**
     * The Fully Deployed Versions configured with {@link Builder#fullyDeployedVersions}.
     *
     * @return the versions, or null for the endpoint's {@linkplain EndpointConfig#supportedVersions()
     *     supported versions}
     */
    public List<QuicVersion> fullyDeployedVersions() {
        return fullyDeployedVersions;
    }

    /**
     * Whether clients may migrate to new addresses (RFC 9000 section 9).
     *
     * @return false if the server sends {@code disable_active_migration} and drops packets from
     *     new addresses
     */
    public boolean migration() {
        return migration;
    }

    /**
     * The IPv4 preferred address (RFC 9000 section 9.6).
     *
     * @return the address, or null
     */
    public InetSocketAddress preferredIpv4() {
        return preferredIpv4;
    }

    /**
     * The IPv6 preferred address (RFC 9000 section 9.6).
     *
     * @return the address, or null
     */
    public InetSocketAddress preferredIpv6() {
        return preferredIpv6;
    }

    /**
     * A builder that starts from this configuration, with the same token key.
     *
     * @return a new builder
     */
    public Builder toBuilder() {
        Builder b = new Builder(tls);
        b.transport = transport;
        b.retry = retry;
        b.tokenKey = tokenKey;
        b.retryTokenLifetime = retryTokenLifetime;
        b.maxConnections = maxConnections;
        b.clock = clock;
        b.newTokens = newTokens;
        b.validationTokenLifetime = validationTokenLifetime;
        b.migration = migration;
        b.preferredIpv4 = preferredIpv4;
        b.preferredIpv6 = preferredIpv6;
        b.compatibleVersionNegotiation = compatibleVersionNegotiation;
        b.fullyDeployedVersions = fullyDeployedVersions;
        return b;
    }

    /**
     * How many NEW_TOKEN tokens a connection sends the client after its handshake.
     *
     * @return the count
     */
    public int newTokens() {
        return newTokens;
    }

    /**
     * A builder.
     *
     * @param tls the TLS configuration, with a certificate or certificate selector and ALPN
     * @return a new builder
     */
    public static Builder builder(TlsConfig tls) {
        return new Builder(tls);
    }

    /**
     * The TLS configuration.
     *
     * @return the configuration
     */
    public TlsConfig tls() {
        return tls;
    }

    /**
     * The transport settings of accepted connections.
     *
     * @return the settings
     */
    public TransportConfig transport() {
        return transport;
    }

    /**
     * Whether clients must prove their address with a Retry round trip before a connection is
     * created (RFC 9000 section 8.1.2).
     *
     * @return true if Retry is on
     */
    public boolean retry() {
        return retry;
    }

    /**
     * The most connections the endpoint holds at once; further connection attempts are refused.
     *
     * @return the cap
     */
    public int maxConnections() {
        return maxConnections;
    }

    /** A validator for one endpoint, with its own log of the NEW_TOKEN tokens used. */
    TokenValidator tokenValidator(SecureRandom random) {
        TokenLog log = newTokens > 0 ? new BloomTokenLog() : TokenLog.NONE;
        return new TokenValidator(tokenKey, clock, retryTokenLifetime, validationTokenLifetime, log, random);
    }

    /** Builds a {@link ServerConfig}. Not thread-safe. */
    public static final class Builder {
        private final TlsConfig tls;
        private TransportConfig transport = TransportConfig.defaults();
        private boolean retry;
        private TokenKey tokenKey;
        private Duration retryTokenLifetime = TokenValidator.DEFAULT_RETRY_TOKEN_LIFETIME;
        private int maxConnections = 4096;
        private InstantSource clock = InstantSource.system();
        private int newTokens = 2;
        private Duration validationTokenLifetime = TokenValidator.DEFAULT_VALIDATION_TOKEN_LIFETIME;
        private boolean migration = true;
        private InetSocketAddress preferredIpv4;
        private InetSocketAddress preferredIpv6;
        private boolean compatibleVersionNegotiation;
        private List<QuicVersion> fullyDeployedVersions;

        private Builder(TlsConfig tls) {
            this.tls = Objects.requireNonNull(tls, "tls");
        }

        /**
         * The transport settings.
         *
         * @param transport the settings
         * @return this builder
         */
        public Builder transport(TransportConfig transport) {
            this.transport = Objects.requireNonNull(transport, "transport");
            return this;
        }

        /**
         * Turns Retry-based address validation on or off (off by default).
         *
         * @param retry whether to send Retry to clients without a valid token
         * @return this builder
         */
        public Builder retry(boolean retry) {
            this.retry = retry;
            return this;
        }

        /**
         * The key Retry tokens are sealed with; servers behind one address share it.
         *
         * @param key the key, or null for a random one
         * @return this builder
         */
        public Builder tokenKey(TokenKey key) {
            this.tokenKey = key;
            return this;
        }

        /**
         * How long a Retry token stays valid.
         *
         * @param lifetime the lifetime, 15 seconds by default
         * @return this builder
         */
        public Builder retryTokenLifetime(Duration lifetime) {
            this.retryTokenLifetime = Objects.requireNonNull(lifetime, "lifetime");
            return this;
        }

        /**
         * How many NEW_TOKEN tokens to send each client after its handshake (RFC 9000 section
         * 8.1.3). A client presents one in its next connection's first Initial, which validates its
         * address so that Retry is skipped; each token is accepted once, and only in an Initial of
         * the QUIC version the connection that sent it ended in (RFC 9369 section 5).
         *
         * @param count 0 to send none; 2 by default, as quinn sends
         * @return this builder
         */
        public Builder newTokens(int count) {
            if (count < 0 || count > 16) {
                throw new IllegalArgumentException("newTokens " + count);
            }
            this.newTokens = count;
            return this;
        }

        /**
         * How long a NEW_TOKEN token stays valid.
         *
         * @param lifetime the lifetime, two weeks by default
         * @return this builder
         */
        public Builder validationTokenLifetime(Duration lifetime) {
            this.validationTokenLifetime = Objects.requireNonNull(lifetime, "lifetime");
            return this;
        }

        /**
         * Whether clients may migrate (RFC 9000 section 9): on by default, as in quinn. A connection
         * then follows a client to a new address once a non-probing packet arrives from it,
         * validates the new path, and goes back to the old one if validation fails. Off, the server
         * sends {@code disable_active_migration} and drops packets from any address but the one
         * the handshake used; a client may still move to the preferred address.
         *
         * @param migration whether to allow migration
         * @return this builder
         */
        public Builder migration(boolean migration) {
            this.migration = migration;
            return this;
        }

        /**
         * Advertises a preferred address (RFC 9000 section 9.6) in the {@code preferred_address}
         * transport parameter, with a connection ID of its own: a client may validate it after the
         * handshake and move there. The server must receive datagrams at the address; {@code
         * QuicServer} binds a socket to each address given (port 0 takes an ephemeral port, which
         * is then advertised).
         *
         * @param ipv4 the IPv4 address, or null
         * @param ipv6 the IPv6 address, or null
         * @return this builder
         * @throws IllegalArgumentException if an address is of the other family
         */
        public Builder preferredAddress(InetSocketAddress ipv4, InetSocketAddress ipv6) {
            if (ipv4 != null && !(ipv4.getAddress() instanceof Inet4Address)) {
                throw new IllegalArgumentException("not an IPv4 address: " + ipv4);
            }
            if (ipv6 != null && !(ipv6.getAddress() instanceof Inet6Address)) {
                throw new IllegalArgumentException("not an IPv6 address: " + ipv6);
            }
            this.preferredIpv4 = ipv4;
            this.preferredIpv6 = ipv6;
            return this;
        }

        /**
         * Turns compatible version negotiation on or off (off by default, which keeps every
         * connection in the version of the client's first Initial; when the endpoint supports
         * version 2, as {@link EndpointConfig#defaults()} does, the server still validates the
         * client's {@code version_information} and sends its own per RFC 9369 section 4).
         *
         * <p>On, each connection sends {@code version_information} (RFC 9368 section 3; RFC 9369
         * section 4 asks it of every endpoint with version 2) naming the version it chose and the
         * {@linkplain #fullyDeployedVersions Fully Deployed Versions}. Once the ClientHello's
         * transport parameters are read, and before the server writes its first CRYPTO frame, the
         * connection checks the client's {@code version_information}: a Chosen Version other than
         * the version of the client's Initial packets closes the connection with {@code
         * VERSION_NEGOTIATION_ERROR} (0x11, RFC 9368 section 4), and a malformed one with {@code
         * TRANSPORT_PARAMETER_ERROR}. It then picks, in the order of the endpoint's {@linkplain
         * EndpointConfig#supportedVersions() supported versions}, the first that is the client's
         * version or a Fully Deployed Version the client listed as available and that is
         * compatible with the client's (versions 1 and 2 are, RFC 9369); versions it does not know
         * are passed over. A client that sent no {@code version_information}, or a ClientHello
         * answered with a HelloRetryRequest (already sent in the client's version), keeps the
         * client's version.
         *
         * <p>When the server moves a connection to another version, every Initial and Handshake
         * packet it sends from then on, and the 1-RTT keys, are in that version (RFC 9369 section
         * 4.1); it still accepts the client's Initials in the original version until its Initial
         * keys are discarded, and 0-RTT packets only in the original version. Retry is always in
         * the client's version, before any choice. Session tickets and NEW_TOKEN tokens from a
         * connection that moved belong to the negotiated version (RFC 9369 section 5): as with
         * negotiation off, the server resumes a ticket (and accepts its 0-RTT data) or counts a
         * token only in a client Initial of the version they were issued in.
         *
         * @param enabled whether to negotiate
         * @return this builder
         */
        public Builder compatibleVersionNegotiation(boolean enabled) {
            this.compatibleVersionNegotiation = enabled;
            return this;
        }

        /**
         * The Fully Deployed Versions (RFC 9368 section 5): the versions every server instance of
         * this deployment supports and negotiates. With {@link #compatibleVersionNegotiation} on,
         * they are the Available Versions of the server's {@code version_information}, and the
         * only versions it moves a connection to. Leave a version out while adding it to or
         * removing it from a fleet. The order carries no meaning: the server prefers versions in
         * the order of the endpoint's {@linkplain EndpointConfig#supportedVersions() supported
         * versions}, and leaves out of both lists a version its endpoint does not support.
         *
         * @param versions the versions, possibly none
         * @return this builder
         * @throws IllegalArgumentException if a version is listed twice
         * @throws NullPointerException if a version is null
         */
        public Builder fullyDeployedVersions(QuicVersion... versions) {
            List<QuicVersion> list = new ArrayList<>();
            for (QuicVersion v : versions) {
                Objects.requireNonNull(v, "version");
                if (list.contains(v)) {
                    throw new IllegalArgumentException("version " + v + " listed twice");
                }
                list.add(v);
            }
            this.fullyDeployedVersions = List.copyOf(list);
            return this;
        }

        /**
         * The most connections held at once.
         *
         * @param max at least 1; 4096 by default
         * @return this builder
         */
        public Builder maxConnections(int max) {
            if (max < 1) {
                throw new IllegalArgumentException("maxConnections " + max);
            }
            this.maxConnections = max;
            return this;
        }

        /**
         * The wall clock token expiry is checked against.
         *
         * @param clock the clock
         * @return this builder
         */
        public Builder clock(InstantSource clock) {
            this.clock = Objects.requireNonNull(clock, "clock");
            return this;
        }

        /**
         * Builds the configuration.
         *
         * @return the configuration
         */
        public ServerConfig build() {
            if (tokenKey == null) {
                tokenKey = TokenKey.random(new SecureRandom());
            }
            return new ServerConfig(this);
        }
    }
}
