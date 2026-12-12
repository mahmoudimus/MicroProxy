/*
 * Ported from quinn-proto src/config/mod.rs (ClientConfig, with its token store) (Apache-2.0).
 */
package io.github.mahmoudimus.quic.connection;

import io.github.mahmoudimus.quic.ConnectionId;
import io.github.mahmoudimus.quic.QuicVersion;
import io.github.mahmoudimus.quic.tls.TlsConfig;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * How a client connects: its TLS configuration (trust, server name, ALPN, 0-RTT), the transport
 * settings, the QUIC version and the {@link SessionCache} that keeps session tickets and NEW_TOKEN
 * tokens between connections. Immutable and shareable.
 */
public final class ClientConfig {

    final TlsConfig tls;
    final TransportConfig transport;
    final QuicVersion version;
    final int initialDcidLength;
    final SessionCache sessionCache;
    final boolean activeMigration;
    final boolean preferredAddress;
    final io.github.mahmoudimus.quic.params.TransportParameterProfile transportParameterProfile;
    final InitialPacketShape initialPacketShape;
    final List<QuicVersion> compatibleVersions;
    final boolean versionNegotiationRestart;

    private ClientConfig(Builder b) {
        this.tls = b.tls;
        this.transport = b.transport;
        this.version = b.version;
        this.initialDcidLength = b.initialDcidLength;
        this.sessionCache = b.sessionCache;
        this.activeMigration = b.activeMigration;
        this.preferredAddress = b.preferredAddress;
        this.transportParameterProfile = b.transportParameterProfile;
        this.initialPacketShape = b.initialPacketShape;
        this.compatibleVersions = List.copyOf(b.compatibleVersions);
        this.versionNegotiationRestart = b.versionNegotiationRestart;
    }

    /**
     * The cache of session tickets and tokens connections use.
     *
     * @return the cache, or null to leave it to the caller ({@code QuicClient} then uses one of
     *     its own)
     */
    public SessionCache sessionCache() {
        return sessionCache;
    }

    /**
     * A builder.
     *
     * @param tls the TLS configuration, with ALPN and the trust to check the server with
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
     * The transport settings.
     *
     * @return the settings
     */
    public TransportConfig transport() {
        return transport;
    }

    /**
     * The QUIC version connections start with.
     *
     * @return the version
     */
    public QuicVersion version() {
        return version;
    }

    /**
     * The versions a server may move connections to from {@link #version()} (RFC 9368 compatible
     * version negotiation), in the client's order of preference.
     *
     * @return the versions; empty when only a {@link Builder#transportParameterProfile profile}
     *     (or nothing) offers any
     */
    public List<QuicVersion> compatibleVersions() {
        return compatibleVersions;
    }

    /**
     * Whether a Version Negotiation packet makes {@link Endpoint#restartAfterVersionNegotiation}
     * start one new connection attempt.
     *
     * @return true if it does; false (the default) leaves the attempt failed with {@link
     *     ConnectionError.Kind#VERSION_MISMATCH}
     */
    public boolean versionNegotiationRestart() {
        return versionNegotiationRestart;
    }

    /** Builds a {@link ClientConfig}. Not thread-safe. */
    public static final class Builder {
        private final TlsConfig tls;
        private TransportConfig transport = TransportConfig.defaults();
        private QuicVersion version = QuicVersion.V1;
        private int initialDcidLength = ConnectionId.MAX_LENGTH;
        private SessionCache sessionCache;
        private boolean activeMigration = true;
        private boolean preferredAddress = true;
        private io.github.mahmoudimus.quic.params.TransportParameterProfile transportParameterProfile;
        private InitialPacketShape initialPacketShape;
        private List<QuicVersion> compatibleVersions = List.of();
        private boolean versionNegotiationRestart;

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
         * The QUIC version to use, version 1 by default.
         *
         * @param version the version
         * @return this builder
         */
        public Builder version(QuicVersion version) {
            this.version = Objects.requireNonNull(version, "version");
            return this;
        }

        /**
         * The length of the random Destination Connection ID of the first Initial.
         *
         * @param length 8 to 20 bytes (RFC 9000 section 7.2); 20 by default
         * @return this builder
         */
        public Builder initialDcidLength(int length) {
            if (length < 8 || length > ConnectionId.MAX_LENGTH) {
                throw new IllegalArgumentException("initial Destination Connection ID length " + length);
            }
            this.initialDcidLength = length;
            return this;
        }

        /**
         * The cache of session tickets and NEW_TOKEN tokens: resumption, 0-RTT (with {@link
         * TlsConfig.Builder#earlyData(boolean)}) and Retry-free reconnection. {@link
         * SessionCache#none()} turns them off.
         *
         * @param cache the cache, or null for the caller's default
         * @return this builder
         */
        public Builder sessionCache(SessionCache cache) {
            this.sessionCache = cache;
            return this;
        }

        /**
         * Whether connections may migrate to a new local address ({@link Connection#probePath}),
         * on by default. Off, the client sends {@code disable_active_migration} and refuses to
         * migrate. A server that sent {@code disable_active_migration} is never migrated away from
         * either way, except to its preferred address.
         *
         * @param activeMigration whether to allow active migration
         * @return this builder
         */
        public Builder activeMigration(boolean activeMigration) {
            this.activeMigration = activeMigration;
            return this;
        }

        /**
         * Whether to move to a server's preferred address (RFC 9000 section 9.6) once the
         * handshake is confirmed, on by default: the client probes the address of its current
         * path's family with the connection ID the server gave for it, and switches when the
         * server answers.
         *
         * @param preferredAddress whether to follow a preferred address
         * @return this builder
         */
        public Builder preferredAddress(boolean preferredAddress) {
            this.preferredAddress = preferredAddress;
            return this;
        }

        /**
         * The transport parameters as a browser sends them ({@link
         * io.github.mahmoudimus.quic.params.TransportParameterProfile#chrome156()}): its parameters, in
         * its order, with its GREASE; their values are still the connection's, so the {@link
         * #transport} configuration should match the browser's too. Default none: the client's own.
         *
         * @param profile the profile, or null for none
         * @return this builder
         */
        public Builder transportParameterProfile(io.github.mahmoudimus.quic.params.TransportParameterProfile profile) {
            this.transportParameterProfile = profile;
            return this;
        }

        /**
         * The shape of the client's Initial packets ({@link InitialPacketShape#CHROME}); default
         * none: packet numbers from 0, Initial datagrams padded to 1200 bytes, frames in order.
         *
         * @param shape the shape, or null for none
         * @return this builder
         */
        public Builder initialPacketShape(InitialPacketShape shape) {
            this.initialPacketShape = shape;
            return this;
        }

        /**
         * The versions the server may move a connection to (RFC 9368 compatible version
         * negotiation), in order of preference; none by default. With any besides {@link
         * #version}, a client without a {@link #transportParameterProfile profile} sends {@code
         * version_information} naming {@link #version} as its chosen version and these, then
         * {@link #version} unless listed, as available (list {@link #version} first to prefer
         * staying in it), follows the server
         * once, during the handshake, to one of them that is compatible with {@link #version} (QUIC
         * versions 1 and 2 are, RFC 9369), and closes with {@code VERSION_NEGOTIATION_ERROR} (0x11)
         * if the server's authenticated {@code version_information} does not confirm the version
         * in use. A profile's own {@code version_information} takes precedence over this list, so
         * that its bytes stay the browser's. Each version must be enabled in the endpoint's {@link
         * EndpointConfig#supportedVersions()}. Without a profile, an endpoint that supports version
         * 2 (RFC 9369 section 4, the default in {@link EndpointConfig}), an attempt in version 2, or
         * one that Version Negotiation caused sends {@code version_information} (listing only its
         * own version when none are listed here, so the server keeps it) and checks the server's.
         * While the server moves the
         * connection, 0-RTT packets stay in {@link #version}, whose keys they use (RFC 9369 section
         * 4.1), and the tickets and tokens the connection receives are kept for the version it
         * ends in (section 5).
         *
         * @param versions the versions; none to offer none
         * @return this builder
         */
        public Builder compatibleVersions(QuicVersion... versions) {
            List<QuicVersion> list = new ArrayList<>();
            for (QuicVersion v : versions) {
                Objects.requireNonNull(v, "version");
                if (!list.contains(v)) {
                    list.add(v);
                }
            }
            this.compatibleVersions = List.copyOf(list);
            return this;
        }

        /**
         * Whether a Version Negotiation packet (RFC 9000 section 6) leads to one new connection
         * attempt, off by default. On, {@link Endpoint#restartAfterVersionNegotiation} starts that
         * attempt with the client's most preferred version the packet lists (first {@link
         * #version}, then {@link #compatibleVersions}, then the endpoint's {@link
         * EndpointConfig#supportedVersions()}); the attempt ignores further Version Negotiation
         * packets and, once the handshake authenticates the server's {@code version_information},
         * closes with {@code VERSION_NEGOTIATION_ERROR} (0x11) if the server's available
         * versions are empty or the client would have chosen another version from them and the
         * version in use (RFC 9368 section 4, downgrade prevention). Off, or with no version in
         * common, the attempt fails with {@link ConnectionError.Kind#VERSION_MISMATCH}. {@link
         * io.github.mahmoudimus.quic.QuicClient} restarts by itself when this is on.
         *
         * @param restart whether to restart after Version Negotiation
         * @return this builder
         */
        public Builder versionNegotiationRestart(boolean restart) {
            this.versionNegotiationRestart = restart;
            return this;
        }

        /**
         * Builds the configuration.
         *
         * @return the configuration
         */
        public ClientConfig build() {
            return new ClientConfig(this);
        }
    }
}
