/*
 * Ported from quinn-proto src/token.rs (TokenPayload) (Apache-2.0).
 */
package io.github.mahmoudimus.quic.token;

import io.github.mahmoudimus.quic.ConnectionId;
import io.github.mahmoudimus.quic.QuicVersion;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Instant;
import java.util.Objects;

/** What an address validation token says, encrypted so that only the server can read it. */
public sealed interface TokenPayload {

    /**
     * When the token was issued, to whole seconds.
     *
     * @return the time
     */
    Instant issued();

    /**
     * The QUIC version of the connection the token was issued in. A server accepts the token only
     * in a client Initial of this version (RFC 9369 section 5).
     *
     * @return the version
     */
    QuicVersion version();

    /**
     * A token sent in a Retry packet (RFC 9000 section 8.1.2), bound to the client's address and
     * port, and short-lived since the client returns it at once.
     *
     * @param address the client's address and port
     * @param originalDestinationId the Destination Connection ID of the client's first Initial
     * @param version the QUIC version of the Retry packet, which is the client's
     * @param issued when the token was issued
     */
    record Retry(InetSocketAddress address, ConnectionId originalDestinationId, QuicVersion version, Instant issued)
            implements TokenPayload {

        /**
         * A Retry payload.
         *
         * @param address the client's resolved address and port
         * @param originalDestinationId the original Destination Connection ID
         * @param version the QUIC version of the Retry packet
         * @param issued when issued; fractions of a second are dropped
         */
        public Retry {
            Objects.requireNonNull(address.getAddress(), "address must be resolved");
            Objects.requireNonNull(originalDestinationId, "originalDestinationId");
            Objects.requireNonNull(version, "version");
            issued = Instant.ofEpochSecond(issued.getEpochSecond());
        }
    }

    /**
     * A token sent in a NEW_TOKEN frame (RFC 9000 section 8.1.3), for a later connection. It is
     * bound to the client's IP address only, since the port likely changes.
     *
     * @param ip the client's IP address
     * @param version the QUIC version of the connection that sent the NEW_TOKEN frame: the one it
     *     ended in, after any compatible version negotiation
     * @param issued when the token was issued
     */
    record Validation(InetAddress ip, QuicVersion version, Instant issued) implements TokenPayload {

        /**
         * A validation payload.
         *
         * @param ip the client's IP address
         * @param version the QUIC version of the connection that sent the token
         * @param issued when issued; fractions of a second are dropped
         */
        public Validation {
            Objects.requireNonNull(ip, "ip");
            Objects.requireNonNull(version, "version");
            issued = Instant.ofEpochSecond(issued.getEpochSecond());
        }
    }
}
