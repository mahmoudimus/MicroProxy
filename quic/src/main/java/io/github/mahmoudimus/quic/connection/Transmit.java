/*
 * Ported from quinn-proto src/lib.rs (Transmit) (Apache-2.0).
 */
package io.github.mahmoudimus.quic.connection;

import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.util.Objects;

/**
 * A datagram a {@link Connection} wants sent: usually to the peer's address on the current path,
 * but a PATH_CHALLENGE or PATH_RESPONSE may go to another address, or (on a client probing a new
 * path, {@link Connection#probePath}) from another local address.
 *
 * @param datagram the datagram, from position 0 to its length
 * @param destination where to send it
 * @param source the local address to send it from, or null for the endpoint's default
 * @param ecn the IP ECN codepoint to mark the datagram with (0 Not-ECT, 1 ECT(1), 2 ECT(0), 3 CE)
 */
public record Transmit(ByteBuffer datagram, InetSocketAddress destination, InetSocketAddress source, int ecn) {

    /**
     * A datagram to send.
     *
     * @param datagram the datagram
     * @param destination where to send it
     * @param source the local address to send it from, or null for the endpoint's default
     * @param ecn the IP ECN codepoint (0 to 3)
     */
    public Transmit {
        Objects.requireNonNull(datagram, "datagram");
        Objects.requireNonNull(destination, "destination");
        if (ecn < 0 || ecn > 3) {
            throw new IllegalArgumentException("ecn " + ecn);
        }
    }

    /**
     * A datagram to send without ECN marking (Not-ECT).
     *
     * @param datagram the datagram
     * @param destination where to send it
     * @param source the local address to send it from, or null for the endpoint's default
     */
    public Transmit(ByteBuffer datagram, InetSocketAddress destination, InetSocketAddress source) {
        this(datagram, destination, source, 0);
    }
}
