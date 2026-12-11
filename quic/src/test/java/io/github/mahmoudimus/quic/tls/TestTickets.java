package io.github.mahmoudimus.quic.tls;

/** Builds altered copies of {@link SessionTicket}s, whose constructor is package-private, for tests. */
public final class TestTickets {

    private TestTickets() {}

    /**
     * A copy of a ticket that remembers other server transport parameters.
     *
     * @param ticket the ticket
     * @param transportParameters the encoded parameters the copy remembers
     * @return the copy
     */
    public static SessionTicket withTransportParameters(SessionTicket ticket, byte[] transportParameters) {
        return new SessionTicket(ticket.serverName, ticket.suite, ticket.ticket, ticket.psk, ticket.ageAdd,
                ticket.lifetimeSeconds, ticket.received, ticket.maxEarlyDataSize, ticket.alpn, transportParameters,
                ticket.peerCertificates, ticket.tcpEvidence);
    }
}
