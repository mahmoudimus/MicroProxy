package io.github.mahmoudimus.quic.tls;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import org.junit.jupiter.api.Test;

/** P-256 stays offered and accepted but is last in the default group order. */
class DefaultGroupOrderTest {

    @Test
    void defaultOrderPutsP256Last() {
        TlsConfig config = HandshakeTest.client().build();
        assertEquals(List.of(NamedGroup.X25519, NamedGroup.SECP384R1, NamedGroup.SECP256R1), config.groups);
        assertEquals(List.of(NamedGroup.X25519, NamedGroup.SECP384R1, NamedGroup.SECP256R1),
                HandshakeTest.server().build().groups);
    }

    @Test
    void defaultClientHandshakesWithP256OnlyServer() throws Exception {
        Handshakes h = HandshakeTest.run(HandshakeTest.client(), HandshakeTest.server().groups(NamedGroup.SECP256R1));
        h.assertAgreement();
        assertEquals(NamedGroup.SECP256R1, h.client.negotiatedGroup());
    }

    @Test
    void defaultServerHandshakesWithP256OnlyClient() throws Exception {
        Handshakes h = HandshakeTest.run(HandshakeTest.client().groups(NamedGroup.SECP256R1), HandshakeTest.server());
        h.assertAgreement();
        assertEquals(NamedGroup.SECP256R1, h.client.negotiatedGroup());
    }
}
