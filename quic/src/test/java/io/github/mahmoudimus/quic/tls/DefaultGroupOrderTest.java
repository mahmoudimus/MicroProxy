package io.github.mahmoudimus.quic.tls;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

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

    /** The server picks by its own order among the groups the client sent shares for. */
    @Test
    void defaultServerPicksP384OverP256WhenTheClientSharesBoth() throws Exception {
        ClientHelloProfile profile = new ClientHelloProfile("p256-p384-shares",
                new int[] {0x1301, 0x1302, 0x1303},
                List.of(ProfileExtensions.serverName(),
                        ProfileExtensions.supportedGroups(0x0017, 0x0018),
                        ProfileExtensions.keyShare(0x0017, 0x0018),
                        ProfileExtensions.pskKeyExchangeModes(),
                        ProfileExtensions.supportedVersions(0x0304),
                        ProfileExtensions.supplied(ProfileExtensions.QUIC_TRANSPORT_PARAMETERS),
                        ProfileExtensions.signatureAlgorithms(0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501),
                        ProfileExtensions.alpn()),
                false, 0);
        Handshakes h = HandshakeTest.run(HandshakeTest.client().clientHelloProfile(profile), HandshakeTest.server());
        h.assertAgreement();
        assertEquals(NamedGroup.SECP384R1, h.client.negotiatedGroup());
        assertTrue(!h.client.usedHelloRetryRequest());
    }
}
