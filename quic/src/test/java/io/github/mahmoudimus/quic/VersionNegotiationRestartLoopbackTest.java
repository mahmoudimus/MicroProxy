package io.github.mahmoudimus.quic;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.quic.connection.ClientConfig;
import io.github.mahmoudimus.quic.connection.ConnectionError;
import io.github.mahmoudimus.quic.connection.EndpointConfig;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * {@link QuicClient} over real sockets against a server of QUIC version 1 only: with {@link
 * ClientConfig.Builder#versionNegotiationRestart} on, a version 2 client's attempt ends in Version
 * Negotiation and {@code connect} returns the one new attempt, in version 1; off, it fails with
 * {@link ConnectionError.Kind#VERSION_MISMATCH}.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class VersionNegotiationRestartLoopbackTest {

    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static EchoServer v1Server() throws Exception {
        return new EchoServer(LoopbackTest.serverConfig(LoopbackTest.fastTransport()),
                EndpointConfig.builder().supportedVersions(QuicVersion.V1).build());
    }

    private static ClientConfig.Builder v2Client() {
        ClientConfig base = LoopbackTest.clientConfig(LoopbackTest.fastTransport());
        return ClientConfig.builder(base.tls()).transport(base.transport()).version(QuicVersion.V2);
    }

    @Test
    void connectRestartsInVersion1AfterVersionNegotiation() throws Exception {
        try (EchoServer server = v1Server();
                QuicClient client = QuicClient.create(v2Client().versionNegotiationRestart(true).build(),
                        new InetSocketAddress("127.0.0.1", 0), EndpointConfig.defaults())) {
            QuicConnection c = client.connect(server.address(), "localhost", TIMEOUT);
            assertEquals(QuicVersion.V1, c.version());
            byte[] d = LoopbackTest.data(11, 40_000);
            assertArrayEquals(EchoServer.sha256().digest(d), LoopbackTest.echo(c, d));
            // At least one: a slow first answer can let the client send its Initial again
            assertTrue(server.server.endpointStats().versionNegotiationsSent() >= 1, "Version Negotiation sent");
            assertEquals(1, server.accepted.size(), "one connection: the restarted attempt");
            c.close();
            assertTrue(server.errors().isEmpty(), server.errors().toString());
        }
    }

    @Test
    void connectFailsWithVersionMismatchWhenRestartIsOff() throws Exception {
        try (EchoServer server = v1Server();
                QuicClient client = QuicClient.create(v2Client().build(),
                        new InetSocketAddress("127.0.0.1", 0), EndpointConfig.defaults())) {
            QuicConnectionException e = assertThrows(QuicConnectionException.class,
                    () -> client.connect(server.address(), "localhost", TIMEOUT));
            assertEquals(ConnectionError.Kind.VERSION_MISMATCH, e.error().kind());
            assertEquals(0, server.accepted.size());
        }
    }
}
