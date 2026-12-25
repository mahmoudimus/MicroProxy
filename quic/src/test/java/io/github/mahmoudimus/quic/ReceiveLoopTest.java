package io.github.mahmoudimus.quic;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import io.github.mahmoudimus.quic.connection.EndpointConfig;
import java.time.Duration;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** An error while a datagram is taken, such as a lack of memory, loses that datagram and not the endpoint. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ReceiveLoopTest {

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void anErrorDoesNotEndTheReceiveLoop(boolean ecnSocket) throws Exception {
        AtomicInteger seen = new AtomicInteger();
        QuicServer.DatagramFilter filter = (from, datagram) -> {
            if (seen.incrementAndGet() == 1) throw new OutOfMemoryError("Java heap space");
            return false;
        };
        EndpointConfig config = EndpointConfig.builder().ecnSocket(ecnSocket).build();
        try (EchoServer echo = new EchoServer(LoopbackTest.serverConfig(LoopbackTest.fastTransport()), config, filter);
                QuicClient client = QuicClient.create(LoopbackTest.clientConfig(LoopbackTest.fastTransport()))) {
            // The client's first flight is lost, in part or whole; what it sends again starts the connection.
            QuicConnection c = client.connect(echo.address(), "localhost", Duration.ofSeconds(20));
            byte[] data = LoopbackTest.data(7, 10_000);
            assertArrayEquals(LoopbackTest.sha256().digest(data), LoopbackTest.echo(c, data));
            assertEquals(true, seen.get() > 1);
            c.close(0, "done");
        }
    }
}
