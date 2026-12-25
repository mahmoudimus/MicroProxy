package io.github.mahmoudimus.quic;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/** {@link QuicConnection#openBidirectionalStream(Duration)} with a server that allows one stream at a time. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class StreamLimitLoopbackTest {

    @Test
    void aStreamIsWaitedForNoLongerThanAsked() throws Exception {
        try (EchoServer server = new EchoServer(LoopbackTest.serverConfig(LoopbackTest.fastTransport().toBuilder()
                        .maxConcurrentBidiStreams(1).build()));
                QuicClient client = QuicClient.create(LoopbackTest.clientConfig(LoopbackTest.fastTransport()))) {
            QuicConnection connection = client.connect(server.address(), "localhost", Duration.ofSeconds(10));
            QuicStream first = connection.openBidirectionalStream(Duration.ZERO);
            assertNotNull(first, "there is one at once");
            assertNull(connection.openBidirectionalStream(Duration.ZERO));
            long started = System.nanoTime();
            assertNull(connection.openBidirectionalStream(Duration.ofMillis(200)));
            assertTrue(System.nanoTime() - started >= Duration.ofMillis(200).toNanos());
            byte[] hello = "hello".getBytes(StandardCharsets.US_ASCII);
            first.getOutputStream().write(hello);
            first.getOutputStream().close();
            assertArrayEquals(hello, first.getInputStream().readAllBytes());
            assertNotNull(connection.openBidirectionalStream(Duration.ofSeconds(20)), "the first one is over");
        }
    }
}
