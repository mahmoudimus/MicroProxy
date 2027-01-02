package io.github.mahmoudimus.quic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.github.mahmoudimus.quic.connection.NanoClock;
import io.github.mahmoudimus.quic.connection.StreamId;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** A stream whose end is read last, with nothing else to send: the peer learns at once that it may open another. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class StreamCreditLoopbackTest {

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void readingTheEndLetsThePeerOpenAnother(boolean reset) throws Exception {
        Duration wait = Duration.ofSeconds(10);
        try (QuicServer server = QuicServer.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0),
                        LoopbackTest.serverConfig(LoopbackTest.fastTransport().toBuilder().maxConcurrentBidiStreams(1).build()));
                QuicClient client = QuicClient.create(LoopbackTest.clientConfig(LoopbackTest.fastTransport()))) {
            QuicConnection connection = client.connect(server.localAddress(), "localhost", wait);
            QuicConnection accepted = server.accept();
            QuicStream first = connection.openBidirectionalStream(Duration.ZERO);
            if (reset) {
                first.reset(1);
                first.stopSending(1);
            } else {
                first.getOutputStream().close();
            }
            QuicStream stream = accepted.acceptStream();
            if (!reset) stream.getOutputStream().close();
            // (The client has acknowledged the end of what the server sends, and nothing else has the server send soon.)
            long until = System.nanoTime() + wait.toNanos();
            while (busy(accepted, stream)) {
                if (System.nanoTime() - until > 0) throw new AssertionError("not quiet");
                Thread.onSpinWait();
            }
            assertNull(connection.openBidirectionalStream(Duration.ZERO), "the first is not over yet");
            if (reset) assertThrows(QuicStreamException.class, () -> stream.getInputStream().read());
            else assertEquals(-1, stream.getInputStream().read());
            assertNotNull(connection.openBidirectionalStream(wait), "the first is over");
        }
    }

    private static boolean busy(QuicConnection connection, QuicStream stream) {
        ConnectionDriver driver = connection.driver();
        driver.lock.lock();
        try {
            long timer = driver.connection().pollTimeout();
            return driver.connection().sendState(new StreamId(stream.id())) != null
                    || timer != NanoClock.NONE && timer - driver.now() < Duration.ofSeconds(15).toNanos();
        } finally {
            driver.lock.unlock();
        }
    }
}
