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
import org.junit.jupiter.params.provider.EnumSource;

/** A stream whose end is read last, with nothing else to send: the peer learns at once that it may open another. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class StreamCreditLoopbackTest {

    /** How the server is done with a stream. */
    private enum Ends {
        /** It reads the end, or the client's reset. */
        READS_THE_END, READS_THE_RESET,
        /** It reads nothing, and takes no more of one that the client has reset. */
        STOPS_A_RESET_ONE, CLOSES_THE_INPUT_OF_A_RESET_ONE,
        /** It closes one on which the client waits for no answer, and that has not ended. */
        CLOSES_A_STOPPED_ONE
    }

    @ParameterizedTest
    @EnumSource(Ends.class)
    void theEndLetsThePeerOpenAnother(Ends how) throws Exception {
        Duration wait = Duration.ofSeconds(10);
        try (QuicServer server = QuicServer.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0),
                        LoopbackTest.serverConfig(LoopbackTest.fastTransport().toBuilder().maxConcurrentBidiStreams(1).build()));
                QuicClient client = QuicClient.create(LoopbackTest.clientConfig(LoopbackTest.fastTransport()))) {
            QuicConnection connection = client.connect(server.localAddress(), "localhost", wait);
            QuicConnection accepted = server.accept();
            QuicStream first = connection.openBidirectionalStream(Duration.ZERO);
            switch (how) {
                case READS_THE_END -> first.getOutputStream().close();
                case CLOSES_A_STOPPED_ONE -> {
                    first.getOutputStream().write(1);
                    first.stopSending(1);
                }
                default -> {
                    first.reset(1);
                    first.stopSending(1);
                }
            }
            QuicStream stream = accepted.acceptStream();
            if (how == Ends.READS_THE_END) stream.getOutputStream().close();
            // (The client has acknowledged the end of what the server sends, and nothing else has the server send soon.)
            long until = System.nanoTime() + wait.toNanos();
            while (busy(accepted, stream)) {
                if (System.nanoTime() - until > 0) throw new AssertionError("not quiet");
                Thread.onSpinWait();
            }
            assertNull(connection.openBidirectionalStream(Duration.ZERO), "the first is not over yet");
            switch (how) {
                case READS_THE_END -> assertEquals(-1, stream.getInputStream().read());
                case READS_THE_RESET -> assertThrows(QuicStreamException.class, () -> stream.getInputStream().read());
                case STOPS_A_RESET_ONE -> stream.stopSending(2);
                case CLOSES_THE_INPUT_OF_A_RESET_ONE -> stream.getInputStream().close();
                case CLOSES_A_STOPPED_ONE -> assertThrows(QuicStreamException.class, stream::close);
            }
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
