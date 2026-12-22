package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.OutputStream;
import java.net.SocketTimeoutException;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.microproxy.http.DefaultHttpResponse;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;

/**
 * Which deadline ended a wait for a response head: the per-try timeout, or the connection's own
 * read timeout (the idle timeout). Decided by which of the two bounded the wait, not by how long
 * the wait took.
 */
class PerTryClassificationTest {

    /** A connection whose wait for a response ends at once, as a wait timing out does. */
    private static final class Silent extends ServerConnection {
        private final int readTimeoutMillis;

        Silent(int readTimeoutMillis) {
            super("k", "127.0.0.1:1", null, true, null, null, OutputStream.nullOutputStream(), null, null, null);
            this.readTimeoutMillis = readTimeoutMillis;
        }

        @Override
        boolean awaitResponse(int millis) {
            return false;
        }

        @Override
        int readTimeoutMillis() {
            return readTimeoutMillis;
        }
    }

    /** A connection whose first wait for a response ends at once, as one timing out does, and whose second has it. */
    private static final class AnswersTheSecondWait extends ServerConnection {
        int waits;

        AnswersTheSecondWait() {
            super("k", "127.0.0.1:1", null, true, null, null, OutputStream.nullOutputStream(), null, null, null);
        }

        @Override
        boolean awaitResponse(int millis) {
            return ++waits > 1;
        }

        @Override
        int readTimeoutMillis() {
            return 0;
        }
    }

    /** A per-try timeout longer than an int of milliseconds: a wait the int ended is not the timeout. */
    @Test
    void aWaitEndedShortOfAFarDeadlineGoesOn() throws IOException {
        AnswersTheSecondWait conn = new AnswersTheSecondWait();
        ClientConnection.awaitPerTry(in((long) Integer.MAX_VALUE + 60_000), 1, conn);
        assertEquals(2, conn.waits);
    }

    private static long in(long millis) {
        return System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(millis);
    }

    /**
     * A response head's read that the socket's own timeout ended is that timeout's, though the
     * read ran past the per-try deadline (as one of a head dripped in parts can): the deadline did
     * not bound it when it began.
     */
    @Test
    void aReadTheSocketTimeoutEndedPastTheDeadlineIsTheSocketTimeouts() throws IOException {
        java.net.InetAddress loopback = java.net.InetAddress.getLoopbackAddress();
        try (java.net.ServerSocket listener = new java.net.ServerSocket(0, 1, loopback);
                java.net.Socket socket = new java.net.Socket(loopback, listener.getLocalPort())) {
            // The idle timeout: far shorter than what is left of the deadline as the read begins.
            socket.setSoTimeout(10);
            long deadline = in(2_000);
            ByteReader reader = new ByteReader(new java.io.InputStream() {
                @Override
                public int read() throws IOException {
                    // Ends past the deadline, timed out by the socket's own timeout.
                    for (long left; (left = deadline - System.nanoTime()) >= 0; ) {
                        java.util.concurrent.locks.LockSupport.parkNanos(left + 1);
                    }
                    throw new SocketTimeoutException("Read timed out");
                }
            }, 1024);
            reader.beginResponseDeadline(socket, deadline);
            SocketTimeoutException e = assertThrows(SocketTimeoutException.class, reader::read);
            assertEquals(SocketTimeoutException.class, e.getClass());
        }
    }

    @Test
    void aWaitThePerTryTimeoutBoundsIsAPerTryTimeout() {
        // However early the wait ended.
        assertThrows(ClientConnection.PerTryTimeout.class, () -> ClientConnection.awaitPerTry(in(3_600_000), 1, new Silent(0)));
        assertThrows(ClientConnection.PerTryTimeout.class,
                () -> ClientConnection.awaitPerTry(in(3_600_000), 1, new Silent(Integer.MAX_VALUE)));
    }

    @Test
    void aWaitTheReadTimeoutBoundsIsTheReadTimeout() {
        SocketTimeoutException e = assertThrows(SocketTimeoutException.class,
                () -> ClientConnection.awaitPerTry(in(3_600_000), 1, new Silent(100)));
        assertEquals(SocketTimeoutException.class, e.getClass());
    }

    /** A read timeout as long as an int of milliseconds still bounds a wait toward a later per-try deadline. */
    @Test
    void aReadTimeoutOfTheIntCapBoundsAWaitTowardAFarDeadline() {
        SocketTimeoutException e = org.junit.jupiter.api.Assertions.assertTimeoutPreemptively(
                java.time.Duration.ofSeconds(10), () -> assertThrows(SocketTimeoutException.class,
                        () -> ClientConnection.awaitPerTry(in((long) Integer.MAX_VALUE + 60_000), 1,
                                new Silent(Integer.MAX_VALUE))));
        assertEquals(SocketTimeoutException.class, e.getClass());
    }

    @Test
    void aDeadlineAlreadyPastIsAPerTryTimeout() {
        assertThrows(ClientConnection.PerTryTimeout.class, () -> ClientConnection.awaitPerTry(in(-1), 1, new Silent(100)));
    }

    /** A proxy whose next answer to a {@code CONNECT} is always there: an interim one, for ten seconds. */
    private static final class AnswersInterimOnly extends ServerConnection {
        private final long until = in(10_000);
        int answers;

        AnswersInterimOnly() {
            super("k", "127.0.0.1:1", null, true, null, null, OutputStream.nullOutputStream(), null, null, null);
        }

        @Override
        boolean awaitResponse(int millis) {
            return true;
        }

        @Override
        HttpResponse readResponseBy(HttpCodec.Limits limits, long deadlineNanos) {
            answers++;
            return new DefaultHttpResponse(HttpVersion.HTTP_1_1,
                    HttpResponseStatus.valueOf(System.nanoTime() - until < 0 ? 103 : 200));
        }
    }

    /** The time for a {@code CONNECT}'s answer ends though there is no wait that it could end. */
    @Test
    void interimAnswersThatNeverLetTheProxyWaitGiveAConnectNoMoreTime() {
        AnswersInterimOnly conn = new AnswersInterimOnly();
        assertThrows(SocketTimeoutException.class, () -> ClientConnection.connectAnswer(conn, 100, null));
        assertTrue(conn.answers > 1, conn.answers + " interim answers");
    }
}
