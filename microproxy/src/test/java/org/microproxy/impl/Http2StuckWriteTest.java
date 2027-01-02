package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.http2.HeaderField;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.SocketException;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.FlowContext;
import org.microproxy.FullFlowContext;
import org.microproxy.HttpProxyServer;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.frames.Http2Frame;

/**
 * What waits on an HTTP/2 connection to a server, or a chained proxy, once a stream is given up: a write its
 * socket does not take, one that throttling holds back, and the end of a tunnel that waits for its turn.
 */
@Timeout(60)
class Http2StuckWriteTest {

    private final CountDownLatch release = new CountDownLatch(1);
    /** Run by the frame interceptor as it sees a stream's HEADERS. */
    private volatile Runnable beforeHeaders = () -> {};
    /** So too for a RST_STREAM. */
    private volatile Runnable beforeReset = () -> {};
    private final AtomicInteger looks = new AtomicInteger();
    private Http2UpstreamWriteFailureTest.FakeSocket socket;
    private HttpProxyServer proxy;
    private Http2UpstreamConnection connection;

    @BeforeEach
    void start() throws Exception {
        Http2UpstreamConnection.stuckNanos = TimeUnit.MILLISECONDS.toNanos(5);
        Http2UpstreamConnection.looked = looks::incrementAndGet;
        // (Nothing else ends a write.)
        connect(b -> b);
    }

    private void connect(java.util.function.UnaryOperator<org.microproxy.HttpProxyServerBootstrap> with) throws Exception {
        proxy = with.apply(TestBootstrap.bootstrap()).withPort(0).withIdleConnectionTimeout(java.time.Duration.ZERO)
                .withFrameInterceptor((frame, direction, context) -> {
                    if (frame instanceof Http2Frame.Headers) beforeHeaders.run();
                    if (frame instanceof Http2Frame.RstStream) beforeReset.run();
                    return frame;
                }).start();
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) proxy;
        socket = new Http2UpstreamWriteFailureTest.FakeSocket();
        ServerConnection carrier = new ServerConnection("k", "proxy.test:3128", null, false, socket, null, null,
                new InetSocketAddress("127.0.0.1", 3128), null, server.trackers);
        connection = new Http2UpstreamConnection(server, server.http2Proxies, carrier,
                new Http2Origins.Key("test", "proxy.test:3128"), null);
        connection.start();
    }

    @AfterEach
    void stop() {
        release.countDown();
        connection.close(new IOException("test over"));
        proxy.abort();
        RateLimiterProbe.endWaits(null);
        others.forEach(Thread::interrupt);
        Http2UpstreamConnection.stuckNanos = TimeUnit.SECONDS.toNanos(1);
        Http2UpstreamConnection.looked = () -> {};
    }

    private Http2UpstreamConnection.StreamState open(String method) throws IOException {
        Http2UpstreamConnection.StreamState stream = connection.reserve(false, false, "[test] ", null);
        connection.open(stream, List.of(new HeaderField(":method", method), new HeaderField(":authority", "origin.test:443")),
                false);
        return stream;
    }

    private Http2UpstreamStream tunnel() throws IOException {
        FullFlowContext flow = new FullFlowContext(new FlowContext(1, () -> null, () -> null,
                new org.microproxy.ClientDetails()), "origin.test:443", null, new InetSocketAddress("127.0.0.1", 443),
                () -> null);
        return new Http2UpstreamStream(connection, open("CONNECT"), flow, connection.server.trackers, "origin.test:443",
                false, null);
    }

    private void await(CountDownLatch latch) {
        try {
            latch.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /**
     * The server reset the stream, and reads nothing of the frame under way: once its exchange is done, the
     * connection closes.
     */
    @Test
    void ofAStreamTheServerReset() throws Exception {
        Http2UpstreamConnection.StreamState stream = open("CONNECT");
        CountDownLatch writing = new CountDownLatch(1);
        socket.beforeWrite = () -> {
            writing.countDown();
            await(socket.closed);
        };
        Thread writer = Thread.ofVirtual().start(() -> {
            try {
                connection.writeData(stream, new byte[100], 0, 100, false, true);
            } catch (IOException e) {
                // the connection closed
            }
        });
        writing.await();
        socket.input.add(new byte[] {0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 8}); // RST_STREAM
        TestSupport.eventually("the reset", () -> stream.resetCause != null);
        connection.cancel(stream);
        TestSupport.eventually("the connection closed", connection::isClosed);
        assertTrue(writer.join(java.time.Duration.ofSeconds(10)), "the write goes on");
    }

    /** The server reads nothing of the RST_STREAM itself, which is made while nobody has the writer. */
    @Test
    void ofTheResetOfACancelledStream() throws Exception {
        Http2UpstreamConnection.StreamState stream = open("CONNECT");
        beforeReset = () -> await(release);
        socket.beforeWrite = () -> await(socket.closed);
        Thread cancelling = Thread.ofVirtual().start(() -> connection.cancel(stream));
        TestSupport.eventually("a look", () -> looks.get() > 0);
        release.countDown();
        TestSupport.eventually("the connection closed", connection::isClosed);
        assertTrue(cancelling.join(java.time.Duration.ofSeconds(10)), "the write goes on");
    }

    /**
     * The stream is cancelled while its HEADERS are being made, and the server reads nothing of them once they
     * are written.
     */
    @Test
    void ofAStreamCancelledBeforeItsHeadersWereWritten() throws Exception {
        CountDownLatch intercepting = new CountDownLatch(1);
        beforeHeaders = () -> {
            intercepting.countDown();
            await(release);
        };
        Http2UpstreamConnection.StreamState stream = connection.reserve(false, false, "[test] ", null);
        Thread opening = Thread.ofVirtual().start(() -> {
            try {
                connection.open(stream, List.of(new HeaderField(":method", "CONNECT"),
                        new HeaderField(":authority", "origin.test:443")), false);
            } catch (IOException e) {
                // the connection closed
            }
        });
        intercepting.await();
        socket.beforeWrite = () -> await(socket.closed);
        Thread.ofVirtual().start(() -> connection.cancel(stream));
        TestSupport.eventually("a look", () -> looks.get() > 0);
        release.countDown();
        TestSupport.eventually("the connection closed", connection::isClosed);
        assertTrue(opening.join(java.time.Duration.ofSeconds(10)), "the write goes on");
    }

    /**
     * A tunnel that is being closed still uses the connection until its END_STREAM is written, with what bytes
     * go before it: a server that takes them slowly gets them all, whatever other stream is cancelled.
     */
    @Test
    void notWhatEndsATunnel() throws Exception {
        Http2UpstreamStream tunnel = tunnel();
        Http2UpstreamConnection.StreamState other = open("CONNECT");
        CountDownLatch writing = new CountDownLatch(1);
        socket.beforeWrite = () -> {
            writing.countDown();
            await(release);
        };
        Thread closing = Thread.ofVirtual().start(tunnel::closeTunnel);
        writing.await();
        Thread cancelling = Thread.ofVirtual().start(() -> connection.cancel(other));
        TestSupport.eventually("three looks", () -> looks.get() >= 3 || connection.isClosed());
        assertFalse(connection.isClosed());
        // (From here on a write does take the socket, for longer than a moment on a slow machine.)
        Http2UpstreamConnection.stuckNanos = TimeUnit.HOURS.toNanos(1);
        release.countDown();
        closing.join();
        cancelling.join();
        TestSupport.eventually("the end written", () -> socket.frameTypes(1).equals(List.of(1, 0, 3)));
        assertFalse(connection.isClosed());
    }

    /**
     * A connection in a tunnel on another's stream writes through that one's socket. The server reads nothing
     * there: the inner connection closes, and its tunnel with it, so then the outer one does.
     */
    @Test
    void throughATunnel() throws Exception {
        Http2UpstreamStream tunnel = tunnel();
        socket.input.add(new byte[] {0, 0, 1, 1, 4, 0, 0, 0, 1, (byte) 0x88}); // HEADERS: 200
        socket.input.add(new byte[] {0, 0, 9, 0, 0, 0, 0, 0, 1, 0, 0, 0, 4, 0, 0, 0, 0, 0}); // DATA: the server's SETTINGS
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) proxy;
        ServerConnection carrier = new ServerConnection("k2", "origin.test:443", null, false, tunnel.tunnelSocket(), null,
                null, new InetSocketAddress("127.0.0.1", 443), null, server.trackers);
        carrier.through = tunnel;
        Http2UpstreamConnection inner = new Http2UpstreamConnection(server, server.http2Proxies, carrier,
                new Http2Origins.Key("test", "origin.test:443"), null);
        inner.start();
        Http2UpstreamConnection.StreamState stream = inner.reserve(false, false, "[test] ", null);
        inner.open(stream, List.of(new HeaderField(":method", "CONNECT"), new HeaderField(":authority", "other.test:443")),
                false);
        CountDownLatch writing = new CountDownLatch(1);
        socket.beforeWrite = () -> {
            writing.countDown();
            await(socket.closed);
        };
        Thread writer = Thread.ofVirtual().start(() -> {
            try {
                inner.writeData(stream, new byte[100], 0, 100, false, true);
            } catch (IOException e) {
                // the connection closed
            }
        });
        writing.await();
        Thread.ofVirtual().start(() -> inner.cancel(stream));
        TestSupport.eventually("the inner connection closed", inner::isClosed);
        TestSupport.eventually("the outer connection closed", connection::isClosed);
        assertTrue(writer.join(java.time.Duration.ofSeconds(10)), "the write goes on");
    }

    /** A frame that throttling holds back is not one the server does not read: the connection goes on. */
    @Test
    void notOneThrottlingHoldsBack() throws Exception {
        Http2UpstreamConnection.StreamState stream = open("CONNECT");
        RateLimiterProbe.endWaits(release);
        proxy.setThrottle(0, 1);
        Thread writing = Thread.ofVirtual().start(() -> {
            try {
                connection.writeData(stream, new byte[100], 0, 100, false, true);
            } catch (IOException e) {
                // the assertions below say so
            }
        });
        TestSupport.eventually("the write", () -> connection.writeStartedNanos != 0);
        Thread cancelling = Thread.ofVirtual().start(() -> connection.cancel(stream));
        TestSupport.eventually("three looks", () -> looks.get() >= 3 || connection.isClosed());
        assertFalse(connection.isClosed());
        // (From here on a write does take the socket, for longer than a moment on a slow machine.)
        Http2UpstreamConnection.stuckNanos = TimeUnit.HOURS.toNanos(1);
        release.countDown();
        writing.join();
        cancelling.join();
        TestSupport.eventually("the reset written", () -> socket.frameTypes(1).equals(List.of(1, 0, 3)));
        assertFalse(connection.isClosed());
    }

    /**
     * A body's bytes wait for throttling, though their write asks for no flush, or came before the throttling and its
     * flush after: another stream's reset, which does not wait, takes none of them along.
     */
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void aResetTakesNoBodyAlong(boolean throttledFirst) throws Exception {
        Http2UpstreamConnection.StreamState stream = open("CONNECT");
        Http2UpstreamConnection.StreamState cancelled = open("CONNECT");
        RateLimiterProbe.endWaits(release);
        if (throttledFirst) proxy.setThrottle(0, 1);
        else connection.writeData(stream, new byte[100], 0, 100, false, false);
        proxy.setThrottle(0, 1);
        Thread writing = Thread.ofVirtual().start(() -> {
            try {
                if (throttledFirst) connection.writeData(stream, new byte[100], 0, 100, false, false);
                else connection.flush();
            } catch (IOException e) {
                // the assertions below say so
            }
        });
        TestSupport.eventually("the write", () -> connection.writeStartedNanos != 0 || !writing.isAlive());
        connection.cancel(cancelled);
        assertTrue(writing.isAlive(), "the body did not wait");
        assertEquals(List.of(1), socket.frameTypes(1));
        release.countDown();
        writing.join();
        TestSupport.eventually("the reset written", () -> socket.frameTypes(3).equals(List.of(1, 3)));
        assertEquals(List.of(1, 0), socket.frameTypes(1));
    }

    /**
     * A tunnel that is closed ends with END_STREAM, however long that waits for its turn. A write that another
     * thread makes in it meanwhile fails, and does not wait.
     */
    @Test
    void theEndOfATunnel() throws Exception {
        Http2UpstreamStream stream = tunnel();
        CountDownLatch taken = new CountDownLatch(1);
        Thread other = Thread.ofVirtual().start(() -> {
            connection.writeLock.lock();
            taken.countDown();
            await(release);
            connection.writeLock.unlock();
        });
        taken.await();
        Thread closing = Thread.ofVirtual().start(stream::closeTunnel);
        TestSupport.eventually("the end waits", () -> connection.writeLock.hasQueuedThread(closing));
        AtomicReference<Throwable> failure = new AtomicReference<>();
        Thread writing = Thread.ofVirtual().start(() -> {
            try {
                stream.tunnelOutput().write(new byte[1]);
            } catch (Throwable t) {
                failure.set(t);
            }
        });
        assertTrue(writing.join(java.time.Duration.ofSeconds(10)), "a write waits for the end");
        assertInstanceOf(SocketException.class, failure.get());
        release.countDown();
        closing.join();
        other.join();
        assertEquals(List.of(1, 0, 3), socket.frameTypes(1));
    }

    // ---------------------------------------------------------------------------------------
    // What ends a stream, or keeps the connection going, while throttling holds another's write back
    // ---------------------------------------------------------------------------------------

    private static final byte[] PING = {0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8};
    private final List<Thread> others = new java.util.ArrayList<>();

    /** Another stream's DATA has the writer, and waits for throttling until {@link #release}. */
    private Http2UpstreamConnection.StreamState anotherHoldsTheWriter() throws Exception {
        Http2UpstreamConnection.StreamState other = open("CONNECT");
        RateLimiterProbe.endWaits(release);
        proxy.setThrottle(0, 1);
        others.add(Thread.ofVirtual().start(() -> {
            try {
                connection.writeData(other, new byte[100], 0, 100, false, true);
            } catch (IOException e) {
                // the connection closed
            }
        }));
        TestSupport.eventually("the other's write", () -> connection.writeStartedNanos != 0);
        return other;
    }

    /** The server's whole answer on stream 1. */
    private void answer(Http2UpstreamConnection.StreamState stream) throws Exception {
        assertEquals(1, stream.id);
        socket.input.add(new byte[] {0, 0, 1, 1, 5, 0, 0, 0, 1, (byte) 0x88}); // HEADERS, END_STREAM, :status 200
        TestSupport.eventually("the answer", () -> ended(stream));
    }

    private boolean ended(Http2UpstreamConnection.StreamState stream) {
        connection.stateLock.lock();
        try {
            return stream.remoteClosed;
        } finally {
            connection.stateLock.unlock();
        }
    }

    /**
     * An end waits for the writer, and not for throttling: it is written as its call returns. What is in the buffer from
     * before the throttling waits as ever.
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void anEndWaitsForTheWriterAlone(boolean bodyBefore) throws Exception {
        Http2UpstreamConnection.StreamState stream = open("CONNECT");
        List<Long> waits = java.util.Collections.synchronizedList(new java.util.ArrayList<>());
        RateLimiter.sleeper = waits::add;
        if (bodyBefore) connection.writeData(stream, new byte[100], 0, 100, false, false);
        proxy.setThrottle(0, 1);
        if (!bodyBefore) RateLimiterProbe.owe(proxy, 1_000);
        connection.send(stream, new byte[0], 0, 0, true, true);
        assertEquals(bodyBefore ? List.of(1, 0, 0) : List.of(1, 0), socket.frameTypes(1));
        assertFalse(connection.sending(stream));
        // (109 bytes at 1 a second, less the burst.)
        assertEquals(bodyBefore ? 1 : 0, waits.size(), waits::toString);
        if (bodyBefore) assertEquals(109, waits.getFirst() / 1e9, 0.5);
    }

    /** A request at its limit does not wait on for the writer to write its end. */
    @Test
    void anEndAtItsLimit() throws Exception {
        Http2UpstreamConnection.StreamState stream = open("CONNECT");
        anotherHoldsTheWriter();
        try (RateLimiter.Bound limit = RateLimiter.boundTurns(System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(50))) {
            org.junit.jupiter.api.Assertions.assertThrows(java.net.SocketTimeoutException.class,
                    () -> connection.send(stream, new byte[0], 0, 0, true, true));
        }
        assertEquals(1, release.getCount(), "the writer was let go");
        assertEquals(List.of(1), socket.frameTypes(1));
    }

    /** The server resets a stream whose reset waits to be written: that is not sent any more, and its slot is free. */
    @Test
    void aResetAfterTheServers() throws Exception {
        Http2UpstreamConnection.StreamState stream = open("CONNECT");
        anotherHoldsTheWriter();
        connection.cancel(stream);
        socket.input.add(new byte[] {0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 8}); // RST_STREAM
        socket.input.add(PING);
        TestSupport.eventually("both read", () -> connection.handed() == 2);
        release.countDown();
        TestSupport.eventually("the answer", () -> answers(6) == 1);
        assertEquals(List.of(1), socket.frameTypes(1));
        TestSupport.eventually("the slot", () -> connection.streamCount() == 1);
    }

    /** What the server sends after its stream's exchange has ended is not in the record of the client's next one. */
    @Test
    void bytesAfterTheExchange() throws Exception {
        stop();
        socket = null;
        connect(b -> b.plusActivityTracker(new org.microproxy.ActivityTrackerAdapter()));
        ClientFlowContext client = new ClientFlowContext(1, () -> null, () -> null, new org.microproxy.ClientDetails());
        FullFlowContext flow = new FullFlowContext(client, "origin.test:443", null, new InetSocketAddress("127.0.0.1", 443),
                () -> null);
        Http2UpstreamConnection.StreamState stream = connection.reserve(false, false, "[test] ", flow);
        connection.open(stream, List.of(new HeaderField(":method", "GET"), new HeaderField(":authority", "origin.test:443")),
                true);
        assertTrue(client.upstreamSent() > 0);
        CountDownLatch over = new CountDownLatch(1);
        CountDownLatch has = new CountDownLatch(1);
        others.add(Thread.ofVirtual().start(() -> {
            connection.lockWrites();
            has.countDown();
            await(over);
            connection.unlockWrites();
        }));
        has.await();
        proxy.setThrottle(0, 1_000_000);
        connection.cancel(stream);
        client.endBytes();
        long sent = client.upstreamSent();
        socket.input.add(new byte[] {0, 0, 1, 1, 4, 0, 0, 0, 1, (byte) 0x88}); // HEADERS: 200
        socket.input.add(new byte[] {0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 8}); // RST_STREAM
        socket.input.add(PING);
        TestSupport.eventually("all read", () -> connection.handed() == 2);
        over.countDown();
        TestSupport.eventually("the answer", () -> answers(6) == 1);
        assertEquals(0, client.upstreamReceived());
        assertEquals(sent, client.upstreamSent());
    }

    /** A write is flushed once: with the connection closed by a second flush, what went out whole would have failed. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void oneFlushForEachWrite(boolean usesUpTheWindow) throws Exception {
        Http2UpstreamConnection.StreamState stream = open("CONNECT");
        RateLimiter.sleeper = nanos -> {};
        proxy.setThrottle(0, 1);
        AtomicInteger flushes = new AtomicInteger();
        // (65,535 bytes: three frames of 16,384, and one of a byte less.)
        int frames = usesUpTheWindow ? 4 : 1;
        socket.flushing = () -> {
            if (flushes.incrementAndGet() > frames) throw new SocketException("closed by the test");
        };
        if (usesUpTheWindow) connection.send(stream, new byte[65_535], 0, 65_535, false, false);
        else connection.send(stream, new byte[0], 0, 0, true, true);
        assertEquals(frames, flushes.get());
        assertEquals(usesUpTheWindow, connection.sending(stream));
        assertFalse(connection.isClosed());
    }

    /** DATA that use up the window are flushed though nobody asked, without throttling too: no credit comes for what is held back. */
    @Test
    void whatUsesUpTheWindowIsFlushed() throws Exception {
        Http2UpstreamConnection.StreamState stream = open("CONNECT");
        AtomicInteger flushes = new AtomicInteger();
        socket.flushing = flushes::incrementAndGet;
        connection.send(stream, new byte[65_534], 0, 65_534, false, false);
        assertEquals(0, flushes.get());
        connection.send(stream, new byte[1], 0, 1, false, false);
        assertEquals(1, flushes.get());
    }

    /** An answer that is not written, as the connection has failed, takes nothing from the answers' share. */
    @Test
    void anAnswerThatIsNotWritten() throws Exception {
        Http2UpstreamConnection.StreamState stream = open("CONNECT");
        connection.lockWrites();
        try {
            connection.writeData(stream, new byte[10], 0, 10, false, false);
            RateLimiter.sleeper = nanos -> {};
            proxy.setThrottle(0, PING.length);
            socket.input.add(PING);
            TestSupport.eventually("the PING", () -> connection.handed() == 1);
            socket.writeFailure = new SocketException("broken by the test");
        } finally {
            connection.unlockWrites();
        }
        TestSupport.eventually("the connection closed", connection::isClosed);
        assertEquals(0, answers(6));
        assertTrue(connection.answerAtOnce(PING.length));
    }

    /** A flush that fails is the connection's last write: an answer that waits its turn after it does not write the buffer again. */
    @Test
    void nothingIsWrittenAfterAFailedFlush() throws Exception {
        proxy.setThrottle(0, 1);
        AtomicInteger writes = new AtomicInteger();
        List<Long> waits = java.util.Collections.synchronizedList(new java.util.ArrayList<>());
        RateLimiter.sleeper = waits::add;
        connection.lockWrites();
        try {
            // (13 bytes each: 16,380 of the buffer's 16,384, written in two pieces.)
            for (int i = 0; i < 1_260; i++) connection.sendWindowUpdates(null, 1, 1, 0);
            socket.input.add(PING);
            TestSupport.eventually("the PING", () -> connection.handed() == 1_261);
            socket.beforeWrite = () -> socket.writeFailure = writes.incrementAndGet() == 2
                    ? new SocketException("broken by the test") : null;
        } finally {
            connection.unlockWrites();
        }
        TestSupport.eventually("the connection closed", connection::isClosed);
        assertEquals(2, writes.get());
        assertEquals(0, answers(6));
    }

    /**
     * A connection in a tunnel on another's stream sends a frame that does not wait. A body's bytes in the other's buffer,
     * from before the throttling, do.
     */
    @Test
    void aBodyBelowATunnel() throws Exception {
        Http2UpstreamStream tunnel = tunnel();
        Http2UpstreamConnection.StreamState body = open("CONNECT");
        socket.input.add(new byte[] {0, 0, 1, 1, 4, 0, 0, 0, 1, (byte) 0x88}); // HEADERS: 200
        socket.input.add(new byte[] {0, 0, 9, 0, 0, 0, 0, 0, 1, 0, 0, 0, 4, 0, 0, 0, 0, 0}); // DATA: the server's SETTINGS
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) proxy;
        ServerConnection carrier = new ServerConnection("k2", "origin.test:443", null, false, tunnel.tunnelSocket(), null,
                null, new InetSocketAddress("127.0.0.1", 443), null, server.trackers);
        carrier.through = tunnel;
        Http2UpstreamConnection inner = new Http2UpstreamConnection(server, server.http2Proxies, carrier,
                new Http2Origins.Key("test", "origin.test:443"), null);
        inner.start();
        List<Long> waits = java.util.Collections.synchronizedList(new java.util.ArrayList<>());
        RateLimiter.sleeper = waits::add;
        TestSupport.eventually("the start is written", () -> inner.handed.idle() && connection.handed.idle());
        connection.writeData(body, new byte[1_000], 0, 1_000, false, false);
        int before = socket.frameTypes(1).size();
        proxy.setThrottle(0, 100);
        inner.sendWindowUpdates(null, 0, 0, 5);
        TestSupport.eventually("the credit", () -> socket.frameTypes(1).size() > before);
        assertEquals(List.of(1, 0), socket.frameTypes(3));
        // (1,009 bytes at 100 a second, less the burst of 0.1 s and, if the writer was idle before, as much again; and none
        // for the credit.)
        assertEquals(9.99, waits.stream().mapToLong(Long::longValue).sum() / 1e9, 0.11, waits::toString);
        inner.close(new IOException("test over"));
    }

    /** Clients that leave are no flood of the server's: however many resets wait, it has its answer. */
    @Test
    void manyOfOurOwnThatWait() throws Exception {
        List<Http2UpstreamConnection.StreamState> streams = new java.util.ArrayList<>();
        for (int i = 0; i <= HandedFrames.MAX; i++) streams.add(open("CONNECT"));
        anotherHoldsTheWriter();
        streams.forEach(connection::cancel);
        socket.input.add(PING);
        TestSupport.eventually("the PING", () -> connection.handed() == streams.size() + 1 || connection.isClosed());
        assertFalse(connection.isClosed());
        release.countDown();
        TestSupport.eventually("the answer", () -> answers(6) == 1);
        assertFalse(connection.isClosed());
    }

    /** Of what is in the buffer as the throttling begins, a body's bytes alone wait, not the resets after them. */
    @Test
    void manyBehindABodyFromBefore() throws Exception {
        Http2UpstreamConnection.StreamState stream = open("CONNECT");
        List<Http2UpstreamConnection.StreamState> cancelled = new java.util.ArrayList<>();
        for (int i = 0; i < 100; i++) cancelled.add(open("CONNECT"));
        List<Long> waits = java.util.Collections.synchronizedList(new java.util.ArrayList<>());
        RateLimiter.sleeper = waits::add;
        connection.lockWrites();
        try {
            connection.writeData(stream, new byte[50], 0, 50, false, false);
            proxy.setThrottle(0, 100);
            cancelled.forEach(connection::cancel);
        } finally {
            connection.unlockWrites();
        }
        TestSupport.eventually("the last reset", () -> socket.frameTypes(cancelled.getLast().id).contains(3));
        // (59 bytes, and not the 1,300 after them.)
        assertTrue(waits.stream().mapToLong(Long::longValue).sum() <= TimeUnit.MILLISECONDS.toNanos(590), waits::toString);
    }

    /** One server's questions take their turn with another's: none of them keeps the other's from being answered. */
    @Test
    void anotherServersQuestions() throws Exception {
        Http2UpstreamWriteFailureTest.FakeSocket far = new Http2UpstreamWriteFailureTest.FakeSocket();
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) proxy;
        Http2UpstreamConnection asks = new Http2UpstreamConnection(server, server.http2Proxies,
                new ServerConnection("k2", "proxy2.test:3128", null, false, far, null, null,
                        new InetSocketAddress("127.0.0.1", 3129), null, server.trackers),
                new Http2Origins.Key("test", "proxy2.test:3128"), null);
        asks.start();
        try {
            proxy.setThrottle(0, 100);
            far.input.add(times(300, (byte) 0, (byte) 0, (byte) 0, (byte) 4, (byte) 0, (byte) 0, (byte) 0, (byte) 0, (byte) 0));
            TestSupport.eventually("its questions", () -> asks.handed() > 100);
            long before = answers(4);
            socket.input.add(PING);
            socket.input.add(new byte[] {0, 0, 0, 4, 0, 0, 0, 0, 0});
            TestSupport.eventually("both answers", () -> answers(6) == 1 && answers(4) == before + 1);
            assertTrue(asks.handed() > 0, "the other's were all answered before");
        } finally {
            asks.close(new IOException("test over"));
        }
    }

    /** More of them than the writer's buffer holds: none waits, though it is flushed in between. */
    @Test
    void manyThatWaitedForTheWriter() throws Exception {
        Http2UpstreamConnection.StreamState stream = open("CONNECT");
        List<Long> waits = java.util.Collections.synchronizedList(new java.util.ArrayList<>());
        RateLimiter.sleeper = waits::add;
        proxy.setThrottle(0, 1);
        connection.lockWrites();
        try {
            // (13 bytes each: 16,900.)
            for (int i = 0; i < 1_300; i++) connection.sendWindowUpdates(null, 1, 1, 0);
            connection.cancel(stream);
        } finally {
            connection.unlockWrites();
        }
        TestSupport.eventually("the reset", () -> socket.frameTypes(1).size() == 1_302);
        assertEquals(3, socket.frameTypes(1).getLast());
        assertEquals(List.of(), waits);
    }

    private static byte[] times(int n, byte... frame) {
        byte[] all = new byte[n * frame.length];
        for (int i = 0; i < n; i++) System.arraycopy(frame, 0, all, i * frame.length, frame.length);
        return all;
    }

    private long answers(int type) {
        return socket.frameTypes(0).stream().filter(t -> t == type).count();
    }

    /** How long a client's upload of a second's worth takes, over a connection of its own to another server. */
    private long uploadMillis(int bytes) throws Exception {
        com.sun.net.httpserver.HttpServer origin = TestSupport.origin(exchange -> {
            exchange.getRequestBody().readAllBytes();
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        try {
            long start = System.nanoTime();
            assertEquals(200, TestSupport.client(proxy).send(java.net.http.HttpRequest.newBuilder(
                    java.net.URI.create(TestSupport.url(origin, "/"))).POST(
                    java.net.http.HttpRequest.BodyPublishers.ofByteArray(new byte[bytes])).build(),
                    java.net.http.HttpResponse.BodyHandlers.discarding()).statusCode());
            return TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
        } finally {
            origin.stop(0);
        }
    }

    /**
     * A server that asks for answers without end: what is over their share waits, so that the connection ends as
     * for one that reads no answers, and another client's upload does not wait for them. (17 s of PINGs' answers, 9 s of
     * SETTINGS', 13 s of the RST_STREAMs for a stream that is no more.)
     */
    @ParameterizedTest
    @ValueSource(ints = {6, 4, 3})
    void aFloodToAnswer(int type) throws Exception {
        Http2UpstreamConnection.StreamState gone = open("CONNECT");
        answer(gone);
        connection.cancel(gone);
        TestSupport.eventually("the stream is over", () -> socket.frameTypes(1).equals(List.of(1, 3)));
        Http2UpstreamConnection.StreamState open = open("CONNECT");
        proxy.setThrottle(0, 20_000);
        // (In pieces, each once the one before is answered, or waits to be, or is being written: a server that reads.)
        int piece = 500;
        byte[] asked = switch (type) {
            case 6 -> times(piece, PING);
            case 4 -> times(piece, (byte) 0, (byte) 0, (byte) 0, (byte) 4, (byte) 0, (byte) 0, (byte) 0, (byte) 0, (byte) 0);
            // WINDOW_UPDATE of 0, a stream error.
            default -> times(piece, (byte) 0, (byte) 0, (byte) 4, (byte) 8, (byte) 0, (byte) 0, (byte) 0, (byte) 0, (byte) 1,
                    (byte) 0, (byte) 0, (byte) 0, (byte) 0);
        };
        java.util.function.LongSupplier answered = () -> type == 3 ? socket.frameTypes(1).size() : answers(type);
        long before = answered.getAsLong();
        for (int n = piece; n <= 20_000 && !connection.isClosed(); n += piece) {
            int all = n;
            socket.input.add(asked);
            TestSupport.eventually(all + " answered, or waiting",
                    () -> connection.isClosed() || answered.getAsLong() - before + connection.handed() + 1 >= all);
        }
        long millis = uploadMillis(20_000);
        assertTrue(millis < 5_000, "the upload of 1 s took " + millis + " ms");
        assertTrue(connection.isClosed());
        // (Its GOAWAY waits behind the answers, so that it may not have gone out.)
        java.io.StringWriter why = new java.io.StringWriter();
        open.resetCause.printStackTrace(new java.io.PrintWriter(why));
        assertTrue(why.toString().contains("reads no answers"), why::toString);
    }

    /** A server that asks now and then, to measure the connection or keep it, has each answer, and its connection goes on. */
    @Test
    void anHonestServersPings() throws Exception {
        proxy.setThrottle(0, 100);
        // (1.7 s of answers: some wait for their share.)
        for (int i = 1; i <= 10; i++) {
            int n = i;
            socket.input.add(PING);
            TestSupport.eventually("answer " + n, () -> answers(6) == n);
        }
        assertFalse(connection.isClosed());
    }

    /** Those of one stream that wait, as another's write has the writer, go out as one. */
    @Test
    void creditsThatWaitAreOne() throws Exception {
        Http2UpstreamConnection.StreamState stream = open("CONNECT");
        long before = answers(8);
        proxy.setThrottle(0, 1);
        connection.lockWrites();
        try {
            for (int i = 0; i < 100; i++) connection.sendWindowUpdates(stream, stream.id, 3, 5);
        } finally {
            connection.unlockWrites();
        }
        TestSupport.eventually("the credits", () -> socket.frameTypes(1).contains(8) && answers(8) > before);
        assertEquals(List.of(1, 8), socket.frameTypes(1));
        assertEquals(before + 1, answers(8));
        byte[] out;
        synchronized (socket.written) {
            out = socket.written.toByteArray();
        }
        assertTrue(contains(out, new byte[] {0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 1, 44}), "300 for the stream");
        assertTrue(contains(out, new byte[] {0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 1, (byte) 244}), "500 for the connection");
    }

    private static boolean contains(byte[] all, byte[] part) {
        java.nio.charset.Charset bytes = java.nio.charset.StandardCharsets.ISO_8859_1;
        return new String(all, bytes).contains(new String(part, bytes));
    }

    /** A client's tunnel ends: that waits as long as the other's write has the writer, and for no throttling of its own. */
    @Test
    void theEndOfATunnelsInput() throws Exception {
        Http2UpstreamStream stream = tunnel();
        java.io.OutputStream out = stream.tunnelOutput();
        out.write(new byte[10]);
        out.flush();
        anotherHoldsTheWriter();
        Thread ending = Thread.ofVirtual().start(() -> {
            try {
                new Tunnel.Direction(java.io.InputStream.nullInputStream(), out, stream::endTunnelOutput,
                        new java.util.concurrent.atomic.AtomicLong(), 0, true, null, "[test] ").halfClose();
            } catch (IOException e) {
                // the assertions below say so
            }
        });
        others.add(ending);
        TestSupport.eventually("the end waits", () -> connection.writeLock.hasQueuedThread(ending));
        List<Long> waits = java.util.Collections.synchronizedList(new java.util.ArrayList<>());
        RateLimiter.sleeper = waits::add;
        release.countDown();
        assertTrue(ending.join(java.time.Duration.ofSeconds(10)), "the end waits on");
        assertEquals(List.of(1, 0, 0), socket.frameTypes(1));
        assertEquals(List.of(), waits);
    }

    /** Some of a body is in the writer's buffer as the throttling begins: a reset waits with that, once, and does not take it along. */
    @Test
    void aResetBehindABodyFromBefore() throws Exception {
        Http2UpstreamConnection.StreamState stream = open("CONNECT");
        Http2UpstreamConnection.StreamState cancelled = open("CONNECT");
        connection.writeData(stream, new byte[100], 0, 100, false, false);
        RateLimiterProbe.endWaits(release);
        proxy.setThrottle(0, 1);
        connection.cancel(cancelled);
        TestSupport.eventually("the writer waits", () -> connection.writeStartedNanos != 0 || socket.frameTypes(1).size() > 1);
        assertEquals(List.of(1), socket.frameTypes(1), "the body did not wait");
        release.countDown();
        TestSupport.eventually("the reset", () -> socket.frameTypes(3).equals(List.of(1, 3)));
        assertEquals(List.of(1, 0), socket.frameTypes(1));
    }

    /** What a stream's window is owed is not written once the stream is reset; what the connection's is, goes out. */
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void aCreditAfterAReset(boolean throttled) throws Exception {
        Http2UpstreamConnection.StreamState stream = open("CONNECT");
        Http2UpstreamConnection.StreamState other = open("CONNECT");
        if (throttled) proxy.setThrottle(0, 1);
        connection.lockWrites();
        try {
            // (As one that read the body before the reset, and sends its credit after: here they wait in this order.)
            connection.leaveReset(stream, stream.id, io.github.mahmoudimus.http2.ErrorCode.CANCEL);
            connection.sendWindowUpdates(stream, stream.id, 100, 0);
            connection.sendWindowUpdates(other, other.id, 100, 0);
            connection.sendWindowUpdates(stream, stream.id, 100, 50);
        } finally {
            connection.unlockWrites();
        }
        TestSupport.eventually("the reset", () -> socket.frameTypes(1).contains(3));
        TestSupport.eventually("the connection's credit", () -> socket.frameTypes(0).contains(8));
        assertEquals(List.of(1, 8), socket.frameTypes(3));
        List<Integer> own = socket.frameTypes(1);
        assertEquals(own.size() - 1, own.indexOf(3), own + ": nothing after the reset");
    }
}
