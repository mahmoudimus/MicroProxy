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
        proxy = TestBootstrap.bootstrap().withPort(0).withIdleConnectionTimeout(java.time.Duration.ZERO)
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
        Http2UpstreamConnection.stuckNanos = TimeUnit.SECONDS.toNanos(1);
        Http2UpstreamConnection.looked = () -> {};
    }

    private Http2UpstreamConnection.StreamState open(String method) throws IOException {
        Http2UpstreamConnection.StreamState stream = connection.reserve(false, "[test] ", null);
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
        Http2UpstreamConnection.StreamState stream = connection.reserve(false, "[test] ", null);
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
        Http2UpstreamConnection.StreamState stream = inner.reserve(false, "[test] ", null);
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
}
