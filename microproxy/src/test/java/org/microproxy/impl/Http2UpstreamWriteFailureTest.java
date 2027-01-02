package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.http2.HeaderField;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.ChainedProxyConnectException;
import org.microproxy.HttpProxyServer;
import org.microproxy.MicroProxy;
import org.microproxy.ProxyFailure.ConnectFailed.Reason;
import org.microproxy.TestBootstrap;

/**
 * A write to a chained HTTP/2 proxy that fails (the {@code CONNECT}'s own HEADERS), decided by
 * {@code writeFailed()} and {@code open()} alone: the socket's input delivers the proxy's SETTINGS
 * and then blocks until the socket is closed, so the reader never sees a reset, and its output
 * throws what each test says. No timing: the failure is thrown by the write itself.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class Http2UpstreamWriteFailureTest {

    private static final byte[] EMPTY_SETTINGS = {0, 0, 0, 4, 0, 0, 0, 0, 0};

    private HttpProxyServer server;
    private Http2UpstreamConnection connection;

    @AfterEach
    void tearDown() {
        if (connection != null) connection.close(new IOException("test over"));
        if (server != null) server.abort();
    }

    /**
     * A socket that is the chained proxy's, as far as the connection can tell: its input is the
     * proxy's SETTINGS, then what a test adds ({@link #input}), until it is closed; its output
     * is kept ({@link #written}).
     */
    static final class FakeSocket extends Socket {
        private static final byte[] END = new byte[0];
        final CountDownLatch closed = new CountDownLatch(1);
        final java.util.concurrent.BlockingQueue<byte[]> input = new java.util.concurrent.LinkedBlockingQueue<>();
        final java.io.ByteArrayOutputStream written = new java.io.ByteArrayOutputStream();
        volatile Runnable beforeWrite = () -> {};
        volatile Flushing flushing = () -> {};
        volatile SocketException writeFailure;
        /** Once set, what is written past this many bytes in all fails with {@link #writeFailure}. */
        volatile int failPast = -1;

        /** Run by each flush. */
        interface Flushing {
            void run() throws IOException;
        }

        FakeSocket() {
            input.add(EMPTY_SETTINGS);
        }

        @Override
        public InputStream getInputStream() {
            return new InputStream() {
                ByteArrayInputStream current = new ByteArrayInputStream(new byte[0]);

                @Override
                public int read() throws IOException {
                    byte[] one = new byte[1];
                    return read(one, 0, 1) < 0 ? -1 : one[0] & 0xff;
                }

                @Override
                public int read(byte[] dst, int off, int len) throws IOException {
                    while (true) {
                        int n = current.read(dst, off, len);
                        if (n > 0) return n;
                        byte[] next;
                        try {
                            next = input.take();
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                            return -1;
                        }
                        if (next == END) {
                            input.add(END);
                            return -1;
                        }
                        current = new ByteArrayInputStream(next);
                    }
                }
            };
        }

        /** The types of the frames written for stream {@code id}, in order (past the preface). */
        List<Integer> frameTypes(int id) {
            byte[] out;
            synchronized (written) {
                out = written.toByteArray();
            }
            List<Integer> types = new java.util.ArrayList<>();
            int at = out.length >= 24 && out[0] == 'P' ? 24 : 0;
            while (at + 9 <= out.length) {
                int length = (out[at] & 0xff) << 16 | (out[at + 1] & 0xff) << 8 | out[at + 2] & 0xff;
                int stream = (out[at + 5] & 0x7f) << 24 | (out[at + 6] & 0xff) << 16 | (out[at + 7] & 0xff) << 8
                        | out[at + 8] & 0xff;
                if (stream == id) types.add(out[at + 3] & 0xff);
                at += 9 + length;
            }
            return types;
        }

        @Override
        public OutputStream getOutputStream() {
            return new OutputStream() {
                @Override
                public void write(int b) throws IOException {
                    write(new byte[] {(byte) b}, 0, 1);
                }

                @Override
                public void write(byte[] bytes, int off, int len) throws IOException {
                    beforeWrite.run();
                    SocketException failure = writeFailure;
                    synchronized (written) {
                        int room = failPast < 0 ? len : Math.max(0, Math.min(len, failPast - written.size()));
                        if (failPast < 0 && failure != null) throw failure;
                        written.write(bytes, off, room);
                        if (room < len) throw failure;
                    }
                }

                @Override
                public void flush() throws IOException {
                    flushing.run();
                }
            };
        }

        @Override
        public void setSoTimeout(int timeout) {}

        @Override
        public void setTcpNoDelay(boolean on) {}

        @Override
        public synchronized void close() {
            closed.countDown();
            input.add(END);
        }

        @Override
        public boolean isClosed() {
            return closed.getCount() == 0;
        }
    }

    private FakeSocket start() throws Exception {
        return start(TestBootstrap.bootstrap());
    }

    private FakeSocket start(org.microproxy.HttpProxyServerBootstrap bootstrap) throws Exception {
        server = bootstrap.withPort(0).start();
        DefaultHttpProxyServer impl = (DefaultHttpProxyServer) server;
        assertNotNull(impl.http2Proxies, "the http2-codec module");
        FakeSocket socket = new FakeSocket();
        ServerConnection carrier = new ServerConnection("k", "proxy.test:3128", null, false, socket, null, null,
                new InetSocketAddress("127.0.0.1", 3128), null, impl.trackers);
        connection = new Http2UpstreamConnection(impl, impl.http2Proxies, carrier,
                new Http2Origins.Key("test", "proxy.test:3128"), null);
        connection.start();
        return socket;
    }

    /** Opens a stream with a {@code CONNECT}, whose HEADERS write is the one that fails. */
    private IOException openConnect() {
        Http2UpstreamConnection.StreamState stream = connection.reserve(false, false, "[test] ", null);
        assertNotNull(stream);
        return assertThrows(IOException.class, () -> connection.open(stream, List.of(
                new HeaderField(":method", "CONNECT"), new HeaderField(":authority", "origin.test:443")), false));
    }

    /**
     * A request's HEADERS whose write fails part way through the frame leave nothing counted on the
     * writing thread: all that was counted for the stream is reported, before the failure is thrown.
     */
    private final org.microproxy.FullFlowContext exchange = new org.microproxy.FullFlowContext(
            new org.microproxy.FlowContext(1, () -> null, () -> null, new org.microproxy.ClientDetails()),
            "origin.test:80", null, new InetSocketAddress("127.0.0.1", 80), () -> null);

    @Test
    void aWriteThatFailsMidFrameLeavesNothingOnTheThread() throws Exception {
        java.util.concurrent.atomic.AtomicLong sent = new java.util.concurrent.atomic.AtomicLong();
        java.util.Set<Thread> reporting = java.util.concurrent.ConcurrentHashMap.newKeySet();
        FakeSocket socket = start(TestBootstrap.bootstrap().plusActivityTracker(new org.microproxy.ActivityTracker() {
            @Override
            public void bytesSentToServer(org.microproxy.FullFlowContext flow, int n) {
                if (flow != exchange) return;
                sent.addAndGet(n);
                reporting.add(Thread.currentThread());
            }
        }));
        org.microproxy.TestSupport.eventually("the preface written", () -> {
            synchronized (socket.written) {
                return socket.written.size() > 0;
            }
        });
        int before;
        synchronized (socket.written) {
            before = socket.written.size();
        }
        socket.writeFailure = new SocketException("Broken pipe");
        // (Into the HEADERS frame: its 9-byte header and some of its block.)
        socket.failPast = before + 12;
        Http2UpstreamConnection.StreamState stream = connection.reserve(false, false, "[test] ", exchange);
        assertNotNull(stream);
        assertThrows(IOException.class, () -> connection.open(stream, List.of(new HeaderField(":method", "GET"),
                new HeaderField(":scheme", "http"), new HeaderField(":authority", "origin.test"),
                new HeaderField(":path", "/a-path-long-enough-for-several-bytes")), true));
        assertFalse(TrackedBytes.pendingOnThisThread(), "nothing left on the writing thread");
        assertTrue(sent.get() > 0, "the stream's HEADERS reported");
        assertEquals(java.util.Set.of(Thread.currentThread()), reporting, "by the writing thread");
    }

    @Test
    void aConnectsOwnHeadersWriteThatTheProxyResetIsAReset() throws Exception {
        FakeSocket socket = start();
        SocketException reset = new SocketException("Connection reset");
        socket.writeFailure = reset;

        IOException e = openConnect();
        Http2UpstreamConnection.PeerEnded ended = assertInstanceOf(Http2UpstreamConnection.PeerEnded.class, e);
        assertEquals(Http2UpstreamConnection.PeerEnded.Kind.RESET, ended.kind);
        // What tunnelOverHttp2 makes of it: the typed exception, with the socket's in its cause chain.
        IOException typed = ClientConnection.chainedProxyEnded(e);
        ChainedProxyConnectException connect = assertInstanceOf(ChainedProxyConnectException.class, typed);
        assertEquals(ChainedProxyConnectException.Outcome.RESET, connect.outcome());
        assertEquals(Reason.CHAINED_PROXY_RESET, Reason.of(typed));
        Throwable root = typed;
        while (root.getCause() != null && root != reset) root = root.getCause();
        assertEquals(reset, root);
        assertTrue(connection.isClosed());
    }

    /**
     * A write waiting for send window that ends (interrupted, here) as the proxy shuts the
     * connection down fails for the shutdown's reason, the wait's own failure kept beside it.
     */
    @Test
    void aWindowWaitEndedAsTheProxyShutsTheConnectionDownFailsForTheShutdown() throws Exception {
        FakeSocket socket = start();
        Http2UpstreamConnection.StreamState stream = connection.reserve(false, false, "[test] ", null);
        assertNotNull(stream);
        connection.open(stream, List.of(new HeaderField(":method", "POST"), new HeaderField(":scheme", "http"),
                new HeaderField(":authority", "origin.test"), new HeaderField(":path", "/")), false);
        AtomicReference<Throwable> thrown = new AtomicReference<>();
        AtomicReference<Boolean> interruptKept = new AtomicReference<>();
        CountDownLatch over = new CountDownLatch(1);
        // More than the default windows: the write waits for window the proxy never opens.
        Thread writer = Thread.ofPlatform().daemon().start(() -> {
            try {
                connection.writeData(stream, new byte[70_000], 0, 70_000, true, true);
            } catch (Throwable t) {
                thrown.set(t);
                interruptKept.set(Thread.currentThread().isInterrupted());
            } finally {
                over.countDown();
            }
        });
        org.microproxy.TestSupport.eventually("the write waiting for window", () -> waitingForWindow()
                || over.getCount() == 0);
        assertEquals(1, over.getCount(), () -> "the write ended: " + thrown.get());
        // The shutdown's GOAWAY is written once its cause is set, before the connection closes:
        // the wait ends then.
        AtomicReference<Boolean> done = new AtomicReference<>(false);
        socket.beforeWrite = () -> {
            if (done.getAndSet(true)) return;
            writer.interrupt();
            try {
                assertTrue(over.await(30, TimeUnit.SECONDS), "the write's wait ended");
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        };
        connection.shutdown("drain test");
        assertTrue(over.await(30, TimeUnit.SECONDS));
        IOException failure = assertInstanceOf(IOException.class, thrown.get());
        assertNotNull(failure.getCause(), "the shutdown's cause");
        assertEquals("HTTP/2 connection to the server closed: drain test", failure.getCause().getMessage());
        assertEquals(1, failure.getSuppressed().length);
        assertEquals(java.io.InterruptedIOException.class, failure.getSuppressed()[0].getClass());
        assertEquals(true, interruptKept.get(), "the writer's interrupt restored");
    }

    /** Whether a write waits for send window to open: on the condition itself, not for a lock. */
    private boolean waitingForWindow() {
        connection.stateLock.lock();
        try {
            return connection.stateLock.hasWaiters(connection.windowOpened);
        } finally {
            connection.stateLock.unlock();
        }
    }

    /** Opens a {@code CONNECT} stream, its HEADERS written. */
    private Http2UpstreamConnection.StreamState openedConnect() throws IOException {
        Http2UpstreamConnection.StreamState stream = connection.reserve(false, false, "[test] ", null);
        assertNotNull(stream);
        connection.open(stream, List.of(new HeaderField(":method", "CONNECT"),
                new HeaderField(":authority", "origin.test:443")), false);
        return stream;
    }

    /**
     * A stream cut (by a deadline) whose RST_STREAM waits for the writer keeps its place among the
     * proxy's concurrent streams when its exchange is done with it meanwhile: until the proxy has
     * been told, it counts against the proxy's limit.
     */
    @Test
    void aCutStreamKeepsItsPlaceUntilItsResetIsWrittenThoughItsExchangeIsDone() throws Exception {
        FakeSocket socket = start();
        Http2UpstreamConnection.StreamState stream = openedConnect();
        assertEquals(1, connection.streamCount());
        CountDownLatch writing = new CountDownLatch(1);
        CountDownLatch writerGoes = new CountDownLatch(1);
        socket.beforeWrite = () -> {
            writing.countDown();
            try {
                writerGoes.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        };
        try {
            connection.cut(stream);
            assertTrue(writing.await(30, TimeUnit.SECONDS), "the RST_STREAM's write started");
            // Its exchange, failed by the cut, is done with it.
            connection.cancel(stream);
            assertEquals(1, connection.streamCount(), "counted until its RST_STREAM is out");
        } finally {
            writerGoes.countDown();
        }
        org.microproxy.TestSupport.eventually("the stream's place given back", () -> connection.streamCount() == 0);
    }

    /**
     * A stream reset (by a deadline) as its HEADERS are about to be written, its id assigned: the
     * HEADERS still go, then its RST_STREAM. A RST_STREAM alone would name a stream the proxy
     * never saw opened, a connection error ending every stream on the connection.
     */
    @Test
    void aStreamResetBeforeItsHeadersAreWrittenIsOpenedThenReset() throws Exception {
        AtomicReference<Http2UpstreamConnection.StreamState> opening = new AtomicReference<>();
        FakeSocket socket = start(TestBootstrap.bootstrap().withFrameInterceptor((frame, direction, context) -> {
            Http2UpstreamConnection.StreamState s = opening.get();
            if (s != null && frame instanceof org.microproxy.frames.Http2Frame.Headers) connection.cut(s);
            return frame;
        }));
        Http2UpstreamConnection.StreamState stream = connection.reserve(false, false, "[test] ", null);
        assertNotNull(stream);
        opening.set(stream);
        connection.open(stream, List.of(new HeaderField(":method", "CONNECT"),
                new HeaderField(":authority", "origin.test:443")), false);
        // HEADERS (1), then RST_STREAM (3).
        org.microproxy.TestSupport.eventually("the stream's RST_STREAM written", () -> socket.frameTypes(1).size() == 2);
        assertEquals(List.of(1, 3), socket.frameTypes(1));
        assertTrue(connection.usable());
    }

    /** An empty DATA frame that ends a reset stream fails as the stream does. */
    @Test
    void anEmptyEndOfAResetStreamFailsAsTheStreamDoes() throws Exception {
        start();
        Http2UpstreamConnection.StreamState stream = connection.reserve(false, false, "[test] ", null);
        assertNotNull(stream);
        connection.open(stream, List.of(new HeaderField(":method", "POST"), new HeaderField(":scheme", "http"),
                new HeaderField(":authority", "origin.test"), new HeaderField(":path", "/")), false);
        connection.cut(stream);
        IOException e = assertThrows(IOException.class, () -> connection.writeData(stream, new byte[0], 0, 0, true, true));
        assertNotNull(e.getMessage());
    }

    /**
     * A stream reset for the proxy's protocol error (DATA before its response head) keeps its
     * place among the proxy's concurrent streams until its RST_STREAM is written.
     */
    @Test
    void aStreamResetForAProtocolErrorKeepsItsPlaceUntilItsResetIsWritten() throws Exception {
        FakeSocket socket = start();
        openedConnect();
        CountDownLatch writing = new CountDownLatch(1);
        CountDownLatch writerGoes = new CountDownLatch(1);
        socket.beforeWrite = () -> {
            writing.countDown();
            try {
                writerGoes.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        };
        try {
            // DATA on stream 1, one octet: no response head came before it.
            socket.input.add(new byte[] {0, 0, 1, 0, 0, 0, 0, 0, 1, 'x'});
            assertTrue(writing.await(30, TimeUnit.SECONDS), "the RST_STREAM's write started");
            assertEquals(1, connection.streamCount(), "counted until its RST_STREAM is out");
        } finally {
            writerGoes.countDown();
        }
        org.microproxy.TestSupport.eventually("the stream's place given back", () -> connection.streamCount() == 0);
        assertEquals(List.of(1, 3), socket.frameTypes(1));
    }

    /** A RST_STREAM whose write fails ends the connection, as any other failed write does. */
    @Test
    void aResetWhoseWriteFailsEndsTheConnection() throws Exception {
        FakeSocket socket = start();
        Http2UpstreamConnection.StreamState stream = openedConnect();
        socket.writeFailure = new SocketException("Broken pipe");
        connection.cancel(stream);
        assertFalse(connection.usable());
        assertTrue(connection.isClosed());
    }

    @Test
    void aWriteThatFailsOnceTheProxyIsClosingStaysOther() throws Exception {
        FakeSocket socket = start();
        // The connection starts closing (as when the proxy stops or aborts) as the write begins,
        // and the write then fails on the socket it closed.
        AtomicReference<Boolean> done = new AtomicReference<>(false);
        socket.beforeWrite = () -> {
            if (done.getAndSet(true)) return;
            connection.close(new IOException("the proxy is stopping"));
            socket.writeFailure = new SocketException("Socket closed");
        };
        // (The preface was written before the hook was set.)
        IOException e = openConnect();
        assertInstanceOf(SocketException.class, e);
        assertFalse(e instanceof Http2UpstreamConnection.PeerEnded);
        IOException typed = ClientConnection.chainedProxyEnded(e);
        assertFalse(typed instanceof ChainedProxyConnectException, String.valueOf(typed));
        assertEquals(Reason.OTHER, Reason.of(typed));
    }
}
