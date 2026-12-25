package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.ChainTestSupport.always;
import static org.microproxy.ChainTestSupport.connect;
import static org.microproxy.ChainTestSupport.open;
import static org.microproxy.ChainTestSupport.status;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.OptionalInt;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.ProxyFailure.ConnectFailed.Reason;

/**
 * A chained HTTP/2 proxy that resets or closes the stream of a {@code CONNECT}, or the connection
 * under it, before answering, makes a {@link ProxyFailure.ConnectFailed} that says so, as over
 * HTTP/1.1 ({@link ChainedProxyConnectFailureTest}): {@code CHAINED_PROXY_RESET} for a reset
 * stream, a reset connection or a GOAWAY with an error the connection then ended after, {@code
 * CHAINED_PROXY_CLOSED} for a close, or a stream ended without an answer. A stream the proxy did
 * not process ({@code REFUSED_STREAM}, above GOAWAY's last stream id) is sent again on another
 * connection, and stays {@code OTHER} when that fails twice; so does the proxy's own end. The
 * fake is an h2c "proxy" that does what each case says on the first {@code CONNECT} stream, with
 * explicit frames and no timing.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class Http2ChainedProxyConnectFailureTest {

    private static final int RST_STREAM = 3;
    private static final int GOAWAY = 7;
    private static final int REFUSED_STREAM = 0x7;
    private static final int INTERNAL_ERROR = 0x2;
    private static final int CANCEL = 0x8;
    private static final int PROTOCOL_ERROR = 0x1;
    private static final int ENHANCE_YOUR_CALM = 0xb;

    private final List<AutoCloseable> closeables = new ArrayList<>();
    private final RecordedFlows flows = new RecordedFlows();
    private final List<Throwable> proxyFailures = new CopyOnWriteArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables.reversed()) c.close();
    }

    /** What the fake does when a HEADERS (a {@code CONNECT}) arrives on {@code stream}; {@code n} counts them (1, 2, ...). */
    @FunctionalInterface
    interface OnConnect {
        void on(int n, int stream, Socket socket, OutputStream out) throws Exception;
    }

    /** An h2c chained proxy that does {@code action} for each {@code CONNECT} it is sent. */
    private final class Fake {
        final AtomicInteger streams = new AtomicInteger();
        final AtomicInteger connections = new AtomicInteger();
        /** The RST_STREAM frames the proxy sent: stream id and error code. */
        final java.util.concurrent.BlockingQueue<int[]> resets = new java.util.concurrent.LinkedBlockingQueue<>();
        final TestSupport.RawServer server;

        Fake(OnConnect action) {
            server = TestSupport.rawServer(s -> {
                connections.incrementAndGet();
                DataInputStream in = new DataInputStream(s.getInputStream());
                OutputStream out = s.getOutputStream();
                in.readNBytes(24); // the client preface
                out.write(frame(4, 0, 0, new byte[0])); // SETTINGS
                out.flush();
                while (true) {
                    int length = (in.readUnsignedShort() << 8) | in.readUnsignedByte();
                    int type = in.readUnsignedByte();
                    int flags = in.readUnsignedByte();
                    int stream = in.readInt() & 0x7fffffff;
                    byte[] payload = in.readNBytes(length);
                    if (type == 4 && (flags & 1) == 0) {
                        out.write(frame(4, 1, 0, new byte[0])); // SETTINGS ACK
                        out.flush();
                    } else if (type == RST_STREAM) {
                        resets.add(new int[] {stream, ByteBuffer.wrap(payload).getInt()});
                    } else if (type == 1) {
                        action.on(streams.incrementAndGet(), stream, s, out);
                    }
                }
            });
            closeables.add(server);
        }

        InetSocketAddress address() {
            return server.address();
        }
    }

    private static byte[] frame(int type, int flags, int stream, byte[] payload) {
        return ByteBuffer.allocate(9 + payload.length).put((byte) (payload.length >>> 16))
                .put((byte) (payload.length >>> 8)).put((byte) payload.length).put((byte) type).put((byte) flags)
                .putInt(stream).put(payload).array();
    }

    private static void send(OutputStream out, byte[] frame) throws IOException {
        out.write(frame);
        out.flush();
    }

    private static byte[] rst(int stream, int code) {
        return frame(RST_STREAM, 0, stream, ByteBuffer.allocate(4).putInt(code).array());
    }

    private static byte[] goAway(int lastStream, int code) {
        return frame(GOAWAY, 0, 0, ByteBuffer.allocate(8).putInt(lastStream).putInt(code).array());
    }

    /** A {@code 200} that opens the tunnel: HEADERS, END_HEADERS, with the static table's {@code :status 200}. */
    private static byte[] ok(int stream) {
        return frame(1, 4, stream, new byte[] {(byte) 0x88});
    }

    /** The FIN that follows what the fake sent, and waiting for the proxy to close its end. */
    private static void closeCleanly(Socket s) throws IOException {
        s.shutdownOutput();
        s.getInputStream().readAllBytes();
    }

    /** CONNECTs through MicroProxy chained to {@code chained} over HTTP/2; returns its reply status and the failure, if any. */
    private ProxyFailure.ConnectFailed connectThrough(InetSocketAddress chained) throws IOException {
        HttpProxyServer server = proxyTo(chained);
        try (Socket s = open(server.getListenAddress())) {
            assertEquals(502, status(connect(s, "origin.test:443")));
        }
        FlowRecord record = flows.await(FlowRecord.Kind.TUNNEL);
        assertEquals(502, record.responseCode());
        assertEquals("proxy_failure:connect_failed", record.responseCodeDetails());
        ProxyFailure.ConnectFailed failure = assertInstanceOf(ProxyFailure.ConnectFailed.class,
                record.failure().orElseThrow());
        assertSame(failure.cause(), proxyFailures.getLast());
        return failure;
    }

    private HttpProxyServer proxyTo(InetSocketAddress chained) {
        ChainedProxy proxy = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return chained;
            }

            @Override
            public boolean http2() {
                return true;
            }

            @Override
            public void connectionFailed(Throwable cause) {
                proxyFailures.add(cause);
            }
        };
        HttpProxyServer server = TestBootstrap.bootstrap().withPort(0).withChainProxyManager(always(proxy))
                .plusActivityTracker(flows).start();
        closeables.add(server::abort);
        return server;
    }

    private static ChainedProxyConnectException typed(ProxyFailure.ConnectFailed failure,
            ChainedProxyConnectException.Outcome outcome) {
        ChainedProxyConnectException e = assertInstanceOf(ChainedProxyConnectException.class, failure.cause());
        assertEquals(outcome, e.outcome());
        assertEquals(OptionalInt.empty(), failure.chainedProxyStatus());
        assertTrue(e.getCause() != null, "the cause says what the proxy did");
        return e;
    }

    // -------------------------------------------------------------------------------------------
    // The proxy resets the stream
    // -------------------------------------------------------------------------------------------

    @Test
    void aStreamResetWithCancelIsAReset() throws Exception {
        Fake fake = new Fake((n, id, s, out) -> send(out, rst(id, CANCEL)));
        ProxyFailure.ConnectFailed failure = connectThrough(fake.address());
        assertEquals(Reason.CHAINED_PROXY_RESET, failure.reason());
        ChainedProxyConnectException e = typed(failure, ChainedProxyConnectException.Outcome.RESET);
        assertEquals("the chained proxy reset stream 1 (CANCEL)", e.getMessage());
        assertEquals(1, fake.streams.get());
    }

    @Test
    void aStreamResetWithInternalErrorIsAReset() throws Exception {
        Fake fake = new Fake((n, id, s, out) -> send(out, rst(id, INTERNAL_ERROR)));
        ProxyFailure.ConnectFailed failure = connectThrough(fake.address());
        assertEquals(Reason.CHAINED_PROXY_RESET, failure.reason());
        assertEquals("the chained proxy reset stream 1 (INTERNAL_ERROR)",
                typed(failure, ChainedProxyConnectException.Outcome.RESET).getMessage());
    }

    // -------------------------------------------------------------------------------------------
    // The proxy did not process the stream: sent again, as everywhere else
    // -------------------------------------------------------------------------------------------

    @Test
    void aRefusedStreamIsSentAgainOnAnotherStreamAndOpensTheTunnel() throws Exception {
        Fake fake = new Fake((n, id, s, out) -> send(out, n == 1 ? rst(id, REFUSED_STREAM) : ok(id)));
        HttpProxyServer server = proxyTo(fake.address());
        try (Socket s = open(server.getListenAddress())) {
            assertEquals(200, status(connect(s, "origin.test:443")));
        }
        assertEquals(2, fake.streams.get());
        assertTrue(proxyFailures.isEmpty(), proxyFailures.toString());
    }

    @Test
    void aStreamAboveGoAwaysLastStreamIsSentAgainOnANewConnection() throws Exception {
        Fake fake = new Fake((n, id, s, out) -> send(out, n == 1 ? goAway(0, 0) : ok(id)));
        HttpProxyServer server = proxyTo(fake.address());
        try (Socket s = open(server.getListenAddress())) {
            assertEquals(200, status(connect(s, "origin.test:443")));
        }
        assertEquals(2, fake.streams.get());
        assertEquals(2, fake.connections.get());
        assertTrue(proxyFailures.isEmpty(), proxyFailures.toString());
    }

    @Test
    void streamsTheProxyKeepsRefusingStayUntypedOther() throws Exception {
        Fake fake = new Fake((n, id, s, out) -> send(out, rst(id, REFUSED_STREAM)));
        ProxyFailure.ConnectFailed failure = connectThrough(fake.address());
        assertEquals(Reason.OTHER, failure.reason());
        assertFalse(failure.cause() instanceof ChainedProxyConnectException);
        assertTrue(failure.cause().getMessage().contains("left 2 HTTP/2 streams unprocessed"),
                failure.cause().getMessage());
        assertEquals(2, fake.streams.get());
    }

    @Test
    void goAwayWithAnErrorBelowTheStreamIsSentAgainThenStaysOther() throws Exception {
        Fake fake = new Fake((n, id, s, out) -> send(out, goAway(0, ENHANCE_YOUR_CALM)));
        ProxyFailure.ConnectFailed failure = connectThrough(fake.address());
        assertEquals(Reason.OTHER, failure.reason());
        assertFalse(failure.cause() instanceof ChainedProxyConnectException);
        assertEquals(2, fake.streams.get());
        assertEquals(2, fake.connections.get());
    }

    // -------------------------------------------------------------------------------------------
    // The connection under the stream
    // -------------------------------------------------------------------------------------------

    @Test
    void goAwayWithAnErrorThenAClosedConnectionIsAReset() throws Exception {
        // Last stream 1: the CONNECT may have been processed, and the proxy fails the connection.
        Fake fake = new Fake((n, id, s, out) -> {
            send(out, goAway(id, INTERNAL_ERROR));
            closeCleanly(s);
        });
        ProxyFailure.ConnectFailed failure = connectThrough(fake.address());
        assertEquals(Reason.CHAINED_PROXY_RESET, failure.reason());
        ChainedProxyConnectException e = typed(failure, ChainedProxyConnectException.Outcome.RESET);
        assertTrue(e.getMessage().contains("GOAWAY (INTERNAL_ERROR)"), e.getMessage());
        assertEquals(1, fake.streams.get());
    }

    @Test
    void goAwayWithoutAnErrorThenAClosedConnectionIsClosed() throws Exception {
        Fake fake = new Fake((n, id, s, out) -> {
            send(out, goAway(id, 0));
            closeCleanly(s);
        });
        ProxyFailure.ConnectFailed failure = connectThrough(fake.address());
        assertEquals(Reason.CHAINED_PROXY_CLOSED, failure.reason());
        typed(failure, ChainedProxyConnectException.Outcome.CLOSED);
        assertEquals(1, fake.streams.get());
    }

    @Test
    void aClosedConnectionIsClosed() throws Exception {
        Fake fake = new Fake((n, id, s, out) -> closeCleanly(s));
        ProxyFailure.ConnectFailed failure = connectThrough(fake.address());
        assertEquals(Reason.CHAINED_PROXY_CLOSED, failure.reason());
        ChainedProxyConnectException e = typed(failure, ChainedProxyConnectException.Outcome.CLOSED);
        assertEquals("chained proxy refused CONNECT: connection closed", e.getMessage());
        assertEquals(1, fake.streams.get());
    }

    @Test
    void aResetConnectionIsAReset() throws Exception {
        Fake fake = new Fake((n, id, s, out) -> {
            s.setSoLinger(true, 0);
            s.close();
        });
        ProxyFailure.ConnectFailed failure = connectThrough(fake.address());
        assertEquals(Reason.CHAINED_PROXY_RESET, failure.reason());
        ChainedProxyConnectException e = typed(failure, ChainedProxyConnectException.Outcome.RESET);
        assertInstanceOf(java.net.SocketException.class, e.getCause().getCause());
        assertEquals(1, fake.streams.get());
    }

    // -------------------------------------------------------------------------------------------
    // The stream ends without an answer
    // -------------------------------------------------------------------------------------------

    /** The stream error the proxy answers a malformed response with (RFC 9113 section 8.1.1). */
    private static void assertResetWithProtocolError(Fake fake, int stream) throws InterruptedException {
        int[] rst = fake.resets.poll(10, TimeUnit.SECONDS);
        assertTrue(rst != null, "the proxy resets the stream");
        assertEquals(stream, rst[0]);
        assertEquals(PROTOCOL_ERROR, rst[1]);
    }

    @Test
    void aStreamEndedBeforeAnyHeadersIsClosedAndResetWithProtocolError() throws Exception {
        // An empty DATA with END_STREAM, and no HEADERS before it: malformed, so the proxy
        // resets the stream with PROTOCOL_ERROR; the CONNECT reports it as closed.
        Fake fake = new Fake((n, id, s, out) -> send(out, frame(0, 1, id, new byte[0])));
        ProxyFailure.ConnectFailed failure = connectThrough(fake.address());
        assertEquals(Reason.CHAINED_PROXY_CLOSED, failure.reason());
        ChainedProxyConnectException e = typed(failure, ChainedProxyConnectException.Outcome.CLOSED);
        assertTrue(e.getMessage().contains("connection closed"), e.getMessage());
        assertResetWithProtocolError(fake, 1);
        assertEquals(1, fake.streams.get());
    }

    /** HEADERS {@code :status 100}, END_HEADERS (the static table has no 100: a literal with the name from entry 8). */
    private static byte[] interim(int stream, int flags) {
        return frame(1, 4 | flags, stream, new byte[] {0x08, 0x03, '1', '0', '0'});
    }

    @Test
    void anInterimAnswerThenEndStreamIsClosedWhateverTheExchangeConsumed() throws Exception {
        // The 100 and the END_STREAM arrive back to back. Whether the exchange has taken the 100
        // from the stream's queue by the time the END_STREAM is read is a race; the outcome does
        // not depend on it: it is decided by the stream having no final head (state, not queue).
        Fake fake = new Fake((n, id, s, out) -> {
            byte[] end = frame(0, 1, id, new byte[0]);
            byte[] both = new byte[interim(id, 0).length + end.length];
            System.arraycopy(interim(id, 0), 0, both, 0, interim(id, 0).length);
            System.arraycopy(end, 0, both, interim(id, 0).length, end.length);
            send(out, both);
        });
        ProxyFailure.ConnectFailed failure = connectThrough(fake.address());
        assertEquals(Reason.CHAINED_PROXY_CLOSED, failure.reason());
        typed(failure, ChainedProxyConnectException.Outcome.CLOSED);
        assertResetWithProtocolError(fake, 1);
    }

    @Test
    void anInterimAnswerEndingTheStreamIsClosed() throws Exception {
        // HEADERS :status 100 carrying END_STREAM: an interim response cannot end the stream.
        Fake fake = new Fake((n, id, s, out) -> send(out, interim(id, 1)));
        ProxyFailure.ConnectFailed failure = connectThrough(fake.address());
        assertEquals(Reason.CHAINED_PROXY_CLOSED, failure.reason());
        typed(failure, ChainedProxyConnectException.Outcome.CLOSED);
        assertResetWithProtocolError(fake, 1);
    }

    // -------------------------------------------------------------------------------------------
    // The proxy's own end
    // -------------------------------------------------------------------------------------------

    @Test
    void theProxyAbortingWhileTheConnectIsPendingIsNoFailureOfTheChainedProxys() throws Exception {
        CountDownLatch asked = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(1);
        Fake fake = new Fake((n, id, s, out) -> {
            asked.countDown();
            TestSupport.await(done, 30, TimeUnit.SECONDS);
        });
        closeables.add(done::countDown);
        HttpProxyServer server = proxyTo(fake.address());
        Socket client = open(server.getListenAddress());
        closeables.add(client);
        TestSupport.write(client.getOutputStream(), "CONNECT origin.test:443 HTTP/1.1\r\nHost: origin.test:443\r\n\r\n");
        assertTrue(asked.await(10, TimeUnit.SECONDS), "the chained proxy got the CONNECT");
        // The proxy closes its connections: its doing, not the chained proxy's.
        server.abort();
        FlowRecord record = flows.await(FlowRecord.Kind.TUNNEL);
        assertEquals("downstream_local_disconnect", record.responseCodeDetails());
        assertTrue(record.failure().isEmpty(), String.valueOf(record.failure()));
        assertEquals(List.of(), proxyFailures, "the chained proxy is not told");
    }
}
