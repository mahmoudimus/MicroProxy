package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http2.Frame;
import io.github.mahmoudimus.http2.Http2Settings;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.IntSupplier;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.microproxy.frames.FrameDirection;
import org.microproxy.frames.Http2Frame;
import org.microproxy.impl.HandedFramesProbe;
import org.microproxy.impl.Http2Probe;
import org.microproxy.stats.StatsRegistry;

/**
 * A thread that reads an HTTP/2 connection never waits to write: what it must answer waits for
 * whoever writes, in order, up to a bound.
 */
class Http2HandedFramesTest {

    private static final String DOWN = "http2.downstream.";
    private static final String UP = "http2.upstream.";

    private final StatsRegistry stats = StatsRegistry.builder().perHostClusters(true).build();
    private final List<AutoCloseable> closing = new ArrayList<>();
    private final AtomicInteger asked = new AtomicInteger();
    private final CountDownLatch answer = new CountDownLatch(1);

    @AfterEach
    void tearDown() {
        HandedFramesProbe.reset();
        answer.countDown();
        for (int i = closing.size() - 1; i >= 0; i--) {
            try {
                closing.get(i).close();
            } catch (Exception e) {
                // next
            }
        }
    }

    /** Answers {@code /held} once {@link #answer} opens, anything else at once. */
    private HttpServer origin() {
        HttpServer origin = TestSupport.origin(exchange -> {
            asked.incrementAndGet();
            if (exchange.getRequestURI().getPath().equals("/held")) {
                try {
                    answer.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
        });
        closing.add(() -> origin.stop(0));
        return origin;
    }

    /** A proxy that lets a client send as many PINGs and SETTINGS as it likes, by their rate. */
    private HttpProxyServer proxy() {
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true).withStats(stats)
                .withHttp2Options(Http2Options.builder().maxPings(1_000_000).maxSettings(1_000_000).build()).start();
        closing.add(proxy::abort);
        return proxy;
    }

    private H2TestClient client(HttpProxyServer proxy, HttpServer origin) throws Exception {
        H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), "127.0.0.1:" + origin.getAddress().getPort())
                .handshake();
        closing.add(c);
        // (The proxy's own writes are over once this is answered.)
        c.ping(-1);
        c.awaitFrame(f -> f instanceof Frame.Ping p && p.ack());
        return c;
    }

    @Test
    void theReaderGoesOnWhileAWriterWaitsAndItsAnswersComeInTheirOrder() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer proxy = proxy();
        H2TestClient c = client(proxy, origin);
        try (HandedFramesProbe.Writer writer = HandedFramesProbe.holdClients(proxy)) {
            c.ping(1);
            c.writer.writeSettings(Map.of(Http2Settings.HEADER_TABLE_SIZE, 0L));
            c.ping(2);
            // (A stream that depends on itself: a stream error.)
            c.writer.writeHeaders(1, c.encoder.encode(c.request("GET", "/never")), true, new Frame.PrioritySpec(1, false, 1));
            c.ping(3);
            c.get(3, "/now");
            TestSupport.eventually("the request read, and sent on", () -> asked.get() == 1);
            assertEquals(5, writer.handed());
        }
        List<String> came = new ArrayList<>();
        while (came.size() < 5) {
            switch (c.reader.readFrame()) {
                case Frame.Ping p -> came.add("PING " + p.opaqueData());
                case Frame.Settings s -> came.add("SETTINGS " + s.ack());
                case Frame.RstStream r -> came.add("RST_STREAM " + r.streamId() + " " + r.error());
                default -> { }
            }
        }
        assertEquals(List.of("PING 1", "SETTINGS true", "PING 2", "RST_STREAM 1 PROTOCOL_ERROR", "PING 3"), came);
    }

    /** With no other writer the socket may be full all the same: the reader must not find out by writing. */
    @Test
    void theReaderGoesOnWhenItsOwnAnswerIsWhatWaits() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer proxy = proxy();
        H2TestClient c = client(proxy, origin);
        CountDownLatch begun = new CountDownLatch(1);
        CountDownLatch go = new CountDownLatch(1);
        closing.add(go::countDown);
        HandedFramesProbe.stallNextWrite(proxy, begun, go);
        IntSupplier waiting = HandedFramesProbe.toClients(proxy);
        c.ping(1);
        assertTrue(begun.await(30, TimeUnit.SECONDS));
        c.ping(2);
        c.get(1, "/now");
        TestSupport.eventually("the request read, and sent on", () -> asked.get() == 1);
        assertEquals(1, waiting.getAsInt());
        go.countDown();
        assertEquals(1, ((Frame.Ping) c.awaitFrame(f -> f instanceof Frame.Ping)).opaqueData());
        assertEquals(2, ((Frame.Ping) c.awaitFrame(f -> f instanceof Frame.Ping)).opaqueData());
        assertEquals(204, c.response(1).status());
        assertEquals(0, waiting.getAsInt());
    }

    /** HEADERS that wait for the lock as the client's smaller table comes are encoded for that table. */
    @Test
    void aSmallerTableIsInForceForTheHeadersAfterItsAcknowledgement() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer proxy = proxy();
        H2TestClient c = client(proxy, origin);
        c.get(1, "/now");
        assertEquals(204, c.response(1).status());
        c.get(3, "/held");
        TestSupport.eventually("the second request", () -> asked.get() == 2);
        try (HandedFramesProbe.Writer writer = HandedFramesProbe.holdClients(proxy)) {
            c.writer.writeSettings(Map.of(Http2Settings.HEADER_TABLE_SIZE, 0L));
            c.writer.flush();
            TestSupport.eventually("the SETTINGS", () -> writer.handed() == 1);
            answer.countDown();
        }
        Frame next = c.reader.readFrame();
        while (!(next instanceof Frame.Settings s && s.ack())) next = c.reader.readFrame();
        c.decoder.setMaxHeaderTableSize(0);
        Frame.Headers head = (Frame.Headers) c.reader.readFrame();
        // (The block must begin with the new size, or the decoder refuses it.)
        assertTrue(c.decoder.decode(3, head.fieldBlock()).stream()
                .anyMatch(f -> f.name().equals(":status") && f.value().equals("204")));
    }

    @Test
    void aClientMayLeaveSoManyAnswersUnreadAndNoMore() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer proxy = proxy();
        H2TestClient c = client(proxy, origin);
        for (int id = 1; id < 20; id += 2) c.get(id, "/held");
        TestSupport.eventually("the requests", () -> asked.get() == 10);
        assertEquals(10, MetricsAssertions.value(stats, DOWN + "streams_active"));
        try (HandedFramesProbe.Writer writer = HandedFramesProbe.holdClients(proxy)) {
            for (int i = 0; i < HandedFramesProbe.MAX; i++) c.writer.writePing(false, i);
            c.get(21, "/now");
            TestSupport.eventually("the request after them", () -> asked.get() == 11);
            assertEquals(HandedFramesProbe.MAX, writer.handed());
            assertFalse(writer.closed());
            assertEquals(0, MetricsAssertions.value(stats, DOWN + "outbound_control_flood"));
            c.ping(-2);
            TestSupport.eventually("the connection closed", writer::closed);
            TestSupport.eventually("nothing left", () -> writer.handed() == 0);
            assertTrue(c.closedByServer());
        }
        assertEquals(1, MetricsAssertions.value(stats, DOWN + "outbound_control_flood"));
        answer.countDown();
        MetricsAssertions.awaitValue(stats, DOWN + "streams_active", 0);
        MetricsAssertions.awaitValue(stats, "http.downstream_cx_active", 0);
    }

    // ---------------------------------------------------------------------------------------
    // Towards a server
    // ---------------------------------------------------------------------------------------

    private H2TestOrigin h2Origin(H2TestOrigin.Handler handler) throws Exception {
        H2TestOrigin origin = new H2TestOrigin(Http2UpstreamTest.originContext(), handler);
        closing.add(origin);
        return origin;
    }

    private HttpProxyServer start(HttpProxyServerBootstrap bootstrap) {
        HttpProxyServer proxy = bootstrap.withStats(stats).start();
        closing.add(proxy::abort);
        return proxy;
    }

    private H2TestClient client(HttpProxyServer proxy, H2TestOrigin origin) throws Exception {
        H2TestClient c = H2TestClient.connect(proxy.getListenAddress(), "localhost:" + origin.port(),
                Http2UpstreamTest.proxyCa.clientContext()).handshake();
        closing.add(c);
        return c;
    }

    /** Frames that do not decode are stream errors, answered each: no other frame need come between them. */
    @Test
    void framesThatDoNotDecodeAreAnsweredUpToTheLimitToo() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer proxy = proxy();
        H2TestClient c = client(proxy, origin);
        try (HandedFramesProbe.Writer writer = HandedFramesProbe.holdClients(proxy)) {
            // A PRIORITY frame of 4 bytes, one too few, for a stream not opened.
            byte[] priority = {0, 0, 4, 2, 0, 0, 0, 0, 3, 0, 0, 0, 0};
            java.io.ByteArrayOutputStream all = new java.io.ByteArrayOutputStream();
            for (int i = 0; i <= HandedFramesProbe.MAX; i++) all.write(priority);
            c.tls.getOutputStream().write(all.toByteArray());
            c.tls.getOutputStream().flush();
            MetricsAssertions.awaitValue(stats, DOWN + "outbound_control_flood", 1);
            TestSupport.eventually("the connection's last frame",
                    () -> writer.closed() || writer.handed() > HandedFramesProbe.MAX);
        }
        assertEquals(ErrorCode.ENHANCE_YOUR_CALM, c.awaitGoAway().error());
    }

    /** A client that has sent its last still reads: it gets the answers that waited for a writer. */
    @Test
    void whatWaitsAsTheClientEndsItsSideIsWrittenBeforeTheClose() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer proxy = proxy();
        H2TestClient c = client(proxy, origin);
        HandedFramesProbe.lastWritesTakeTheirTime(proxy);
        try (HandedFramesProbe.Writer writer = HandedFramesProbe.holdClients(proxy)) {
            c.ping(5);
            TestSupport.eventually("the answer waits", () -> writer.handed() == 1);
            c.tls.shutdownOutput();
            TestSupport.eventually("the end read", () -> writer.closed() || writer.handed() == 2);
        }
        c.awaitFrame(f -> f instanceof Frame.Ping p && p.opaqueData() == 5);
    }

    /** Nor is an answer lost that is being written as the client ends its side. */
    @Test
    void anAnswerBeingWrittenAsTheClientEndsItsSideIsWrittenWhole() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer proxy = proxy();
        H2TestClient c = client(proxy, origin);
        HandedFramesProbe.lastWritesTakeTheirTime(proxy);
        CountDownLatch begun = new CountDownLatch(1);
        CountDownLatch go = new CountDownLatch(1);
        closing.add(go::countDown);
        HandedFramesProbe.stallNextWrite(proxy, begun, go);
        java.util.function.BooleanSupplier ending = HandedFramesProbe.ending(proxy);
        c.get(1, "/now");
        assertTrue(begun.await(30, TimeUnit.SECONDS));
        c.tls.shutdownOutput();
        TestSupport.eventually("the end read, the answer waited for", ending);
        go.countDown();
        assertEquals(204, c.response(1).status());
    }

    /** An origin whose answer to {@code /parts} is a first part and, once {@link #answer} opens, a second. */
    private HttpServer partsOrigin() {
        HttpServer origin = TestSupport.origin(exchange -> {
            asked.incrementAndGet();
            boolean parts = exchange.getRequestURI().getPath().equals("/parts");
            try {
                if (!parts) answer.await();
                exchange.sendResponseHeaders(200, 0);
                exchange.getResponseBody().write('1');
                exchange.getResponseBody().flush();
                answer.await();
                exchange.getResponseBody().write('2');
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            exchange.close();
        });
        closing.add(() -> origin.stop(0));
        return origin;
    }

    /** An answer that began is finished though the client has ended its side, between two frames too. */
    @Test
    void anAnswerThatBeganIsFinishedAfterTheClientEndsItsSide() throws Exception {
        HttpServer origin = partsOrigin();
        HttpProxyServer proxy = proxy();
        H2TestClient c = client(proxy, origin);
        HandedFramesProbe.lastWritesTakeTheirTime(proxy);
        java.util.function.BooleanSupplier ending = HandedFramesProbe.ending(proxy);
        c.get(1, "/parts");
        c.awaitFrame(f -> f instanceof Frame.Data d && d.data().length == 1);
        c.tls.shutdownOutput();
        TestSupport.eventually("the end read", ending);
        answer.countDown();
        StringBuilder rest = new StringBuilder();
        int ends = 0;
        for (Frame f; (f = c.reader.readFrame()) != null; ) {
            if (!(f instanceof Frame.Data d)) continue;
            assertEquals(0, ends, "DATA after END_STREAM");
            rest.append(new String(d.data(), java.nio.charset.StandardCharsets.US_ASCII));
            if (d.endStream()) ends++;
        }
        assertEquals("2", rest.toString());
        assertEquals(1, ends);
    }

    /** One that finds GOAWAY said to be sent, by another that has yet to hand it over, does not close without it. */
    @Test
    void aDrainTimeoutDuringAStopSaysGoAwayFirst() throws Exception {
        CountDownLatch about = new CountDownLatch(1);
        CountDownLatch go = new CountDownLatch(1);
        closing.add(go::countDown);
        HttpServer origin = origin();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true)
                .withFrameInterceptor((frame, direction, context) -> {
                    if (frame instanceof Http2Frame.GoAway && direction == FrameDirection.TO_CLIENT) {
                        about.countDown();
                        try {
                            go.await();
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                    }
                    return frame;
                }));
        H2TestClient c = client(proxy, origin);
        c.get(1, "/held");
        TestSupport.eventually("asked", () -> asked.get() == 1);
        HandedFramesProbe.lastWritesTakeTheirTime(proxy);
        HandedFramesProbe.stopClient(proxy);
        assertTrue(about.await(30, TimeUnit.SECONDS));
        Thread drain = Thread.ofPlatform().daemon().start(() -> HandedFramesProbe.drainTimedOut(proxy));
        TestSupport.eventually("the drain waits, or is over", () -> switch (drain.getState()) {
            case WAITING, TIMED_WAITING, TERMINATED -> true;
            default -> false;
        });
        go.countDown();
        List<String> last = new ArrayList<>();
        for (Frame f; (f = c.reader.readFrame()) != null; ) {
            if (f instanceof Frame.GoAway || f instanceof Frame.RstStream) last.add(f.getClass().getSimpleName());
        }
        assertEquals(List.of("GoAway", "RstStream"), last);
    }

    /** No request is written after the GOAWAY of a connection nobody reads any more: it takes none before that. */
    @Test
    void aFailedConnectionToAServerTakesNoRequestBeforeItsGoAway() throws Exception {
        AtomicInteger said = new AtomicInteger();
        java.util.concurrent.atomic.AtomicReference<java.util.function.BooleanSupplier> usable =
                new java.util.concurrent.atomic.AtomicReference<>(() -> false);
        List<Boolean> usableThen = new java.util.concurrent.CopyOnWriteArrayList<>();
        H2TestOrigin origin = h2Origin(s -> s.respond(200, true));
        HttpProxyServer proxy = start(Http2UpstreamTest.mitm().withFrameInterceptor((frame, direction, context) -> {
            if (frame instanceof Http2Frame.GoAway && direction == FrameDirection.TO_SERVER) {
                usableThen.add(usable.get().getAsBoolean());
                said.incrementAndGet();
            }
            return frame;
        }));
        H2TestClient c = client(proxy, origin);
        c.get(1, "/");
        assertEquals(200, c.response(1).status());
        usable.set(HandedFramesProbe.serverUsable(proxy));
        H2TestOrigin.Conn conn = origin.connections.getFirst();
        conn.write(() -> conn.writer.writeData(99, new byte[1], 0, 1, false));
        TestSupport.eventually("GOAWAY", () -> said.get() == 1);
        assertEquals(List.of(false), usableThen);
    }

    /** A cancelled request's place is given back though something else fails as its RST_STREAM is written. */
    @Test
    void aPlaceIsGivenBackThoughAnotherFramesCallbackFails() throws Exception {
        CountDownLatch go = new CountDownLatch(1);
        closing.add(go::countDown);
        AtomicInteger requests = new AtomicInteger();
        H2TestOrigin origin = h2Origin(s -> {
            requests.incrementAndGet();
            go.await();
        });
        HttpProxyServer proxy = start(Http2UpstreamTest.mitm());
        H2TestClient c = client(proxy, origin);
        c.get(1, "/");
        TestSupport.eventually("asked", () -> requests.get() == 1);
        assertEquals(1, Http2Probe.streams(proxy));
        try (HandedFramesProbe.ServerWriter writer = HandedFramesProbe.failTheNextWritersCallback(proxy)) {
            c.rst(1, ErrorCode.CANCEL);
            TestSupport.eventually("the reset waits", writer::waitedFor);
        }
        TestSupport.eventually("the place given back", () -> Http2Probe.streams(proxy) == 0);
        TestSupport.eventually("the reset", () -> origin.resets.equals(List.of(ErrorCode.CANCEL)));
    }

    /** One that has not begun is not waited for, nor one that does not end in time. */
    @Test
    void whatTheClientIsNotToGetDoesNotKeepTheConnection() throws Exception {
        HttpServer origin = partsOrigin();
        HttpProxyServer proxy = proxy();
        H2TestClient late = client(proxy, origin);
        late.get(1, "/parts");
        late.awaitFrame(f -> f instanceof Frame.Data d && d.data().length == 1);
        late.tls.shutdownOutput();
        assertTrue(late.closedByServer(), "closed, though the answer did not end");
        TestSupport.eventually("gone", () -> HandedFramesProbe.toClientsNow(proxy) == 0);
        H2TestClient c = client(proxy, origin);
        HandedFramesProbe.lastWritesTakeTheirTime(proxy);
        c.get(1, "/held");
        TestSupport.eventually("asked", () -> asked.get() == 2);
        c.tls.shutdownOutput();
        assertTrue(c.closedByServer(), "closed at once");
    }

    /** What ends as a drain times out is told before the close: GOAWAY, and each stream's reset. */
    @Test
    void whatADrainTimeoutEndsIsToldBeforeTheClose() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer proxy = proxy();
        H2TestClient c = client(proxy, origin);
        c.get(1, "/held");
        c.get(3, "/held");
        TestSupport.eventually("both asked", () -> asked.get() == 2);
        HandedFramesProbe.lastWritesTakeTheirTime(proxy);
        java.util.concurrent.CompletableFuture<Void> drained;
        try (HandedFramesProbe.Writer writer = HandedFramesProbe.holdClients(proxy)) {
            drained = java.util.concurrent.CompletableFuture.runAsync(() -> HandedFramesProbe.drainTimedOut(proxy));
            TestSupport.eventually("GOAWAY, two resets and the end of them", () -> writer.handed() == 4);
        }
        assertEquals(3, c.awaitGoAway().lastStreamId());
        assertEquals(ErrorCode.CANCEL, c.awaitReset(1).error());
        assertEquals(ErrorCode.CANCEL, c.awaitReset(3).error());
        drained.get(30, TimeUnit.SECONDS);
    }

    /** A writer that is held up does not hold up the drain timeout, whose time is one for all it writes. */
    @Test
    void aDrainTimeoutDoesNotWaitForAWriterThatIsHeldUp() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer proxy = proxy();
        H2TestClient c = client(proxy, origin);
        c.get(1, "/held");
        TestSupport.eventually("asked", () -> asked.get() == 1);
        try (HandedFramesProbe.Writer writer = HandedFramesProbe.holdClients(proxy)) {
            java.util.concurrent.CompletableFuture.runAsync(() -> HandedFramesProbe.drainTimedOut(proxy))
                    .get(30, TimeUnit.SECONDS);
            assertTrue(writer.closed());
        }
    }

    /** While a connection's GOAWAY waits for its writer, a request goes to another. */
    @Test
    void aConnectionToAServerThatIsAboutToCloseTakesNoRequest() throws Exception {
        for (String end : List.of("fails", "is shut down", "is closed by the server")) {
            H2TestOrigin origin = h2Origin(s -> s.respond(200, true));
            HttpProxyServer proxy = start(Http2UpstreamTest.mitm());
            H2TestClient c = client(proxy, origin);
            c.get(1, "/");
            assertEquals(200, c.response(1).status());
            HandedFramesProbe.lastWritesToServersTakeTheirTime(proxy);
            java.util.function.BooleanSupplier usable = HandedFramesProbe.serverUsable(proxy);
            try (HandedFramesProbe.Writer writer = HandedFramesProbe.holdServers(proxy)) {
                H2TestOrigin.Conn conn = origin.connections.getFirst();
                // (A frame for a stream never opened: a connection error.)
                switch (end) {
                    case "fails" -> conn.write(() -> conn.writer.writeData(99, new byte[1], 0, 1, false));
                    case "is shut down" -> HandedFramesProbe.shutdownServer(proxy);
                    default -> {
                        conn.write(() -> conn.writer.writePing(false, 1));
                        conn.socket.shutdownOutput();
                    }
                }
                TestSupport.eventually("its last frame waits", () -> writer.handed() >= 1);
                TestSupport.eventually("not usable", () -> !usable.getAsBoolean());
                assertFalse(writer.closed());
                c.get(3, "/");
                assertEquals(200, c.response(3).status());
                assertEquals(2, origin.accepts.get(), "a connection of its own");
            }
        }
    }

    /** The answers wait, and the stream reset has its place among the server's until its RST_STREAM is out. */
    @Test
    void theReaderOfAServerGoesOnWhileAWriterWaits() throws Exception {
        CountDownLatch go = new CountDownLatch(1);
        closing.add(go::countDown);
        H2TestOrigin origin = h2Origin(s -> {
            if (s.header(":path").equals("/first")) {
                s.respond(200, true);
                return;
            }
            go.await();
            s.conn.write(() -> s.conn.writer.writePing(false, 1));
            s.respond(101, false); // (an invalid response: a stream error)
            s.conn.write(() -> s.conn.writer.writePing(false, 2));
        });
        HttpProxyServer proxy = start(Http2UpstreamTest.mitm());
        H2TestClient c = client(proxy, origin);
        c.get(1, "/first");
        assertEquals(200, c.response(1).status());
        c.get(3, "/second");
        TestSupport.eventually("the second request", () -> origin.maxOpenStreams.get() == 1 && Http2Probe.streams(proxy) == 1);
        TestSupport.eventually("it is the origin's", () -> origin.connections.getFirst().hasStream(3));
        try (HandedFramesProbe.Writer writer = HandedFramesProbe.holdServers(proxy)) {
            go.countDown();
            assertEquals(502, c.response(3).status());
            TestSupport.eventually("the PING after it read", () -> writer.handed() == 3);
            assertEquals(1, Http2Probe.streams(proxy), "the stream's place");
            assertEquals(List.of(), origin.resets);
        }
        TestSupport.eventually("the reset", () -> origin.resets.equals(List.of(ErrorCode.PROTOCOL_ERROR)));
        TestSupport.eventually("the place given back", () -> Http2Probe.streams(proxy) == 0);
        c.get(5, "/first");
        assertEquals(200, c.response(5).status());
        assertEquals(1, origin.accepts.get(), "the same connection");
    }

    /** A cancelled request's RST_STREAM waits for its server's writer, which its client's reader does not. */
    @Test
    void theReaderOfAClientGoesOnWhileACancelledRequestsServerIsWrittenTo() throws Exception {
        CountDownLatch go = new CountDownLatch(1);
        closing.add(go::countDown);
        H2TestOrigin origin = h2Origin(s -> {
            if (!s.header(":path").equals("/first")) go.await();
            s.respond(200, true);
        });
        HttpProxyServer proxy = start(Http2UpstreamTest.mitm());
        H2TestClient c = client(proxy, origin);
        c.get(1, "/first");
        assertEquals(200, c.response(1).status());
        c.get(3, "/cancelled");
        TestSupport.eventually("the request is the origin's", () -> origin.connections.getFirst().hasStream(3));
        try (HandedFramesProbe.Writer writer = HandedFramesProbe.holdServers(proxy)) {
            c.rst(3, ErrorCode.CANCEL);
            c.ping(9);
            c.awaitFrame(f -> f instanceof Frame.Ping p && p.opaqueData() == 9);
            assertEquals(List.of(), origin.resets);
        }
        TestSupport.eventually("the reset", () -> origin.resets.equals(List.of(ErrorCode.CANCEL)));
        TestSupport.eventually("the place given back", () -> Http2Probe.streams(proxy) == 0);
    }

    /** A server may answer a stream it knows will come: its RST_STREAM must follow the HEADERS that open it. */
    @Test
    void aResetHandedOverAsItsStreamOpensComesAfterItsHeaders() throws Exception {
        CountDownLatch opening = new CountDownLatch(1);
        CountDownLatch go = new CountDownLatch(1);
        closing.add(go::countDown);
        H2TestOrigin origin = h2Origin(s -> {
            if (s.header(":path").equals("/first")) s.respond(200, true);
        });
        HttpProxyServer proxy = start(Http2UpstreamTest.mitm().withFrameInterceptor((frame, direction, context) -> {
            if (direction == FrameDirection.TO_SERVER && frame instanceof Http2Frame.Headers h && h.streamId() == 3) {
                opening.countDown();
                try {
                    go.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            return frame;
        }));
        H2TestClient c = client(proxy, origin);
        c.get(1, "/first");
        assertEquals(200, c.response(1).status());
        IntSupplier waiting = HandedFramesProbe.toServers(proxy);
        c.get(3, "/second");
        assertTrue(opening.await(30, TimeUnit.SECONDS));
        H2TestOrigin.Conn conn = origin.connections.getFirst();
        conn.write(() -> conn.writer.writeHeaders(3, new byte[] {(byte) 0x88}, false)); // :status 200
        conn.write(() -> conn.writer.writeHeaders(3, new byte[] {(byte) 0x88}, false)); // trailers with no end
        TestSupport.eventually("the reset handed over", () -> waiting.getAsInt() == 1);
        go.countDown();
        TestSupport.eventually("the reset", () -> origin.resets.equals(List.of(ErrorCode.PROTOCOL_ERROR)));
        assertEquals(List.of(3), origin.resetsOfOpen, "a stream the server knew");
    }

    /**
     * A server that lets too many answers wait is a failing one: its exchanges fail as with any
     * connection that ends before the response head, for retries (reset) and outlier detection (503).
     */
    @Test
    void aServerThatReadsNoAnswersFailsItsExchangesAsAResetWould() throws Exception {
        AtomicInteger requests = new AtomicInteger();
        H2TestOrigin origin = h2Origin(s -> {
            if (s.header(":path").equals("/first") || requests.incrementAndGet() > 1) s.respond(200, true);
        });
        HttpProxyServer proxy = start(Http2UpstreamTest.mitm()
                .withOutlierDetection(OutlierDetection.builder().consecutive5xx(1).maxEjectionPercent(0).build())
                .withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.RESET).numRetries(1)
                        .backoff(RetryBackoff.none()).build()));
        H2TestClient c = client(proxy, origin);
        c.get(1, "/first");
        assertEquals(200, c.response(1).status());
        c.get(3, "/second");
        TestSupport.eventually("the second request", () -> requests.get() == 1);
        try (HandedFramesProbe.Writer writer = HandedFramesProbe.holdServers(proxy)) {
            H2TestOrigin.Conn conn = origin.connections.getFirst();
            conn.write(() -> {
                for (int i = 0; i <= HandedFramesProbe.MAX; i++) conn.writer.writePing(false, i);
            });
            assertEquals(200, c.response(3).status(), "retried on another connection");
            assertTrue(writer.closed());
            TestSupport.eventually("nothing left", () -> writer.handed() == 0);
        }
        assertEquals(2, origin.accepts.get());
        assertEquals(1, MetricsAssertions.value(stats, UP + "outbound_control_flood"));
        String cluster = "cluster." + org.microproxy.stats.TagExtractor.sanitize("localhost:" + origin.port()) + ".";
        assertEquals(1, MetricsAssertions.value(stats, cluster + "upstream_rq_retry"));
        assertEquals(1, MetricsAssertions.value(stats, cluster + "outlier_detection.ejections_detected_consecutive_5xx"));
        MetricsAssertions.awaitValue(stats, cluster + "upstream_rq_active", 0);
        MetricsAssertions.awaitValue(stats, cluster + "upstream_cx_active", 1);
        MetricsAssertions.awaitValue(stats, UP + "streams_active", 0);
        assertEquals(0, Http2Probe.streams(proxy));
        assertInstanceOf(Frame.Ping.class, pinged(c));
    }

    /** Each stream whose reset waited gives its place back once, though it is never written. */
    @Test
    void aConnectionClosedWithResetsWaitingGivesEveryPlaceBackOnce() throws Exception {
        int streams = 3;
        AtomicInteger requests = new AtomicInteger();
        CountDownLatch go = new CountDownLatch(1);
        closing.add(go::countDown);
        CountDownLatch all = new CountDownLatch(streams);
        H2TestOrigin origin = h2Origin(s -> {
            switch (s.header(":path")) {
                case "/first" -> s.respond(200, true);
                case "/invalid" -> {
                    requests.incrementAndGet();
                    go.await();
                    s.respond(101, false);
                }
                default -> {
                    all.countDown();
                    all.await();
                    s.respond(200, true);
                }
            }
        });
        HttpProxyServer proxy = start(Http2UpstreamTest.mitm().withCircuitBreakers(
                CircuitBreakers.of(CircuitBreakers.Thresholds.parse("max_requests=" + streams))));
        H2TestClient c = client(proxy, origin);
        c.get(1, "/first");
        assertEquals(200, c.response(1).status());
        for (int i = 0; i < streams; i++) c.get(3 + 2 * i, "/invalid");
        TestSupport.eventually("the requests", () -> requests.get() == streams);
        String cluster = "cluster." + org.microproxy.stats.TagExtractor.sanitize("localhost:" + origin.port()) + ".";
        assertEquals(1, MetricsAssertions.value(stats, cluster + "circuit_breakers.default.rq_open"));
        try (HandedFramesProbe.Writer writer = HandedFramesProbe.holdServers(proxy)) {
            go.countDown();
            TestSupport.eventually("the resets", () -> writer.handed() == streams);
            H2TestOrigin.Conn conn = origin.connections.getFirst();
            conn.write(() -> {
                for (int i = streams; i <= HandedFramesProbe.MAX; i++) conn.writer.writePing(false, i);
            });
            TestSupport.eventually("closed", writer::closed);
            TestSupport.eventually("nothing left", () -> writer.handed() == 0);
        }
        assertEquals(1, MetricsAssertions.value(stats, UP + "outbound_control_flood"));
        MetricsAssertions.awaitValue(stats, cluster + "circuit_breakers.default.rq_open", 0);
        MetricsAssertions.awaitValue(stats, cluster + "upstream_rq_active", 0);
        MetricsAssertions.awaitValue(stats, cluster + "upstream_cx_active", 0);
        MetricsAssertions.awaitValue(stats, UP + "streams_active", 0);
        TestSupport.eventually("no places taken", () -> Http2Probe.streams(proxy) == 0);
        // As many as may be in progress at once, all of them at once.
        for (int i = 0; i < streams; i++) c.get(101 + 2 * i, "/together");
        for (int i = 0; i < streams; i++) assertEquals(200, c.response(101 + 2 * i).status());
    }

    /** A stop waits for its slowest server connection, not for each in turn. */
    @Test
    void connectionsToServersCloseTogether() throws Exception {
        HttpProxyServer next = start(TestBootstrap.bootstrap().withPort(0));
        List<Thread> told = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpProxyServer proxy = start(Http2UpstreamTest.mitm()
                .withChainProxyManager(ChainTestSupport.always(through(next, () -> told.add(Thread.currentThread())))));
        connectTo(proxy, 2);
        assertEquals(2, HandedFramesProbe.closeServersMeeting(proxy, 2),
                "closes under way at the same time, both over when it returns");
        assertEquals(java.util.Collections.nCopies(2, Thread.currentThread()), told,
                "the chained proxy told by the thread that closes them, which may hold a lock it needs");
    }

    private static ChainedProxy through(HttpProxyServer next, Runnable disconnected) {
        return new ChainedProxyAdapter() {
            @Override
            public java.net.InetSocketAddress getChainedProxyAddress() {
                return next.getListenAddress();
            }

            @Override
            public void disconnected() {
                disconnected.run();
            }
        };
    }

    /** One client each to {@code count} servers, over HTTP/2, none of which closes first. */
    private void connectTo(HttpProxyServer proxy, int count) throws Exception {
        H2TestOrigin.Options stays = new H2TestOrigin.Options();
        stays.closeOnGoAway = false;
        for (int i = 0; i < count; i++) {
            H2TestOrigin origin = new H2TestOrigin(Http2UpstreamTest.originContext(), stays, s -> s.respond(200, true));
            closing.add(origin);
            H2TestClient c = client(proxy, origin);
            c.get(1, "/");
            assertEquals(200, c.response(1).status());
        }
    }

    /**
     * A tracker and a chained proxy need a monitor that the thread which stops the proxy holds: it
     * calls them itself, or does not wait for those that do (a client's own thread may close it first).
     */
    @ParameterizedTest
    @CsvSource({"true,1", "true,2", "true,5", "false,1", "false,2", "false,5"})
    void aStopThatHoldsALockItsListenersNeedEnds(boolean graceful, int count) throws Exception {
        Object monitor = new Object();
        AtomicInteger disconnected = new AtomicInteger();
        AtomicInteger clients = new AtomicInteger();
        AtomicInteger servers = new AtomicInteger();
        HttpProxyServer next = start(TestBootstrap.bootstrap().withPort(0));
        HttpProxyServer proxy = start(Http2UpstreamTest.mitm().withDrainTime(java.time.Duration.ofMillis(200))
                .withChainProxyManager(ChainTestSupport.always(through(next, () -> {
                    synchronized (monitor) {
                        disconnected.incrementAndGet();
                    }
                })))
                .plusActivityTracker(new ActivityTrackerAdapter() {
                    @Override
                    public void bytesSentToServer(FullFlowContext flowContext, int bytes) {
                        synchronized (monitor) { }
                    }

                    @Override
                    public void bytesSentToClient(FlowContext flowContext, int bytes) {
                        synchronized (monitor) { }
                    }

                    @Override
                    public void serverDisconnected(FullFlowContext flowContext, java.net.InetSocketAddress serverAddress) {
                        synchronized (monitor) {
                            servers.incrementAndGet();
                        }
                    }

                    @Override
                    public void clientDisconnected(FlowContext flowContext, javax.net.ssl.SSLSession sslSession) {
                        synchronized (monitor) {
                            clients.incrementAndGet();
                        }
                    }
                }));
        connectTo(proxy, count);
        java.util.concurrent.CompletableFuture<Void> stopped = new java.util.concurrent.CompletableFuture<>();
        Thread.ofPlatform().daemon().start(() -> {
            synchronized (monitor) {
                if (graceful) proxy.stop();
                else proxy.abort();
                stopped.complete(null);
            }
        });
        stopped.get(60, TimeUnit.SECONDS);
        TestSupport.eventually("each told once the monitor is free", () -> clients.get() == count
                && servers.get() >= count && disconnected.get() == count);
    }

    private static Frame pinged(H2TestClient c) throws Exception {
        c.ping(9);
        return c.awaitFrame(f -> f instanceof Frame.Ping p && p.ack() && p.opaqueData() == 9);
    }
}
