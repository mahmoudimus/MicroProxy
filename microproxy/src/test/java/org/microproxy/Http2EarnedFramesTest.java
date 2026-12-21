package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http2.Frame;
import io.github.mahmoudimus.http2.Http2Settings;
import java.io.IOException;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.function.Predicate;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;
import org.microproxy.impl.Http2Probe;

/**
 * The WINDOW_UPDATEs and PINGs that answer the proxy's DATA are no flood, however many they are;
 * others are ({@link Http2Options#maxWindowUpdates()}, {@link Http2Options#maxPings()}). The rate
 * window is an hour, so nothing depends on the time a test takes.
 */
class Http2EarnedFramesTest {

    private static final long ASKING = -1;
    private static final Predicate<Frame> ANSWER =
            f -> f instanceof Frame.GoAway || f instanceof Frame.Ping p && p.ack() && p.opaqueData() == ASKING;

    private final CountDownLatch release = new CountDownLatch(1);
    private HttpServer origin;
    private HttpProxyServer proxy;

    /**
     * Answers {@code /<n>} with n bytes, {@code /endless} with bytes until its connection closes,
     * {@code /held} with one once released, and {@code /first-<n>} with n of its 65,535 bytes, and the
     * others once released.
     */
    @BeforeEach
    void startOrigin() throws IOException {
        origin = TestSupport.origin(exchange -> {
            String path = exchange.getRequestURI().getPath().substring(1);
            if (path.equals("held")) awaitRelease();
            if (path.startsWith("first-")) {
                int first = Integer.parseInt(path.substring("first-".length()));
                exchange.sendResponseHeaders(200, 65_535);
                try (var out = exchange.getResponseBody()) {
                    out.write(new byte[first]);
                    out.flush();
                    awaitRelease();
                    out.write(new byte[65_535 - first]);
                }
                return;
            }
            long left = switch (path) {
                case "endless" -> Long.MAX_VALUE;
                case "held" -> 1;
                default -> Long.parseLong(path);
            };
            exchange.sendResponseHeaders(200, path.equals("endless") ? 0 : left);
            byte[] some = new byte[65_536];
            try (var out = exchange.getResponseBody()) {
                for (; left > 0; left -= some.length) out.write(some, 0, (int) Math.min(some.length, left));
            } catch (IOException e) {
                // the client has seen enough
            }
        });
    }

    private void awaitRelease() {
        try {
            release.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    @AfterEach
    void tearDown() {
        release.countDown();
        Http2Probe.rateClock(null);
        if (proxy != null) proxy.abort();
        origin.stop(0);
    }

    /** Answers {@code /whole} with 65,535 bytes in one piece, which nothing but the client's window cuts. */
    private static final HttpFiltersSource WHOLE = new HttpFiltersSourceAdapter() {
        @Override
        public HttpFilters filterRequest(HttpRequest request, FlowContext ctx) {
            return new HttpFiltersAdapter(request, ctx) {
                @Override
                public HttpResponse clientToProxyRequest(HttpObject o) {
                    if (!(o instanceof HttpRequest r) || !r.uri().endsWith("/whole")) return null;
                    return new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK, new byte[65_535]);
                }
            };
        }
    };

    private H2TestClient client(Http2Options.Builder options) throws IOException {
        return client(options, Duration.ofHours(1));
    }

    private H2TestClient client(Http2Options.Builder options, Duration rateWindow) throws IOException {
        proxy = TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true).withFiltersSource(WHOLE)
                .withHttp2Options(options.rateWindow(rateWindow).build()).start();
        return H2TestClient.cleartext(proxy.getListenAddress(), "127.0.0.1:" + origin.getAddress().getPort()).handshake();
    }

    private static void updates(H2TestClient c, int n) throws IOException {
        for (int i = 0; i < n; i++) c.writer.writeWindowUpdate(0, 1);
        c.writer.flush();
    }

    /** The proxy has read all that was sent, and goes on. */
    private static void assertAnswers(H2TestClient c) throws IOException {
        c.ping(ASKING);
        Frame f = c.awaitFrame(ANSWER);
        assertTrue(f instanceof Frame.Ping, () -> "not answered: " + f);
    }

    private static void assertFlood(H2TestClient c) throws IOException {
        c.ping(ASKING);
        Frame f = c.awaitFrame(ANSWER);
        assertTrue(f instanceof Frame.GoAway g && g.error() == ErrorCode.ENHANCE_YOUR_CALM, () -> "no flood: " + f);
    }

    /**
     * Two updates for each DATA frame, the stream's and the connection's, until they are more than
     * twice the limit: at once, and only when the whole of a window of 16 MiB has come.
     */
    @ParameterizedTest
    @ValueSource(ints = {65_535, (16 << 20) - 1})
    void anyNumberOfUpdatesForTheDataOfADownloadIsAllowed(int window) throws IOException {
        int limit = Http2Options.DEFAULT.maxWindowUpdates();
        try (H2TestClient c = client(Http2Options.builder())) {
            c.writer.writeSettings(Map.of(Http2Settings.INITIAL_WINDOW_SIZE, (long) window));
            if (window > 65_535) c.writer.writeWindowUpdate(0, window - 65_535);
            c.get(1, "/endless");
            boolean late = window > 65_535;
            int sent = 0;
            while (sent <= 2 * limit) {
                int bytes = 0;
                int frames = 0;
                do {
                    Frame f = c.awaitFrame(x -> x instanceof Frame.Data || x instanceof Frame.GoAway);
                    assertTrue(f instanceof Frame.Data, () -> "after a download's updates: " + f);
                    bytes += ((Frame.Data) f).flowControlledLength();
                    frames++;
                } while (late && bytes < window);
                // (As many updates as frames, the last with all that is left; but no more than a fifth of
                // the limit for each, which is kept however small the frames are.)
                int n = Math.min(frames, limit / 5);
                for (int id = 0; id <= 1; id++) {
                    for (int i = 1; i < n; i++) c.writer.writeWindowUpdate(id, 1);
                    c.writer.writeWindowUpdate(id, bytes - (n - 1));
                }
                c.writer.flush();
                sent += 2 * n;
            }
            c.rst(1, ErrorCode.CANCEL);
            assertAnswers(c);
        }
    }

    @Test
    void withoutDataAFloodEndsWhereItDid() throws IOException {
        try (H2TestClient c = client(Http2Options.builder().maxWindowUpdates(50))) {
            updates(c, 50);
            assertAnswers(c);
            updates(c, 1);
            assertFlood(c);
        }
    }

    /** A response of 64 KiB earns more than the limit, but no more than the limit is kept. */
    @Test
    void whatDataEarnsIsKeptUpToTheLimitOnly() throws IOException {
        try (H2TestClient c = client(Http2Options.builder().maxWindowUpdates(50))) {
            c.get(1, "/65535");
            int bytes = 0;
            for (boolean end = false; !end; ) {
                Frame.Data d = (Frame.Data) c.awaitFrame(x -> x instanceof Frame.Data);
                bytes += d.data().length;
                end = d.endStream();
            }
            assertEquals(65_535, bytes);
            updates(c, 50 + 50);
            assertAnswers(c);
            updates(c, 1);
            assertFlood(c);
        }
    }

    /** One DATA frame earns twenty; the END_STREAM of a response without a body earns none. */
    @Test
    void aFrameOfDataEarnsTwentyAndAnEmptyOneNone() throws IOException {
        try (H2TestClient c = client(Http2Options.builder().maxWindowUpdates(50))) {
            c.get(1, "/1");
            assertEquals(1, c.response(1).body().length);
            updates(c, 20 + 50);
            assertAnswers(c);
            c.get(3, "/0");
            assertEquals(0, c.response(3).body().length);
            updates(c, 1);
            assertFlood(c);
        }
    }

    /** Opens the window of {@code c}'s stream 1 by one byte at a time, {@code n} times, reading each. */
    private static void dribble(H2TestClient c, int n, boolean ping) throws IOException {
        for (int i = 0; i < n; i++) {
            c.writer.writeWindowUpdate(1, 1);
            c.writer.flush();
            Frame f = c.awaitFrame(x -> x instanceof Frame.Data || x instanceof Frame.GoAway);
            assertTrue(f instanceof Frame.Data d && d.data().length == 1, () -> "not one byte: " + f);
            if (ping) assertAnswers(c);
        }
    }

    private static H2TestClient withStreamWindow(H2TestClient c, int window, String path) throws IOException {
        c.writer.writeSettings(Map.of(Http2Settings.INITIAL_WINDOW_SIZE, (long) window));
        c.get(1, path);
        return c;
    }

    /** A client that takes a response byte by byte earns nothing with it: its updates are counted. */
    @Test
    void updatesThatOpenTheWindowByAByteEndWhereTheyDid() throws IOException {
        try (H2TestClient c = withStreamWindow(client(Http2Options.builder().maxWindowUpdates(50)), 0, "/whole")) {
            dribble(c, 50, false);
            assertAnswers(c);
            c.writer.writeWindowUpdate(1, 1);
            assertFlood(c);
        }
    }

    @Test
    void pingsForSingleBytesEndWhereTheyDid() throws IOException {
        try (H2TestClient c = withStreamWindow(client(Http2Options.builder().maxPings(50)), 0, "/whole")) {
            dribble(c, 50, true);
            assertFlood(c);
        }
    }

    /**
     * A window of 1 KiB is small, but its frames count: 63 windows, a PING and two updates for each.
     * However the response comes in from the origin (here a first piece of its own, of the given size),
     * a window goes out in one frame of 1 KiB, or begins with one that ends a piece; either counts.
     */
    @ParameterizedTest
    @ValueSource(ints = {50, 1024, 1500})
    void aClientWithASmallWindowIsAllowedItsUpdatesAndPings(int first) throws IOException {
        try (H2TestClient c = withStreamWindow(
                client(Http2Options.builder().maxWindowUpdates(20).maxPings(10)), 1024, "/first-" + first)) {
            int used = 0;
            for (int bytes = 0; bytes < 65_535; ) {
                Frame f = c.awaitFrame(x -> x instanceof Frame.Data || x instanceof Frame.GoAway);
                assertTrue(f instanceof Frame.Data, () -> "after " + f);
                int n = ((Frame.Data) f).data().length;
                bytes += n;
                used += n;
                if (bytes >= first) release.countDown();
                if (used < 1024) continue;
                used = 0;
                c.writer.writeWindowUpdate(0, 1024);
                c.writer.writeWindowUpdate(1, 1024);
                assertAnswers(c);
            }
        }
    }

    /**
     * A PING that DATA accounts for begins a window like any other: without that, the window of the
     * second would begin later, and hold the last as its third.
     */
    @Test
    void anAccountedForFrameBeginsAWindowToo() throws IOException {
        java.util.concurrent.atomic.AtomicLong seconds = new java.util.concurrent.atomic.AtomicLong();
        Http2Probe.rateClock(() -> Duration.ofSeconds(seconds.get()).toNanos());
        try (H2TestClient c = client(Http2Options.builder().maxPings(2), Duration.ofSeconds(10))) {
            c.get(1, "/1");
            assertEquals(1, c.response(1).body().length);
            for (int at : new int[] {11, 15, 22, 22}) {
                seconds.set(at);
                assertAnswers(c);
            }
            assertFlood(c);
        }
    }

    /**
     * The clock is read once for a frame. Here each reading is a second later: the tenth PING after the
     * first is still in its window of ten seconds. Read twice for each, the window would end sooner.
     */
    @Test
    void aFrameReadsTheClockOnce() throws IOException {
        java.util.concurrent.atomic.AtomicInteger step = new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.atomic.AtomicInteger seconds = new java.util.concurrent.atomic.AtomicInteger();
        Http2Probe.rateClock(() -> Duration.ofSeconds(seconds.addAndGet(step.get())).toNanos());
        try (H2TestClient c = client(Http2Options.builder().maxPings(10), Duration.ofSeconds(10))) {
            assertAnswers(c);
            step.set(1);
            pings(c, 9);
            assertFlood(c);
        }
    }

    private static void pings(H2TestClient c, int n) throws IOException {
        for (int i = 0; i < n; i++) c.writer.writePing(false, i);
        c.writer.flush();
    }

    /** As a gRPC client does: a PING as the data of each small response comes, with a stream open all along. */
    @Test
    void aPingForEachSmallResponseIsAllowed() throws IOException {
        try (H2TestClient c = client(Http2Options.builder())) {
            c.get(1, "/held");
            int calls = 3 * Http2Options.DEFAULT.maxPings();
            for (int i = 1; i <= calls; i++) {
                int id = 2 * i + 1;
                c.get(id, "/100");
                assertEquals(100, c.response(id).body().length);
                assertAnswers(c);
            }
            release.countDown();
            assertEquals(1, c.response(1).body().length);
        }
    }

    @Test
    void withoutDataAPingFloodEndsWhereItDid() throws IOException {
        try (H2TestClient c = client(Http2Options.builder().maxPings(50))) {
            pings(c, 49);
            assertAnswers(c); // the fiftieth
            assertFlood(c);
        }
    }

    @Test
    void aFrameOfDataEarnsOnePing() throws IOException {
        try (H2TestClient c = client(Http2Options.builder().maxPings(50))) {
            for (int id = 1; id < 40; id += 2) {
                c.get(id, "/1");
                assertEquals(1, c.response(id).body().length);
            }
            pings(c, 20 + 49);
            assertAnswers(c);
            assertFlood(c);
        }
    }

    /** One hundred responses earn more PINGs than the limit, but no more than the limit is kept. */
    @Test
    void thePingsDataEarnsAreKeptUpToTheLimitOnly() throws IOException {
        try (H2TestClient c = client(Http2Options.builder().maxPings(50))) {
            for (int id = 1; id < 200; id += 2) {
                c.get(id, "/1");
                assertEquals(1, c.response(id).body().length);
            }
            pings(c, 50 + 49);
            assertAnswers(c);
            assertFlood(c);
        }
    }
}
