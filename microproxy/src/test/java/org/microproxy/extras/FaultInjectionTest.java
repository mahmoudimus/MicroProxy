package org.microproxy.extras;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.client;
import static org.microproxy.TestSupport.eventually;
import static org.microproxy.TestSupport.get;

import com.sun.net.httpserver.HttpServer;
import java.net.Socket;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.ClientDetails;
import org.microproxy.FlowContext;
import org.microproxy.HttpFilters;
import org.microproxy.HttpProxyServer;
import org.microproxy.MicroProxy;
import org.microproxy.ResponseFlag;
import org.microproxy.ResponseSource;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.FullHttpResponse;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpVersion;
import org.microproxy.stats.Counter;
import org.microproxy.stats.Gauge;
import org.microproxy.stats.StatsRegistry;

class FaultInjectionTest {

    private final List<AutoCloseable> closeables = new ArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables.reversed()) c.close();
    }

    /** A flow that keeps the flags and details a filter sets (a bare root context drops them). */
    static final class RecordingFlow extends FlowContext {
        private final EnumSet<ResponseFlag> flags = EnumSet.noneOf(ResponseFlag.class);
        String details;

        RecordingFlow() {
            super(1, () -> null, () -> null, new ClientDetails());
        }

        @Override
        public synchronized void addResponseFlag(ResponseFlag flag) {
            flags.add(flag);
        }

        @Override
        public synchronized EnumSet<ResponseFlag> responseFlags() {
            return EnumSet.copyOf(flags);
        }

        @Override
        public void setResponseCodeDetails(String details) {
            this.details = details;
        }
    }

    /** What one request through the filter came to. */
    record Outcome(org.microproxy.http.HttpResponse answer, EnumSet<ResponseFlag> flags, String details, long millis) {}

    private static HttpRequest request(Map<String, String> headers) {
        return request(HttpMethod.GET, "http://origin.test/api/x", headers);
    }

    private static HttpRequest request(HttpMethod method, String uri, Map<String, String> headers) {
        HttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, method, uri);
        headers.forEach((name, value) -> request.headers().set(name, value));
        return request;
    }

    /** Runs a request's head through {@code faults} and ends its exchange. */
    private static Outcome run(FaultInjection faults, Map<String, String> headers) {
        return run(faults, request(headers));
    }

    /** Runs {@code request}'s head through {@code faults} and ends its exchange. */
    private static Outcome run(FaultInjection faults, HttpRequest request) {
        RecordingFlow flow = new RecordingFlow();
        HttpFilters filters = faults.filterRequest(request, flow);
        if (filters == null) return new Outcome(null, flow.responseFlags(), null, 0);
        long start = System.nanoTime();
        org.microproxy.http.HttpResponse answer = filters.clientToProxyRequest(request);
        long millis = Duration.ofNanos(System.nanoTime() - start).toMillis();
        filters.exchangeEnded(true);
        return new Outcome(answer, flow.responseFlags(), flow.details, millis);
    }

    private static Outcome run(FaultInjection faults) {
        return run(faults, Map.of());
    }

    // --- aborts and delays ---------------------------------------------------------------------

    @Test
    void aHundredPercentAbortAnswersTheStatusWithFi() {
        FaultInjection faults = FaultInjection.builder().abort(100, 503).build();
        Outcome o = run(faults);
        FullHttpResponse answer = assertInstanceOf(FullHttpResponse.class, o.answer());
        assertEquals(503, answer.status().code());
        assertEquals("fault filter abort", new String(answer.content(), StandardCharsets.UTF_8));
        assertEquals("text/plain", answer.headers().get("content-type"));
        assertEquals(EnumSet.of(ResponseFlag.FAULT_INJECTED), o.flags());
        assertEquals(FaultInjection.ABORT_DETAILS, o.details());
        assertEquals(1, faults.abortsInjected());
        assertEquals(0, faults.delaysInjected());
        assertEquals(0, faults.activeFaults(), "released when the exchange ended");
    }

    @Test
    void anAbortWithABodilessStatusHasNoBody() {
        FullHttpResponse answer = assertInstanceOf(FullHttpResponse.class,
                run(FaultInjection.builder().abort(100, 204).build()).answer());
        assertEquals(204, answer.status().code());
        assertEquals(0, answer.content().length);
        assertNull(answer.headers().get("content-type"));
    }

    @Test
    void anAbortWith205HasNoBodyAndAZeroContentLength() {
        // RFC 9110 section 15.3.6: no content in a 205, and an HTTP/1 client needs the length to frame it.
        FullHttpResponse answer = assertInstanceOf(FullHttpResponse.class,
                run(FaultInjection.builder().abort(100, 205).build()).answer());
        assertEquals(205, answer.status().code());
        assertEquals(0, answer.content().length);
        assertNull(answer.headers().get("content-type"));
        assertEquals("0", answer.headers().get("content-length"));

        FullHttpResponse chosen = assertInstanceOf(FullHttpResponse.class, run(
                FaultInjection.builder().headerControl(true).build(),
                Map.of(FaultInjection.ABORT_REQUEST, "205")).answer());
        assertEquals(205, chosen.status().code());
        assertEquals(0, chosen.content().length, "a header-chosen 205 has no body either");
    }

    @Test
    void zeroPercentNeverFaults() {
        FaultInjection faults = FaultInjection.builder().delay(0, Duration.ofSeconds(30)).abort(0, 503)
                .headerControl(true).random(new Random(7)).build();
        for (int i = 0; i < 200; i++) {
            Outcome o = run(faults);
            assertNull(o.answer(), "request " + i);
            assertEquals(EnumSet.noneOf(ResponseFlag.class), o.flags(), "request " + i);
        }
        assertEquals(0, faults.abortsInjected());
        assertEquals(0, faults.delaysInjected());
        // Nothing configured and no header control: nothing is injected (the filters are still made,
        // for a per-route config to give them faults).
        FaultInjection none = FaultInjection.builder().abort(0, 503).build();
        assertNull(run(none).answer());
        assertEquals(0, none.abortsInjected());
    }

    @Test
    void fiftyPercentAbortsAboutHalfWithinABinomialBound() {
        int aborted = countAborts(FaultInjection.builder().abort(50, 503).random(new Random(42)).build(), Map.of());
        // n = 1000, p = 0.5: mean 500, sd 15.81; 500 +- 5 sd.
        assertTrue(aborted >= 421 && aborted <= 579, aborted + " of 1000 aborted");
        assertEquals(aborted, countAborts(FaultInjection.builder().abort(50, 503).random(new Random(42)).build(),
                Map.of()), "the same seed gives the same faults");
    }

    private static int countAborts(FaultInjection faults, Map<String, String> headers) {
        int aborted = 0;
        for (int i = 0; i < 1000; i++) {
            Outcome o = run(faults, headers);
            if (o.answer() != null) {
                aborted++;
                assertEquals(EnumSet.of(ResponseFlag.FAULT_INJECTED), o.flags());
            } else {
                assertEquals(EnumSet.noneOf(ResponseFlag.class), o.flags());
            }
        }
        assertEquals(aborted, faults.abortsInjected());
        return aborted;
    }

    @Test
    void aDelayWaitsAtLeastTheConfiguredTimeWithDi() {
        FaultInjection faults = FaultInjection.builder().delay(100, Duration.ofMillis(200)).build();
        Outcome o = run(faults);
        assertNull(o.answer(), "a delayed request goes on");
        assertTrue(o.millis() >= 200, "waited only " + o.millis() + " ms");
        assertEquals(EnumSet.of(ResponseFlag.DELAY_INJECTED), o.flags());
        assertNull(o.details(), "the rest of the exchange gives the details");
        assertEquals(1, faults.delaysInjected());
    }

    @Test
    void aRequestCanBeDelayedThenAborted() {
        FaultInjection faults = FaultInjection.builder().delay(100, Duration.ofMillis(50)).abort(100, 500).build();
        Outcome o = run(faults);
        assertEquals(500, o.answer().status().code());
        assertTrue(o.millis() >= 50, "waited only " + o.millis() + " ms");
        assertEquals(EnumSet.of(ResponseFlag.DELAY_INJECTED, ResponseFlag.FAULT_INJECTED), o.flags());
        assertEquals(1, faults.delaysInjected());
        assertEquals(1, faults.abortsInjected());
    }

    @Test
    void onlyRequestsTheWhenPredicateAcceptsGetFaults() {
        FaultInjection faults = FaultInjection.builder().abort(100, 503)
                .when((request, flow) -> request.headers().contains("x-chaos")).build();
        assertNull(run(faults).answer());
        assertEquals(503, run(faults, Map.of("x-chaos", "1")).answer().status().code());

        FaultInjection broken = FaultInjection.builder().abort(100, 503).when((request, flow) -> {
            throw new IllegalStateException("boom");
        }).build();
        assertNull(run(broken).answer(), "a failing predicate means no fault");
        assertEquals(0, broken.abortsInjected());
    }

    // --- header control ------------------------------------------------------------------------

    @Test
    void faultHeadersAreIgnoredWithoutHeaderControl() {
        FaultInjection faults = FaultInjection.builder().abort(0, 503).delay(0, Duration.ofMillis(10)).build();
        assertFalse(faults.headerControl());
        Map<String, String> headers = Map.of(FaultInjection.ABORT_REQUEST, "418", FaultInjection.DELAY_REQUEST, "300");
        assertNull(run(faults, headers).answer(), "nothing to inject");
        assertEquals(0, faults.abortsInjected() + faults.delaysInjected());
        FaultInjection configured = FaultInjection.builder().delay(100, Duration.ofMillis(1)).build();
        Outcome o = run(configured, headers);
        assertNull(o.answer(), "the abort header is ignored");
        assertTrue(o.millis() < 300, "the delay header is ignored: " + o.millis() + " ms");
        assertEquals(EnumSet.of(ResponseFlag.DELAY_INJECTED), o.flags());
    }

    @Test
    void withHeaderControlTheHeadersChooseTheFaults() {
        FaultInjection faults = FaultInjection.builder().headerControl(true).build();
        assertTrue(faults.headerControl());
        assertNull(run(faults).answer(), "no headers, nothing configured: no fault");

        Outcome aborted = run(faults, Map.of(FaultInjection.ABORT_REQUEST, "418"));
        assertEquals(418, aborted.answer().status().code());
        assertEquals(EnumSet.of(ResponseFlag.FAULT_INJECTED), aborted.flags());

        Outcome delayed = run(faults, Map.of(FaultInjection.DELAY_REQUEST, "150"));
        assertNull(delayed.answer());
        assertTrue(delayed.millis() >= 150, "waited only " + delayed.millis() + " ms");
        assertEquals(EnumSet.of(ResponseFlag.DELAY_INJECTED), delayed.flags());

        for (int i = 0; i < 50; i++) {
            Outcome none = run(faults, Map.of(FaultInjection.ABORT_REQUEST, "418",
                    FaultInjection.ABORT_REQUEST_PERCENTAGE, "0", FaultInjection.DELAY_REQUEST, "5000",
                    FaultInjection.DELAY_REQUEST_PERCENTAGE, "0"));
            assertNull(none.answer());
            assertEquals(EnumSet.noneOf(ResponseFlag.class), none.flags());
        }

        // Values that are not numbers in range are ignored.
        for (String status : List.of("abc", "199", "600", "-5", "")) {
            assertNull(run(faults, Map.of(FaultInjection.ABORT_REQUEST, status)).answer(), status);
        }
        assertEquals(EnumSet.noneOf(ResponseFlag.class),
                run(faults, Map.of(FaultInjection.DELAY_REQUEST, "-1")).flags());
    }

    @Test
    void headerControlCannotTurnOffTheConfiguredFaults() {
        // Configured: every request delayed 150 ms and aborted 503. Headers asking for no fault, a 0%
        // fault or another status change none of that: they only add faults.
        FaultInjection faults = FaultInjection.builder().delay(100, Duration.ofMillis(150)).abort(100, 503)
                .headerControl(true).build();
        List<Map<String, String>> optOuts = List.of(
                Map.of(FaultInjection.ABORT_REQUEST, "503", FaultInjection.ABORT_REQUEST_PERCENTAGE, "0",
                        FaultInjection.DELAY_REQUEST, "0"),
                Map.of(FaultInjection.DELAY_REQUEST, "5000", FaultInjection.DELAY_REQUEST_PERCENTAGE, "0"),
                Map.of(FaultInjection.ABORT_REQUEST, "418"),
                Map.of(FaultInjection.DELAY_REQUEST, "1", FaultInjection.ABORT_REQUEST, "200",
                        FaultInjection.ABORT_REQUEST_PERCENTAGE, "100"));
        for (Map<String, String> headers : optOuts) {
            Outcome o = run(faults, headers);
            assertNotNull(o.answer(), headers.toString());
            assertEquals(503, o.answer().status().code(), "the configured status wins: " + headers);
            assertTrue(o.millis() >= 150, "waited only " + o.millis() + " ms: " + headers);
            assertTrue(o.millis() < 5000, "a 0% header delay never fires: " + o.millis() + " ms");
            assertEquals(EnumSet.of(ResponseFlag.DELAY_INJECTED, ResponseFlag.FAULT_INJECTED), o.flags(),
                    headers.toString());
        }
        assertEquals(optOuts.size(), faults.abortsInjected());
        assertEquals(optOuts.size(), faults.delaysInjected());
    }

    @Test
    void headerFaultsAddToTheConfiguredOnes() {
        // Configured: 10% aborted with 503. The header asks for 429 on every request: every request
        // is aborted, ~10% with the configured 503 (drawn first), the rest with 429.
        FaultInjection faults = FaultInjection.builder().abort(10, 503).headerControl(true)
                .random(new Random(1)).build();
        Map<String, String> headers = Map.of(FaultInjection.ABORT_REQUEST, "429",
                FaultInjection.ABORT_REQUEST_PERCENTAGE, "100");
        int configured = 0;
        for (int i = 0; i < 1000; i++) {
            Outcome o = run(faults, headers);
            assertNotNull(o.answer(), "request " + i);
            int code = o.answer().status().code();
            assertTrue(code == 503 || code == 429, "request " + i + ": " + code);
            if (code == 503) configured++;
            assertEquals(EnumSet.of(ResponseFlag.FAULT_INJECTED), o.flags());
        }
        // n = 1000, p = 0.1: mean 100, sd 9.49; 100 +- 5 sd.
        assertTrue(configured >= 53 && configured <= 147, configured + " of 1000 got the configured 503");
        assertEquals(1000, faults.abortsInjected());

        // A header percentage applies to the header's fault alone (not capped by the configured one).
        int headerOnly = countAborts(FaultInjection.builder().abort(1, 503).headerControl(true)
                .random(new Random(2)).build(), Map.of(FaultInjection.ABORT_REQUEST, "429",
                        FaultInjection.ABORT_REQUEST_PERCENTAGE, "50"));
        // n = 1000, p = 1 - 0.99 * 0.5 = 0.505: mean 505, sd 15.81; 505 +- 5 sd.
        assertTrue(headerOnly >= 426 && headerOnly <= 584, headerOnly + " of 1000 aborted");

        // Both delays drawn: the request waits the longer one, once.
        FaultInjection delays = FaultInjection.builder().delay(100, Duration.ofMillis(50)).headerControl(true).build();
        Outcome longer = run(delays, Map.of(FaultInjection.DELAY_REQUEST, "200"));
        assertTrue(longer.millis() >= 200, "waited only " + longer.millis() + " ms");
        assertTrue(longer.millis() < 2000, "waited " + longer.millis() + " ms, not the longer delay once");
        assertEquals(1, delays.delaysInjected());

        // Requests without the headers get the configured fault.
        FaultInjection always = FaultInjection.builder().abort(100, 503).headerControl(true).build();
        assertEquals(503, run(always).answer().status().code());
    }

    // --- CONNECT -------------------------------------------------------------------------------

    @Test
    void aConnectIsNeverAbortedWithA2xxButCanBeDelayedOrAbortedWithAnError() {
        HttpRequest connect = request(HttpMethod.CONNECT, "origin.test:443", Map.of());
        // A 2xx to a CONNECT opens a tunnel (RFC 9110 section 9.3.6): no such abort.
        FaultInjection ok = FaultInjection.builder().abort(100, 200).build();
        Outcome none = run(ok, connect);
        assertNull(none.answer());
        assertEquals(EnumSet.noneOf(ResponseFlag.class), none.flags());
        assertEquals(0, ok.abortsInjected());
        assertEquals(0, ok.activeFaults());
        assertEquals(200, run(ok).answer().status().code(), "other methods still get it");

        // An error status still aborts a CONNECT.
        assertEquals(503, run(FaultInjection.builder().abort(100, 503).build(), connect).answer().status().code());

        // The delay still applies, without the 2xx abort.
        FaultInjection both = FaultInjection.builder().delay(100, Duration.ofMillis(50)).abort(100, 299).build();
        Outcome delayed = run(both, connect);
        assertNull(delayed.answer());
        assertTrue(delayed.millis() >= 50, "waited only " + delayed.millis() + " ms");
        assertEquals(EnumSet.of(ResponseFlag.DELAY_INJECTED), delayed.flags());

        // Nor can a header choose one; it can choose an error.
        FaultInjection headers = FaultInjection.builder().headerControl(true).build();
        HttpRequest connect204 = request(HttpMethod.CONNECT, "origin.test:443",
                Map.of(FaultInjection.ABORT_REQUEST, "204"));
        assertNull(run(headers, connect204).answer());
        HttpRequest connect429 = request(HttpMethod.CONNECT, "origin.test:443",
                Map.of(FaultInjection.ABORT_REQUEST, "429"));
        assertEquals(429, run(headers, connect429).answer().status().code());
    }

    // --- active faults -------------------------------------------------------------------------

    @Test
    void maxActiveFaultsCapsConcurrentDelays() throws Exception {
        FaultInjection faults = FaultInjection.builder().delay(100, Duration.ofMinutes(5)).maxActiveFaults(2).build();
        List<RecordingFlow> flows = new CopyOnWriteArrayList<>();
        List<HttpFilters> exchanges = new CopyOnWriteArrayList<>();
        List<Thread> sleepers = new ArrayList<>();
        for (int i = 0; i < 2; i++) {
            RecordingFlow flow = new RecordingFlow();
            HttpRequest request = request(Map.of());
            HttpFilters filters = faults.filterRequest(request, flow);
            flows.add(flow);
            exchanges.add(filters);
            sleepers.add(Thread.ofVirtual().start(() -> filters.clientToProxyRequest(request)));
        }
        // (Not activeFaults: a delay takes its place before it sets its flag, and counts itself last.)
        eventually("both delays to have begun", () -> faults.delaysInjected() == 2);
        assertEquals(2, faults.activeFaults());
        for (RecordingFlow flow : flows) assertEquals(EnumSet.of(ResponseFlag.DELAY_INJECTED), flow.responseFlags());

        Outcome third = run(faults);
        assertNull(third.answer());
        assertEquals(EnumSet.noneOf(ResponseFlag.class), third.flags(), "over the cap: no fault");
        assertEquals(1, faults.faultsOverflow());
        assertEquals(2, faults.delaysInjected());

        for (Thread t : sleepers) t.interrupt();
        for (Thread t : sleepers) assertTrue(t.join(Duration.ofSeconds(10)), "an interrupted delay ends");
        // Released once, whichever of the two callbacks comes first.
        for (HttpFilters f : exchanges) {
            f.proxyToClientResponseSent(new org.microproxy.http.DefaultFullHttpResponse(HttpVersion.HTTP_1_1,
                    org.microproxy.http.HttpResponseStatus.OK), ResponseSource.SERVER);
            f.exchangeEnded(true);
        }
        assertEquals(0, faults.activeFaults());
        assertEquals(EnumSet.of(ResponseFlag.DELAY_INJECTED),
                run(FaultInjection.builder().delay(100, Duration.ofMillis(1)).maxActiveFaults(2).build()).flags());

        FaultInjection none = FaultInjection.builder().abort(100, 503).maxActiveFaults(0).build();
        assertNull(run(none).answer(), "0 injects none");
        assertEquals(1, none.faultsOverflow());
    }

    // --- configuration -------------------------------------------------------------------------

    @Test
    void specsAndRangesAreChecked() {
        FaultInjection faults = FaultInjection.builder().delay("12.5:250").abort(" 5:503 ").build();
        assertEquals(12.5, faults.delayPercent());
        assertEquals(Duration.ofMillis(250), faults.delay());
        assertEquals(5, faults.abortPercent());
        assertEquals(503, faults.abortStatus());
        assertEquals(Integer.MAX_VALUE, faults.maxActiveFaults());

        for (String bad : List.of("10", "10:", ":5", "a:5", "10:b", "101:5", "-1:5", "10:-5", "NaN:5", "1:2:3")) {
            assertThrows(IllegalArgumentException.class, () -> FaultInjection.builder().delay(bad), bad);
        }
        for (String bad : List.of("5", "5:199", "5:600", "200:503", "x:503", "5:5o3")) {
            assertThrows(IllegalArgumentException.class, () -> FaultInjection.builder().abort(bad), bad);
        }
        assertThrows(IllegalArgumentException.class, () -> FaultInjection.builder().delay(50, Duration.ofMillis(-1)));
        assertThrows(IllegalArgumentException.class, () -> FaultInjection.builder().abort(100.5, 503));
        assertThrows(IllegalArgumentException.class, () -> FaultInjection.builder().maxActiveFaults(-1));
        // The edges are accepted.
        FaultInjection.builder().abort(0, 200).abort(100, 599).delay(0, Duration.ZERO).delay(100, Duration.ZERO);

        FaultInjection copy = faults.toBuilder().headerControl(true).build();
        assertEquals(12.5, copy.delayPercent());
        assertEquals(503, copy.abortStatus());
        assertTrue(copy.headerControl());
    }

    // --- stats ---------------------------------------------------------------------------------

    @Test
    void statsAreRegisteredUnderEnvoysNames() {
        StatsRegistry registry = StatsRegistry.create();
        FaultInjection faults = FaultInjection.builder().abort(100, 503).maxActiveFaults(1).build();
        assertEquals("fault", faults.statsPrefix());
        faults.registerStats(registry, "fault");
        run(faults);
        run(FaultInjection.builder().build());
        assertEquals(1, ((Counter) registry.get("fault.aborts_injected")).value());
        assertEquals(0, ((Counter) registry.get("fault.delays_injected")).value());
        assertEquals(0, ((Counter) registry.get("fault.faults_overflow")).value());
        assertEquals(0, ((Gauge) registry.get("fault.active_faults")).value());
    }

    // --- through a proxy -----------------------------------------------------------------------

    private HttpServer origin(AtomicInteger hits) {
        HttpServer origin = TestSupport.origin(exchange -> {
            hits.incrementAndGet();
            TestSupport.fixed(200, "ok").handle(exchange);
        });
        closeables.add(() -> origin.stop(0));
        return origin;
    }

    private HttpProxyServer proxy(FaultInjection faults, StatsRegistry registry, List<String> log) {
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0).withStats(registry).plusFiltersSource(faults)
                .plusActivityTracker(new ActivityLogger(
                        AccessLogFormat.envoy("%RESPONSE_CODE% %RESPONSE_FLAGS% %RESPONSE_CODE_DETAILS%\n"), log::add))
                .start();
        closeables.add(proxy::abort);
        return proxy;
    }

    @Test
    void throughAProxyAnAbortIsLoggedFiAndNeverReachesTheServer() {
        AtomicInteger hits = new AtomicInteger();
        HttpServer origin = origin(hits);
        List<String> log = new CopyOnWriteArrayList<>();
        StatsRegistry registry = StatsRegistry.create();
        HttpProxyServer proxy = proxy(FaultInjection.builder().abort(100, 503).build(), registry, log);

        HttpResponse<String> response = get(client(proxy), TestSupport.url(origin, "/"));
        assertEquals(503, response.statusCode());
        assertEquals("fault filter abort", response.body());
        eventually("the access log line", () -> log.size() == 1);
        assertEquals("503 FI fault_filter_abort", log.getFirst().strip());
        assertEquals(0, hits.get());
        Counter aborts = assertInstanceOf(Counter.class, registry.get("fault.aborts_injected"),
                "the proxy registers the filter's stats");
        assertEquals(1, aborts.value());
        assertNotNull(registry.get("fault.active_faults"));
        eventually("downstream_rq_response_flag.FI to count the abort", () -> registry.metrics().stream()
                .anyMatch(m -> m.name().endsWith(".downstream_rq_response_flag.FI") && ((Counter) m).value() == 1));
    }

    @Test
    void throughAProxyAConnectWithA2xxAbortOpensItsTunnel() throws Exception {
        try (TestSupport.RawServer echo = TestSupport.rawServer(s -> s.getInputStream().transferTo(s.getOutputStream()))) {
            FaultInjection faults = FaultInjection.builder().abort(100, 200).build();
            HttpProxyServer proxy = proxy(faults, StatsRegistry.create(), new CopyOnWriteArrayList<>());
            try (Socket s = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort())) {
                s.setSoTimeout(10_000);
                String target = "127.0.0.1:" + echo.port();
                TestSupport.write(s.getOutputStream(), "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
                String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
                assertTrue(head.startsWith("HTTP/1.1 200"), head);
                // The tunnel carries the client's bytes to the server, not a fault body or a 400.
                TestSupport.write(s.getOutputStream(), "\u0016\u0003\u0001ping");
                assertEquals("\u0016\u0003\u0001ping",
                        new String(s.getInputStream().readNBytes(7), StandardCharsets.ISO_8859_1));
            }
            assertEquals(0, faults.abortsInjected());
        }
    }

    @Test
    void throughAProxyA205AbortHasNoBodyAndTheConnectionStaysUsable() throws Exception {
        HttpServer origin = origin(new AtomicInteger());
        HttpProxyServer proxy = proxy(FaultInjection.builder().abort(100, 205).build(), StatsRegistry.create(),
                new CopyOnWriteArrayList<>());
        String url = TestSupport.url(origin, "/");
        try (Socket s = new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort())) {
            s.setSoTimeout(10_000);
            String get = "GET " + url + " HTTP/1.1\r\nHost: x\r\n\r\n";
            TestSupport.write(s.getOutputStream(), get);
            String first = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            assertTrue(first.startsWith("HTTP/1.1 205"), first);
            assertTrue(first.toLowerCase(java.util.Locale.ROOT).contains("content-length: 0\r\n"), first);
            // The next bytes are the next response, not "fault filter abort".
            TestSupport.write(s.getOutputStream(), get);
            String second = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            assertTrue(second.startsWith("HTTP/1.1 205"), second);
        }
    }

    @Test
    void throughAProxyADelayIsLoggedDiAndTheRequestGoesOn() {
        AtomicInteger hits = new AtomicInteger();
        HttpServer origin = origin(hits);
        List<String> log = new CopyOnWriteArrayList<>();
        StatsRegistry registry = StatsRegistry.create();
        FaultInjection faults = FaultInjection.builder().delay(100, Duration.ofMillis(150)).build();
        HttpProxyServer proxy = proxy(faults, registry, log);

        long start = System.nanoTime();
        HttpResponse<String> response = get(client(proxy), TestSupport.url(origin, "/"));
        long took = Duration.ofNanos(System.nanoTime() - start).toMillis();
        assertEquals(200, response.statusCode());
        assertEquals("ok", response.body());
        assertTrue(took >= 150, "took only " + took + " ms");
        eventually("the access log line", () -> log.size() == 1);
        assertEquals("200 DI via_upstream", log.getFirst().strip());
        assertEquals(1, hits.get());
        assertEquals(1, ((Counter) registry.get("fault.delays_injected")).value());
        eventually("the fault to end", () -> faults.activeFaults() == 0);
    }
}
