package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.readUntil;
import static org.microproxy.TestSupport.write;

import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpsServer;
import io.github.mahmoudimus.quic.connection.ConnectionError;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.http.HttpRequest;
import org.microproxy.impl.CircuitBreakerProbe;
import org.microproxy.impl.ConnectHooksProbe;
import org.microproxy.tls.BrowserProfile;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * The hooks that are called while a connection to a server is made see where it goes, and who answers there. One that
 * throws refuses that server: the request is not sent, over that connection or another, nor by another way, and the
 * connection serves nobody.
 */
@Timeout(60)
class ConnectHooksTest {

    /** How the server is reached. */
    enum Way { HTTP1, TLS, H2C, H2, H3, PROXY, PROXY_TUNNEL, H2_PROXY, H2_PROXY_TUNNEL, SOCKS }

    enum Hook { RESOLUTION_STARTED, RESOLUTION_SUCCEEDED, CONNECTION_STARTED, HANDSHAKE_STARTED, CONNECTION_SUCCEEDED, PROXY_SUCCEEDED }

    enum Failure {
        RUNTIME, ERROR, OUT_OF_MEMORY, CHECKED;

        /** (A filter in another language may throw a checked exception that the method does not declare.) */
        void raise() {
            switch (this) {
                case RUNTIME -> throw new IllegalStateException("refused");
                case ERROR -> throw new AssertionError("refused");
                case OUT_OF_MEMORY -> throw new OutOfMemoryError("refused");
                default -> ConnectHooksTest.<RuntimeException>sneak(new IOException("refused"));
            }
        }
    }

    @SuppressWarnings("unchecked")
    private static <T extends Throwable> void sneak(Throwable t) throws T {
        throw (T) t;
    }

    private static CertificateAuthority originCa;

    private final List<AutoCloseable> closeables = new CopyOnWriteArrayList<>();
    /** The targets of the requests that reached the server, by whatever way. */
    private final List<String> served = new CopyOnWriteArrayList<>();
    /** The hooks called, for each request's target. */
    private final List<String> called = new CopyOnWriteArrayList<>();
    private final List<FlowRecord> records = new CopyOnWriteArrayList<>();
    private final AtomicInteger failed = new AtomicInteger();
    private H3TestOrigin http3;
    private HttpProxyServer proxy;
    /** Run in place of the failure, if any. */
    private Runnable refuse;
    /** What else the proxy is given. */
    private Consumer<HttpProxyServerBootstrap> extra = b -> { };

    @BeforeAll
    static void authority() {
        originCa = CertificateAuthority.generate("Connect Hooks Origin CA");
    }

    @AfterEach
    void tearDown() throws Exception {
        ConnectHooksProbe.decision(null);
        ConnectHooksProbe.registered(null);
        for (AutoCloseable c : closeables.reversed()) c.close();
    }

    private HttpHandler handler() {
        return exchange -> {
            served.add(exchange.getRequestURI().getPath());
            exchange.sendResponseHeaders(200, 2);
            exchange.getResponseBody().write("ok".getBytes());
            exchange.close();
        };
    }

    /** The server's URL, for {@code way}. */
    private String server(Way way) throws Exception {
        switch (way) {
            case TLS, PROXY_TUNNEL, H2_PROXY_TUNNEL -> {
                HttpsServer s = TestSupport.httpsOrigin(originCa.serverContext("localhost", "127.0.0.1"), handler());
                closeables.add(() -> s.stop(0));
                return "https://localhost:" + s.getAddress().getPort();
            }
            case H2C, H2 -> {
                H2TestOrigin.Options options = new H2TestOrigin.Options();
                options.cleartext = way == Way.H2C;
                H2TestOrigin s = new H2TestOrigin(way == Way.H2C ? null : originCa.serverContext("localhost", "127.0.0.1"), options, stream -> {
                    served.add(stream.header(":path"));
                    stream.respond(200, true);
                });
                closeables.add(s);
                return (way == Way.H2C ? "h2c" : "https") + "://localhost:" + s.port();
            }
            case H3 -> {
                TestSupport.SamePort<H3TestOrigin> s = TestSupport.onSamePort(
                        () -> TestSupport.httpsOrigin(originCa.serverContext("localhost", "127.0.0.1"), handler()),
                        port -> new H3TestOrigin(originCa, port));
                closeables.add(() -> s.tcp().stop(0));
                closeables.add(s.udp()::close);
                http3 = s.udp();
                return "https://localhost:" + s.tcp().getAddress().getPort();
            }
            default -> {
                TestSupport.RawServer s = TestSupport.rawServer(socket -> {
                    for (String head; !(head = readUntil(socket.getInputStream(), "\r\n\r\n")).isEmpty(); ) {
                        served.add(head.split(" ")[1].replaceFirst("^http://[^/]*", ""));
                        write(socket.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                    }
                });
                closeables.add(s);
                return "http://localhost:" + s.port();
            }
        }
    }

    /** What the server got, over HTTP/3 too. */
    private List<String> served() {
        List<String> all = new ArrayList<>(served);
        if (http3 != null) http3.requestLines().forEach(l -> all.add(l.split(" ")[1]));
        return all;
    }

    /** Filters that tell {@code at} of each of the hooks, with the request's target. */
    private static HttpFiltersSource asking(java.util.function.BiConsumer<String, Hook> at) {
        return new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest request, FlowContext flow) {
                String target = request.uri();
                return new HttpFiltersAdapter(request) {
                    @Override
                    public InetSocketAddress proxyToServerResolutionStarted(String hostAndPort) {
                        at.accept(target, Hook.RESOLUTION_STARTED);
                        return null;
                    }

                    @Override
                    public void proxyToServerResolutionSucceeded(String hostAndPort, InetSocketAddress address) {
                        at.accept(target, Hook.RESOLUTION_SUCCEEDED);
                    }

                    @Override
                    public void proxyToServerConnectionStarted() {
                        at.accept(target, Hook.CONNECTION_STARTED);
                    }

                    @Override
                    public void proxyToServerConnectionSSLHandshakeStarted() {
                        at.accept(target, Hook.HANDSHAKE_STARTED);
                    }

                    @Override
                    public void proxyToServerConnectionSucceeded(FullFlowContext context) {
                        at.accept(target, Hook.CONNECTION_SUCCEEDED);
                    }
                };
            }
        };
    }

    /** A proxy to the server by {@code way}, whose hook {@code refusing} throws for each request to a target that is bad. */
    private void start(Way way, Hook refusing, Failure failure) throws Exception {
        java.util.function.BiConsumer<String, Hook> at = (target, hook) -> {
            called.add(target + " " + hook);
            if (hook != refusing || !target.startsWith("/echo/bad")) return;
            if (refuse != null) refuse.run();
            if (failure != null) failure.raise();
        };
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withReverseProxy(server(way))
                .withManInTheMiddle(new CertificateAuthorityMitmManager(originCa, originCa.clientContext()))
                .withFiltersSource(asking(at)).withHttp2Cleartext(true).withMetrics(true)
                .withOutlierDetection(OutlierDetection.builder().consecutive5xx(1).consecutiveGatewayFailure(1).maxEjectionPercent(100).build())
                .plusActivityTracker(new ActivityTracker() {
                    @Override
                    public void flowEnded(FlowRecord record) {
                        if (record.request() != null) records.add(record);
                    }
                });
        if (way == Way.H3) b.withHttp3Upstream(true).withHttp3UpstreamHosts("localhost");
        extra.accept(b);
        boolean http2 = way == Way.H2_PROXY || way == Way.H2_PROXY_TUNNEL;
        InetSocketAddress next = null;
        if (way == Way.SOCKS) {
            SocksServer socks = new SocksServer(null, null);
            closeables.add(socks);
            next = socks.address();
        } else if (way == Way.PROXY || way == Way.PROXY_TUNNEL || http2) {
            HttpProxyServer other = TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true).start();
            closeables.add(other::abort);
            next = other.getListenAddress();
        }
        if (next != null) {
            InetSocketAddress address = next;
            b.withChainProxyManager((request, candidates, client) -> {
                // (Two alike: a refusal is not a reason to try the next.)
                for (int i = 0; i < 2; i++) {
                    candidates.add(new ChainedProxyAdapter() {
                        @Override
                        public InetSocketAddress getChainedProxyAddress() {
                            return address;
                        }

                        @Override
                        public ChainedProxyType getChainedProxyType() {
                            return way == Way.SOCKS ? ChainedProxyType.SOCKS5 : ChainedProxyType.HTTP;
                        }

                        @Override
                        public boolean http2() {
                            return http2;
                        }

                        @Override
                        public void connectionFailed(Throwable cause) {
                            failed.incrementAndGet();
                        }

                        @Override
                        public void connectionSucceeded() {
                            at.accept(request.uri().replaceFirst("^https?://[^/]*", ""), Hook.PROXY_SUCCEEDED);
                        }
                    });
                }
            });
        }
        proxy = b.start();
        closeables.add(proxy::abort);
    }

    /** The status a client of its own gets for {@code target}; 0 if its connection is closed instead. */
    private int get(String target) throws Exception {
        String answer = TestSupport.rawExchange(proxy.getListenAddress(), "GET " + target + " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        return answer.isEmpty() ? 0 : ChainTestSupport.status(answer);
    }

    static Stream<Arguments> refusals() {
        return Stream.of(Way.values()).flatMap(way -> Stream.of(Hook.values()).filter(hook -> applies(way, hook))
                .flatMap(hook -> Stream.of(Failure.values()).map(failure -> Arguments.of(way, hook, failure))));
    }

    /** Whether {@code hook} is called on {@code way}, for a new connection. */
    private static boolean applies(Way way, Hook hook) {
        boolean chained = way.compareTo(Way.PROXY) >= 0;
        return switch (hook) {
            // (A chained proxy is asked for the name.)
            case RESOLUTION_STARTED, RESOLUTION_SUCCEEDED -> !chained;
            case CONNECTION_STARTED -> way != Way.H3;
            case HANDSHAKE_STARTED -> way == Way.TLS || way == Way.H2 || way == Way.PROXY_TUNNEL || way == Way.H2_PROXY_TUNNEL;
            case CONNECTION_SUCCEEDED -> true;
            case PROXY_SUCCEEDED -> chained;
        };
    }

    @ParameterizedTest
    @MethodSource("refusals")
    void aHookThatThrowsRefusesTheServer(Way way, Hook hook, Failure failure) throws Exception {
        // (Room for one request at a time: a place that is not given back refuses the next.)
        extra = b -> b.withCircuitBreakers(CircuitBreakers.of(new CircuitBreakers.Thresholds(1, 1, 1, 1)));
        start(way, hook, failure);
        // (Again: what the first left behind must not serve the second.)
        for (int i = 1; i <= 3; i++) {
            assertEquals(0, get("/echo/bad" + i), "answered: " + called);
            assertEquals(List.of(), served());
            String bad = "/echo/bad" + i;
            assertEquals(1, called.stream().filter(c -> c.equals(bad + " " + hook)).count(), "asked: " + called);
            // The record tells it from a failure of the server's, or a client that left.
            TestSupport.eventually("the record", () -> records.stream().anyMatch(r -> r.request().uri().endsWith(bad)));
            FlowRecord r = records.stream().filter(x -> x.request().uri().endsWith(bad)).findFirst().orElseThrow();
            assertEquals("[LOCAL_RESET] connection_hook_failed", r.responseFlags() + " " + r.responseCodeDetails());
            TestSupport.eventually("the slots given back", () -> CircuitBreakerProbe.upstreamsInUse(proxy) == 0);
        }
        // (One to a chained proxy over HTTP/2 stays: it is asked about for each of its streams.)
        if (way != Way.H2_PROXY && way != Way.H2_PROXY_TUNNEL) {
            TestSupport.eventually("the refused connections closed", () -> proxy.getStats().metrics().stream().map(m -> m.name())
                    .filter(n -> n.startsWith("cluster.") && n.endsWith(".upstream_cx_active"))
                    .allMatch(n -> MetricsAssertions.value(proxy.getStats(), n) == 0));
        }
        // Nobody else's request is refused, or goes over a connection that was.
        assertEquals(200, get("/echo/good"));
        assertEquals(List.of("/echo/good"), served());
        assertTrue(called.contains("/echo/good " + hook), "a refused connection served another: " + called);
        if (way == Way.H3) assertEquals(1, http3.requestLines().size(), "over TCP");
        // Nothing was held against the server, or the chained proxy: a single failure would have had it ejected.
        for (String name : List.of("ejections_detected_consecutive_5xx", "ejections_detected_consecutive_gateway_failure", "upstream_cx_connect_fail",
                "upstream_rq_retry")) {
            assertEquals(0, proxy.getStats().metrics().stream().map(m -> m.name()).filter(n -> n.startsWith("cluster.") && n.endsWith("." + name))
                    .mapToLong(n -> MetricsAssertions.value(proxy.getStats(), n)).sum(), name);
        }
        assertEquals(0, failed.get(), "ChainedProxy.connectionFailed");
    }

    /** With nothing refused, each way goes as it says, and the hooks are called. */
    @ParameterizedTest
    @EnumSource(Way.class)
    void theWays(Way way) throws Exception {
        start(way, null, Failure.RUNTIME);
        assertEquals(200, get("/echo/good"));
        assertEquals(List.of("/echo/good"), served());
        List<String> expected = Stream.of(Hook.values()).filter(h -> applies(way, h)).map(h -> "/echo/good " + h).toList();
        assertEquals(expected, called.stream().sorted(java.util.Comparator.comparing(c -> Hook.valueOf(c.split(" ")[1]))).distinct().toList());
        if (way == Way.H3) assertEquals(1, http3.requestLines().size(), "over TCP");
    }

    /** A client on a stream has it reset, and its others go on. */
    @ParameterizedTest
    @EnumSource(value = Way.class, names = {"HTTP1", "H2C", "H3"})
    void aStreamIsReset(Way way) throws Exception {
        start(way, Hook.CONNECTION_SUCCEEDED, Failure.RUNTIME);
        try (H2StreamClient c = H2StreamClient.cleartext(proxy.getListenAddress(), "localhost")) {
            assertThrows(IOException.class, () -> c.open(c.request("GET", "/echo/bad1"), true).status());
            assertEquals(200, c.open(c.request("GET", "/echo/good"), true).status());
        }
        assertEquals(List.of("/echo/good"), served());
    }

    /** No tunnel is opened either. */
    @ParameterizedTest
    @EnumSource(value = Hook.class, names = {"RESOLUTION_STARTED", "RESOLUTION_SUCCEEDED", "CONNECTION_STARTED", "CONNECTION_SUCCEEDED"})
    void aTunnel(Hook hook) throws Exception {
        CountDownLatch closed = new CountDownLatch(1);
        TestSupport.RawServer s = TestSupport.rawServer(socket -> {
            socket.getInputStream().readAllBytes();
            closed.countDown();
        });
        closeables.add(s);
        proxy = TestBootstrap.bootstrap().withPort(0).withFiltersSource(asking((target, h) -> {
            if (h == hook) Failure.CHECKED.raise();
        })).start();
        closeables.add(proxy::abort);
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            assertEquals("", ChainTestSupport.connect(client, "localhost:" + s.port()));
        }
        if (hook == Hook.CONNECTION_SUCCEEDED) assertTrue(closed.await(30, TimeUnit.SECONDS));
        TestSupport.eventually("the slots given back", () -> CircuitBreakerProbe.upstreamsInUse(proxy) == 0);
    }

    /** Has the hook that refuses wait until the test lets it go on, and then refuse if {@code refuses}. */
    private void decideLater(boolean refuses) {
        closeables.add(decide::countDown);
        refuse = () -> {
            deciding.countDown();
            try {
                decide.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            if (refuses) throw new IllegalStateException("refused");
        };
    }

    private final CountDownLatch deciding = new CountDownLatch(1);
    private final CountDownLatch decide = new CountDownLatch(1);

    /** While a filter decides on a connection that others will share, they wait, and get none that it refused. */
    @Test
    void nobodyHasAConnectionBeforeItIsAgreedTo() throws Exception {
        ConnectHooksProbe.decision(Duration.ofMinutes(1));
        decideLater(true);
        start(Way.H3, Hook.CONNECTION_SUCCEEDED, null);
        CompletableFuture<Integer> bad = asked("/echo/bad1");
        assertTrue(deciding.await(30, TimeUnit.SECONDS));
        CompletableFuture<Integer> good = asked("/echo/good");
        waiting(1);
        assertThrows(TimeoutException.class, () -> good.get(300, TimeUnit.MILLISECONDS), "it had the connection before");
        decide.countDown();
        assertEquals(0, bad.get(30, TimeUnit.SECONDS));
        assertEquals(200, good.get(30, TimeUnit.SECONDS));
        assertEquals(List.of("/echo/good"), served());
        assertTrue(called.contains("/echo/good " + Hook.CONNECTION_SUCCEEDED), called.toString());
        assertEquals(1, http3.requestLines().size(), "over TCP");
    }

    /** One whose filter takes for ever does not hold the others: they make a connection of their own, and share that. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aFilterThatHangsHoldsNobodyElse(boolean refuses) throws Exception {
        decideLater(refuses);
        start(Way.H3, Hook.CONNECTION_SUCCEEDED, null);
        CompletableFuture<Integer> bad = asked("/echo/bad1");
        assertTrue(deciding.await(30, TimeUnit.SECONDS));
        List<CompletableFuture<Integer>> good = new ArrayList<>();
        for (int i = 0; i < 5; i++) good.add(asked("/echo/good" + i));
        // (None of them could have an answer before the hook goes on, if they waited for it.)
        for (CompletableFuture<Integer> g : good) assertEquals(200, g.get(8, TimeUnit.SECONDS));
        assertEquals(200, get("/echo/good5"));
        assertEquals(6, http3.requestLines().size(), "over TCP");
        assertEquals(1, called.stream().filter(c -> c.startsWith("/echo/good") && c.endsWith(" " + Hook.CONNECTION_SUCCEEDED)).count());
        decide.countDown();
        assertEquals(refuses ? 0 : 200, bad.get(30, TimeUnit.SECONDS));
        // And the connection of the others is still theirs.
        assertEquals(200, get("/echo/good6"));
        assertEquals(1, called.stream().filter(c -> c.startsWith("/echo/good") && c.endsWith(" " + Hook.CONNECTION_SUCCEEDED)).count());
    }

    /** Nor do many such, one after the other: whoever waits does so for two at most. */
    @Test
    void norDoManyThatHang() throws Exception {
        ConnectHooksProbe.decision(Duration.ofMinutes(1));
        decideLater(true);
        start(Way.H3, Hook.CONNECTION_SUCCEEDED, null);
        List<CompletableFuture<Integer>> bad = new ArrayList<>();
        for (int i = 0; i < 12; i++) bad.add(asked("/echo/bad" + i));
        assertTrue(deciding.await(30, TimeUnit.SECONDS));
        CompletableFuture<Integer> good = asked("/echo/good");
        waiting(12);
        ConnectHooksProbe.expire(proxy);
        assertEquals(200, good.get(30, TimeUnit.SECONDS));
        // All hooks are asked: over HTTP/3 for the first and two more at most, the others went over TCP.
        TestSupport.eventually("all are asked", () -> called.stream().filter(c -> c.endsWith(" " + Hook.CONNECTION_SUCCEEDED)).count() == 13);
        assertTrue(http3.connections.get() <= 3, http3.connections + " connections");
        decide.countDown();
        for (CompletableFuture<Integer> b : bad) assertEquals(0, b.get(30, TimeUnit.SECONDS));
    }

    /** Those that waited for a connection that is refused do not go on waiting for each other's, one after the other. */
    @Test
    void manyThatWaitedGoOnTogether() throws Exception {
        ConnectHooksProbe.decision(Duration.ofMinutes(1));
        CountDownLatch all = new CountDownLatch(1);
        closeables.add(all::countDown);
        AtomicInteger hooks = new AtomicInteger();
        refuse = () -> {
            deciding.countDown();
            CountDownLatch until = hooks.getAndIncrement() == 0 ? decide : all;
            closeables.add(until::countDown);
            try {
                until.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            throw new IllegalStateException("refused");
        };
        start(Way.H3, Hook.CONNECTION_SUCCEEDED, null);
        CompletableFuture<Integer> first = asked("/echo/bad0");
        assertTrue(deciding.await(30, TimeUnit.SECONDS));
        List<CompletableFuture<Integer>> others = new ArrayList<>();
        for (int i = 1; i <= 5; i++) others.add(asked("/echo/bad" + i));
        waiting(5);
        decide.countDown();
        assertEquals(0, first.get(30, TimeUnit.SECONDS));
        // The hooks of all five are asked, though none of them has decided yet.
        TestSupport.eventually("all are asked", () -> hooks.get() == 6);
        all.countDown();
        for (CompletableFuture<Integer> o : others) assertEquals(0, o.get(30, TimeUnit.SECONDS));
        assertEquals(List.of(), served());
    }

    /** Waits until {@code n} requests wait for the connection of another. */
    private void waiting(int n) {
        TestSupport.eventually(n + " wait", () -> ConnectHooksProbe.waiting(proxy) == n);
    }

    /** Requests whose hooks have {@code n} HTTP/3 connections to decide about, each of its own. */
    private List<CompletableFuture<Integer>> undecided(int n) throws Exception {
        ConnectHooksProbe.decision(Duration.ZERO);
        closeables.add(decide::countDown);
        AtomicInteger hooks = new AtomicInteger();
        refuse = () -> {
            hooks.incrementAndGet();
            // (Whatever interrupts it: a hook may take no notice.)
            boolean over = false;
            while (!over) {
                try {
                    decide.await();
                    over = true;
                } catch (InterruptedException e) {
                    // the proxy stops, say
                }
            }
        };
        start(Way.H3, Hook.CONNECTION_SUCCEEDED, null);
        List<CompletableFuture<Integer>> asked = new ArrayList<>();
        for (int i = 1; i <= n; i++) {
            asked.add(asked("/echo/bad" + i));
            int now = i;
            TestSupport.eventually(now + " are asked", () -> hooks.get() == now);
        }
        // (The server's side of a handshake may end after the proxy's.)
        TestSupport.eventually("a connection for each", () -> http3.connections.get() == n);
        return asked;
    }

    private int alive() {
        return (int) http3.accepted.stream().filter(c -> c.isOpen()).count();
    }

    /** A connection agreed to after others had made theirs serves its request, closes, and takes no place of theirs. */
    @Test
    void oneAgreedToTooLateIsClosedAfterItsRequest() throws Exception {
        List<CompletableFuture<Integer>> late = undecided(8);
        assertEquals(200, get("/echo/good"));
        decide.countDown();
        for (CompletableFuture<Integer> l : late) assertEquals(200, l.get(30, TimeUnit.SECONDS));
        assertEquals(9, http3.requestLines().size(), "over TCP");
        TestSupport.eventually("theirs closed, and that of all still open", () -> alive() == 1);
        assertEquals(0, ConnectHooksProbe.replaced(proxy));
        // Another connection can still take its place once the server gives it up.
        assertEquals(200, get("/goaway"));
        TestSupport.eventually("it is over", () -> alive() == 0);
        assertEquals(200, get("/echo/good"));
        assertEquals(11, http3.requestLines().size(), "over TCP");
    }

    /** A tracker that throws an error as it hears of one that nobody else can find does not keep that open. */
    @Test
    void oneAgreedToTooLateIsClosedIfATrackerThrows() throws Exception {
        AtomicInteger thrown = new AtomicInteger();
        extra = b -> b.plusActivityTracker(new ActivityTracker() {
            @Override
            public void serverConnected(FullFlowContext flow, InetSocketAddress address) {
                if (decide.getCount() > 0) return;
                thrown.incrementAndGet();
                throw new AssertionError("a tracker's");
            }
        });
        CompletableFuture<Integer> late = undecided(1).getFirst();
        assertEquals(200, get("/echo/good"));
        decide.countDown();
        TestSupport.eventually("the request over", late::isDone);
        assertEquals(1, thrown.get());
        TestSupport.eventually("its connection closed, and that of all still open", () -> alive() == 1);
        assertEquals(200, get("/echo/good"));
        assertEquals(1, thrown.get());
    }

    /** One that the server closes while the filters decide is not kept, nor is HTTP/3 to that server given up for it. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void oneThatEndsBeforeItIsAgreedTo(boolean anotherMade) throws Exception {
        List<CompletableFuture<Integer>> late = undecided(1);
        if (anotherMade) assertEquals(200, get("/echo/good"));
        http3.accepted.getFirst().close(0x100, "");
        TestSupport.eventually("the proxy knows", () -> active() == (anotherMade ? 1 : 0));
        decide.countDown();
        assertEquals(200, late.getFirst().get(30, TimeUnit.SECONDS));
        assertEquals(0, ConnectHooksProbe.endedKept(proxy));
        int before = http3.requestLines().size();
        assertEquals(200, get("/echo/good"));
        assertEquals(before + 1, http3.requestLines().size(), "over TCP");
    }

    /** The proxy that stops closes the connections that are not decided about too, also one with an endpoint of its own. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aProxyThatStopsLeavesNone(boolean browser) throws Exception {
        if (browser) extra = b -> b.withHttp3Options(Http3Options.builder().upstreamProfile(BrowserProfile.chrome156()).build());
        undecided(2);
        proxy.abort();
        TestSupport.eventually("both are closed by the proxy", () -> http3.accepted.stream().allMatch(c -> c.closeReason() != null
                && c.closeReason().kind() != ConnectionError.Kind.TIMED_OUT));
    }

    private CompletableFuture<Integer> asked(String target) {
        return CompletableFuture.supplyAsync(() -> {
            try {
                return get(target);
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }, TestSupport.exchangeThreads());
    }

    /**
     * What the guide says of these hooks: a request on a connection that another made is not asked about. (So they are no
     * place to refuse a server.)
     */
    @Test
    void aSharedConnectionIsAskedAboutOnce() throws Exception {
        start(Way.H3, Hook.CONNECTION_SUCCEEDED, Failure.RUNTIME);
        assertEquals(200, get("/echo/good"));
        assertEquals(200, get("/echo/bad1"));
        assertEquals(List.of("/echo/good " + Hook.CONNECTION_SUCCEEDED),
                called.stream().filter(c -> c.endsWith(" " + Hook.CONNECTION_SUCCEEDED)).toList());
    }

    /** Each is counted, as the other hooks' failures are. */
    @Test
    void aRefusalIsCounted() throws Exception {
        start(Way.HTTP1, Hook.CONNECTION_STARTED, Failure.RUNTIME);
        assertEquals(0, get("/echo/bad1"));
        assertEquals(1, MetricsAssertions.value(proxy.getStats(), "hooks.http_filters.errors"));
        assertEquals(0, MetricsAssertions.value(proxy.getStats(), "cluster.direct.upstream_cx_connect_fail"));
    }

    /** Nor is a WebSocket opened, and its places go back. */
    @ParameterizedTest
    @EnumSource(value = Way.class, names = {"HTTP1", "TLS", "H3", "PROXY", "H2_PROXY_TUNNEL"})
    void aWebSocket(Way way) throws Exception {
        extra = b -> b.withCircuitBreakers(CircuitBreakers.of(new CircuitBreakers.Thresholds(1, 1, 1, 1)));
        start(way, Hook.CONNECTION_SUCCEEDED, Failure.RUNTIME);
        for (int i = 1; i <= 2; i++) {
            assertEquals("", TestSupport.rawExchange(proxy.getListenAddress(), "GET /echo/bad" + i + " HTTP/1.1\r\nHost: localhost\r\n"
                    + "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
                    + "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"));
            TestSupport.eventually("the slots given back", () -> CircuitBreakerProbe.upstreamsInUse(proxy) == 0);
        }
        assertEquals(List.of(), served());
        assertEquals(200, get("/echo/good"));
    }

    /** The option that lets traffic pass when a hook fails is about traffic, not about where it goes. */
    @ParameterizedTest
    @EnumSource(value = Way.class, names = {"HTTP1", "H3"})
    void theOptionToPassTrafficOnDoesNotChangeIt(Way way) throws Exception {
        extra = b -> b.withHookFailureModeAllow(true);
        start(way, Hook.CONNECTION_SUCCEEDED, Failure.RUNTIME);
        assertEquals(0, get("/echo/bad1"));
        assertEquals(List.of(), served());
    }

    /** One whose time was up is not for all, though nobody else has a connection yet: another makes that one. */
    @Test
    void oneThatLostItsTurnIsNotShared() throws Exception {
        ConnectHooksProbe.decision(Duration.ZERO);
        List<CountDownLatch> each = List.of(new CountDownLatch(1), new CountDownLatch(1));
        each.forEach(l -> closeables.add(l::countDown));
        AtomicInteger hooks = new AtomicInteger();
        refuse = () -> {
            CountDownLatch mine = each.get(hooks.getAndIncrement());
            try {
                mine.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        };
        start(Way.H3, Hook.CONNECTION_SUCCEEDED, null);
        CompletableFuture<Integer> first = asked("/echo/bad1");
        TestSupport.eventually("the first is asked", () -> hooks.get() == 1);
        CompletableFuture<Integer> second = asked("/echo/bad2");
        TestSupport.eventually("the second is asked", () -> hooks.get() == 2);
        each.get(0).countDown();
        assertEquals(200, first.get(30, TimeUnit.SECONDS));
        assertEquals(0, ConnectHooksProbe.shared(proxy));
        TestSupport.eventually("the first is closed", () -> http3.accepted.size() == 2 && alive() == 1);
        each.get(1).countDown();
        assertEquals(200, second.get(30, TimeUnit.SECONDS));
        assertEquals(1, ConnectHooksProbe.shared(proxy));
        assertEquals(200, get("/echo/good"));
        assertEquals(3, http3.requestLines().size(), "over TCP");
        assertEquals(2, http3.connections.get());
    }

    /** A server that ends each connection at once is at fault, though it is seen only after the filters agreed: TCP for a while. */
    @Test
    void aServerThatEndsEachConnection() throws Exception {
        ConnectHooksProbe.decision(Duration.ofMinutes(1));
        AtomicInteger hooks = new AtomicInteger();
        refuse = () -> {
            // (Then for the connection over TCP.)
            if (hooks.getAndIncrement() > 0) return;
            TestSupport.eventually("the server has it", () -> http3.accepted.size() == 1);
            http3.accepted.getFirst().close(0x100, "");
            TestSupport.eventually("the proxy knows", () -> active() == 0);
        };
        start(Way.H3, Hook.CONNECTION_SUCCEEDED, null);
        assertEquals(200, get("/echo/bad1"));
        assertEquals(200, get("/echo/good"));
        assertEquals(1, http3.connections.get());
        assertEquals(0, http3.requestLines().size());
        assertEquals(List.of("/echo/bad1", "/echo/good"), served());
    }

    /** A connection that the proxy's stop closes as soon as it is there is counted as opened and closed, or not at all. */
    @Test
    void oneClosedAtOnceIsNotCountedAsOpen() throws Exception {
        CountDownLatch over = new CountDownLatch(1);
        ConnectHooksProbe.registered(() -> {
            ConnectHooksProbe.closeAll(proxy);
            over.countDown();
        });
        start(Way.H3, null, null);
        CompletableFuture<Integer> asked = asked("/echo/good");
        assertTrue(over.await(30, TimeUnit.SECONDS));
        asked.handle((status, e) -> null).get(30, TimeUnit.SECONDS);
        TestSupport.eventually("none is counted as open", () -> active() == 0);
        assertEquals(1, proxy.getStats().metrics().stream().map(m -> m.name()).filter(n -> n.endsWith(".upstream_cx_http3_total"))
                .mapToLong(n -> MetricsAssertions.value(proxy.getStats(), n)).sum());
    }

    /** The connections to servers that the stats count as open. */
    private long active() {
        return proxy.getStats().metrics().stream().map(m -> m.name()).filter(n -> n.startsWith("cluster.") && n.endsWith(".upstream_cx_active"))
                .mapToLong(n -> MetricsAssertions.value(proxy.getStats(), n)).sum();
    }
}
