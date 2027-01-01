package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.ChainTestSupport.always;
import static org.microproxy.TestSupport.eventually;

import io.github.mahmoudimus.http2.ErrorCode;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.microproxy.CircuitBreakers.Thresholds;
import org.microproxy.impl.Http2Probe;
import org.microproxy.impl.Http2OriginsProbe;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * Many clients' cancelled requests go on as RST_STREAM on HTTP/2 connections to a server that they
 * share with other requests: a server that limits resets closes none of those connections, and the
 * other requests on them are answered.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class Http2ForwardedResetsTest {

    private static final String RESETS_SENT = "http2.upstream.tx_reset";

    private static final CertificateAuthority ORIGIN_CA = CertificateAuthority.generate("Forwarded Resets Origin CA");
    private static final CertificateAuthority PROXY_CA = CertificateAuthority.generate("Forwarded Resets Proxy CA");

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final List<AutoCloseable> closeables = new CopyOnWriteArrayList<>();
    private final StatsRegistry stats = StatsRegistry.create();
    private final StatsRegistry backendStats = StatsRegistry.create();
    private final CountDownLatch release = new CountDownLatch(1);
    /** Requests for {@code /hold} that have reached the server: each waits for {@link #release}. */
    private final AtomicInteger held = new AtomicInteger();
    private final H2TestOrigin.Options options = new H2TestOrigin.Options();
    private H2TestOrigin origin;
    /** Clients reach the server over TLS that the proxy intercepts, in a CONNECT; else as a reverse proxy's. */
    private boolean intercepted;
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        release.countDown();
        for (AutoCloseable c : closeables) c.close();
        proxies.close();
        Http2Probe.rateClock(null);
    }

    /** An h2c server that never resets or limits anything itself. */
    private H2TestOrigin origin() throws IOException {
        options.cleartext = !intercepted;
        origin = new H2TestOrigin(intercepted ? ORIGIN_CA.serverContext("127.0.0.1", "a.test", "b.test", "c.test") : null,
                options, this::answer);
        closeables.add(origin);
        return origin;
    }

    /** Answers with the number of the connection. */
    private void answer(H2TestOrigin.Stream s) throws Exception {
        String path = s.header(":path");
        if (path.startsWith("/early")) {
            s.respond(403, true, "content-length", "0");
            return;
        }
        if (path.startsWith("/hold")) {
            held.incrementAndGet();
            TestSupport.await(release, 50, TimeUnit.SECONDS);
        }
        s.respond(200, false, "content-length", "1");
        s.data(Integer.toString(origin.connections.indexOf(s.conn)).getBytes(StandardCharsets.US_ASCII), true);
    }

    /** MicroProxy as the server: it closes a connection for more than 100 streams reset early in 10 seconds. */
    private int limitingBackend() throws IOException {
        return proxies.start(TestBootstrap.bootstrap().withName("backend").withHttp2Cleartext(true)
                .withStats(backendStats).withReverseProxy("h2c://127.0.0.1:" + origin().port())
                .withSharedServerConnectionPool(true)).getListenAddress().getPort();
    }

    private static HttpProxyServerBootstrap reverse(int port) {
        return TestBootstrap.bootstrap().withHttp2Cleartext(true).withReverseProxy("h2c://127.0.0.1:" + port)
                .withSharedServerConnectionPool(true);
    }

    private void start(HttpProxyServerBootstrap b) {
        proxy = proxies.start(b.withStats(stats));
    }

    /** One client's connection, whose streams are taken in turn. */
    private final class Client {
        final H2TestClient h2;
        int next = 1;

        Client() throws IOException {
            this(intercepted ? "127.0.0.1:" + origin.port() : "app.test");
        }

        Client(String authority) throws IOException {
            h2 = (intercepted ? H2TestClient.connect(proxy.getListenAddress(), authority, PROXY_CA.clientContext())
                    : H2TestClient.cleartext(proxy.getListenAddress(), authority)).handshake();
            closeables.add(h2);
        }

        int send(String method, String path, String... extra) throws IOException {
            int id = next;
            next += 2;
            h2.headers(id, h2.request(method, path, extra), true);
            return id;
        }

        /** A request the server holds, and that the proxy may not send again if its connection fails. */
        int slow() throws IOException {
            int before = held.get();
            int id = send("POST", "/hold/slow");
            eventually("the slow request at the server", () -> held.get() == before + 1);
            return id;
        }

        /** Opens {@code n} requests that the server holds, and returns once it has them all. */
        List<Integer> hold(int n) throws IOException {
            int before = held.get();
            List<Integer> ids = new ArrayList<>();
            for (int i = 0; i < n; i++) ids.add(send("GET", "/hold/" + i));
            eventually(n + " requests at the server", () -> held.get() == before + n);
            return ids;
        }

        /** Cancels {@code ids}, and returns once the proxy has reset each one's stream to the server. */
        void cancel(List<Integer> ids) throws IOException {
            long before = stat(RESETS_SENT);
            for (int id : ids) h2.rst(id, ErrorCode.CANCEL);
            eventually(ids.size() + " streams reset", () -> stat(RESETS_SENT) == before + ids.size());
        }

        void assertAnswered(int id) throws IOException {
            H2TestClient.Response r = h2.response(id);
            assertEquals(200, r.status(), () -> r.headers() + " " + r.text() + " " + r.reset());
        }
    }

    private long stat(String name) {
        return MetricsAssertions.value(stats, name);
    }

    /** Waits until the server has read {@code n} resets; one that closes a connection for them reads no more there. */
    private void awaitBackendReadResets(int n) {
        String flood = "http2.downstream.inbound_rapid_reset_flood";
        eventually(n + " resets read", () -> MetricsAssertions.value(backendStats, "http2.downstream.rx_reset") >= n
                || MetricsAssertions.value(backendStats, flood) > 0);
        assertEquals(0, MetricsAssertions.value(backendStats, flood), "connections closed for their resets");
    }

    @Test
    void manyClientsCancelsLeaveASlowRequestOnTheirConnectionAlone() throws Exception {
        start(reverse(limitingBackend()));
        Client slow = new Client();
        int id = slow.slow();
        for (int i = 0; i < 16; i++) {
            Client c = new Client();
            c.cancel(c.hold(10));
        }
        awaitBackendReadResets(160);
        release.countDown();
        slow.assertAnswered(id);
        slow.assertAnswered(slow.send("GET", "/later"));
        // (50 resets on each, and the rest on the first of them.)
        assertEquals(3, MetricsAssertions.value(backendStats, "http.backend.downstream_cx_total"));
    }

    /** With no other connection allowed, the connection goes on taking requests: none fails for want of one. */
    @ParameterizedTest
    @CsvSource({"cluster, false", "circuit breaker, false", "pool, false", "circuit breaker, true", "pool, true"})
    void requestsStayOnTheConnectionWhenNoOtherMayBeMade(String limit, boolean intercepted) throws Exception {
        this.intercepted = intercepted;
        int port = origin().port();
        HttpProxyServerBootstrap b = intercepted ? intercepting() : limit.equals("cluster")
                ? TestBootstrap.bootstrap().withHttp2Cleartext(true).withSharedServerConnectionPool(true)
                        .withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route()
                                .to(UpstreamCluster.parse("api=h2c://127.0.0.1:" + port))))
                : reverse(port);
        // (A request that waited for a place in the pool would do so for longer than its client.)
        start(limit.equals("pool") ? b.withMaxConnectionsPerHost(1).withConnectTimeout(30_000)
                : b.withCircuitBreakers(limit.equals("cluster")
                        ? CircuitBreakers.unlimited().forCluster("api", new Thresholds(1, 1024, 1024, 3))
                        : CircuitBreakers.of(new Thresholds(1, 1024, 1024, 3))));
        Client slow = new Client();
        int id = slow.slow();
        for (int i = 0; i < 13; i++) {
            Client c = new Client();
            c.cancel(c.hold(10));
        }
        Client many = new Client();
        List<Integer> ids = many.hold(80);
        release.countDown();
        for (int i : ids) many.assertAnswered(i);
        slow.assertAnswered(id);
        assertEquals(1, origin.accepts.get());
        eventually("no exchange says that it makes a connection", () -> Http2OriginsProbe.claims(proxy) == 0);
        assertEquals(0, stat("cluster." + (limit.equals("cluster") ? "api" : "direct") + ".upstream_cx_overflow"),
                "no request was refused");
    }

    private HttpProxyServerBootstrap intercepting() {
        return TestBootstrap.bootstrap()
                .withManInTheMiddle(new CertificateAuthorityMitmManager(PROXY_CA, ORIGIN_CA.clientContext()))
                .withHttp2Upstream(true).withSharedServerConnectionPool(true).withPoolSharedMitmConnections(true);
    }

    /** Another name that the connection serves, too, when the pool has no place for a second one. */
    @Test
    void namesThatShareATiredConnectionStayOnIt() throws Exception {
        intercepted = true;
        int port = origin().port();
        start(intercepting().withHttp2Options(Http2Options.builder().coalesceConnections(true).build())
                .withServerResolver((host, p) -> new InetSocketAddress(TestSupport.LOOPBACK, p))
                .withMaxConnections(1).withConnectTimeout(30_000));
        Client a = new Client("a.test:" + port);
        Client b = new Client("b.test:" + port);
        int id = a.slow();
        b.assertAnswered(b.send("GET", "/b"));
        a.cancel(a.hold(50));
        b.assertAnswered(b.send("GET", "/b"));
        Client c = new Client("c.test:" + port);
        c.assertAnswered(c.send("GET", "/c"));
        release.countDown();
        a.assertAnswered(id);
        assertEquals(1, origin.accepts.get());
    }

    /** A connection cannot be made: the tired one takes the request, not the route's next candidate, which stays unused. */
    @Test
    void aTiredConnectionComesBeforeTheNextCandidateOfTheRoute() throws Exception {
        intercepted = true;
        int port = origin().port();
        HttpProxyServer next = proxies.start(TestBootstrap.bootstrap().withName("backend").withStats(backendStats));
        start(intercepting().withCircuitBreakers(CircuitBreakers.of(new Thresholds(1, 1024, 1024, 3)))
                .withChainProxyManager(always(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION,
                        ChainTestSupport.http(next.getListenAddress()))));
        Client c = new Client();
        c.cancel(c.hold(50));
        List<Integer> ids = c.hold(2);
        eventually("the requests are the first candidate's",
                () -> Http2OriginsProbe.directRequests(proxy, "127.0.0.1:" + port) == 2);
        release.countDown();
        for (int id : ids) c.assertAnswered(id);
        assertEquals(0, MetricsAssertions.value(backendStats, "http.backend.downstream_cx_total"));
    }

    /** What the server, or the chained proxy, does with every connection but the first. */
    private enum Others { REFUSED, CLOSED, PLAINTEXT, NO_STREAMS, STALLED, UNTRUSTED, HTTP1 }

    /**
     * Another connection is tried once, and fails: that request and the next ones are answered on the
     * tired one, those that come meanwhile at once, and the failure counts for nothing. One that speaks
     * HTTP/1.1 serves the request it was made for, and no other is made for the next.
     */
    @ParameterizedTest
    @CsvSource({"REFUSED, false", "REFUSED, true", "CLOSED, false", "CLOSED, true", "PLAINTEXT, false",
            "NO_STREAMS, false", "NO_STREAMS, true", "STALLED, false", "STALLED, true",
            "UNTRUSTED, false", "HTTP1, false"})
    void aTiredConnectionIsUsedWhenAnotherCannotBeMade(Others others, boolean chained) throws Exception {
        AtomicLong clock = new AtomicLong(System.nanoTime());
        Http2Probe.rateClock(clock::get);
        intercepted = others == Others.PLAINTEXT || others == Others.UNTRUSTED || others == Others.HTTP1;
        options.cleartext = !intercepted;
        origin = new H2TestOrigin(options, this::answer);
        closeables.add(origin);
        H2TestOrigin.Options none = new H2TestOrigin.Options();
        none.maxConcurrentStreams = 0;
        H2TestOrigin refusing = new H2TestOrigin(none, s -> {});
        closeables.add(refusing);
        AtomicInteger failures = new AtomicInteger();
        RecordedFlows flows = new RecordedFlows();
        List<Socket> accepted = new CopyOnWriteArrayList<>();
        try (ServerSocket listener = new ServerSocket(0, 50, TestSupport.LOOPBACK)) {
            InetSocketAddress address = (InetSocketAddress) listener.getLocalSocketAddress();
            HttpProxyServerBootstrap b = intercepted ? intercepting() : !chained ? reverse(address.getPort())
                    : TestBootstrap.bootstrap().withHttp2Cleartext(true).withChainProxyManager(
                            always(Http2ChainedProxyTest.chained(address, true, false, null, null)));
            // (One failure more than the 50 cancels, which may count, ejects the server.)
            start(b.plusActivityTracker(flows).withOutlierDetection(OutlierDetection.builder().consecutive5xx(51)
                    .consecutiveGatewayFailure(51).maxEjectionPercent(100).build()).withFiltersSource(new HttpFiltersSourceAdapter() {
                @Override
                public HttpFilters filterRequest(org.microproxy.http.HttpRequest request, FlowContext context) {
                    return new HttpFiltersAdapter(request, context) {
                        @Override
                        public void proxyToServerConnectionFailed() {
                            failures.incrementAndGet();
                        }
                    };
                }
            }));
            Thread.ofVirtual().start(() -> {
                try {
                    // (Closing the listener while a thread accepts may still give it a connection.)
                    while (others != Others.REFUSED || accepted.isEmpty()) {
                        Socket s = listener.accept();
                        accepted.add(s);
                        closeables.add(s);
                        if (accepted.size() == 1) origin.serve(intercepted ? serverTls(s, ORIGIN_CA, "h2") : s);
                        else if (others == Others.CLOSED) s.close();
                        else if (others == Others.PLAINTEXT) TestSupport.write(s.getOutputStream(), "220 not TLS at all\r\n");
                        else if (others == Others.NO_STREAMS) refusing.serve(s);
                        else if (others == Others.UNTRUSTED) untrusted(s);
                        else if (others == Others.HTTP1) {
                            // (No ALPN, as the proxy offers what the client did: h2.)
                            SSLSocket tls = serverTls(s, ORIGIN_CA);
                            TestSupport.readUntil(tls.getInputStream(), "\r\n\r\n");
                            TestSupport.write(tls.getOutputStream(),
                                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 4\r\n\r\nhttp");
                            tls.close();
                        }
                    }
                } catch (IOException e) {
                    // the test's end
                }
            });
            Client c = intercepted ? new Client("127.0.0.1:" + address.getPort()) : new Client();
            c.assertAnswered(c.send("GET", "/first"));
            c.cancel(c.hold(50));
            if (others == Others.REFUSED) listener.close();
            int tried = c.send("POST", "/more");
            if (others == Others.STALLED) {
                eventually("another connection", () -> accepted.size() == 2);
                for (int i = 0; i < 3; i++) c.assertAnswered(c.send("POST", "/meanwhile"));
                // (Longer than the first resets count, with more of them since.)
                clock.addAndGet(Duration.ofSeconds(20).toNanos());
                c.cancel(c.hold(50));
                clock.addAndGet(Duration.ofSeconds(15).toNanos());
                for (int i = 0; i < 3; i++) c.assertAnswered(c.send("POST", "/meanwhile"));
                accepted.get(1).close();
            }
            H2TestClient.Response answer = c.h2.response(tried);
            assertEquals(200, answer.status(), answer.text());
            assertEquals(others == Others.HTTP1 ? "http" : "0", answer.text(), "who answered");
            FlowRecord record = flows.await("the request's record",
                    r -> r.request() != null && r.request().uri().endsWith("/more"));
            assertNull(record.upstreamTransportFailureReason(), "the other connection's failure");
            for (int i = 0; i < 3; i++) c.assertAnswered(c.send("POST", "/after"));
            if (others != Others.REFUSED) assertEquals(2, accepted.size(), "connections tried");
            else if (!chained) assertEquals(1, stat("cluster.direct.upstream_cx_connect_fail"), "connections tried");
            assertEquals(0, failures.get(), "told of a failed connection");
            if (others == Others.CLOSED || others == Others.HTTP1) {
                clock.addAndGet(Duration.ofSeconds(30).toNanos());
                c.cancel(c.hold(50));
                for (int i = 0; i < 3; i++) c.assertAnswered(c.send("POST", "/after"));
                // (None where the server is known to speak HTTP/1.1.)
                assertEquals(others == Others.CLOSED ? 3 : 2, accepted.size(), "one more once the connection had recovered");
            }
        }
    }

    private static void untrusted(Socket s) throws IOException {
        try {
            serverTls(s, PROXY_CA, "h2").getInputStream().read();
        } catch (javax.net.ssl.SSLException e) {
            s.close(); // the proxy's alert
        }
    }

    private static SSLSocket serverTls(Socket s, CertificateAuthority ca, String... protocols) throws IOException {
        SSLSocket tls = (SSLSocket) ca.serverContext("127.0.0.1").getSocketFactory().createSocket(s, null, true);
        tls.setUseClientMode(false);
        SSLParameters params = tls.getSSLParameters();
        params.setApplicationProtocols(protocols);
        tls.setSSLParameters(params);
        tls.startHandshake();
        return tls;
    }

    /** A tracer that throws as the failed attempt ends leaves no stream taken instead. */
    @Test
    void aTracerThatThrowsLeavesNoStream() throws Exception {
        options.cleartext = true;
        origin = new H2TestOrigin(options, this::answer);
        closeables.add(origin);
        CountDownLatch thrown = new CountDownLatch(1);
        try (ServerSocket listener = new ServerSocket(0, 50, TestSupport.LOOPBACK)) {
            start(reverse(listener.getLocalPort()).withTracer((flow, request) ->
                    !request.uri().endsWith("/traced") ? FlowTrace.NONE : new FlowTrace() {
                        @Override
                        public void attemptEnded(int status, String error) {
                            if (thrown.getCount() == 0) return;
                            thrown.countDown();
                            throw new IllegalStateException("attemptEnded");
                        }
                    }));
            Client c = new Client();
            int first = c.send("GET", "/first");
            origin.serve(listener.accept());
            c.assertAnswered(first);
            c.cancel(c.hold(50));
            listener.close();
            c.h2.response(c.send("GET", "/traced"));
            assertEquals(0, thrown.getCount(), "the attempt ended");
            eventually("no stream is taken", () -> Http2Probe.streams(proxy) == 0);
        }
    }

    /** HTTP/2 does not start on a new connection, and no other has room: no exchange is left to have claimed the next. */
    @Test
    void aRequestThatFailsLeavesNoClaim() throws Exception {
        options.cleartext = true;
        options.maxConcurrentStreams = 1;
        origin = new H2TestOrigin(options, this::answer);
        closeables.add(origin);
        try (ServerSocket listener = new ServerSocket(0, 50, TestSupport.LOOPBACK)) {
            start(reverse(listener.getLocalPort()));
            Client c = new Client();
            int id = c.send("GET", "/hold");
            origin.serve(listener.accept());
            eventually("the request at the server", () -> held.get() == 1);
            int second = c.send("GET", "/second");
            listener.accept().close();
            assertEquals(502, c.h2.response(second).status());
            assertEquals(0, Http2OriginsProbe.claims(proxy));
            release.countDown();
            c.assertAnswered(id);
        }
    }

    /** Every stream taken as the request looks for one, and no other connection allowed: it gets one that ends meanwhile. */
    @Test
    void aStreamThatEndsWhileTheRequestWaitsForThePoolIsTaken() throws Exception {
        options.maxConcurrentStreams = 1;
        start(reverse(origin().port()).withMaxConnectionsPerHost(1).withConnectTimeout(1000));
        Client c = new Client();
        List<Integer> only = c.hold(1);
        int second = c.send("GET", "/second");
        eventually("it is to make a connection", () -> Http2OriginsProbe.claims(proxy) == 1);
        c.cancel(only);
        c.assertAnswered(second);
        assertEquals(1, origin.accepts.get());
    }

    private static final Duration LIMIT = Duration.ofMillis(500);

    /** Requests with {@code x-limited} have that limit, in milliseconds; one failure ejects the server. */
    private static HttpProxyServerBootstrap limiting(HttpProxyServerBootstrap b, RecordedFlows flows) {
        return b.plusActivityTracker(flows).withConnectTimeout(30_000).withIdleConnectionTimeout(Duration.ofSeconds(30))
                .withOutlierDetection(OutlierDetection.builder().consecutive5xx(1).consecutiveGatewayFailure(1)
                        .maxEjectionPercent(100).build())
                .withFiltersSource((request, flow) -> new HttpFilters() {
                    @Override
                    public Duration maxStreamDuration() {
                        String limit = request.headers().get("x-limited");
                        return limit == null ? null : Duration.ofMillis(Long.parseLong(limit));
                    }
                });
    }

    /** The request with that {@code limit} got its {@code 408} there: it was no request to the server, nor a retry. */
    private FlowRecord assertEndedAtTheLimit(Client c, int id, Duration limit, RecordedFlows flows, long started,
            long requests) throws Exception {
        assertEquals(408, c.h2.response(id).status());
        long took = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        assertTrue(took >= limit.toMillis() - 50 && took < limit.toMillis() + 10_000, "ended after " + took + " ms");
        FlowRecord record = flows.await("the limited request's record", r -> r.responseCode() == 408);
        assertEquals(java.util.Set.of(ResponseFlag.DURATION_TIMEOUT), record.responseFlags());
        assertEquals(requests, stat("cluster.direct.upstream_rq_total"));
        assertEquals(0, stat("cluster.direct.upstream_rq_retry"));
        return record;
    }

    /**
     * A request with a duration limit makes a connection in a tired one's place, which is never set up:
     * it ends at its limit, and takes no stream on the tired one after it. The next one does.
     */
    @ParameterizedTest
    @CsvSource({"false", "true"})
    void aRequestThatTriesAnotherConnectionEndsAtItsLimit(boolean chained) throws Exception {
        options.cleartext = true;
        origin = new H2TestOrigin(options, this::answer);
        closeables.add(origin);
        List<Socket> accepted = new CopyOnWriteArrayList<>();
        ServerSocket listener = new ServerSocket(0, 50, TestSupport.LOOPBACK);
        closeables.add(listener);
        InetSocketAddress address = (InetSocketAddress) listener.getLocalSocketAddress();
        Thread.ofVirtual().start(() -> {
            try {
                while (true) {
                    Socket s = listener.accept();
                    closeables.add(s);
                    accepted.add(s);
                    // (The second says nothing.)
                    if (accepted.size() == 1) origin.serve(s);
                }
            } catch (IOException e) {
                // the test's end
            }
        });
        RecordedFlows flows = new RecordedFlows();
        start(limiting(!chained ? reverse(address.getPort()) : TestBootstrap.bootstrap().withHttp2Cleartext(true)
                .withChainProxyManager(always(Http2ChainedProxyTest.chained(address, true, false, null, null))), flows));
        Client c = new Client();
        c.assertAnswered(c.send("GET", "/first"));
        c.cancel(c.hold(50));
        long requests = chained ? 0 : stat("cluster.direct.upstream_rq_total");
        long started = System.nanoTime();
        int limited = c.send("GET", "/limited", "x-limited", Long.toString(LIMIT.toMillis()));
        assertEndedAtTheLimit(c, limited, LIMIT, flows, started, requests);
        assertEquals(2, accepted.size());
        c.assertAnswered(c.send("GET", "/after"));
        eventually("no exchange says that it makes a connection", () -> Http2OriginsProbe.claims(proxy) == 0);
    }

    /** A tired connection without room, and no place in the pool for another: the wait for one ends at the limit. */
    @Test
    void aRequestThatWaitsBesideATiredConnectionEndsAtItsLimit() throws Exception {
        options.maxConcurrentStreams = 60;
        RecordedFlows flows = new RecordedFlows();
        start(limiting(reverse(origin().port()).withMaxConnectionsPerHost(1), flows));
        Client c = new Client();
        c.cancel(c.hold(50));
        List<Integer> all = c.hold(60);
        long requests = stat("cluster.direct.upstream_rq_total");
        long started = System.nanoTime();
        // (Long enough for what is to happen before it.)
        Duration limit = Duration.ofSeconds(5);
        int limited = c.send("GET", "/limited", "x-limited", Long.toString(limit.toMillis()));
        eventually("it waits for a place", () -> Http2OriginsProbe.waitingForAPlace(proxy) == 1);
        // (Room for a stream meanwhile, which the wait for a place does not see: none is taken at its end.)
        c.cancel(List.of(all.removeLast()));
        FlowRecord record = assertEndedAtTheLimit(c, limited, limit, flows, started, requests);
        assertNull(record.upstreamAddress());
        release.countDown();
        for (int id : all) c.assertAnswered(id);
        c.assertAnswered(c.send("GET", "/after"));
        assertEquals(1, origin.accepts.get());
    }

    /** Resets do not keep a connection past its age, nor its streams past the drain. */
    @Test
    void aTiredConnectionStillEndsAtItsAge() throws Exception {
        start(reverse(origin().port()).withUpstreamMaxConnectionDuration(Duration.ofSeconds(2))
                .withUpstreamDrainTimeout(Duration.ofMillis(200)));
        Client c = new Client();
        int id = c.slow();
        c.cancel(c.hold(50));
        assertEquals(502, c.h2.response(id).status());
        eventually("closed", () -> origin.connections.getFirst().over.getCount() == 0);
        MetricsAssertions.awaitAtLeast(stats, "cluster.direct.upstream_cx_max_duration_reached", 1);
    }

    @Test
    void onlyResetsOfTheLastThirtySecondsCountAndTheConnectionRecovers() throws Exception {
        AtomicLong clock = new AtomicLong(System.nanoTime());
        Http2Probe.rateClock(clock::get);
        start(reverse(origin().port()));
        Client slow = new Client();
        int id = slow.slow();
        Client c = new Client();
        c.cancel(c.hold(49));
        clock.addAndGet(Duration.ofSeconds(30).toNanos());
        c.cancel(c.hold(49));
        c.assertAnswered(c.send("GET", "/more"));
        assertEquals(1, origin.accepts.get(), "49 resets in 30 seconds");
        clock.addAndGet(Duration.ofSeconds(30).toNanos() - 1);
        c.cancel(c.hold(1));
        c.assertAnswered(c.send("GET", "/more"));
        assertEquals(2, origin.accepts.get(), "50 resets in 30 seconds");
        assertEquals("1", c.h2.response(c.send("GET", "/more")).text(), "on the other connection");
        clock.addAndGet(Duration.ofSeconds(30).toNanos());
        assertEquals("0", c.h2.response(c.send("GET", "/more")).text(), "on the first again");
        release.countDown();
        slow.assertAnswered(id);
    }

    /** Cancels on purpose cannot have the proxy make connections without end. */
    @Test
    void noMoreThanThreeConnectionsAreMadeForResets() throws Exception {
        AtomicLong clock = new AtomicLong(System.nanoTime());
        Http2Probe.rateClock(clock::get);
        start(reverse(origin().port()));
        for (int i = 0; i < 4; i++) {
            Client c = new Client();
            // (One first: while it makes a connection, others would share a tired one.)
            c.cancel(c.hold(1));
            for (int j = 0; j < 5; j++) c.cancel(c.hold(10));
            clock.addAndGet(Duration.ofSeconds(1).toNanos());
        }
        Client c = new Client();
        assertEquals("1", c.h2.response(c.send("GET", "/more")).text(), "the first had the fourth's resets too");
        assertEquals(3, origin.accepts.get());
    }

    /** The server answers before it has the request's body, whose stream is reset: no rapid reset. */
    @Test
    void resetsOfStreamsTheServerHasEndedDoNotCount() throws Exception {
        start(reverse(origin().port()));
        Client c = new Client();
        for (int i = 0; i < 60; i++) {
            int id = c.next;
            c.next += 2;
            c.h2.headers(id, c.h2.request("POST", "/early"), false);
            assertEquals(403, c.h2.response(id).status());
        }
        eventually("60 streams reset", () -> stat(RESETS_SENT) == 60);
        c.assertAnswered(c.send("GET", "/more"));
        assertEquals(1, origin.accepts.get());
    }

    /** A relay cannot make another tunnel, and the agent takes its users' cancels. */
    @Test
    void anAgentsTunnelIsNeverTired() throws Exception {
        try (ReverseTunnelHarness tunnel = ReverseTunnelHarness.builder("h2c://127.0.0.1:" + origin().port())
                .relay(b -> b.withHttp2Cleartext(true).withStats(stats)).start()) {
            proxy = tunnel.relay();
            Client slow = new Client();
            int id = slow.slow();
            for (int i = 0; i < 12; i++) {
                Client c = new Client();
                c.cancel(c.hold(10));
            }
            slow.assertAnswered(slow.send("GET", "/later"));
            assertEquals(1, tunnel.agentsConnected());
            release.countDown();
            slow.assertAnswered(id);
        }
    }

    /** Tunnels that clients reset, on streams of a connection to a chained proxy: some servers count every RST_STREAM. */
    @Test
    void resetTunnelsThroughAChainedProxyCount() throws Exception {
        // (It does not end its side after the client's: a tunnel ended by both ends its stream in order.)
        TestSupport.RawServer echo = TestSupport.rawServer(s -> {
            s.getInputStream().transferTo(s.getOutputStream());
            release.await();
        });
        closeables.add(echo);
        HttpProxyServer chained = proxies.start(TestBootstrap.bootstrap().withName("backend").withHttp2Cleartext(true)
                .withStats(backendStats));
        start(TestBootstrap.bootstrap().withChainProxyManager(
                always(Http2ChainedProxyTest.chained(chained.getListenAddress(), true, false, null, null))));
        Socket held = tunnel(echo.port());
        String connections = "http.backend.downstream_cx_total";
        for (int i = 1; i <= 50; i++) {
            Socket s = tunnel(echo.port());
            assertEquals(1, MetricsAssertions.value(backendStats, connections));
            reset(s);
            int ended = i;
            eventually("the tunnel's stream reset", () -> stat(RESETS_SENT) == ended);
        }
        Socket next = tunnel(echo.port());
        assertEquals(2, MetricsAssertions.value(backendStats, connections));
        assertEchoes(held);
        assertEchoes(next);
    }

    private Socket tunnel(int port) throws IOException {
        Socket s = ChainTestSupport.open(proxy.getListenAddress());
        closeables.add(s);
        s.setSoTimeout(20_000);
        assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(s, "127.0.0.1:" + port)));
        return s;
    }

    private static void reset(Socket s) throws IOException {
        s.setSoLinger(true, 0);
        s.close();
    }

    private static void assertEchoes(Socket s) throws IOException {
        s.getOutputStream().write('x');
        assertEquals('x', s.getInputStream().read());
    }
}
