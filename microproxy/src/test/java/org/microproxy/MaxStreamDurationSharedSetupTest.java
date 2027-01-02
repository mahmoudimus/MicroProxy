package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.microproxy.impl.CircuitBreakerProbe;
import org.microproxy.impl.ConnectionLimitsProbe;
import org.microproxy.impl.Http2OriginsProbe;
import org.microproxy.impl.Http3Probe;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * Requests whose {@code max_stream_duration} is shorter than their server takes to connect: once a limit
 * has ended the making of a connection that requests share, the next request makes it to the end, and is
 * answered late, so that there is one for those after it.
 */
class MaxStreamDurationSharedSetupTest {

    private static final int LIMIT_MILLIS = 400;
    private static final Duration OTHERS = Duration.ofSeconds(25);
    private static final String LIMITED = "X-Limited: " + LIMIT_MILLIS + "\r\n";

    private static final CertificateAuthority originCa = CertificateAuthority.generate("Shared Setup Origin CA");
    private static final CertificateAuthority proxyCa = CertificateAuthority.generate("Shared Setup Proxy CA");
    private static final SSLContext originTls = originCa.serverContext("localhost", "127.0.0.1");

    /** (One object: connections to a chained proxy are told apart by it.) */
    private static final SSLContext proxyTrust = originCa.clientContext();

    /** How the shared connection is reached; all are HTTP/2's but the last. */
    enum Way { SERVER, SERVER_THROUGH_HTTP1_PROXY, HTTP1_PROXY_ANSWERS_LATE, SERVER_THROUGH_HTTP2_PROXY, HTTP2_PROXY, HTTP2_PROXY_OVER_TLS, HTTP3 }

    private final List<AutoCloseable> closing = new ArrayList<>();
    private final RecordedFlows flows = new RecordedFlows();
    /** The connections accepted, and what each waits for before it answers anything. */
    private final AtomicInteger connections = new AtomicInteger();
    private final AtomicInteger ended = new AtomicInteger();
    private final List<Socket> sockets = new java.util.concurrent.CopyOnWriteArrayList<>();
    /** Whether the server answers a connection (by number, 0 for every one) or closes it; it does nothing on one not in here. */
    private final Map<Integer, Boolean> answers = new ConcurrentHashMap<>();
    private final AtomicInteger proxySucceeded = new AtomicInteger();
    private final AtomicInteger proxyFailed = new AtomicInteger();
    private final AtomicInteger connected = new AtomicInteger();
    /** What a test adds to the proxy. */
    private Consumer<HttpProxyServerBootstrap> more = b -> {};
    private org.microproxy.tls.BrowserProfile http3Profile;
    private Runnable slowFilter = () -> {};
    /** Run as a tracker is told of a connection to the server. */
    private volatile Runnable told = () -> {};
    /** Requests are {@code CONNECT}s, whose sessions the proxy intercepts. */
    private boolean connects;
    /** The chained proxies tried before the test's. */
    private final List<ChainedProxy> before = new ArrayList<>();
    private UdpDelayRelay relay;
    private H3TestOrigin origin;
    private HttpProxyServer proxy;
    private String url;

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    private <T extends AutoCloseable> T closing(T c) {
        closing.add(c);
        return c;
    }

    private static SSLSocket tls(Socket s, String... alpn) throws IOException {
        SSLSocket tls = (SSLSocket) originTls.getSocketFactory().createSocket(s, null, s.getPort(), true);
        tls.setUseClientMode(false);
        SSLParameters params = tls.getSSLParameters();
        params.setApplicationProtocols(alpn);
        tls.setSSLParameters(params);
        tls.startHandshake();
        return tls;
    }

    /** Serves HTTP/2 over TLS, {@code 200} to every stream, and waits for the connection's end. */
    private void http2OverTls(Socket s) throws Exception {
        serveHttp2(tls(s, "h2"));
    }

    private void serveHttp2(Socket s) throws Exception {
        CountDownLatch over = new CountDownLatch(1);
        H2TestOrigin origin = new H2TestOrigin(new H2TestOrigin.Options(), stream -> stream.respond(200, true));
        origin.serve(new java.net.Socket() {
            @Override
            public java.io.InputStream getInputStream() throws IOException {
                return s.getInputStream();
            }

            @Override
            public java.io.OutputStream getOutputStream() throws IOException {
                return s.getOutputStream();
            }

            @Override
            public void close() throws IOException {
                over.countDown();
                s.close();
            }
        });
        over.await();
    }

    private void start(Way way) throws Exception {
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withMetrics(true)
                .withIdleConnectionTimeout(OTHERS).withConnectTimeout((int) OTHERS.toMillis()).withTlsHandshakeTimeout(OTHERS)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                // (One connection, one request: what a request leaves taken, the next would miss.)
                .withCircuitBreakers(CircuitBreakers.of(new CircuitBreakers.Thresholds(1, 1, 1, 0)))
                .withHttp2Upstream(true).withSharedServerConnectionPool(true).withPoolSharedMitmConnections(true)
                // (A stream that the late request took would leave none for the next.)
                .withUpstreamMaxRequestsPerConnection(1)
                .plusActivityTracker(flows).plusActivityTracker(new ActivityTracker() {
                    @Override
                    public void serverConnected(FullFlowContext flow, InetSocketAddress address) {
                        connected.incrementAndGet();
                        told.run();
                    }
                })
                .withFiltersSource((request, flow) -> new HttpFilters() {
                    @Override
                    public void proxyToServerConnectionStarted() {
                        slowFilter.run();
                    }

                    @Override
                    public Duration maxStreamDuration() {
                        String limit = request.headers().get("X-Limited");
                        return limit == null ? null : Duration.ofMillis(Long.parseLong(limit));
                    }
                });
        more.accept(b);
        url = "http://localhost/hello";
        if (way == Way.HTTP3) {
            origin = closing(new H3TestOrigin(originCa));
            relay = closing(new UdpDelayRelay(0, new InetSocketAddress(TestSupport.LOOPBACK, origin.port()), 0));
            relay.dropping = true;
            proxy = b.withReverseProxy("https://localhost:" + relay.port()).withHttp3Upstream(true)
                    .withHttp3UpstreamHosts("^localhost:")
                    .withHttp3Options(Http3Options.builder().upstreamProfile(http3Profile).upstreamHandshakeTimeout(OTHERS).build()).start();
            return;
        }
        TestSupport.RawServer server = closing(TestSupport.rawServer(s -> {
            int number = connections.incrementAndGet();
            sockets.add(s);
            try {
                if (way == Way.SERVER_THROUGH_HTTP1_PROXY) {
                    TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\n\r\n");
                }
                // (What the client sends first is read, so that its close is seen.)
                java.io.InputStream in = s.getInputStream();
                byte[] first = new byte[65536];
                int n = 0;
                s.setSoTimeout(20);
                // (Of the CONNECT at least, which is not TLS.)
                while (!answers.containsKey(number) && !answers.containsKey(0) || way == Way.HTTP1_PROXY_ANSWERS_LATE && n == 0) {
                    try {
                        int more = in.read(first, n, first.length - n);
                        if (more < 0) return;
                        n += more;
                    } catch (SocketTimeoutException e) {
                        // still there
                    }
                }
                if (!answers.getOrDefault(number, true)) return;
                s.setSoTimeout(0);
                if (way == Way.HTTP1_PROXY_ANSWERS_LATE) {
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\n\r\n");
                    n = 0;
                }
                Socket replayed = new Replayed(s, new java.io.SequenceInputStream(
                        new java.io.ByteArrayInputStream(first, 0, n), in));
                if (way == Way.HTTP2_PROXY) serveHttp2(replayed);
                else http2OverTls(replayed);
            } finally {
                ended.incrementAndGet();
            }
        }));
        if (way == Way.SERVER) {
            if (connects) url = "http://localhost:" + server.port();
            else b.withReverseProxy("https://localhost:" + server.port());
            proxy = b.start();
            return;
        }
        InetSocketAddress address;
        if (way == Way.SERVER_THROUGH_HTTP2_PROXY) {
            // (Another proxy, which only opens tunnels to the server.)
            HttpProxyServer tunnels = TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true).start();
            closing(tunnels::abort);
            address = tunnels.getListenAddress();
        } else {
            address = server.address();
        }
        boolean http2Proxy = way == Way.HTTP2_PROXY || way == Way.HTTP2_PROXY_OVER_TLS;
        if (http2Proxy) url = "http://origin.test/";
        else if (connects) url = "http://localhost:" + server.port();
        else b.withReverseProxy("https://localhost:" + server.port());
        List<ChainedProxy> candidates = new ArrayList<>(before);
        candidates.add(new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return address;
            }

            @Override
            public boolean http2() {
                return http2Proxy || way == Way.SERVER_THROUGH_HTTP2_PROXY;
            }

            @Override
            public boolean requiresEncryption() {
                return way == Way.HTTP2_PROXY_OVER_TLS;
            }

            @Override
            public SSLContext getSslContext() {
                return proxyTrust;
            }

            @Override
            public void connectionSucceeded() {
                proxySucceeded.incrementAndGet();
            }

            @Override
            public void connectionFailed(Throwable cause) {
                proxyFailed.incrementAndGet();
            }
        });
        proxy = b.withChainProxyManager(ChainTestSupport.always(candidates.toArray(ChainedProxy[]::new))).start();
    }

    /** {@code s}, whose first bytes were read already and come again. */
    private static final class Replayed extends Socket {
        private final Socket s;
        private final java.io.InputStream in;

        Replayed(Socket s, java.io.InputStream in) {
            this.s = s;
            this.in = in;
        }

        @Override
        public java.io.InputStream getInputStream() {
            return in;
        }

        @Override
        public java.io.OutputStream getOutputStream() throws IOException {
            return s.getOutputStream();
        }

        @Override
        public boolean isConnected() {
            return true;
        }

        @Override
        public int getPort() {
            return s.getPort();
        }

        @Override
        public void close() throws IOException {
            s.close();
        }
    }

    private Socket send(String fields) throws IOException {
        Socket client = closing(new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort()));
        client.setSoTimeout((int) OTHERS.toMillis() * 2);
        String authority = java.net.URI.create(url).getAuthority();
        TestSupport.write(client.getOutputStream(), (connects ? "CONNECT " + authority : "GET " + url)
                + " HTTP/1.1\r\nHost: " + authority + "\r\n" + fields + "\r\n");
        return client;
    }

    private static int status(Socket client) throws IOException {
        return RawProxyClient.read(client.getInputStream(), false).status();
    }

    /** {@code client}'s limit is over by far, and it has no answer: its request still connects. */
    private static void assertStillConnecting(Socket client) throws IOException {
        client.setSoTimeout(4 * LIMIT_MILLIS);
        java.io.InputStream in = client.getInputStream();
        assertThrows(SocketTimeoutException.class, in::read, "answered at its limit");
        client.setSoTimeout((int) OTHERS.toMillis() * 2);
    }

    /** The server answers from now on. */
    private void answer() {
        answers.put(0, true);
        if (relay != null) relay.dropping = false;
    }

    /** The last request alone was the server's, over the one connection made. */
    private void assertOverHttp3() {
        assertEquals(1, origin.connections.get());
        assertEquals(1, origin.requests.get());
    }

    /** Only limits too short to connect in: the second request's connection is made, and serves the third. */
    @ParameterizedTest
    @EnumSource(Way.class)
    void theNextRequestMakesItToTheEnd(Way way) throws Exception {
        start(way);
        assertEquals(408, status(send(LIMITED)));
        Socket second = send(LIMITED);
        assertStillConnecting(second);
        answer();
        assertEquals(408, status(second));
        TestSupport.eventually("both records", () -> flows.records.size() == 2);
        // (Its connection to the server was made, and is told of as any other. One to a chained HTTP/2 proxy
        // is as a request has a stream on it; the chained proxy hears of it all the same.)
        boolean toServer = way.compareTo(Way.HTTP2_PROXY) < 0 || way == Way.HTTP3;
        assertEquals(toServer ? 1 : 0, connected.get());
        assertEquals(way == Way.SERVER || way == Way.HTTP3 ? 0 : 1, proxySucceeded.get());
        assertEquals(0, proxyFailed.get());
        assertEquals(200, status(send("")));
        if (way == Way.HTTP3) assertOverHttp3();
        else assertEquals(2, connections.get());
        assertEquals(0, Http2OriginsProbe.claims(proxy));
        // (Made, it is forgotten that a limit interrupted one.)
        silentAgain();
        assertAtItsLimit();
    }

    /**
     * The time of the request that made an HTTP/3 connection runs out just before others can find it, or just after: it has no
     * stream there, and none of those that the connection may give out is lost for it, unless it took the only one.
     */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(booleans = {false, true})
    void aStreamIsNotTakenInVainAsTheTimeRunsOut(boolean found) throws Exception {
        if (found) more = b -> b.withUpstreamMaxRequestsPerConnection(2);
        start(Way.HTTP3);
        assertEquals(408, status(send(LIMITED)));
        java.util.concurrent.atomic.AtomicReference<java.util.function.LongSupplier> left = new java.util.concurrent.atomic.AtomicReference<>();
        AtomicInteger inTime = new AtomicInteger();
        Runnable runsOut = () -> TestSupport.eventually("its time is up", () -> left.get().getAsLong() <= 0);
        if (found) told = runsOut;
        Http3Probe.onPublishing(time -> {
            if (!left.compareAndSet(null, time)) return;
            if (time.getAsLong() > 0) inTime.incrementAndGet();
            if (!found) runsOut.run();
        });
        try {
            answer();
            assertEquals(408, status(send("X-Limited: 5000\r\n")));
        } finally {
            Http3Probe.onPublishing(null);
            told = () -> {};
        }
        assertEquals(1, inTime.get(), "it was made in time");
        assertEquals(0, origin.requests.get());
        for (int i = 1; i <= (found ? 2 : 1); i++) {
            assertEquals(200, status(send("")));
            assertEquals(i, origin.requests.get());
        }
        assertEquals(1, origin.connections.get());
    }

    /** A connection whose request had gone by the time it was made has an age all the same: it is not kept for ever. */
    @ParameterizedTest
    @EnumSource(value = Way.class, names = {"SERVER", "HTTP3"})
    void aConnectionLeftWithoutARequestIsRetiredAtItsAge(Way way) throws Exception {
        more = b -> b.withUpstreamMaxConnectionDuration(Duration.ofMillis(300));
        start(way);
        assertEquals(408, status(send(LIMITED)));
        Socket second = send(LIMITED);
        assertStillConnecting(second);
        answer();
        assertEquals(408, status(second));
        TestSupport.eventually("it was made", () -> way == Way.HTTP3 ? origin.connections.get() == 1 : connections.get() == 2);
        TestSupport.eventually("its age ended it",
                () -> Http2OriginsProbe.open(proxy) == 0 && Http3Probe.usableConnections(proxy) == 0);
    }

    /** Nor does it keep its file descriptor from others until then. */
    @ParameterizedTest
    @EnumSource(value = Way.class, names = {"SERVER", "HTTP3"})
    void aConnectionLeftWithoutARequestGivesWay(Way way) throws Exception {
        more = b -> ConnectionLimitsProbe.descriptors(b, 64);
        // (So that it has a socket of its own.)
        http3Profile = org.microproxy.tls.BrowserProfile.chrome156();
        start(way);
        assertEquals(408, status(send(LIMITED)));
        Socket second = send(LIMITED);
        assertStillConnecting(second);
        answer();
        assertEquals(408, status(second));
        TestSupport.eventually("it was made", () -> way == Way.HTTP3 ? origin.connections.get() == 1 : connections.get() == 2);
        TestSupport.eventually("it gives way", () -> {
            try {
                ConnectionLimitsProbe.fill(proxy, null).close();
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
            return ConnectionLimitsProbe.servers(proxy) == 0;
        });
    }

    /** The connection made, whose one request is over, goes, and the server answers no other. */
    private void silentAgain() throws IOException {
        if (relay != null) relay.dropping = true;
        answers.clear();
        for (Socket s : sockets) s.close();
        TestSupport.eventually("the connection has ended, and its places are given back",
                () -> Http2OriginsProbe.open(proxy) == 0 && Http3Probe.usableConnections(proxy) == 0
                        && CircuitBreakerProbe.upstreamsInUse(proxy) == 0);
    }

    private void assertAtItsLimit() throws IOException {
        long started = System.nanoTime();
        assertEquals(408, status(send(LIMITED)));
        assertTrue(TimeUnit.NANOSECONDS.toSeconds(System.nanoTime() - started) < 10, "at its limit, not a later timeout");
    }

    /** One that failed as it was made to the end was no limit's doing: the next is under its limit again. */
    @ParameterizedTest
    @EnumSource(value = Way.class, names = "HTTP3", mode = EnumSource.Mode.EXCLUDE)
    void afterAFailureTheLimitHoldsAgain(Way way) throws Exception {
        start(way);
        assertEquals(408, status(send(LIMITED)));
        Socket second = send(LIMITED);
        assertStillConnecting(second);
        answers.put(2, false);
        assertEquals(408, status(second));
        // (It is the upstream's: the chained proxy is told of it, once.)
        assertEquals(way == Way.SERVER ? 0 : 1, proxyFailed.get());
        assertAtItsLimit();
        TestSupport.eventually("no connection is left", () -> ended.get() == 3);
        assertEquals(way == Way.SERVER ? 0 : 1, proxyFailed.get());
        assertEquals(0, connected.get());
    }

    /** The proxy stops meanwhile: the connection being made ends. */
    @ParameterizedTest
    @EnumSource(value = Way.class, names = "HTTP3", mode = EnumSource.Mode.EXCLUDE)
    void theProxyStops(Way way) throws Exception {
        start(way);
        assertEquals(408, status(send(LIMITED)));
        Socket second = send(LIMITED);
        assertStillConnecting(second);
        proxy.abort();
        TestSupport.eventually("both connections have ended", () -> ended.get() == 2);
        assertEquals(2, connections.get());
    }

    /** A server that fails a request which connects to the end is ejected, as by any failure. */
    @Test
    void aFailureOnTheWayToTheEndCounts() throws Exception {
        more = b -> b.withOutlierDetection(OutlierDetection.builder().consecutive5xx(1).maxEjectionPercent(100).build());
        start(Way.SERVER);
        assertEquals(408, status(send(LIMITED)));
        Socket second = send(LIMITED);
        assertStillConnecting(second);
        answers.put(2, false);
        assertEquals(408, status(second));
        assertEquals(503, status(send("")));
        assertEquals(2, connections.get());
    }

    /** {@code CONNECT}s alone: the second's connection to the server is made, and the third's session uses it. */
    @ParameterizedTest
    @EnumSource(value = Way.class, names = {"SERVER", "SERVER_THROUGH_HTTP1_PROXY", "SERVER_THROUGH_HTTP2_PROXY"})
    void theNextConnectMakesItToTheEnd(Way way) throws Exception {
        connects = true;
        more = b -> b.onAllProtocols(p -> p.mitmServerHandshake(MitmServerHandshake.EAGER));
        start(way);
        assertEquals(408, status(send(LIMITED)));
        Socket second = send(LIMITED);
        assertStillConnecting(second);
        answer();
        assertEquals(408, status(second));
        assertEquals(200, status(send("")));
        assertEquals(2, connections.get());
        assertEquals(0, Http2OriginsProbe.claims(proxy));
    }

    /** A {@code CONNECT} whose TLS with the server comes after its answer leaves nobody a connection: the limit holds. */
    @Test
    void aConnectWithADeferredHandshakeIsUnderTheLimit() throws Exception {
        connects = true;
        more = b -> b.onAllProtocols(p -> p.mitmServerHandshake(MitmServerHandshake.DEFERRED));
        start(Way.HTTP1_PROXY_ANSWERS_LATE);
        assertEquals(408, status(send(LIMITED)));
        assertAtItsLimit();
        assertAtItsLimit();
        assertEquals(3, connections.get());
        assertEquals(0, Http2OriginsProbe.claims(proxy));
    }

    /** A request under no limit made the connection since: what interrupted the one before it is over. */
    @ParameterizedTest
    @EnumSource(Way.class)
    void anUnlimitedRequestThatConnectsEndsIt(Way way) throws Exception {
        start(way);
        assertEquals(408, status(send(LIMITED)));
        answer();
        assertEquals(200, status(send("")));
        silentAgain();
        assertAtItsLimit();
    }

    /** One whose attempt never began leaves it as it is: the request after it connects to the end. */
    @Test
    void aRequestThatNeverConnectsLeavesIt() throws Exception {
        AtomicInteger started = new AtomicInteger();
        slowFilter = () -> {
            if (started.incrementAndGet() == 2) throw new IllegalStateException("refused by a filter");
        };
        start(Way.SERVER);
        assertEquals(408, status(send(LIMITED)));
        Socket second = send(LIMITED);
        assertThrows(IOException.class, () -> status(second));
        Socket third = send(LIMITED);
        assertStillConnecting(third);
        answer();
        assertEquals(408, status(third));
        assertEquals(200, status(send("")));
        assertEquals(2, connections.get());
    }

    /** The limit interrupted the second candidate's attempt: others wait for a connection by the first. */
    @Test
    void anotherCandidateIsUnderTheLimit() throws Exception {
        Socket refusing = closing(TestSupport.refusingPort());
        before.add(ChainTestSupport.http(new InetSocketAddress(TestSupport.LOOPBACK, refusing.getLocalPort())));
        start(Way.SERVER_THROUGH_HTTP1_PROXY);
        assertEquals(408, status(send(LIMITED)));
        assertAtItsLimit();
        assertEquals(2, connections.get());
        assertEquals(0, Http2OriginsProbe.claims(proxy));
    }

    /** The limit was up before anything was asked of the server: the next request is under its own. */
    @Test
    void aLimitThatAFilterUsesUpInterruptsNothing() throws Exception {
        AtomicInteger started = new AtomicInteger();
        slowFilter = () -> {
            if (started.incrementAndGet() == 1) pass(2 * LIMIT_MILLIS);
        };
        start(Way.SERVER);
        assertEquals(408, status(send(LIMITED)));
        assertAtItsLimit();
    }

    /** So with the lookup of the server's name, which is no failure of HTTP/3 either. */
    @ParameterizedTest
    @EnumSource(value = Way.class, names = {"SERVER", "HTTP3"})
    void aLimitThatALookupUsesUpInterruptsNothing(Way way) throws Exception {
        AtomicInteger lookups = new AtomicInteger();
        CountDownLatch found = new CountDownLatch(1);
        more = b -> b.withServerResolver((host, port) -> {
            if (lookups.incrementAndGet() == 1) await(found);
            return new InetSocketAddress(TestSupport.LOOPBACK, port);
        });
        start(way);
        assertEquals(408, status(send(LIMITED)));
        found.countDown();
        assertAtItsLimit();
        answer();
        assertEquals(200, status(send("")));
        if (way == Way.HTTP3) assertOverHttp3();
    }

    /** The name is looked up to the end too. */
    @ParameterizedTest
    @EnumSource(value = Way.class, names = {"SERVER", "HTTP3"})
    void aLookupOnTheWayToTheEnd(Way way) throws Exception {
        AtomicInteger lookups = new AtomicInteger();
        CountDownLatch found = new CountDownLatch(1);
        more = b -> b.withServerResolver((host, port) -> {
            if (lookups.incrementAndGet() == 2) await(found);
            return new InetSocketAddress(TestSupport.LOOPBACK, port);
        });
        start(way);
        assertEquals(408, status(send(LIMITED)));
        Socket second = send(LIMITED);
        assertStillConnecting(second);
        answer();
        found.countDown();
        assertEquals(408, status(second));
        assertEquals(200, status(send("")));
        assertEquals(2, lookups.get());
        if (way == Way.HTTP3) assertOverHttp3();
    }

    /** A limit that interrupted an attempt long ago says nothing of the server now. */
    @ParameterizedTest
    @EnumSource(Way.class)
    void anOldAttemptIsForgotten(Way way) throws Exception {
        start(way);
        AtomicLong ahead = new AtomicLong();
        Http2OriginsProbe.clock(proxy, () -> System.nanoTime() + ahead.get());
        assertEquals(408, status(send(LIMITED)));
        ahead.set(OTHERS.multipliedBy(2).plusSeconds(1).toNanos());
        assertAtItsLimit();
    }

    /** The client leaves meanwhile: the connection is made all the same. */
    @ParameterizedTest
    @EnumSource(value = Way.class, names = "HTTP3", mode = EnumSource.Mode.EXCLUDE)
    void theClientLeavesOnTheWayToTheEnd(Way way) throws Exception {
        start(way);
        assertEquals(408, status(send(LIMITED)));
        Socket second = send(LIMITED);
        assertStillConnecting(second);
        second.close();
        answer();
        TestSupport.eventually("the connection is made", () -> Http2OriginsProbe.open(proxy) == 1);
        TestSupport.eventually("both records", () -> flows.records.size() == 2);
        assertEquals(200, status(send("")));
        assertEquals(2, connections.get());
    }

    private static void await(CountDownLatch latch) {
        try {
            latch.await();
        } catch (InterruptedException e) {
            // as a lookup that is given up
        }
    }

    private static void pass(long millis) {
        long until = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(millis);
        while (System.nanoTime() - until < 0) java.util.concurrent.locks.LockSupport.parkNanos(until - System.nanoTime());
    }
}
