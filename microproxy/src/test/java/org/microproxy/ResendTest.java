package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.RetryPolicy.RetryOn;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.impl.Http3Probe;
import org.microproxy.impl.IdleLookProbe;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * Which requests the proxy sends again by itself when a reused HTTP/1.1 connection to a server
 * closes: idempotent ones (RFC 9110 section 9.2.2), and any of which nothing was sent.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ResendTest {

    /** How the client speaks to the proxy, and the proxy to the server. */
    enum Way { PLAIN, CHAINED, TLS_HTTP1, TLS_HTTP2, TLS_CHAINED, TLS_CHAINED_HTTP2, HTTP3 }

    private static CertificateAuthority originCa;
    private static CertificateAuthority proxyCa;

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final List<AutoCloseable> closeables = new ArrayList<>();

    @BeforeAll
    static void authorities() {
        originCa = CertificateAuthority.generate("Resend Origin CA");
        proxyCa = CertificateAuthority.generate("Resend Proxy CA");
    }

    /** (No test waits for a connection to have been idle, and no request without a body is taken to have one.) */
    @BeforeAll
    static void lookAlwaysAndAwaitEnds() {
        IdleLookProbe.always(true);
        Http3Probe.awaitEnds(true);
    }

    @AfterAll
    static void asByDefault() {
        IdleLookProbe.always(false);
        Http3Probe.awaitEnds(false);
    }

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables.reversed()) c.close();
        proxies.close();
    }

    /**
     * An HTTP/1.1 server that answers every request {@code 200} and keeps the connection, but does
     * once what a path says: {@code /drop} reads the request and closes, {@code /hint} and {@code
     * /continue} send a {@code 103} or {@code 100} before that, {@code /crash} resets the connection
     * instead, and {@code /choke} does before it read the body; {@code /twice} is a {@code /drop} that
     * does it twice. It sends a {@code 100} if asked to. A connection that carried {@code /bye} has its
     * output closed in {@link #leave}, one that carried {@code /reset} is reset there; anything that
     * still comes on it is {@link #received} as {@code <connection> more}. {@code /all} is as {@code
     * /bye}, but answered once {@link #ALL} of them are there, and {@code /gather} is that without the end.
     * {@code /slow} is answered after a second.
     */
    private final class Origin {
        /** Each request, as {@code <connection> <method> <path> <body>}. */
        final List<String> received = new CopyOnWriteArrayList<>();
        static final int ALL = 6;
        private final CountDownLatch all = new CountDownLatch(ALL);
        private final CountDownLatch leave = new CountDownLatch(1);
        private final AtomicInteger leaving = new AtomicInteger();
        /** The connections that ended after {@link #leave}: nothing more comes on them. */
        private final AtomicInteger over = new AtomicInteger();
        private final List<Socket> connections = new CopyOnWriteArrayList<>();
        private final java.util.Set<String> done = java.util.concurrent.ConcurrentHashMap.newKeySet();
        final ServerSocket server;

        Origin(boolean tls) throws Exception {
            InetAddress loopback = TestSupport.LOOPBACK;
            server = tls ? originCa.serverContext("127.0.0.1").getServerSocketFactory().createServerSocket(0, 50, loopback)
                    : new ServerSocket(0, 50, loopback);
            closeables.add(server);
            Thread.ofVirtual().start(() -> {
                while (!server.isClosed()) {
                    try {
                        Socket s = server.accept();
                        int n = connections.size();
                        connections.add(s);
                        Thread.ofVirtual().start(() -> serve(s, n));
                    } catch (IOException e) {
                        return;
                    }
                }
            });
        }

        private void serve(Socket s, int connection) {
            try (s) {
                InputStream in = s.getInputStream();
                OutputStream out = s.getOutputStream();
                while (true) {
                    String head = TestSupport.readUntil(in, "\r\n\r\n");
                    if (!head.endsWith("\r\n\r\n")) return;
                    String[] line = head.split(" ", 3);
                    String path = line[1].replaceFirst("^http://[^/]*", "");
                    boolean fails = List.of("/drop", "/hint", "/continue", "/crash", "/choke", "/twice").contains(path)
                            && (done.add(path) || path.equals("/twice") && done.add("/twice again"));
                    if (head.toLowerCase().contains("expect: 100-continue")) {
                        TestSupport.write(out, "HTTP/1.1 100 Continue\r\n\r\n");
                    }
                    boolean choke = fails && path.equals("/choke");
                    String body = choke ? "" : new String(TestSupport.readBody(in, head), StandardCharsets.UTF_8);
                    received.add((connection + " " + line[0] + " " + path + " " + body).strip());
                    if (fails) {
                        if (choke || path.equals("/crash")) s.setSoLinger(true, 0);
                        if (path.equals("/hint")) TestSupport.write(out, "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n");
                        if (path.equals("/continue")) TestSupport.write(out, "HTTP/1.1 100 Continue\r\n\r\n");
                        return;
                    }
                    if (path.equals("/slow")) Thread.sleep(1_000);
                    boolean last = List.of("/bye", "/reset", "/all").contains(path);
                    if (last) leaving.incrementAndGet();
                    if (path.equals("/all") || path.equals("/gather")) {
                        all.countDown();
                        all.await();
                    }
                    TestSupport.write(out, "HTTP/1.1 200 OK\r\nContent-Length: " + (line[0].equals("HEAD") ? 0 : 2) + "\r\n\r\n"
                            + (line[0].equals("HEAD") ? "" : "ok"));
                    if (last) {
                        leave.await();
                        if (path.equals("/reset")) {
                            s.setSoLinger(true, 0);
                            s.close();
                        } else {
                            s.shutdownOutput();
                        }
                        try {
                            if (!s.isClosed() && in.read() >= 0) received.add(connection + " more");
                        } finally {
                            over.incrementAndGet();
                        }
                        return;
                    }
                }
            } catch (IOException | InterruptedException e) {
                // the proxy left
            }
        }

        int port() {
            return relay != null ? relay.port() : server.getLocalPort();
        }

        /** The server closes its connections, as the proxy can see from then on. */
        void leave() {
            leave.countDown();
            IdleLookProbe.awaitClosed(port(), leaving.get());
        }

        /** The requests, once the connections the server closed are gone. */
        List<String> receivedAtLast() {
            TestSupport.eventually("the proxy to let the connections go", () -> over.get() == leaving.get());
            return received;
        }

        /** Sends bytes no request asked for on the connection the proxy made from {@code port}. */
        void poison(int port) {
            for (Socket s : connections) {
                if (s.getPort() != port) continue;
                try {
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                } catch (IOException e) {
                    throw new java.io.UncheckedIOException(e);
                }
                return;
            }
            throw new AssertionError("no connection from " + port);
        }
    }

    @FunctionalInterface
    private interface Client {
        /** The status of the response to a request; {@code body} is null for none. */
        int send(String method, String path, String body) throws Exception;
    }

    /** In front of a server: once {@link #cut}, holds all but three bytes of what comes until it may send the {@link #rest}. */
    private static final class Relay {
        final TestSupport.RawServer server;
        private volatile boolean cutting;
        private final CountDownLatch cut = new CountDownLatch(1);
        private final CountDownLatch rest = new CountDownLatch(1);

        Relay(int target) {
            server = TestSupport.rawServer(s -> {
                try (Socket to = new Socket(TestSupport.LOOPBACK, target)) {
                    Thread.ofVirtual().start(() -> {
                        try {
                            byte[] b = new byte[16_384];
                            for (int n; (n = s.getInputStream().read(b)) >= 0; ) {
                                to.getOutputStream().write(b, 0, n);
                            }
                            to.shutdownOutput();
                        } catch (IOException e) {
                            // over
                        }
                    });
                    byte[] b = new byte[16_384];
                    for (int n; (n = to.getInputStream().read(b)) >= 0; ) {
                        int first = cutting && cut.getCount() > 0 ? 3 : n;
                        s.getOutputStream().write(b, 0, first);
                        if (first == n) continue;
                        cut.countDown();
                        rest.await();
                        s.getOutputStream().write(b, first, n - first);
                    }
                }
            });
        }

        int port() {
            return server.port();
        }
    }

    private Relay relay;
    private boolean relayed;
    private HttpProxyServer proxy;
    private Origin origin;
    private InetSocketAddress proxyAddress;

    private Client client(Way way) throws Exception {
        return client(way, TestBootstrap.bootstrap());
    }

    /** Starts {@code bootstrap} with an {@link #origin} for {@code way}; the connection to it is in use already. */
    private Client client(Way way, HttpProxyServerBootstrap bootstrap) throws Exception {
        boolean tls = way == Way.TLS_HTTP1 || way == Way.TLS_HTTP2 || way == Way.TLS_CHAINED
                || way == Way.TLS_CHAINED_HTTP2;
        origin = new Origin(tls);
        if (relayed) {
            relay = new Relay(origin.server.getLocalPort());
            closeables.add(relay.server);
        }
        String base = (tls ? "https" : "http") + "://127.0.0.1:" + origin.port();
        if (tls) {
            bootstrap.withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()));
        }
        Client client;
        if (way == Way.HTTP3) {
            SelfSignedSslContextSource listener = new SelfSignedSslContextSource();
            HttpProxyServer proxy = proxies.start(bootstrap.withPort(0).withReverseProxy(base)
                    .withSslContextSource(listener).withHttp3(true));
            H3TestClient h3 = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK,
                    proxy.getListenAddress().getPort()), "localhost", listener.getCertificate());
            closeables.add(h3);
            // (Without a content-length: the server would have the whole body, and could answer, before the proxy has seen the
            // stream's end, and then the proxy does not keep the connection to the server.)
            client = (method, path, body) -> h3.request(method, path, List.of(),
                    body == null ? null : body.getBytes(StandardCharsets.UTF_8), List.of()).status();
        } else {
            if (way == Way.CHAINED) {
                bootstrap.withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(
                        new InetSocketAddress(TestSupport.LOOPBACK, origin.port()))));
            } else if (way == Way.TLS_CHAINED) {
                HttpProxyServer next = proxies.start(TestBootstrap.bootstrap().withPort(0));
                bootstrap.withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(next.getListenAddress())));
            } else if (way == Way.TLS_CHAINED_HTTP2) {
                HttpProxyServer next = proxies.start(TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true));
                bootstrap.withChainProxyManager(ChainTestSupport.always(Http2ChainedProxyTest.h2c(next)));
            }
            proxy = proxies.start(bootstrap.withPort(0).withHttp2(way == Way.TLS_HTTP2));
            proxyAddress = proxy.getListenAddress();
            HttpClient http = way == Way.TLS_HTTP2 ? Http2ProxyTest.h2Client(proxy, proxyCa.clientContext())
                    : TestSupport.client(proxy, tls ? proxyCa.clientContext() : null);
            closeables.add(http);
            client = (method, path, body) -> TestSupport.send(http, java.net.http.HttpRequest
                    .newBuilder(URI.create(base + path)).timeout(Duration.ofSeconds(20))
                    .method(method, body == null ? java.net.http.HttpRequest.BodyPublishers.noBody()
                            : java.net.http.HttpRequest.BodyPublishers.ofString(body)).build()).statusCode();
        }
        return client;
    }

    @ParameterizedTest
    @EnumSource(Way.class)
    void aPostTheServerReadIsNotSentAgain(Way way) throws Exception {
        Client client = client(way);
        assertEquals(200, client.send("GET", "/", null));
        assertEquals(502, client.send("POST", "/drop", null));
        assertEquals(List.of("0 GET /", "0 POST /drop"), origin.received);
    }

    @ParameterizedTest
    @EnumSource(Way.class)
    void aGetTheServerReadIsSentAgain(Way way) throws Exception {
        Client client = client(way);
        assertEquals(200, client.send("GET", "/", null));
        assertEquals(200, client.send("GET", "/drop", null));
        assertEquals(List.of("0 GET /", "0 GET /drop", "1 GET /drop"), origin.received);
    }

    @ParameterizedTest
    @CsvSource({"HEAD, 2", "OPTIONS, 2", "PUT, 2", "DELETE, 2", "PATCH, 1", "PROPFIND, 1", "put, 1"})
    // (The proxy refuses a TRACE itself.)
    void onlyIdempotentMethodsAreSentAgain(String method, int times) throws Exception {
        Client client = client(Way.PLAIN);
        assertEquals(200, client.send("GET", "/", null));
        assertEquals(times == 2 ? 200 : 502, client.send(method, "/drop", null));
        assertEquals(times, origin.received.size() - 1, origin.received.toString());
        assertEquals("0 " + method + " /drop", origin.received.get(1));
    }

    /** Nor does it matter how the proxy learns of it: as it reads the answer, or writes the request. */
    @ParameterizedTest
    @CsvSource({"POST, /crash, 1", "PUT, /crash, 2", "POST, /choke, 1", "PUT, /choke, 2"})
    void aResetIsNoProofThatNothingWasRead(String method, String path, int times) throws Exception {
        Client client = client(Way.PLAIN, buffering());
        assertEquals(200, client.send("GET", "/", null));
        // (More than the sockets' buffers take.)
        String body = path.equals("/choke") ? "x".repeat(BUFFERED) : null;
        assertEquals(times == 2 ? 200 : 502, client.send(method, path, body));
        assertEquals(times, origin.received.size() - 1);
    }

    private static final int BUFFERED = 16 << 20;

    private static HttpProxyServerBootstrap buffering() {
        return TestBootstrap.bootstrap().withFiltersSource(new HttpFiltersSourceAdapter() {
            @Override
            public int getMaximumRequestBufferSizeInBytes() {
                return BUFFERED;
            }
        });
    }

    /** A body a filter had buffered makes a request replayable, not a {@code POST} safe to repeat. */
    @ParameterizedTest
    @CsvSource({"POST, 1", "PUT, 2"})
    void aBufferedBodyDoesNotMakeAPostRepeatable(String method, int times) throws Exception {
        Client client = client(Way.PLAIN, buffering());
        assertEquals(200, client.send("GET", "/", null));
        assertEquals(times == 2 ? 200 : 502, client.send(method, "/drop", "pay"));
        assertEquals(java.util.Collections.nCopies(times, method + " /drop pay"),
                origin.received.stream().skip(1).map(r -> r.substring(2)).toList());
    }

    @ParameterizedTest
    @EnumSource(Way.class)
    void nothingIsSentAgainAfterAnInterimResponse(Way way) throws Exception {
        Client client = client(way);
        assertEquals(200, client.send("GET", "/", null));
        assertEquals(502, client.send("GET", "/hint", null));
        assertEquals(List.of("0 GET /", "0 GET /hint"), origin.received);
    }

    /** A {@code 100} says nothing of the answer: an idempotent request may still go again. */
    @ParameterizedTest
    @CsvSource({"GET, 200", "POST, 502"})
    void aContinueIsNoAnswer(String method, int status) throws Exception {
        client(Way.PLAIN);
        String url = "http://127.0.0.1:" + origin.port();
        try (Socket s = ChainTestSupport.open(proxyAddress)) {
            TestSupport.write(s.getOutputStream(), "GET " + url + "/ HTTP/1.1\r\nHost: a\r\n\r\n");
            assertTrue(TestSupport.readUntil(s.getInputStream(), "\r\n\r\nok").startsWith("HTTP/1.1 200"));
            TestSupport.write(s.getOutputStream(), method + " " + url + "/continue HTTP/1.1\r\nHost: a\r\n\r\n");
            assertTrue(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 100"));
            assertEquals(status, ChainTestSupport.status(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")));
        }
        assertEquals(status == 200 ? 3 : 2, origin.received.size(), origin.received.toString());
    }

    /**
     * The proxy looks whether the server closed the connection while it was idle before it sends a
     * request there that could not go again: none of it was sent, so it goes on a new one.
     */
    @ParameterizedTest
    @EnumSource(Way.class)
    void aPostFindsAConnectionTheServerClosedWhileIdle(Way way) throws Exception {
        Client client = client(way);
        assertEquals(200, client.send("GET", "/bye", null));
        origin.leave();
        assertEquals(200, client.send("POST", "/pay", null));
        assertEquals(List.of("0 GET /bye", "1 POST /pay"), origin.receivedAtLast());
    }

    /** Nor is a streamed body lost: none of it was read. */
    @ParameterizedTest
    @CsvSource({"POST, /bye, PLAIN", "POST, /bye, TLS_HTTP1", "POST, /bye, TLS_HTTP2", "POST, /bye, HTTP3",
            "POST, /reset, PLAIN", "POST, /reset, TLS_HTTP1", "PUT, /bye, PLAIN"})
    void aStreamedBodyFindsAConnectionTheServerClosedWhileIdle(String method, String path, Way way) throws Exception {
        Client client = client(way);
        assertEquals(200, client.send("GET", path, null));
        origin.leave();
        assertEquals(200, client.send(method, "/pay", "a body"));
        assertEquals(List.of("0 GET " + path, "1 " + method + " /pay a body"), origin.receivedAtLast());
    }

    /** The look leaves a connection that is open as it was. */
    @ParameterizedTest
    @EnumSource(Way.class)
    void aPostTakesAnIdleConnectionThatIsOpen(Way way) throws Exception {
        Client client = client(way);
        assertEquals(200, client.send("GET", "/", null));
        for (int i = 0; i < 2; i++) {
            assertEquals(200, client.send("POST", "/pay", "a body"));
        }
        assertEquals(List.of("0 GET /", "0 POST /pay a body", "0 POST /pay a body"), origin.received);
    }

    /** A TLS 1.3 server may send records that are no data on an idle connection: a key update, as a ticket. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aRecordWithoutDataIsNoCloseNorAnAnswer(boolean inPieces) throws Exception {
        relayed = inPieces;
        Client client = client(Way.TLS_HTTP1);
        assertEquals(200, client.send("GET", "/", null));
        javax.net.ssl.SSLSocket server = (javax.net.ssl.SSLSocket) origin.connections.getFirst();
        assertEquals("TLSv1.3", server.getSession().getProtocol());
        if (inPieces) relay.cutting = true;
        // (Past the handshake, this is a KeyUpdate.)
        server.startHandshake();
        if (inPieces) {
            // (The look begins inside the record: its rest comes once more than the first part is read for.)
            assertTrue(relay.cut.await(10, TimeUnit.SECONDS));
            java.util.concurrent.atomic.AtomicInteger reads = new java.util.concurrent.atomic.AtomicInteger();
            IdleLookProbe.recordMillis(10_000);
            IdleLookProbe.beforeRead(() -> {
                if (reads.incrementAndGet() != 2) return;
                // (Later than the millisecond that nothing at all is waited for.)
                Thread.ofVirtual().start(() -> {
                    try {
                        Thread.sleep(50);
                    } catch (InterruptedException e) {
                        throw new AssertionError(e);
                    }
                    relay.rest.countDown();
                });
            });
        }
        try {
            assertEquals(200, client.send("POST", "/pay", "a body"));
        } finally {
            IdleLookProbe.beforeRead(null);
            IdleLookProbe.recordMillis(0);
        }
        assertEquals(200, client.send("POST", "/pay", null));
        assertEquals(List.of("0 GET /", "0 POST /pay a body", "0 POST /pay"), origin.received);
    }

    /**
     * After a few connections that turned out closed the request gets a new one, whatever the pool still
     * has: others may fill it with closed ones as fast as this request takes them.
     */
    @Test
    void aPostTakesANewConnectionAfterAFewClosedOnes() throws Exception {
        Client client = client(Way.PLAIN, TestBootstrap.bootstrap().withSharedServerConnectionPool(true));
        fillPool("/all");
        origin.leave();
        assertEquals(200, client.send("POST", "/pay", "a body"));
        TestSupport.eventually("three passed over, and the new one kept",
                () -> proxy.getServerConnectionPoolMetrics().idleConnections() == Origin.ALL - 3 + 1);
        assertEquals(1, origin.received.stream().filter(r -> r.endsWith(" POST /pay a body")).count());
    }

    /** Connections on which nothing was sent are no resends: an idempotent request still has all of its own. */
    @Test
    void aConnectionPassedOverIsNoResend() throws Exception {
        AtomicInteger poisoned = new AtomicInteger();
        Client client = client(Way.PLAIN, TestBootstrap.bootstrap().withSharedServerConnectionPool(true)
                .withFiltersSource(filters(new Hooks() {
                    @Override
                    public void sending(HttpRequest request, FlowContext flow) {
                        if (request.uri().endsWith("/twice") && poisoned.getAndIncrement() < 2) {
                            origin.poison(IdleLookProbe.localPort(flow));
                        }
                    }
                })));
        fillPool("/gather");
        assertEquals(200, client.send("GET", "/twice", null));
        assertEquals(3, origin.received.stream().filter(r -> r.endsWith(" GET /twice")).count());
        assertEquals(5, poisoned.get());
    }

    /** Has the pool keep {@link Origin#ALL} connections, which each carried {@code path}. */
    private void fillPool(String path) throws Exception {
        String url = "http://127.0.0.1:" + origin.port();
        List<Socket> clients = new ArrayList<>();
        try {
            for (int i = 0; i < Origin.ALL; i++) clients.add(ChainTestSupport.open(proxyAddress));
            for (Socket s : clients) TestSupport.write(s.getOutputStream(), "GET " + url + path + " HTTP/1.1\r\nHost: a\r\n\r\n");
            for (Socket s : clients) TestSupport.readUntil(s.getInputStream(), "\r\n\r\nok");
        } finally {
            for (Socket s : clients) s.close();
        }
        TestSupport.eventually("the pool to have them",
                () -> proxy.getServerConnectionPoolMetrics().idleConnections() == Origin.ALL);
    }

    private interface Hooks {
        default void sending(HttpRequest request, FlowContext flow) {}

        default void sent(HttpRequest request) {}
    }

    /** Filters that keep the request, and get at it as it is about to be sent, and once it was. */
    private static HttpFiltersSource filters(Hooks hooks) {
        return new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest original, FlowContext flow) {
                return new HttpFiltersAdapter(original, flow) {
                    private HttpRequest request;

                    @Override
                    public HttpResponse proxyToServerRequest(HttpObject object) {
                        if (object instanceof HttpRequest r) request = r;
                        return null;
                    }

                    @Override
                    public void proxyToServerRequestSending() {
                        hooks.sending(request, flow);
                    }

                    @Override
                    public void proxyToServerRequestSent() {
                        hooks.sent(request);
                    }
                };
            }
        };
    }

    private static final Hooks TO_POST = new Hooks() {
        @Override
        public void sending(HttpRequest request, FlowContext flow) {
            request.setMethod(HttpMethod.POST);
        }
    };

    private static RetryPolicy onReset() {
        return RetryPolicy.builder().retryOn(RetryOn.RESET).backoff(RetryBackoff.none()).build();
    }

    /** The method the server got counts, not what a filter makes of the request later. */
    @Test
    void aMethodChangedOnceSentDoesNotMakeAPostRepeatable() throws Exception {
        Client client = client(Way.PLAIN, TestBootstrap.bootstrap().withFiltersSource(filters(new Hooks() {
            @Override
            public void sent(HttpRequest request) {
                request.setMethod(HttpMethod.GET);
            }
        })));
        assertEquals(200, client.send("GET", "/", null));
        assertEquals(502, client.send("POST", "/drop", null));
        assertEquals(List.of("0 GET /", "0 POST /drop"), origin.received);
    }

    /** So it does for the retry policy: a {@code GET} that was sent as a {@code POST} is one. */
    @Test
    void aRetryPolicyLooksAtTheMethodThatWasSent() throws Exception {
        Client client = client(Way.PLAIN,
                TestBootstrap.bootstrap().withRetryPolicy(onReset()).withFiltersSource(filters(TO_POST)));
        assertEquals(502, client.send("GET", "/drop", null));
        assertEquals(List.of("0 POST /drop"), origin.received);
    }

    /** Nor does the policy's per-try timeout end the attempt of a request it may not send again. */
    @Test
    void aGetSentAsAPostHasNoPerTryTimeout() throws Exception {
        RetryPolicy policy = RetryPolicy.builder().retryOn(RetryOn.RESET).backoff(RetryBackoff.none())
                .perTryTimeout(Duration.ofMillis(100)).build();
        Client client = client(Way.PLAIN, TestBootstrap.bootstrap().withRetryPolicy(policy).withFiltersSource(filters(TO_POST)));
        assertEquals(200, client.send("GET", "/slow", null));
        assertEquals(List.of("0 POST /slow"), origin.received);
    }

    @Test
    void aRetryPolicyLooksAtTheMethodThatWasSentOverHttp2() throws Exception {
        AtomicInteger requests = new AtomicInteger();
        H2TestOrigin h2 = new H2TestOrigin(originCa.serverContext("localhost"), s -> {
            s.readBody();
            if (requests.incrementAndGet() == 1) s.reset(io.github.mahmoudimus.http2.ErrorCode.INTERNAL_ERROR);
            else s.respond(200, true);
        });
        closeables.add(h2);
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withPort(0).withHttp2Upstream(true)
                .withRetryPolicy(onReset()).withFiltersSource(filters(TO_POST))
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext())));
        try (HttpClient http = TestSupport.client(proxy, proxyCa.clientContext())) {
            assertEquals(502, TestSupport.get(http, h2.url("/pay")).statusCode());
        }
        assertEquals(1, requests.get());
    }

    @Test
    void aRetryPolicyLooksAtTheMethodThatWasSentOverHttp3() throws Exception {
        var origin = TestSupport.onSamePort(() -> TestSupport.httpsOrigin(originCa.serverContext("localhost"),
                TestSupport.fixed(500, "over tcp")), port -> new H3TestOrigin(originCa, port));
        try (H3TestOrigin h3 = origin.udp()) {
            h3.resetCode = 0x0102; // H3_INTERNAL_ERROR
            h3.rejecting.set(1);
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withPort(0).withHttp3Upstream(true)
                    .withHttp3UpstreamHosts("localhost").withRetryPolicy(onReset()).withFiltersSource(filters(TO_POST))
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext())));
            try (HttpClient http = TestSupport.client(proxy, proxyCa.clientContext())) {
                assertEquals(502, TestSupport.get(http, "https://localhost:" + h3.port() + "/echo").statusCode());
            }
            assertEquals(List.of("POST /echo"), h3.requestLines());
        } finally {
            origin.tcp().stop(0);
        }
    }

    /** A chained proxy's filter decides last: over it a {@code GET} may be a {@code POST}, or an upgrade. */
    @ParameterizedTest
    @ValueSource(strings = {"nothing", "method", "upgrade"})
    void aRetryPolicyLooksAtWhatTheChainedProxyGot(String changed) throws Exception {
        ChainedProxy way = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return new InetSocketAddress(TestSupport.LOOPBACK, origin.port());
            }

            @Override
            public void filterRequest(HttpObject object) {
                if (!(object instanceof HttpRequest request)) return;
                if (changed.equals("method")) request.setMethod(HttpMethod.POST);
                if (changed.equals("upgrade")) request.headers().set("Connection", "Upgrade").set("Upgrade", "later");
            }
        };
        Client client = client(Way.PLAIN, TestBootstrap.bootstrap().withRetryPolicy(onReset())
                .withChainProxyManager(ChainTestSupport.always(way)));
        boolean again = changed.equals("nothing");
        assertEquals(again ? 200 : 502, client.send("GET", "/drop", null));
        assertEquals(again ? 2 : 1, origin.received.size(), origin.received.toString());
    }

    /**
     * A connection on which nothing was sent counts as closed, and nothing else does: found so before
     * the attempt, or right before the write, when the trace has an attempt already.
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aConnectionPassedOverCountsNoRequest(boolean atTheLast) throws Exception {
        StatsRegistry stats = StatsRegistry.create();
        List<String> attempts = new CopyOnWriteArrayList<>();
        AtomicInteger over = new AtomicInteger();
        java.util.concurrent.atomic.AtomicBoolean poisoned = new java.util.concurrent.atomic.AtomicBoolean();
        Client client = client(Way.PLAIN, TestBootstrap.bootstrap().withStats(stats)
                .withTracer(new FlowTracer() {
                    @Override
                    public FlowTrace startExchange(FlowContext flow, HttpRequest request) {
                        return new FlowTrace() {
                            @Override
                            public void attemptEnded(int status, String error) {
                                attempts.add(status + " " + error);
                            }
                        };
                    }

                    @Override
                    public void flowEnded(FlowRecord record) {
                        over.incrementAndGet();
                    }
                })
                .withFiltersSource(filters(new Hooks() {
                    @Override
                    public void sending(HttpRequest request, FlowContext flow) {
                        if (atTheLast && request.uri().endsWith("/pay") && poisoned.compareAndSet(false, true)) {
                            origin.poison(IdleLookProbe.localPort(flow));
                        }
                    }
                })));
        assertEquals(200, client.send("GET", atTheLast ? "/" : "/bye", null));
        if (!atTheLast) origin.leave();
        assertEquals(200, client.send("POST", "/pay", null));
        // (The client may have its response before the proxy has counted and traced all of it.)
        TestSupport.eventually("both exchanges to be over", () -> over.get() == 2);
        assertEquals(2, stat(stats, "upstream_rq_time"));
        assertEquals(2, stat(stats, "upstream_rq_total"));
        assertEquals(0, stat(stats, "upstream_rq_active"));
        assertEquals(0, stat(stats, "upstream_rq_retry"));
        assertEquals(0, stat(stats, "upstream_rq_rx_reset"));
        assertEquals(2, stat(stats, "upstream_cx_total"));
        assertEquals(1, stat(stats, "upstream_cx_active"));
        assertEquals(1, stat(stats, "upstream_cx_destroy"));
        assertEquals(atTheLast ? 0 : 1, stat(stats, "upstream_cx_destroy_remote"));
        assertEquals(atTheLast ? List.of("200 null", "0 stale_connection", "200 null") : List.of("200 null", "200 null"),
                attempts);
    }

    /** One that failed as it was written may have reached the server: it counts, and so does its resend. */
    @Test
    void aRequestThatFailedAsItWasWrittenCounts() throws Exception {
        StatsRegistry stats = StatsRegistry.create();
        Client client = client(Way.PLAIN, buffering().withStats(stats));
        assertEquals(200, client.send("GET", "/", null));
        assertEquals(200, client.send("PUT", "/choke", "x".repeat(BUFFERED)));
        TestSupport.eventually("all counted", () -> stat(stats, "upstream_rq_time") == 3);
        assertEquals(3, stat(stats, "upstream_rq_total"));
        assertEquals(1, stat(stats, "upstream_rq_retry"));
    }

    /** A request that a filter makes a {@code POST} at the last is looked after as one. */
    @Test
    void aRequestMadeAPostFindsAConnectionTheServerClosed() throws Exception {
        Client client = client(Way.PLAIN, TestBootstrap.bootstrap().withFiltersSource(filters(TO_POST)));
        assertEquals(200, client.send("GET", "/bye", null));
        origin.leave();
        assertEquals(200, client.send("GET", "/pay", null));
        assertEquals(List.of("0 POST /bye", "1 POST /pay"), origin.receivedAtLast());
    }

    private static long stat(StatsRegistry stats, String name) {
        return MetricsAssertions.value(stats, "cluster.direct." + name);
    }

    /** With the body still to come: the server says {@code 100}, reads it, and closes. */
    @ParameterizedTest
    @CsvSource({"POST, false, 502", "PUT, false, 502", "POST, true, 502", "PUT, true, 200"})
    void aRequestThatWaitedForContinue(String method, boolean buffered, int status) throws Exception {
        client(Way.PLAIN, buffered ? buffering() : TestBootstrap.bootstrap());
        String url = "http://127.0.0.1:" + origin.port();
        try (Socket s = ChainTestSupport.open(proxyAddress)) {
            TestSupport.write(s.getOutputStream(), "GET " + url + "/ HTTP/1.1\r\nHost: a\r\n\r\n");
            assertTrue(TestSupport.readUntil(s.getInputStream(), "\r\n\r\nok").startsWith("HTTP/1.1 200"));
            TestSupport.write(s.getOutputStream(), method + " " + url
                    + "/drop HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nExpect: 100-continue\r\n\r\n");
            assertEquals(100, ChainTestSupport.status(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")));
            TestSupport.write(s.getOutputStream(), "pay");
            int got = 100;
            while (got == 100) got = ChainTestSupport.status(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n"));
            assertEquals(status, got);
        }
        assertEquals(java.util.Collections.nCopies(status == 200 ? 2 : 1, method + " /drop pay"),
                origin.received.stream().skip(1).map(r -> r.substring(2)).toList());
    }

    /** What a retry policy says of requests that are not idempotent stays its own. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aRetryPolicyDecidesAboutAPostItself(boolean nonIdempotent) throws Exception {
        Client client = client(Way.PLAIN, TestBootstrap.bootstrap().withRetryPolicy(RetryPolicy.builder()
                .retryOn(RetryOn.RESET).backoff(RetryBackoff.none()).retryNonIdempotent(nonIdempotent).build()));
        assertEquals(200, client.send("GET", "/", null));
        assertEquals(nonIdempotent ? 200 : 502, client.send("POST", "/drop", null));
        assertEquals(nonIdempotent ? 3 : 2, origin.received.size());
    }

    /** A stream an HTTP/2 server says it did not process goes again, whatever its method. */
    @Test
    void aPostOnARefusedStreamIsSentAgain() throws Exception {
        AtomicInteger requests = new AtomicInteger();
        H2TestOrigin h2 = new H2TestOrigin(originCa.serverContext("localhost"), s -> {
            s.readBody();
            if (requests.incrementAndGet() == 1) s.reset(io.github.mahmoudimus.http2.ErrorCode.REFUSED_STREAM);
            else s.respond(200, true);
        });
        closeables.add(h2);
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withPort(0).withHttp2Upstream(true)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext())));
        try (HttpClient http = TestSupport.client(proxy, proxyCa.clientContext())) {
            assertEquals(200, TestSupport.send(http, java.net.http.HttpRequest.newBuilder(URI.create(h2.url("/pay")))
                    .POST(java.net.http.HttpRequest.BodyPublishers.noBody()).build()).statusCode());
        }
        assertEquals(2, requests.get());
    }

    /** So does one on a stream an HTTP/3 server rejected. */
    @Test
    void aPostOnARejectedStreamIsSentAgain() throws Exception {
        // (A CONNECT needs the TCP port, too.)
        var origin = TestSupport.onSamePort(() -> TestSupport.httpsOrigin(originCa.serverContext("localhost"),
                TestSupport.fixed(500, "over tcp")), port -> new H3TestOrigin(originCa, port));
        try (H3TestOrigin h3 = origin.udp()) {
            h3.rejecting.set(1);
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withPort(0).withHttp3Upstream(true)
                    .withHttp3UpstreamHosts("localhost")
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext())));
            try (HttpClient http = TestSupport.client(proxy, proxyCa.clientContext())) {
                assertEquals(200, TestSupport.send(http, java.net.http.HttpRequest
                        .newBuilder(URI.create("https://localhost:" + h3.port() + "/echo"))
                        .POST(java.net.http.HttpRequest.BodyPublishers.noBody()).build()).statusCode());
            }
            assertEquals(List.of("POST /echo", "POST /echo"), h3.requestLines());
        } finally {
            origin.tcp().stop(0);
        }
    }
}
