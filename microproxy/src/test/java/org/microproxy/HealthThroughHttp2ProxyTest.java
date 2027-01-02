package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;
import org.microproxy.impl.ClusterHealthProbe;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.CertificateAuthority;

/** The health checks of a cluster whose servers are behind a chained proxy that takes HTTP/2 alone, as requests reach it. */
@Timeout(90)
class HealthThroughHttp2ProxyTest {

    private final List<AutoCloseable> closing = new ArrayList<>();
    private final CertificateAuthority ca = CertificateAuthority.generate("Behind");
    /** The requests to the chained proxy, with their version. */
    private final List<String> asked = new CopyOnWriteArrayList<>();
    /** The one version that the chained proxy takes. */
    private volatile String only = "HTTP/2.0";
    /** What the gRPC health service says. */
    private volatile int serving;
    private final List<String> served = new CopyOnWriteArrayList<>();
    /** The connections to the chained proxy that are open. */
    private final AtomicInteger open = new AtomicInteger();
    private final StatsRegistry stats = StatsRegistry.create();

    @AfterEach
    void close() throws Exception {
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    /** A proxy with a login that speaks HTTP/2 only: in clear text ({@code h2c}), or after TLS, where it refuses HTTP/1.1. */
    private ChainedProxy chained(boolean tls, String password) {
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0)
                .withProxyAuthenticator((u, p) -> u.equals("me") && p.equals("pw"))
                .withFiltersSource(new HttpFiltersSourceAdapter() {
                    @Override
                    public HttpFilters filterRequest(HttpRequest request, FlowContext flow) {
                        asked.add(request.protocolVersion() + " " + request.method() + " " + request.uri());
                        return new HttpFiltersAdapter(request, flow) {
                            @Override
                            public HttpResponse clientToProxyRequest(HttpObject object) {
                                return request.protocolVersion().toString().equals(only) ? null
                                        : new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.valueOf(505));
                            }
                        };
                    }
                });
        b.plusActivityTracker(new ActivityTrackerAdapter() {
            @Override
            public void clientConnected(FlowContext flow) {
                open.incrementAndGet();
            }

            @Override
            public void clientDisconnected(FlowContext flow, javax.net.ssl.SSLSession session) {
                open.decrementAndGet();
            }
        });
        if (!only.equals("HTTP/2.0")) b.withHttp2(false);
        if (tls) b.withSslContextSource(() -> ca.serverContext("127.0.0.1"));
        else b.withHttp2CleartextOnly(true);
        HttpProxyServer next = b.start();
        closing.add(next::abort);
        return new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return new InetSocketAddress("127.0.0.1", next.getListenAddress().getPort());
            }

            @Override
            public String getUsername() {
                return "me";
            }

            @Override
            public String getPassword() {
                return password;
            }

            @Override
            public boolean requiresEncryption() {
                return tls;
            }

            @Override
            public SSLContext getSslContext() {
                return tls ? ca.clientContext() : null;
            }

            @Override
            public boolean http2() {
                return true;
            }
        };
    }

    /** A server of {@code scheme}, which notes what it is asked for. */
    private int server(String scheme) throws Exception {
        if (scheme.equals("h2c")) {
            H2TestOrigin.Options options = new H2TestOrigin.Options();
            options.cleartext = true;
            H2TestOrigin origin = new H2TestOrigin(null, options, (stream) -> {
                served.add(stream.header(":path"));
                if (!stream.header(":path").startsWith("/grpc.")) {
                    stream.respond(200, true);
                    return;
                }
                stream.readBody();
                stream.respond(200, false, "content-type", "application/grpc");
                stream.data(new byte[] {0, 0, 0, 0, 2, 8, (byte) serving}, false);
                stream.trailers("grpc-status", "0");
            });
            closing.add(origin);
            return origin.port();
        }
        SSLContext context = scheme.equals("https") ? ca.serverContext("127.0.0.1") : null;
        TestSupport.RawServer server = TestSupport.rawServer(plain -> {
            java.net.Socket s = plain;
            if (context != null) {
                SSLSocket tls = (SSLSocket) context.getSocketFactory().createSocket(plain, null, plain.getPort(), true);
                tls.setUseClientMode(false);
                s = tls;
            }
            while (true) {
                String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
                if (head.isEmpty()) return;
                served.add(head.split(" ")[1]);
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        });
        closing.add(server);
        return server.port();
    }

    private HttpProxyServer start(ChainedProxy chained, String cluster) {
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0).withStats(stats)
                .withManInTheMiddle(new org.microproxy.tls.CertificateAuthorityMitmManager(ca, ca.clientContext()))
                .withChainProxyManager(ChainTestSupport.always(chained))
                .withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().to(UpstreamCluster.parse(cluster)))).start();
        closing.add(proxy::abort);
        return proxy;
    }

    private static final String TIMES = ",interval_ms=3600000,timeout_ms=10000";

    @ParameterizedTest
    @CsvSource({
        "http, 'type=http,path=/up'", "https, 'type=http,path=/up'", "h2c, 'type=http,path=/up'",
        "http, 'type=tcp,send=474554202f757020485454502f312e310d0a0d0a,receive=323030204f4b'",
        "https, 'type=tcp,send=474554202f757020485454502f312e310d0a0d0a,receive=323030204f4b'"})
    void aServerIsCheckedAsRequestsReachIt(String scheme, String check) throws Exception {
        for (boolean tls : new boolean[] {false, true}) {
            asked.clear();
            served.clear();
            String member = scheme + "://127.0.0.1:" + server(scheme);
            HttpProxyServer proxy = start(chained(tls, "pw"), "web=" + member + " health_check:" + check + TIMES);
            assertEquals("healthy", ClusterHealthProbe.flags(proxy, "web"), () -> ClusterHealthProbe.lastFailure(proxy, "web", 0));
            assertEquals(List.of("/up"), served);
            TestSupport.eventually("its connection ends", () -> open.get() == 0);
            String answer = TestSupport.rawExchange(proxy.getListenAddress(), "GET /asked HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
            assertTrue(answer.startsWith("HTTP/1.1 200"), answer);
            assertEquals(List.of("/up", "/asked"), served);
            assertTrue(asked.stream().allMatch(a -> a.startsWith("HTTP/2.0 ")), asked.toString());
            // (The request's connection is kept: not into the next round.)
            proxy.abort();
            TestSupport.eventually("no connection is left", () -> open.get() == 0);
        }
    }

    /** Offered HTTP/2, the proxy may choose HTTP/1.1. */
    @ParameterizedTest
    @ValueSource(strings = {"http", "https"})
    void aProxyThatChoosesHttp1IsAskedInIt(String scheme) throws Exception {
        only = "HTTP/1.1";
        HttpProxyServer proxy = start(chained(true, "pw"), "web=" + scheme + "://127.0.0.1:" + server(scheme)
                + " health_check:type=http,path=/up" + TIMES);
        assertEquals("healthy", ClusterHealthProbe.flags(proxy, "web"), () -> ClusterHealthProbe.lastFailure(proxy, "web", 0));
        assertEquals(List.of("/up"), served);
        // (As a request is.)
        String answer = TestSupport.rawExchange(proxy.getListenAddress(), "GET /asked HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
        assertTrue(answer.startsWith("HTTP/1.1 200"), answer);
        assertTrue(asked.stream().allMatch(x -> x.startsWith("HTTP/1.1 ")), asked.toString());
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aGrpcServerIsAsked(boolean tls) throws Exception {
        for (int status : new int[] {1, 2}) {
            serving = status;
            HttpProxyServer proxy = start(chained(tls, "pw"), "web=h2c://127.0.0.1:" + server("h2c") + " health_check:type=grpc" + TIMES);
            assertEquals(status == 1 ? "healthy" : "/failed_active_hc", ClusterHealthProbe.flags(proxy, "web"));
            assertEquals(status == 1 ? null : "NOT_SERVING", ClusterHealthProbe.lastFailure(proxy, "web", 0));
        }
        assertEquals(List.of("/grpc.health.v1.Health/Check", "/grpc.health.v1.Health/Check"), served);
        TestSupport.eventually("the connections end", () -> open.get() == 0);
    }

    /** A chained proxy of the test's own, over h2c. */
    private HttpProxyServer checkedThrough(H2TestOrigin proxy, String check) {
        closing.add(proxy);
        return start(new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return proxy.address();
            }

            @Override
            public boolean http2() {
                return true;
            }
        }, "web=http://server.test:80 health_check:" + check + TIMES);
    }

    /** A request, and a tunnel. */
    private static final String[] CHECKS = {"type=http,path=/up", "type=tcp"};

    /** A proxy that lets no stream open at first is waited for: its SETTINGS will say when. */
    @ParameterizedTest
    @ValueSource(ints = {0, 1})
    void aProxyThatAllowsNoStreamYetIsWaitedFor(int check) throws Exception {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        options.maxConcurrentStreams = 0;
        H2TestOrigin next = new H2TestOrigin(null, options, stream -> stream.respond(200, false));
        java.util.concurrent.CompletableFuture<Void> allowed = TestSupport.runAsync(() -> {
            TestSupport.eventually("a connection with its preface", () -> next.prefaces.get() == 1);
            H2TestOrigin.Conn conn = next.connections.getFirst();
            try {
                conn.settle(); // (It has read the SETTINGS that allow none.)
                options.maxConcurrentStreams = 1;
                conn.write(() -> conn.writer.writeSettings(java.util.Map.of(
                        io.github.mahmoudimus.http2.Http2Settings.MAX_CONCURRENT_STREAMS, 1L)));
            } catch (java.io.IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        });
        HttpProxyServer proxy = checkedThrough(next, CHECKS[check]);
        assertEquals("healthy", ClusterHealthProbe.flags(proxy, "web"), () -> ClusterHealthProbe.lastFailure(proxy, "web", 0));
        assertEquals(0, next.refused.get());
        allowed.get(20, java.util.concurrent.TimeUnit.SECONDS);
    }

    /** A proxy that goes away once it has taken the check's stream still answers it. */
    @ParameterizedTest
    @CsvSource({"0, 1, true", "1, 1, true", "0, 0, false", "1, 0, false"})
    void aProxyThatGoesAwayAnswersWhatItTook(int check, int last, boolean healthy) throws Exception {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        H2TestOrigin next = new H2TestOrigin(null, options, stream -> {
            stream.conn.write(() -> stream.conn.writer.writeGoAway(last, io.github.mahmoudimus.http2.ErrorCode.NO_ERROR, new byte[0]));
            if (!healthy) return;
            stream.conn.settle(); // (It has read the GOAWAY.)
            stream.respond(200, false);
        });
        HttpProxyServer proxy = checkedThrough(next, CHECKS[check]);
        assertEquals(healthy ? "healthy" : "/failed_active_hc", ClusterHealthProbe.flags(proxy, "web"),
                () -> ClusterHealthProbe.lastFailure(proxy, "web", 0));
        if (!healthy) assertTrue(ClusterHealthProbe.lastFailure(proxy, "web", 0).contains("GOAWAY"), ClusterHealthProbe.lastFailure(proxy, "web", 0));
    }

    /** What a proxy sends back is not said of the server: it may be the login that it was sent, and the admin listener shows it. */
    @ParameterizedTest
    @CsvSource({"type=http,/up, a malformed :status", "type=tcp,, no valid answer"})
    void nothingThatTheProxySendsIsShown(String type, String path, String why) throws Exception {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        HttpProxyServer proxy = checkedThrough(new H2TestOrigin(null, options,
                stream -> stream.trailers(":status", "2000 s3cret", "X-s3cret", "s3cret")), path == null ? type : type + ",path=" + path);
        assertEquals("/failed_active_hc", ClusterHealthProbe.flags(proxy, "web"));
        assertFalse(ClusterHealthProbe.lastFailure(proxy, "web", 0).contains("s3cret"), ClusterHealthProbe.lastFailure(proxy, "web", 0));
        assertTrue(ClusterHealthProbe.lastFailure(proxy, "web", 0).endsWith(why), ClusterHealthProbe.lastFailure(proxy, "web", 0));
    }

    /** The same where the proxy answers a gRPC check itself, in the tunnel: there is no TLS to the server. */
    @ParameterizedTest
    @CsvSource({"application/grpc, grpc-status 14", "text/s3cret, no gRPC content-type"})
    void nothingThatTheProxySaysForAGrpcServerIsShown(String type, String why) throws Exception {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        H2TestOrigin answers = new H2TestOrigin(null, options,
                stream -> stream.respond(200, true, "content-type", type, "grpc-status", "14", "grpc-message", "login s3cret"));
        closing.add(answers);
        HttpProxyServer proxy = start(chained(false, "pw"), "web=h2c://127.0.0.1:" + answers.address().getPort()
                + " health_check:type=grpc" + TIMES);
        assertEquals("/failed_active_hc", ClusterHealthProbe.flags(proxy, "web"));
        assertEquals(why, ClusterHealthProbe.lastFailure(proxy, "web", 0));
    }

    /** What the proxy or the server says still counts: a login that is refused, a server that is down. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void whatDoesNotGetThroughFails(boolean tls) throws Exception {
        String up = "https://127.0.0.1:" + server("https");
        HttpProxyServer refused = start(chained(tls, "s3cret"), "web=" + up + " health_check:type=http,path=/up" + TIMES);
        assertEquals("/failed_active_hc", ClusterHealthProbe.flags(refused, "web"));
        String why = ClusterHealthProbe.lastFailure(refused, "web", 0);
        assertTrue(why.contains("answered CONNECT with status 407"), why);
        assertFalse(why.contains("s3cret"));
        assertEquals(List.of(), served);
        try (java.net.Socket none = TestSupport.refusingPort()) {
            for (String scheme : List.of("http", "https", "h2c")) {
                HttpProxyServer down = start(chained(tls, "pw"), "web=" + scheme + "://127.0.0.1:" + none.getLocalPort()
                        + " health_check:type=http,path=/up" + TIMES);
                assertEquals("/failed_active_hc", ClusterHealthProbe.flags(down, "web"));
                String said = ClusterHealthProbe.lastFailure(down, "web", 0);
                assertTrue(said.contains("502"), said);
            }
        }
        TestSupport.eventually("the connections end", () -> open.get() == 0);
    }
}
