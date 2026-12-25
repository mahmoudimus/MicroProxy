package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.client;
import static org.microproxy.TestSupport.echo;
import static org.microproxy.TestSupport.get;
import static org.microproxy.TestSupport.url;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsServer;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

class SharedConnectionPoolTest {

    private HttpServer origin;
    private HttpProxyServer proxy;
    private final AtomicInteger serverConnections = new AtomicInteger();

    @BeforeEach
    void setUp() {
        origin = TestSupport.origin(echo());
        origin.createContext("/slow", exchange -> {
            try {
                Thread.sleep(1500);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            TestSupport.fixed(200, "slow").handle(exchange);
        });
    }

    @AfterEach
    void tearDown() {
        if (proxy != null) proxy.abort();
        origin.stop(0);
    }

    private HttpProxyServerBootstrap bootstrap() {
        return TestBootstrap.bootstrap().withPort(0).plusActivityTracker(new ActivityTrackerAdapter() {
            @Override
            public void serverConnected(FullFlowContext ctx, InetSocketAddress address) {
                serverConnections.incrementAndGet();
            }
        });
    }

    @Test
    void separateClientsShareOneServerConnection() {
        proxy = bootstrap().withSharedServerConnectionPool(true).start();
        for (int i = 0; i < 3; i++) {
            // A new HttpClient per request means a new client connection each time.
            assertEquals(200, get(client(proxy), url(origin, "/c" + i)).statusCode());
            awaitReturned(i + 1);
        }
        assertEquals(1, serverConnections.get());
        PoolMetrics metrics = proxy.getServerConnectionPoolMetrics();
        assertEquals(1, metrics.totalConnections());
        assertEquals(1, metrics.idleConnections());
        assertEquals(3, metrics.borrowCount());
        assertEquals(3, metrics.returnCount());
    }

    /**
     * An HTTP/2 client's request gives its server connection back to the pool as it ends. The
     * client then leaves while another client's request is on that connection: that request must
     * get its whole response.
     */
    @Test
    void anHttp2ClientThatLeavesDoesNotCloseAConnectionItGaveBack() throws Exception {
        CountDownLatch headSent = new CountDownLatch(1);
        CountDownLatch finish = new CountDownLatch(1);
        AtomicInteger accepted = new AtomicInteger();
        try (TestSupport.RawServer server = TestSupport.rawServer(socket -> {
            accepted.incrementAndGet();
            var in = socket.getInputStream();
            String head;
            while (!(head = TestSupport.readUntil(in, "\r\n\r\n")).isEmpty()) {
                TestSupport.write(socket.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n");
                if (head.startsWith("GET /held ")) {
                    headSent.countDown();
                    try {
                        TestSupport.await(finish, 30, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
                TestSupport.write(socket.getOutputStream(), "body");
            }
        })) {
            proxy = bootstrap().withSharedServerConnectionPool(true).withHttp2Cleartext(true)
                    .withName("edge").withMetrics(true).start();
            String authority = "127.0.0.1:" + server.port();
            try (H2TestClient leaving = H2TestClient.cleartext(proxy.getListenAddress(), authority).handshake();
                    Socket staying = RawProxyClient.open(proxy.getListenAddress())) {
                leaving.get(1, "/first");
                assertEquals("body", leaving.response(1).text());
                TestSupport.write(staying.getOutputStream(),
                        "GET http://" + authority + "/held HTTP/1.1\r\nHost: " + authority + "\r\n\r\n");
                assertTrue(headSent.await(10, TimeUnit.SECONDS));
                assertEquals(1, accepted.get(), "the second client's request is on the connection the first gave back");
                leaving.close();
                awaitClients(1);
                finish.countDown();
                staying.setSoTimeout(10_000);
                assertEquals("body", RawProxyClient.read(staying.getInputStream(), false).body());
            }
        } finally {
            finish.countDown();
        }
    }

    @Test
    void anHttp2ClientsConnectionStaysPooledWhenItLeaves() throws Exception {
        proxy = bootstrap().withSharedServerConnectionPool(true).withHttp2Cleartext(true)
                    .withName("edge").withMetrics(true).start();
        for (int i = 0; i < 3; i++) {
            try (H2TestClient h2 = H2TestClient.cleartext(proxy.getListenAddress(),
                    "127.0.0.1:" + origin.getAddress().getPort()).handshake()) {
                h2.get(1, "/c" + i);
                assertEquals(200, h2.response(1).status());
            }
            awaitClients(0);
        }
        assertEquals(1, serverConnections.get());
        PoolMetrics metrics = proxy.getServerConnectionPoolMetrics();
        assertEquals(1, metrics.totalConnections());
        assertEquals(1, metrics.idleConnections());
    }

    /**
     * Waits until {@code n} connections in all went back to the pool: one goes back once its
     * response is written, which may be after the client read it, and the next client is to find
     * it there.
     */
    private void awaitReturned(long n) {
        TestSupport.eventually(n + " connections given back",
                () -> proxy.getServerConnectionPoolMetrics().returnCount() == n);
    }

    /** Waits until the proxy is done with every client connection but {@code n}. */
    private void awaitClients(int n) {
        TestSupport.eventually(n + " client connections",
                () -> MetricsAssertions.value(proxy.getStats(), "http.edge.downstream_cx_active") == n);
    }

    @Test
    void withoutThePoolEachClientConnects() {
        proxy = bootstrap().start();
        for (int i = 0; i < 3; i++) {
            assertEquals(200, get(client(proxy), url(origin, "/c" + i)).statusCode());
        }
        assertEquals(3, serverConnections.get());
        assertNull(proxy.getServerConnectionPoolMetrics());
    }

    @Test
    void perHostLimitMakesRequestsWaitThenFailWith503() throws Exception {
        proxy = bootstrap().withSharedServerConnectionPool(true).withMaxConnectionsPerHost(1)
                .withConnectTimeout(100).start();
        List<CompletableFuture<HttpResponse<String>>> futures = new ArrayList<>();
        for (int i = 0; i < 2; i++) {
            futures.add(client(proxy).sendAsync(HttpRequest.newBuilder(URI.create(url(origin, "/slow"))).build(),
                    HttpResponse.BodyHandlers.ofString()));
            Thread.sleep(100);
        }
        // The second request waits about a second (minimum lease wait) for the only connection,
        // which is busy for 1.5 s, and gives up.
        assertEquals(200, futures.get(0).get().statusCode());
        assertEquals(503, futures.get(1).get().statusCode());
        assertEquals(1, serverConnections.get());
    }

    @Test
    void waitingRequestGetsTheReturnedConnection() throws Exception {
        proxy = bootstrap().withSharedServerConnectionPool(true).withMaxConnections(1)
                .withConnectTimeout(5000).start();
        List<CompletableFuture<HttpResponse<String>>> futures = new ArrayList<>();
        for (int i = 0; i < 2; i++) {
            futures.add(client(proxy).sendAsync(HttpRequest.newBuilder(URI.create(url(origin, "/slow"))).build(),
                    HttpResponse.BodyHandlers.ofString()));
        }
        for (var f : futures) {
            assertEquals(200, f.get().statusCode());
        }
        assertEquals(1, serverConnections.get());
    }

    @Test
    void idleConnectionsAreEvicted() throws Exception {
        proxy = bootstrap().withSharedServerConnectionPool(true).withPoolIdleTimeout(Duration.ofMillis(200)).start();
        assertEquals(200, get(client(proxy), url(origin, "/")).statusCode());
        Thread.sleep(800);
        PoolMetrics metrics = proxy.getServerConnectionPoolMetrics();
        assertEquals(0, metrics.totalConnections());
        assertTrue(metrics.evictionCount() >= 1);
        assertEquals(200, get(client(proxy), url(origin, "/")).statusCode());
        assertEquals(2, serverConnections.get());
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void staleIdleConnectionIsReplacedTransparently(boolean whenUsedAgain) throws Exception {
        AtomicInteger stale = new AtomicInteger();
        try (TestSupport.RawServer closing = TestSupport.rawServer(socket -> {
            TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n");
            TestSupport.write(socket.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            // claims keep-alive, then closes: at once, or as the next request is there already
            if (whenUsedAgain && TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n").endsWith("\r\n\r\n")) {
                stale.incrementAndGet();
            }
        })) {
            proxy = bootstrap().withSharedServerConnectionPool(true).start();
            for (int i = 0; i < 3; i++) {
                assertEquals("ok", get(client(proxy), "http://127.0.0.1:" + closing.port() + "/").body());
                // (Given back once its response is written, which may be after the client read it:
                // idle in the pool for the next request, or closed already as the server left.)
                TestSupport.eventually("the connection given back",
                        () -> proxy.getServerConnectionPoolMetrics().activeConnections() == 0);
            }
            assertEquals(whenUsedAgain ? 2 : 0, stale.get(), "requests sent on a stale connection first");
            assertEquals(3, serverConnections.get(), "one that answered for each");
        }
    }

    @Test
    void interceptedRequestsShareUpstreamTlsConnections() throws Exception {
        CertificateAuthority originCa = CertificateAuthority.generate("Pool Origin CA");
        CertificateAuthority proxyCa = CertificateAuthority.generate("Pool Proxy CA");
        HttpsServer secure = TestSupport.httpsOrigin(originCa.serverContext("127.0.0.1"), echo());
        try {
            proxy = bootstrap().withSharedServerConnectionPool(true)
                    .withPoolSharedMitmConnections(true).withPoolPerRequestInMitm(true)
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                    .start();
            for (int i = 0; i < 3; i++) {
                try (HttpClient c = client(proxy, proxyCa.clientContext())) {
                    assertEquals(200, get(c, url(secure, "/m" + i)).statusCode());
                }
                // (Back in the pool, idle, for the next session: given back once its response is
                // written, which may be after the client read it.)
                TestSupport.eventually("the connection idle in the pool",
                        () -> proxy.getServerConnectionPoolMetrics().idleConnections() == 1);
            }
            assertEquals(1, serverConnections.get(), "one upstream TLS connection for all intercepted sessions");
        } finally {
            secure.stop(0);
        }
    }

    @Test
    void sessionHeldMitmConnectionIsReturnedWhenTheClientLeaves() throws Exception {
        CertificateAuthority originCa = CertificateAuthority.generate("Pool Origin CA");
        CertificateAuthority proxyCa = CertificateAuthority.generate("Pool Proxy CA");
        HttpsServer secure = TestSupport.httpsOrigin(originCa.serverContext("127.0.0.1"), echo());
        try {
            proxy = bootstrap().withSharedServerConnectionPool(true).withPoolSharedMitmConnections(true)
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                    .start();
            for (int i = 0; i < 2; i++) {
                try (HttpClient c = client(proxy, proxyCa.clientContext())) {
                    assertEquals(200, get(c, url(secure, "/s" + i)).statusCode());
                    assertEquals(200, get(c, url(secure, "/t" + i)).statusCode());
                    // (The exchange before is over once the next is answered: not given back after it.)
                    assertEquals(200, get(c, url(secure, "/u" + i)).statusCode());
                    PoolMetrics held = proxy.getServerConnectionPoolMetrics();
                    assertEquals(1, held.activeConnections(), "the client's, between its requests too");
                    assertEquals(i + 1, held.borrowCount());
                    assertEquals(i, held.returnCount(), "not given back while the client is there");
                }
                // The proxy notices the client closed and returns the connection.
                TestSupport.eventually("the connection idle in the pool",
                        () -> proxy.getServerConnectionPoolMetrics().idleConnections() == 1);
                // (Not for each request: it was the client's until then.)
                PoolMetrics metrics = proxy.getServerConnectionPoolMetrics();
                assertEquals(i + 1, metrics.borrowCount(), "borrowed once for each client");
                assertEquals(i + 1, metrics.returnCount());
            }
            assertEquals(1, serverConnections.get());
        } finally {
            secure.stop(0);
        }
    }

    private static HttpProxyServer countingUpstream(AtomicInteger requests) {
        return TestBootstrap.bootstrap().withPort(0).plusActivityTracker(new ActivityTrackerAdapter() {
            @Override
            public void requestReceivedFromClient(FlowContext ctx, org.microproxy.http.HttpRequest request) {
                requests.incrementAndGet();
            }
        }).start();
    }

    /** Routes /a and /b through two upstream proxies and everything else directly. */
    private static ChainedProxyManager routeByPath(HttpProxyServer upstreamA, HttpProxyServer upstreamB) {
        return (request, chainedProxies, clientDetails) -> {
            String path = URI.create(request.uri()).getPath();
            HttpProxyServer upstream = path.startsWith("/a") ? upstreamA : path.startsWith("/b") ? upstreamB : null;
            chainedProxies.add(upstream == null ? ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION
                    : new ChainedProxyAdapter() {
                        @Override
                        public InetSocketAddress getChainedProxyAddress() {
                            return upstream.getListenAddress();
                        }
                    });
        };
    }

    @Test
    void connectionsAreNotSharedAcrossRoutes() {
        AtomicInteger viaA = new AtomicInteger();
        AtomicInteger viaB = new AtomicInteger();
        HttpProxyServer upstreamA = countingUpstream(viaA);
        HttpProxyServer upstreamB = countingUpstream(viaB);
        try {
            proxy = bootstrap().withSharedServerConnectionPool(true)
                    .withChainProxyManager(routeByPath(upstreamA, upstreamB)).start();
            long requests = 0;
            for (int round = 0; round < 2; round++) {
                for (String path : List.of("/a", "/b", "/direct")) {
                    assertEquals(200, get(client(proxy), url(origin, path + round)).statusCode());
                    awaitReturned(++requests);
                }
            }
            assertEquals(2, viaA.get(), "only /a goes through upstream A");
            assertEquals(2, viaB.get(), "only /b goes through upstream B");
            // One connection per route (upstream A, upstream B, direct), each reused in round two.
            assertEquals(3, serverConnections.get());
            PoolMetrics metrics = proxy.getServerConnectionPoolMetrics();
            assertEquals(3, metrics.totalConnections());
            assertEquals(3, metrics.idleConnections());
            assertEquals(6, metrics.borrowCount());
        } finally {
            upstreamA.abort();
            upstreamB.abort();
        }
    }

    @Test
    void stopClosesPooledConnections() throws Exception {
        CountDownLatch serverSawClose = new CountDownLatch(1);
        try (TestSupport.RawServer keepAlive = TestSupport.rawServer(socket -> {
            var in = socket.getInputStream();
            while (!TestSupport.readUntil(in, "\r\n\r\n").isEmpty()) {
                TestSupport.write(socket.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
            serverSawClose.countDown();
        })) {
            proxy = bootstrap().withSharedServerConnectionPool(true).start();
            assertEquals("ok", get(client(proxy), "http://127.0.0.1:" + keepAlive.port() + "/").body());
            // The connection goes back to the pool just after the response is relayed.
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (proxy.getServerConnectionPoolMetrics().idleConnections() == 0 && System.nanoTime() < deadline) {
                Thread.sleep(5);
            }
            assertEquals(1, proxy.getServerConnectionPoolMetrics().idleConnections());
            assertEquals(1, serverSawClose.getCount(), "the pooled connection stays open while the proxy runs");

            proxy.stop();
            assertTrue(serverSawClose.await(5, TimeUnit.SECONDS), "stopping closes the pooled connection");
            assertEquals(0, proxy.getServerConnectionPoolMetrics().totalConnections());
        }
    }
}
