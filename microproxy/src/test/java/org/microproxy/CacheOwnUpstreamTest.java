package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.microproxy.cache.HttpCache;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * A response that a filter had come from somewhere of the exchange's own is not kept for others who ask
 * for the URL. Requests with {@code X-Mine} are treated so; the others get the public server.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class CacheOwnUpstreamTest {

    private static final CertificateAuthority ORIGIN_CA = CertificateAuthority.generate("Own Origin CA");
    private static final CertificateAuthority PROXY_CA = CertificateAuthority.generate("Own Proxy CA");

    private final List<AutoCloseable> closing = new ArrayList<>();
    private final HttpCache cache = HttpCache.builder().build();
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closing) c.close();
    }

    private enum What { ADDRESS, PATH, HOST }

    private int server(String name) {
        com.sun.net.httpserver.HttpServer s = TestSupport.origin(exchange -> {
            exchange.getResponseHeaders().set("Cache-Control", "public, max-age=600");
            TestSupport.fixed(200, name + " " + exchange.getRequestURI() + " " + exchange.getRequestHeaders().getFirst("Host"))
                    .handle(exchange);
        });
        closing.add(() -> s.stop(0));
        return s.getAddress().getPort();
    }

    private String get(String url, String... lines) throws IOException {
        return exchange(url, lines).body();
    }

    private RawProxyClient.Response exchange(String url, String... lines) throws IOException {
        StringBuilder b = new StringBuilder("GET ").append(url).append(" HTTP/1.1\r\nHost: ")
                .append(java.net.URI.create(url).getAuthority()).append("\r\n");
        for (String line : lines) b.append(line).append("\r\n");
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            return RawProxyClient.exchange(s, b.append("\r\n").toString());
        }
    }

    @ParameterizedTest
    @EnumSource(What.class)
    void whatAFilterSentElsewhereIsNotKept(What what) throws Exception {
        int open = server("public");
        int own = server("own");
        proxy = TestBootstrap.bootstrap().withPort(0).withHttpCache(cache).withSharedServerConnectionPool(true)
                .withServerResolver((host, port) -> new InetSocketAddress(TestSupport.LOOPBACK, port))
                .withFiltersSource((original, flow) -> original.headers().get("X-Mine") == null ? null : new HttpFilters() {
                    @Override
                    public InetSocketAddress proxyToServerResolutionStarted(String server) {
                        return what == What.ADDRESS ? new InetSocketAddress(TestSupport.LOOPBACK, own) : null;
                    }

                    @Override
                    public HttpResponse proxyToServerRequest(HttpObject o) {
                        if (!(o instanceof HttpRequest r)) return null;
                        if (what == What.PATH) r.setUri("/mine");
                        if (what == What.HOST) r.headers().set("Host", "mine.test");
                        return null;
                    }
                }).start();
        String url = "http://shop.test:" + open + "/page";
        String expected = switch (what) {
            case ADDRESS -> "own /page shop.test:" + open;
            case PATH -> "public /mine shop.test:" + open;
            case HOST -> "public /page mine.test";
        };
        assertEquals(expected, get(url, "X-Mine: 1"));
        assertEquals(0, cache.stats().stores());
        // (Another client may get the connection to that address from the pool: that is not kept either.)
        TestSupport.eventually("the connection is idle", () -> proxy.getServerConnectionPoolMetrics().idleConnections() == 1);
        get(url);
        String kept = cache.store().get(url).isEmpty() ? null : new String(cache.store().get(url).getFirst().body());
        assertTrue(kept == null || kept.equals("public /page shop.test:" + open), "kept: " + kept);
    }

    /** A TLS identity of the exchange's own: another certificate, of another virtual server perhaps. */
    @Test
    void whatAnotherTlsIdentityAnsweredIsNotKept() throws Exception {
        com.sun.net.httpserver.HttpsServer s = TestSupport.httpsOrigin(ORIGIN_CA.serverContext("shop.test", "own.test"), exchange -> {
            exchange.getResponseHeaders().set("Cache-Control", "public, max-age=600");
            TestSupport.fixed(200, "page").handle(exchange);
        });
        closing.add(() -> s.stop(0));
        proxy = TestBootstrap.bootstrap().withPort(0).withHttpCache(cache)
                .withServerResolver((host, port) -> new InetSocketAddress(TestSupport.LOOPBACK, port))
                .withManInTheMiddle(new CertificateAuthorityMitmManager(PROXY_CA, ORIGIN_CA.clientContext()))
                .withFiltersSource((original, flow) -> original.headers().get("X-Mine") == null ? null : new HttpFilters() {
                    @Override
                    public TlsServerIdentity proxyToServerTlsIdentity(String server) {
                        return TlsServerIdentity.of("own.test");
                    }
                }).start();
        String url = "https://shop.test:" + s.getAddress().getPort() + "/page";
        assertEquals("page", get(url, "X-Mine: 1"));
        assertEquals(0, cache.stats().stores());
        assertEquals("page", get(url));
        assertEquals(1, cache.stats().stores());
    }

    /** HTTP/2 and HTTP/3 share a connection between clients: what it answers comes from the address a filter chose. */
    @Test
    void aSharedConnectionToAChosenAddressKeepsNothing() throws Exception {
        H2TestOrigin origin = new H2TestOrigin(ORIGIN_CA.serverContext("shop.test"), stream ->
                stream.respond(200, true, "cache-control", "public, max-age=600"));
        closing.add(origin);
        proxy = TestBootstrap.bootstrap().withPort(0).withHttpCache(cache).withSharedServerConnectionPool(true)
                .withPoolSharedMitmConnections(true)
                .withServerResolver((host, port) -> new InetSocketAddress(TestSupport.LOOPBACK, port))
                .withManInTheMiddle(new CertificateAuthorityMitmManager(PROXY_CA, ORIGIN_CA.clientContext()))
                .withFiltersSource((original, flow) -> original.headers().get("X-Mine") == null ? null : new HttpFilters() {
                    @Override
                    public InetSocketAddress proxyToServerResolutionStarted(String server) {
                        return new InetSocketAddress(TestSupport.LOOPBACK, origin.port());
                    }
                }).start();
        String url = "https://shop.test:" + origin.port() + "/page";
        assertEquals(200, exchange(url, "X-Mine: 1").status());
        assertEquals(200, exchange(url).status());
        assertEquals(1, origin.accepts.get(), "one connection");
        assertEquals(0, cache.stats().stores());
    }

    /**
     * The page is stored, and must be asked for again. The request then goes to a server of its own, which
     * says 304 to whatever it is asked: the stored page is not its answer.
     */
    @ParameterizedTest
    @EnumSource(What.class)
    void anotherServersNotModifiedDoesNotBringTheStoredPage(What what) throws Exception {
        List<String> asked = new java.util.concurrent.CopyOnWriteArrayList<>();
        TestSupport.RawHandler answers = s -> {
            String head;
            while ((head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")).endsWith("\r\n\r\n")) {
                if (head.contains("X-Mine")) {
                    asked.add(head);
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 304 Not Modified\r\nETag: \"1\"\r\n\r\n");
                } else {
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nCache-Control: max-age=0\r\nETag: \"1\"\r\n"
                            + "Content-Length: 4\r\n\r\npage");
                }
            }
        };
        TestSupport.RawServer open = TestSupport.rawServer(answers);
        TestSupport.RawServer own = TestSupport.rawServer(answers);
        closing.add(open);
        closing.add(own);
        proxy = TestBootstrap.bootstrap().withPort(0).withHttpCache(cache)
                .withServerResolver((host, port) -> new InetSocketAddress(TestSupport.LOOPBACK, port))
                .withFiltersSource((original, flow) -> original.headers().get("X-Mine") == null ? null : new HttpFilters() {
                    @Override
                    public InetSocketAddress proxyToServerResolutionStarted(String server) {
                        return what == What.ADDRESS ? own.address() : null;
                    }

                    @Override
                    public HttpResponse proxyToServerRequest(HttpObject o) {
                        if (!(o instanceof HttpRequest r)) return null;
                        if (what == What.PATH) r.setUri("/mine");
                        if (what == What.HOST) r.headers().set("Host", "mine.test");
                        return null;
                    }
                }).start();
        String url = "http://shop.test:" + open.port() + "/page";
        assertEquals("page", get(url));
        assertEquals(1, cache.stats().stores());
        RawProxyClient.Response r = exchange(url, "X-Mine: 1", "Connection: close");
        assertEquals("", r.body());
        assertEquals(304, r.status());
        assertTrue(!asked.getFirst().contains("If-None-Match"), asked.getFirst());
        exchange(url, "X-Mine: 1", "If-None-Match: \"mine\"", "Connection: close");
        assertTrue(asked.getLast().contains("If-None-Match: \"mine\""), "the client's own stays: " + asked.getLast());
        assertEquals("page", get(url), "and the stored page is as it was");
    }
}
