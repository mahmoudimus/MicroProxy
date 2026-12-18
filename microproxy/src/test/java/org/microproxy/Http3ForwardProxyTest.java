package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import io.github.mahmoudimus.http3.HeaderField;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.http.HttpRequest;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * A forward proxy serving HTTP/3 next to its TLS listener: proxy requests whose {@code :scheme}
 * and {@code :authority} name their targets, any authority (no 421), and proxy authentication
 * answered on the stream.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class Http3ForwardProxyTest {

    private final SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
    private HttpServer origin;
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() {
        if (proxy != null) proxy.abort();
        if (origin != null) origin.stop(0);
    }

    private HttpProxyServerBootstrap forwardProxy() {
        return TestBootstrap.bootstrap().withPort(0).withProxyAlias("fx").withSslContextSource(tls).withHttp3(true);
    }

    private H3TestClient client(String authority) throws Exception {
        H3TestClient.Options options = new H3TestClient.Options();
        options.authority = authority;
        InetSocketAddress address = new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        return H3TestClient.connect(address, "localhost", tls.getCertificate(), options);
    }

    private String originAuthority() {
        return "127.0.0.1:" + origin.getAddress().getPort();
    }

    @Test
    void proxyRequestsNameTheirTargetsWithSchemeAndAuthority() throws Exception {
        origin = TestSupport.origin(TestSupport.echo());
        List<String> seen = new CopyOnWriteArrayList<>();
        proxy = forwardProxy().withFiltersSource(new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext ctx) {
                seen.add(originalRequest.method() + " " + originalRequest.uri() + " " + ctx.getHttpVersion());
                return null;
            }
        }).start();
        try (H3TestClient client = client(originAuthority())) {
            List<HeaderField> head = List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "http"),
                    new HeaderField(":authority", originAuthority()), new HeaderField(":path", "/hello?x=1"));
            H3TestClient.Response r = client.readResponse(client.send(head, true));
            assertEquals(200, r.status());
            assertEquals("/hello?x=1", TestSupport.echoedUri(r.text()));
            assertEquals(List.of(originAuthority()), TestSupport.echoedHeader(r.text(), "host"));
            assertTrue(TestSupport.echoedHeader(r.text(), "via").getFirst().startsWith("3 fx"), r.text());
            assertNull(r.header("alt-svc"), "a forward proxy advertises nothing for its servers");
            assertEquals(List.of("GET http://" + originAuthority() + "/hello?x=1 HTTP/3.0"), seen);

            io.github.mahmoudimus.http3.Http3Settings settings = client.serverSettings();
            assertTrue(settings.enableConnectProtocol(), "SETTINGS_ENABLE_CONNECT_PROTOCOL");
            assertTrue(settings.h3Datagram(), "SETTINGS_H3_DATAGRAM");
            assertTrue(client.quic.maxDatagramSize() > 0, "the max_datagram_frame_size transport parameter");
        }
    }

    @Test
    void everyAuthorityIsServedWithout421() throws Exception {
        origin = TestSupport.origin(TestSupport.echo());
        proxy = forwardProxy().start();
        // The connection's SNI and :authority of the first request name the proxy; later ones other servers.
        try (H3TestClient client = client("localhost:" + proxy.getListenAddress().getPort())) {
            for (String authority : List.of(originAuthority(), "localhost:" + origin.getAddress().getPort())) {
                List<HeaderField> head = List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "http"),
                        new HeaderField(":authority", authority), new HeaderField(":path", "/"));
                H3TestClient.Response r = client.readResponse(client.send(head, true));
                assertEquals(200, r.status(), authority);
                assertEquals(List.of(authority), TestSupport.echoedHeader(r.text(), "host"));
            }
        }
    }

    @Test
    void proxyAuthenticationIsAskedForOnTheStream() throws Exception {
        origin = TestSupport.origin(TestSupport.echo());
        proxy = forwardProxy().withProxyAuthenticator(new ProxyAuthenticator() {
            @Override
            public boolean authenticate(String userName, String password) {
                return "user".equals(userName) && "secret".equals(password);
            }

            @Override
            public String getRealm() {
                return "h3";
            }
        }).start();
        try (H3TestClient client = client(originAuthority())) {
            List<HeaderField> head = List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "http"),
                    new HeaderField(":authority", originAuthority()), new HeaderField(":path", "/"));
            H3TestClient.Response refused = client.readResponse(client.send(head, true));
            assertEquals(407, refused.status());
            assertEquals("Basic realm=\"h3\"", refused.header("proxy-authenticate"));

            String credentials = "Basic " + Base64.getEncoder().encodeToString("user:secret".getBytes(StandardCharsets.UTF_8));
            List<HeaderField> authorized = new java.util.ArrayList<>(head);
            authorized.add(new HeaderField("proxy-authorization", credentials));
            H3TestClient.Response r = client.readResponse(client.send(authorized, true));
            assertEquals(200, r.status());
            assertEquals(List.of(), TestSupport.echoedHeader(r.text(), "proxy-authorization"),
                    "the proxy's credentials go no further");
            // Each stream authenticates on its own: the next one without credentials is refused again.
            assertEquals(407, client.readResponse(client.send(head, true)).status());
        }
    }

    /**
     * The bytes of a stream refused before it is served (its head too large) are told to trackers
     * as that stream's, no one's, though bob's stream went before it on the connection.
     */
    @Test
    void aRefusedStreamsBytesAreItsOwn() throws Exception {
        origin = TestSupport.origin(TestSupport.echo());
        List<String> sent = new CopyOnWriteArrayList<>();
        java.util.concurrent.atomic.AtomicInteger recorded = new java.util.concurrent.atomic.AtomicInteger();
        proxy = forwardProxy().withMaxHeaderSize(2048).withMaxInitialLineLength(1024)
                .plusActivityTracker(new ActivityTrackerAdapter() {
                    @Override
                    public void bytesSentToClient(FlowContext flowContext, int numberOfBytes) {
                        sent.add(String.valueOf(flowContext.getClientDetails().getUserName()));
                    }

                    @Override
                    public void flowEnded(FlowRecord record) {
                        recorded.incrementAndGet();
                    }
                })
                .withProxyAuthenticator(org.microproxy.extras.BasicCredentials.parse("t", List.of("bob:pw"))).start();
        H3TestClient.Options options = new H3TestClient.Options();
        options.authority = originAuthority();
        options.obeyFieldSectionSize = false;
        InetSocketAddress address = new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        try (H3TestClient client = H3TestClient.connect(address, "localhost", tls.getCertificate(), options)) {
            String bob = "Basic " + Base64.getEncoder().encodeToString("bob:pw".getBytes(StandardCharsets.UTF_8));
            List<HeaderField> head = List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "http"),
                    new HeaderField(":authority", originAuthority()), new HeaderField(":path", "/"),
                    new HeaderField("proxy-authorization", bob));
            assertEquals(200, client.readResponse(client.send(head, true)).status());
            // (Recorded once all its bytes were told.)
            TestSupport.eventually("bob's record", () -> recorded.get() == 1);
            assertTrue(sent.contains("bob"), "bob's bytes: " + sent);
            sent.clear();
            List<HeaderField> big = new java.util.ArrayList<>(head);
            big.add(new HeaderField("x-big", "v".repeat(5000)));
            assertEquals(431, client.readResponse(client.send(big, true)).status());
        }
        assertTrue(!sent.isEmpty() && sent.stream().allMatch("null"::equals), "the refusal's bytes: " + sent);
    }

    /** A malformed stream after bob's (no {@code :method}), reset unread, is told to trackers as no one's. */
    @Test
    void aMalformedStreamAfterBobsIsNoOnes() throws Exception {
        origin = TestSupport.origin(TestSupport.echo());
        List<String> caught = new CopyOnWriteArrayList<>();
        proxy = forwardProxy()
                .plusActivityTracker(new ActivityTrackerAdapter() {
                    @Override
                    public void connectionExceptionCaught(FlowContext flowContext, Throwable cause) {
                        if (flowContext.getStreamId() != 0 || flowContext.getConnectionContext() != flowContext) {
                            caught.add(String.valueOf(flowContext.getClientDetails().getUserName()));
                        }
                    }
                })
                .withProxyAuthenticator(org.microproxy.extras.BasicCredentials.parse("t", List.of("bob:pw"))).start();
        H3TestClient.Options options = new H3TestClient.Options();
        options.authority = originAuthority();
        InetSocketAddress address = new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        try (H3TestClient client = H3TestClient.connect(address, "localhost", tls.getCertificate(), options)) {
            String bob = "Basic " + Base64.getEncoder().encodeToString("bob:pw".getBytes(StandardCharsets.UTF_8));
            List<HeaderField> head = List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "http"),
                    new HeaderField(":authority", originAuthority()), new HeaderField(":path", "/"),
                    new HeaderField("proxy-authorization", bob));
            assertEquals(200, client.readResponse(client.send(head, true)).status());
            client.send(List.of(new HeaderField(":scheme", "http"), new HeaderField(":authority", originAuthority()),
                    new HeaderField(":path", "/")), true);
            TestSupport.eventually("the malformed stream told", () -> !caught.isEmpty());
        }
        assertEquals(List.of("null"), caught);
    }

    @Test
    void aCredentialsBindingIsJudgedOnTheStream() throws Exception {
        origin = TestSupport.origin(TestSupport.echo());
        int port = origin.getAddress().getPort();
        proxy = forwardProxy().withMetrics(true).withTrustedProxies("127.0.0.1").withProxyAuthenticator(
                org.microproxy.extras.BasicCredentials.parse("test", List.of("alice:pw source=10.0.0.0/8 upstream=127.0.0.1/32 ports=" + port,
                        "bob:pw upstream=203.0.113.0/24"))).start();
        try (H3TestClient client = client(originAuthority())) {
            List<HeaderField> head = new java.util.ArrayList<>(List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "http"),
                    new HeaderField(":authority", originAuthority()), new HeaderField(":path", "/")));
            String alice = "Basic " + Base64.getEncoder().encodeToString("alice:pw".getBytes(StandardCharsets.UTF_8));
            String bob = "Basic " + Base64.getEncoder().encodeToString("bob:pw".getBytes(StandardCharsets.UTF_8));
            java.util.function.BiFunction<String, String, List<HeaderField>> as = (credentials, forwardedFor) -> {
                List<HeaderField> h = new java.util.ArrayList<>(head);
                h.add(new HeaderField("proxy-authorization", credentials));
                if (forwardedFor != null) h.add(new HeaderField("x-forwarded-for", forwardedFor));
                return h;
            };
            // the source is the client a trusted hop's header names, for each stream
            assertEquals(200, client.readResponse(client.send(as.apply(alice, "10.1.2.3"), true)).status());
            assertEquals(403, client.readResponse(client.send(as.apply(alice, "203.0.113.9"), true)).status());
            assertEquals(403, client.readResponse(client.send(as.apply(alice, null), true)).status());
            // the upstream is another's: refused for bob, wherever he comes from
            assertEquals(403, client.readResponse(client.send(as.apply(bob, null), true)).status());
        }
        assertEquals(2, MetricsAssertions.value(proxy.getStats(), "destination.denied.credential_source"));
        assertEquals(1, MetricsAssertions.value(proxy.getStats(), "destination.denied.credential_upstream"));
    }

    @Test
    void aForwardProxyServesHttp3OnlyNextToItsTlsListener() {
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> TestBootstrap.bootstrap().withPort(0).withHttp3(true).start());
        assertTrue(e.getMessage().contains("TLS listener"), e.getMessage());
        assertFalse(e.getMessage().isEmpty());
    }

    @Test
    void anyPortIsOneFreeOnUdpToo() throws Exception {
        // withPort(0) takes a free TCP port and the same number on UDP for HTTP/3, which may be
        // taken: with a thousand UDP ports held, some of thirty proxies' first picks are, and each
        // must start on another
        java.util.List<java.net.DatagramSocket> held = new java.util.ArrayList<>();
        java.util.List<HttpProxyServer> proxies = new java.util.ArrayList<>();
        try {
            for (int i = 0; i < 1000; i++) held.add(new java.net.DatagramSocket(new InetSocketAddress(TestSupport.LOOPBACK, 0)));
            for (int i = 0; i < 30; i++) {
                HttpProxyServer p = forwardProxy().start();
                proxies.add(p);
                assertTrue(p.getListenAddress().getPort() > 0);
            }
        } finally {
            for (HttpProxyServer p : proxies) p.abort();
            for (java.net.DatagramSocket d : held) d.close();
        }
    }
}
