package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.microproxy.extras.ExternalAuthorization;
import org.microproxy.extras.LocalRateLimiter;

/**
 * The client address a trusted hop's {@code X-Forwarded-For} or {@code Forwarded} gives, and where it
 * is seen: filters and trackers (as {@link FlowContext#getClientAddress()}), the access log, rate
 * limiters and external authorization. {@link FlowContext#getDirectClientAddress()} stays the TCP
 * peer, and an untrusted peer's headers are never read.
 */
class ClientAddressProxyTest {

    private HttpServer origin;
    private HttpProxyServer proxy;
    private final List<String> seen = new CopyOnWriteArrayList<>();

    @BeforeEach
    void startOrigin() {
        origin = TestSupport.origin(TestSupport.echo());
    }

    @AfterEach
    void tearDown() {
        if (proxy != null) proxy.abort();
        origin.stop(0);
    }

    private String url() {
        return "http://127.0.0.1:" + origin.getAddress().getPort() + "/";
    }

    /** Records the client as each request's filters see it. */
    private HttpProxyServerBootstrap recording(String... trusted) {
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withMetrics(true)
                .withFiltersSource((request, ctx) -> {
                    seen.add(format(ctx.getClientAddress()) + " via " + format(ctx.getDirectClientAddress()) + " conn "
                            + format(ctx.getClientDetails().getClientAddress()));
                    return null;
                });
        return trusted.length == 0 ? b : b.withTrustedProxies(trusted);
    }

    private static String format(InetSocketAddress a) {
        return a.getAddress().getHostAddress() + (a.getPort() == 0 ? "" : ":*");
    }

    private int get(String... headers) throws Exception {
        StringBuilder b = new StringBuilder("GET ").append(url()).append(" HTTP/1.1\r\nHost: x\r\nConnection: close\r\n");
        for (String h : headers) b.append(h).append("\r\n");
        String raw = TestSupport.rawExchange(proxy.getListenAddress(), b.append("\r\n").toString());
        return Integer.parseInt(raw.substring(9, 12));
    }

    @Test
    void filtersSeeTheDerivedClientAndTheDirectPeer() throws Exception {
        proxy = recording("127.0.0.1").start();
        assertEquals(200, get("X-Forwarded-For: 203.0.113.9, 127.0.0.1"));
        assertEquals(200, get());
        // A Forwarded the client wrote is not what this proxy's hops write.
        assertEquals(200, get("Forwarded: for=198.51.100.9"));
        // The client address is the hop's claim; the direct address is the TCP peer; the connection's own details are unchanged.
        assertEquals(List.of("203.0.113.9 via 127.0.0.1:* conn 127.0.0.1:*", "127.0.0.1:* via 127.0.0.1:* conn 127.0.0.1:*",
                "127.0.0.1:* via 127.0.0.1:* conn 127.0.0.1:*"), seen);
        // For hops that write Forwarded (RFC 7239), with the port and IPv6 as it writes them.
        seen.clear();
        proxy.abort();
        proxy = recording("127.0.0.1").withTrustedProxyHeader("forwarded").start();
        assertEquals(200, get("Forwarded: for=\"[2001:db8::7]:4711\";proto=http"));
        assertEquals(200, get("X-Forwarded-For: 198.51.100.9"));
        assertEquals(List.of("2001:db8:0:0:0:0:0:7:* via 127.0.0.1:* conn 127.0.0.1:*", "127.0.0.1:* via 127.0.0.1:* conn 127.0.0.1:*"), seen);
    }

    @Test
    void aClientCannotHideWhatTheHopAppendsToItsLine() throws Exception {
        proxy = recording("127.0.0.1").withTrustedProxyHeader("forwarded").start();
        // The client's part ends in an open quote; the hop appended the rest.
        assertEquals(200, get("Forwarded: for=198.51.100.66;proto=https;by=\"x, for=203.0.113.9;proto=http"));
        assertEquals(200, get("Forwarded: for=198.51.100.66;by=\"x, for=\"[2001:db8::7]:4711\";proto=http"));
        assertEquals(List.of("203.0.113.9 via 127.0.0.1:* conn 127.0.0.1:*", "2001:db8:0:0:0:0:0:7:* via 127.0.0.1:* conn 127.0.0.1:*"), seen);
    }

    @Test
    void theHeaderIsStillForwardedToTheServer() throws Exception {
        proxy = recording("127.0.0.1").start();
        assertEquals(200, get("X-Forwarded-For: 203.0.113.9"));
        // (the proxy does not remove it, nor add its own: what the origin does with it is its own business)
        assertEquals(1, seen.size());
    }

    @Test
    void anUntrustedPeersHeadersAreNeverRead() throws Exception {
        proxy = recording("192.0.2.0/24").start();
        assertEquals(200, get("X-Forwarded-For: 203.0.113.9", "Forwarded: for=198.51.100.7"));
        proxy.abort();
        proxy = recording().start();
        assertEquals(200, get("X-Forwarded-For: 203.0.113.9"));
        assertEquals(List.of("127.0.0.1:* via 127.0.0.1:* conn 127.0.0.1:*", "127.0.0.1:* via 127.0.0.1:* conn 127.0.0.1:*"), seen);
    }

    @Test
    void aKeptAliveConnectionHasTheClientOfEachRequest() throws Exception {
        proxy = recording("127.0.0.1").start();
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            String base = "GET " + url() + " HTTP/1.1\r\nHost: x\r\n";
            assertEquals(200, RawProxyClient.exchange(s, base + "X-Forwarded-For: 203.0.113.9\r\n\r\n").status());
            assertEquals(200, RawProxyClient.exchange(s, base + "X-Forwarded-For: 198.51.100.4\r\n\r\n").status());
            assertEquals(200, RawProxyClient.exchange(s, base + "\r\n").status());
        }
        assertEquals(List.of("203.0.113.9 via 127.0.0.1:* conn 127.0.0.1:*", "198.51.100.4 via 127.0.0.1:* conn 127.0.0.1:*",
                "127.0.0.1:* via 127.0.0.1:* conn 127.0.0.1:*"), seen);
    }

    @Test
    void http2StreamsEachHaveTheirOwnClient() throws Exception {
        proxy = recording("127.0.0.1").withHttp2Cleartext(true).start();
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), "127.0.0.1:" + origin.getAddress().getPort()).handshake()) {
            c.get(1, "/", "x-forwarded-for", "203.0.113.1");
            c.get(3, "/", "x-forwarded-for", "203.0.113.3");
            c.get(5, "/");
            assertEquals(200, c.response(1).status());
            assertEquals(200, c.response(3).status());
            assertEquals(200, c.response(5).status());
        }
        List<String> sorted = seen.stream().sorted().toList();
        assertEquals(List.of("127.0.0.1:* via 127.0.0.1:* conn 127.0.0.1:*", "203.0.113.1 via 127.0.0.1:* conn 127.0.0.1:*",
                "203.0.113.3 via 127.0.0.1:* conn 127.0.0.1:*"), sorted);
    }

    @Test
    void theHopThatConnectedMayBeTheOneAProxyProtocolHeaderNames() throws Exception {
        // The load balancer's PROXY header names 10.0.0.5, a trusted hop of ours; its XFF names the client behind it.
        proxy = recording("10.0.0.0/8").withAcceptProxyProtocol(true).withProxyProtocolTrustedSources("127.0.0.1").start();
        String raw = TestSupport.rawExchange(proxy.getListenAddress(), "PROXY TCP4 10.0.0.5 198.51.100.1 51234 443\r\n"
                + "GET " + url() + " HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 203.0.113.9\r\nConnection: close\r\n\r\n");
        assertTrue(raw.startsWith("HTTP/1.1 200"), raw);
        // and a PROXY header naming an untrusted address is the client itself
        raw = TestSupport.rawExchange(proxy.getListenAddress(), "PROXY TCP4 192.0.2.5 198.51.100.1 51234 443\r\n"
                + "GET " + url() + " HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 203.0.113.9\r\nConnection: close\r\n\r\n");
        assertTrue(raw.startsWith("HTTP/1.1 200"), raw);
        assertEquals(List.of("203.0.113.9 via 127.0.0.1:* conn 10.0.0.5:*", "192.0.2.5:* via 127.0.0.1:* conn 192.0.2.5:*"), seen);
    }

    @Test
    void connectRequestsHaveTheDerivedClientToo() throws Exception {
        proxy = recording("127.0.0.1").start();
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            assertEquals(200, RawProxyClient.connect(s, "127.0.0.1:" + origin.getAddress().getPort(), "X-Forwarded-For: 203.0.113.9").status());
        }
        assertTrue(seen.getFirst().startsWith("203.0.113.9 via 127.0.0.1"), seen.toString());
    }

    @Test
    void aRateLimiterKeyedByClientCountsTheClientsBehindTheHop() throws Exception {
        LocalRateLimiter limiter = LocalRateLimiter.builder().maxTokens(1).fillInterval(Duration.ofMinutes(10)).build();
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).withTrustedProxies("127.0.0.1")
                .withFiltersSource(limiter).start();
        assertEquals(200, get("X-Forwarded-For: 203.0.113.1"));
        assertEquals(200, get("X-Forwarded-For: 203.0.113.2"), "another client behind the same hop has its own bucket");
        assertEquals(429, get("X-Forwarded-For: 203.0.113.1"));
        // a client that forges a different value in front of the hop's own gains nothing
        assertEquals(429, get("X-Forwarded-For: 198.51.100.77, 203.0.113.1"));
    }

    @Test
    void externalAuthorizationAsksAboutTheDerivedClient() throws Exception {
        List<String> forwardedFor = new CopyOnWriteArrayList<>();
        HttpServer service = TestSupport.origin(exchange -> {
            forwardedFor.add(exchange.getRequestHeaders().getFirst("X-Forwarded-For"));
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        try {
            ExternalAuthorization authz = ExternalAuthorization.builder().timeout(Duration.ofSeconds(20)).destinationPolicy(DestinationPolicy.permitAll())
                    .service(URI.create(TestSupport.url(service, ""))).build();
            proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).withTrustedProxies("127.0.0.1")
                    .withFiltersSource(authz).start();
            assertEquals(200, get("X-Forwarded-For: 203.0.113.9"));
            assertEquals(List.of("203.0.113.9"), forwardedFor);
            authz.close();
        } finally {
            service.stop(0);
        }
    }

    @Test
    void anInvalidTrustedProxyIsRefusedAtConfiguration() {
        for (String bad : new String[] {"example.com", "10.0.0.0/33", "256.1.1.1", "10.0.0.0/", "fe80::1%eth0"}) {
            org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                    () -> TestBootstrap.bootstrap().withTrustedProxies(bad), bad);
        }
    }
}
