package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import java.util.concurrent.TimeUnit;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * A pooled server connection made for one origin carries a request for another only when the
 * policy and the certificate allow it (HTTP/2 connection coalescing, RFC 9113 section 9.1.1): a
 * name the destination policy denies never rides a connection made for a name it allows, whether
 * the server's ORIGIN frame names it or DNS puts it at the connection's address.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class PooledOriginReuseTest {

    static final CertificateAuthority originCa = CertificateAuthority.generate("Pooled Reuse Origin CA");
    static final CertificateAuthority proxyCa = CertificateAuthority.generate("Pooled Reuse Proxy CA");

    private final List<AutoCloseable> closeables = new ArrayList<>();
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closeables) c.close();
    }

    /** A forward proxy that coalesces, that may connect anywhere but to a name on its denylist. */
    private HttpProxyServerBootstrap coalescing(H2TestOrigin h2, String... names) {
        Map<String, InetSocketAddress> addresses = new ConcurrentHashMap<>();
        for (String name : names) addresses.put(name, h2.address());
        return TestBootstrap.bootstrap().withPort(0).withMetrics(true)
                .withDestinationPolicy(TestBootstrap.policy().toBuilder().denyHost("b.test").build())
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                .withHttp2Upstream(true)
                .withHttp2Options(Http2Options.builder().coalesceConnections(true).build())
                .withServerResolver((host, port) -> {
                    InetSocketAddress a = addresses.get(host);
                    if (a == null) throw new UnknownHostException(host);
                    return a;
                });
    }

    private H2TestOrigin origin(H2TestOrigin.Options options) throws IOException {
        H2TestOrigin h2 = new H2TestOrigin(originCa.serverContext("a.test", "b.test", "c.test"), options,
                Http2UpstreamTest::echo);
        closeables.add(h2);
        return h2;
    }

    private long stat(String name) {
        return MetricsAssertions.value(proxy.getStats(), name);
    }

    private void assertServed(TlsOriginationTest.Http1 client, H2TestOrigin h2, String host) throws IOException {
        TlsOriginationTest.Http1.Response r = client.send("GET", "https://" + host + ":" + h2.port() + "/", null);
        assertEquals(200, r.status(), host);
        assertEquals(List.of(host + ":" + h2.port()), Http2UpstreamTest.lines(r.body(), ":authority"));
    }

    @Test
    void aNameTheDenylistRefusesNeverRidesAConnectionMadeForAnother() throws Exception {
        H2TestOrigin h2 = origin(new H2TestOrigin.Options());
        proxy = coalescing(h2, "a.test", "b.test", "c.test").start();
        try (TlsOriginationTest.Http1 client = new TlsOriginationTest.Http1(proxy)) {
            assertServed(client, h2, "a.test");
            // b.test resolves to the connection's address and the certificate covers it: only the policy refuses it.
            assertEquals(403, client.send("GET", "https://b.test:" + h2.port() + "/", null).status());
            // The same connection serves the name the policy allows (coalescing is on).
            assertServed(client, h2, "c.test");
        }
        assertEquals(1, h2.accepts.get(), "one connection, none for the refused name");
        assertEquals(1, stat("http2.upstream.coalesced_streams"), "c.test, never b.test");
    }

    @Test
    void anOriginFrameDoesNotLetADeniedNameRideEither() throws Exception {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        H2TestOrigin h2 = origin(options);
        // The server names b.test and c.test: no DNS is consulted for a named origin.
        options.origins = List.of("https://b.test:" + h2.port(), "https://c.test:" + h2.port());
        proxy = coalescing(h2, "a.test").start();
        try (TlsOriginationTest.Http1 client = new TlsOriginationTest.Http1(proxy)) {
            assertServed(client, h2, "a.test");
            assertEquals(403, client.send("GET", "https://b.test:" + h2.port() + "/", null).status());
            assertServed(client, h2, "c.test");
        }
        assertEquals(1, h2.accepts.get());
        assertEquals(1, stat("http2.upstream.coalesced_streams"));
    }
}
