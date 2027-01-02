package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetSocketAddress;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.microproxy.impl.ReloadProbe;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * What a reload takes away from QUIC that is redirected to the proxy: a flow it relays, one it serves stream by stream, and
 * HTTP/3 it intercepts, whose requests share the proxy's own HTTP/3 connection to the server.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ReloadQuicTest {

    private static final CertificateAuthority ORIGIN_CA = CertificateAuthority.generate("Reload QUIC Origin CA");
    private static final CertificateAuthority PROXY_CA = CertificateAuthority.generate("Reload QUIC Proxy CA");
    private static final String HOST = "origin.test";

    enum Flow { RELAYED, STREAMS, HTTP3 }

    private final RecordedFlows flows = new RecordedFlows();
    private H3TestOrigin origin;
    private HttpProxyServer proxy;
    private java.util.function.Consumer<HttpProxyServerBootstrap> more = b -> {};

    @AfterEach
    void tearDown() {
        if (proxy != null) proxy.abort();
        if (origin != null) origin.close();
    }

    private H3TestClient start(Flow flow) throws Exception {
        origin = new H3TestOrigin(ORIGIN_CA);
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withTransparent(true).withTransparentTlsPort(origin.port())
                .withTransparentQuicPort(0).withServerResolver(TransparentQuicTest.TEST_HOSTS).withHttp3Upstream(true)
                // (A second, unless told, after which it goes over TCP.)
                .withHttp3Options(Http3Options.builder().upstreamHandshakeTimeout(java.time.Duration.ofSeconds(30)).build())
                .withManInTheMiddle(new CertificateAuthorityMitmManager(PROXY_CA, ORIGIN_CA.clientContext())).plusActivityTracker(flows);
        if (flow == Flow.RELAYED) b.withIgnoreHosts("^origin\\.test:");
        if (flow == Flow.STREAMS) b.withQuicHosts("^origin\\.test");
        more.accept(b);
        proxy = b.start();
        return H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK, proxy.getTransparentQuicAddress().getPort()), HOST,
                (flow == Flow.RELAYED ? ORIGIN_CA : PROXY_CA).getCertificate());
    }

    /** The server's address is denied: nothing more reaches it, by what is open least of all. */
    @ParameterizedTest
    @EnumSource(Flow.class)
    void aFlowToADeniedServerEnds(Flow flow) throws Exception {
        try (H3TestClient client = start(flow)) {
            assertEquals(200, client.get("/hello").status());
            // (The request itself is over a moment after its answer.)
            TestSupport.eventually("held", () -> ReloadProbe.held(proxy) == (flow == Flow.HTTP3 ? 0 : 1));
            assertEquals(1, origin.requests.get());
            HttpProxyServer.Reloaded reloaded = proxy.reload(
                    b -> b.withDestinationPolicy(TestBootstrap.policy().toBuilder().deny("127.0.0.1/32").build()));
            assertEquals(flow == Flow.HTTP3 ? 0 : 1, reloaded.ended(), "" + reloaded);
            CompletableFuture<Integer> next = CompletableFuture.supplyAsync(() -> {
                try {
                    return client.get("/hello").status();
                } catch (Exception e) {
                    return 0;
                }
            }, r -> Thread.ofVirtual().start(r));
            try {
                assertTrue(next.get(5, TimeUnit.SECONDS) != 200, "served");
            } catch (java.util.concurrent.TimeoutException e) {
                // (Nobody answers a relayed flow any more.)
            }
            assertEquals(1, origin.requests.get(), "it reached the server");
            TestSupport.eventually("nothing held", () -> ReloadProbe.held(proxy) == 0);
            if (flow != Flow.HTTP3) {
                FlowRecord record = flows.await("the flow's record", r -> r.kind() == (flow == Flow.RELAYED ? FlowRecord.Kind.QUIC_RELAY
                        : FlowRecord.Kind.QUIC));
                assertEquals("settings_changed", record.responseCodeDetails(), "" + record);
            }
        }
    }

    /**
     * Its address is denied as the proxy's own connection to it has just been made, or as the request that made it is about to
     * open its stream there: that one is for nobody, the request included, whether that has the only stream that the
     * connection may give out or one of many.
     */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource({"0, false", "1, false", "0, true", "1, true"})
    void aConnectionThatStartsMeanwhileIsNotShared(int maxRequests, boolean found) throws Exception {
        more = b -> b.withUpstreamMaxRequestsPerConnection(maxRequests);
        java.util.concurrent.atomic.AtomicInteger reloads = new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.atomic.AtomicInteger streams = new java.util.concurrent.atomic.AtomicInteger();
        org.microproxy.impl.Http3Probe.onStreamAllowed(streams::incrementAndGet);
        Runnable deny = () -> {
            reloads.incrementAndGet();
            proxy.reload(b -> b.withDestinationPolicy(TestBootstrap.policy().toBuilder().deny("127.0.0.1/32").build()));
        };
        try (H3TestClient client = start(Flow.HTTP3);
                AutoCloseable hook = found ? ReloadProbe.asHttp3IsFound(deny) : ReloadProbe.asHttp3Starts(deny)) {
            int status;
            try {
                status = client.get("/hello").status();
            } catch (java.io.IOException e) {
                status = 0;
            }
            assertTrue(status != 200, "" + status);
            assertEquals(1, reloads.get());
            assertEquals(0, origin.requests.get());
            assertEquals(0, streams.get(), "it opened a stream");
            TestSupport.eventually("no connection to it", () -> ReloadProbe.sharedHttp3Connections(proxy) == 0);
        } finally {
            org.microproxy.impl.Http3Probe.onStreamAllowed(null);
        }
    }

    /** A reload about something else leaves it, and as it ends nothing of it is held. */
    @ParameterizedTest
    @EnumSource(Flow.class)
    void aFlowThatIsStillAllowedGoesOn(Flow flow) throws Exception {
        try (H3TestClient client = start(flow)) {
            assertEquals(200, client.get("/hello").status());
            proxy.reload(b -> b.withDestinationPolicy(TestBootstrap.policy().toBuilder().deny("127.0.0.3/32").build()));
            assertEquals(200, client.get("/hello").status());
            assertEquals(1, origin.connections.get(), "the connection to the server is kept");
        }
        if (flow == Flow.STREAMS) TestSupport.eventually("nothing held", () -> ReloadProbe.held(proxy) == 0);
    }
}
