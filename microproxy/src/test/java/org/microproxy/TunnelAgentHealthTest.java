package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http2.Frame;
import io.github.mahmoudimus.http2.Http2Settings;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.TunnelAgentTest.Dial;
import org.microproxy.TunnelAgentTest.FakeRelay;
import org.microproxy.impl.TunnelHealthProbe;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * An agent's health checks of its target ({@link AgentOptions#healthCheck()}) as its relay sees
 * them, against a fake relay that plays the HTTP/2 client ({@link H2TestClient}): while the
 * target is unhealthy each tunnel advertises SETTINGS_MAX_CONCURRENT_STREAMS 0 and refuses new
 * streams, those in flight finish, the tunnel stays connected, and the configured limit comes
 * back with health.
 */
class TunnelAgentHealthTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("tunnel health test CA");
    private static final String TOKEN = "s3cret-t0ken";
    private static final int MAX = Http2Settings.MAX_CONCURRENT_STREAMS;

    private final List<AutoCloseable> closeAfter = new CopyOnWriteArrayList<>();
    /** The status the origin's /healthz answers with. */
    private final AtomicInteger healthStatus = new AtomicInteger(200);
    private final AtomicInteger healthProbes = new AtomicInteger();
    /** Released to let /slow answer. */
    private final CountDownLatch release = new CountDownLatch(1);
    private final CountDownLatch slowEntered = new CountDownLatch(1);

    @AfterEach
    void tearDown() throws Exception {
        release.countDown();
        for (int i = closeAfter.size() - 1; i >= 0; i--) {
            try {
                closeAfter.get(i).close();
            } catch (Exception e) {
                // next
            }
        }
    }

    /** An origin: /healthz answers {@link #healthStatus}, /slow waits for {@link #release}, anything else 200 "ok". */
    private HttpServer origin() {
        HttpServer origin = TestSupport.origin(exchange -> {
            String path = exchange.getRequestURI().getPath();
            int status = 200;
            byte[] body = "ok".getBytes(StandardCharsets.UTF_8);
            if (path.equals("/healthz")) {
                healthProbes.incrementAndGet();
                status = healthStatus.get();
            } else if (path.equals("/slow")) {
                slowEntered.countDown();
                try {
                    TestSupport.await(release, 20, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                body = "slow done".getBytes(StandardCharsets.UTF_8);
            }
            exchange.sendResponseHeaders(status, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        closeAfter.add(() -> origin.stop(0));
        return origin;
    }

    private FakeRelay relay() throws IOException {
        FakeRelay r = new FakeRelay(CA.serverContext("localhost", "127.0.0.1"));
        closeAfter.add(r);
        return r;
    }

    private static AgentOptions.Builder agent(HttpServer origin, FakeRelay relay) {
        return AgentOptions.builder().relays(List.of(relay.uri())).backend("notebooks")
                .target(ReverseProxyMode.parse("http://127.0.0.1:" + origin.getAddress().getPort()))
                .token(() -> TOKEN).trust(CA.clientContext()).connections(1)
                .backoff(RetryBackoff.fixed(Duration.ofMillis(50)));
    }

    private static AgentOptions.Builder checked(AgentOptions.Builder b) {
        return b.healthCheck("/healthz", Duration.ofMillis(25), Duration.ofSeconds(2), 2, 2);
    }

    private HttpProxyServer start(HttpProxyServerBootstrap b) {
        HttpProxyServer proxy = b.start();
        closeAfter.add(proxy::abort);
        return proxy;
    }

    private H2TestClient relayClient(Dial d) throws IOException {
        H2TestClient c = H2TestClient.over(d.socket(), "notebooks.relay.test:443").handshake();
        closeAfter.add(c);
        return c;
    }

    /** Waits for the agent's SETTINGS (not an acknowledgement) that set the stream limit to {@code limit}. */
    private static void awaitLimit(H2TestClient h2, long limit) throws IOException {
        h2.awaitFrame(f -> f instanceof Frame.Settings s && !s.ack() && Long.valueOf(limit).equals(s.values().get(MAX)));
    }

    @Test
    void anUnhealthyTargetPausesTheTunnelWhichStaysConnectedAndResumesWhenHealthy() throws Exception {
        HttpServer origin = origin();
        FakeRelay relay = relay();
        start(TestBootstrap.bootstrap().withHttp2Options(Http2Options.builder().maxConcurrentStreams(7).build())
                .withAgent(checked(agent(origin, relay)).build()));
        H2TestClient h2 = relayClient(relay.next());
        assertEquals(7L, h2.setting(MAX), "the configured limit while healthy");
        TestSupport.eventually("health probes", () -> healthProbes.get() >= 2);

        // A stream in flight when the target turns unhealthy.
        h2.get(1, "/slow");
        assertTrue(slowEntered.await(10, TimeUnit.SECONDS));
        healthStatus.set(500);
        awaitLimit(h2, 0);

        // A stream opened after the pause is refused, unprocessed: the relay may send it elsewhere.
        h2.get(3, "/new");
        assertEquals(ErrorCode.REFUSED_STREAM, h2.awaitReset(3).error());

        // The one in flight finishes.
        release.countDown();
        H2TestClient.Response slow = h2.response(1);
        assertEquals(200, slow.status());
        assertEquals("slow done", slow.text());

        // Healthy again: the configured limit, on the same connection.
        healthStatus.set(200);
        awaitLimit(h2, 7);
        h2.get(5, "/again");
        H2TestClient.Response again = h2.response(5);
        assertEquals(200, again.status());
        assertEquals("ok", again.text());
        assertTrue(h2.pending.stream().noneMatch(f -> f instanceof Frame.GoAway), "no GOAWAY: " + h2.pending);
        assertEquals(1, relay.dialNanos.size(), "the tunnel stayed connected throughout");
    }

    @Test
    void aTunnelOpenedWhileTheTargetIsUnhealthyStartsPaused() throws Exception {
        HttpServer origin = origin();
        FakeRelay relay = relay();
        start(TestBootstrap.bootstrap().withAgent(checked(agent(origin, relay)).build()));
        Dial first = relay.next();
        H2TestClient h2 = relayClient(first);
        assertEquals(100L, h2.setting(MAX), "Http2Options' default limit");
        healthStatus.set(503);
        awaitLimit(h2, 0);

        // The relay drops the tunnel: the agent dials again, and the new tunnel's preface says 0.
        h2.close();
        H2TestClient second = relayClient(relay.next());
        assertEquals(0L, second.setting(MAX), "paused from its first SETTINGS");
        second.get(1, "/new");
        assertEquals(ErrorCode.REFUSED_STREAM, second.awaitReset(1).error());

        healthStatus.set(200);
        awaitLimit(second, 100);
        second.get(3, "/again");
        assertEquals(200, second.response(3).status());
    }

    @Test
    void streamsThatCrossThePauseAreNotCountedAsRapidResetsUntilItIsAcknowledged() throws Exception {
        HttpServer origin = origin();
        FakeRelay relay = relay();
        start(TestBootstrap.bootstrap().withHttp2Options(Http2Options.builder().maxRapidResets(3)
                        .rateWindow(Duration.ofMinutes(1)).build())
                .withAgent(checked(agent(origin, relay)).build()));
        H2TestClient h2 = relayClient(relay.next());
        healthStatus.set(500);
        // Read the pause without acknowledging it: a relay whose streams cross it.
        Frame f;
        do {
            f = h2.reader.readFrame();
        } while (!(f instanceof Frame.Settings s && !s.ack() && Long.valueOf(0).equals(s.values().get(MAX))));
        for (int id = 1; id <= 9; id += 2) h2.get(id, "/crossing" + id);
        for (int id = 1; id <= 9; id += 2) assertEquals(ErrorCode.REFUSED_STREAM, h2.awaitReset(id).error());
        // Five refusals, past the limit of three, and the tunnel is still up.
        h2.writer.writeSettingsAck();
        h2.writer.flush();
        // Acknowledged: a relay that still opens streams is flooding.
        for (int id = 11; id <= 19; id += 2) h2.get(id, "/flood" + id);
        Frame.GoAway goAway = h2.awaitGoAway();
        assertEquals(ErrorCode.ENHANCE_YOUR_CALM, goAway.error());
        assertTrue(goAway.lastStreamId() >= 11, "the crossing streams were not counted: " + goAway.lastStreamId());
    }

    @Test
    void withoutAHealthCheckNothingIsProbedAndTheLimitNeverChanges() throws Exception {
        HttpServer origin = origin();
        healthStatus.set(500);
        FakeRelay relay = relay();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withAgent(agent(origin, relay).build()));
        H2TestClient h2 = relayClient(relay.next());
        assertEquals(100L, h2.setting(MAX));
        for (int id = 1; id <= 9; id += 2) {
            h2.get(id, "/n" + id);
            assertEquals(200, h2.response(id).status());
        }
        assertEquals(0, healthProbes.get(), "no probes");
        assertFalse(org.microproxy.impl.TunnelHealthProbe.checksHealth(proxy), "no health checks");
        assertFalse(h2.pending.stream().anyMatch(f -> f instanceof Frame.Settings s && !s.ack()), "no SETTINGS after the preface");
    }

    @Test
    void aHealthCheckOfAnUnreachableTargetPausesTheTunnel() throws Exception {
        HttpServer origin = origin();
        FakeRelay relay = relay();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withAgent(checked(agent(origin, relay)).build()));
        assertTrue(org.microproxy.impl.TunnelHealthProbe.checksHealth(proxy));
        H2TestClient h2 = relayClient(relay.next());
        assertEquals(100L, h2.setting(MAX));
        // The target stops: connections to it are refused, which fails the checks.
        origin.stop(0);
        awaitLimit(h2, 0);
    }

    // ---- an https target that speaks HTTP/2 alone (a gRPC server, say) ------------------------------

    /** An https target that accepts ALPN {@code h2} alone, answering 200 "ok" over HTTP/2. */
    private H2TestOrigin h2OnlyOrigin() throws IOException {
        H2TestOrigin origin = new H2TestOrigin(Http2UpstreamTest.originContext(),
                s -> s.respond(200, true, "content-type", "text/plain"));
        closeAfter.add(origin);
        return origin;
    }

    /** A reverse proxy to {@code origin} that trusts it, as an agent of it is. */
    private HttpProxyServer reverseProxyTo(H2TestOrigin origin, boolean http2Upstream) {
        return start(TestBootstrap.bootstrap().withPort(0).withReverseProxy("https://localhost:" + origin.port())
                .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2UpstreamTest.proxyCa,
                        Http2UpstreamTest.originCa.clientContext()))
                .withHttp2Upstream(http2Upstream));
    }

    private static int statusThrough(HttpProxyServer proxy) {
        return TestSupport.get(java.net.http.HttpClient.newHttpClient(),
                "http://127.0.0.1:" + proxy.getListenAddress().getPort() + "/healthz").statusCode();
    }

    @Test
    void theProbeOfAnHttp2OnlyTlsTargetSpeaksHttp2AsTheAgentsRequestsDo() throws Exception {
        H2TestOrigin origin = h2OnlyOrigin();
        HttpProxyServer proxy = reverseProxyTo(origin, true);
        assertEquals(200, statusThrough(proxy), "the proxy's own request reaches the target over HTTP/2");
        ReverseProxyMode target = ReverseProxyMode.parse("https://localhost:" + origin.port());
        assertEquals(200, TunnelHealthProbe.probe(proxy, target, "/healthz", Duration.ofSeconds(5)),
                "the probe passes as the requests do");
        assertEquals(List.of("h2", "http/1.1"), origin.offeredAlpn.get(origin.offeredAlpn.size() - 1),
                "the probe offers what the proxy's requests offer");
    }

    @Test
    void withoutHttp2ToServersTheProbeOfAnHttp2OnlyTargetFailsAsTheAgentsRequestsDo() throws Exception {
        H2TestOrigin origin = h2OnlyOrigin();
        origin.mayFail = true; // (for want of HTTP/2)
        HttpProxyServer proxy = reverseProxyTo(origin, false);
        assertTrue(statusThrough(proxy) >= 500, "the proxy's own request cannot reach an HTTP/2-only target");
        ReverseProxyMode target = ReverseProxyMode.parse("https://localhost:" + origin.port());
        assertThrows(IOException.class, () -> TunnelHealthProbe.probe(proxy, target, "/healthz", Duration.ofSeconds(5)),
                "nor can the probe");
        assertTrue(origin.offeredAlpn.stream().noneMatch(offered -> offered.contains("h2")),
                origin.offeredAlpn.toString());
    }
}
