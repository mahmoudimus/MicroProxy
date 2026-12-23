package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.github.mahmoudimus.http3.HeaderField;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.extras.ExternalAuthorization;
import org.microproxy.extras.FaultInjection;
import org.microproxy.extras.LocalRateLimiter;
import org.microproxy.extras.RequestMirror;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * The proxy's own log lines about a request name it by its method, host and port: its URL may hold
 * credentials, in its user information or its query.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class LoggedUrlsTest {

    private static final String SECRETS = "/p%2Fath?token=t0ken";

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final List<AutoCloseable> closeables = new ArrayList<>();
    private final TestSupport.RawServer server = closing(TestSupport.rawServer(s -> {
        while (!TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").isEmpty()) {
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        }
    }));
    private final String at = "127.0.0.1:" + server.port();

    @AfterEach
    void tearDown() throws Exception {
        proxies.close();
        for (AutoCloseable c : closeables.reversed()) c.close();
    }

    private <T extends AutoCloseable> T closing(T c) {
        closeables.add(c);
        return c;
    }

    /** What {@code type} logs from {@code level} on, until the test ends. */
    private List<String> lines(String type, Level level) {
        Logger logger = Logger.getLogger(type);
        Level before = logger.getLevel();
        List<String> lines = new CopyOnWriteArrayList<>();
        Handler handler = new Handler() {
            @Override
            public void publish(LogRecord record) {
                if (record.getLevel().intValue() >= level.intValue()) lines.add(record.getMessage());
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        handler.setLevel(Level.ALL);
        logger.setLevel(level);
        logger.addHandler(handler);
        closing(() -> {
            logger.removeHandler(handler);
            logger.setLevel(before);
        });
        return lines;
    }

    /** The one line in {@code lines}, from its {@code text} on. */
    private static String theLine(List<String> lines, String text) {
        TestSupport.eventually(text + " in " + lines, () -> lines.stream().anyMatch(l -> l.contains(text)));
        assertEquals(1, lines.size(), lines.toString());
        return lines.getFirst().substring(lines.getFirst().indexOf(text));
    }

    private int get(HttpProxyServer proxy, String url) throws Exception {
        return ChainTestSupport.status(TestSupport.rawExchange(proxy.getListenAddress(),
                "GET " + url + " HTTP/1.1\r\nHost: " + at + "\r\nConnection: close\r\n\r\n"));
    }

    private HttpProxyServerBootstrap named() {
        return TestBootstrap.bootstrap().withProxyAlias("edge-1");
    }

    private static final String VIA = ": its Via already names this proxy (edge-1)";

    @Test
    void aLoopsWarningHasNoMoreOfItsUrl() throws Exception {
        List<String> lines = lines("org.microproxy.impl.ClientConnection", Level.WARNING);
        HttpProxyServer proxy = proxies.start(named().withHttp2Cleartext(true)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa)));
        String via = " HTTP/1.1\r\nHost: b.example\r\nVia: 1.1 edge-1\r\nConnection: close\r\n\r\n";

        assertEquals(508, ChainTestSupport.status(TestSupport.rawExchange(proxy.getListenAddress(),
                "GET http://alice:s3cret@" + at + SECRETS + via)));
        assertEquals("refusing GET " + at + VIA, theLine(lines, "refusing"));

        lines.clear();
        assertEquals(508, ChainTestSupport.status(TestSupport.rawExchange(proxy.getListenAddress(),
                "CONNECT a.example:444" + via)));
        assertEquals("refusing CONNECT a.example:444" + VIA, theLine(lines, "refusing"));

        // Inside a session, in origin-form.
        lines.clear();
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, at)));
            assertEquals(508, RawProxyClient.exchange(client,
                    "GET " + SECRETS + " HTTP/1.1\r\nHost: " + at + "\r\nVia: 1.1 edge-1\r\n\r\n").status());
        }
        assertEquals("refusing GET " + at + VIA, theLine(lines, "refusing"));

        lines.clear();
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), at).handshake()) {
            c.get(1, SECRETS, "via", "1.1 edge-1");
            assertEquals(508, c.response(1).status());
        }
        assertEquals("refusing GET " + at + VIA, theLine(lines, "refusing"));
    }

    @Test
    void soItIsOverHttp3() throws Exception {
        List<String> lines = lines("org.microproxy.impl.ClientConnection", Level.WARNING);
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        HttpProxyServer proxy = proxies.start(named().withSslContextSource(tls).withHttp3(true));
        try (H3TestClient c = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK,
                proxy.getListenAddress().getPort()), "localhost", tls.getCertificate())) {
            assertEquals(508, c.readResponse(c.send(List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "http"),
                    new HeaderField(":authority", at), new HeaderField(":path", SECRETS), new HeaderField("via", "1.1 edge-1")),
                    true)).status());
        }
        assertEquals("refusing GET " + at + VIA, theLine(lines, "refusing"));
    }

    @Test
    void theMirrorsDebugLines() throws Exception {
        List<String> lines = lines(RequestMirror.class.getName(), Level.FINE);
        CountDownLatch answered = new CountDownLatch(1);
        closing(answered::countDown);
        TestSupport.RawServer mirror = closing(TestSupport.rawServer(s -> answered.await()));
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withRequestMirror(RequestMirror.builder()
                .target("127.0.0.1:" + mirror.port()).maxInFlight(1).build()));
        assertEquals(200, get(proxy, "http://alice:s3cret@" + at + SECRETS));
        assertEquals(200, get(proxy, "http://alice:s3cret@" + at + SECRETS));
        assertEquals("not mirroring GET " + at + ": 1 copies in flight", theLine(lines, "not mirroring"));

        lines.clear();
        HttpProxyServer reverse = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://" + at)
                .withRequestMirror(RequestMirror.of("127.0.0.1:" + mirror.port()))
                .withFiltersSource(HttpFilters.builder().onRequest(r -> {
                    r.setUri("odd" + SECRETS);
                    return null;
                }).build()));
        assertEquals(200, get(reverse, "/"));
        assertEquals("not mirroring GET " + at + ": not an origin-form or absolute URI", theLine(lines, "not mirroring"));
    }

    @Test
    void theAddonsDebugLines() throws Exception {
        String url = "http://alice:s3cret@" + at + SECRETS;
        List<String> limited = lines(LocalRateLimiter.class.getName(), Level.FINE);
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withFiltersSource(LocalRateLimiter.builder()
                .maxTokens(1).tokensPerFill(1).fillInterval(Duration.ofHours(1)).build()));
        assertEquals(200, get(proxy, url));
        assertEquals(429, get(proxy, url));
        assertEquals("GET " + at, theLine(limited, "GET"));

        List<String> unasked = lines(ExternalAuthorization.class.getName(), Level.FINE);
        try (Socket refusing = TestSupport.refusingPort()) {
            proxy = proxies.start(TestBootstrap.bootstrap().withFiltersSource(ExternalAuthorization.builder()
                    .service(URI.create("http://127.0.0.1:" + refusing.getLocalPort()))
                    .destinationPolicy(DestinationPolicy.permitAll()).build()));
            assertEquals(403, get(proxy, url));
        }
        String line = theLine(unasked, "ext_authz check for ");
        assertEquals("ext_authz check for GET " + at + " failed: ", line.substring(0, line.indexOf("failed: ") + 8));

        List<String> unfaulted = lines(FaultInjection.class.getName(), Level.FINE);
        proxy = proxies.start(TestBootstrap.bootstrap().withFiltersSource(FaultInjection.builder().abort(100, 503)
                .maxActiveFaults(0).build()));
        assertEquals(200, get(proxy, url));
        assertEquals("none for GET " + at, theLine(unfaulted, "none for"));
    }
}
