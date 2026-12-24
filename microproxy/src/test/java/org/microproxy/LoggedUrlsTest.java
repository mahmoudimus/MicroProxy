package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.sun.net.httpserver.HttpServer;
import io.github.mahmoudimus.http3.HeaderField;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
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
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.cache.DiskCacheStore;
import org.microproxy.cache.HttpCache;
import org.microproxy.extras.ClientReplay;
import org.microproxy.extras.ConcurrencyLimiter;
import org.microproxy.extras.ExternalAuthorization;
import org.microproxy.extras.FaultInjection;
import org.microproxy.extras.HarRecorder;
import org.microproxy.extras.LocalRateLimiter;
import org.microproxy.extras.MapLocal;
import org.microproxy.extras.MapRemote;
import org.microproxy.extras.RecordedExchange;
import org.microproxy.extras.RequestMirror;
import org.microproxy.extras.ResponseCompressor;
import org.microproxy.extras.ServerReplay;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpVersion;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;
import org.microproxy.warc.WarcRecorder;

/**
 * The proxy's own log lines about a request name it by its method, host and port, those about what a
 * filter or recorder did with it by its path too: its URL may hold credentials, in its user
 * information or its query.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class LoggedUrlsTest {

    private static final String SECRETS = "/p%2Fath?token=t0ken";

    @TempDir
    Path dir;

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

    // --- lines about what a filter or recorder did, which name the path too ---------------------

    /** The URL of {@link #SECRETS} on the server, without what may be secret. */
    private String shown() {
        return "http://" + at + "/p%2Fath";
    }

    private String url() {
        return "http://alice:s3cret@" + at + SECRETS;
    }

    @Test
    void theMappersLines() throws Exception {
        List<String> remote = lines(MapRemote.class.getName(), Level.WARNING);
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withFiltersSource(MapRemote.of("|^http:|ftp:")));
        assertEquals(200, get(proxy, url()));
        assertEquals("map_remote: ignoring ftp://" + at + "/p%2Fath (from " + shown() + "): not an absolute http(s) URL",
                theLine(remote, "map_remote"));

        List<String> local = lines(MapLocal.class.getName(), Level.FINE);
        proxy = proxies.start(TestBootstrap.bootstrap().withFiltersSource(MapLocal.of("|/p%2Fath|" + dir)));
        assertEquals(404, get(proxy, url()));
        String root = dir.toRealPath().toString();
        assertEquals("map_local: no file for " + shown() + " in " + root, theLine(local, "map_local"));

        // A rule whose group takes the query, and a line end in what it takes.
        local.clear();
        proxy = proxies.start(TestBootstrap.bootstrap().withFiltersSource(MapLocal.of("|/a(.*)|" + dir, "|/a\\?(.*)|" + dir)));
        assertEquals(404, get(proxy, "http://" + at + "/a?token=t0ken%0Ax"));
        assertEquals("map_local: no file for http://" + at + "/a in " + root, theLine(local, "map_local"));

        // One that is there and cannot be read: its name is the request's too.
        local.clear();
        Path unreadable = Files.writeString(dir.resolve("token=t0ken\nx"), "");
        org.junit.jupiter.api.Assumptions.assumeTrue(unreadable.toFile().setReadable(false) && !Files.isReadable(unreadable));
        assertEquals(404, get(proxy, "http://" + at + "/a?token=t0ken%0Ax"));
        assertEquals(List.of("map_local: cannot read a file for http://" + at + "/a in " + root + ": AccessDeniedException",
                "map_local: no file for http://" + at + "/a in " + root), local);
    }

    @Test
    void theServerReplaysLines() throws Exception {
        List<String> lines = lines(ServerReplay.class.getName(), Level.WARNING);
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withHttp2Cleartext(true)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa))
                .withFiltersSource(ServerReplay.builder().extra(ServerReplay.Extra.status(503)).build()));
        String returned = "server replay: returned 503 for non-replay request " + shown();
        assertEquals(503, get(proxy, url()));
        assertEquals(returned, theLine(lines, "server replay"));

        lines.clear();
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, at)));
            assertEquals(503, RawProxyClient.exchange(client, "GET " + SECRETS + " HTTP/1.1\r\nHost: " + at + "\r\n\r\n").status());
        }
        assertEquals(returned, theLine(lines, "server replay"));

        lines.clear();
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), at).handshake()) {
            c.get(1, SECRETS);
            assertEquals(503, c.response(1).status());
        }
        assertEquals(returned, theLine(lines, "server replay"));

        lines.clear();
        proxy = proxies.start(TestBootstrap.bootstrap().withSslContextSource(tls).withHttp3(true)
                .withFiltersSource(ServerReplay.builder().extra(ServerReplay.Extra.status(503)).build()));
        try (H3TestClient c = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK,
                proxy.getListenAddress().getPort()), "localhost", tls.getCertificate())) {
            assertEquals(503, c.readResponse(c.send(List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "http"),
                    new HeaderField(":authority", at), new HeaderField(":path", SECRETS)), true)).status());
        }
        assertEquals(returned, theLine(lines, "server replay"));

        lines.clear();
        proxy = proxies.start(TestBootstrap.bootstrap()
                .withFiltersSource(ServerReplay.builder().extra(ServerReplay.Extra.kill()).build()));
        assertEquals("", TestSupport.rawExchange(proxy.getListenAddress(), "GET " + url() + " HTTP/1.1\r\nHost: " + at + "\r\n\r\n"));
        assertEquals("server replay: killed non-replay request " + shown(), theLine(lines, "server replay"));
    }

    @Test
    void theClientReplaysLines() throws Exception {
        List<String> lines = lines(ClientReplay.class.getName(), Level.WARNING);
        try (Socket refusing = TestSupport.refusingPort()) {
            ClientReplay replay = ClientReplay.builder(new InetSocketAddress(TestSupport.LOOPBACK, refusing.getLocalPort())).build();
            assertEquals(1, replay.replay(List.of(recorded(url()))).failed());
            assertEquals("client replay of GET " + shown() + " failed: java.net.ConnectException",
                    theLine(lines, "client replay").replaceFirst("(Exception): .*", "$1"));
            lines.clear();
            assertEquals(1, replay.replay(List.of(recorded(SECRETS))).failed());
            assertEquals("client replay of GET /p%2Fath failed: java.io.IOException: not an absolute URL",
                    theLine(lines, "client replay"));
        }
    }

    private static RecordedExchange recorded(String url) {
        return new RecordedExchange(null, "GET", url, List.of(), null, 200, "OK", List.of(), null, true);
    }

    @Test
    void theHarRecordersLine() throws Exception {
        List<String> lines = lines(HarRecorder.class.getName(), Level.WARNING);
        try (HarRecorder recorder = HarRecorder.builder(dir.resolve("a.har")).build()) {
            // A context that fails as the entry is made.
            FlowContext failing = new FlowContext(1, () -> null, () -> null, new ClientDetails()) {
                @Override
                public FlowTimings timings() {
                    throw new IllegalStateException("no timings");
                }
            };
            HttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, url());
            HttpFilters filters = recorder.filterRequest(request, failing);
            filters.clientToProxyRequest(request);
            filters.exchangeEnded(false);
        }
        assertEquals("cannot record " + shown() + " in HAR", theLine(lines, "cannot record"));
    }

    @Test
    void theWarcRecordersLines() throws Exception {
        List<String> lines = lines(WarcRecorder.class.getName(), Level.WARNING);
        Path warcs = Files.createDirectory(dir.resolve("warcs"));
        try (WarcRecorder recorder = WarcRecorder.builder(warcs).build()) {
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withFiltersSource(recorder));
            HttpServer uploads = TestSupport.origin(exchange -> {
                exchange.getRequestBody().readAllBytes();
                exchange.sendResponseHeaders(200, -1);
                exchange.close();
            });
            closing(() -> uploads.stop(0));
            String to = "127.0.0.1:" + uploads.getAddress().getPort();
            // A body kept on disk, where its directory is gone.
            Files.delete(warcs);
            String body = "x".repeat((1 << 20) + 1);
            assertEquals(200, ChainTestSupport.status(TestSupport.rawExchange(proxy.getListenAddress(), "POST http://alice:s3cret@" + to + SECRETS
                    + " HTTP/1.1\r\nHost: " + at + "\r\nConnection: close\r\nContent-Length: " + body.length() + "\r\n\r\n" + body)));
            String text = "cannot record http://" + to + "/p%2Fath in WARC: ";
            assertEquals(text, theLine(lines, "cannot record").substring(0, text.length()));

            lines.clear();
            recorder.close();
            assertEquals(200, get(proxy, url()));
            assertEquals("cannot record " + shown() + " in WARC: WARC writer is closed", theLine(lines, "cannot record"));
        }
    }

    @Test
    void theConcurrencyLimitersLines() throws Exception {
        CountDownLatch answer = new CountDownLatch(1);
        closing(answer::countDown);
        TestSupport.RawServer slow = closing(TestSupport.rawServer(s -> answer.await()));
        String held = "http://alice:s3cret@127.0.0.1:" + slow.port() + SECRETS;
        String shown = "GET http://127.0.0.1:" + slow.port() + "/p%2Fath";
        List<String> lines = lines(ConcurrencyLimiter.class.getName(), Level.FINE);
        ConcurrencyLimiter limiter = ConcurrencyLimiter.builder().permits(1).build();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withFiltersSource(limiter));
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            TestSupport.write(client.getOutputStream(), "GET " + held + " HTTP/1.1\r\nHost: a.example\r\n\r\n");
            TestSupport.eventually("the permit to be taken", () -> limiter.snapshot().inUse() == 1);
            assertEquals(429, get(proxy, held));
            assertEquals(shown, theLine(lines, "over the concurrency limit").replaceFirst(".*(?=GET)", ""));
        }

        lines.clear();
        ConcurrencyLimiter impatient = ConcurrencyLimiter.builder().permits(1).permitTimeout(Duration.ofMillis(1)).build();
        proxy = proxies.start(TestBootstrap.bootstrap().withFiltersSource(impatient));
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            TestSupport.write(client.getOutputStream(), "GET " + held + " HTTP/1.1\r\nHost: a.example\r\n\r\n");
            TestSupport.eventually("the permit to be reclaimed", () -> impatient.snapshot().reclaimed() == 1);
            assertEquals(shown + "; its exchange", theLine(lines, "reclaimed").replaceFirst(".*(?=GET)", "")
                    .replaceFirst("(?<=its exchange).*", ""));
        }
    }

    @Test
    void theMirrorsFailedCopy() throws Exception {
        List<String> lines = lines(RequestMirror.class.getName(), Level.FINE);
        try (Socket refusing = TestSupport.refusingPort()) {
            String mirror = "127.0.0.1:" + refusing.getLocalPort();
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withRequestMirror(RequestMirror.of(mirror)));
            assertEquals(200, get(proxy, url()));
            String text = "mirror copy GET /p%2Fath to " + mirror + " failed: ";
            assertEquals(text, theLine(lines, "mirror copy").substring(0, text.length()));
        }
    }

    @Test
    void theCachesLines() throws Exception {
        List<String> stored = lines(DiskCacheStore.class.getName(), Level.WARNING);
        TestSupport.RawServer cacheable = closing(TestSupport.rawServer(s -> {
            while (!TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").isEmpty()) {
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 0\r\n\r\n");
            }
        }));
        Path entries = dir.resolve("entries");
        HttpCache cache = HttpCache.builder().store(new DiskCacheStore(entries, 1 << 20)).build();
        Files.delete(entries);
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withFiltersSource(cache));
        String server = "127.0.0.1:" + cacheable.port();
        assertEquals(200, get(proxy, "http://alice:s3cret@" + server + SECRETS));
        String text = "cannot store http://" + server + "/p%2Fath: ";
        assertEquals(text, theLine(stored, "cannot store").substring(0, text.length()));

        List<String> skipped = lines(HttpCache.class.getName(), Level.FINE);
        proxy = proxies.start(TestBootstrap.bootstrap().withFiltersSource(HttpFiltersChain.of((request, flow) -> {
            flow.setFilterConfig(ResponseCompressor.PerRoute.class, ResponseCompressor.PerRoute.of(1000, null));
            return null;
        }, cache)));
        assertEquals(200, get(proxy, url()));
        assertEquals("not caching " + shown() + ": the exchange has a per-route compression config", theLine(skipped, "not caching"));
    }
}
