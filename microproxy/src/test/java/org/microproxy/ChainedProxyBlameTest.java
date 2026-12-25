package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * What outlier detection holds against a chained proxy. A client chooses the server, so what a
 * server may have caused must not have the proxy passed over for everybody.
 */
class ChainedProxyBlameTest {

    /** How a chained proxy treats one connection. */
    private interface Manner {
        void treat(Socket s) throws Exception;
    }

    private final List<AutoCloseable> closeables = new ArrayList<>();
    private final CountDownLatch over = new CountDownLatch(1);
    private final StatsRegistry stats = StatsRegistry.create();
    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    /** The connections the first chained proxy got. */
    private final AtomicInteger asked = new AtomicInteger();
    private final AtomicInteger told = new AtomicInteger();
    private String cluster;

    @AfterEach
    void tearDown() throws Exception {
        over.countDown();
        proxies.close();
        for (AutoCloseable c : closeables) c.close();
    }

    private static Manner http(String answer) {
        return s -> {
            String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            // (Asked for itself, it answers what most do.)
            TestSupport.write(s.getOutputStream(), head.startsWith("OPTIONS * ") ? "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n" : answer);
        };
    }

    private static Manner status(String status) {
        return http("HTTP/1.1 " + status + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    }

    private static Manner socks5(int code) {
        return s -> {
            InputStream in = s.getInputStream();
            in.readNBytes(3);
            s.getOutputStream().write(new byte[] {5, 0});
            byte[] head = in.readNBytes(4);
            if (head.length < 4) return;
            in.readNBytes((head[3] == 1 ? 4 : in.read()) + 2);
            if (code >= 0) s.getOutputStream().write(new byte[] {5, (byte) code, 0, 1, 0, 0, 0, 0, 0, 0});
        };
    }

    /** Silent to requests for the server that the client names, and there when it is asked for itself. */
    private Manner silentForServers(ChainedProxyType type) {
        return s -> {
            InputStream in = s.getInputStream();
            if (type == ChainedProxyType.HTTP) {
                if (TestSupport.readUntil(in, "\r\n\r\n").startsWith("OPTIONS * ")) {
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\n\r\n");
                    return;
                }
            } else if (type == ChainedProxyType.SOCKS5) {
                in.readNBytes(3);
                s.getOutputStream().write(new byte[] {5, 0});
                if (in.read() < 0) return;
            } else {
                byte[] request = in.readNBytes(9);
                if (request[2] == 0 && request[3] == 0) {
                    s.getOutputStream().write(new byte[] {0, 91, 0, 0, 0, 0, 0, 0});
                    return;
                }
            }
            over.await();
        };
    }

    private ChainedProxy proxy(ChainedProxyType type, Manner manner) {
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            asked.incrementAndGet();
            try {
                manner.treat(s);
            } catch (IOException e) {
                throw e;
            } catch (Exception e) {
                throw new IOException(e);
            }
        });
        closeables.add(server);
        cluster = "cluster.127_0_0_1_" + server.port() + ".outlier_detection.";
        return new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return new InetSocketAddress("127.0.0.1", server.port());
            }

            @Override
            public ChainedProxyType getChainedProxyType() {
                return type;
            }

            @Override
            public void connectionFailed(Throwable cause) {
                told.incrementAndGet();
            }
        };
    }

    /** Two proxies, of which one may be out, and outlier detection's defaults: five failures in a row. */
    private HttpProxyServer start(ChainedProxy first) {
        FailingProxy second = FailingProxy.http("");
        closeables.add(second);
        return proxies.start(TestBootstrap.bootstrap().withStats(stats).withIdleConnectionTimeout(Duration.ofMillis(300)).withConnectTimeout(300)
                .withChainProxyManager(ChainTestSupport.always(first, second))
                .withOutlierDetection(OutlierDetection.builder().maxEjectionPercent(50).build()));
    }

    private static String ask(HttpProxyServer proxy, boolean connect, String host) throws IOException {
        String target = host + (connect ? ":443" : "");
        try (Socket s = ChainTestSupport.open(proxy.getListenAddress())) {
            s.setSoTimeout(15_000);
            TestSupport.write(s.getOutputStream(), (connect ? "CONNECT " + target : "GET http://" + target + "/") + " HTTP/1.1\r\nHost: "
                    + target + "\r\nConnection: close\r\n\r\n");
            return TestSupport.readUntil(s.getInputStream(), "\r\n").strip();
        }
    }

    private long stat(String name) {
        return MetricsAssertions.value(stats, cluster + name);
    }

    static Stream<Arguments> aServersDoings() {
        List<Arguments> all = new ArrayList<>();
        for (String s : new String[] {"500 Oops", "502 Bad Gateway", "503 Service Unavailable", "504 Gateway Timeout", "403 Forbidden",
            "407 Proxy Authentication Required"}) {
            all.add(Arguments.of("CONNECT, " + s, ChainedProxyType.HTTP, true, status(s)));
            all.add(Arguments.of("GET, " + s, ChainedProxyType.HTTP, false, status(s)));
        }
        for (boolean connect : new boolean[] {true, false}) {
            all.add(Arguments.of("closed, " + connect, ChainedProxyType.HTTP, connect, http("")));
            all.add(Arguments.of("nonsense, " + connect, ChainedProxyType.HTTP, connect, http("what?\r\n\r\n")));
        }
        for (int code = 1; code <= 8; code++) all.add(Arguments.of("SOCKS5 " + code, ChainedProxyType.SOCKS5, true, socks5(code)));
        all.add(Arguments.of("SOCKS5 nonsense, code", ChainedProxyType.SOCKS5, true, socks5(99)));
        all.add(Arguments.of("SOCKS5 closed", ChainedProxyType.SOCKS5, true, socks5(-1)));
        all.add(Arguments.of("SOCKS4 refused", ChainedProxyType.SOCKS4, true, (Manner) s -> {
            s.getInputStream().read(new byte[512]);
            s.getOutputStream().write(new byte[] {0, 91, 0, 0, 0, 0, 0, 0});
        }));
        return all.stream();
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("aServersDoings")
    void whatAServerMayHaveCausedIsNotHeldAgainstTheProxy(String what, ChainedProxyType type, boolean connect, Manner manner) throws Exception {
        ChainedProxy first = proxy(type, manner);
        HttpProxyServer proxy = start(first);
        for (int i = 0; i < 12; i++) ask(proxy, connect, "one.test");
        assertFalse(org.microproxy.impl.OutlierDetectionProbe.ejected(proxy, first, "other.test:443"));
        assertEquals(0, stat("ejections_detected_consecutive_5xx"));
        assertEquals(0, stat("proxy_checks_failed"));
        // (An answer needs no question.)
        if (what.contains("closed") || what.contains("nonsense")) TestSupport.eventually("a question", () -> stat("proxy_checks") > 0);
        else assertEquals(0, stat("proxy_checks"));
        if (connect) assertEquals(12, told.get(), "the proxy itself hears of each, and the next one is tried");
    }

    /** A server that is silent, or a name for one: the proxy waits for it, and says nothing either. */
    @ParameterizedTest
    @ValueSource(strings = {"CONNECT", "GET", "SOCKS5", "SOCKS4"})
    void aProxyThatWaitsForAServerIsNotPassedOver(String way) throws Exception {
        ChainedProxyType type = way.startsWith("SOCKS") ? ChainedProxyType.valueOf(way) : ChainedProxyType.HTTP;
        ChainedProxy first = proxy(type, silentForServers(type));
        HttpProxyServer proxy = start(first);
        for (int i = 0; i < 7; i++) ask(proxy, !way.equals("GET"), "silent.test");
        TestSupport.eventually("a check", () -> stat("proxy_checks") >= 1);
        assertEquals(1, stat("proxy_checks"), "one, whose answer held for all of them");
        assertEquals(0, stat("proxy_checks_failed"));
        assertFalse(org.microproxy.impl.OutlierDetectionProbe.ejected(proxy, first, "other.test:443"));
    }

    /** A process that hangs: its connections are accepted, and nothing comes. Five requests find that out, and one check. */
    @ParameterizedTest
    @ValueSource(strings = {"CONNECT", "GET", "SOCKS5", "SOCKS4"})
    void aProxyThatAnswersNothingIsPassedOver(String way) throws Exception {
        ChainedProxyType type = way.startsWith("SOCKS") ? ChainedProxyType.valueOf(way) : ChainedProxyType.HTTP;
        ChainedProxy first = proxy(type, s -> over.await());
        HttpProxyServer proxy = start(first);
        for (int i = 0; i < 4; i++) ask(proxy, !way.equals("GET"), "one.test");
        // (Without a greeting's answer a SOCKS5 proxy has not even let the request in: no need to ask.)
        if (!way.equals("SOCKS5")) TestSupport.eventually("a check", () -> stat("proxy_checks_failed") >= 1);
        assertFalse(org.microproxy.impl.OutlierDetectionProbe.ejected(proxy, first, "other.test:443"), "after four");
        ask(proxy, !way.equals("GET"), "one.test");
        TestSupport.eventually("passed over after five", () -> org.microproxy.impl.OutlierDetectionProbe.ejected(proxy, first, "other.test:443"));
        int before = asked.get();
        ask(proxy, !way.equals("GET"), "other.test");
        assertEquals(before, asked.get());
    }

    /** Asked as requests go to it: one that takes nothing but HTTP/2, by ALPN, answers in HTTP/2. */
    @Test
    void aProxyThatInsistsOnHttp2IsAskedInIt() throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("Chained");
        java.net.ServerSocket listener = ca.serverContext("127.0.0.1").getServerSocketFactory().createServerSocket(0, 50, TestSupport.LOOPBACK);
        closeables.add(listener);
        AtomicInteger inHttp2 = new AtomicInteger();
        Thread.ofVirtual().start(() -> {
            while (true) {
                try {
                    javax.net.ssl.SSLSocket s = (javax.net.ssl.SSLSocket) listener.accept();
                    javax.net.ssl.SSLParameters params = s.getSSLParameters();
                    params.setApplicationProtocols(new String[] {"h2"});
                    s.setSSLParameters(params);
                    Thread.ofVirtual().start(() -> {
                        try (s) {
                            s.startHandshake();
                            if ("h2".equals(s.getApplicationProtocol())) {
                                inHttp2.incrementAndGet();
                                // (Its SETTINGS, which come first whoever asks; and no answer to a request.)
                                s.getOutputStream().write(new byte[] {0, 0, 0, 4, 0, 0, 0, 0, 0});
                            }
                            over.await();
                        } catch (IOException | InterruptedException e) {
                            // gone
                        }
                    });
                } catch (IOException e) {
                    return;
                }
            }
        });
        cluster = "cluster.127_0_0_1_" + listener.getLocalPort() + ".outlier_detection.";
        ChainedProxy first = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return new InetSocketAddress("127.0.0.1", listener.getLocalPort());
            }

            @Override
            public boolean requiresEncryption() {
                return true;
            }

            @Override
            public javax.net.ssl.SSLContext getSslContext() {
                return ca.clientContext();
            }

            @Override
            public boolean http2() {
                return true;
            }
        };
        HttpProxyServer proxy = start(first);
        for (int i = 0; i < 6; i++) ask(proxy, true, "silent.test");
        TestSupport.eventually("a question", () -> stat("proxy_checks") >= 1);
        assertEquals(0, stat("proxy_checks_failed"));
        assertFalse(org.microproxy.impl.OutlierDetectionProbe.ejected(proxy, first, "other.test:443"));
        assertTrue(inHttp2.get() >= 2);
    }

    /** The tunnel is the proxy's success as it opens, though the server's TLS in it then fails. */
    @Test
    void anOpenedTunnelIsASuccessWhateverTheServersTlsDoes() throws Exception {
        FailingProxy first = FailingProxy.socks("no TLS");
        closeables.add(first);
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withStats(stats).withReverseProxy("https://server.test")
                .withChainProxyManager(ChainTestSupport.always(first))
                .withOutlierDetection(OutlierDetection.builder().maxEjectionPercent(100).build()));
        for (int round = 0; round < 3; round++) {
            first.state = FailingProxy.State.REFUSES;
            for (int i = 0; i < 4; i++) ask(proxy, false, "server.test");
            first.state = FailingProxy.State.WORKS;
            assertTrue(ask(proxy, false, "server.test").startsWith("HTTP/1.1 502"), "its TLS fails");
        }
        assertEquals(0, MetricsAssertions.value(stats, first.outliers() + "ejections_detected_consecutive_5xx"));
        assertFalse(org.microproxy.impl.OutlierDetectionProbe.ejected(proxy, first, "server.test:443"));
    }

    /** Whatever goes wrong once the tunnel stands is the server's: here it speaks before the TLS that is to start. */
    @Test
    void aServerThatSpeaksFirstInItsTunnelIsNotTheProxysFault() throws Exception {
        ChainedProxy first = proxy(ChainedProxyType.HTTP, http("HTTP/1.1 200 OK\r\n\r\n220 mail.test ESMTP\r\n"));
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withStats(stats).withReverseProxy("https://server.test")
                .withChainProxyManager(ChainTestSupport.always(first))
                .withOutlierDetection(OutlierDetection.builder().maxEjectionPercent(100).build()));
        for (int i = 0; i < 6; i++) assertTrue(ask(proxy, false, "server.test").startsWith("HTTP/1.1 502"));
        assertEquals(0, stat("proxy_checks"));
        assertEquals(0, stat("ejections_detected_consecutive_5xx"));
    }

    /**
     * A connection made through a proxy spelled one way ({@code localhost}) and taken for the same proxy spelled another
     * ({@code 127.0.0.1}), which then fails: that is one upstream, so that at 50% it is the one of one that may not go,
     * not one of two.
     */
    @Test
    void aProxySpelledTwoWaysIsOneUpstreamInTheEjectionPercent() throws Exception {
        AtomicInteger connections = new AtomicInteger();
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            if (TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").startsWith("GET ")) {
                connections.incrementAndGet();
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            }
            // (Silent after its first answer, and when it is asked.)
            s.getInputStream().transferTo(java.io.OutputStream.nullOutputStream());
        });
        closeables.add(server);
        java.net.InetAddress loopback = java.net.InetAddress.getByAddress("localhost", new byte[] {127, 0, 0, 1});
        ChainedProxy wayA = ChainTestSupport.http(new InetSocketAddress(loopback, server.port()));
        ChainedProxy wayB = ChainTestSupport.http(new InetSocketAddress("127.0.0.1", server.port()));
        AtomicInteger lookups = new AtomicInteger();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withStats(stats).withIdleConnectionTimeout(Duration.ofSeconds(1)).withConnectTimeout(300)
                .withChainProxyManager((request, queue, details) -> queue.add(lookups.getAndIncrement() == 0 ? wayA : wayB))
                .withOutlierDetection(OutlierDetection.builder().consecutive5xx(1).maxEjectionPercent(50).build()));
        String get = "GET http://one.test/ HTTP/1.1\r\nHost: one.test\r\n\r\n";
        try (Socket s = ChainTestSupport.open(proxy.getListenAddress())) {
            s.setSoTimeout(15_000);
            TestSupport.write(s.getOutputStream(), get);
            assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")));
            TestSupport.write(s.getOutputStream(), get);
            assertEquals(504, ChainTestSupport.status(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")));
        }
        assertEquals(1, connections.get(), "one connection, through A");
        MetricsAssertions.awaitValue(stats, "cluster.localhost_" + server.port() + ".outlier_detection.ejections_overflow", 1);
        for (ChainedProxy way : List.of(wayA, wayB)) {
            org.junit.jupiter.api.Assertions.assertFalse(org.microproxy.impl.OutlierDetectionProbe.ejected(proxy, way, "one.test:80"));
        }
    }

    /** A client that leaves its request unfinished is to blame for what comes of it: the proxy is not even asked. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aStalledUploadIsNoFailureOfTheProxy(boolean whole) throws Exception {
        org.microproxy.impl.UploadProbe.overdue(Duration.ofMillis(200), Duration.ofSeconds(1));
        try {
            ChainedProxy first = proxy(ChainedProxyType.HTTP, s -> {
                if (TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").startsWith("OPTIONS * ")) return;
                // (It gives up on it, sooner than this proxy.)
                Thread.sleep(1_500);
            });
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withStats(stats).withChainProxyManager(ChainTestSupport.always(first))
                    .withOutlierDetection(OutlierDetection.builder().consecutive5xx(1).maxEjectionPercent(100).build()));
            try (Socket s = ChainTestSupport.open(proxy.getListenAddress())) {
                s.setSoTimeout(15_000);
                TestSupport.write(s.getOutputStream(), "PUT http://one.test/ HTTP/1.1\r\nHost: one.test\r\nContent-Length: 10\r\n\r\n"
                        + (whole ? "0123456789" : "01234"));
                String answer = TestSupport.readUntil(s.getInputStream(), "\r\n");
                assertTrue(answer.startsWith("HTTP/1.1 502"), answer);
            }
            // (A whole request that is closed on may be the proxy's failure: it is asked, and answers.)
            if (whole) TestSupport.eventually("a question", () -> stat("proxy_checks") == 1);
            else assertEquals(0, stat("proxy_checks"));
            assertEquals(0, stat("ejections_detected_consecutive_5xx"));
        } finally {
            org.microproxy.impl.UploadProbe.overdue(Duration.ofSeconds(3), Duration.ofSeconds(1));
        }
    }

    /** Every SOCKS5 proxy answers a greeting, which names no server: one that closes at it does not work. */
    @Test
    void aSocks5ProxyThatClosesAtTheGreetingDoesNotAnswer() throws Exception {
        AtomicInteger connections = new AtomicInteger();
        ChainedProxy first = proxy(ChainedProxyType.SOCKS5, s -> {
            s.getInputStream().readNBytes(3);
            // (The request's connection first: it is let in, and then gets no answer.)
            if (connections.incrementAndGet() > 1) return;
            s.getOutputStream().write(new byte[] {5, 0});
            over.await();
        });
        HttpProxyServer proxy = start(first);
        ask(proxy, true, "one.test");
        TestSupport.eventually("the question", () -> stat("proxy_checks") == 1);
        TestSupport.eventually("its failure", () -> stat("proxy_checks_failed") == 1);
    }

    /** An answer that comes over TLS is one; a proxy whose TLS does not is not asked, as it never let a request in. */
    @Test
    void aProxyOverTlsIsAskedOverTls() throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("Chained");
        java.net.ServerSocket listener = ca.serverContext("127.0.0.1").getServerSocketFactory().createServerSocket(0, 50, TestSupport.LOOPBACK);
        closeables.add(listener);
        List<String> questions = new java.util.concurrent.CopyOnWriteArrayList<>();
        Thread.ofVirtual().start(() -> {
            while (true) {
                try {
                    Socket s = listener.accept();
                    Thread.ofVirtual().start(() -> {
                        try (s) {
                            String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
                            if (head.startsWith("OPTIONS")) {
                                questions.add(head);
                                TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                            }
                            // (And else closes.)
                        } catch (IOException e) {
                            // gone
                        }
                    });
                } catch (IOException e) {
                    return;
                }
            }
        });
        cluster = "cluster.127_0_0_1_" + listener.getLocalPort() + ".outlier_detection.";
        ChainedProxy first = ChainTestSupport.encrypted(new InetSocketAddress("127.0.0.1", listener.getLocalPort()), ca.clientContext());
        HttpProxyServer proxy = start(first);
        for (int i = 0; i < 6; i++) ask(proxy, true, "one.test");
        TestSupport.eventually("a check", () -> stat("proxy_checks") == 1);
        assertEquals(0, stat("proxy_checks_failed"));
        String question = questions.getFirst();
        assertTrue(question.startsWith("OPTIONS * HTTP/1.1\r\nHost: 127.0.0.1:" + listener.getLocalPort() + "\r\nMax-Forwards: 0\r\n"), question);
        assertFalse(question.contains("one.test") || question.contains("Authorization"), question);
    }

    /** What an https server answers in the tunnel, or that it answers nothing, is its own. */
    @Test
    void whatComesThroughATunnelIsTheServers() throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("Origin");
        CertificateAuthority mitm = CertificateAuthority.generate("Proxy");
        com.sun.net.httpserver.HttpServer origin = TestSupport.httpsOrigin(ca.serverContext("localhost"), x -> {
            if (x.getRequestURI().getPath().equals("/close")) {
                x.close();
                return;
            }
            TestSupport.fixed(500, "its own").handle(x);
        });
        closeables.add(() -> origin.stop(0));
        HttpProxyServer working = proxies.start(TestBootstrap.bootstrap());
        ChainedProxy first = ChainTestSupport.http(new InetSocketAddress("127.0.0.1", working.getListenAddress().getPort()));
        cluster = "cluster.127_0_0_1_" + working.getListenAddress().getPort() + ".outlier_detection.";
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withStats(stats)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(mitm, ca.clientContext()))
                .withChainProxyManager(ChainTestSupport.always(first, ChainTestSupport.http(new InetSocketAddress("127.0.0.1", 1))))
                .withOutlierDetection(OutlierDetection.builder().maxEjectionPercent(50).build()));
        for (String path : List.of("/", "/close")) {
            for (int i = 0; i < 6; i++) {
                TestSupport.get(TestSupport.client(proxy, mitm.clientContext()), "https://localhost:" + origin.getAddress().getPort() + path);
            }
        }
        assertFalse(org.microproxy.impl.OutlierDetectionProbe.ejected(proxy, first, "localhost:" + origin.getAddress().getPort()));
        assertEquals(0, stat("ejections_detected_consecutive_5xx"));
        assertEquals(0, stat("proxy_checks"));
    }

    /** With a fallback to a direct connection, an ejection sends everybody past the proxy: no client brings that about. */
    @Test
    void noClientSendsTheOthersPastTheProxy() throws Exception {
        FailingProxy only = FailingProxy.http("through the proxy");
        closeables.add(only);
        String url = "http://127.0.0.1:" + only.port();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withStats(stats)
                .withChainProxyManager(new UpstreamProxyManager(url, url, NoProxyRules.parse("")).withFallbackToDirect(true))
                .withOutlierDetection(OutlierDetection.builder().maxEjectionPercent(50).build()));
        only.status = 502;
        for (int i = 0; i < 12; i++) assertEquals("HTTP/1.1 502 Its Own", ask(proxy, false, "dead.test"));
        only.status = 200;
        assertEquals("HTTP/1.1 200 Its Own", ask(proxy, false, "alive.test"));
        assertEquals(13, only.requests.get());
    }
}
