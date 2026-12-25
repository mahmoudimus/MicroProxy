package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.LOOPBACK;
import static org.microproxy.TestSupport.eventually;
import static org.microproxy.TestSupport.readUntil;
import static org.microproxy.TestSupport.write;

import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http2.HeaderField;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.impl.ConnectionLimitsProbe;
import org.microproxy.tls.BrowserProfile;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SslContexts;

/**
 * Requests of every kind, to servers that fail in every way, by clients that leave when they like: once all is over, nothing
 * is held for anybody.
 */
@Timeout(value = 170, unit = TimeUnit.SECONDS)
class ServerConnectionsSoakTest {

    private static final int CLIENTS = 12;
    /** For clients' connections, little enough to be used up. */
    private static final long MEMORY = 2L << 20;
    private static final int REQUESTS = Integer.getInteger("microproxy.soak", 1500);

    private final List<AutoCloseable> closing = new ArrayList<>();
    private final Map<String, AtomicInteger> seen = new ConcurrentHashMap<>();
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    private <T extends AutoCloseable> T closing(T c) {
        closing.add(c);
        return c;
    }

    private void saw(String what) {
        seen.computeIfAbsent(what, w -> new AtomicInteger()).incrementAndGet();
    }

    private static int any(int n) {
        return ThreadLocalRandom.current().nextInt(n);
    }

    /** Answers, answers half, closes, or says nothing; switches protocols if asked to. */
    private static void http1(Socket s) throws IOException {
        for (String head; !(head = readUntil(s.getInputStream(), "\r\n\r\n")).isEmpty(); ) {
            switch (any(8)) {
                case 0 -> {
                    return;
                }
                case 1 -> {
                    write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhalf");
                    return;
                }
                case 2 -> {
                    while (s.getInputStream().read() >= 0) { }
                    return;
                }
                case 3 -> {
                    write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                    return;
                }
                default -> {
                    if (head.toLowerCase(java.util.Locale.ROOT).contains("upgrade: websocket")) {
                        write(s.getOutputStream(), "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
                        while (s.getInputStream().read() >= 0) { }
                        return;
                    }
                    write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                }
            }
        }
    }

    /** The same over HTTP/2: also streams that it did not process, and a connection that ends. */
    private static void http2(H2TestOrigin.Stream s) throws Exception {
        switch (any(8)) {
            case 0 -> s.conn.goAway(0, ErrorCode.NO_ERROR);
            case 1 -> s.reset(ErrorCode.REFUSED_STREAM);
            case 2 -> s.reset(ErrorCode.INTERNAL_ERROR);
            case 3 -> s.conn.goAway(0, ErrorCode.INTERNAL_ERROR);
            default -> {
                s.respond(200, false);
                s.data(new byte[any(2) * 1000], true);
            }
        }
    }

    private ChainedProxy http2Proxy(InetSocketAddress address) {
        return new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return address;
            }

            @Override
            public boolean http2() {
                return true;
            }
        };
    }

    private static ChainedProxy tlsProxy(InetSocketAddress address, CertificateAuthority ca) {
        return new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return address;
            }

            @Override
            public boolean requiresEncryption() {
                return true;
            }

            @Override
            public javax.net.ssl.SSLContext getSslContext() {
                return ca.clientContext();
            }
        };
    }

    @Test
    void nothingIsLeftBehind() throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("Soak CA");
        List<TestSupport.RawServer> plain = new ArrayList<>();
        for (int i = 0; i < 12; i++) plain.add(closing(TestSupport.rawServer(ServerConnectionsSoakTest::http1)));
        H2TestOrigin tls = closing(new H2TestOrigin(ca.serverContext("a.test", "b.test"), new H2TestOrigin.Options(),
                ServerConnectionsSoakTest::http2));
        H2TestOrigin.Options cleartext = new H2TestOrigin.Options();
        cleartext.cleartext = true;
        H2TestOrigin chained = closing(new H2TestOrigin(null, cleartext, ServerConnectionsSoakTest::http2));
        H3TestOrigin quic = closing(new H3TestOrigin(ca, 0, false));
        TestSupport.RawServer encrypted = closing(TestSupport.rawServer(raw -> {
            Socket s = ca.serverContext("127.0.0.1").getSocketFactory().createSocket(raw, null, raw.getPort(), true);
            ((javax.net.ssl.SSLSocket) s).setUseClientMode(false);
            if (any(8) > 0) http1(s);
        }));
        Socket refusing = closing(TestSupport.refusingPort());
        InetSocketAddress none = new InetSocketAddress(LOOPBACK, refusing.getLocalPort());
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withMetrics(true).withHttp2Cleartext(true)
                .withAcceptProxyProtocol(true).withProxyProtocolTrustedSources("127.0.0.1")
                .withManInTheMiddle(new CertificateAuthorityMitmManager(ca, SslContexts.trustAll()))
                .withHttp2Upstream(true).withHttp2Options(Http2Options.builder().coalesceConnections(true).build())
                .withHttp3Upstream(true).withHttp3UpstreamHosts("^origin\\.test:")
                .withHttp3Options(Http3Options.builder().upstreamProfile(BrowserProfile.chrome156()).build())
                .withServerResolver((host, port) -> new InetSocketAddress(LOOPBACK, port))
                .withSharedServerConnectionPool(true).withPoolSharedMitmConnections(true)
                .withChainedProxyRetryBackoff(RetryBackoff.fixed(Duration.ofMillis(150)).unbudgeted())
                .withMaxStreamDuration(Duration.ofMillis(300))
                .withFiltersSource((request, flow) -> new HttpFiltersAdapter(request, flow) {
                    // (Now and then one refuses a connection, at each point where it may.)
                    private void perhaps() {
                        if (any(25) == 0) throw new IllegalStateException("of a test");
                    }

                    @Override
                    public void proxyToServerConnectionStarted() {
                        perhaps();
                    }

                    @Override
                    public void proxyToServerConnectionSSLHandshakeStarted() {
                        perhaps();
                    }

                    @Override
                    public void proxyToServerConnectionSucceeded(FullFlowContext serverContext) {
                        perhaps();
                    }
                })
                .withChainProxyManager((request, queue, details) -> {
                    if (request.uri().contains("chained.test")) {
                        if (any(3) == 0) queue.add(() -> none);
                        queue.add(http2Proxy(chained.address()));
                    } else if (request.uri().contains("encrypted.test")) {
                        if (any(3) == 0) queue.add(() -> none);
                        queue.add(tlsProxy(encrypted.address(), ca));
                    } else {
                        queue.add(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
                    }
                });
        // (48 for clients, and 12 for one.)
        ConnectionLimitsProbe.descriptors(b, 64, 2 * MEMORY);
        proxy = b.start();
        closing(proxy::abort);

        List<Thread> clients = new ArrayList<>();
        List<Throwable> failed = new java.util.concurrent.CopyOnWriteArrayList<>();
        AtomicInteger left = new AtomicInteger(REQUESTS);
        for (int i = 0; i < CLIENTS; i++) {
            // (Some are IPv6 clients in networks of one /56.)
            String address = i % 5 < 3 ? "203.0.113." + (1 + i % 5) : "2001:db8:0:" + i + "::1";
            boolean multiplexed = i % 3 == 0;
            Random random = new Random(i);
            clients.add(Thread.ofVirtual().start(() -> {
                while (left.getAndDecrement() > 0) {
                    try {
                        if (multiplexed) overHttp2(address, random, plain, tls.port(), quic.port(), none.getPort());
                        else overHttp1(address, random, plain, tls.port(), quic.port(), none.getPort());
                    } catch (IOException | NumberFormatException e) { // (a chunked answer that is cut)
                        saw("closed");
                    } catch (Throwable t) {
                        failed.add(t);
                    }
                }
            }));
        }
        // All the while no more is held than there is, but for the little that a request may have besides.
        long most = 0;
        int files = 0;
        for (Thread t : clients) {
            while (!t.join(Duration.ofMillis(1))) {
                most = Math.max(most, ConnectionLimitsProbe.bytes(proxy));
                files = Math.max(files, ConnectionLimitsProbe.current(proxy) + ConnectionLimitsProbe.servers(proxy));
            }
        }
        assertTrue(most > MEMORY / 2 && most <= MEMORY + MEMORY / 8, most + " bytes at once");
        assertTrue(files > 12 && files <= 48 + 48 / 8, files + " descriptors at once");
        for (Throwable t : failed) throw new AssertionError(t);
        eventually("the clients have left", () -> ConnectionLimitsProbe.current(proxy) == 0);
        assertTrue(seen.containsKey("200") && seen.containsKey("503"), seen.toString());
        // What is open still is idle, but for tunnels that end now: it gives way.
        eventually("the idle ones give way", () -> {
            try {
                ConnectionLimitsProbe.fill(proxy, null).close();
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
            return ConnectionLimitsProbe.servers(proxy) == 0;
        });
        assertTrue(ConnectionLimitsProbe.holdNothing(proxy), ConnectionLimitsProbe.bytes(proxy) + " bytes held");
        assertEquals(0, ConnectionLimitsProbe.trackedClients(proxy));
    }

    /** Where a request goes: a URL for one of the servers. */
    private static String url(Random random, List<TestSupport.RawServer> plain, int tls, int quic, int none) {
        return switch (random.nextInt(11)) {
            case 0, 1 -> "https://" + (random.nextBoolean() ? "a" : "b") + ".test:" + tls + "/";
            case 2 -> "https://origin.test:" + quic + "/hello";
            case 3, 4 -> "http://chained.test/";
            case 5 -> "http://127.0.0.1:" + none + "/";
            case 6 -> "http://encrypted.test/";
            default -> "http://127.0.0.1:" + plain.get(random.nextInt(plain.size())).port() + "/";
        };
    }

    private void overHttp1(String address, Random random, List<TestSupport.RawServer> plain, int tls, int quic, int none) throws Exception {
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            s.setSoTimeout(20_000);
            write(s.getOutputStream(), H2StreamClient.proxyHeader(address));
            for (int i = random.nextInt(4); i >= 0; i--) {
                String url = url(random, plain, tls, quic, none);
                String host = java.net.URI.create(url).getAuthority();
                int kind = random.nextInt(8);
                String request = kind == 0 ? "CONNECT " + host + (host.contains(":") ? "" : ":443") + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n"
                        : "GET " + url + " HTTP/1.1\r\nHost: " + host + "\r\n"
                        + (kind == 1 ? "Upgrade: websocket\r\nConnection: Upgrade\r\n" : "") + "\r\n";
                if (random.nextInt(6) == 0) {
                    // It leaves without the answer, at once or while it is on its way.
                    write(s.getOutputStream(), request);
                    if (random.nextBoolean()) Thread.sleep(random.nextInt(20));
                    saw("left");
                    return;
                }
                RawProxyClient.Response r = RawProxyClient.exchange(s, request);
                saw(String.valueOf(r.status()));
                if (kind <= 1 || r.status() == 101) return;
            }
        }
    }

    private void overHttp2(String address, Random random, List<TestSupport.RawServer> plain, int tls, int quic, int none) throws Exception {
        try (H2StreamClient c = H2StreamClient.from(address, proxy.getListenAddress(), "x.test")) {
            List<H2StreamClient.Stream> open = new ArrayList<>();
            for (int i = 0; i < 1 + random.nextInt(30); i++) {
                java.net.URI url = java.net.URI.create(url(random, plain, tls, quic, none));
                open.add(random.nextInt(8) == 0
                        ? c.open(H2StreamClient.connect(url.getHost() + ":" + (url.getPort() < 0 ? 443 : url.getPort())), false)
                        : c.open(List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", url.getScheme()),
                                new HeaderField(":authority", url.getAuthority()), new HeaderField(":path", "/hello")), true));
            }
            for (H2StreamClient.Stream s : open) {
                if (random.nextInt(6) == 0) {
                    s.reset(ErrorCode.CANCEL);
                    saw("left");
                } else {
                    try {
                        saw(String.valueOf(s.status()));
                    } catch (IOException | NumberFormatException e) { // (a chunked answer that is cut)
                        saw("reset");
                    }
                }
            }
        }
    }
}
