package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.http3.HeaderField;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.extras.RequestMirror;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpResponse;
import org.microproxy.impl.LookupsProbe;
import org.microproxy.stats.Counter;
import org.microproxy.stats.Gauge;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;
import org.microproxy.tls.SslContexts;

/**
 * The name lookups of requests whose DNS server does not answer: they hold no thread that other
 * requests need, end in time, and are so many at once for a client that others get theirs.
 */
@Timeout(60)
class NameLookupsTest {

    private static final Duration LONG = Duration.ofMinutes(5);

    private enum Client { HTTP1, HTTP2, HTTP3 }

    private final RecordedFlows flows = new RecordedFlows();
    private final List<AutoCloseable> closing = new ArrayList<>();
    private final CountDownLatch release = new CountDownLatch(1);
    /** The names looked up, and whether on a virtual thread. */
    private final List<String> asked = new CopyOnWriteArrayList<>();
    private final List<Boolean> virtual = new CopyOnWriteArrayList<>();
    private final SelfSignedSslContextSource listener = new SelfSignedSslContextSource();
    private TestSupport.RawServer server;
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        release.countDown();
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    private <T extends AutoCloseable> T closing(T c) {
        closing.add(c);
        return c;
    }

    /** Answers at once, but for {@code *.slow.test}: not until the test ends, whatever interrupts it, as the JDK's lookup. */
    private InetSocketAddress resolve(String host, int port) throws UnknownHostException {
        asked.add(host);
        virtual.add(Thread.currentThread().isVirtual());
        if (!host.endsWith(".slow.test")) return server.address();
        boolean interrupted = false;
        while (true) {
            try {
                release.await();
                break;
            } catch (InterruptedException e) {
                interrupted = true;
            }
        }
        if (interrupted) Thread.currentThread().interrupt();
        throw new UnknownHostException(host);
    }

    private HttpProxyServerBootstrap bootstrap(Client client) {
        server = closing(TestSupport.rawServer(s -> {
            String head;
            while ((head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")).endsWith("\r\n\r\n")) {
                boolean last = head.startsWith("GET /last ");
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                        + (last ? "Connection: close\r\n" : "") + "\r\nok");
                if (last) return;
            }
        }));
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withMetrics(true).plusActivityTracker(flows)
                .withServerResolver(this::resolve);
        return switch (client) {
            case HTTP1 -> b;
            case HTTP2 -> b.withHttp2Cleartext(true);
            case HTTP3 -> b.withSslContextSource(listener).withHttp3(true);
        };
    }

    /** The status of a {@code CONNECT} on a connection of its own, by {@code user} if one is given. */
    private int connect(Client client, String target, String user) throws IOException {
        String login = user == null ? null
                : "Basic " + Base64.getEncoder().encodeToString((user + ":pw").getBytes(StandardCharsets.UTF_8));
        return switch (client) {
            case HTTP1 -> {
                Socket s = closing(new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort()));
                yield RawProxyClient.connect(s, target,
                        login == null ? new String[0] : new String[] {"Proxy-Authorization: " + login}).status();
            }
            case HTTP2 -> {
                H2StreamClient h2 = closing(H2StreamClient.cleartext(proxy.getListenAddress(), "unused:1"));
                yield h2.open(login == null ? H2StreamClient.connect(target)
                        : H2StreamClient.connect(target, "proxy-authorization", login), false).status();
            }
            case HTTP3 -> {
                H3TestClient h3 = closing(H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK,
                        proxy.getListenAddress().getPort()), "localhost", listener.getCertificate()));
                yield h3.open(login == null ? H3TestClient.connect(target)
                        : H3TestClient.connect(target, new HeaderField("proxy-authorization", login))).status;
            }
        };
    }

    private int get(String url, String... fields) throws IOException {
        try (Socket s = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            return RawProxyClient.exchange(s, "GET " + url + " HTTP/1.1\r\nHost: " + java.net.URI.create(url).getAuthority()
                    + "\r\nConnection: close\r\n" + String.join("", fields) + "\r\n").status();
        }
    }

    /** Starts a request that is not expected to be answered while the test runs. */
    private CompletableFuture<Integer> begin(java.util.concurrent.Callable<Integer> request) {
        CompletableFuture<Integer> status = new CompletableFuture<>();
        Thread.ofVirtual().start(() -> {
            try {
                status.complete(request.call());
            } catch (Throwable e) {
                status.completeExceptionally(e);
            }
        });
        return status;
    }

    private long counter(String name) {
        return ((Counter) proxy.getStats().get(name)).value();
    }

    /** The lookups that run or wait to. */
    private long lookups() {
        return ((Gauge) proxy.getStats().get("dns.query_active")).value()
                + ((Gauge) proxy.getStats().get("dns.query_pending")).value();
    }

    private void assertFlag(int status, ResponseFlag flag, String details) {
        FlowRecord r = flows.await("a " + status + " record", x -> x.responseCode() == status);
        assertEquals(Set.of(flag), Set.copyOf(r.responseFlags()));
        assertEquals(details, r.responseCodeDetails());
    }

    /** A native lookup on a virtual thread holds its carrier, of which the JDK makes 256 at most. */
    @ParameterizedTest
    @CsvSource({"HTTP1,false", "HTTP2,false", "HTTP3,false", "HTTP1,true", "HTTP2,true", "HTTP3,true"})
    void runOnPlatformThreads(Client client, boolean ofAChainedProxy) throws Exception {
        HttpProxyServerBootstrap b = bootstrap(client);
        if (ofAChainedProxy) {
            b.withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(
                    InetSocketAddress.createUnresolved("proxy.test", server.port()))));
        }
        proxy = b.start();
        assertEquals(200, connect(client, "server.test:81", null));
        assertEquals(List.of(ofAChainedProxy ? "proxy.test" : "server.test"), asked);
        assertEquals(List.of(false), virtual);
    }

    @ParameterizedTest
    @EnumSource(Client.class)
    void aNameWithoutAnAnswerFailsInTimeAndIsLeftAlone(Client client) throws Exception {
        proxy = bootstrap(client).start();
        LookupsProbe.times(proxy, Duration.ofMillis(200), LONG);
        assertEquals(502, connect(client, "a.slow.test:81", null));
        assertFlag(502, ResponseFlag.DNS_RESOLUTION_FAILED, "proxy_failure:unresolved_host");
        assertEquals(502, connect(client, "a.slow.test:81", null));
        assertEquals(List.of("a.slow.test"), asked);
        assertEquals(1, counter("dns.query_timeout"));
        assertEquals(200, connect(client, "server.test:81", null));
        // Later it is asked for again.
        LookupsProbe.times(proxy, Duration.ofMillis(200), Duration.ZERO);
        assertEquals(502, connect(client, "a.slow.test:81", null));
        assertEquals(List.of("a.slow.test", "server.test", "a.slow.test"), asked);
        assertEquals(3, counter("dns.query_attempt"));
    }

    @Test
    void aChainedProxysNameWithoutAnAnswerFailsInTime() throws Exception {
        proxy = bootstrap(Client.HTTP1).withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(
                InetSocketAddress.createUnresolved("proxy.slow.test", 81)))).start();
        LookupsProbe.times(proxy, Duration.ofMillis(200), LONG);
        assertEquals(502, get("http://server.test/"));
        assertFlag(502, ResponseFlag.UPSTREAM_CONNECTION_FAILURE, "proxy_failure:connect_failed");
    }

    @Test
    void aChainedProxysNameIsRefusedToo() throws Exception {
        proxy = bootstrap(Client.HTTP1).withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(
                InetSocketAddress.createUnresolved("proxy.test", 81)))).start();
        LookupsProbe.bounds(proxy, 0, 0);
        assertEquals(503, get("http://server.test/"));
        assertFlag(503, ResponseFlag.UPSTREAM_OVERFLOW, "proxy_failure:no_connection_available");
    }

    /** One user fills its share: it is refused more, at once, and another user is served as before. */
    @ParameterizedTest
    @EnumSource(Client.class)
    void aClientCannotTakeEveryLookup(Client client) throws Exception {
        proxy = bootstrap(client).withProxyAuthenticator((user, password) -> true).start();
        LookupsProbe.times(proxy, LONG, LONG);
        LookupsProbe.bounds(proxy, 4, 8);
        // Of 4 that run 2 are its own, and of 8 in all 4.
        for (String name : List.of("a", "b", "c", "d")) {
            long before = lookups();
            begin(() -> connect(client, name + ".slow.test:81", "alice"));
            TestSupport.eventually("the lookup of " + name, () -> lookups() > before);
        }
        assertEquals(List.of("a.slow.test", "b.slow.test"), asked);
        assertEquals(503, connect(client, "e.slow.test:81", "alice"));
        assertFlag(503, ResponseFlag.UPSTREAM_OVERFLOW, "proxy_failure:no_connection_available");
        assertEquals(1, counter("dns.rq_pending_overflow"));
        assertEquals(200, connect(client, TestSupport.LOOPBACK.getHostAddress() + ":" + server.port(), "bob"));
        assertEquals(200, connect(client, "server.test:81", "bob"));
        // Nor does a name that alice's requests wait for keep bob waiting behind them.
        begin(() -> connect(client, "c.slow.test:81", "bob"));
        TestSupport.eventually("bob's lookup", () -> asked.contains("c.slow.test"));
        assertFalse(asked.contains("d.slow.test"));
    }

    /** Clients without a login are told apart by their addresses, as trusted proxies give them. */
    @Test
    void anAddressCannotTakeEveryLookup() throws Exception {
        proxy = bootstrap(Client.HTTP1).withTrustedProxies("127.0.0.0/8", "::1/128").start();
        LookupsProbe.times(proxy, LONG, LONG);
        LookupsProbe.bounds(proxy, 2, 2);
        begin(() -> get("http://a.slow.test/", "X-Forwarded-For: 192.0.2.1\r\n"));
        TestSupport.eventually("the lookup", () -> asked.contains("a.slow.test"));
        assertEquals(503, get("http://b.slow.test/", "X-Forwarded-For: 192.0.2.1\r\n"));
        begin(() -> get("http://c.slow.test/", "X-Forwarded-For: 192.0.2.2\r\n"));
        TestSupport.eventually("another address's lookup", () -> asked.contains("c.slow.test"));
    }

    // ---------------------------------------------------------------------------------------
    // Whose a lookup is
    // ---------------------------------------------------------------------------------------

    private enum Way { ABSOLUTE_URI, HTTP1_CONNECT, HTTP2_CONNECT, HTTP3_CONNECT, SESSION, CONNECT_UDP, SOCKS, TRANSPARENT_QUIC, MIRROR }

    /** Whatever way a request comes, its lookup counts for its client. */
    @ParameterizedTest
    @EnumSource(Way.class)
    void countForTheClient(Way way) throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("Lookups CA");
        HttpProxyServerBootstrap b = bootstrap(way == Way.HTTP2_CONNECT ? Client.HTTP2 : way == Way.HTTP3_CONNECT ? Client.HTTP3
                : Client.HTTP1);
        switch (way) {
            case SESSION -> b.withManInTheMiddle(new CertificateAuthorityMitmManager(ca, SslContexts.trustAll()))
                    .withFiltersSource((request, flow) -> HttpFilters.builder().resolveWith(host -> request.method().name()
                            .equals("CONNECT") ? null : InetSocketAddress.createUnresolved("a.slow.test", 1)).build());
            case CONNECT_UDP -> b.withConnectUdp(true);
            case SOCKS -> b.withSocksServer(true);
            case TRANSPARENT_QUIC -> b.withTransparent(true).withTransparentTlsPort(443).withTransparentQuicPort(0)
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(ca, SslContexts.trustAll()));
            case MIRROR -> b.withRequestMirror(RequestMirror.builder().target("http://127.0.0.1:1").build())
                    .withFiltersSource((request, flow) -> new HttpFilters() {
                        @Override
                        public HttpResponse clientToProxyRequest(HttpObject o) {
                            RequestMirror.choose(flow, RequestMirror.Choice.copyTo("http://a.slow.test:81"));
                            return null;
                        }
                    });
            default -> { }
        }
        proxy = b.start();
        LookupsProbe.times(proxy, LONG, LONG);
        InetSocketAddress at = proxy.getListenAddress();
        begin(() -> switch (way) {
            case ABSOLUTE_URI -> get("http://a.slow.test/");
            case HTTP1_CONNECT -> connect(Client.HTTP1, "a.slow.test:81", null);
            case HTTP2_CONNECT -> connect(Client.HTTP2, "a.slow.test:81", null);
            case HTTP3_CONNECT -> connect(Client.HTTP3, "a.slow.test:81", null);
            case SESSION -> {
                Socket s = closing(new Socket(at.getAddress(), at.getPort()));
                RawProxyClient.connect(s, "server.test:80");
                // (The server closes the CONNECT's connection after this one: the next needs another.)
                RawProxyClient.exchange(s, "GET /last HTTP/1.1\r\nHost: server.test\r\n\r\n");
                yield RawProxyClient.exchange(s, "GET / HTTP/1.1\r\nHost: server.test\r\n\r\n").status();
            }
            case CONNECT_UDP -> {
                Socket s = closing(new Socket(at.getAddress(), at.getPort()));
                yield RawProxyClient.exchange(s, "GET /.well-known/masque/udp/a.slow.test/81/ HTTP/1.1\r\nHost: localhost\r\n"
                        + "Connection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n").status();
            }
            case SOCKS -> {
                SocksClient socks = closing(new SocksClient(proxy));
                socks.greet(SocksClient.NO_AUTHENTICATION);
                yield socks.connect("a.slow.test", 81);
            }
            case TRANSPARENT_QUIC -> {
                closing(H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK,
                        proxy.getTransparentQuicAddress().getPort()), "a.slow.test", ca.getCertificate())).get("/");
                yield 200;
            }
            case MIRROR -> get("http://server.test/");
        });
        TestSupport.eventually("the lookup", () -> asked.contains("a.slow.test"));
        assertEquals(List.of(at.getAddress().getHostAddress()), LookupsProbe.askers(proxy));
        assertEquals(List.of(false), virtual.stream().distinct().toList());
    }

    /** Clients that take all they can leave the proxies' and the reverse proxy's names their places. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void namesOfTheConfigurationHavePlacesOfTheirOwn(boolean reverse) throws Exception {
        HttpProxyServerBootstrap b = bootstrap(Client.HTTP1);
        if (reverse) {
            b.withReverseProxy("http://backend.test:81").withFiltersSource((request, flow) -> HttpFilters.builder()
                    .resolveWith(host -> request.uri().equals("/slow")
                            ? InetSocketAddress.createUnresolved("a.slow.test", 81) : null).build());
        } else {
            b.withChainProxyManager(new UpstreamProxyManager("http://proxy.test:81", null, NoProxyRules.parse(".slow.test")));
        }
        proxy = b.start();
        LookupsProbe.times(proxy, LONG, LONG);
        LookupsProbe.bounds(proxy, 1, 1);
        String host = proxy.getListenAddress().getAddress().getHostAddress() + ":" + proxy.getListenAddress().getPort();
        String slow = reverse ? "http://" + host + "/slow" : "http://a.slow.test/";
        begin(() -> reverse ? path("/slow") : get(slow));
        TestSupport.eventually("the lookup", () -> asked.contains("a.slow.test"));
        assertEquals(200, reverse ? path("/") : get("http://server.test/"));
        assertEquals(List.of("a.slow.test", reverse ? "backend.test" : "proxy.test"), asked);
    }

    /**
     * A client gets no such place by naming the same server, nor for what a chained proxy manager of
     * the user's own answers, which may be made of what the client sent.
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void namesOfTheConfigurationAreNotForClients(boolean ofAManager) throws Exception {
        HttpProxyServerBootstrap b = bootstrap(Client.HTTP1);
        if (ofAManager) {
            b.withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(InetSocketAddress.createUnresolved("proxy.test", 81))));
        } else {
            b.withRequestMirror(RequestMirror.builder().target("http://mirror.test:81").percent(0).build());
        }
        proxy = b.start();
        LookupsProbe.bounds(proxy, 0, 0);
        LookupsProbe.configuredBounds(proxy, 10, 10);
        assertEquals(503, get(ofAManager ? "http://server.test/" : "http://mirror.test:81/"));
        assertEquals(List.of(), asked);
    }

    private int path(String path) throws IOException {
        try (Socket s = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            return RawProxyClient.exchange(s, "GET " + path + " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").status();
        }
    }

    /** Too many lookups say nothing of a server that speaks HTTP/3: it is asked over HTTP/3 again. */
    @Test
    void tooManyAreNoFailureOfAnHttp3Server() throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("Lookups CA");
        H3TestOrigin h3 = closing(new H3TestOrigin(ca, 0));
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).plusActivityTracker(flows)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(ca, ca.clientContext())).withHttp3Upstream(true)
                .withHttp3UpstreamHosts("^origin\\.test:").withServerResolver((host, port) -> {
                    asked.add(host);
                    return new InetSocketAddress(TestSupport.LOOPBACK, port);
                }).start();
        LookupsProbe.bounds(proxy, 0, 0);
        assertEquals(503, get("https://origin.test:" + h3.port() + "/hello"));
        assertFlag(503, ResponseFlag.UPSTREAM_OVERFLOW, "proxy_failure:no_connection_available");
        assertEquals(1, counter("dns.rq_pending_overflow"), "looked up again for TCP");
        LookupsProbe.defaultBounds(proxy);
        assertEquals(200, get("https://origin.test:" + h3.port() + "/hello"));
        assertEquals(1, h3.requests.get());
    }

    /** A clone runs the same mirror: neither its start nor its stop takes the other's resolver from the copies. */
    @Test
    void aCloneLeavesTheMirrorItsResolver() throws Exception {
        AtomicInteger copies = new AtomicInteger();
        TestSupport.RawServer mirror = closing(TestSupport.rawServer(s -> {
            TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            copies.incrementAndGet();
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        }));
        HttpProxyServerBootstrap b = bootstrap(Client.HTTP1);
        b.withServerResolver((host, port) -> {
            asked.add(host);
            return host.equals("mirror.test") ? mirror.address() : server.address();
        });
        proxy = b.withRequestMirror(RequestMirror.builder().target("http://mirror.test:81").build()).start();
        HttpProxyServer clone = proxy.clone().withPort(0).start();
        assertEquals(200, get("http://server.test/"));
        TestSupport.eventually("a copy", () -> copies.get() == 1);
        clone.abort();
        assertEquals(200, get("http://server.test/"));
        TestSupport.eventually("a copy after the clone's end", () -> copies.get() == 2);
    }

    @Test
    void stopsWithTheProxy() throws Exception {
        proxy = bootstrap(Client.HTTP1).start();
        LookupsProbe.times(proxy, LONG, LONG);
        CompletableFuture<Integer> status = begin(() -> get("http://a.slow.test/"));
        TestSupport.eventually("the lookup", () -> asked.contains("a.slow.test"));
        CompletableFuture<Void> stopped = CompletableFuture.runAsync(proxy::abort);
        stopped.get(30, TimeUnit.SECONDS);
        assertTrue(status.handle((s, e) -> true).get(30, TimeUnit.SECONDS));
    }
}
