package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.RetryPolicy.RetryOn;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.FullHttpRequest;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * A request that goes again after one through a chained proxy whose {@link ChainedProxy#filterRequest}
 * changed it: as the client and the filters made it, to the byte, with one framing that fits its body.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class HopRetryTest {

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final List<AutoCloseable> closeables = new ArrayList<>();
    /** What the {@link #answering} proxies got: connections, and each head's lengths, before aggregation. */
    private final AtomicInteger opened = new AtomicInteger();
    private final List<List<String>> lengths = new CopyOnWriteArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        proxies.close();
        for (AutoCloseable c : closeables) c.close();
    }

    /** A peer that answers each connection's one request, then keeps every byte the proxy sent on it. */
    private final class RawPeer {
        final List<String> requests = new CopyOnWriteArrayList<>();
        final TestSupport.RawServer server;

        RawPeer(int status) {
            server = TestSupport.rawServer(s -> {
                InputStream in = s.getInputStream();
                String head = TestSupport.readUntil(in, "\r\n\r\n");
                if (head.isEmpty()) return;
                ByteArrayOutputStream body = new ByteArrayOutputStream();
                if (!values(head, "Transfer-Encoding").isEmpty()) {
                    // (Its trailers, if any, end in the same empty line.)
                    body.writeBytes(TestSupport.readUntil(in, "\r\n0\r\n").getBytes(StandardCharsets.ISO_8859_1));
                    String line;
                    do {
                        line = TestSupport.readUntil(in, "\r\n");
                        body.writeBytes(line.getBytes(StandardCharsets.ISO_8859_1));
                    } while (line.length() > 2);
                } else if (!values(head, "Content-Length").isEmpty()) {
                    body.writeBytes(in.readNBytes(Integer.parseInt(values(head, "Content-Length").getFirst())));
                }
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 " + status
                        + " Scripted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                s.shutdownOutput();
                in.transferTo(body);
                requests.add(head + body.toString(StandardCharsets.ISO_8859_1));
            });
            closeables.add(server);
        }

        InetSocketAddress address() {
            return server.address();
        }

        String request() {
            TestSupport.eventually("the request", () -> !requests.isEmpty());
            assertEquals(1, requests.size());
            return requests.getFirst();
        }

        String head() {
            return request().substring(0, request().indexOf("\r\n\r\n"));
        }

        String body() {
            return request().substring(request().indexOf("\r\n\r\n") + 4);
        }
    }

    private static List<String> values(String head, String name) {
        return head.lines().filter(l -> l.regionMatches(true, 0, name + ":", 0, name.length() + 1))
                .map(l -> l.substring(name.length() + 1).strip()).toList();
    }

    /** The ways of the lookups, in turn (the last for any after); null is straight to the server. */
    private static ChainedProxyManager inTurn(ChainedProxy... ways) {
        AtomicInteger n = new AtomicInteger();
        return (request, queue, details) -> {
            ChainedProxy way = ways[Math.min(n.getAndIncrement(), ways.length - 1)];
            queue.add(way != null ? way : ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
        };
    }

    private static HttpProxyServerBootstrap through(ChainedProxy... ways) {
        return TestBootstrap.bootstrap().withChainProxyManager(inTurn(ways)).withRetryPolicy(RetryPolicy.builder()
                .retryOn(RetryOn.FIVE_XX).numRetries(1).retryNonIdempotent(true).backoff(RetryBackoff.none()).build());
    }

    private static ChainedProxy filtering(InetSocketAddress address, boolean http2, Consumer<HttpRequest> filter) {
        return new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return address;
            }

            @Override
            public boolean http2() {
                return http2;
            }

            @Override
            public void filterRequest(HttpObject object) {
                if (object instanceof HttpRequest request) filter.accept(request);
            }
        };
    }

    private static int post(HttpProxyServer proxy, RawPeer origin, String fields, String body) throws IOException {
        String authority = "127.0.0.1:" + origin.address().getPort();
        return ChainTestSupport.status(TestSupport.rawExchange(proxy.getListenAddress(), "POST http://" + authority
                + "/x HTTP/1.1\r\nHost: " + authority + "\r\n" + fields + "Connection: close\r\n\r\n" + body));
    }

    private static final String CHUNKED = "Transfer-Encoding: chunked\r\nTrailer: X-Sum\r\n";
    private static final String CHUNKS = "4\r\nbody\r\n0\r\nX-Sum: 1\r\n\r\n";

    @Test
    void aChunkedRequestGoesAgainChunkedAlone() throws Exception {
        RawPeer origin = new RawPeer(200);
        RawPeer first = new RawPeer(503);
        HttpProxyServer proxy = proxies.start(through(filtering(first.address(), false,
                r -> r.headers().remove("Transfer-Encoding")), null));
        assertEquals(200, post(proxy, origin, CHUNKED, CHUNKS));
        assertEquals(List.of("4"), values(first.head(), "Content-Length"));
        assertEquals("body", first.body());
        assertEquals(List.of("chunked"), values(origin.head(), "Transfer-Encoding"));
        assertEquals(List.of(), values(origin.head(), "Content-Length"));
        assertEquals(CHUNKS, origin.body());
    }

    /** A filter of a chained proxy may leave the length it found, or both framings: what is sent has one. */
    @Test
    void whatAFilterLeavesIsFramedOnce() throws Exception {
        RawPeer origin = new RawPeer(200);
        RawPeer first = new RawPeer(503);
        HttpProxyServer proxy = proxies.start(through(filtering(first.address(), false, r -> {
            ((FullHttpRequest) r).setContent("longer body".getBytes());
            r.headers().set("Transfer-Encoding", "chunked");
        }), null));
        assertEquals(200, post(proxy, origin, "Content-Length: 4\r\n", "body"));
        assertEquals(List.of(), values(first.head(), "Content-Length"));
        assertEquals("b\r\nlonger body\r\n0\r\n\r\n", first.body());
        assertEquals(List.of("4"), values(origin.head(), "Content-Length"));
        assertEquals(List.of(), values(origin.head(), "Transfer-Encoding"));
        assertEquals("body", origin.body());
    }

    /** An HTTP/2 proxy on h2c, {@link #answering} itself. */
    private HttpProxyServer http2Proxy(int status, List<String> seen) {
        return proxies.start(answering(TestBootstrap.bootstrap().withHttp2Cleartext(true), status, seen));
    }

    /** {@code proxy}, which answers {@code status} itself, and tells {@code seen} of each request. */
    private HttpProxyServerBootstrap answering(HttpProxyServerBootstrap proxy, int status, List<String> seen) {
        return proxy.plusActivityTracker(new ActivityTrackerAdapter() {
            @Override
            public void clientConnected(FlowContext flow) {
                opened.incrementAndGet();
            }

            @Override
            public void requestReceivedFromClient(FlowContext flow, HttpRequest head) {
                lengths.add(head.headers().getAll("Content-Length"));
            }
        })
                .withFiltersSource(new HttpFiltersSourceAdapter() {
                    @Override
                    public int getMaximumRequestBufferSizeInBytes() {
                        return 1 << 16;
                    }

                    @Override
                    public HttpFilters filterRequest(HttpRequest original, FlowContext flow) {
                        return new HttpFiltersAdapter(original, flow) {
                            @Override
                            public HttpResponse clientToProxyRequest(HttpObject object) {
                                FullHttpRequest full = (FullHttpRequest) object;
                                seen.add(full.protocolVersion().text() + " " + full.headers().getAll("Content-Length") + " "
                                        + new String(full.content(), StandardCharsets.UTF_8) + " "
                                        + full.headers().getAll("X-Way"));
                                return new DefaultFullHttpResponse(HttpVersion.HTTP_1_1,
                                        HttpResponseStatus.valueOf(status), "");
                            }
                        };
                    }
                });
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void theLengthSentOverHttp2IsTheBodys(boolean http2First) throws Exception {
        RawPeer origin = new RawPeer(200);
        RawPeer http1 = new RawPeer(http2First ? 200 : 503);
        List<String> seen = new CopyOnWriteArrayList<>();
        HttpProxyServer http2 = http2Proxy(http2First ? 503 : 200, seen);
        Consumer<HttpRequest> longer = r -> ((FullHttpRequest) r).setContent("longer body".getBytes());
        ChainedProxy over1 = filtering(http1.address(), false, http2First ? r -> {} : longer);
        ChainedProxy over2 = filtering(http2.getListenAddress(), true, http2First ? longer : r -> {});
        HttpProxyServer proxy = proxies.start(http2First ? through(over2, over1) : through(over1, over2));
        assertEquals(200, post(proxy, origin, "Content-Length: 4\r\n", "body"));
        assertEquals(List.of(http2First ? "HTTP/2.0 [11] longer body []" : "HTTP/2.0 [4] body []"), seen);
        assertEquals(List.of(List.of(http2First ? "11" : "4")), lengths);
        assertEquals(List.of(http2First ? "4" : "11"), values(http1.head(), "Content-Length"));
        assertEquals(http2First ? "body" : "longer body", http1.body());
    }

    /** What is changed after the hop's filter stays, also where that had changed the same thing. */
    @Test
    void whatFiltersChangeLaterStays() throws Exception {
        RawPeer origin = new RawPeer(200);
        RawPeer first = new RawPeer(503);
        ChainedProxy hop = filtering(first.address(), false, r -> {
            r.setUri(r.uri() + "?hop");
            r.setMethod(HttpMethod.PUT);
            r.setProtocolVersion(HttpVersion.HTTP_1_0);
            ((FullHttpRequest) r).setContent("the hop's".getBytes());
            ((FullHttpRequest) r).trailingHeaders().set("X-Sum", "hop").set("X-More", "hop");
            r.headers().set("X-Both", "hop").set("X-Hop", "hop").set("X-Client", "hop");
        });
        AtomicInteger attempts = new AtomicInteger();
        HttpProxyServer proxy = proxies.start(through(hop, null).withFiltersSource(new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest original, FlowContext flow) {
                return new HttpFiltersAdapter(original, flow) {
                    private FullHttpRequest request;

                    @Override
                    public HttpResponse proxyToServerRequest(HttpObject object) {
                        request = (FullHttpRequest) object;
                        return null;
                    }

                    @Override
                    public void proxyToServerRequestSending() {
                        if (attempts.getAndIncrement() > 0) return;
                        request.setUri("/filter");
                        request.setMethod(HttpMethod.PATCH);
                        request.setProtocolVersion(HttpVersion.valueOf("HTTP/1.1"));
                        request.setContent("the filter's".getBytes());
                        request.trailingHeaders().set("X-Sum", "filter");
                        request.headers().set("X-Both", "filter");
                    }
                };
            }
        }));
        assertEquals(200, post(proxy, origin, "X-Both: client\r\nX-Client: client\r\n" + CHUNKED, CHUNKS));
        assertEquals("PATCH /filter HTTP/1.1", origin.head().lines().findFirst().orElseThrow());
        assertEquals(List.of("filter"), values(origin.head(), "X-Both"));
        assertEquals(List.of("client"), values(origin.head(), "X-Client"));
        assertEquals(List.of(), values(origin.head(), "X-Hop"));
        assertEquals("c\r\nthe filter's\r\n0\r\nX-Sum: filter\r\n\r\n", origin.body());
    }

    /** Servers tell clients apart by the order and the spelling of their fields. */
    @Test
    void theHeadGoesAgainAsItWas() throws Exception {
        RawPeer first = new RawPeer(503);
        RawPeer origin = new RawPeer(200);
        String fields = "x-one: 1\r\nX-Two: a\r\nAccept: */*\r\nx-two: b\r\nX-THREE: 3\r\nContent-Length: 4\r\nX-Last: z\r\n";
        ChainedProxy hop = filtering(first.address(), false, r -> {
            r.headers().remove("x-one");
            r.headers().set("X-Two", "hop");
            r.headers().remove("x-three");
            r.headers().add("X-Three", "3").set("X-Hop", "hop");
            ((FullHttpRequest) r).setContent("longer body".getBytes());
        });
        assertEquals(200, post(proxies.start(through(hop, null)), origin, fields, "body"));
        String authority = "127.0.0.1:" + origin.address().getPort();
        RawPeer plain = new RawPeer(200);
        assertEquals(200, post(proxies.start(through((ChainedProxy) null)), plain, fields, "body"));
        // (Each proxy names itself in Via by a random number.)
        String via = "microproxy-[0-9a-f]+";
        assertEquals(plain.request().replace("127.0.0.1:" + plain.address().getPort(), authority).replaceAll(via, "it"),
                origin.request().replaceAll(via, "it"));
    }

    /** The manager is asked at each request through a proxy of the client's, for the tunnel to that proxy. */
    @Test
    void aHopsTunnelTheManagerRoutesElsewhereIsOpenedAgainThatWay() throws Exception {
        List<String> connects = new CopyOnWriteArrayList<>();
        // The client's own proxy: answers the CONNECT, then every request on the tunnel.
        TestSupport.RawServer target = TestSupport.rawServer(s -> {
            String connect = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            if (!connect.startsWith("CONNECT ")) return;
            connects.add(connect.lines().findFirst().orElseThrow() + " " + values(connect, "X-Way"));
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\n\r\n");
            while (!TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").isEmpty()) {
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            }
        });
        closeables.add(target);
        try (ChainTestSupport.RecordingConnectProxy a = new ChainTestSupport.RecordingConnectProxy();
                ChainTestSupport.RecordingConnectProxy b = new ChainTestSupport.RecordingConnectProxy()) {
            ChainedProxy wayA = filtering(a.address(), false, r -> r.headers().add("X-Way", "a"));
            ChainedProxy wayB = filtering(b.address(), false, r -> r.headers().add("X-Way", "b"));
            AtomicInteger use = new AtomicInteger();
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                    .withChainProxyManager((request, queue, details) -> queue.add(use.get() == 0 ? wayA : wayB))
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                            Http2ChainedProxyTest.originCa.clientContext())));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, "127.0.0.1:" + target.port())));
                TestSupport.write(client.getOutputStream(), "CONNECT inner.test:80 HTTP/1.1\r\nHost: inner.test:80\r\n\r\n");
                assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
                for (int i = 0; i < 4; i++) {
                    // The first two on the tunnel the first one opened; then the manager routes elsewhere.
                    if (i == 2) use.set(1);
                    TestSupport.write(client.getOutputStream(), "GET /" + i + " HTTP/1.1\r\nHost: inner.test\r\n\r\n");
                    assertEquals(200, ChainTestSupport.status(
                            TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
                }
            }
        }
        assertEquals(List.of("CONNECT inner.test:80 HTTP/1.1 [a]", "CONNECT inner.test:80 HTTP/1.1 [b]"), connects);
    }

    /**
     * A CONNECT forwarded to the client's proxy takes the session's tunnel to that proxy only if
     * the manager still routes it that way: here it routes the next tunnel elsewhere.
     */
    @Test
    void aForwardedConnectTakesTheSessionsTunnelOnlyIfTheManagerStillRoutesItThatWay() throws Exception {
        List<String> connects = new CopyOnWriteArrayList<>();
        TestSupport.RawServer target = connectAnsweringProxy(connects);
        try (ChainTestSupport.RecordingConnectProxy a = new ChainTestSupport.RecordingConnectProxy();
                ChainTestSupport.RecordingConnectProxy b = new ChainTestSupport.RecordingConnectProxy()) {
            ChainedProxy wayA = filtering(a.address(), false, r -> r.headers().add("X-Way", "a"));
            ChainedProxy wayB = filtering(b.address(), false, r -> r.headers().add("X-Way", "b"));
            AtomicInteger use = new AtomicInteger();
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                    .withChainProxyManager((request, queue, details) -> queue.add(use.get() == 0 ? wayA : wayB))
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                            Http2ChainedProxyTest.originCa.clientContext())));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, "127.0.0.1:" + target.port())));
                use.set(1);
                TestSupport.write(client.getOutputStream(), "CONNECT inner.test:80 HTTP/1.1\r\nHost: inner.test:80\r\n\r\n");
                assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
                TestSupport.write(client.getOutputStream(), "GET / HTTP/1.1\r\nHost: inner.test\r\n\r\n");
                assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
            }
        }
        assertEquals(List.of("CONNECT inner.test:80 HTTP/1.1 [b]"), connects);
    }

    /**
     * The manager is asked once for the tunnel a hop's request takes when its route changed: a
     * manager whose next answer differs (B, then A again) still has the request go B's way.
     */
    @Test
    void aHopsTunnelOpenedAgainGoesTheWayTheRequestsLookupChose() throws Exception {
        List<String> connects = new CopyOnWriteArrayList<>();
        TestSupport.RawServer target = connectAnsweringProxy(connects);
        try (ChainTestSupport.RecordingConnectProxy a = new ChainTestSupport.RecordingConnectProxy();
                ChainTestSupport.RecordingConnectProxy b = new ChainTestSupport.RecordingConnectProxy()) {
            ChainedProxy wayA = filtering(a.address(), false, r -> r.headers().add("X-Way", "a"));
            ChainedProxy wayB = filtering(b.address(), false, r -> r.headers().add("X-Way", "b"));
            // Once armed, the next answer is B, and those after it A again.
            java.util.concurrent.atomic.AtomicBoolean armed = new java.util.concurrent.atomic.AtomicBoolean();
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                    .withChainProxyManager((request, queue, details) -> queue.add(armed.getAndSet(false) ? wayB : wayA))
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                            Http2ChainedProxyTest.originCa.clientContext())));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, "127.0.0.1:" + target.port())));
                TestSupport.write(client.getOutputStream(), "CONNECT inner.test:80 HTTP/1.1\r\nHost: inner.test:80\r\n\r\n");
                assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
                TestSupport.write(client.getOutputStream(), "GET /0 HTTP/1.1\r\nHost: inner.test\r\n\r\n");
                assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
                armed.set(true);
                TestSupport.write(client.getOutputStream(), "GET /1 HTTP/1.1\r\nHost: inner.test\r\n\r\n");
                assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
            }
        }
        assertEquals(List.of("CONNECT inner.test:80 HTTP/1.1 [a]", "CONNECT inner.test:80 HTTP/1.1 [b]"), connects);
    }

    /**
     * Outlier detection judges a forwarded CONNECT's tunnel on the routes its lookup gave (those to
     * the client's proxy): the manager is asked no more than for the CONNECTs themselves.
     */
    @Test
    void anEjectionOnAForwardedConnectsTunnelDoesNotAskTheManagerAboutTheInnerConnect() throws Exception {
        List<String> connects = new CopyOnWriteArrayList<>();
        TestSupport.RawServer target = connectAnsweringProxy(connects);
        TestSupport.RawServer refusing = TestSupport.rawServer(s -> {
            TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
        });
        closeables.add(refusing);
        try (ChainTestSupport.RecordingConnectProxy b = new ChainTestSupport.RecordingConnectProxy()) {
            ChainedProxy wayA = filtering(refusing.address(), false, r -> r.headers().add("X-Way", "a"));
            ChainedProxy wayB = filtering(b.address(), false, r -> r.headers().add("X-Way", "b"));
            List<String> asked = new CopyOnWriteArrayList<>();
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                    .withChainProxyManager((request, queue, details) -> {
                        asked.add(request.uri());
                        queue.add(wayA);
                        queue.add(wayB);
                    })
                    .withOutlierDetection(OutlierDetection.builder().consecutive5xx(1).maxEjectionPercent(50).build())
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                            Http2ChainedProxyTest.originCa.clientContext())));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, "127.0.0.1:" + target.port())));
                TestSupport.write(client.getOutputStream(), "CONNECT inner.test:80 HTTP/1.1\r\nHost: inner.test:80\r\n\r\n");
                assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
            }
            assertEquals(List.of("CONNECT inner.test:80 HTTP/1.1 [b]"), connects);
            org.junit.jupiter.api.Assertions.assertFalse(asked.contains("inner.test:80"), asked.toString());
            org.junit.jupiter.api.Assertions.assertTrue(
                    org.microproxy.impl.OutlierDetectionProbe.ejected(proxy, wayA, "127.0.0.1:" + target.port()), "A ejected");
            assertEquals(2, asked.size(), asked.toString());
        }
    }

    /** A forwarded CONNECT the manager has no route for closes the session's tunnel it would have taken. */
    @Test
    void aForwardedConnectWithNoRouteClosesTheSessionsIdleTunnel() throws Exception {
        java.util.concurrent.CountDownLatch ended = new java.util.concurrent.CountDownLatch(1);
        TestSupport.RawServer target = TestSupport.rawServer(s -> {
            try {
                String head;
                while (!(head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")).isEmpty()) {
                    TestSupport.write(s.getOutputStream(), head.startsWith("CONNECT ") ? "HTTP/1.1 200 OK\r\n\r\n"
                            : "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                }
            } finally {
                ended.countDown();
            }
        });
        closeables.add(target);
        try (ChainTestSupport.RecordingConnectProxy a = new ChainTestSupport.RecordingConnectProxy()) {
            ChainedProxy wayA = filtering(a.address(), false, r -> {});
            java.util.concurrent.atomic.AtomicBoolean none = new java.util.concurrent.atomic.AtomicBoolean();
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                    .withChainProxyManager((request, queue, details) -> {
                        if (!none.get()) queue.add(wayA);
                    })
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                            Http2ChainedProxyTest.originCa.clientContext())));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, "127.0.0.1:" + target.port())));
                // A proxy request, on the session's tunnel through A, which stays idle after it.
                TestSupport.write(client.getOutputStream(), "GET http://inner.test/ HTTP/1.1\r\nHost: inner.test\r\n\r\n");
                assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
                none.set(true);
                TestSupport.write(client.getOutputStream(), "CONNECT inner.test:80 HTTP/1.1\r\nHost: inner.test:80\r\n\r\n");
                String answer = TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
                org.junit.jupiter.api.Assertions.assertTrue(ChainTestSupport.status(answer) >= 500, answer);
                org.junit.jupiter.api.Assertions.assertTrue(ended.await(20, TimeUnit.SECONDS),
                        "the session's idle tunnel was closed");
            }
        }
    }

    /**
     * A chained proxy's accessor that throws as a forwarded CONNECT's route is compared with the
     * session's idle tunnel (before the tunnel is taken): the tunnel, matching nothing, is closed.
     */
    @Test
    void aForwardedConnectWhoseProxyThrowsClosesTheSessionsIdleTunnel() throws Exception {
        TestSupport.RawServer target = TestSupport.rawServer(s -> {
            String head;
            while (!(head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")).isEmpty()) {
                TestSupport.write(s.getOutputStream(), head.startsWith("CONNECT ") ? "HTTP/1.1 200 OK\r\n\r\n"
                        : "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            }
        });
        closeables.add(target);
        try (ChainTestSupport.RecordingConnectProxy a = new ChainTestSupport.RecordingConnectProxy()) {
            java.util.concurrent.atomic.AtomicBoolean armed = new java.util.concurrent.atomic.AtomicBoolean();
            java.util.concurrent.atomic.AtomicBoolean thrown = new java.util.concurrent.atomic.AtomicBoolean();
            ChainedProxy wayA = new ChainedProxyAdapter() {
                @Override
                public InetSocketAddress getChainedProxyAddress() {
                    if (armed.get() && calledFrom("proxyConnection") && calledFrom("identities")
                            && thrown.compareAndSet(false, true)) {
                        throw new IllegalStateException("the address is gone");
                    }
                    return a.address();
                }
            };
            org.microproxy.stats.StatsRegistry stats = org.microproxy.stats.StatsRegistry.create();
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withStats(stats)
                    .withChainProxyManager(ChainTestSupport.always(wayA))
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                            Http2ChainedProxyTest.originCa.clientContext())));
            String active = "cluster." + org.microproxy.stats.TagExtractor.sanitize(
                    a.address().getHostString() + "_" + a.address().getPort()) + ".upstream_cx_active";
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                client.setSoTimeout(30_000);
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, "127.0.0.1:" + target.port())));
                // A proxy request, on the session's tunnel through A, which stays idle after it.
                TestSupport.write(client.getOutputStream(), "GET http://inner.test/ HTTP/1.1\r\nHost: inner.test\r\n\r\n");
                assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
                assertEquals(1, MetricsAssertions.value(stats, active));
                armed.set(true);
                TestSupport.write(client.getOutputStream(), "CONNECT inner.test:80 HTTP/1.1\r\nHost: inner.test:80\r\n\r\n");
                try {
                    TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
                } catch (IOException e) {
                    // (The client connection the accessor threw on may close unanswered.)
                }
            }
            org.junit.jupiter.api.Assertions.assertTrue(thrown.get());
            MetricsAssertions.awaitValue(stats, active, 0);
        }
    }

    /** Whether the current call comes from {@code method} of the proxy's client connection. */
    private static boolean calledFrom(String method) {
        return java.util.Arrays.stream(Thread.currentThread().getStackTrace())
                .anyMatch(f -> f.getClassName().endsWith("ClientConnection") && f.getMethodName().equals(method));
    }

    /**
     * The session's tunnel, made through a proxy spelled one way ({@code localhost}) and taken by a
     * forwarded CONNECT the manager routes through the same proxy spelled another ({@code
     * 127.0.0.1}): outlier detection judges one upstream, so that at 50% it is the one of one that
     * may not go, not one of two.
     */
    @Test
    void aSessionsTunnelTakenForAnotherSpellingOfItsProxyIsOneUpstreamInTheEjectionPercent() throws Exception {
        // The client's own proxy: refuses the CONNECTs forwarded to it.
        TestSupport.RawServer target = TestSupport.rawServer(s -> {
            if (!TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").startsWith("CONNECT ")) return;
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
        });
        closeables.add(target);
        try (ChainTestSupport.RecordingConnectProxy a = new ChainTestSupport.RecordingConnectProxy()) {
            int port = a.address().getPort();
            InetAddress loopback = InetAddress.getByAddress("localhost", new byte[] {127, 0, 0, 1});
            ChainedProxy wayA = filtering(new InetSocketAddress(loopback, port), false, r -> {});
            ChainedProxy wayB = filtering(new InetSocketAddress("127.0.0.1", port), false, r -> {});
            AtomicInteger use = new AtomicInteger();
            org.microproxy.stats.StatsRegistry stats = org.microproxy.stats.StatsRegistry.create();
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withStats(stats)
                    .withChainProxyManager((request, queue, details) -> queue.add(use.get() == 0 ? wayA : wayB))
                    .withOutlierDetection(OutlierDetection.builder().consecutive5xx(1).maxEjectionPercent(50).build())
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                            Http2ChainedProxyTest.originCa.clientContext())));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, "127.0.0.1:" + target.port())));
                use.set(1);
                TestSupport.write(client.getOutputStream(), "CONNECT inner.test:80 HTTP/1.1\r\nHost: inner.test:80\r\n\r\n");
                assertEquals(502, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
            }
            MetricsAssertions.awaitValue(stats, "cluster.localhost_" + port + ".outlier_detection.ejections_overflow", 1);
            org.junit.jupiter.api.Assertions.assertFalse(
                    org.microproxy.impl.OutlierDetectionProbe.ejected(proxy, wayA, "127.0.0.1:" + target.port()), "A ejected");
        }
    }

    /** The client's own proxy: records each CONNECT and its X-Way, answers it, then every request on the tunnel. */
    private TestSupport.RawServer connectAnsweringProxy(List<String> connects) {
        TestSupport.RawServer target = TestSupport.rawServer(s -> {
            String connect = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            if (!connect.startsWith("CONNECT ")) return;
            connects.add(connect.lines().findFirst().orElseThrow() + " " + values(connect, "X-Way"));
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\n\r\n");
            while (!TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").isEmpty()) {
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            }
        });
        closeables.add(target);
        return target;
    }

    /** Tunnels opened later through a proxy of the client's are opened for the way they go, not the first one's. */
    @Test
    void aTunnelOpenedAgainCarriesItsOwnHopsChanges() throws Exception {
        List<String> connects = new CopyOnWriteArrayList<>();
        // The client's own proxy: answers the CONNECT, then one request on the tunnel, and closes.
        TestSupport.RawServer target = TestSupport.rawServer(s -> {
            String connect = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            if (!connect.startsWith("CONNECT ")) return;
            connects.add(connect.lines().findFirst().orElseThrow() + " " + values(connect, "X-Way") + " "
                    + values(connect, "X-Client") + " " + values(connect, "X-Sent"));
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\n\r\n");
            if (TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").isEmpty()) return;
            TestSupport.write(s.getOutputStream(),
                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        });
        closeables.add(target);
        try (ChainTestSupport.RecordingConnectProxy a = new ChainTestSupport.RecordingConnectProxy();
                ChainTestSupport.RecordingConnectProxy b = new ChainTestSupport.RecordingConnectProxy()) {
            ChainedProxy wayA = filtering(a.address(), false, r -> r.headers().add("X-Way", "a"));
            ChainedProxy wayB = filtering(b.address(), false, r -> r.headers().add("X-Way", "b"));
            AtomicInteger use = new AtomicInteger();
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                    .withChainProxyManager((request, queue, details) -> queue.add(use.get() == 0 ? wayA : wayB))
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                            Http2ChainedProxyTest.originCa.clientContext()))
                    .withFiltersSource(new HttpFiltersSourceAdapter() {
                        @Override
                        public HttpFilters filterRequest(HttpRequest original, FlowContext flow) {
                            return new HttpFiltersAdapter(original, flow) {
                                private HttpRequest request;

                                @Override
                                public HttpResponse proxyToServerRequest(HttpObject object) {
                                    if (object instanceof HttpRequest head) request = head;
                                    return null;
                                }

                                @Override
                                public void proxyToServerRequestSending() {
                                    if (request != null && request.uri().equals("inner.test:80")) {
                                        request.headers().set("X-Sent", "filter");
                                    }
                                }
                            };
                        }
                    }));
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, "127.0.0.1:" + target.port())));
                TestSupport.write(client.getOutputStream(), "CONNECT inner.test:80 HTTP/1.1\r\nHost: inner.test:80\r\n"
                        + "X-Client: own\r\n\r\n");
                assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
                for (int i = 0; i < 3; i++) {
                    // (The second is opened the first one's way, the third the other's.)
                    if (i == 2) use.set(1);
                    TestSupport.write(client.getOutputStream(), "GET /" + i + " HTTP/1.1\r\nHost: inner.test\r\n\r\n");
                    assertEquals(200, ChainTestSupport.status(
                            TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
                }
            }
        }
        assertEquals(List.of("CONNECT inner.test:80 HTTP/1.1 [a] [own] [filter]", "CONNECT inner.test:80 HTTP/1.1 [a] [own] [filter]",
                "CONNECT inner.test:80 HTTP/1.1 [b] [own] [filter]"), connects);
    }

    /** So do the streams to an HTTP/2 server, reached through tunnels of either object's. */
    @Test
    void aSharedHttp2ServersStreamsKeepTheirOwnFilters() throws Exception {
        List<String> seen = new CopyOnWriteArrayList<>();
        HttpProxyServer server = proxies.start(answering(TestBootstrap.bootstrap().withHttp2(true).withSslContextSource(
                () -> Http2ChainedProxyTest.originCa.serverContext("127.0.0.1", "localhost")), 200, seen));
        try (ChainTestSupport.RecordingConnectProxy tunnels = new ChainTestSupport.RecordingConnectProxy()) {
            AtomicInteger use = new AtomicInteger();
            ChainedProxy a = filtering(tunnels.address(), false, r -> r.headers().set("X-Way", "a"));
            ChainedProxy b = filtering(tunnels.address(), false, r -> r.headers().set("X-Way", "b"));
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withHttp2(true)
                    .withChainProxyManager((request, queue, details) -> queue.add(use.get() == 0 ? a : b))
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                            Http2ChainedProxyTest.originCa.clientContext())));
            String authority = "127.0.0.1:" + server.getListenAddress().getPort();
            try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, authority)));
                Socket tls = Http2ChainedProxyTest.proxyCa.clientContext().getSocketFactory()
                        .createSocket(client, "127.0.0.1", server.getListenAddress().getPort(), true);
                for (int i = 0; i < 2; i++) {
                    use.set(i);
                    TestSupport.write(tls.getOutputStream(), "GET /" + i + " HTTP/1.1\r\nHost: " + authority + "\r\n\r\n");
                    assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(tls.getInputStream(), "\r\n\r\n")));
                }
            }
            assertEquals(1, tunnels.firstHeads.size());
        }
        assertEquals(List.of("HTTP/2.0 [] [a]", "HTTP/2.0 [] [b]"), seen.stream().map(l -> l.replace("  ", " ")).toList());
    }

    /** Two objects for one proxy share its HTTP/2 connection; each exchange gets the filter of its own. */
    @Test
    void aSharedHttp2ConnectionsStreamsKeepTheirOwnFilters() throws Exception {
        List<String> seen = new CopyOnWriteArrayList<>();
        HttpProxyServer http2 = http2Proxy(200, seen);
        ChainedProxy a = filtering(http2.getListenAddress(), true, r -> r.headers().set("X-Way", "a"));
        ChainedProxy b = filtering(http2.getListenAddress(), true, r -> r.headers().set("X-Way", "b"));
        HttpProxyServer proxy = proxies.start(through(a, b));
        RawPeer origin = new RawPeer(200);
        assertEquals(200, post(proxy, origin, "Content-Length: 4\r\n", "body"));
        assertEquals(200, post(proxy, origin, "Content-Length: 4\r\n", "body"));
        assertEquals(List.of("HTTP/2.0 [4] body [a]", "HTTP/2.0 [4] body [b]"), seen);
        assertEquals(1, opened.get());
    }

    /** A length that was taken out on purpose is not put back where the protocol needs none. */
    @Test
    void aStrippedLengthStaysOutOverHttp2() throws Exception {
        List<String> seen = new CopyOnWriteArrayList<>();
        HttpProxyServer http2 = http2Proxy(200, seen);
        HttpProxyServer proxy = proxies.start(through(filtering(http2.getListenAddress(), true, r -> {}))
                .withStrippedRequestHeaders("Content-Length"));
        assertEquals(200, post(proxy, new RawPeer(200), "Content-Length: 4\r\n", "body"));
        assertEquals(List.of(List.of()), lengths);
        assertEquals(1, seen.size());
    }

    /** A chained proxy reached from {@code local}. */
    private static ChainedProxy from(InetSocketAddress address, boolean http2, InetSocketAddress local) {
        return new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return address;
            }

            @Override
            public boolean http2() {
                return http2;
            }

            @Override
            public InetSocketAddress getLocalAddress() {
                return local;
            }
        };
    }

    private static void get(HttpProxyServer proxy) throws IOException {
        assertEquals(200, ChainTestSupport.status(TestSupport.rawExchange(proxy.getListenAddress(),
                "GET http://origin.test/ HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n")));
    }

    /** The address the proxy comes from says who it is to a chained proxy; how it is written does not. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aSharedConnectionIsKeptForItsLocalAddress(boolean http2) throws Exception {
        InetSocketAddress address = http2Proxy(200, new ArrayList<>()).getListenAddress();
        byte[] loopback = {127, 0, 0, 1};
        InetSocketAddress local = new InetSocketAddress(InetAddress.getByAddress(loopback), 0);
        InetSocketAddress named = new InetSocketAddress(InetAddress.getByAddress("localhost", loopback), 0);
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withSharedServerConnectionPool(true)
                .withChainProxyManager(inTurn(from(address, http2, null), from(address, http2, null),
                        from(address, http2, local), from(address, http2, named), from(address, http2, null))));
        for (int expected : new int[] {1, 1, 2, 2, 2}) {
            get(proxy);
            assertEquals(expected, opened.get());
        }
    }

    /** A null password is none, not the word; and where the user's name ends is part of it. */
    @Test
    void credentialsThatLookAlikeAreNotTheSame() throws Exception {
        HttpProxyServer peer = proxies.start(answering(TestBootstrap.bootstrap(), 200, new ArrayList<>()));
        InetSocketAddress address = peer.getListenAddress();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withSharedServerConnectionPool(true)
                .withChainProxyManager(inTurn(ChainTestSupport.authenticated(address, "u", null),
                        ChainTestSupport.authenticated(address, "u", "null"),
                        ChainTestSupport.authenticated(address, "u", ""),
                        ChainTestSupport.authenticated(address, "a\0b", "c"),
                        ChainTestSupport.authenticated(address, "a", "b\0c"))));
        for (int expected = 1; expected <= 5; expected++) {
            get(proxy);
            assertEquals(expected, opened.get());
        }
    }

    /** What a filter appends to a hop's field goes on without it; the hop's credentials never do. */
    @Test
    void whatIsAppendedToAHopsFieldStaysWithoutIt() throws Exception {
        RawPeer origin = new RawPeer(200);
        RawPeer first = new RawPeer(503);
        ChainedProxy inner = ChainTestSupport.authenticated(first.address(), "hop", "pw");
        ChainedProxy hop = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return inner.getChainedProxyAddress();
            }

            @Override
            public String getUsername() {
                return inner.getUsername();
            }

            @Override
            public String getPassword() {
                return inner.getPassword();
            }

            @Override
            public void filterRequest(HttpObject object) {
                FullHttpRequest r = (FullHttpRequest) object;
                r.headers().add("X-List", "hop");
                r.trailingHeaders().add("X-Sum", "hop");
                r.setContent("hop's body".getBytes());
            }
        };
        AtomicInteger attempts = new AtomicInteger();
        HttpProxyServer proxy = proxies.start(through(hop, null).withFiltersSource(new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest original, FlowContext flow) {
                return new HttpFiltersAdapter(original, flow) {
                    private FullHttpRequest request;

                    @Override
                    public HttpResponse proxyToServerRequest(HttpObject object) {
                        request = (FullHttpRequest) object;
                        return null;
                    }

                    @Override
                    public void proxyToServerRequestSending() {
                        if (attempts.getAndIncrement() > 0) return;
                        request.headers().add("X-List", "filter").add("Proxy-Authorization", "Other filter");
                        request.trailingHeaders().add("X-Sum", "filter");
                        request.content()[0] = 'H';
                    }
                };
            }
        }));
        assertEquals(200, post(proxy, origin, "X-List: client\r\n" + CHUNKED, CHUNKS));
        assertEquals(List.of("client", "hop", "filter"), values(first.head(), "X-List"));
        assertEquals(List.of("client", "filter"), values(origin.head(), "X-List"));
        assertEquals(List.of("Other filter"), values(origin.head(), "Proxy-Authorization"));
        assertEquals("a\r\nHop's body\r\n0\r\nX-Sum: 1\r\nX-Sum: filter\r\n\r\n", origin.body());
    }

    /** Nor does a pooled connection send one user's credentials with another's request. */
    @Test
    void aPooledConnectionIsKeptForItsCredentials() throws Exception {
        List<String> seen = new CopyOnWriteArrayList<>();
        AtomicInteger connections = new AtomicInteger();
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            connections.incrementAndGet();
            while (true) {
                String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
                if (head.isEmpty()) return;
                seen.add(values(head, "Proxy-Authorization").toString());
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            }
        });
        closeables.add(server);
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withSharedServerConnectionPool(true)
                .withChainProxyManager(inTurn(ChainTestSupport.authenticated(server.address(), "one", "pw"),
                        ChainTestSupport.authenticated(server.address(), "two", "pw"))));
        for (int i = 0; i < 2; i++) {
            assertEquals(200, ChainTestSupport.status(TestSupport.rawExchange(proxy.getListenAddress(),
                    "GET http://origin.test/ HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n")));
        }
        assertEquals(List.of(basic("one:pw"), basic("two:pw")), seen);
        // (A tunnel or a SOCKS connection was opened with them, so it stays theirs.)
        assertEquals(2, connections.get());
    }

    /** And when two objects for one proxy share a pooled connection, each request gets the filter of its own. */
    @Test
    void aPooledConnectionsRequestsKeepTheirOwnFilters() throws Exception {
        List<String> seen = new CopyOnWriteArrayList<>();
        List<String> closed = new CopyOnWriteArrayList<>();
        AtomicInteger connections = new AtomicInteger();
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            connections.incrementAndGet();
            while (true) {
                String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
                if (head.isEmpty()) return;
                seen.add(values(head, "X-Way").toString());
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            }
        });
        closeables.add(server);
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withSharedServerConnectionPool(true)
                .withChainProxyManager(inTurn(
                        told(filtering(server.address(), false, r -> r.headers().set("X-Way", "a")), "a", closed),
                        told(filtering(server.address(), false, r -> r.headers().set("X-Way", "b")), "b", closed))));
        for (int i = 0; i < 2; i++) {
            assertEquals(200, ChainTestSupport.status(TestSupport.rawExchange(proxy.getListenAddress(),
                    "GET http://origin.test/ HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n")));
        }
        assertEquals(List.of("[a]", "[b]"), seen);
        assertEquals(1, connections.get());
        // Its end is told to the one that was told of its beginning.
        proxy.abort();
        TestSupport.eventually("the end of the connection", () -> closed.size() == 2);
        assertEquals(List.of("a connected", "a disconnected"), closed);
    }

    /** {@code proxy}, which adds its connections' beginnings and ends to {@code log}, under {@code name}. */
    private static ChainedProxy told(ChainedProxy proxy, String name, List<String> log) {
        return new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return proxy.getChainedProxyAddress();
            }

            @Override
            public void filterRequest(HttpObject object) {
                proxy.filterRequest(object);
            }

            @Override
            public void connectionSucceeded() {
                log.add(name + " connected");
            }

            @Override
            public void disconnected() {
                log.add(name + " disconnected");
            }
        };
    }

    private static String basic(String credentials) {
        return "[Basic " + Base64.getEncoder().encodeToString(credentials.getBytes(StandardCharsets.UTF_8)) + "]";
    }
}
