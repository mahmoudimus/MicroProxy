package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.RetryPolicy.RetryOn;
import org.microproxy.extras.RequestMirror;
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
 * A chained proxy's credentials, and what its {@link ChainedProxy#filterRequest} does to a request,
 * are for that proxy: a request that goes again another way (straight to the server, or through
 * another proxy) goes without them, over the wire.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ChainedProxyCredentialsTest {

    private static final String USER = "Basic " + Base64.getEncoder().encodeToString("user:secret".getBytes());

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final List<AutoCloseable> closeables = new ArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        proxies.close();
        for (AutoCloseable c : closeables) c.close();
    }

    /** A request as a peer received it. */
    private record Seen(String line, List<String> headers, String body) {
        List<String> header(String name) {
            String prefix = name.toLowerCase(Locale.ROOT) + ":";
            return headers.stream().filter(h -> h.toLowerCase(Locale.ROOT).startsWith(prefix))
                    .map(h -> h.substring(prefix.length()).strip()).toList();
        }

        List<String> credentials() {
            return header("Proxy-Authorization");
        }
    }

    /** An HTTP/1.1 peer (a server, or a proxy that answers itself): one status per request, 0 to close without an answer. */
    private final class Peer {
        final List<Seen> seen = new CopyOnWriteArrayList<>();
        final TestSupport.RawServer server;

        Peer(int... statuses) {
            AtomicInteger n = new AtomicInteger();
            server = TestSupport.rawServer(s -> {
                while (true) {
                    Seen request = read(s.getInputStream());
                    if (request == null) return;
                    seen.add(request);
                    int status = statuses[Math.min(n.getAndIncrement(), statuses.length - 1)];
                    if (status == 0) return;
                    boolean last = status < 0;
                    status = Math.abs(status);
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 " + status + " Scripted\r\nContent-Length: 0\r\n\r\n");
                    if (last) return;
                }
            });
            closeables.add(server);
        }

        InetSocketAddress address() {
            return server.address();
        }
    }

    private static Seen read(InputStream in) throws IOException {
        String head = TestSupport.readUntil(in, "\r\n\r\n");
        if (!head.endsWith("\r\n\r\n")) return null;
        List<String> lines = List.of(head.strip().split("\r\n"));
        Seen seen = new Seen(lines.getFirst(), lines.subList(1, lines.size()), "");
        List<String> length = seen.header("Content-Length");
        if (length.isEmpty()) return seen;
        return new Seen(seen.line, seen.headers,
                new String(in.readNBytes(Integer.parseInt(length.getFirst())), StandardCharsets.UTF_8));
    }

    /** The upstream ways of the lookups, in turn (the last for any after); null is straight to the server. */
    private static ChainedProxyManager inTurn(ChainedProxy... ways) {
        AtomicInteger n = new AtomicInteger();
        return (request, queue, details) -> {
            ChainedProxy way = ways[Math.min(n.getAndIncrement(), ways.length - 1)];
            queue.add(way != null ? way : ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
        };
    }

    private static RetryPolicy retries() {
        return RetryPolicy.builder().retryOn(RetryOn.FIVE_XX).numRetries(1).backoff(RetryBackoff.none()).build();
    }

    private HttpProxyServerBootstrap through(ChainedProxy... ways) {
        return TestBootstrap.bootstrap().withChainProxyManager(inTurn(ways)).withRetryPolicy(retries());
    }

    private static ChainedProxy authenticated(Peer peer) {
        return ChainTestSupport.authenticated(peer.address(), "user", "secret");
    }

    private static String authority(Peer peer) {
        return "127.0.0.1:" + peer.address().getPort();
    }

    private static int get(HttpProxyServer proxy, Peer origin, String extra) throws IOException {
        return ChainTestSupport.status(TestSupport.rawExchange(proxy.getListenAddress(), "GET http://" + authority(origin)
                + "/x HTTP/1.1\r\nHost: " + authority(origin) + "\r\n" + extra + "Connection: close\r\n\r\n"));
    }

    @Test
    void aRetrySentDirectlyCarriesNoProxyCredentials() throws Exception {
        Peer origin = new Peer(200);
        Peer first = new Peer(503);
        assertEquals(200, get(proxies.start(through(authenticated(first), null)), origin, ""));
        assertEquals(List.of(USER), first.seen.getFirst().credentials());
        assertEquals("GET /x HTTP/1.1", origin.seen.getFirst().line);
        assertEquals(List.of(), origin.seen.getFirst().credentials());
    }

    @Test
    void aRetryThroughAnotherProxyCarriesThatProxysCredentialsOrNone() throws Exception {
        Peer origin = new Peer(200);
        Peer first = new Peer(503);
        Peer second = new Peer(200);
        assertEquals(200, get(proxies.start(through(authenticated(first), ChainTestSupport.http(second.address()))),
                origin, ""));
        assertEquals("GET http://" + authority(origin) + "/x HTTP/1.1", second.seen.getFirst().line);
        assertEquals(List.of(), second.seen.getFirst().credentials());
        // One with credentials of its own gets those.
        assertEquals(200, get(proxies.start(through(authenticated(first),
                ChainTestSupport.authenticated(second.address(), "other", "word"))), origin, ""));
        assertEquals(List.of("Basic " + Base64.getEncoder().encodeToString("other:word".getBytes())),
                second.seen.get(1).credentials());
        // And back to the same proxy, its own again.
        Peer again = new Peer(503, 200);
        assertEquals(200, get(proxies.start(through(authenticated(again))), origin, ""));
        assertEquals(List.of(List.of(USER), List.of(USER)), again.seen.stream().map(Seen::credentials).toList());
    }

    /**
     * Nothing but a kept connection the proxy had closed: no retry policy is needed for the request
     * to go again, the way its own lookup chose (the manager is not asked again), with that way's
     * credentials.
     */
    @Test
    void theResendAfterAStaleConnectionGoesTheWayItsLookupChose() throws Exception {
        Peer origin = new Peer(200);
        Peer first = new Peer(200, 0, 200);
        AtomicInteger asked = new AtomicInteger();
        ChainedProxyManager turns = inTurn(authenticated(first), authenticated(first), null);
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                .withChainProxyManager((request, queue, details) -> {
                    asked.incrementAndGet();
                    turns.lookupChainedProxies(request, queue, details);
                }));
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            String request = "GET http://" + authority(origin) + "/x HTTP/1.1\r\nHost: " + authority(origin) + "\r\n\r\n";
            for (int i = 0; i < 2; i++) {
                TestSupport.write(client.getOutputStream(), request);
                assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
            }
        }
        assertEquals(2, asked.get(), "once for each request");
        assertEquals(List.of(List.of(USER), List.of(USER), List.of(USER)),
                first.seen.stream().map(Seen::credentials).toList());
        assertEquals(0, origin.seen.size());
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void anHttp2ChainedProxysCredentialsStayWithIt(boolean toAnotherProxy) throws Exception {
        Peer origin = new Peer(200);
        Peer second = new Peer(200);
        List<String> seen = new CopyOnWriteArrayList<>();
        // (The hook sees the credentials before the proxy removes them.)
        HttpProxyServer first = proxies.start(TestBootstrap.bootstrap().withHttp2Cleartext(true)
                .plusActivityTracker(new ActivityTrackerAdapter() {
                    @Override
                    public void requestReceivedFromClient(FlowContext flow, HttpRequest request) {
                        seen.add(request.protocolVersion().text() + " " + request.headers().get("Proxy-Authorization"));
                    }
                }).withFiltersSource(new HttpFiltersSourceAdapter() {
                    @Override
                    public HttpFilters filterRequest(HttpRequest request, FlowContext flow) {
                        return new HttpFiltersAdapter(request, flow) {
                            @Override
                            public HttpResponse clientToProxyRequest(HttpObject object) {
                                return new DefaultFullHttpResponse(HttpVersion.HTTP_1_1,
                                        HttpResponseStatus.SERVICE_UNAVAILABLE, "no");
                            }
                        };
                    }
                }));
        HttpProxyServer proxy = proxies.start(through(
                Http2ChainedProxyTest.chained(first.getListenAddress(), true, false, "user", "secret"),
                toAnotherProxy ? ChainTestSupport.http(second.address()) : null));
        assertEquals(200, get(proxy, origin, ""));
        assertEquals(List.of("HTTP/2.0 " + USER), seen);
        Peer last = toAnotherProxy ? second : origin;
        assertEquals(1, last.seen.size());
        assertEquals(List.of(), last.seen.getFirst().credentials());
    }

    /** What a chained proxy's filter changes is undone like its credentials. */
    @Test
    void whatTheChainedProxysFilterChangesStaysWithIt() throws Exception {
        Peer origin = new Peer(200);
        Peer first = new Peer(503);
        ChainedProxy filtering = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return first.address();
            }

            @Override
            public void filterRequest(HttpObject object) {
                HttpRequest request = (HttpRequest) object;
                request.setUri(request.uri() + "?token=hop");
                request.setMethod(HttpMethod.PUT);
                request.setProtocolVersion(HttpVersion.HTTP_1_0);
                ((FullHttpRequest) request).trailingHeaders().set("X-Trailer", "hop");
                request.headers().set("X-Hop-Token", "hop").set("X-Kept", "hop").remove("X-Removed");
                request.headers().add("X-Two", "hop");
                ((FullHttpRequest) request).setContent("{hop}".getBytes());
                request.headers().set("Content-Length", 5);
            }
        };
        List<String> sending = new CopyOnWriteArrayList<>();
        HttpProxyServer proxy = proxies.start(through(filtering, null).withFiltersSource(new HttpFiltersSourceAdapter() {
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
                                sending.add(request.method() + " " + request.protocolVersion().text() + " "
                                        + ((FullHttpRequest) request).trailingHeaders().get("X-Trailer"));
                                // What a filter does to the request, once, is not the chained proxy's.
                                if (sending.size() == 1) request.headers().set("X-Filter", "first");
                            }
                        };
                    }
                })
                .withRetryPolicy(RetryPolicy.builder().retryOn(RetryOn.FIVE_XX).numRetries(1).retryNonIdempotent(true)
                        .backoff(RetryBackoff.none()).build()));
        assertEquals(200, ChainTestSupport.status(TestSupport.rawExchange(proxy.getListenAddress(),
                "POST http://" + authority(origin) + "/x HTTP/1.1\r\nHost: " + authority(origin)
                        + "\r\nX-Filter: client\r\nX-Kept: client\r\nX-Removed: client\r\nX-Two: 1\r\nX-Two: 2\r\nContent-Length: 4\r\n"
                        + "Connection: close\r\n\r\nbody")));
        Seen hop = first.seen.getFirst();
        assertEquals("PUT http://" + authority(origin) + "/x?token=hop HTTP/1.0", hop.line);
        assertEquals("{hop}", hop.body);
        assertEquals(List.of("1", "2", "hop"), hop.header("X-Two"));
        Seen direct = origin.seen.getFirst();
        assertEquals("POST /x HTTP/1.1", direct.line);
        assertEquals(List.of(), direct.header("X-Hop-Token"));
        assertEquals(List.of("client"), direct.header("X-Kept"));
        assertEquals(List.of("client"), direct.header("X-Removed"));
        assertEquals(List.of("1", "2"), direct.header("X-Two"));
        assertEquals(List.of("4"), direct.header("Content-Length"));
        assertEquals("body", direct.body);
        assertEquals(List.of("first"), direct.header("X-Filter"));
        assertEquals(List.of("PUT HTTP/1.0 hop", "POST HTTP/1.1 null"), sending);
    }

    /** The credentials a client sends a proxy of its own, inside a session, are for that server: they stay. */
    @Test
    void aProxyRequestsOwnCredentialsGoWithEveryAttempt() throws Exception {
        Peer target = new Peer(503, 200);
        Tunnels chained = new Tunnels();
        HttpProxyServer proxy = proxies.start(through(
                ChainTestSupport.authenticated(chained.server.address(), "user", "secret"))
                .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                        Http2ChainedProxyTest.originCa.clientContext())));
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, authority(target))));
            TestSupport.write(client.getOutputStream(), "GET http://elsewhere.test/x HTTP/1.1\r\n"
                    + "Host: elsewhere.test\r\nProxy-Authorization: Basic Y2xpZW50\r\n\r\n");
            assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
        }
        assertEquals(List.of("GET http://elsewhere.test/x HTTP/1.1", "GET http://elsewhere.test/x HTTP/1.1"),
                target.seen.stream().map(Seen::line).toList());
        assertEquals(List.of(List.of("Basic Y2xpZW50"), List.of("Basic Y2xpZW50")),
                target.seen.stream().map(Seen::credentials).toList());
        assertTrue(chained.connects.stream().allMatch(c -> c.credentials().equals(List.of(USER))),
                chained.connects.toString());
    }

    /**
     * Nor does a forwarded {@code CONNECT} that goes on a new connection, as the server closed the idle one,
     * get the filter's changes twice. One the server read is not sent again: {@code CONNECT} is not idempotent.
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aForwardedConnectSentAgainIsFilteredOnce(boolean read) throws Exception {
        Peer target = read ? new Peer(200, 0, 403) : new Peer(-200, 403);
        Tunnels chained = new Tunnels();
        ChainedProxy way = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return chained.server.address();
            }

            @Override
            public void filterRequest(HttpObject object) {
                if (object instanceof HttpRequest request) request.headers().add("X-Hop", "hop");
            }
        };
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                .withChainProxyManager(ChainTestSupport.always(way))
                .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                        Http2ChainedProxyTest.originCa.clientContext())));
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, authority(target))));
            TestSupport.write(client.getOutputStream(),
                    "GET http://elsewhere.test/x HTTP/1.1\r\nHost: elsewhere.test\r\n\r\n");
            assertEquals(200, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")));
            if (!read) {
                TestSupport.eventually("the server to close", () -> chained.ended.get() == 1);
                // (Idle for long enough that the proxy looks.)
                Thread.sleep(150);
            }
            assertEquals(read ? 502 : 403, ChainTestSupport.status(ChainTestSupport.connect(client, "elsewhere.test:443")));
        }
        assertEquals(List.of(List.of("hop"), List.of("hop")),
                target.seen.stream().map(r -> r.header("X-Hop")).toList());
    }

    /** A chained proxy that opens tunnels. */
    private final class Tunnels {
        final List<Seen> connects = new CopyOnWriteArrayList<>();
        /** The tunnels whose target closed, as the proxy can see. */
        final AtomicInteger ended = new AtomicInteger();
        final TestSupport.RawServer server = TestSupport.rawServer(s -> {
            Seen connect = read(s.getInputStream());
            connects.add(connect);
            String[] target = connect.line.split(" ")[1].split(":");
            try (Socket to = new Socket(target[0], Integer.parseInt(target[1]))) {
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\n\r\n");
                Thread back = Thread.ofVirtual().start(() -> {
                    try {
                        to.getInputStream().transferTo(s.getOutputStream());
                        s.shutdownOutput();
                        ended.incrementAndGet();
                    } catch (IOException e) {
                        // the tunnel ended
                    }
                });
                s.getInputStream().transferTo(to.getOutputStream());
                back.interrupt();
            }
        });

        Tunnels() {
            closeables.add(server);
        }
    }

    /** A {@code CONNECT} is made for each proxy it is sent to. */
    @Test
    void aConnectSentToTheNextProxyCarriesNoCredentialsOfTheFirst() throws Exception {
        Peer refusing = new Peer(502);
        Tunnels second = new Tunnels();
        Peer target = new Peer(200);
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withChainProxyManager(
                ChainTestSupport.always(authenticated(refusing), ChainTestSupport.http(second.server.address()))));
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, authority(target))));
        }
        assertEquals(List.of(USER), refusing.seen.getFirst().credentials());
        assertEquals(List.of(), second.connects.getFirst().credentials());
    }

    /** The mirror's copy is made of the request as the filters left it, before any chained proxy's part. */
    @Test
    void aMirroredRequestCarriesNothingOfTheChainedProxys() throws Exception {
        LinkedBlockingQueue<Seen> copies = new LinkedBlockingQueue<>();
        TestSupport.RawServer mirror = TestSupport.rawServer(s -> {
            copies.add(read(s.getInputStream()));
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        });
        closeables.add(mirror);
        Peer origin = new Peer(200);
        Peer first = new Peer(200);
        ChainedProxy way = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return first.address();
            }

            @Override
            public String getUsername() {
                return "user";
            }

            @Override
            public String getPassword() {
                return "secret";
            }

            @Override
            public void filterRequest(HttpObject object) {
                if (object instanceof HttpRequest request) request.headers().set("X-Hop-Token", "hop");
            }
        };
        HttpProxyServer proxy = proxies.start(through(way)
                .withRequestMirror(RequestMirror.of("127.0.0.1:" + mirror.port())));
        assertEquals(200, get(proxy, origin, ""));
        assertEquals(List.of("hop"), first.seen.getFirst().header("X-Hop-Token"));
        Seen copy = copies.poll(20, TimeUnit.SECONDS);
        assertEquals(List.of(), copy.credentials());
        assertEquals(List.of(), copy.header("X-Hop-Token"));
    }
}
