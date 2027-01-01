package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.impl.ClusterDnsProbe;
import org.microproxy.impl.ClusterHealthProbe;
import org.microproxy.impl.ReloadProbe;

/** Routes and clusters that change while the proxy runs: what stays keeps its state, and what leaves ends. */
@Timeout(value = 90, unit = TimeUnit.SECONDS)
class ReloadRoutesTest {

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    private final Map<String, List<InetAddress>> names = new ConcurrentHashMap<>();
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    /** A server that keeps its connections, answers its name, and holds /slow until told. */
    private final class Origin {
        final AtomicInteger connections = new AtomicInteger();
        final AtomicInteger open = new AtomicInteger();
        final AtomicInteger checks = new AtomicInteger();
        /** Those that are no checks. */
        final AtomicInteger requests = new AtomicInteger();
        final CountDownLatch slow = new CountDownLatch(1);
        final CountDownLatch answer = new CountDownLatch(1);
        volatile int health = 200;
        final TestSupport.RawServer server;

        Origin(String name) {
            server = TestSupport.rawServer(s -> {
                connections.incrementAndGet();
                open.incrementAndGet();
                try {
                    serve(s, name);
                } finally {
                    open.decrementAndGet();
                }
            });
            closing.add(server);
        }

        private void serve(Socket s, String name) throws IOException {
            while (true) {
                String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
                if (!head.endsWith("\r\n\r\n")) return;
                if (head.startsWith("GET /healthz ")) {
                    checks.incrementAndGet();
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 " + health + " x\r\nContent-Length: 0\r\n\r\n");
                    continue;
                }
                requests.incrementAndGet();
                if (head.startsWith("GET /slow ")) {
                    slow.countDown();
                    try {
                        TestSupport.await(answer, 30, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        return;
                    }
                }
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: " + name.length() + "\r\n\r\n" + name);
            }
        }

        String at() {
            return "http://127.0.0.1:" + server.port();
        }

        String key() {
            return "127.0.0.1:" + server.port();
        }
    }

    private static ReverseRoutes to(String... clusters) {
        return ReverseRoutes.of(java.util.Arrays.stream(clusters).map(c -> {
            String[] p = c.split(" ", 2);
            ReverseRoutes.RouteBuilder route = ReverseRoutes.route();
            if (!p[0].equals("/")) route.pathPrefix(p[0]);
            return route.to(UpstreamCluster.parse(p[1]));
        }).toArray(ReverseRoutes.RouteBuilder[]::new));
    }

    private void start(Consumer<HttpProxyServerBootstrap> with, String... clusters) {
        HttpProxyServerBootstrap b = ClusterDnsProbe.lookingUp(TestBootstrap.bootstrap().withPort(0).withMetrics(true)
                .withSharedServerConnectionPool(true).withDestinationPolicy(DestinationPolicy.denyInternal()), name -> {
                    List<InetAddress> answer = names.get(name);
                    if (answer == null) throw new UnknownHostException(name + ": no such name");
                    return answer;
                }).withReverseRoutes(to(clusters));
        with.accept(b);
        proxy = b.start();
        closing.add(proxy::abort);
    }

    private HttpProxyServer.Reloaded reload(String... clusters) {
        return proxy.reload(b -> b.withReverseRoutes(to(clusters)));
    }

    private String get(String path) throws IOException {
        String response = TestSupport.rawExchange(proxy.getListenAddress(),
                "GET " + path + " HTTP/1.1\r\nHost: client.test\r\nConnection: close\r\n\r\n");
        return response.substring(9, 12) + " " + response.substring(response.indexOf("\r\n\r\n") + 4);
    }

    /** Where a request is as the reload comes. */
    enum Meanwhile { A_RETRY, BEFORE_ITS_RETRY, ITS_FILTERS, ITS_CONNECTION, ITS_CONNECTION_FAILS, AS_IT_IS_SENT, ITS_FILTERS_WITH_A_CONNECTION, AS_IT_IS_SENT_AGAIN }

    /** What the reload makes of the route and its cluster. */
    enum Becomes {
        ONE_MORE_SERVER, ANOTHER_SERVER, ANOTHER_SERVER_BUT_FOR_ANOTHER_ROUTE, ANOTHER_SERVER_AND_OTHER_RULES,
        ANOTHER_CLUSTER, ANOTHER_CLUSTER_BUT_FOR_ANOTHER_ROUTE, NO_HEALTHY_SERVER, ANOTHER_SCHEME,
        ITS_SERVER_BY_ANOTHER_SCHEME, NO_ROUTE;

        /** Whether the request goes to the new server. */
        boolean goesOn() {
            return ordinal() <= ANOTHER_SERVER_BUT_FOR_ANOTHER_ROUTE.ordinal();
        }
    }

    static java.util.stream.Stream<org.junit.jupiter.params.provider.Arguments> notSentYet() {
        return java.util.Arrays.stream(Meanwhile.values()).flatMap(m -> java.util.Arrays.stream(Becomes.values())
                .map(b -> org.junit.jupiter.params.provider.Arguments.of(m, b)));
    }

    /**
     * A request that has begun and is not at a server as the one it is for leaves goes to another of the cluster, if that is all
     * that has changed. Else it goes on to the one it has, and is answered if that one does not take it, or had it already.
     */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.MethodSource("notSentYet")
    void aServerThatHasLeftGetsNoRequestThatWaited(Meanwhile meanwhile, Becomes becomes) throws Exception {
        boolean second = meanwhile == Meanwhile.ITS_FILTERS_WITH_A_CONNECTION || meanwhile == Meanwhile.AS_IT_IS_SENT_AGAIN;
        boolean retried = meanwhile == Meanwhile.A_RETRY || meanwhile == Meanwhile.BEFORE_ITS_RETRY;
        Origin b = new Origin("b");
        b.health = 500;
        AtomicInteger sent = new AtomicInteger();
        AtomicInteger connected = new AtomicInteger();
        AtomicInteger reloads = new AtomicInteger();
        java.util.concurrent.atomic.AtomicReference<String> leaves = new java.util.concurrent.atomic.AtomicReference<>();
        Runnable change = () -> {
            if (sent.get() < (second ? 1 : 0) || !reloads.compareAndSet(0, 1)) return;
            String a = leaves.get();
            switch (becomes) {
                case ONE_MORE_SERVER -> reload("/x web=" + a + ", " + b.key(), "/ web=" + a + ", " + b.key());
                case ANOTHER_SERVER -> reload("/x web=" + b.at(), "/ web=" + b.at());
                case ANOTHER_SERVER_AND_OTHER_RULES -> proxy.reload(x -> x.withReverseRoutes(to("/ web=" + b.at()))
                        .withDestinationPolicy(DestinationPolicy.builder().permitAll(true).build()));
                case ANOTHER_SERVER_BUT_FOR_ANOTHER_ROUTE -> reload("/x old=" + a, "/ web=" + b.at());
                case ANOTHER_CLUSTER -> reload("/ second=" + b.at());
                case ANOTHER_CLUSTER_BUT_FOR_ANOTHER_ROUTE -> reload("/x web=" + a, "/ second=" + b.at());
                case NO_HEALTHY_SERVER -> reload("/ web=" + b.at()
                        + " health_check:type=http,path=/healthz,interval_ms=200,timeout_ms=200,unhealthy_threshold=1,healthy_threshold=1"
                        + " healthy_panic_threshold:0");
                case ANOTHER_SCHEME -> reload("/ web=https://127.0.0.1:" + b.server.port());
                case ITS_SERVER_BY_ANOTHER_SCHEME -> reload("/ web=" + a.replace("http:", "https:"));
                case NO_ROUTE -> reload("/x web=" + b.at());
            }
        };
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            connected.incrementAndGet();
            try {
                while (TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").endsWith("\r\n\r\n")) {
                    sent.incrementAndGet();
                    if (meanwhile == Meanwhile.A_RETRY) change.run();
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 " + (retried ? 503 : 200) + " x\r\nContent-Length: 1\r\n\r\na");
                }
            } finally {
                connected.decrementAndGet();
            }
        });
        closing.add(server);
        Socket gone = TestSupport.reservedPort(closing);
        leaves.set("http://127.0.0.1:" + (meanwhile == Meanwhile.ITS_CONNECTION_FAILS ? gone.getLocalPort() : server.port()));
        RecordedFlows flows = new RecordedFlows();
        start(x -> {
            x.plusActivityTracker(flows);
            if (retried) {
                x.withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX).numRetries(1)
                        .backoff(RetryBackoff.fixed(java.time.Duration.ofMillis(1))).build());
                return;
            }
            x.withFiltersSource((request, flow) -> new HttpFiltersAdapter(request, flow) {
                @Override
                public org.microproxy.http.HttpResponse proxyToServerRequest(org.microproxy.http.HttpObject o) {
                    boolean now = meanwhile == Meanwhile.ITS_FILTERS || meanwhile == Meanwhile.ITS_FILTERS_WITH_A_CONNECTION;
                    if (now && o instanceof org.microproxy.http.HttpRequest) change.run();
                    return null;
                }

                @Override
                public void proxyToServerConnectionStarted() {
                    if (meanwhile == Meanwhile.ITS_CONNECTION || meanwhile == Meanwhile.ITS_CONNECTION_FAILS) change.run();
                }

                @Override
                public void proxyToServerRequestSending() {
                    if (meanwhile == Meanwhile.AS_IT_IS_SENT || meanwhile == Meanwhile.AS_IT_IS_SENT_AGAIN) change.run();
                }
            });
        }, "/x web=" + leaves.get(), "/ web=" + leaves.get());
        // (Not before: the proxy could have been given the port.)
        TestSupport.refuse(gone);
        // (Its time before it goes again is as long as this takes.)
        if (meanwhile == Meanwhile.BEFORE_ITS_RETRY) org.microproxy.impl.BackoffProbe.sleeper(proxy, nanos -> change.run());
        String got;
        try (Socket client = RawProxyClient.open(proxy.getListenAddress())) {
            String request = "GET / HTTP/1.1\r\nHost: client.test\r\n\r\n";
            if (second) {
                TestSupport.write(client.getOutputStream(), request);
                assertTrue(TestSupport.readUntil(client.getInputStream(), "\r\n\r\na").startsWith("HTTP/1.1 200"));
            }
            TestSupport.write(client.getOutputStream(), request.replace("\r\n\r\n", "\r\nConnection: close\r\n\r\n"));
            got = new String(client.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
        }
        assertEquals(1, reloads.get());
        int before = second || retried ? 1 : 0;
        if (becomes == Becomes.ONE_MORE_SERVER && !retried) {
            // (The server it is for has not left. A retry goes to another one, if there is one by then.)
            boolean fails = meanwhile == Meanwhile.ITS_CONNECTION_FAILS;
            assertTrue(fails ? got.startsWith("HTTP/1.1 502") : got.startsWith("HTTP/1.1 200") && got.endsWith("\r\n\r\na"), got);
            assertEquals(fails ? 0 : before + 1, sent.get());
            return;
        }
        assertEquals(becomes.goesOn() ? 1 : 0, b.requests.get());
        boolean fails = meanwhile == Meanwhile.ITS_CONNECTION_FAILS;
        if (!becomes.goesOn() && becomes != Becomes.NO_HEALTHY_SERVER && !retried && !fails) {
            assertTrue(got.startsWith("HTTP/1.1 200") && got.endsWith("\r\n\r\na"), got);
            assertEquals(before + 1, sent.get());
            // (Nobody else goes there on its connection, but where another route does.)
            if (becomes != Becomes.ANOTHER_CLUSTER_BUT_FOR_ANOTHER_ROUTE && becomes != Becomes.ITS_SERVER_BY_ANOTHER_SCHEME) {
                TestSupport.eventually("closed", () -> connected.get() == 0);
            }
            return;
        }
        assertEquals(before, sent.get(), "sent to a server that had left: " + got);
        if (becomes.goesOn()) {
            assertTrue(got.startsWith("HTTP/1.1 200") && got.endsWith("\r\n\r\nb"), got);
            return;
        }
        assertTrue(got.startsWith("HTTP/1.1 503"), got);
        String why = becomes == Becomes.NO_HEALTHY_SERVER ? "proxy_failure:no_healthy_upstream"
                : meanwhile == Meanwhile.A_RETRY ? "via_upstream" : "settings_changed";
        assertEquals(meanwhile == Meanwhile.A_RETRY && becomes != Becomes.NO_HEALTHY_SERVER, got.endsWith("\r\n\r\na"), got);
        flows.await(why, r -> why.equals(r.responseCodeDetails()));
    }

    /** A request that waits for a place among the connections to its server has no use for one there once the server has left. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aWaitThatRunsOutIsNoErrorIfTheServerHasLeft(boolean more) throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        start(x -> x.withMaxConnectionsPerHost(1).withConnectTimeout(1500), "/ web=" + a.at());
        List<CompletableFuture<String>> answers = new java.util.ArrayList<>();
        for (String path : List.of("/slow", "/")) {
            answers.add(CompletableFuture.supplyAsync(() -> {
                try {
                    return get(path);
                } catch (IOException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            }, r -> Thread.ofVirtual().start(r)));
            if (path.equals("/slow")) assertTrue(a.slow.await(20, TimeUnit.SECONDS));
        }
        TestSupport.eventually("waiting for a place", () -> ReloadProbe.waitingForAConnection(proxy) == 1);
        proxy.reload(x -> x.withReverseRoutes(to("/ web=" + b.at())).withAllowTrace(more));
        assertEquals(more ? "503 Service Unavailable" : "200 b", answers.get(1).get(20, TimeUnit.SECONDS));
        a.answer.countDown();
        assertEquals("200 a", answers.get(0).get(20, TimeUnit.SECONDS));
        assertEquals(1, a.requests.get());
    }

    /** A server that speaks HTTP/2 alone, and left as it closed the connection before that began. */
    @Test
    void aConnectionThatNeverSpokeHttp2IsNoErrorIfTheServerHasLeft() throws Exception {
        AtomicInteger opened = new AtomicInteger();
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        H2TestOrigin next = new H2TestOrigin(null, options, s -> s.respond(200, true, "x-by", "next"));
        closing.add(next);
        TestSupport.RawServer leaves = TestSupport.rawServer(s -> {
            // (Its client's preface has come: the reload is over before the connection is.)
            s.getInputStream().read();
            if (opened.incrementAndGet() == 1) reload("/ web=h2c://127.0.0.1:" + next.port());
        });
        closing.add(leaves);
        start(x -> { }, "/ web=h2c://127.0.0.1:" + leaves.port());
        String got = TestSupport.rawExchange(proxy.getListenAddress(), "GET / HTTP/1.1\r\nHost: client.test\r\nConnection: close\r\n\r\n");
        assertTrue(got.startsWith("HTTP/1.1 200") && got.contains("next"), got);
        assertEquals(1, opened.get());
    }

    /** One reload after another, each as the request has a connection: it goes along with three, and then on to the server it has. */
    @ParameterizedTest
    @ValueSource(ints = {3, 4})
    void aRequestGoesAlongWithAFewReloads(int reloads) throws Exception {
        Origin[] origins = new Origin[reloads + 1];
        for (int i = 0; i < origins.length; i++) origins[i] = new Origin("" + i);
        AtomicInteger at = new AtomicInteger();
        start(x -> x.withFiltersSource((request, flow) -> new HttpFiltersAdapter(request, flow) {
            @Override
            public void proxyToServerConnectionStarted() {
                if (at.get() < reloads) reload("/ web=" + origins[at.incrementAndGet()].at());
            }
        }), "/ web=" + origins[0].at());
        assertEquals("200 3", get("/"));
        for (int i = 0; i < origins.length; i++) assertEquals(i == 3 ? 1 : 0, origins[i].requests.get(), "server " + i);
        assertEquals("200 " + reloads, get("/"));
    }

    /** What a route does to a request or its answer, which the reload changes with the server, or leaves. */
    enum Does { THE_SAME, PATH, HOST, HOST_OF_THE_SERVER, HEADER, NO_HEADER, ANSWERS_HEADER, ANSWERS_NO_HEADER, HASH, DURATION, RETRIES, WEIGHT, CLUSTERS_TIMEOUT }

    /**
     * What a request had done to it is for the server it was for. One that goes to another instead has that done to it still, if
     * the route does the same; or it is answered, as the other would get what is not for it.
     */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.EnumSource(Does.class)
    void aRequestGoesOnOnlyToWhereItIsFor(Does does) throws Exception {
        List<String> old = new CopyOnWriteArrayList<>();
        List<String> next = new CopyOnWriteArrayList<>();
        AtomicInteger port = new AtomicInteger();
        java.util.function.BiFunction<Integer, Does, ReverseRoutes> routes = (at, d) -> {
            ReverseRoutes.RouteBuilder r = ReverseRoutes.route().pathPrefix("/api")
                    .pathRewrite(ReverseRoutes.PathRewrite.prefix(d == Does.PATH ? "/v2" : "/v1")).responseHeadersToAdd("X-Of", "route");
            if (d == Does.HOST) r.hostRewriteLiteral("other.test");
            if (d == Does.HOST_OF_THE_SERVER) r.autoHostRewrite(false);
            r.requestHeadersToAdd("X-To", d == Does.HEADER ? "b" : "a");
            if (d == Does.NO_HEADER) r.requestHeadersToRemove("X-Secret");
            if (d == Does.ANSWERS_HEADER) r.responseHeadersToAdd("X-More", "x");
            if (d == Does.ANSWERS_NO_HEADER) r.responseHeadersToRemove("X-Secret");
            r.hashPolicy(HashPolicy.header(d == Does.HASH ? "x-other" : "x-user"));
            if (d == Does.DURATION) r.maxStreamDuration(java.time.Duration.ofSeconds(50));
            if (d == Does.RETRIES) r.retryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX).numRetries(2).build());
            UpstreamCluster web = UpstreamCluster.parse("web=http://127.0.0.1:" + at + " balance:ring_hash" + (d == Does.CLUSTERS_TIMEOUT ? " connect_timeout_ms:900" : ""));
            return ReverseRoutes.of(d == Does.WEIGHT ? r.to(web, 3) : r.to(web));
        };
        java.util.function.Function<List<String>, TestSupport.RawServer> server = got -> TestSupport.rawServer(s -> {
            for (String head; (head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")).endsWith("\r\n\r\n"); ) {
                got.add(head);
                if (got == old) proxy.reload(x -> x.withReverseRoutes(routes.apply(port.get(), does)));
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 " + (got == old ? 503 : 200) + " x\r\nContent-Length: 1\r\n\r\nb");
            }
        });
        TestSupport.RawServer a = server.apply(old);
        TestSupport.RawServer b = server.apply(next);
        closing.add(a);
        closing.add(b);
        port.set(b.port());
        start(x -> x.withReverseRoutes(routes.apply(a.port(), Does.THE_SAME))
                .withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX).numRetries(1).build()), "/ web=" + "http://127.0.0.1:" + a.port());
        String got;
        try (Socket client = RawProxyClient.open(proxy.getListenAddress())) {
            TestSupport.write(client.getOutputStream(), "GET /api/x HTTP/1.1\r\nHost: client.test\r\nConnection: close\r\n\r\n");
            got = new String(client.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
        }
        assertEquals(1, old.size());
        if (does == Does.THE_SAME) {
            assertTrue(got.startsWith("HTTP/1.1 200") && got.contains("X-Of: route"), got);
            assertTrue(next.getFirst().startsWith("GET /v1/x HTTP/1.1") && next.getFirst().contains("X-To: a")
                    && next.getFirst().contains("Host: 127.0.0.1:" + b.port()), next.getFirst());
        } else {
            assertTrue(got.startsWith("HTTP/1.1 503"), got);
            assertEquals(List.of(), next);
        }
    }

    /** Another server in a static cluster: used from now on, and nothing goes on with the old one but what it is at. */
    @Test
    void aServerIsReplacedByAnother() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        start(x -> { }, "/ web=" + a.at());
        assertEquals("200 a", get("/"));
        CompletableFuture<String> slow = TestSupport.supplyAsync(() -> {
            try {
                return get("/slow");
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        });
        assertTrue(a.slow.await(20, TimeUnit.SECONDS));
        // (An idle connection to it as well.)
        assertEquals("200 a", get("/"));
        TestSupport.eventually("one idle, one in use", () -> a.open.get() == 2);
        reload("/ web=" + b.at());
        assertEquals("200 b", get("/"));
        TestSupport.eventually("the idle one closed", () -> a.open.get() == 1);
        a.answer.countDown();
        assertEquals("200 a", slow.get(20, TimeUnit.SECONDS));
        TestSupport.eventually("the one in use closed once its answer is through", () -> a.open.get() == 0);
        // The way back: what the first change ended stays ended, and the server is new again.
        int before = a.connections.get();
        reload("/ web=" + a.at());
        assertEquals("200 a", get("/"));
        assertEquals(before + 1, a.connections.get());
    }

    /** A request that had its server before the routes changed, and connects to it after: that connection serves nobody. */
    @Test
    void aConnectionMadeToAServerThatHasLeftIsNotUsed() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        start(x -> { }, "/ web=" + a.at());
        try (AutoCloseable hook = ReloadProbe.asItWasJudged("destination", () -> reload("/ web=" + b.at()))) {
            assertEquals("200 b", get("/"));
        }
        TestSupport.eventually("closed", () -> a.open.get() == 0);
        assertEquals("200 b", get("/"));
    }

    /** A server that stays keeps the count of its requests, whatever else of its cluster changes. */
    @Test
    void aServerThatStaysKeepsItsRequests() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        start(x -> { }, "/ web=" + a.at() + " balance:least_request");
        CompletableFuture<String> slow = TestSupport.supplyAsync(() -> {
            try {
                return get("/slow");
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        });
        assertTrue(a.slow.await(20, TimeUnit.SECONDS));
        reload("/ web=" + a.at() + "*2, " + b.key() + " balance:least_request");
        assertEquals(1, ReloadProbe.active(proxy, "web", a.key()));
        assertEquals(0, ReloadProbe.active(proxy, "web", b.key()));
        a.answer.countDown();
        assertEquals("200 a", slow.get(20, TimeUnit.SECONDS));
        TestSupport.eventually("none left", () -> ReloadProbe.active(proxy, "web", a.key()) == 0);
    }

    /** Routes come and go, with their clusters. */
    @Test
    void routesComeAndGo() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        start(x -> { }, "/a one=" + a.at());
        assertEquals("502", get("/b").substring(0, 3));
        reload("/a one=" + a.at(), "/b two=" + b.at());
        assertEquals("200 a", get("/a"));
        assertEquals("200 b", get("/b"));
        reload("/b two=" + b.at());
        assertEquals("502", get("/a").substring(0, 3));
        assertEquals("200 b", get("/b"));
        TestSupport.eventually("no connection to the server that is gone", () -> a.open.get() == 0);
        assertEquals(1, b.connections.get(), "the other's goes on");
    }

    /** A cluster by name has its servers when it is taken into use: no request falls into a gap. */
    @Test
    void aClusterByNameIsReadyWhenItIsUsed() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        names.put("web.test", List.of(InetAddress.getLoopbackAddress()));
        start(x -> { }, "/ web=" + a.at());
        reload("/ web=http://web.test:" + b.server.port() + " discovery:strict_dns dns_refresh_ms:86400000");
        assertEquals("200 b", get("/"));
        // Changed, and its name silent just now: what it answered last goes on.
        names.remove("web.test");
        reload("/ web=http://web.test:" + b.server.port() + " discovery:strict_dns dns_refresh_ms:3600000");
        assertEquals("200 b", get("/"));
        // And followed from then on.
        names.put("web.test", List.of(InetAddress.getByName("127.0.0.9")));
        ClusterDnsProbe.refresh(proxy, "web");
        assertEquals(List.of("127.0.0.9:" + b.server.port()), ClusterDnsProbe.members(proxy, "web"));
    }

    /** A name that nobody knows: the old servers are better than none, so nothing changes. */
    @Test
    void aClusterWithoutServersIsRefused() throws Exception {
        Origin a = new Origin("a");
        start(x -> { }, "/ web=" + a.at());
        long version = ReloadProbe.version(proxy);
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> reload("/ web=http://wrong.test:80 discovery:strict_dns"));
        assertTrue(e.getMessage().contains("web") && e.getMessage().contains("no such name"), e.getMessage());
        assertEquals(version, ReloadProbe.version(proxy));
        assertEquals("200 a", get("/"));
    }

    /** A new server is checked before it is used; the verdict on one that stays, stays. Checks of what is gone end. */
    @Test
    void healthIsKnownBeforeAServerIsUsed() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        Origin c = new Origin("c");
        b.health = 503;
        // (Checked as a server comes, and then as the test says: no answer has to be there in time.)
        String check = " health_check:type=http,path=/healthz,interval_ms=600000,timeout_ms=600000,healthy_threshold=1 healthy_panic_threshold:0";
        start(x -> { }, "/ web=" + a.at() + check);
        assertEquals("200 a", get("/"));
        reload("/ web=" + a.at() + ", " + b.key() + check);
        for (int i = 0; i < 6; i++) assertEquals("200 a", get("/"));
        assertTrue(b.checks.get() > 0);
        b.health = 200;
        ClusterHealthProbe.checkAll(proxy, "web");
        java.util.Set<String> answers = new java.util.TreeSet<>();
        for (int i = 0; i < 6; i++) answers.add(get("/"));
        assertEquals(java.util.Set.of("200 a", "200 b"), answers);
        reload("/ web=" + c.at() + check);
        assertEquals("200 c", get("/"));
        assertEquals(1, ReloadProbe.checksScheduled(proxy), "only c is checked");
    }

    /** The servers of a cluster are checked again and again, by themselves, and those that are gone are not. */
    @Test
    void onlyTheServersThereAreAreChecked() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        String check = " health_check:type=http,path=/healthz,interval_ms=100,timeout_ms=100";
        start(x -> { }, "/ web=" + a.at() + check);
        TestSupport.eventually("a is checked", () -> a.checks.get() > 3);
        reload("/ web=" + b.at() + check);
        int checked = a.checks.get();
        TestSupport.eventually("b is checked", () -> b.checks.get() > 5);
        // (One may have been on its way.)
        assertTrue(a.checks.get() <= checked + 1, "still checked");
    }

    /** Taken into use as at a start, as a check may be wrong, but named, in the answer and in the log: a port may be. */
    @Test
    void aClusterNoneOfWhoseServersIsHealthyIsNamed() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        b.health = 503;
        String check = " health_check:type=http,path=/healthz,interval_ms=600000,timeout_ms=600000";
        start(x -> { }, "/ web=" + a.at() + check);
        try (LogLines log = new LogLines("org.microproxy.impl.DefaultHttpProxyServer")) {
            HttpProxyServer.Reloaded reloaded = reload("/ web=" + b.at() + check, "/a fine=" + a.at() + check);
            assertEquals(1, reloaded.unhealthy().size(), reloaded.toString());
            String said = reloaded.unhealthy().getFirst();
            assertTrue(said.startsWith("the cluster web: none of its 1 members passed the first check (" + b.key() + ": ")
                    && said.contains("503"), said);
            log.await(said);
        }
        // (Nothing to say about what did not change.)
        assertEquals(List.of(), proxy.reload(x -> x.withAllowTrace(true)).unhealthy());
    }

    /** One that is there by its name, at an internal address: looked up and checked by the reload's settings, which know it. */
    @Test
    void aNewServerByItsNameIsCheckedByTheNewSettings() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        String check = " health_check:type=http,path=/healthz,interval_ms=60000,timeout_ms=5000";
        start(x -> { }, "/ web=" + a.at());
        HttpProxyServer.Reloaded reloaded = reload("/ web=http://localhost:" + b.server.port() + check);
        assertEquals(List.of(), reloaded.unhealthy());
        assertEquals(1, b.checks.get());
        assertEquals("200 b", get("/"));
    }

    /**
     * What servers are told of the client goes by the settings of the request: the action, and whom it believes, are of one
     * reload. That a client's own word is passed on is named as what it is.
     */
    @Test
    void whatServersAreToldOfTheClientFollows() throws Exception {
        List<String> told = new CopyOnWriteArrayList<>();
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            told.add(head.lines().filter(l -> l.toLowerCase(java.util.Locale.ROOT).startsWith("x-forwarded-for:"))
                    .map(l -> l.substring(l.indexOf(':') + 1).strip()).findFirst().orElse("nothing"));
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        });
        closing.add(server);
        start(x -> { }, "/ web=http://127.0.0.1:" + server.port());
        says();
        assertEquals(List.of(), proxy.reload(b -> b.withForwardedHeaders(ForwardedHeadersAction.NONE)).weaker());
        says();
        // (From a hop that is trusted, what it says is passed on, with its own address after it.)
        proxy.reload(b -> b.withForwardedHeaders(ForwardedHeadersAction.SET).withTrustedProxies("127.0.0.1"));
        says();
        HttpProxyServer.Reloaded keep = proxy.reload(b -> b.withForwardedHeaders(ForwardedHeadersAction.KEEP).withTrustedProxies("10.0.0.1"));
        says();
        assertEquals(List.of("127.0.0.1", "nothing", "192.0.2.1, 127.0.0.1", "192.0.2.1"), told);
        assertTrue(keep.weaker().stream().anyMatch(w -> w.startsWith("forwarded_headers: ")), keep.toString());
        // (Refused as at a start: the client's Host is told only where the rest is the proxy's word.)
        org.junit.jupiter.api.Assertions.assertThrows(IllegalStateException.class, () -> proxy.reload(b -> b.withForwardedHost(true)));
    }

    private void says() throws IOException {
        String response = TestSupport.rawExchange(proxy.getListenAddress(),
                "GET / HTTP/1.1\r\nHost: client.test\r\nX-Forwarded-For: 192.0.2.1\r\nConnection: close\r\n\r\n");
        assertTrue(response.startsWith("HTTP/1.1 200"), response);
    }

    /** What the proxy may reach as its operator's own servers goes by the routes in use (the policy denies loopback). */
    @Test
    void onlyTheServersInUseAreTheOperators() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        start(x -> { }, "/ web=" + a.at());
        assertTrue(ReloadProbe.operators(proxy, "127.0.0.1", a.server.port()));
        assertFalse(ReloadProbe.operators(proxy, "127.0.0.1", b.server.port()));
        reload("/ web=" + b.at());
        assertEquals("200 b", get("/"));
        assertFalse(ReloadProbe.operators(proxy, "127.0.0.1", a.server.port()));
        assertTrue(ReloadProbe.operators(proxy, "127.0.0.1", b.server.port()));
    }

    /** The proxy itself is no server of its own, after a reload either. */
    @Test
    void aRouteToTheProxyItselfIsRefused() throws Exception {
        Origin a = new Origin("a");
        start(x -> { }, "/ web=" + a.at());
        assertThrows(IllegalStateException.class, () -> reload("/ web=http://127.0.0.1:" + proxy.getListenAddress().getPort()));
        assertEquals("200 a", get("/"));
    }

    /** Whether it is a reverse proxy by routes at all is for a start to say. */
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void routesDoNotComeFromNoneNorGoToNone(boolean routes) throws Exception {
        Origin a = new Origin("a");
        start(b -> {
            if (!routes) b.withReverseRoutes(null);
        }, "/ web=" + a.at());
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> proxy.reload(b -> b.withReverseRoutes(routes ? null : to("/ web=" + a.at()))));
        assertTrue(e.getMessage().contains("reverseRoutes"), e.getMessage());
    }

    /** Many changes leave nothing behind: no metric, check, lookup or thread of a cluster that is gone. */
    @Test
    void manyReloadsLeaveNothingBehind() throws Exception {
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        names.put("web.test", List.of(InetAddress.getLoopbackAddress()));
        String check = " health_check:type=http,path=/healthz,interval_ms=600000,timeout_ms=600000";
        String[] first = {"/ web=" + a.at() + check};
        String[] second = {"/a named=http://web.test:" + b.server.port() + " discovery:strict_dns" + check,
            "/ web=" + a.at() + ", " + b.key() + check};
        start(x -> { }, first);
        reload(second);
        reload(first);
        List<String> metrics = metrics();
        for (int i = 0; i < 50; i++) {
            reload(second);
            reload(first);
        }
        assertEquals(metrics, metrics());
        assertEquals(1, ReloadProbe.checksScheduled(proxy));
        assertEquals(0, ReloadProbe.lookupsScheduled(proxy));
        assertTrue(metrics.stream().noneMatch(m -> m.startsWith("cluster.named.health_check") || m.startsWith("cluster.named.update")),
                metrics.toString());
        assertEquals("200 a", get("/"));
    }

    private List<String> metrics() {
        return proxy.getStats().metrics().stream().map(org.microproxy.stats.Metric::name)
                .filter(n -> n.startsWith("cluster.")).toList();
    }
}
