package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.eventually;
import static org.microproxy.TestSupport.readUntil;
import static org.microproxy.TestSupport.write;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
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
import org.junit.jupiter.params.provider.EnumSource;
import org.microproxy.cache.HttpCache;
import org.microproxy.extras.BasicCredentials;
import org.microproxy.impl.ReloadProbe;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * What the proxy keeps from requests that are over, or have not been sent yet, does not outlive the
 * settings it came by: connections to servers and through chained proxies, answers in the cache, and a
 * request that waits for something between being judged and being sent.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ReloadKeepsTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("Reload Keeps CA");
    private static final String SECOND = "127.0.0.2";
    private static final Consumer<HttpProxyServerBootstrap> DENY_SECOND =
            b -> b.withDestinationPolicy(TestBootstrap.policy().toBuilder().deny("127.0.0.2/32").build());
    private static final Consumer<HttpProxyServerBootstrap> ALLOW_ALL = b -> b.withDestinationPolicy(TestBootstrap.policy());

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : new ArrayList<>(closing).reversed()) c.close();
    }

    /** A plain HTTP/1.1 server that keeps its connections, and the requests each has had. */
    private final class Server {
        final ServerSocket listening;
        final List<Connection> connections = new CopyOnWriteArrayList<>();
        /** Has the rest of the answer to /held sent. */
        final CountDownLatch goOn = new CountDownLatch(1);
        /** What is answered to a path; "ok" to others. */
        final Map<String, String> answers = new ConcurrentHashMap<>();

        final class Connection {
            final List<String> requests = new CopyOnWriteArrayList<>();
            final CompletableFuture<Void> ended = new CompletableFuture<>();
        }

        Server(String address) throws IOException {
            listening = TestSupport.listener(address, closing);
            Thread.ofVirtual().start(() -> {
                try {
                    while (true) {
                        Socket s = listening.accept();
                        closing.add(s);
                        Connection c = new Connection();
                        connections.add(c);
                        Thread.ofVirtual().start(() -> serve(s, c));
                    }
                } catch (IOException e) {
                    // the test's end
                }
            });
        }

        private void serve(Socket s, Connection c) {
            try {
                for (String head; !(head = readUntil(s.getInputStream(), "\r\n\r\n")).isEmpty(); ) {
                    if (!head.endsWith("\r\n\r\n")) return;
                    String path = head.split(" ")[1].replaceFirst("^http://[^/]*", "");
                    c.requests.add(path);
                    write(s.getOutputStream(), answers.getOrDefault(path, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"));
                    if (path.equals("/held")) {
                        TestSupport.await(goOn, 30, TimeUnit.SECONDS);
                        write(s.getOutputStream(), "rest");
                    }
                }
            } catch (IOException | InterruptedException e) {
                // ended
            } finally {
                c.ended.complete(null);
            }
        }

        long open() {
            return connections.stream().filter(c -> !c.ended.isDone()).count();
        }

        String authority() {
            return listening.getInetAddress().getHostAddress() + ":" + listening.getLocalPort();
        }

        long requests(String path) {
            return connections.stream().flatMap(c -> c.requests.stream()).filter(path::equals).count();
        }
    }

    private HttpProxyServerBootstrap bootstrap() {
        return TestBootstrap.bootstrap().withPort(0).withName("reload").withMetrics(true).withSharedServerConnectionPool(true);
    }

    private void start(HttpProxyServerBootstrap b) {
        proxy = b.start();
        closing.add(proxy::abort);
    }

    /** The status of a request on a client connection of its own; 0 if there was no answer. */
    private int get(String authority, String path) throws IOException {
        String answer = TestSupport.rawExchange(proxy.getListenAddress(), "GET http://" + authority + path + " HTTP/1.1\r\nHost: "
                + authority + "\r\nConnection: close\r\n\r\n");
        return answer.isEmpty() ? 0 : Integer.parseInt(answer.substring(9, 12));
    }

    private CompletableFuture<Integer> getAsync(String authority, String path) {
        return CompletableFuture.supplyAsync(() -> {
            try {
                return get(authority, path);
            } catch (IOException e) {
                return 0;
            }
        }, r -> Thread.ofVirtual().start(r));
    }

    // ---- connections ----------------------------------------------------------------------------

    /** An idle connection to a server that is denied now is closed, and not used again when the server is allowed once more. */
    @Test
    void anIdleConnectionToADeniedServerIsClosed() throws Exception {
        Server server = new Server(SECOND);
        start(bootstrap());
        assertEquals(200, get(server.authority(), "/1"));
        assertEquals(200, get(server.authority(), "/2"));
        assertEquals(1, server.connections.size(), "kept between two clients");
        proxy.reload(DENY_SECOND);
        server.connections.getFirst().ended.get(10, TimeUnit.SECONDS);
        assertEquals(403, get(server.authority(), "/3"));
        proxy.reload(ALLOW_ALL);
        assertEquals(200, get(server.authority(), "/4"));
        assertEquals(2, server.connections.size());
    }

    /** Tightened and loosened at once: what the first of the two takes away is gone, though nobody asked in between. */
    @Test
    void aChangeUndoneAtOnceStillEndsWhatItForbade() throws Exception {
        Server server = new Server(SECOND);
        start(bootstrap());
        assertEquals(200, get(server.authority(), "/1"));
        proxy.reload(DENY_SECOND);
        proxy.reload(ALLOW_ALL);
        server.connections.getFirst().ended.get(10, TimeUnit.SECONDS);
    }

    /**
     * A request that goes by the old settings gives its connection back when the new ones are in use, and before the reload
     * looks for connections to close: judged by the request's settings it would count as looked at, and stay for others.
     */
    @Test
    void aConnectionThatAnOldRequestGivesBackIsJudgedByTheNewRules() throws Exception {
        Server server = new Server(SECOND);
        CountDownLatch sent = new CountDownLatch(1);
        CountDownLatch goOn = new CountDownLatch(1);
        CompletableFuture<Integer> status = new CompletableFuture<>();
        start(bootstrap().withFiltersSource(new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(org.microproxy.http.HttpRequest request, FlowContext ctx) {
                return new HttpFiltersAdapter(request, ctx) {
                    @Override
                    public void proxyToClientResponseSent(org.microproxy.http.HttpResponse response, ResponseSource source) {
                        sent.countDown();
                        await(goOn);
                    }
                };
            }

            @Override
            public void reloaded(java.util.function.Predicate<String> sameLogin) {
                // (In use by now, and nothing is closed yet.)
                goOn.countDown();
                status.join();
            }
        }));
        Thread.ofVirtual().start(() -> {
            try {
                status.complete(get(server.authority(), "/a"));
            } catch (IOException e) {
                status.complete(0);
            }
        });
        assertTrue(sent.await(20, TimeUnit.SECONDS));
        proxy.reload(DENY_SECOND);
        assertEquals(200, status.get(20, TimeUnit.SECONDS));
        eventually("the connection closed", () -> server.open() == 0);
    }

    private static void await(CountDownLatch latch) {
        try {
            TestSupport.await(latch, 20, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /**
     * A request makes a connection for all to the server's address as that is denied: the request ends, and the connection it
     * made is no one else's either.
     */
    @Test
    void aSharedConnectionMadeMeanwhileIsNotKept() throws Exception {
        H2TestOrigin server = new H2TestOrigin(CA.serverContext("second.test"), new H2TestOrigin.Options(), s -> {
            s.respond(200, false, "content-length", "2");
            s.data("ok".getBytes(StandardCharsets.US_ASCII), true);
        });
        closing.add(server);
        java.util.concurrent.atomic.AtomicReference<CountDownLatch> gate = new java.util.concurrent.atomic.AtomicReference<>(new CountDownLatch(0));
        AtomicInteger dialed = new AtomicInteger();
        ServerSocket way = way(server.port(), gate, dialed);
        start(bootstrap().withManInTheMiddle(new CertificateAuthorityMitmManager(CA, CA.clientContext())).withHttp2Upstream(true)
                .withPoolSharedMitmConnections(true)
                .withServerResolver((host, port) -> new InetSocketAddress(InetAddress.getByName(SECOND), port)));
        String authority = "second.test:" + way.getLocalPort();
        try (Socket s = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            write(s.getOutputStream(), "CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\n\r\n");
            assertTrue(readUntil(s.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
            Socket inner = ((javax.net.ssl.SSLSocketFactory) CA.clientContext().getSocketFactory()).createSocket(s, "second.test", 443, true);
            String get = "GET / HTTP/1.1\r\nHost: " + authority + "\r\n\r\n";
            write(inner.getOutputStream(), get);
            assertTrue(readUntil(inner.getInputStream(), "ok").startsWith("HTTP/1.1 200"));
            // The connection for the session's first request goes; its second makes another, which waits on its way.
            CountDownLatch through = new CountDownLatch(1);
            gate.set(through);
            server.connections.getFirst().socket.close();
            // (The proxy has to have seen that: else the request goes out on it, and fails with it.)
            eventually("the first is gone", () -> org.microproxy.impl.Http2OriginsProbe.open(proxy) == 0);
            write(inner.getOutputStream(), get);
            eventually("the request makes another", () -> dialed.get() == 2);
            proxy.reload(DENY_SECOND);
            through.countDown();
            eventually("its connection has come through, and is closed", () -> server.connections.size() < 2 && s.isClosed()
                    || server.connections.size() == 2 && server.connections.get(1).socket.isClosed() || server.goAways.get() > 0);
        }
    }

    /**
     * A port of the second address that leads to {@code port}, each connection once the gate there is as it comes is open. It counts
     * in {@code dialed} once its client has begun to speak: that waits for nobody else any more.
     */
    private ServerSocket way(int port, java.util.concurrent.atomic.AtomicReference<CountDownLatch> gate, AtomicInteger dialed) throws IOException {
        ServerSocket way = TestSupport.listener(SECOND, closing);
        Thread.ofVirtual().start(() -> {
            try {
                while (true) {
                    Socket from = way.accept();
                    closing.add(from);
                    CountDownLatch open = gate.get();
                    Thread.ofVirtual().start(() -> {
                        try {
                            int first = from.getInputStream().read();
                            dialed.incrementAndGet();
                            if (first < 0) return;
                            await(open);
                            Socket to = new Socket("127.0.0.1", port);
                            closing.add(to);
                            to.getOutputStream().write(first);
                            Thread.ofVirtual().start(() -> pass(to, from));
                            pass(from, to);
                        } catch (IOException e) {
                            // the test's end
                        }
                    });
                }
            } catch (IOException e) {
                // the test's end
            }
        });
        return way;
    }

    /** What an authenticator throws as it is asked for its credentials refuses the reload, before anything has changed. */
    @Test
    void anAuthenticatorThatThrowsChangesNothing() throws Exception {
        start(bootstrap().withProxyAuthenticator(BasicCredentials.builder().add("alice", "pw").build()));
        ProxyAuthenticator before = ReloadProbe.authenticator(proxy);
        long version = ReloadProbe.version(proxy);
        assertThrows(IllegalStateException.class, () -> proxy.reload(b -> b.withAllowTrace(true).withProxyAuthenticator(new ProxyAuthenticator() {
            @Override
            public boolean authenticate(String user, String password) {
                return true;
            }

            @Override
            public java.util.Map<String, CredentialBinding> credentials() {
                // (Asked for more than once: the last time counts.)
                return new java.util.HashMap<>() {
                    @Override
                    public java.util.Set<String> keySet() {
                        throw new IllegalStateException("not ready");
                    }
                };
            }
        })));
        org.junit.jupiter.api.Assertions.assertSame(before, ReloadProbe.authenticator(proxy));
        assertEquals(version, ReloadProbe.version(proxy));
        org.junit.jupiter.api.Assertions.assertFalse(ReloadProbe.allowsTrace(proxy));
    }

    /** A reload within a reload would be written over by the one it is in: refused, from its change and from a filter it tells. */
    @Test
    void aReloadWithinAReloadIsRefused() throws Exception {
        List<String> refused = new CopyOnWriteArrayList<>();
        Runnable inner = () -> {
            try {
                proxy.reload(b -> b.withConnectTimeout(777));
            } catch (IllegalStateException e) {
                refused.add(e.getMessage());
            }
        };
        start(bootstrap().withFiltersSource(new HttpFiltersSourceAdapter() {
            @Override
            public void reloaded(java.util.function.Predicate<String> sameLogin) {
                inner.run();
            }
        }));
        proxy.reload(b -> {
            inner.run();
            DENY_SECOND.accept(b);
        });
        assertEquals(2, refused.size(), refused.toString());
        assertTrue(ReloadProbe.denies(proxy, SECOND));
        assertEquals(2, ReloadProbe.version(proxy));
        org.junit.jupiter.api.Assertions.assertNotEquals(777, proxy.getConnectTimeout());
    }

    /** What is set by itself while a reload is made stays, if the reload is about something else. */
    @Test
    void aTimeoutSetMeanwhileStays() throws Exception {
        start(bootstrap());
        proxy.reload(b -> {
            proxy.setConnectTimeout(777);
            proxy.setThrottle(1000, 2000);
            b.withAllowTrace(true);
        });
        assertEquals(777, proxy.getConnectTimeout());
        assertEquals(List.of(1000L, 2000L), ReloadProbe.throttle(proxy));
    }

    /** A clone has the settings of one moment: all of a reload, or nothing of it. */
    @Test
    void aCloneIsOfOneMoment() throws Exception {
        start(bootstrap().withAllowTrace(false).withConnectTimeout(1000).withThrottling(1000, 1000));
        java.util.concurrent.atomic.AtomicBoolean over = new java.util.concurrent.atomic.AtomicBoolean();
        CompletableFuture<Void> reloads = CompletableFuture.runAsync(() -> {
            for (int i = 0; !over.get(); i++) {
                boolean one = i % 2 == 0;
                proxy.reload(b -> b.withAllowTrace(one).withConnectTimeout(one ? 2000 : 1000).withThrottling(one ? 2000 : 1000, one ? 2000 : 1000));
            }
        }, r -> Thread.ofPlatform().start(r));
        try {
            for (int i = 0; i < 20_000; i++) {
                String clone = ReloadProbe.seen(proxy.clone());
                assertTrue(clone.equals("true 2000 2000 2000") || clone.equals("false 1000 1000 1000"), clone);
            }
        } finally {
            over.set(true);
            reloads.get(20, TimeUnit.SECONDS);
        }
    }

    /** Nor does it mix two that are set by themselves, one after the other: the second is never there without the first. */
    @Test
    void aCloneMixesNoTimeoutsSetMeanwhile() throws Exception {
        start(bootstrap().withIdleConnectionTimeout(Duration.ofMillis(1000)).withConnectTimeout(1000));
        java.util.concurrent.atomic.AtomicBoolean over = new java.util.concurrent.atomic.AtomicBoolean();
        CompletableFuture<Void> sets = CompletableFuture.runAsync(() -> {
            for (int n = 1001; !over.get(); n = n == 1_000_000 ? 1000 : n + 1) {
                if (n == 1000) return;
                proxy.setIdleConnectionTimeout(Duration.ofMillis(n));
                proxy.setConnectTimeout(n);
            }
        }, r -> Thread.ofPlatform().start(r));
        try {
            for (int i = 0; i < 50_000; i++) {
                long[] seen = ReloadProbe.timeouts(proxy.clone());
                assertTrue(seen[0] >= seen[1], "idle " + seen[0] + ", connect " + seen[1]);
            }
        } finally {
            over.set(true);
            sets.get(20, TimeUnit.SECONDS);
        }
    }

    /** Connections that the change is not about are kept: a reload is no reason to make them all anew. */
    @Test
    void connectionsToOtherServersAreKept() throws Exception {
        Server server = new Server("127.0.0.1");
        start(bootstrap());
        assertEquals(200, get(server.authority(), "/1"));
        proxy.reload(DENY_SECOND);
        assertEquals(200, get(server.authority(), "/2"));
        assertEquals(1, server.connections.size());
    }

    /** A connection made for a request that was judged before the reload is not kept for others after it. */
    @Test
    void aConnectionJudgedBeforeAndMadeAfterIsNotKept() throws Exception {
        Server server = new Server(SECOND);
        start(bootstrap());
        try (AutoCloseable hook = ReloadProbe.asItWasJudged("destination", () -> proxy.reload(DENY_SECOND))) {
            get(server.authority(), "/1"); // (served or refused, as its own settings or the new ones say)
        }
        proxy.reload(ALLOW_ALL);
        for (Server.Connection c : server.connections) c.ended.get(10, TimeUnit.SECONDS);
        assertEquals(200, get(server.authority(), "/2"));
    }

    /** The shared HTTP/2 connection to a denied server ends; the one to another goes on. */
    @Test
    void aSharedHttp2ConnectionToADeniedServerIsClosed() throws Exception {
        H2TestOrigin server = TestSupport.atLocalAddress(InetAddress.getByName(SECOND), closing::add, at -> {
            H2TestOrigin.Options options = new H2TestOrigin.Options();
            options.bindAddress = at.getAddress();
            options.port = at.getPort();
            return new H2TestOrigin(CA.serverContext("second.test"), options, s -> {
                s.respond(200, false, "content-length", "2");
                s.data("ok".getBytes(StandardCharsets.US_ASCII), true);
            });
        });
        closing.add(server);
        start(bootstrap().withManInTheMiddle(new CertificateAuthorityMitmManager(CA, CA.clientContext())).withHttp2Upstream(true)
                .withPoolSharedMitmConnections(true)
                .withServerResolver((host, port) -> new InetSocketAddress(InetAddress.getByName(SECOND), port)));
        HttpClient client = TestSupport.client(proxy, CA.clientContext());
        String url = "https://second.test:" + server.port() + "/";
        assertEquals(200, TestSupport.get(client, url).statusCode());
        assertEquals(1, server.connections.size());
        proxy.reload(DENY_SECOND);
        eventually("the connection closed", () -> server.goAways.get() == 1 || server.connections.getFirst().socket.isClosed());
        proxy.reload(ALLOW_ALL);
        assertEquals(200, TestSupport.get(TestSupport.client(proxy, CA.clientContext()), url).statusCode());
        assertEquals(2, server.connections.size());
    }

    /** What a reload changes while one request makes the HTTP/2 connection that another waits for. */
    enum WhileItIsMade { ITS_MAKERS_LOGIN, THE_DESTINATION, SOMETHING_ELSE }

    /**
     * Alice's request makes the connection to the server that bob's waits for, too. If she is gone, hers ends and his gets
     * a connection all the same; if the server is denied, neither reaches it.
     */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.EnumSource(WhileItIsMade.class)
    void whoWaitsForAnothersConnectionIsJudgedByItself(WhileItIsMade change) throws Exception {
        H2TestOrigin server = new H2TestOrigin(CA.serverContext("second.test"), new H2TestOrigin.Options(), s -> {
            s.respond(200, false, "content-length", "2");
            s.data("ok".getBytes(StandardCharsets.US_ASCII), true);
        });
        closing.add(server);
        // (The way to it is open once this says so: until then the connection is being made.)
        CountDownLatch through = new CountDownLatch(1);
        AtomicInteger dialed = new AtomicInteger();
        ServerSocket way = way(server.port(), new java.util.concurrent.atomic.AtomicReference<>(through), dialed);
        start(bootstrap().withManInTheMiddle(new CertificateAuthorityMitmManager(CA, CA.clientContext())).withHttp2Upstream(true)
                .withPoolSharedMitmConnections(true)
                // (The connection stands still for as long as the rest takes.)
                .withTlsHandshakeTimeout(Duration.ofMinutes(1)).withConnectTimeout(60_000)
                .withProxyAuthenticator(BasicCredentials.builder().add("alice", "pw").add("bob", "pw").build())
                .withServerResolver((host, port) -> new InetSocketAddress(InetAddress.getByName(SECOND), port)));
        String authority = "second.test:" + way.getLocalPort();
        CompletableFuture<Integer> alices = intercepted("alice", authority);
        eventually("the connection is being made", () -> dialed.get() == 1);
        CompletableFuture<Integer> bobs = intercepted("bob", authority);
        eventually("bob waits for it", () -> ReloadProbe.waitingForASharedConnection(proxy) == 1);
        proxy.reload(switch (change) {
            case ITS_MAKERS_LOGIN -> b -> b.withProxyAuthenticator(BasicCredentials.builder().add("bob", "pw").build());
            case THE_DESTINATION -> DENY_SECOND;
            case SOMETHING_ELSE -> b -> b.withAllowTrace(true);
        });
        through.countDown();
        int alice = alices.get(30, TimeUnit.SECONDS);
        int bob = bobs.get(30, TimeUnit.SECONDS);
        switch (change) {
            case ITS_MAKERS_LOGIN -> {
                assertTrue(alice != 200, "" + alice);
                assertEquals(200, bob);
            }
            case THE_DESTINATION -> {
                assertTrue(alice != 200 && bob != 200, alice + ", " + bob);
                // (Its making went on, and nobody else may use it.)
                eventually("no connection to it", () -> server.connections.stream().allMatch(c -> c.socket.isClosed()));
                assertEquals(1, dialed.get(), "connected to again");
            }
            case SOMETHING_ELSE -> {
                assertEquals(List.of(200, 200), List.of(alice, bob));
                assertEquals(1, server.connections.size());
            }
        }
    }

    private static void pass(Socket from, Socket to) {
        try (from; to) {
            from.getInputStream().transferTo(to.getOutputStream());
        } catch (IOException e) {
            // closed
        }
    }

    /** The status of a request in an intercepted session of {@code user}'s; the {@code CONNECT}'s if it is refused, 0 if it ended. */
    private CompletableFuture<Integer> intercepted(String user, String authority) {
        return CompletableFuture.supplyAsync(() -> {
            try (Socket s = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
                s.setSoTimeout(25_000);
                write(s.getOutputStream(), "CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\nProxy-Authorization: Basic "
                        + java.util.Base64.getEncoder().encodeToString((user + ":pw").getBytes(StandardCharsets.US_ASCII)) + "\r\n\r\n");
                String head = readUntil(s.getInputStream(), "\r\n\r\n");
                if (!head.startsWith("HTTP/1.1 200")) return head.isEmpty() ? 0 : Integer.parseInt(head.substring(9, 12));
                try (Socket inner = ((javax.net.ssl.SSLSocketFactory) CA.clientContext().getSocketFactory())
                        .createSocket(s, "second.test", 443, true)) {
                    write(inner.getOutputStream(), "GET / HTTP/1.1\r\nHost: " + authority + "\r\n\r\n");
                    head = readUntil(inner.getInputStream(), "\r\n\r\n");
                    return head.isEmpty() ? 0 : Integer.parseInt(head.substring(9, 12));
                }
            } catch (IOException e) {
                return 0;
            }
        }, r -> Thread.ofVirtual().start(r));
    }

    // ---- chained proxies ------------------------------------------------------------------------

    private static ChainedProxy chained(InetSocketAddress address, String password) {
        return new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return address;
            }

            @Override
            public String getUsername() {
                return "proxy";
            }

            @Override
            public String getPassword() {
                return password;
            }
        };
    }

    private static Consumer<HttpProxyServerBootstrap> through(ChainedProxy... proxies) {
        return b -> b.withChainProxyManager((request, queue, client) -> queue.addAll(List.of(proxies)));
    }

    /** What the reload changes about the chained proxy, whose address stays in the second case. */
    enum ChainChange { REMOVED, CREDENTIALS }

    @ParameterizedTest
    @EnumSource(ChainChange.class)
    void aConnectionThroughAChainedProxyIsNotUsedAfterItsChange(ChainChange change) throws Exception {
        // (A plain request goes to the chained proxy as it is: the test's server stands for it.)
        Server before = new Server("127.0.0.1");
        Server after = new Server("127.0.0.1");
        HttpProxyServerBootstrap b = bootstrap();
        InetSocketAddress address = new InetSocketAddress("127.0.0.1", before.listening.getLocalPort());
        through(chained(address, "old")).accept(b);
        start(b);
        assertEquals(200, get("origin.test:80", "/1"));
        assertEquals(1, before.connections.size());
        proxy.reload(through(change == ChainChange.REMOVED
                ? chained(new InetSocketAddress("127.0.0.1", after.listening.getLocalPort()), "old") : chained(address, "new")));
        before.connections.getFirst().ended.get(10, TimeUnit.SECONDS);
        assertEquals(200, get("origin.test:80", "/2"));
        assertEquals(1, before.connections.getFirst().requests.size(), "the old connection was used again");
        if (change == ChainChange.REMOVED) assertEquals(1, after.connections.size());
    }

    // ---- the cache ------------------------------------------------------------------------------

    /** What a server that is denied now said before is not served from the cache. */
    @Test
    void anAnswerOfADeniedServerIsNotServed() throws Exception {
        Server server = new Server(SECOND);
        server.answers.put("/page", "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=600\r\nContent-Length: 2\r\n\r\nok");
        start(bootstrap().withHttpCache(HttpCache.builder().build()));
        assertEquals(200, get(server.authority(), "/page"));
        assertEquals(200, get(server.authority(), "/page"));
        assertEquals(1, server.requests("/page"), "cached");
        proxy.reload(DENY_SECOND);
        assertEquals(403, get(server.authority(), "/page"));
    }

    // ---- what waits between being judged and being sent -----------------------------------------

    /** What a request waits for as the reload comes. */
    enum Waits { A_NAME, A_RETRY, A_CONNECTION, ITS_BODY }

    /**
     * A request that was judged, and then waits, is not sent to a server that is denied by the time it could be. After a
     * reload of something else it is sent, once the wait is over: what it waits for does come.
     */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource({"A_NAME, true", "A_NAME, false", "A_RETRY, true", "A_RETRY, false",
        "A_CONNECTION, true", "A_CONNECTION, false", "ITS_BODY, true", "ITS_BODY, false"})
    void aRequestThatWaitsIsNotSentToADeniedServer(Waits waits, boolean denied) throws Exception {
        Server server = new Server(SECOND);
        server.answers.put("/busy", "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n");
        server.answers.put("/held", "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nhalf");
        CountDownLatch asked = new CountDownLatch(1);
        CountDownLatch answered = new CountDownLatch(1);
        HttpProxyServerBootstrap b = bootstrap();
        String authority = server.authority();
        switch (waits) {
            case A_NAME -> {
                authority = "second.test:" + server.listening.getLocalPort();
                b.withServerResolver((host, port) -> {
                    asked.countDown();
                    try {
                        TestSupport.await(answered, 20, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    return new InetSocketAddress(InetAddress.getByName(SECOND), port);
                });
            }
            case A_RETRY -> b.withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX).numRetries(1)
                    .backoff(RetryBackoff.fixed(Duration.ofSeconds(2))).build());
            case A_CONNECTION -> b.withMaxConnectionsPerHost(1).withConnectTimeout(20_000);
            case ITS_BODY -> b.withFiltersSource(new HttpFiltersSourceAdapter() {
                @Override
                public int getMaximumRequestBufferSizeInBytes() {
                    return 1000;
                }
            });
        }
        start(b);
        String path = waits == Waits.A_RETRY ? "/busy" : "/wanted";
        CompletableFuture<Integer> held = null;
        CompletableFuture<Integer> status;
        Socket uploading = null;
        if (waits == Waits.A_CONNECTION) {
            held = getAsync(authority, "/held");
            eventually("the one connection taken", () -> server.requests("/held") == 1);
        }
        if (waits == Waits.ITS_BODY) {
            uploading = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort());
            closing.add(uploading);
            uploading.setSoTimeout(20_000);
            write(uploading.getOutputStream(), "POST http://" + authority + path + " HTTP/1.1\r\nHost: " + authority
                    + "\r\nExpect: 100-continue\r\nContent-Length: 4\r\nConnection: close\r\n\r\n");
            assertTrue(readUntil(uploading.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 100"));
            Socket s = uploading;
            status = CompletableFuture.supplyAsync(() -> {
                try {
                    String head = readUntil(s.getInputStream(), "\r\n\r\n");
                    return head.isEmpty() ? 0 : Integer.parseInt(head.substring(9, 12));
                } catch (IOException e) {
                    return 0;
                }
            }, r -> Thread.ofVirtual().start(r));
        } else {
            status = getAsync(authority, path);
        }
        switch (waits) {
            case A_NAME -> assertTrue(asked.await(20, TimeUnit.SECONDS));
            case A_RETRY -> eventually("the first attempt", () -> server.requests("/busy") == 1);
            case A_CONNECTION -> eventually("waiting for a place", () -> ReloadProbe.waitingForAConnection(proxy) == 1);
            case ITS_BODY -> { }
        }
        proxy.reload(denied ? DENY_SECOND : x -> x.withAllowTrace(true));
        answered.countDown();
        server.goOn.countDown();
        if (uploading != null) {
            try {
                write(uploading.getOutputStream(), "body");
            } catch (IOException e) {
                // (ended by the reload)
            }
        }
        int got = status.get(30, TimeUnit.SECONDS);
        if (!denied) {
            assertEquals(waits == Waits.A_RETRY ? 503 : 200, got);
            assertEquals(waits == Waits.A_RETRY ? 2 : 1, server.requests(path));
            if (held != null) assertEquals(200, held.get(20, TimeUnit.SECONDS));
            return;
        }
        assertTrue(got == 403 || got == 0 || got == 503 || got == 502, "" + got);
        assertEquals(waits == Waits.A_RETRY ? 1 : 0, server.requests(path), "sent to the denied server");
    }
}
