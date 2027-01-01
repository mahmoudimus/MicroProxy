package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.eventually;
import static org.microproxy.TestSupport.readUntil;
import static org.microproxy.TestSupport.write;

import io.github.mahmoudimus.http2.HeaderField;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.microproxy.impl.ConnectionLimitsProbe;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * Whom an open connection counts for as a reload trusts other proxies: one that is trusted has many clients behind it and
 * counts for nobody, any other is a client. The connections come from addresses that a PROXY header gives them.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ReloadPlacesTest {

    private static final String HOP = "192.0.2.1";
    private static final String OTHER = "192.0.2.2";
    private static final String NOBODY = "192.0.2.99";

    enum Speaks { HTTP1, TUNNEL, HTTP2, TUNNEL_IN_HTTP2, HTTP3 }

    private final SelfSignedSslContextSource listener = new SelfSignedSslContextSource();
    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    /** The requests that a server has the head of, and those whose end an HTTP/3 client has sent. */
    private final AtomicInteger heads = new AtomicInteger();
    private final AtomicInteger answered = new AtomicInteger();
    private HttpProxyServer proxy;
    private TestSupport.RawServer server;

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    private void start(boolean http3, java.util.function.Consumer<HttpProxyServerBootstrap> more) {
        // (Answers each request on a connection; what is no request, a tunnel's, comes back.)
        server = TestSupport.rawServer(s -> {
            while (true) {
                String said = readUntil(s.getInputStream(), "\n");
                if (said.isEmpty()) return;
                if (!said.contains("HTTP/1.1")) {
                    write(s.getOutputStream(), said);
                    continue;
                }
                String head = readUntil(s.getInputStream(), "\r\n\r\n");
                heads.incrementAndGet();
                // (No GET here has a body, but one whose end was not there yet is sent in chunks: the last one is all of it.)
                if (head.toLowerCase(java.util.Locale.ROOT).contains("transfer-encoding: chunked")) {
                    assertEquals("0\r\n\r\n", readUntil(s.getInputStream(), "\r\n\r\n"));
                }
                write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        });
        closing.add(server);
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true).withTrustedProxies(HOP);
        if (http3) b.withSslContextSource(listener).withHttp3(true);
        else b.withAcceptProxyProtocol(true).withProxyProtocolTrustedSources("127.0.0.1");
        ConnectionLimitsProbe.descriptors(b, 1000);
        more.accept(b);
        proxy = b.start();
        closing.add(proxy::abort);
    }

    private String authority() {
        return "127.0.0.1:" + server.port();
    }

    private Socket socket(String from) throws IOException {
        Socket s = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort());
        closing.add(s);
        s.setSoTimeout(20_000);
        write(s.getOutputStream(), "PROXY TCP4 " + from + " 127.0.0.1 1000 80\r\n");
        return s;
    }

    /** A connection of a client: each call is a request, or a line through its tunnel; what it says of the connection's end comes back. */
    private record Client(java.util.concurrent.Callable<String> says, AutoCloseable connection) {
        String speak() throws Exception {
            return says.call();
        }
    }

    private Client client(Speaks speaks, String from) throws Exception {
        String connect = "CONNECT " + authority() + " HTTP/1.1\r\nHost: " + authority() + "\r\n\r\n";
        switch (speaks) {
            case HTTP1 -> {
                Socket s = socket(from);
                return new Client(() -> {
                    write(s.getOutputStream(), "GET http://" + authority() + "/ HTTP/1.1\r\nHost: " + authority() + "\r\n\r\n");
                    String head = readUntil(s.getInputStream(), "\r\n\r\n");
                    s.getInputStream().readNBytes(2);
                    // (Two answers are alike but for the second they came in.)
                    return head.replaceAll("(?i)\\r\\nDate: [^\\r]*", "");
                }, s);
            }
            case TUNNEL -> {
                Socket s = socket(from);
                write(s.getOutputStream(), connect);
                assertTrue(readUntil(s.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
                return new Client(() -> echoed(s.getInputStream(), s.getOutputStream()), s);
            }
            case HTTP2, TUNNEL_IN_HTTP2 -> {
                H2StreamClient h2 = H2StreamClient.from(from, proxy.getListenAddress(), "unused.test");
                closing.add(h2);
                if (speaks == Speaks.TUNNEL_IN_HTTP2) {
                    H2StreamClient.Stream t = h2.open(H2StreamClient.connect(authority()), false);
                    assertEquals(200, t.status());
                    return new Client(() -> echoed(t.in(), t.out()), h2);
                }
                return new Client(() -> {
                    H2StreamClient.Stream r = h2.open(List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "http"),
                            new HeaderField(":authority", authority()), new HeaderField(":path", "/")), true);
                    int status = r.status();
                    r.readAll();
                    return "HTTP/2 " + status;
                }, h2);
            }
            default -> {
                H3TestClient h3 = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort()), "localhost",
                        listener.getCertificate());
                closing.add(h3);
                Client client = new Client(() -> {
                    // (The end of a request may come after its head, as here: the proxy sends it on as one with a body.)
                    var request = h3.send(List.of(new io.github.mahmoudimus.http3.HeaderField(":method", "GET"),
                            new io.github.mahmoudimus.http3.HeaderField(":scheme", "http"),
                            new io.github.mahmoudimus.http3.HeaderField(":authority", authority()),
                            new io.github.mahmoudimus.http3.HeaderField(":path", "/")), false);
                    TestSupport.eventually("at the server, without its end", () -> heads.get() > answered.get());
                    request.getOutputStream().close();
                    answered.incrementAndGet();
                    String said = "HTTP/3 " + h3.readResponse(request).status();
                    // (The next one is not to come while this one still holds memory: two take a piece that the connection keeps.)
                    TestSupport.eventually("the request over", () -> ConnectionLimitsProbe.requests(proxy) == 0);
                    return said;
                }, h3);
                client.speak();
                ConnectionLimitsProbe.quicFrom(proxy, from);
                return client;
            }
        }
    }

    private static String echoed(java.io.InputStream in, java.io.OutputStream out) throws IOException {
        write(out, "ping\n");
        return readUntil(in, "\n");
    }

    private void trust(String address) {
        proxy.reload(b -> b.withTrustedProxies(address));
        assertNull(ConnectionLimitsProbe.wrong(proxy));
    }

    /** The connection stays and goes on, and counts for whom its address stands for: also what was open on it. */
    @ParameterizedTest
    @EnumSource(Speaks.class)
    void anOpenConnectionCountsForWhomItStandsFor(Speaks speaks) throws Exception {
        start(speaks == Speaks.HTTP3, b -> { });
        Client hop = client(speaks, HOP);
        String first = hop.speak();
        assertEquals(0, ConnectionLimitsProbe.current(proxy, HOP), "it stands for many");
        long bytes = ConnectionLimitsProbe.bytes(proxy);
        int all = ConnectionLimitsProbe.current(proxy);
        int servers = ConnectionLimitsProbe.servers(proxy);
        assertEquals(1, servers);
        // (A tunnel in a stream has a place of its own.)
        int places = speaks == Speaks.TUNNEL_IN_HTTP2 ? 2 : 1;
        for (int i = 0; i < 3; i++) {
            trust(NOBODY);
            assertEquals(places, ConnectionLimitsProbe.current(proxy, HOP));
            assertEquals(1, ConnectionLimitsProbe.servers(proxy, HOP), "its connection to the server");
            assertEquals(first, hop.speak(), "it goes on");
            trust(HOP);
            assertEquals(0, ConnectionLimitsProbe.current(proxy, HOP));
            assertEquals(0, ConnectionLimitsProbe.servers(proxy, HOP));
            assertEquals(first, hop.speak());
        }
        assertEquals(List.of(all, servers), List.of(ConnectionLimitsProbe.current(proxy), ConnectionLimitsProbe.servers(proxy)));
        assertEquals(bytes, ConnectionLimitsProbe.bytes(proxy));
        assertEquals(0, ConnectionLimitsProbe.goingAway(proxy));
        ended();
    }

    /** Judged by the old settings, and counted when the reload has been through all places: it is looked at once more. */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(booleans = {true, false})
    void aPlaceThatIsJudgedMeanwhileIsNotMissed(boolean trusted) throws Exception {
        start(false, b -> b.withTrustedProxies(trusted ? HOP : NOBODY));
        AtomicInteger reloads = new AtomicInteger();
        try (AutoCloseable hook = ConnectionLimitsProbe.asAPlaceIsJudged(() -> {
            reloads.incrementAndGet();
            proxy.reload(b -> b.withTrustedProxies(trusted ? NOBODY : HOP));
        })) {
            Client hop = client(Speaks.HTTP1, HOP);
            assertTrue(hop.speak().startsWith("HTTP/1.1 200"));
        }
        assertEquals(1, reloads.get());
        assertEquals(trusted ? 1 : 0, ConnectionLimitsProbe.current(proxy, HOP));
        ended();
    }

    /** One that the change is not about counts as before, and is not told anything. */
    @ParameterizedTest
    @EnumSource(Speaks.class)
    void oneThatStandsForTheSameStaysAsItIs(Speaks speaks) throws Exception {
        start(speaks == Speaks.HTTP3, b -> { });
        Client other = client(speaks, OTHER);
        String first = other.speak();
        int before = ConnectionLimitsProbe.current(proxy, OTHER);
        assertTrue(before > 0);
        trust(NOBODY);
        trust(HOP);
        assertEquals(before, ConnectionLimitsProbe.current(proxy, OTHER));
        assertEquals(first, other.speak());
        assertEquals(0, ConnectionLimitsProbe.goingAway(proxy));
        ended();
    }

    private void ended() throws Exception {
        for (AutoCloseable c : closing.reversed()) {
            if (c instanceof Socket || c instanceof H2StreamClient || c instanceof H3TestClient || c instanceof H2TestOrigin) c.close();
        }
        eventually("nothing held", () -> ConnectionLimitsProbe.current(proxy) == 0 && ConnectionLimitsProbe.servers(proxy) == 0);
        assertNull(ConnectionLimitsProbe.wrong(proxy));
    }

    /**
     * A hop with more than one client's share: all of it counts, and what is too much goes away, the idle ones: at once over
     * HTTP/2, after the next answer over HTTP/1. The tunnel that is open goes on, and nobody else is told.
     */
    @Test
    void whatIsBeyondOneClientsShareGoesAway() throws Exception {
        start(false, b -> b.withGlobalDownstreamMaxConnections(16));
        Client tunnel = client(Speaks.TUNNEL, HOP);
        tunnel.speak();
        List<Client> hops = new ArrayList<>();
        for (int i = 0; i < 6; i++) hops.add(client(Speaks.HTTP1, HOP));
        for (Client c : hops) assertTrue(!c.speak().toLowerCase(java.util.Locale.ROOT).contains("connection: close"));
        Client other = client(Speaks.HTTP1, OTHER);
        other.speak();
        eventually("idle", () -> ConnectionLimitsProbe.servers(proxy) == 8);
        trust(NOBODY);
        assertEquals(7, ConnectionLimitsProbe.current(proxy, HOP));
        long gone = ConnectionLimitsProbe.goingAway(proxy);
        // (A quarter of 16 is one client's, and a stranger's share is less while few are free.)
        assertTrue(gone >= 3 && gone < 7, "" + gone);
        assertEquals("ping\n", tunnel.speak());
        int closed = 0;
        for (Client c : hops) if (c.speak().toLowerCase(java.util.Locale.ROOT).contains("connection: close")) closed++;
        assertEquals(gone, closed);
        assertTrue(!other.speak().toLowerCase(java.util.Locale.ROOT).contains("connection: close"));
        eventually("they have gone", () -> ConnectionLimitsProbe.current(proxy, HOP) == 7 - gone);
        assertEquals("ping\n", tunnel.speak());
        ended();
    }

    /**
     * An HTTP/3 connection that is told to go away before it can say so, or has a control stream to say it on, says it as soon as
     * it can: by a reload that leaves its client too many, or by a drain.
     */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource({"false,true", "true,true", "true,false"})
    void anHttp3ConnectionToldEarlyToGoAwaySaysSo(boolean made, boolean reload) throws Exception {
        start(true, b -> b.withGlobalDownstreamMaxConnections(16));
        try (AutoCloseable all = ConnectionLimitsProbe.places(proxy, HOP, 4);
                AutoCloseable hook = ConnectionLimitsProbe.asHttp3Begins(made, () -> {
                    try {
                        ConnectionLimitsProbe.quicFrom(proxy, HOP);
                    } catch (java.net.UnknownHostException e) {
                        throw new AssertionError(e);
                    }
                    if (reload) trust(NOBODY);
                    else ConnectionLimitsProbe.drain(proxy);
                });
                H3TestClient h3 = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort()),
                        "localhost", listener.getCertificate())) {
            assertEquals(0, h3.awaitGoAway(java.time.Duration.ofSeconds(10)));
            assertEquals(1, ConnectionLimitsProbe.goingAway(proxy));
        }
        ended();
    }

    /** The connection does not wait for its GOAWAY to be closed: the time that its client has to leave begins with it. */
    @Test
    void theTimeToLeaveBeginsWithTheGoAway() throws Exception {
        start(true, b -> { });
        try (AutoCloseable hook = ConnectionLimitsProbe.asHttp3Begins(true, () -> {
            ConnectionLimitsProbe.drain(proxy);
            try {
                // (Longer than that time.)
                Thread.sleep(2500);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
                H3TestClient h3 = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort()),
                        "localhost", listener.getCertificate())) {
            assertEquals(0, h3.awaitGoAway(java.time.Duration.ofSeconds(10)));
            // (Two seconds, and not the ten that a GOAWAY may take that is not read.)
            assertTrue(h3.quic.awaitClosed(java.time.Duration.ofSeconds(8)) != null, "still open");
        }
        ended();
    }

    /** A tunnel that has a place as its connection moves, and is too much for the client then: the connection goes away, the tunnel on. */
    @Test
    void aTunnelThatComesMeanwhileMayBeTooMuch() throws Exception {
        start(false, b -> b.withGlobalDownstreamMaxConnections(16));
        try (AutoCloseable three = ConnectionLimitsProbe.places(proxy, HOP, 3);
                AutoCloseable hook = ConnectionLimitsProbe.asATunnelIsAdmitted(() -> trust(NOBODY))) {
            Client tunnel = client(Speaks.TUNNEL_IN_HTTP2, HOP);
            assertEquals(5, ConnectionLimitsProbe.current(proxy, HOP));
            assertEquals(1, ConnectionLimitsProbe.goingAway(proxy));
            assertEquals("ping\n", tunnel.speak());
        }
        ended();
    }

    /**
     * Clients that come, ask, open tunnels and go, on all protocols, while reloads trust the hop and trust it
     * no more: at no moment does a sum differ from its parts, and in the end nothing is held. So many of both, however long
     * that takes. With {@code shared} their requests go on connections to the server that all of them share.
     */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(booleans = {false, true})
    @Timeout(value = 180, unit = TimeUnit.SECONDS)
    void theAccountsAddUpUnderTraffic(boolean shared) throws Exception {
        if (shared) {
            H2TestOrigin.Options options = new H2TestOrigin.Options();
            options.cleartext = true;
            H2TestOrigin origin = new H2TestOrigin(null, options, s -> {
                // (Some last while others come and go.)
                if (java.util.concurrent.ThreadLocalRandom.current().nextInt(4) == 0) Thread.sleep(5);
                s.respond(200, false, "content-length", "2");
                s.data("ok".getBytes(StandardCharsets.UTF_8), true);
            });
            closing.add(origin);
            start(false, b -> b.withReverseProxy("h2c://127.0.0.1:" + origin.port()).withSharedServerConnectionPool(true));
        } else {
            start(false, b -> { });
        }
        AtomicBoolean over = new AtomicBoolean();
        AtomicInteger spoken = new AtomicInteger();
        List<CompletableFuture<Void>> clients = new ArrayList<>();
        Speaks[] all = shared ? new Speaks[] {Speaks.HTTP1, Speaks.HTTP2}
                : new Speaks[] {Speaks.HTTP1, Speaks.TUNNEL, Speaks.HTTP2, Speaks.TUNNEL_IN_HTTP2};
        for (int i = 0; i < 12; i++) {
            Speaks speaks = all[i % all.length];
            String from = i % 3 == 2 ? OTHER : HOP;
            // (None is refused or told to go away: they are fewer than one client may have. So whatever fails is a failure.)
            clients.add(CompletableFuture.runAsync(() -> {
                try {
                    while (!over.get()) {
                        Client c = client(speaks, from);
                        for (int n = 0; n < 20 && !over.get(); n++) {
                            String said = c.speak();
                            assertTrue(said.equals("ping\n") || said.startsWith("HTTP/1.1 200") || said.equals("HTTP/2 200"), said);
                            spoken.incrementAndGet();
                        }
                        closing.remove(c.connection());
                        c.connection().close();
                    }
                } catch (Exception e) {
                    throw new java.util.concurrent.CompletionException(speaks + " from " + from, e);
                }
            }, r -> Thread.ofVirtual().start(r)));
        }
        try {
            int before = 0;
            long since = System.nanoTime();
            for (int reloads = 0; reloads < 60 || spoken.get() < 1000; reloads++) {
                trust(reloads % 2 == 0 ? NOBODY : HOP);
                for (int i = 0; i < 20; i++) {
                    assertNull(ConnectionLimitsProbe.wrong(proxy));
                    assertNull(ConnectionLimitsProbe.wrongShared(proxy));
                }
                if (clients.stream().anyMatch(CompletableFuture::isCompletedExceptionally)) break;
                if (spoken.get() != before) since = System.nanoTime();
                before = spoken.get();
                assertTrue(System.nanoTime() - since < TimeUnit.SECONDS.toNanos(30), "nothing goes on after " + before);
            }
        } finally {
            over.set(true);
        }
        for (var c : clients) c.get(60, TimeUnit.SECONDS);
        ended();
        assertTrue(ConnectionLimitsProbe.bytes(proxy) == 0, ConnectionLimitsProbe.bytes(proxy) + " bytes left");
    }
}
