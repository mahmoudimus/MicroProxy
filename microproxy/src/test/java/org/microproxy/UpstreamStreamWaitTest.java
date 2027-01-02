package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.microproxy.impl.Http2OriginsProbe;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * Servers that take a connection and let no request onto it: a request waits for them as long as it
 * may take to connect, and no longer. Until it has a stream it has reached nobody.
 */
class UpstreamStreamWaitTest {

    private static final int CONNECT_MILLIS = 700;
    private static final CertificateAuthority originCa = CertificateAuthority.generate("Stream Wait Origin CA");
    private static final CertificateAuthority proxyCa = CertificateAuthority.generate("Stream Wait Proxy CA");

    private final List<AutoCloseable> closeables = new java.util.concurrent.CopyOnWriteArrayList<>();
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closeables) c.close();
    }

    /** With every timeout as it is by default, but the one to connect. */
    private static HttpProxyServerBootstrap bootstrap() {
        return TestBootstrap.bootstrap().withPort(0).withMetrics(true).withConnectTimeout(CONNECT_MILLIS)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                .withHttp2Upstream(true).withSharedServerConnectionPool(true).withPoolSharedMitmConnections(true);
    }

    private Socket send(String path) throws IOException {
        Socket client = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort());
        closeables.add(client);
        client.setSoTimeout(20_000);
        TestSupport.write(client.getOutputStream(), "GET " + path + " HTTP/1.1\r\nHost: localhost\r\n\r\n");
        return client;
    }

    private static int status(Socket client) throws IOException {
        return RawProxyClient.read(client.getInputStream(), false).status();
    }

    /** A server whose SETTINGS never come, or come a byte at a time: each read has its byte, the whole does not end. */
    @ParameterizedTest
    @CsvSource({"false, false", "true, false", "false, true", "true, true"})
    void aServerWithoutSettingsHoldsNoRequest(boolean drips, boolean chained) throws Exception {
        CountDownLatch over = new CountDownLatch(1);
        closeables.add(over::countDown);
        AtomicInteger connections = new AtomicInteger();
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            connections.incrementAndGet();
            Socket h2 = chained ? s : tls(s);
            if (!drips) {
                h2.getInputStream().transferTo(OutputStream.nullOutputStream());
                return;
            }
            // (The head of a SETTINGS frame of 1536 bytes, and then those.)
            byte[] head = {0, 6, 0, 4, 0, 0, 0, 0, 0};
            try {
                for (int i = 0; i < head.length + 1536 && !over.await(50, TimeUnit.MILLISECONDS); i++) {
                    h2.getOutputStream().write(i < head.length ? head[i] : 0);
                    h2.getOutputStream().flush();
                }
            } catch (SocketException | InterruptedException e) {
                // The proxy has had enough.
            }
        });
        closeables.add(server);
        HttpProxyServerBootstrap b = bootstrap();
        if (chained) b.withChainProxyManager(ChainTestSupport.always(Http2ChainedProxyTest.chained(new InetSocketAddress(TestSupport.LOOPBACK, server.port()), true, false, null, null)));
        proxy = b.withReverseProxy((chained ? "http" : "https") + "://localhost:" + server.port()).start();
        Socket first = send("/1");
        TestSupport.eventually("the first request's connection", () -> connections.get() == 1);
        // It would share the connection, and waits for it with the first.
        Socket second = send("/2");
        assertEquals(502, status(first));
        assertEquals(502, status(second));
        TestSupport.eventually("nothing is left", () -> Http2OriginsProbe.open(proxy) == 0 && Http2OriginsProbe.claims(proxy) == 0);
        assertTrue(connections.get() <= 2, connections + " connections");
    }

    private static SSLSocket tls(Socket s) throws IOException {
        SSLSocket tls = (SSLSocket) originCa.serverContext("localhost").getSocketFactory().createSocket(s, null, s.getPort(), true);
        tls.setUseClientMode(false);
        SSLParameters params = tls.getSSLParameters();
        params.setApplicationProtocols(new String[] {"h2"});
        tls.setSSLParameters(params);
        tls.startHandshake();
        return tls;
    }

    /** The connection that an intercepted {@code CONNECT} makes, before the client's TLS, is no exception. */
    @Test
    void norTheClientOfAnInterceptedConnect() throws Exception {
        TestSupport.RawServer server = TestSupport.rawServer(s -> tls(s).getInputStream().transferTo(OutputStream.nullOutputStream()));
        closeables.add(server);
        proxy = bootstrap().start();
        assertEquals(502, TestSupport.get(TestSupport.client(proxy, proxyCa.clientContext()), "https://localhost:" + server.port() + "/")
                .statusCode());
    }

    /** HTTP/2 without room for a stream, at the start or later: no wait, another connection. */
    @Test
    void anHttp2ServerWithoutRoomIsNotWaitedFor() throws Exception {
        H2TestOrigin.Options none = new H2TestOrigin.Options();
        none.maxConcurrentStreams = 0;
        H2TestOrigin origin = new H2TestOrigin(originCa.serverContext("localhost"), none, s -> s.respond(200, true));
        closeables.add(origin);
        proxy = bootstrap().withReverseProxy("https://localhost:" + java.net.URI.create(origin.url("/")).getPort()).start();
        assertEquals(502, status(send("/none")));
        proxy.abort();

        CountDownLatch release = new CountDownLatch(1);
        closeables.add(release::countDown);
        CountDownLatch held = new CountDownLatch(1);
        H2TestOrigin.Options one = new H2TestOrigin.Options();
        one.maxConcurrentStreams = 1;
        H2TestOrigin busy = new H2TestOrigin(originCa.serverContext("localhost"), one, s -> {
            if ("/hold".equals(s.header(":path"))) {
                held.countDown();
                TestSupport.await(release, 20, TimeUnit.SECONDS);
            }
            s.respond(200, true);
        });
        closeables.add(busy);
        proxy = bootstrap().withReverseProxy("https://localhost:" + java.net.URI.create(busy.url("/")).getPort()).start();
        Socket holds = send("/hold");
        assertTrue(held.await(20, TimeUnit.SECONDS));
        assertEquals(200, status(send("/next")), "on another connection");
        assertEquals(2, busy.accepts.get());
        // Taken back later: the same.
        release.countDown();
        assertEquals(200, status(holds));
        for (H2TestOrigin.Conn c : busy.connections) {
            c.lock.lock();
            try {
                c.writer.writeFrame(new io.github.mahmoudimus.http2.Frame.Settings(false, java.util.Map.of(3, 0L)));
            } finally {
                c.lock.unlock();
            }
        }
        TestSupport.eventually("a third connection", () -> {
            try {
                assertEquals(200, status(send("/later")));
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
            return busy.accepts.get() == 3;
        });
    }

    // ---- HTTP/3 ------------------------------------------------------------------------------------------------

    private TestSupport.SamePort<H3TestOrigin> h3Origin(int streams) throws Exception {
        TestSupport.SamePort<H3TestOrigin> origin = TestSupport.onSamePort(() -> {
            com.sun.net.httpserver.HttpsServer tcp = TestSupport.httpsOrigin(originCa.serverContext("localhost"), TestSupport.fixed(200, "over tcp"));
            closeables.add(() -> tcp.stop(0));
            return tcp;
        }, port -> {
            // (Its PINGs keep the connections from idling.)
            H3TestOrigin h3 = new H3TestOrigin(originCa, port, io.github.mahmoudimus.quic.connection.TransportConfig.builder()
                    .maxConcurrentBidiStreams(streams).keepAliveInterval(java.time.Duration.ofMillis(200)).build());
            closeables.add(h3);
            return h3;
        });
        return origin;
    }

    private void startHttp3(HttpProxyServerBootstrap b, H3TestOrigin origin) {
        proxy = b.withReverseProxy("https://localhost:" + origin.port()).withHttp3Upstream(true)
                .withHttp3UpstreamHosts("^localhost:").start();
    }

    private static String body(Socket client) throws IOException {
        RawProxyClient.Response r = RawProxyClient.read(client.getInputStream(), false);
        assertEquals(200, r.status());
        return r.body();
    }

    /** A server that never allows a stream is one that HTTP/3 does not connect to: over TCP, for those that wait and for the next. */
    @Test
    void anHttp3ServerWithoutStreamsIsReachedOverTcp() throws Exception {
        TestSupport.SamePort<H3TestOrigin> origin = h3Origin(0);
        startHttp3(bootstrap(), origin.udp());
        List<Socket> all = new ArrayList<>();
        for (int i = 0; i < 5; i++) all.add(send("/" + i));
        for (Socket s : all) assertEquals("over tcp", body(s));
        assertEquals(1, origin.udp().connections.get(), "all waited on one");
        TestSupport.eventually("it is not kept", () -> org.microproxy.impl.Http3Probe.usableConnections(proxy) == 0);
        long started = System.nanoTime();
        assertEquals("over tcp", body(send("/next")));
        assertTrue(System.nanoTime() - started < TimeUnit.SECONDS.toNanos(10));
        assertEquals(1, origin.udp().connections.get(), "not tried again for a while");
        assertEquals(1, MetricsAssertions.value(proxy.getStats(), "cluster.direct.upstream_cx_connect_fail"));
    }

    /** A busy server: those that wait too long share one more connection, a POST as well, and none is sent twice. */
    @Test
    void whoWaitsTooLongForABusyHttp3ServerGetsAnotherConnection() throws Exception {
        TestSupport.SamePort<H3TestOrigin> origin = h3Origin(4);
        closeables.add(origin.udp().release::countDown);
        startHttp3(bootstrap(), origin.udp());
        List<Socket> holding = new ArrayList<>();
        for (int i = 0; i < 4; i++) holding.add(send("/hold"));
        TestSupport.eventually("all streams in use", () -> origin.udp().requests.get() == 4);
        List<Socket> waiting = new ArrayList<>();
        for (int i = 0; i < 3; i++) waiting.add(send("/hello"));
        Socket post = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort());
        closeables.add(post);
        post.setSoTimeout(20_000);
        TestSupport.write(post.getOutputStream(), "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\nbody");
        for (Socket s : waiting) assertEquals("hello over h3", body(s));
        assertEquals(200, RawProxyClient.read(post.getInputStream(), false).status());
        assertEquals(2, origin.udp().connections.get(), "one more for all four");
        assertEquals(8, origin.udp().requests.get());
        origin.udp().release.countDown();
        for (Socket s : holding) assertEquals("hello over h3", body(s), "the first connection's streams go on");
        TestSupport.eventually("then it is closed", () -> org.microproxy.impl.Http3Probe.replacedConnections(proxy) == 0);
    }

    /** A server that allows one stream of each connection and never ends it: a few connections, and then TCP. */
    @Test
    void aServerCannotPileUpConnections() throws Exception {
        TestSupport.SamePort<H3TestOrigin> origin = h3Origin(1);
        closeables.add(origin.udp().release::countDown);
        startHttp3(bootstrap(), origin.udp());
        List<Socket> held = new ArrayList<>();
        for (int n = 1; n <= 3; n++) {
            int streams = n;
            held.add(send("/hold"));
            TestSupport.eventually("stream " + n, () -> origin.udp().requests.get() == streams);
        }
        for (int i = 0; i < 3; i++) assertEquals("over tcp", body(send("/hold")));
        assertEquals(3, origin.udp().connections.get());
        assertEquals(3, MetricsAssertions.value(proxy.getStats(), "http3.upstream.tcp_fallback"), "each has waited once");
        assertEquals(3, origin.udp().requests.get());
    }

    /** One stream is allowed, and the request that has it has not said so yet as another has waited too long. */
    @Test
    void aStreamJustAllowedKeepsItsConnection() throws Exception {
        TestSupport.SamePort<H3TestOrigin> origin = h3Origin(1);
        startHttp3(bootstrap(), origin.udp());
        CountDownLatch allowed = new CountDownLatch(1);
        CountDownLatch go = new CountDownLatch(1);
        closeables.add(go::countDown);
        org.microproxy.impl.Http3Probe.onStreamAllowed(() -> {
            allowed.countDown();
            try {
                TestSupport.await(go, 20, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        try {
            Socket first = send("/hello");
            assertTrue(allowed.await(20, TimeUnit.SECONDS));
            assertEquals("over tcp", body(send("/hello")), "nobody knows better yet");
            go.countDown();
            assertEquals("hello over h3", body(first));
        } finally {
            org.microproxy.impl.Http3Probe.onStreamAllowed(null);
        }
        assertEquals(0, MetricsAssertions.value(proxy.getStats(), "cluster.direct.upstream_cx_connect_fail"));
        assertEquals("hello over h3", body(send("/hello")), "HTTP/3 goes on");
        assertEquals(1, origin.udp().connections.get());
    }

    /** Once a connection is given up, nobody gets on it: a stream allowed just then would die with it. */
    @Test
    void aConnectionGivenUpTakesNoRequests() throws Exception {
        TestSupport.SamePort<H3TestOrigin> origin = h3Origin(0);
        startHttp3(bootstrap(), origin.udp());
        AtomicInteger usable = new AtomicInteger(-1);
        org.microproxy.impl.Http3Probe.onNoneFound(() -> usable.set(org.microproxy.impl.Http3Probe.usableConnections(proxy)));
        try {
            assertEquals("over tcp", body(send("/1")));
        } finally {
            org.microproxy.impl.Http3Probe.onNoneFound(null);
        }
        assertEquals(0, usable.get());
    }

    /** A connection that a GOAWAY took from the others, with a request on it, is one of the few as well. */
    @Test
    void norWithGoAways() throws Exception {
        TestSupport.SamePort<H3TestOrigin> origin = h3Origin(2);
        closeables.add(origin.udp().release::countDown);
        startHttp3(bootstrap(), origin.udp());
        int requests = 0;
        for (int n = 1; n <= 3; n++) {
            send("/hold");
            int held = ++requests;
            TestSupport.eventually("held " + n, () -> origin.udp().requests.get() == held);
            assertEquals("ok", body(send("/goaway")));
            requests++;
            TestSupport.eventually("the GOAWAY seen", () -> org.microproxy.impl.Http3Probe.usableConnections(proxy) == 0);
        }
        assertEquals(3, origin.udp().connections.get());
        assertEquals("over tcp", body(send("/hello")));
        assertEquals(3, origin.udp().connections.get());
        origin.udp().release.countDown();
        TestSupport.eventually("they are gone", () -> org.microproxy.impl.Http3Probe.replacedConnections(proxy) == 0);
        assertEquals("hello over h3", body(send("/hello")), "then there is room again");
    }

    /** The connections that the operator's own limits end are as many as the requests need. */
    @Test
    void oneRequestForEachConnectionMayMakeMany() throws Exception {
        TestSupport.SamePort<H3TestOrigin> origin = h3Origin(4);
        closeables.add(origin.udp().release::countDown);
        startHttp3(bootstrap().withUpstreamMaxRequestsPerConnection(1), origin.udp());
        List<Socket> held = new ArrayList<>();
        for (int i = 0; i < 6; i++) held.add(send("/hold"));
        TestSupport.eventually("all over HTTP/3", () -> origin.udp().requests.get() == 6);
        assertEquals(6, origin.udp().connections.get());
        origin.udp().release.countDown();
        for (Socket s : held) assertEquals("hello over h3", body(s));
    }

    /**
     * A request that makes a connection has its stream there, however long it takes to ask for it: another that waited for the
     * connection makes one for itself.
     */
    @Test
    void nobodyOvertakesTheRequestThatMadeTheConnection() throws Exception {
        TestSupport.SamePort<H3TestOrigin> origin = h3Origin(4);
        closeables.add(origin.udp().release::countDown);
        startHttp3(bootstrap().withUpstreamMaxRequestsPerConnection(1).withConnectTimeout(20_000), origin.udp());
        List<Socket> others = new java.util.concurrent.CopyOnWriteArrayList<>();
        AtomicInteger made = new AtomicInteger();
        java.util.concurrent.atomic.AtomicReference<Thread> slow = new java.util.concurrent.atomic.AtomicReference<>();
        // (As each of the first four connections starts, one more request waits for it, and goes first if it can.)
        org.microproxy.impl.Http3Probe.onNewConnection(() -> {
            slow.compareAndSet(null, Thread.currentThread());
            if (made.incrementAndGet() > 4) return;
            others.add(sendUnchecked("/hold"));
            TestSupport.eventually("it waits", () -> org.microproxy.impl.Http3Probe.waitingForConnections(proxy) == 1);
        });
        org.microproxy.impl.Http3Probe.onConnectionFound(spent -> {
            if (slow.get() == Thread.currentThread() && made.get() <= 4) TestSupport.eventually("its only request", spent);
        });
        try {
            Socket first = send("/hold");
            TestSupport.eventually("all have a stream, or went over TCP", () -> origin.udp().requests.get()
                    + MetricsAssertions.value(proxy.getStats(), "cluster.direct.upstream_cx_http1_total") == 5);
            origin.udp().release.countDown();
            assertEquals("hello over h3", body(first));
            for (Socket s : others) assertEquals("hello over h3", body(s));
        } finally {
            org.microproxy.impl.Http3Probe.onNewConnection(null);
            org.microproxy.impl.Http3Probe.onConnectionFound(null);
        }
        assertEquals(5, origin.udp().connections.get());
    }

    /** A request that found a connection with room for it has its stream there: those that come after it do not take the last one. */
    @Test
    void nobodyOvertakesARequestThatFoundAConnection() throws Exception {
        TestSupport.SamePort<H3TestOrigin> origin = h3Origin(4);
        startHttp3(bootstrap().withUpstreamMaxRequestsPerConnection(2).withConnectTimeout(20_000), origin.udp());
        assertEquals("hello over h3", body(send("/hello")));
        java.util.concurrent.atomic.AtomicReference<Thread> slow = new java.util.concurrent.atomic.AtomicReference<>();
        org.microproxy.impl.Http3Probe.onConnectionFound(spent -> {
            if (!slow.compareAndSet(null, Thread.currentThread()) && slow.get() != Thread.currentThread()) return;
            while (!spent.getAsBoolean()) {
                try {
                    assertEquals("hello over h3", body(sendUnchecked("/hello")));
                } catch (IOException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            }
        });
        try {
            assertEquals("hello over h3", body(send("/hello")));
        } finally {
            org.microproxy.impl.Http3Probe.onConnectionFound(null);
        }
        assertEquals(1, origin.udp().connections.get());
        assertEquals(2, origin.udp().requests.get());
    }

    /** The server ends the connection before a request that has found it opens its stream: another, and the first is not kept for it. */
    @Test
    void aRequestWhoseConnectionEndsLeavesItToEnd() throws Exception {
        TestSupport.SamePort<H3TestOrigin> origin = h3Origin(4);
        startHttp3(bootstrap(), origin.udp());
        assertEquals("hello over h3", body(send("/hello")));
        java.util.concurrent.atomic.AtomicBoolean once = new java.util.concurrent.atomic.AtomicBoolean();
        org.microproxy.impl.Http3Probe.onConnectionFound(spent -> {
            if (!once.compareAndSet(false, true)) return;
            try {
                assertEquals("ok", body(sendUnchecked("/goaway")));
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
            TestSupport.eventually("the GOAWAY seen", spent);
        });
        try {
            assertEquals("hello over h3", body(send("/hello")));
        } finally {
            org.microproxy.impl.Http3Probe.onConnectionFound(null);
        }
        assertEquals(2, origin.udp().connections.get());
        TestSupport.eventually("the first has ended", () -> org.microproxy.impl.Http3Probe.replacedConnections(proxy) == 0);
    }

    /** Over HTTP/2 too, each has the stream of the connection that it made, though others wait for it. */
    @Test
    void oneHttp2RequestForEachConnectionMayMakeMany() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch connect = new CountDownLatch(1);
        closeables.add(release::countDown);
        closeables.add(connect::countDown);
        AtomicInteger requests = new AtomicInteger();
        H2TestOrigin origin = new H2TestOrigin(originCa.serverContext("localhost"), new H2TestOrigin.Options(), s -> {
            requests.incrementAndGet();
            TestSupport.await(release, 20, TimeUnit.SECONDS);
            s.respond(200, true);
        });
        closeables.add(origin);
        proxy = bootstrap().withUpstreamMaxRequestsPerConnection(1).withConnectTimeout(20_000).withServerResolver((host, port) -> {
            try {
                TestSupport.await(connect, 20, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return new InetSocketAddress(TestSupport.LOOPBACK, port);
        }).withReverseProxy("https://localhost:" + java.net.URI.create(origin.url("/")).getPort()).start();
        List<Socket> held = new ArrayList<>();
        for (int i = 0; i < 6; i++) held.add(send("/hold"));
        TestSupport.eventually("five wait for the first's", () -> Http2OriginsProbe.waiting(proxy) == 5);
        connect.countDown();
        TestSupport.eventually("all over HTTP/2", () -> requests.get() == 6);
        assertEquals(6, origin.accepts.get());
        release.countDown();
        for (Socket s : held) assertEquals(200, status(s));
    }

    private Socket sendUnchecked(String path) {
        try {
            return send(path);
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    /** One request for each connection: the connection is nobody else's as it waits, and the server has failed all the same. */
    @Test
    void aServerWithoutStreamsIsLeftForTcpWithOneRequestForEachConnectionToo() throws Exception {
        TestSupport.SamePort<H3TestOrigin> origin = h3Origin(0);
        startHttp3(bootstrap().withUpstreamMaxRequestsPerConnection(1), origin.udp());
        assertEquals("over tcp", body(send("/1")));
        assertEquals("over tcp", body(send("/2")));
        assertEquals(1, origin.udp().connections.get());
        assertEquals(1, MetricsAssertions.value(proxy.getStats(), "cluster.direct.upstream_cx_connect_fail"));
    }

    /** All few connections full: one request has waited in vain, and the next do not wait each. A free stream is taken. */
    @Test
    void onceAllAreFullTheNextGoOverTcpAtOnce() throws Exception {
        TestSupport.SamePort<H3TestOrigin> origin = h3Origin(1);
        closeables.add(origin.udp().release::countDown);
        startHttp3(bootstrap().withConnectTimeout(2_000), origin.udp());
        List<Socket> held = new ArrayList<>();
        for (int n = 1; n <= 3; n++) {
            int streams = n;
            held.add(send("/hold"));
            TestSupport.eventually("stream " + n, () -> origin.udp().requests.get() == streams);
        }
        assertEquals("over tcp", body(send("/hello")));
        long started = System.nanoTime();
        for (int i = 0; i < 5; i++) assertEquals("over tcp", body(send("/hello")));
        assertTrue(System.nanoTime() - started < 5 * TimeUnit.MILLISECONDS.toNanos(2_000), "each waited");
        origin.udp().release.countDown();
        for (Socket s : held) assertEquals("hello over h3", body(s));
        TestSupport.eventually("the others are gone", () -> org.microproxy.impl.Http3Probe.replacedConnections(proxy) == 0);
        for (int i = 0; i < 3; i++) assertEquals("hello over h3", body(send("/hello")));
        assertEquals(3, origin.udp().connections.get(), "the last one goes on: it has room now");
    }

    /** Without a timeout to connect, this wait has the default one. */
    @Test
    void theWaitAlwaysHasALimit() {
        assertEquals(5, org.microproxy.impl.Http3Probe.streamWaitMillis(5));
        assertEquals(40_000, org.microproxy.impl.Http3Probe.streamWaitMillis(0));
    }

    /** The request's own limit comes first, and says nothing of the server. */
    @Test
    void aRequestsOwnLimitEndsItsWait() throws Exception {
        TestSupport.SamePort<H3TestOrigin> origin = h3Origin(0);
        startHttp3(bootstrap().withConnectTimeout(20_000).withMaxStreamDuration(java.time.Duration.ofMillis(300)), origin.udp());
        assertEquals(408, status(send("/1")));
        assertEquals(1, org.microproxy.impl.Http3Probe.usableConnections(proxy));
        assertEquals(0, MetricsAssertions.value(proxy.getStats(), "cluster.direct.upstream_cx_connect_fail"));
    }
}
