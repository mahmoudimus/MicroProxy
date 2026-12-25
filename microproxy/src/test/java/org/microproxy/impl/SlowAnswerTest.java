package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.DataInputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.AgentOptions;
import org.microproxy.ChainedProxyAdapter;
import org.microproxy.ChainedProxyType;
import org.microproxy.FlowRecord;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.ProxyFailure;
import org.microproxy.RecordedFlows;
import org.microproxy.RetryBackoff;
import org.microproxy.RetryPolicy;
import org.microproxy.ReverseProxyMode;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * Deadlines of an answer from the proxy's own servers: they hold though it comes a byte at a time, each
 * long before a read times out, inside one TLS record ({@link DeadlineInput}) or not.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class SlowAnswerTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("Slow Answer CA");
    private static final long PACE_MILLIS = 20;
    /** A record of an answer that goes in pieces is longer than this. (A TLS session ticket is one of 1,400 bytes.) */
    private static final int LONG = 4_000;
    /** What an answer is filled up with: at that pace, it takes 80 seconds. */
    private static final String FILLER = "X: " + "x".repeat(LONG) + "\r\n";

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    private final RecordedFlows flows = new RecordedFlows();
    /** Once set, the next long record of a server's goes in pieces. */
    private volatile boolean slow;

    @AfterEach
    void close() throws Exception {
        for (AutoCloseable c : closing.reversed()) {
            // (Closing TLS reads until its peer ends: that may be closed only after it.)
            if (c instanceof SSLSocket tls) {
                try {
                    tls.setSoTimeout(1);
                } catch (IOException e) {
                    // closed already
                }
            }
            c.close();
        }
    }

    private <T extends AutoCloseable> T closing(T c) {
        closing.add(c);
        return c;
    }

    private interface Peer {
        void serve(Socket socket) throws IOException;
    }

    private int listen(ServerSocket listener, Peer peer) {
        closing(listener);
        Thread.ofVirtual().start(() -> {
            while (true) {
                try {
                    Socket s = closing(listener.accept());
                    Thread.ofVirtual().start(() -> {
                        try {
                            peer.serve(s);
                        } catch (IOException e) {
                            // given up on, or the test's end
                        }
                    });
                } catch (IOException e) {
                    return;
                }
            }
        });
        return listener.getLocalPort();
    }

    /** Sends {@code bytes} at the pace; returns how many went. */
    private AtomicInteger inPieces(Socket to, byte[] bytes) {
        ScheduledExecutorService pace = Executors.newSingleThreadScheduledExecutor();
        closing(pace::shutdownNow);
        AtomicInteger at = new AtomicInteger();
        pace.scheduleAtFixedRate(() -> {
            if (at.get() == bytes.length) return;
            try {
                to.getOutputStream().write(bytes, at.getAndIncrement(), 1);
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        }, 0, PACE_MILLIS, TimeUnit.MILLISECONDS);
        return at;
    }

    /**
     * A server that answers a request's head with {@code answer}: over TLS in one record, which comes in
     * pieces; else the answer itself does.
     */
    private int server(boolean tls, String answer) throws IOException {
        byte[] bytes = answer.getBytes(StandardCharsets.US_ASCII);
        if (!tls) {
            return listen(new ServerSocket(0, 50, TestSupport.LOOPBACK), s -> {
                TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
                inPieces(s, bytes);
            });
        }
        int port = listen(CA.serverContext("localhost", "127.0.0.1").getServerSocketFactory()
                .createServerSocket(0, 50, TestSupport.LOOPBACK), s -> {
                    if (TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").isEmpty()) return;
                    slow = true;
                    s.getOutputStream().write(bytes);
                    s.getOutputStream().flush();
                });
        return inFrontOf(port);
    }

    /** A relay to {@code port} that passes on what comes back a record at a time, a long one in pieces once {@link #slow}. */
    private int inFrontOf(int port) throws IOException {
        return listen(new ServerSocket(0, 50, TestSupport.LOOPBACK), s -> {
            s.setTcpNoDelay(true);
            Socket server = closing(new Socket(TestSupport.LOOPBACK, port));
            Thread.ofVirtual().start(() -> {
                try {
                    s.getInputStream().transferTo(server.getOutputStream());
                } catch (IOException e) {
                    // given up on
                }
            });
            DataInputStream in = new DataInputStream(server.getInputStream());
            while (true) {
                byte[] header = in.readNBytes(5);
                if (header.length < 5) return;
                byte[] record = Arrays.copyOf(header, 5 + ((header[3] & 0xff) << 8 | header[4] & 0xff));
                in.readFully(record, 5, record.length - 5);
                if (slow && record.length > LONG) {
                    inPieces(s, record);
                    return; // (the last)
                }
                s.getOutputStream().write(record);
            }
        });
    }

    private HttpProxyServerBootstrap proxy() {
        return TestBootstrap.bootstrap().withPort(0).plusActivityTracker(flows)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(CA, CA.clientContext()));
    }

    private DefaultHttpProxyServer start(HttpProxyServerBootstrap b) {
        HttpProxyServer proxy = b.start();
        closing.add(proxy::abort);
        return (DefaultHttpProxyServer) proxy;
    }

    private FlowRecord get(HttpProxyServer proxy, int status) throws IOException {
        String answer = TestSupport.rawExchange(proxy.getListenAddress(),
                "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        assertTrue(answer.startsWith("HTTP/1.1 " + status), answer);
        return flows.await("a record", r -> r.request() != null);
    }

    private static final RetryPolicy PER_TRY = RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.GATEWAY_ERROR)
            .numRetries(0).perTryTimeout(Duration.ofSeconds(1)).build();

    private static final class Via extends ChainedProxyAdapter {
        private final InetSocketAddress address;

        Via(int port) {
            address = new InetSocketAddress(TestSupport.LOOPBACK, port);
        }

        @Override
        public InetSocketAddress getChainedProxyAddress() {
            return address;
        }

        @Override
        public boolean requiresEncryption() {
            return true;
        }

        @Override
        public SSLContext getSslContext() {
            return CA.clientContext();
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aResponseHeadHasThePerTryTimeout(boolean tls) throws Exception {
        int port = server(tls, "HTTP/1.1 200 OK\r\n" + FILLER + "\r\n");
        HttpProxyServer proxy = start(proxy().withRetryPolicy(PER_TRY)
                .withReverseProxy((tls ? "https" : "http") + "://localhost:" + port));
        assertEquals("proxy_failure:server_timeout", get(proxy, 504).responseCodeDetails());
    }

    /** The ways to a server over TLS, each with a reader of its own for its answers. */
    enum Way {
        DIRECT, INTERCEPTED, HTTP2_PROXY, INTERCEPTED_HTTP2_PROXY;

        boolean intercepted() {
            return name().startsWith("INTERCEPTED");
        }
    }

    /** The time is for all of the head's records: the first is there at once, the second comes in pieces. */
    @ParameterizedTest
    @EnumSource
    void aHeadsSecondRecordHasThePerTryTimeout(Way way) throws Exception {
        int port = inFrontOf(listen(CA.serverContext("localhost").getServerSocketFactory()
                .createServerSocket(0, 50, TestSupport.LOOPBACK), s -> {
                    if (TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").isEmpty()) return;
                    slow = true;
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\n");
                    TestSupport.write(s.getOutputStream(), FILLER + "\r\n");
                }));
        HttpProxyServerBootstrap b = proxy().withRetryPolicy(PER_TRY);
        if (!way.intercepted()) b.withReverseProxy("https://localhost:" + port);
        if (way.name().endsWith("HTTP2_PROXY")) {
            InetSocketAddress through = start(TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true))
                    .getListenAddress();
            b.withChainProxyManager((request, queue, details) -> queue.add(new ChainedProxyAdapter() {
                @Override
                public InetSocketAddress getChainedProxyAddress() {
                    return through;
                }

                @Override
                public boolean http2() {
                    return true;
                }
            }));
        }
        HttpProxyServer proxy = start(b);
        if (!way.intercepted()) {
            assertEquals("proxy_failure:server_timeout", get(proxy, 504).responseCodeDetails());
            return;
        }
        Socket plain = closing(new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort()));
        plain.setSoTimeout(15_000);
        TestSupport.write(plain.getOutputStream(), "CONNECT localhost:" + port + " HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assertTrue(TestSupport.readUntil(plain.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
        Socket client = closing(CA.clientContext().getSocketFactory().createSocket(plain, "localhost", port, true));
        TestSupport.write(client.getOutputStream(), "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
        String answer = TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
        assertTrue(answer.startsWith("HTTP/1.1 504"), answer);
    }

    /** Through a chained proxy over TLS it is that one's record that comes in pieces, around the server's or without one. */
    @ParameterizedTest
    @ValueSource(strings = {"http", "https"})
    void soItHasThroughAProxyOverTls(String scheme) throws Exception {
        Peer answers = s -> {
            if (TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").isEmpty()) return;
            slow = true;
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\n" + FILLER + "\r\n");
        };
        int origin = listen(scheme.equals("https") ? CA.serverContext("localhost").getServerSocketFactory()
                .createServerSocket(0, 50, TestSupport.LOOPBACK) : new ServerSocket(0, 50, TestSupport.LOOPBACK), answers);
        HttpProxyServer through = start(TestBootstrap.bootstrap().withPort(0)
                .withSslContextSource(() -> CA.serverContext("127.0.0.1")).withAuthenticateSslClients(false));
        Via via = new Via(inFrontOf(through.getListenAddress().getPort()));
        HttpProxyServer proxy = start(proxy().withRetryPolicy(PER_TRY).withReverseProxy(scheme + "://localhost:" + origin)
                .withChainProxyManager((request, queue, details) -> queue.add(via)));
        assertEquals("proxy_failure:server_timeout", get(proxy, 504).responseCodeDetails());
    }

    /** A chained proxy's answer to {@code CONNECT} has the idle timeout. */
    @Test
    void aProxysAnswerToConnectHasTheIdleTimeout() throws Exception {
        Via via = new Via(server(true, "HTTP/1.1 200 OK\r\n" + FILLER + "\r\n"));
        HttpProxyServer proxy = start(proxy().withIdleConnectionTimeout(Duration.ofSeconds(1))
                .withReverseProxy("https://localhost:1").withChainProxyManager((request, queue, details) -> queue.add(via)));
        String answer = TestSupport.rawExchange(proxy.getListenAddress(),
                "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        assertTrue(answer.startsWith("HTTP/1.1 50"), answer);
    }

    /** So have a SOCKS proxy's replies, which each read's timeout would let go on. */
    @Test
    void aSocksProxysRepliesHaveTheIdleTimeout() throws Exception {
        byte[] reply = new byte[5 + 255 + 2]; // (Its bound address is a long name: 5 seconds at the pace.)
        System.arraycopy(new byte[] {5, 0, 0, 3, (byte) 255}, 0, reply, 0, 5);
        AtomicInteger[] sent = new AtomicInteger[1];
        int port = listen(new ServerSocket(0, 50, TestSupport.LOOPBACK), s -> {
            s.getInputStream().readNBytes(3);
            s.getOutputStream().write(new byte[] {5, 0});
            s.getInputStream().readNBytes(5);
            sent[0] = inPieces(s, reply);
        });
        ChainedProxyAdapter socks = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return new InetSocketAddress(TestSupport.LOOPBACK, port);
            }

            @Override
            public ChainedProxyType getChainedProxyType() {
                return ChainedProxyType.SOCKS5;
            }
        };
        HttpProxyServer proxy = start(proxy().withIdleConnectionTimeout(Duration.ofSeconds(1))
                .withReverseProxy("http://localhost:1").withChainProxyManager((request, queue, details) -> queue.add(socks)));
        String answer = TestSupport.rawExchange(proxy.getListenAddress(),
                "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        assertTrue(answer.startsWith("HTTP/1.1 50"), answer);
        assertTrue(sent[0].get() < reply.length, "only once it had answered");
    }

    /** A read throttle that is still paying for an answer when its time is up has not read it in time. */
    @Test
    void aThrottledAnswerToConnectIsLateToo() throws Exception {
        int port = listen(CA.serverContext("127.0.0.1").getServerSocketFactory()
                .createServerSocket(0, 50, TestSupport.LOOPBACK), s -> {
                    if (TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").isEmpty()) return;
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\n" + FILLER + "\r\n");
                });
        Via via = new Via(port);
        HttpProxyServer proxy = start(proxy().withIdleConnectionTimeout(Duration.ofSeconds(1)).withThrottling(100, 0)
                .withReverseProxy("https://localhost:1").withChainProxyManager((request, queue, details) -> queue.add(via)));
        String answer = TestSupport.rawExchange(proxy.getListenAddress(),
                "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        assertTrue(answer.startsWith("HTTP/1.1 502"), answer);
        // (Not since the tunnel after it failed.)
        FlowRecord r = flows.await("a record", x -> x.failure().isPresent());
        Throwable cause = ((ProxyFailure.ConnectFailed) r.failure().orElseThrow()).cause();
        while (cause != null && !(cause instanceof ByteReader.ResponseDeadlineException)) cause = cause.getCause();
        assertTrue(cause != null, "late");
    }

    /** Whoever is first decides, the timer or the one that has the answer: a socket that is kept is not cut any more. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aSocketIsCutOrKept(boolean answerFirst) throws Exception {
        CountDownLatch up = new CountDownLatch(1);
        CountDownLatch decide = new CountDownLatch(1);
        CountDownLatch over = new CountDownLatch(1);
        Tls.TimeLimit.timeUp = () -> {
            up.countDown();
            try {
                decide.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        };
        ServerSocket listener = closing(new ServerSocket(0, 1, TestSupport.LOOPBACK));
        Socket socket = closing(new Socket(TestSupport.LOOPBACK, listener.getLocalPort()));
        try (Tls.TimeLimit limit = new Tls.TimeLimit(socket, 1)) {
            up.await();
            if (answerFirst) limit.kept("late");
            decide.countDown();
            // (The timer has one thread: a task after the limit's runs once that one is done.)
            Tls.TimeLimit.timeUp = over::countDown;
            try (Tls.TimeLimit next = new Tls.TimeLimit(new Socket(), 1)) {
                over.await();
            }
            assertEquals(!answerFirst, socket.isClosed() || socket.isInputShutdown());
            if (!answerFirst) assertThrows(SocketTimeoutException.class, () -> limit.kept("late"));
        } finally {
            decide.countDown();
            Tls.TimeLimit.timeUp = () -> { };
        }
    }

    /** A time under a millisecond is a time still, and none is none. */
    @Test
    void anAgentsShortTimeoutIsNotNone() {
        assertEquals(1_000, TunnelDialer.answerNanos(Duration.ofNanos(1_000), 5));
        assertEquals(5_000_000, TunnelDialer.answerNanos(Duration.ZERO, 5));
        assertEquals(40_000_000_000L, TunnelDialer.answerNanos(Duration.ZERO, 0));
        assertEquals(1, TunnelDialer.socketMillis(1_000));
        assertEquals(0, TunnelDialer.socketMillis(0));
        assertEquals(Integer.MAX_VALUE, TunnelDialer.socketMillis(Long.MAX_VALUE));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aHealthChecksAnswerHasTheChecksTime(boolean tls) throws Exception {
        DefaultHttpProxyServer proxy = start(proxy());
        int port = server(tls, "HTTP/1.1 200 OK\r\n" + FILLER + "\r\n");
        HealthProbes.Dial dial = HealthProbes.Dial.of(proxy, new ReverseProxyMode(tls ? "https" : "http", "localhost", port));
        assertThrows(SocketTimeoutException.class, () -> HealthProbes.http(proxy, dial, "/", null,
                System.nanoTime() + TimeUnit.SECONDS.toNanos(1)));
        byte[] send = "GET / HTTP/1.1\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        assertThrows(SocketTimeoutException.class, () -> HealthProbes.tcp(proxy, dial, send, List.of(new byte[] {'!'}),
                System.nanoTime() + TimeUnit.SECONDS.toNanos(1)));
    }

    /** A check whose connection was cut says nothing of the server, though it may seem to: a cut looks like a close. */
    @Test
    void aCheckThatWasCutTimedOutWhateverItSays() throws Exception {
        ServerSocket listener = closing(new ServerSocket(0, 1, TestSupport.LOOPBACK));
        Socket socket = closing(new Socket(TestSupport.LOOPBACK, listener.getLocalPort()));
        assertThrows(SocketTimeoutException.class, () -> HealthProbes.within(limit -> {
            limit.on(socket, System.nanoTime());
            // (Not by a read: that may fail as well as end, and only an end leaves the check something to say.)
            TestSupport.eventually("the cut", socket::isClosed);
            return "the server closed the connection";
        }));
        assertEquals("fine", HealthProbes.within(limit -> "fine"));
    }

    /** An agent gives a relay, or a proxy on the way, its handshake timeout to answer, and then dials again. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void anAgentDialsAgainWhenItsAnswerTakesTooLong(boolean throughAProxy) throws Exception {
        AtomicInteger dials = new AtomicInteger();
        int slowTls = server(true, (throughAProxy ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.1 101 Switching Protocols\r\n"
                + "Connection: Upgrade\r\nUpgrade: microproxy-tunnel/1\r\n") + FILLER + "\r\n");
        int port = listen(new ServerSocket(0, 50, TestSupport.LOOPBACK), s -> {
            dials.incrementAndGet();
            Socket to = closing(new Socket(TestSupport.LOOPBACK, slowTls));
            Thread.ofVirtual().start(() -> {
                try {
                    s.getInputStream().transferTo(to.getOutputStream());
                } catch (IOException e) {
                    // given up on
                }
            });
            to.getInputStream().transferTo(s.getOutputStream());
        });
        AgentOptions.Builder agent = AgentOptions.builder().backend("b").token(() -> "t").trust(CA.clientContext())
                .connections(1).target(new ReverseProxyMode("http", "127.0.0.1", 1))
                .backoff(RetryBackoff.fixed(Duration.ofMillis(50)));
        if (throughAProxy) {
            agent.relays(List.of(URI.create("https://localhost:1"))).via(URI.create("https://localhost:" + port))
                    .viaTrust(CA.clientContext());
        } else {
            agent.relays(List.of(URI.create("https://localhost:" + port)));
        }
        start(TestBootstrap.bootstrap().withPort(0).withTlsHandshakeTimeout(Duration.ofSeconds(1)).withAgent(agent.build()));
        TestSupport.eventually("a second dial", () -> dials.get() >= 2);
    }

    /** The answer comes as the time is up, and the timer has begun: the agent has its tunnel, and nothing cuts it after. */
    @Test
    void anAgentsTunnelOverHttp2ThatIsThereIsNotCut() throws Exception {
        AtomicInteger opened = new AtomicInteger();
        CountDownLatch up = new CountDownLatch(1);
        CountDownLatch decide = new CountDownLatch(1);
        CountDownLatch over = new CountDownLatch(1);
        TunnelAgent.streamOpened = () -> {
            opened.incrementAndGet();
            await(up);
        };
        Tls.TimeLimit.timeUp = () -> {
            if (opened.get() == 0) return;
            up.countDown();
            await(decide);
        };
        TestSupport.RawServer origin = TestSupport.rawServer(s -> {
            TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        });
        closing(origin);
        try (org.microproxy.ReverseTunnelHarness tunnel = org.microproxy.ReverseTunnelHarness.builder("http://127.0.0.1:" + origin.port())
                .agentOptions(o -> o.http2(true)).agent(b -> b.withTlsHandshakeTimeout(Duration.ofSeconds(1))).start()) {
            await(up);
            // (The timer has one thread: a task after the tunnel's runs once that one is done.)
            Http2Endpoint.TIMERS.schedule(over::countDown, 10, java.util.concurrent.TimeUnit.MILLISECONDS);
            decide.countDown();
            await(over);
            Tls.TimeLimit.timeUp = () -> { };
            CountDownLatch after = new CountDownLatch(1);
            Tls.TimeLimit.timeUp = after::countDown;
            try (Tls.TimeLimit next = new Tls.TimeLimit(new Socket(), 1)) {
                await(after);
            }
            try (Socket user = new Socket(tunnel.userAddress().getAddress(), tunnel.userAddress().getPort())) {
                user.setSoTimeout(15_000);
                TestSupport.write(user.getOutputStream(), "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
                String answer = TestSupport.readUntil(user.getInputStream(), "\r\n\r\n");
                assertTrue(answer.startsWith("HTTP/1.1 200"), answer);
            }
            assertEquals(1, opened.get(), "the first tunnel, not another one after it");
        } finally {
            decide.countDown();
            up.countDown();
            Tls.TimeLimit.timeUp = () -> { };
            TunnelAgent.streamOpened = () -> { };
        }
    }

    /** The other way round: the tunnel is there only after the time was up. It is none, and the agent dials again. */
    @Test
    void anAgentsTunnelOverHttp2ThatCameTooLateIsNone() throws Exception {
        org.microproxy.stats.StatsRegistry stats = org.microproxy.stats.StatsRegistry.create();
        AtomicInteger opened = new AtomicInteger();
        CountDownLatch cut = new CountDownLatch(1);
        TunnelAgent.streamOpened = () -> {
            if (opened.incrementAndGet() > 1) return;
            await(cut);
            // (Timers have one thread: what comes after the tunnel's runs once that has cut it.)
            CountDownLatch after = new CountDownLatch(1);
            Tls.TimeLimit.timeUp = after::countDown;
            try (Tls.TimeLimit next = new Tls.TimeLimit(new Socket(), 1)) {
                await(after);
            }
            Tls.TimeLimit.timeUp = () -> { };
        };
        Tls.TimeLimit.timeUp = () -> {
            if (opened.get() > 0) cut.countDown();
        };
        try (org.microproxy.ReverseTunnelHarness tunnel = org.microproxy.ReverseTunnelHarness.builder("http://127.0.0.1:1")
                .agentOptions(o -> o.http2(true)).agent(b -> b.withTlsHandshakeTimeout(Duration.ofSeconds(1)).withStats(stats)).start()) {
            TestSupport.eventually("another dial", () -> opened.get() >= 2);
            String p = "reverse_tunnel." + tunnel.backend() + ".";
            org.microproxy.MetricsAssertions.awaitValue(stats, p + "cx_total", 1);
            assertEquals(0, org.microproxy.MetricsAssertions.value(stats, p + "reconnects"), "the late one was none");
        } finally {
            Tls.TimeLimit.timeUp = () -> { };
            TunnelAgent.streamOpened = () -> { };
        }
    }

    private static void await(CountDownLatch latch) {
        try {
            if (!latch.await(20, java.util.concurrent.TimeUnit.SECONDS)) throw new IllegalStateException("not in time");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }
}
