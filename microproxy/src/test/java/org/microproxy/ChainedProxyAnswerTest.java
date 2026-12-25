package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.microproxy.impl.TunnelAnswerProbe;

/** Chained proxies that take a connection and do not open the tunnel asked for: the next one is tried in time. */
class ChainedProxyAnswerTest {

    /** What a chained proxy does not do. */
    enum Way {
        SILENT(ChainedProxyType.HTTP), A_BYTE_AT_A_TIME(ChainedProxyType.HTTP), INTERIM_ANSWERS(ChainedProxyType.HTTP),
        HTTP2_SILENT(ChainedProxyType.HTTP), SOCKS5_SILENT(ChainedProxyType.SOCKS5), SOCKS5_GREETS_ONLY(ChainedProxyType.SOCKS5),
        SOCKS4_SILENT(ChainedProxyType.SOCKS4);

        final ChainedProxyType type;

        Way(ChainedProxyType type) {
            this.type = type;
        }
    }

    private final List<AutoCloseable> closeables = new ArrayList<>();
    private final CountDownLatch over = new CountDownLatch(1);
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        TunnelAnswerProbe.least(0);
        over.countDown();
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closeables) c.close();
    }

    private void serve(Way way, Socket s) throws IOException {
        InputStream in = s.getInputStream();
        try {
            switch (way) {
                case SILENT, SOCKS5_SILENT, SOCKS4_SILENT -> over.await();
                case SOCKS5_GREETS_ONLY -> {
                    in.readNBytes(3);
                    s.getOutputStream().write(new byte[] {5, 0});
                    over.await();
                }
                case A_BYTE_AT_A_TIME -> {
                    TestSupport.readUntil(in, "\r\n\r\n");
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nX-Long: ");
                    while (!over.await(20, TimeUnit.MILLISECONDS)) TestSupport.write(s.getOutputStream(), "a");
                }
                case INTERIM_ANSWERS -> {
                    TestSupport.readUntil(in, "\r\n\r\n");
                    while (!over.await(20, TimeUnit.MILLISECONDS)) TestSupport.write(s.getOutputStream(), "HTTP/1.1 102 Processing\r\n\r\n");
                }
                case HTTP2_SILENT -> throw new IllegalStateException();
            }
        } catch (SocketException e) {
            // The proxy has had enough.
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private InetSocketAddress chained(Way way) throws IOException {
        if (way == Way.HTTP2_SILENT) {
            H2TestOrigin.Options options = new H2TestOrigin.Options();
            options.cleartext = true;
            H2TestOrigin h2 = new H2TestOrigin(null, options, s -> over.await());
            closeables.add(h2);
            return new InetSocketAddress(TestSupport.LOOPBACK, java.net.URI.create(h2.url("/")).getPort());
        }
        TestSupport.RawServer server = TestSupport.rawServer(s -> serve(way, s));
        closeables.add(server);
        return new InetSocketAddress(TestSupport.LOOPBACK, server.port());
    }

    private Socket connect() throws IOException {
        TestSupport.RawServer echo = TestSupport.rawServer(s -> s.getInputStream().transferTo(s.getOutputStream()));
        closeables.add(echo);
        Socket client = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort());
        closeables.add(client);
        client.setSoTimeout(15_000);
        String target = "127.0.0.1:" + echo.port();
        TestSupport.write(client.getOutputStream(), "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
        return client;
    }

    private static void assertTunnel(Socket client) throws IOException {
        assertTrue(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
        TestSupport.write(client.getOutputStream(), "hello");
        assertEquals("hello", new String(client.getInputStream().readNBytes(5), java.nio.charset.StandardCharsets.US_ASCII));
    }

    /** Without an idle timeout, which ended these waits before if there was one. */
    @ParameterizedTest
    @EnumSource(Way.class)
    void aChainedProxyThatDoesNotAnswerIsGivenUp(Way way) throws Exception {
        TunnelAnswerProbe.least(500);
        HttpProxyServer works = TestBootstrap.bootstrap().withPort(0).start();
        closeables.add(works::abort);
        AtomicInteger failed = new AtomicInteger();
        InetSocketAddress address = chained(way);
        ChainedProxy bad = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return address;
            }

            @Override
            public ChainedProxyType getChainedProxyType() {
                return way.type;
            }

            @Override
            public boolean http2() {
                return way == Way.HTTP2_SILENT;
            }

            @Override
            public void connectionFailed(Throwable cause) {
                failed.incrementAndGet();
            }
        };
        proxy = TestBootstrap.bootstrap().withPort(0).withIdleConnectionTimeout(Duration.ZERO).withConnectTimeout(300)
                .withChainProxyManager(ChainTestSupport.always(bad, ChainTestSupport.http(works.getListenAddress()))).start();
        assertTunnel(connect());
        assertEquals(1, failed.get(), "it is that proxy's failure");
    }

    /** A proxy answers once it has reached the server: that takes longer than reaching the proxy may. */
    @Test
    void aShortConnectTimeoutLeavesItTimeToConnect() throws Exception {
        TestSupport.RawServer slow = TestSupport.rawServer(s -> {
            TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            try {
                Thread.sleep(800);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\n\r\n");
            s.getInputStream().transferTo(s.getOutputStream());
        });
        closeables.add(slow);
        proxy = TestBootstrap.bootstrap().withPort(0).withFiltersSource(HttpFilters.builder().connectTimeout(Duration.ofMillis(200)).build())
                .withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(new InetSocketAddress(TestSupport.LOOPBACK, slow.port())))).start();
        assertTunnel(connect());
    }

    /** Interim answers (1xx) before the final one are none, as over HTTP/2. */
    @Test
    void anInterimAnswerIsNoRefusal() throws Exception {
        TestSupport.RawServer processing = TestSupport.rawServer(s -> {
            TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 102 Processing\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\n\r\n");
            s.getInputStream().transferTo(s.getOutputStream());
        });
        closeables.add(processing);
        proxy = TestBootstrap.bootstrap().withPort(0)
                .withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(new InetSocketAddress(TestSupport.LOOPBACK, processing.port())))).start();
        assertTunnel(connect());
    }

    /** A protocol switch that nobody asked for is final, and no tunnel: the next proxy is tried at once. */
    @Test
    void aProtocolSwitchIsARefusal() throws Exception {
        TestSupport.RawServer switching = TestSupport.rawServer(s -> {
            TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n");
            s.getInputStream().transferTo(java.io.OutputStream.nullOutputStream());
        });
        closeables.add(switching);
        HttpProxyServer works = TestBootstrap.bootstrap().withPort(0).start();
        closeables.add(works::abort);
        proxy = TestBootstrap.bootstrap().withPort(0).withChainProxyManager(ChainTestSupport.always(
                ChainTestSupport.http(new InetSocketAddress(TestSupport.LOOPBACK, switching.port())), ChainTestSupport.http(works.getListenAddress()))).start();
        assertTunnel(connect());
    }

    /** A proxy that gives up on a silent server says so itself, later than it may take to reach the proxy: that is what counts. */
    @Test
    void aProxyMaySayItselfThatItsServerIsSilent() throws Exception {
        TestSupport.RawServer honest = TestSupport.rawServer(s -> {
            TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            try {
                Thread.sleep(800);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        });
        closeables.add(honest);
        List<Throwable> failures = new java.util.concurrent.CopyOnWriteArrayList<>();
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).withConnectTimeout(200)
                .withChainProxyManager(ChainTestSupport.always(new ChainedProxyAdapter() {
                    @Override
                    public InetSocketAddress getChainedProxyAddress() {
                        return new InetSocketAddress(TestSupport.LOOPBACK, honest.port());
                    }

                    @Override
                    public void connectionFailed(Throwable cause) {
                        failures.add(cause);
                    }
                })).start();
        assertTrue(TestSupport.readUntil(connect().getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 50"));
        assertEquals(1, failures.size());
        ChainedProxyConnectException own = org.junit.jupiter.api.Assertions.assertInstanceOf(ChainedProxyConnectException.class, failures.getFirst());
        assertEquals(504, own.status().getAsInt(), "what it said, not that it was silent");
    }

    /** The longer of the default idle timeout and the connect timeout, and no longer than the idle timeout; an agent's is its handshake timeout. */
    @Test
    void theAnswerAlwaysHasALimit() {
        assertEquals(70_000, TunnelAnswerProbe.millis(500, 70_000));
        assertEquals(70_000, TunnelAnswerProbe.millis(40_000, 600_000));
        assertEquals(70_000, TunnelAnswerProbe.millis(0, 0));
        assertEquals(90_000, TunnelAnswerProbe.millis(90_000, 100_000));
        assertEquals(90_000, TunnelAnswerProbe.millis(90_000, 0));
        assertEquals(5_000, TunnelAnswerProbe.millis(500, 5_000));
        assertEquals(40_000, TunnelAnswerProbe.agentMillis(Duration.ZERO, 0));
        assertEquals(500, TunnelAnswerProbe.agentMillis(Duration.ZERO, 500));
        assertEquals(10_000, TunnelAnswerProbe.agentMillis(Duration.ofSeconds(10), 500));
    }
}
