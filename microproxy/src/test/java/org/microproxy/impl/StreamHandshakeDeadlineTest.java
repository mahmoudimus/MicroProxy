package org.microproxy.impl;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.util.concurrent.TimeUnit.SECONDS;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsServer;
import io.github.mahmoudimus.http2.Frame;
import io.github.mahmoudimus.http2.FrameReader;
import io.github.mahmoudimus.http2.FrameWriter;
import io.github.mahmoudimus.http2.HeaderField;
import io.github.mahmoudimus.http2.HpackEncoder;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.ActivityTrackerAdapter;
import org.microproxy.ChainedProxy;
import org.microproxy.ChainedProxyAdapter;
import org.microproxy.FlowContext;
import org.microproxy.FullFlowContext;
import org.microproxy.HttpProxyServer;
import org.microproxy.MetricsAssertions;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * A TLS handshake over an HTTP/2 stream that overruns its deadline is cut without the JVM's one
 * deadline thread waiting for the stream's connection: another write there may hold its writer
 * for long (a peer that reads nothing), and every other handshake's deadline would wait too.
 */
@Timeout(60)
class StreamHandshakeDeadlineTest {
    static final CertificateAuthority originCa = CertificateAuthority.generate("Stream Deadline Origin CA");
    static final CertificateAuthority proxyCa = CertificateAuthority.generate("Stream Deadline Proxy CA");

    private final List<AutoCloseable> closeables = new CopyOnWriteArrayList<>();
    private final Consumer<Socket> armedBefore = Tls.deadlineArmed;

    @AfterEach
    void tearDown() throws Exception {
        Tls.deadlineArmed = armedBefore;
        for (AutoCloseable c : closeables) c.close();
    }

    /**
     * A socket a handshake's deadline closes, whose close waits until it is let go: while it
     * waits, the deadline thread does nothing else. Reads wait until it is closed.
     */
    static final class HeldSocket extends Socket {
        final CountDownLatch entered = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);
        final CountDownLatch closed = new CountDownLatch(1);

        @Override
        public boolean isConnected() {
            return true;
        }

        @Override
        public InetAddress getInetAddress() {
            return InetAddress.getLoopbackAddress();
        }

        @Override
        public int getPort() {
            return 1;
        }

        @Override
        public InputStream getInputStream() {
            return new InputStream() {
                @Override
                public int read() throws IOException {
                    await(closed);
                    throw new SocketException("closed");
                }
            };
        }

        @Override
        public OutputStream getOutputStream() {
            return OutputStream.nullOutputStream();
        }

        @Override
        public void close() {
            entered.countDown();
            await(release);
            closed.countDown();
        }

        @Override
        public boolean isClosed() {
            return closed.getCount() == 0;
        }
    }

    /** Starts a handshake over {@code socket} with a deadline of 1 ms, which closes it. */
    private static HeldSocket deadlineCloses(HeldSocket socket) {
        Thread.ofPlatform().daemon().start(() -> {
            try {
                Tls.serverHandshake(SSLContext.getDefault(), socket, new byte[0], false, null, null,
                        Duration.ofMillis(1), null);
            } catch (Exception expected) {
                // cut at its deadline
            }
        });
        return socket;
    }

    /** Holds the deadline thread until the socket returned is released. */
    private HeldSocket holdDeadlines() throws InterruptedException {
        HeldSocket held = deadlineCloses(new HeldSocket());
        closeables.add(held.release::countDown);
        assertTrue(held.entered.await(10, SECONDS), "the deadline thread is held");
        return held;
    }

    /** Whether the deadline thread runs a deadline set now. */
    private static void assertDeadlinesRun() throws InterruptedException {
        HeldSocket probe = new HeldSocket();
        probe.release.countDown();
        deadlineCloses(probe);
        assertTrue(probe.entered.await(10, SECONDS), "the deadline thread waits for a connection's writer");
    }

    /** Tells of the next handshake over a stream ({@link StreamSocket}) as its deadline is armed. */
    private CountDownLatch onStreamDeadline(AtomicBoolean hold) {
        CountDownLatch armed = new CountDownLatch(1);
        Tls.deadlineArmed = socket -> {
            Socket under = socket instanceof ClientHelloSocket hello ? hello.underlying() : socket;
            if (under instanceof StreamSocket) {
                hold.set(true);
                armed.countDown();
            }
        };
        return armed;
    }

    /** A ClientHello for {@code host}, as a client's first TLS bytes. */
    private static byte[] clientHello(String host, int port) throws IOException {
        SSLEngine engine = proxyCa.clientContext().createSSLEngine(host, port);
        engine.setUseClientMode(true);
        ByteBuffer out = ByteBuffer.allocate(engine.getSession().getPacketBufferSize());
        engine.beginHandshake();
        engine.wrap(ByteBuffer.allocate(0), out);
        out.flip();
        byte[] hello = new byte[out.remaining()];
        out.get(hello);
        return hello;
    }

    private HttpsServer httpsOrigin() {
        HttpsServer origin = TestSupport.httpsOrigin(originCa.serverContext("localhost", "127.0.0.1"), TestSupport.echo());
        closeables.add(() -> origin.stop(0));
        return origin;
    }

    private HttpProxyServer start(org.microproxy.HttpProxyServerBootstrap bootstrap) {
        HttpProxyServer server = bootstrap.start();
        closeables.add(server::abort);
        return server;
    }

    private static void await(CountDownLatch latch) {
        try {
            if (!latch.await(30, SECONDS)) throw new IllegalStateException("not released");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    @Test
    void aClientStreamPastItsHandshakeDeadlineIsCutThoughItsConnectionsWriterIsHeld() throws Exception {
        Assumptions.assumeTrue(Tls.TEST_HOOKS, "run without -Dmicroproxy.testHooks=true");
        HttpsServer origin = httpsOrigin();
        AtomicBoolean hold = new AtomicBoolean();
        CountDownLatch writing = new CountDownLatch(1);
        CountDownLatch writerGoes = new CountDownLatch(1);
        closeables.add(writerGoes::countDown);
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                .withTlsHandshakeTimeout(Duration.ofMillis(1))
                .plusActivityTracker(new ActivityTrackerAdapter() {
                    @Override
                    public void bytesSentToClient(FlowContext flowContext, int numberOfBytes) {
                        // (Called as the connection's bytes are written, with its writer held.)
                        if (!hold.get()) return;
                        writing.countDown();
                        await(writerGoes);
                    }
                }));
        // Every deadline from here on waits until the stream's writer is held.
        HeldSocket deadlines = holdDeadlines();
        CountDownLatch armed = onStreamDeadline(hold);

        Socket client = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort());
        closeables.add(client);
        client.setSoTimeout(30_000);
        FrameWriter writer = new FrameWriter(new BufferedOutputStream(client.getOutputStream()));
        FrameReader reader = new FrameReader(client.getInputStream());
        writer.writeClientPreface();
        writer.writeSettings(Map.of());
        writer.flush();
        Frame f;
        while (!((f = reader.readFrame()) instanceof Frame.Settings s) || s.ack()) {
            assertTrue(f != null, "the proxy's SETTINGS");
        }
        writer.writeSettingsAck();
        String target = "localhost:" + origin.getAddress().getPort();
        writer.writeHeaders(1, new HpackEncoder().encode(List.of(new HeaderField(":method", "CONNECT"),
                new HeaderField(":authority", target))), false);
        byte[] hello = clientHello("localhost", origin.getAddress().getPort());
        writer.writeData(1, hello, 0, hello.length, false);
        writer.flush();
        CountDownLatch reset = new CountDownLatch(1);
        Thread.ofPlatform().daemon().start(() -> {
            try {
                Frame read;
                while ((read = reader.readFrame()) != null) {
                    if (read instanceof Frame.RstStream r && r.streamId() == 1) reset.countDown();
                }
            } catch (IOException ended) {
                // the test is over
            }
        });

        assertTrue(armed.await(10, SECONDS), "the stream's handshake started");
        // Its handshake's first write holds the connection's writer (in the tracker).
        assertTrue(writing.await(10, SECONDS), "the connection's writer is held");
        deadlines.release.countDown();
        assertDeadlinesRun();
        writerGoes.countDown();
        // The client is told the stream ended, once the writer is free.
        assertTrue(reset.await(10, SECONDS), "the stream is reset");
    }

    @Test
    void anUpstreamStreamPastItsHandshakeDeadlineIsCutThoughItsConnectionsWriterIsHeld() throws Exception {
        Assumptions.assumeTrue(Tls.TEST_HOOKS, "run without -Dmicroproxy.testHooks=true");
        // A server that takes the ClientHello and never answers it.
        TestSupport.RawServer silent = TestSupport.rawServer(s -> s.getInputStream().readAllBytes());
        closeables.add(silent);
        HttpProxyServer chained = start(TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true));
        ChainedProxy h2c = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return chained.getListenAddress();
            }

            @Override
            public boolean http2() {
                return true;
            }
        };
        AtomicBoolean hold = new AtomicBoolean();
        CountDownLatch writing = new CountDownLatch(1);
        CountDownLatch writerGoes = new CountDownLatch(1);
        closeables.add(writerGoes::countDown);
        // (It answers once the writer goes: until then the request's stream stays open, and counted.)
        com.sun.net.httpserver.HttpHandler ok = TestSupport.fixed(200, "ok");
        HttpServer answering = TestSupport.origin(exchange -> {
            await(writerGoes);
            ok.handle(exchange);
        });
        closeables.add(() -> answering.stop(0));
        StatsRegistry stats = StatsRegistry.create();
        HttpProxyServer proxy = start(TestBootstrap.bootstrap().withPort(0).withStats(stats)
                .withChainProxyManager((request, queue, details) -> queue.add(h2c))
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                .withTlsHandshakeTimeout(Duration.ofMillis(1))
                .plusActivityTracker(new ActivityTrackerAdapter() {
                    @Override
                    public void bytesSentToServer(FullFlowContext flowContext, int numberOfBytes) {
                        // (Called as a stream's bytes are written, with the connection's writer held.)
                        if (!hold.get()) return;
                        writing.countDown();
                        await(writerGoes);
                    }
                }));
        HeldSocket deadlines = holdDeadlines();
        CountDownLatch armed = onStreamDeadline(hold);

        Socket client = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort());
        closeables.add(client);
        client.setSoTimeout(30_000);
        String target = "localhost:" + silent.port();
        client.getOutputStream().write(("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n")
                .getBytes(US_ASCII));
        assertEquals(200, Integer.parseInt(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n").substring(9, 12)));
        client.getOutputStream().write(clientHello("localhost", silent.port()));
        client.getOutputStream().flush();
        assertTrue(armed.await(10, SECONDS), "the handshake with the server started");

        // Another exchange's request, on the same connection to the chained proxy, holds its writer.
        Socket other = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort());
        closeables.add(other);
        String elsewhere = "127.0.0.1:" + answering.getAddress().getPort();
        other.getOutputStream().write(("GET http://" + elsewhere + "/ HTTP/1.1\r\nHost: " + elsewhere + "\r\n\r\n")
                .getBytes(US_ASCII));
        other.getOutputStream().flush();
        assertTrue(writing.await(10, SECONDS), "the connection's writer is held");
        // The tunnel's stream and the request's.
        assertEquals(2, MetricsAssertions.value(stats, "http2.upstream.streams_active"));
        deadlines.release.countDown();
        assertDeadlinesRun();
        // Cut, the tunnel's stream counts against the chained proxy's limit until its RST_STREAM is out.
        assertEquals(2, MetricsAssertions.value(stats, "http2.upstream.streams_active"));
        assertEquals(0, MetricsAssertions.value(stats, "http2.upstream.tx_reset"));
        writerGoes.countDown();
        assertEquals(200, Integer.parseInt(TestSupport.readUntil(other.getInputStream(), "\r\n\r\n").substring(9, 12)));
        MetricsAssertions.awaitAtLeast(stats, "http2.upstream.tx_reset", 1);
        MetricsAssertions.awaitValue(stats, "http2.upstream.streams_active", 0);
    }

    /**
     * A handshake over the proxy's own TLS over a stream (TLS to a server inside a tunnel through
     * an HTTPS proxy, say) is cut at the stream: closing the TLS under it would write its
     * close_notify on the deadline's thread.
     */
    @Test
    void aHandshakeOverTlsOverAStreamIsCutAtTheStream() throws Exception {
        javax.net.ssl.SSLServerSocket listener = (javax.net.ssl.SSLServerSocket) proxyCa.serverContext("localhost")
                .getServerSocketFactory().createServerSocket(0, 1, InetAddress.getLoopbackAddress());
        closeables.add(listener);
        // A TLS peer that shakes hands, then sends nothing.
        Thread.ofPlatform().daemon().start(() -> {
            try (Socket s = listener.accept()) {
                ((javax.net.ssl.SSLSocket) s).startHandshake();
                s.getInputStream().readAllBytes();
            } catch (IOException ended) {
                // the test is over
            }
        });
        Socket tcp = new Socket(InetAddress.getLoopbackAddress(), listener.getLocalPort());
        closeables.add(tcp);
        List<String> told = new CopyOnWriteArrayList<>();
        StreamSocket stream = new StreamSocket(new StreamSocket.Stream() {
            @Override
            public void setReadTimeout(int millis) {}

            @Override
            public int readTimeout() {
                return 0;
            }

            @Override
            public void endTunnelOutput() {}

            @Override
            public void closeTunnel() {
                told.add("close");
                Tls.closeQuietly(tcp);
            }

            @Override
            public void cutTunnel() {
                told.add("cut");
                Tls.closeQuietly(tcp);
            }

            @Override
            public String logPrefix() {
                return "";
            }
        }, tcp.getInputStream(), tcp.getOutputStream(), (InetSocketAddress) tcp.getRemoteSocketAddress(),
                (InetSocketAddress) tcp.getLocalSocketAddress());
        Socket outer = Tls.clientHandshake(proxyCa.clientContext(), stream, "localhost", listener.getLocalPort(), true,
                null, null, null, null);
        // Inside it, a handshake the peer never starts: its deadline ends it.
        org.junit.jupiter.api.Assertions.assertThrows(java.net.SocketTimeoutException.class,
                () -> Tls.serverHandshake(proxyCa.serverContext("localhost"), outer, new byte[0], false, null, null,
                        Duration.ofMillis(50), null));
        assertEquals("cut", told.getFirst(), told.toString());
    }
}
