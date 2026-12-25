package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.eventually;
import static org.microproxy.TestSupport.readUntil;
import static org.microproxy.TestSupport.write;

import io.github.mahmoudimus.http2.ErrorCode;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.microproxy.impl.BootstrapView;
import org.microproxy.impl.ClientWatchProbe;
import org.microproxy.impl.OutlierDetectionProbe;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * HTTP/1.1 clients that leave while the proxy waits for the server's response: their request ends.
 * And those that stay, whose next bytes the watch for that ({@code ClientWatch}) reads first.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ClientLeavesTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("Client Leaves CA");
    private static final SSLContext SERVER_TLS = CA.serverContext("localhost", "127.0.0.1");

    /** How the client speaks HTTP/1.1 to the proxy. */
    private enum Via { PLAIN, TLS12, TLS13, TLS_IN_AN_HTTP2_STREAM }

    /** A request at the origin, which the test answers. */
    private record Arrived(String head, byte[] body, Socket connection, CountDownLatch ended) {
        void answer(String response) throws IOException {
            write(connection.getOutputStream(), response);
        }

        String path() {
            return head.split(" ")[1].replaceFirst("^https?://[^/]*", "");
        }
    }

    private static final String OK = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

    private final RecordedFlows flows = new RecordedFlows();
    private final AtomicInteger disconnected = new AtomicInteger();
    private final BlockingQueue<Arrived> arrivals = new LinkedBlockingQueue<>();
    private final List<AutoCloseable> closing = new ArrayList<>();
    private HttpProxyServer proxy;
    private int originPort;
    /** The TCP connection under {@link #client}'s TLS, or itself. */
    private Socket tcp;
    /** The HTTP/2 connection {@link #client} is a stream of; null for the others. */
    private H2StreamClient outer;

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    /** An origin that answers a request for {@code /now} and leaves the others to the test. */
    private void origin(boolean tls) throws IOException {
        ServerSocket listener = tls ? SERVER_TLS.getServerSocketFactory().createServerSocket(0, 50, TestSupport.LOOPBACK)
                : new ServerSocket(0, 50, TestSupport.LOOPBACK);
        closing.add(listener);
        originPort = listener.getLocalPort();
        Thread.ofVirtual().start(() -> {
            try {
                while (true) {
                    Socket s = listener.accept();
                    closing.add(s);
                    Thread.ofVirtual().start(() -> serve(s));
                }
            } catch (IOException e) {
                // the test's end
            }
        });
    }

    private void serve(Socket s) {
        CountDownLatch ended = new CountDownLatch(1);
        try {
            InputStream in = s.getInputStream();
            while (true) {
                String head = readUntil(in, "\r\n\r\n");
                if (!head.endsWith("\r\n\r\n")) return;
                boolean hint = head.contains("/hint");
                if (head.contains("100-continue") && !hint) write(s.getOutputStream(), "HTTP/1.1 100 Continue\r\n\r\n");
                if (hint) write(s.getOutputStream(), "HTTP/1.1 103 Early Hints\r\n\r\n");
                int length = 0;
                for (String line : head.split("\r\n")) {
                    if (line.toLowerCase().startsWith("content-length:")) length = Integer.parseInt(line.substring(15).trim());
                }
                if (hint) {
                    arrivals.add(new Arrived(head, new byte[0], s, ended));
                    if (in.readNBytes(length).length < length) return;
                    write(s.getOutputStream(), OK);
                    continue;
                }
                Arrived a = new Arrived(head, in.readNBytes(length), s, ended);
                if (a.path().equals("/now")) a.answer(OK);
                else arrivals.add(a);
            }
        } catch (IOException e) {
            // ended
        } finally {
            ended.countDown();
        }
    }

    private Arrived arrival() throws InterruptedException {
        Arrived a = arrivals.poll(30, TimeUnit.SECONDS);
        assertNotNull(a, "no request at the origin");
        return a;
    }

    private HttpProxyServerBootstrap bootstrap() {
        return TestBootstrap.bootstrap().withPort(0).plusActivityTracker(flows).plusActivityTracker(new ActivityTracker() {
            @Override
            public void clientDisconnected(FlowContext flowContext, javax.net.ssl.SSLSession sslSession) {
                disconnected.incrementAndGet();
            }
        });
    }

    private void start(HttpProxyServerBootstrap b) {
        proxy = b.start();
        closing.add(proxy::abort);
    }

    /** The proxy {@code via} needs, and its origin. */
    private HttpProxyServerBootstrap via(Via via) throws IOException {
        origin(via == Via.TLS_IN_AN_HTTP2_STREAM);
        return switch (via) {
            case PLAIN -> bootstrap();
            case TLS12, TLS13 -> bootstrap().withSslContextSource(() -> SERVER_TLS).withAuthenticateSslClients(false);
            case TLS_IN_AN_HTTP2_STREAM -> bootstrap().withHttp2Cleartext(true)
                    .withManInTheMiddle(new CertificateAuthorityMitmManager(CA, CA.clientContext()));
        };
    }

    private Socket client(Via via) throws Exception {
        InetSocketAddress address = proxy.getListenAddress();
        Socket s;
        if (via == Via.TLS_IN_AN_HTTP2_STREAM) {
            String target = "localhost:" + originPort;
            H2StreamClient h2 = H2StreamClient.cleartext(address, target);
            closing.add(h2);
            outer = h2;
            H2StreamClient.Stream stream = h2.open(H2StreamClient.connect(target), false);
            assertEquals(200, stream.status());
            s = tls(stream.asSocket(), "TLSv1.3");
        } else {
            s = new Socket(address.getAddress(), address.getPort());
            s.setSoTimeout(30_000);
            tcp = s;
            if (via != Via.PLAIN) s = tls(s, via == Via.TLS12 ? "TLSv1.2" : "TLSv1.3");
        }
        closing.add(s);
        return s;
    }

    private static SSLSocket tls(Socket over, String protocol) throws IOException {
        SSLSocket tls = (SSLSocket) CA.clientContext().getSocketFactory().createSocket(over, "localhost", 443, true);
        tls.setEnabledProtocols(new String[] {protocol});
        tls.startHandshake();
        return tls;
    }

    private String request(Via via, String method, String path, String... fields) {
        String origin = "localhost:" + originPort;
        return method + " " + (via == Via.TLS_IN_AN_HTTP2_STREAM ? "" : "http://" + origin) + path + " HTTP/1.1\r\nHost: "
                + origin + "\r\n" + String.join("", List.of(fields).stream().map(f -> f + "\r\n").toList()) + "\r\n";
    }

    /** Resets the client's TCP connection, or closes the HTTP/2 connection it runs in. */
    private void reset() throws Exception {
        if (outer != null) {
            outer.close();
            return;
        }
        tcp.setSoLinger(true, 0);
        tcp.close();
    }

    private static void answered(Socket client) throws IOException {
        InputStream in = client.getInputStream();
        String head = readUntil(in, "\r\n\r\n");
        assertTrue(head.startsWith("HTTP/1.1 200"), head);
        assertEquals("ok", new String(in.readNBytes(2), StandardCharsets.US_ASCII));
    }

    private void watched() {
        eventually("the client watched", () -> ClientWatchProbe.watching(proxy) == 1);
    }

    private FlowRecord leftIn(String path) {
        FlowRecord r = flows.await(path, x -> x.request() != null && x.request().uri().endsWith(path));
        assertEquals(EnumSet.of(ResponseFlag.DOWNSTREAM_CONNECTION_TERMINATION), r.responseFlags());
        assertEquals("downstream_remote_disconnect", r.responseCodeDetails());
        return r;
    }

    // ---- clients that leave -------------------------------------------------------------------------

    /** On a kept connection to the server, whose failure alone would have the request sent again. */
    @ParameterizedTest
    @CsvSource({"PLAIN, false", "PLAIN, true", "TLS12, false", "TLS12, true", "TLS13, false", "TLS13, true",
        "TLS_IN_AN_HTTP2_STREAM, false", "TLS_IN_AN_HTTP2_STREAM, true"})
    void aClientThatLeavesEndsItsRequest(Via via, boolean reset) throws Exception {
        start(via(via).withOutlierDetection(OutlierDetection.builder().consecutive5xx(1).maxEjectionPercent(100).build()));
        Socket client = client(via);
        write(client.getOutputStream(), request(via, "GET", "/now"));
        answered(client);
        write(client.getOutputStream(), request(via, "GET", "/slow"));
        Arrived slow = arrival();
        // (A reset without any close_notify before it.)
        if (reset) reset();
        else client.close();
        assertTrue(slow.ended.await(30, TimeUnit.SECONDS), "the request to the server goes on");
        leftIn("/slow");
        // (With the HTTP/2 connection, both it and the one in its stream.)
        eventually("the client's connection over", () -> disconnected.get() == (reset && outer != null ? 2 : 1));
        assertEquals(1, flows.records.stream().filter(r -> r.request() != null && r.request().uri().endsWith("/slow")).count());
        assertEquals(List.of(), List.copyOf(arrivals), "sent again");
        assertFalse(OutlierDetectionProbe.ejected(proxy, null, "localhost:" + originPort), "the server's fault");
    }

    @ParameterizedTest
    @CsvSource({"false", "true"})
    void theStreamToAnHttp2ServerEnds(boolean throughATunnel) throws Exception {
        CountDownLatch arrived = new CountDownLatch(1);
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        H2TestOrigin origin = new H2TestOrigin(null, options, s -> arrived.countDown());
        closing.add(origin);
        InetSocketAddress address;
        if (throughATunnel) {
            ReverseTunnelHarness tunnel = ReverseTunnelHarness.builder("h2c://127.0.0.1:" + origin.port())
                    .relay(b -> b.plusActivityTracker(flows)).start();
            closing.add(tunnel);
            address = tunnel.userAddress();
        } else {
            start(bootstrap().withReverseProxy("h2c://127.0.0.1:" + origin.port()));
            address = proxy.getListenAddress();
        }
        try (Socket client = new Socket(address.getAddress(), address.getPort())) {
            write(client.getOutputStream(), "GET /slow HTTP/1.1\r\nHost: x\r\n\r\n");
            assertTrue(arrived.await(30, TimeUnit.SECONDS));
        }
        // (The connection to the server that only this client used closes with it, which may come first.)
        eventually("the stream reset", () -> origin.resets.equals(List.of(ErrorCode.CANCEL))
                || !throughATunnel && origin.connections.getFirst().over.getCount() == 0);
        leftIn("/slow");
    }

    /** Its body has been read, the {@code 100} it waited for included. */
    @Test
    void aClientThatLeavesAfterItsBodyEndsItsRequest() throws Exception {
        start(via(Via.PLAIN));
        Socket client = client(Via.PLAIN);
        write(client.getOutputStream(), request(Via.PLAIN, "POST", "/slow", "Content-Length: 5", "Expect: 100-continue"));
        assertTrue(readUntil(client.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 100"));
        write(client.getOutputStream(), "12345");
        Arrived slow = arrival();
        assertEquals("12345", new String(slow.body, StandardCharsets.US_ASCII));
        client.close();
        assertTrue(slow.ended.await(30, TimeUnit.SECONDS), "the request to the server goes on");
        leftIn("/slow");
    }

    /** The server's {@code 103} is no answer to {@code Expect: 100-continue}: the wait for one goes on. */
    @ParameterizedTest
    @CsvSource({"true", "false"})
    void theWaitForA100IsWatchedToo(boolean leaves) throws Exception {
        start(via(Via.PLAIN));
        Socket client = client(Via.PLAIN);
        write(client.getOutputStream(), request(Via.PLAIN, "POST", "/hint", "Content-Length: 5", "Expect: 100-continue"));
        assertTrue(readUntil(client.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 103"));
        Arrived a = arrival();
        watched();
        if (leaves) {
            client.close();
            assertTrue(a.ended.await(30, TimeUnit.SECONDS), "the request to the server goes on");
            leftIn("/hint");
            return;
        }
        a.answer("HTTP/1.1 100 Continue\r\n\r\n");
        assertTrue(readUntil(client.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 100"));
        write(client.getOutputStream(), "12345");
        answered(client);
    }

    /** The body the client was asked for late is under its request_timeout from its first read on. */
    @Test
    void aBodyAskedForLateHasItsRequestTimeout() throws Exception {
        start(via(Via.PLAIN).withRequestTimeout(Duration.ofSeconds(3)).withIdleConnectionTimeout(Duration.ofSeconds(45)));
        Socket client = client(Via.PLAIN);
        client.setSoTimeout(20_000);
        write(client.getOutputStream(), request(Via.PLAIN, "POST", "/hint", "Content-Length: 5", "Expect: 100-continue"));
        assertTrue(readUntil(client.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 103"));
        Arrived a = arrival();
        watched();
        a.answer("HTTP/1.1 100 Continue\r\n\r\n");
        assertTrue(readUntil(client.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 100"));
        String answer = readUntil(client.getInputStream(), "\r\n\r\n");
        assertTrue(answer.startsWith("HTTP/1.1 408"), answer);
        FlowRecord r = flows.await("/hint", x -> x.request() != null && x.request().uri().endsWith("/hint"));
        assertEquals("request_overall_timeout", r.responseCodeDetails());
    }

    /**
     * The body's last byte waits for the server's window: the request is still being written, by a
     * thread that asks the client's connection for the body's end afterwards.
     */
    @Test
    void aRequestNotWrittenToItsEndIsNotWatched() throws Exception {
        BlockingQueue<H2TestOrigin.Stream> streams = new LinkedBlockingQueue<>();
        CountDownLatch goOn = new CountDownLatch(1);
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        options.eagerCredit = false;
        H2TestOrigin origin = new H2TestOrigin(null, options, s -> {
            streams.add(s);
            goOn.await();
            int length = s.readBody().length;
            s.respond(200, false, "content-length", "2");
            s.data((length == 65_536 ? "ok" : "no").getBytes(StandardCharsets.US_ASCII), true);
        });
        closing.add(origin);
        start(bootstrap().withReverseProxy("h2c://127.0.0.1:" + origin.port()));
        Socket client = client(Via.PLAIN);
        ClientWatchProbe.Wait wait = ClientWatchProbe.nextWait(proxy);
        write(client.getOutputStream(), "POST /slow HTTP/1.1\r\nHost: x\r\nContent-Length: 65536\r\n\r\n");
        client.getOutputStream().write(new byte[65_536]);
        H2TestOrigin.Stream stream = streams.poll(30, TimeUnit.SECONDS);
        eventually("all but one byte", () -> stream.inbound.stream().mapToInt(d -> ((byte[]) d).length).sum() == 65_535);
        assertFalse(wait.look());
        goOn.countDown();
        answered(client);
    }

    // ---- clients that the proxy leaves --------------------------------------------------------------

    /**
     * The proxy itself ends the HTTP/2 stream that the client's connection runs in, or the
     * connection of that stream: the request to the server ends, but not for the client's leaving.
     */
    @ParameterizedTest
    @CsvSource({"true", "false"})
    void aConnectionTheProxyEndsUnderneathIsNotTheClientsLeaving(boolean drained) throws Exception {
        HttpProxyServerBootstrap b = via(Via.TLS_IN_AN_HTTP2_STREAM);
        start(b);
        Socket client = client(Via.TLS_IN_AN_HTTP2_STREAM);
        ClientWatchProbe.Wait wait = ClientWatchProbe.nextWait(proxy);
        write(client.getOutputStream(), request(Via.TLS_IN_AN_HTTP2_STREAM, "GET", "/slow"));
        Arrived slow = arrival();
        assertTrue(wait.look());
        if (drained) ClientWatchProbe.drainTimeout(proxy);
        else proxy.abort();
        assertTrue(slow.ended.await(30, TimeUnit.SECONDS), "the request to the server goes on");
        FlowRecord r = flows.await("/slow", x -> x.request() != null && x.request().uri().endsWith("/slow"));
        String recorded = r.responseCodeDetails() + " " + r.responseFlags();
        assertFalse(recorded.startsWith("downstream_remote_disconnect"), recorded);
        assertEquals(drained, r.responseFlags().contains(ResponseFlag.DURATION_TIMEOUT), recorded);
        if (drained) {
            assertEquals("max_requests_per_connection_reached", r.responseCodeDetails());
            assertFalse(r.responseFlags().contains(ResponseFlag.UPSTREAM_CONNECTION_TERMINATION), recorded);
        }
    }

    /**
     * A write to the HTTP/2 connection that the client's runs in fails before anything reads its
     * end: the client is lost, unless the proxy had begun to stop, which cut the write.
     */
    @ParameterizedTest
    @CsvSource({"true", "false"})
    void aConnectionThatCannotBeWrittenToIsTheClientsLeaving(boolean lost) throws Exception {
        start(via(Via.TLS_IN_AN_HTTP2_STREAM));
        Socket client = client(Via.TLS_IN_AN_HTTP2_STREAM);
        ClientWatchProbe.Wait wait = ClientWatchProbe.nextWait(proxy);
        write(client.getOutputStream(), request(Via.TLS_IN_AN_HTTP2_STREAM, "GET", "/slow"));
        Arrived slow = arrival();
        assertTrue(wait.look());
        try (ClientWatchProbe.FailingWrite failing = ClientWatchProbe.nextWriteFails(!lost)) {
            // (Any other request: its answer is the write.)
            outer.open(H2StreamClient.connect("localhost:" + originPort), false);
            failing.begun().get(20, TimeUnit.SECONDS);
            assertTrue(slow.ended.await(30, TimeUnit.SECONDS), "the request to the server goes on");
        }
        FlowRecord r = flows.await("/slow", x -> x.request() != null && x.request().uri().endsWith("/slow"));
        assertEquals(lost, r.responseCodeDetails().startsWith("downstream_remote_disconnect"), r.responseCodeDetails());
    }

    /** As over HTTP/2, for a stream of an HTTP/3 connection that the proxy closes, for an error of the client's or not. */
    @ParameterizedTest
    @EnumSource(Http3End.class)
    void anHttp3ConnectionTheProxyEndsUnderneathIsNotTheClientsLeaving(Http3End end) throws Exception {
        origin(true);
        SelfSignedSslContextSource listener = new SelfSignedSslContextSource();
        start(bootstrap().withSslContextSource(listener).withHttp3(true)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(CA, CA.clientContext())));
        H3TestClient h3 = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort()),
                "localhost", listener.getCertificate());
        closing.add(h3);
        H3TestClient.Tunnel tunnel = h3.open(H3TestClient.connect("localhost:" + originPort));
        Socket client = tls(tunnel.asSocket(), "TLSv1.3");
        ClientWatchProbe.Wait wait = ClientWatchProbe.nextWait(proxy);
        write(client.getOutputStream(), request(Via.TLS_IN_AN_HTTP2_STREAM, "GET", "/slow"));
        Arrived slow = arrival();
        assertTrue(wait.look());
        switch (end) {
            case PROXY_CLOSES -> proxy.abort();
            case CONNECTION_ERROR -> tunnel.raw(new byte[] {4, 0}); // SETTINGS on a request's stream
            case CLIENT_CLOSES -> h3.close();
        }
        assertTrue(slow.ended.await(30, TimeUnit.SECONDS), "the request to the server goes on");
        FlowRecord r = flows.await("/slow", x -> x.request() != null && x.request().uri().endsWith("/slow"));
        assertEquals(end == Http3End.CLIENT_CLOSES, r.responseCodeDetails().startsWith("downstream_remote_disconnect"),
                r.responseCodeDetails());
    }

    private enum Http3End { PROXY_CLOSES, CONNECTION_ERROR, CLIENT_CLOSES }

    /** The two clients that no watch reads, so that only the stream itself can tell of its end. */
    private enum Unread { ENOUGH_KEPT, TLS12_HALF_CLOSED }

    /** A client's HTTP/2 or HTTP/3 connection, whose streams are tunnels to {@link #origin}. */
    private interface Outer {
        /** The next tunnel, which {@link #resetStream} and {@link #failStream} are about from then on. */
        Socket open() throws Exception;
    }

    private Outer outer(boolean http3, boolean halfClosed) throws Exception {
        origin(true);
        SelfSignedSslContextSource listener = new SelfSignedSslContextSource();
        HttpProxyServerBootstrap b = bootstrap().withHalfClosedClients(halfClosed)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(CA, CA.clientContext()));
        start(http3 ? b.withSslContextSource(listener).withHttp3(true) : b.withHttp2Cleartext(true));
        String target = "localhost:" + originPort;
        if (http3) {
            H3TestClient h3 = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK,
                    proxy.getListenAddress().getPort()), "localhost", listener.getCertificate());
            closing.add(h3);
            return () -> {
                H3TestClient.Tunnel tunnel = h3.open(H3TestClient.connect(target));
                resetStream = () -> tunnel.reset(0x10c); // H3_REQUEST_CANCELLED
                // (Any frame but DATA is an error of the connection.)
                failStream = () -> assertTrue(wait.failStream(), "not told, or before the reset");
                return tunnel.asSocket();
            };
        }
        H2StreamClient h2 = H2StreamClient.cleartext(proxy.getListenAddress(), target);
        closing.add(h2);
        return () -> {
            H2StreamClient.Stream tunnel = h2.open(H2StreamClient.connect(target), false);
            assertEquals(200, tunnel.status());
            resetStream = () -> tunnel.reset(ErrorCode.CANCEL);
            failStream = () -> tunnel.trailers(":status", "200"); // (malformed)
            return tunnel.asSocket();
        };
    }

    /** A client in a stream of an HTTP/2 or HTTP/3 connection, {@code unread} while its request for /slow waits. */
    private Arrived unread(boolean http3, Unread unread) throws Exception {
        Socket stream = outer(http3, unread == Unread.TLS12_HALF_CLOSED).open();
        Socket client = tls(stream, unread == Unread.TLS12_HALF_CLOSED ? "TLSv1.2" : "TLSv1.3");
        wait = ClientWatchProbe.nextWait(proxy);
        write(client.getOutputStream(), request(Via.TLS_IN_AN_HTTP2_STREAM, "GET", "/slow"));
        Arrived slow = arrival();
        assertEquals(unread == Unread.ENOUGH_KEPT, wait.look());
        if (unread == Unread.ENOUGH_KEPT) {
            // (More than is kept: the rest may wait to be read.)
            Thread.ofVirtual().start(() -> {
                try {
                    client.getOutputStream().write(new byte[100_000]);
                } catch (IOException e) {
                    // the stream's end
                }
            });
            eventually("enough kept", () -> !wait.watched());
        }
        return slow;
    }

    /** The wait of the client {@link #unread} made. */
    private ClientWatchProbe.Wait wait;
    /** Has that client reset the stream it runs in. */
    private AutoCloseable resetStream;
    /** Has the proxy reset it for an error, and that stream only. */
    private AutoCloseable failStream;

    /** The proxy ends the stream of a client that no watch reads: the request to the server ends all the same. */
    @ParameterizedTest
    @CsvSource({"false, ENOUGH_KEPT, DRAIN", "false, ENOUGH_KEPT, CONNECTION", "false, ENOUGH_KEPT, STREAM",
        "false, TLS12_HALF_CLOSED, DRAIN", "false, TLS12_HALF_CLOSED, CONNECTION", "false, TLS12_HALF_CLOSED, STREAM",
        "false, TLS12_HALF_CLOSED, STREAM_ERROR", "true, ENOUGH_KEPT, DRAIN", "true, ENOUGH_KEPT, CONNECTION", "true, ENOUGH_KEPT, STREAM",
        "true, TLS12_HALF_CLOSED, DRAIN", "true, TLS12_HALF_CLOSED, CONNECTION", "true, TLS12_HALF_CLOSED, STREAM",
        "true, TLS12_HALF_CLOSED, STREAM_ERROR", "true, ENOUGH_KEPT, QUIC_ERROR", "true, TLS12_HALF_CLOSED, QUIC_ERROR"})
    void theEndOfAStreamEndsTheRequestOfAClientNotRead(boolean http3, Unread unread, ProxyEnds end) throws Exception {
        boolean drained = end == ProxyEnds.DRAIN;
        Arrived slow = unread(http3, unread);
        System.gc(); // (The stream holds the wait weakly: its thread must hold it.)
        switch (end) {
            case QUIC_ERROR -> ClientWatchProbe.quicFails(proxy);
            case DRAIN -> ClientWatchProbe.drainTimeout(proxy);
            case CONNECTION -> ClientWatchProbe.closeClients(proxy);
            case STREAM -> wait.closeStream();
            case STREAM_ERROR -> failStream.close();
        }
        assertTrue(slow.ended.await(20, TimeUnit.SECONDS), "the request to the server goes on");
        FlowRecord r = flows.await("/slow", x -> x.request() != null && x.request().uri().endsWith("/slow"));
        String recorded = r.responseCodeDetails() + " " + r.responseFlags();
        assertFalse(recorded.startsWith("downstream_remote_disconnect"), recorded);
        assertEquals(drained, r.responseFlags().contains(ResponseFlag.DURATION_TIMEOUT), recorded);
        if (drained) {
            assertEquals("max_requests_per_connection_reached", r.responseCodeDetails());
            assertFalse(r.responseFlags().contains(ResponseFlag.UPSTREAM_CONNECTION_TERMINATION), recorded);
        }
        assertEquals(1, flows.records.stream().filter(x -> x.request() != null && x.request().uri().endsWith("/slow")).count());
        assertTrue(arrivals.isEmpty(), "sent again");
    }

    /** Nothing keeps the TLS sockets of tunnels that are over, though the connection they were streams of goes on. */
    @ParameterizedTest
    @CsvSource({"false", "true"})
    void aTunnelsEndLeavesNoSocketBehind(boolean http3) throws Exception {
        Outer outer = outer(http3, false);
        List<java.lang.ref.WeakReference<Socket>> sockets = ClientWatchProbe.waitingSockets();
        int tunnels = 20;
        for (int i = 0; i < tunnels; i++) {
            Socket client = tls(outer.open(), i % 2 == 0 ? "TLSv1.2" : "TLSv1.3");
            write(client.getOutputStream(), request(Via.TLS_IN_AN_HTTP2_STREAM, "GET", "/now"));
            answered(client);
            if (i == tunnels / 2) resetStream.close();
            else client.close();
        }
        assertEquals(tunnels, sockets.size());
        ClientWatchProbe.nextWait(proxy); // (no more of them)
        eventually("all collected", () -> {
            flows.records.clear(); // (A record has its connection.)
            System.gc();
            return sockets.stream().allMatch(s -> s.get() == null);
        });
    }

    private enum ProxyEnds { DRAIN, CONNECTION, STREAM, STREAM_ERROR, QUIC_ERROR }

    /**
     * The client's own reset of such a stream is not the proxy's end of it: it goes unnoticed until the
     * answer, and is still the client's leaving if the connection's drain timeout passes meanwhile.
     */
    @ParameterizedTest
    @CsvSource({"false, ENOUGH_KEPT, false", "false, TLS12_HALF_CLOSED, false", "true, ENOUGH_KEPT, false",
        "true, TLS12_HALF_CLOSED, false", "false, ENOUGH_KEPT, true", "false, TLS12_HALF_CLOSED, true",
        "true, ENOUGH_KEPT, true", "true, TLS12_HALF_CLOSED, true"})
    void aResetByAClientNotReadIsNotTheProxys(boolean http3, Unread unread, boolean drained) throws Exception {
        Arrived slow = unread(http3, unread);
        resetStream.close();
        eventually("the reset read", wait::streamReset);
        if (drained) ClientWatchProbe.drainTimeout(proxy);
        slow.answer(OK);
        assertEquals(200, leftIn("/slow").response().status().code());
    }

    /** The proxy's end of the connection, or of the one it runs in, ends the wait before a retry at once: none follows. */
    @ParameterizedTest
    @CsvSource({"PLAIN, true", "PLAIN, false", "TLS_IN_AN_HTTP2_STREAM, true", "TLS_IN_AN_HTTP2_STREAM, false"})
    void aConnectionTheProxyEndsIsNotRetriedFor(Via via, boolean drained) throws Exception {
        start(via(via).withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX).numRetries(1)
                .backoff(RetryBackoff.fixed(Duration.ofMinutes(10)).unbudgeted()).build()));
        Socket client = client(via);
        ClientWatchProbe.Wait server = ClientWatchProbe.nextWait(proxy);
        write(client.getOutputStream(), request(via, "GET", "/slow"));
        Arrived slow = arrival();
        server.begins();
        ClientWatchProbe.Wait backoff = ClientWatchProbe.nextRetryWait(proxy);
        slow.answer("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n");
        backoff.begins();
        if (drained) ClientWatchProbe.drainTimeout(proxy);
        else proxy.abort();
        FlowRecord r = flows.await("/slow", x -> x.request() != null && x.request().uri().endsWith("/slow"));
        assertEquals(drained ? "max_requests_per_connection_reached" : "downstream_local_disconnect", r.responseCodeDetails());
        assertEquals(drained ? Set.of(ResponseFlag.DOWNSTREAM_CONNECTION_TERMINATION, ResponseFlag.DURATION_TIMEOUT)
                : Set.of(ResponseFlag.DOWNSTREAM_CONNECTION_TERMINATION), Set.copyOf(r.responseFlags()));
        assertTrue(arrivals.isEmpty(), "tried again");
    }

    /** The request of an exchange that an abort ends while the server is waited for, or its response's body relayed. */
    @ParameterizedTest
    @CsvSource({"PLAIN, false", "PLAIN, true", "TLS_IN_AN_HTTP2_STREAM, false"})
    void anAbortIsNoFailureOfTheServers(Via via, boolean answering) throws Exception {
        start(via(via).withOutlierDetection(OutlierDetection.builder().consecutive5xx(1).maxEjectionPercent(100).build())
                .withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX, RetryPolicy.RetryOn.RESET)
                        .numRetries(1).build()));
        Socket client = client(via);
        ClientWatchProbe.Wait server = ClientWatchProbe.nextWait(proxy);
        write(client.getOutputStream(), request(via, "GET", "/slow"));
        Arrived slow = arrival();
        server.begins();
        if (answering) {
            slow.answer("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhalf");
            assertTrue(readUntil(client.getInputStream(), "half").endsWith("half"));
        }
        proxy.abort();
        FlowRecord r = flows.await("/slow", x -> x.request() != null && x.request().uri().endsWith("/slow"));
        assertEquals("downstream_local_disconnect", r.responseCodeDetails());
        assertEquals(EnumSet.of(ResponseFlag.DOWNSTREAM_CONNECTION_TERMINATION), r.responseFlags());
        assertTrue(arrivals.isEmpty(), "tried again");
        assertFalse(OutlierDetectionProbe.ejected(proxy, null, "localhost:" + originPort), "the server's fault");
    }

    // ---- clients that end their output, and stay ----------------------------------------------------

    @Test
    void aHalfClosedClientLosesASlowAnswer() throws Exception {
        start(via(Via.PLAIN));
        Socket client = client(Via.PLAIN);
        write(client.getOutputStream(), request(Via.PLAIN, "GET", "/slow"));
        Arrived slow = arrival();
        client.shutdownOutput();
        assertEquals(-1, client.getInputStream().read());
        assertTrue(slow.ended.await(30, TimeUnit.SECONDS));
    }

    @ParameterizedTest
    @EnumSource(value = Via.class, names = {"PLAIN", "TLS13"})
    void withTheOptionAHalfClosedClientGetsItsAnswer(Via via) throws Exception {
        start(via(via).withHalfClosedClients(true));
        Socket client = client(via);
        write(client.getOutputStream(), request(via, "GET", "/slow"));
        Arrived slow = arrival();
        watched();
        client.shutdownOutput();
        eventually("its end read", () -> ClientWatchProbe.watching(proxy) == 0);
        slow.answer(OK);
        answered(client);
        assertEquals(-1, client.getInputStream().read());
    }

    /**
     * TLS 1.2 has no half-close: once the proxy has read the client's close_notify, the JDK writes
     * nothing more. So the client is not read while its request waits, and gets its answer.
     */
    @Test
    void withTheOptionATls12ClientIsNotWatched() throws Exception {
        start(via(Via.TLS12).withHalfClosedClients(true));
        SSLSocket client = (SSLSocket) client(Via.TLS12);
        ClientWatchProbe.Wait wait = ClientWatchProbe.nextWait(proxy);
        write(client.getOutputStream(), request(Via.TLS12, "GET", "/slow"));
        Arrived slow = arrival();
        assertFalse(wait.look());
        client.shutdownOutput();
        slow.answer(OK);
        eventually("the answer sent", () -> flows.records.stream().anyMatch(
                r -> r.request() != null && r.request().uri().endsWith("/slow") && r.responseFlags().isEmpty()));
    }

    /** With the option too, a reset is no half-close. */
    @ParameterizedTest
    @EnumSource(value = Via.class, names = {"PLAIN", "TLS13"})
    void withTheOptionAResetEndsTheRequest(Via via) throws Exception {
        start(via(via).withHalfClosedClients(true));
        write(client(via).getOutputStream(), request(via, "GET", "/slow"));
        Arrived slow = arrival();
        reset();
        assertTrue(slow.ended.await(30, TimeUnit.SECONDS));
        leftIn("/slow");
    }

    @ParameterizedTest
    @EnumSource(value = Via.class, names = {"PLAIN", "TLS13"})
    void aHalfClosedClientGetsAPromptAnswer(Via via) throws Exception {
        start(via(via));
        Socket client = client(via);
        write(client.getOutputStream(), request(via, "GET", "/now"));
        client.shutdownOutput();
        answered(client);
        assertEquals(-1, client.getInputStream().read());
    }

    @Test
    void theOptionIsSetByFlagAndProperty() throws Exception {
        assertFalse(BootstrapView.halfClosedClients(TestBootstrap.bootstrap()));
        java.io.PrintStream quiet = new java.io.PrintStream(java.io.OutputStream.nullOutputStream());
        assertTrue(BootstrapView.halfClosedClients(
                Launcher.parse(new String[] {"--port", "0", "--half-closed-clients"}, quiet).bootstrap()));
        java.util.Properties p = new java.util.Properties();
        p.setProperty("half_closed_clients", "true");
        assertTrue(BootstrapView.halfClosedClients(BootstrapView.fromProperties(p)));
        assertTrue(BootstrapView.halfClosedClients(BootstrapView.copy(BootstrapView.fromProperties(p))));
    }

    // ---- clients that stay: what they send next -------------------------------------------------------

    /**
     * The answer comes while the watch still reads the client, whose next request, larger than what
     * a watch keeps, comes in pieces around it.
     */
    @ParameterizedTest
    @EnumSource(value = Via.class, names = {"PLAIN", "TLS12", "TLS13"})
    void aRequestSentDuringTheWaitIsServedNext(Via via) throws Exception {
        start(via(via));
        Socket client = client(via);
        byte[] body = new byte[200_000];
        new java.util.Random(1).nextBytes(body);
        for (int before : new int[] {0, 10, 100_000}) {
            write(client.getOutputStream(), request(via, "GET", "/slow"));
            Arrived slow = arrival();
            watched();
            byte[] next = concat(request(via, "POST", "/next", "Content-Length: " + body.length)
                    .getBytes(StandardCharsets.US_ASCII), body);
            // (All of it at once would wait for the proxy to read it.)
            Thread sending = Thread.ofVirtual().start(() -> send(client, next, 0, before));
            if (before < 60_000) sending.join();
            slow.answer(OK);
            answered(client);
            sending.join();
            send(client, next, before, next.length);
            Arrived second = arrival();
            assertEquals("/next", second.path());
            assertArrayEquals(body, second.body);
            second.answer(OK);
            answered(client);
        }
    }

    private static void send(Socket to, byte[] data, int from, int end) {
        try {
            to.getOutputStream().write(data, from, end - from);
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] all = java.util.Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, all, a.length, b.length);
        return all;
    }

    /** TLS 1.3 key updates that the watch reads, and answers, around the response. */
    @Test
    void keysAreUpdatedDuringTheWait() throws Exception {
        start(via(Via.TLS13));
        SSLSocket client = (SSLSocket) client(Via.TLS13);
        for (int i = 0; i < 2; i++) {
            write(client.getOutputStream(), request(Via.TLS13, "GET", "/slow"));
            Arrived slow = arrival();
            watched();
            client.startHandshake();
            slow.answer(OK);
            client.startHandshake();
            answered(client);
        }
    }

    /** The connection closes after the answer, as the client asked, at once and with a TLS close. */
    @ParameterizedTest
    @EnumSource(value = Via.class, names = {"PLAIN", "TLS12", "TLS13"})
    void theConnectionClosesAfterASlowAnswer(Via via) throws Exception {
        start(via(via));
        Socket client = client(via);
        write(client.getOutputStream(), request(via, "GET", "/slow", "Connection: close"));
        Arrived slow = arrival();
        watched();
        slow.answer(OK);
        answered(client);
        assertEquals(-1, client.getInputStream().read());
        eventually("the client's connection over", () -> disconnected.get() == 1);
    }

    /** Between requests the idle timeout runs from the answer, though a watch still reads. */
    @ParameterizedTest
    @EnumSource(value = Via.class, names = {"PLAIN", "TLS13"})
    void theIdleTimeoutRunsFromTheAnswer(Via via) throws Exception {
        start(via(via).withIdleConnectionTimeout(Duration.ofMillis(3000)));
        Socket client = client(via);
        write(client.getOutputStream(), request(via, "GET", "/slow"));
        Arrived slow = arrival();
        watched();
        long answered = System.nanoTime();
        slow.answer(OK);
        answered(client);
        assertEquals(-1, client.getInputStream().read());
        assertTrue(System.nanoTime() - answered >= TimeUnit.MILLISECONDS.toNanos(3000), "closed too soon");
    }

    /** In an upgraded connection the server may speak first; the client's bytes follow the watch's read. */
    @Test
    void anUpgradeAnsweredLate() throws Exception {
        // (Only a transparent proxy sends on an offer of another protocol than WebSocket.)
        start(via(Via.PLAIN).withTransparent(true));
        Socket client = client(Via.PLAIN);
        write(client.getOutputStream(), request(Via.PLAIN, "GET", "/slow", "Connection: Upgrade", "Upgrade: chat"));
        Arrived slow = arrival();
        watched();
        slow.answer("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: chat\r\n\r\nhello");
        InputStream in = client.getInputStream();
        assertTrue(readUntil(in, "\r\n\r\n").startsWith("HTTP/1.1 101"));
        assertEquals("hello", new String(in.readNBytes(5), StandardCharsets.US_ASCII));
        write(client.getOutputStream(), "GET /in-the-tunnel HTTP/1.1\r\n\r\n");
        String head = arrival().head();
        assertTrue(head.startsWith("GET /in-the-tunnel HTTP/1.1\r\n"), head);
    }
}
