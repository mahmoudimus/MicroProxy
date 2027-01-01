package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.readUntil;
import static org.microproxy.TestSupport.write;

import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http3.Http3ErrorCode;
import io.github.mahmoudimus.http3.Http3FrameWriter;
import io.github.mahmoudimus.quic.QuicStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.stream.Stream;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.microproxy.impl.ClientWatchProbe;
import org.microproxy.impl.Http3Probe;
import org.microproxy.impl.OutlierDetectionProbe;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * Outlier detection and requests that end before their response for the client's side: a client
 * that leaves, over each protocol, or a limit of the proxy's on it. That is no result of the
 * server's, neither a failure nor a success; what the server does wrong still is. One server, which
 * a single failure ejects.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class OutlierDetectionClientLeavesTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("Outlier Client Leaves CA");
    private static final SSLContext SERVER_TLS = CA.serverContext("localhost", "127.0.0.1");
    private static final String OK = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    private static final String FAILED = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n";

    /** What the client speaks; over {@code INTERCEPTED}, HTTP/2 inside a {@code CONNECT} tunnel. */
    private enum Client { HTTP1, HTTP2, HTTP3, INTERCEPTED }

    /** What waits for its response. */
    private enum Request { GET, UNFINISHED_POST, WEB_SOCKET }

    /** The client gives up the request alone (HTTP/1: resets its connection), or closes its connection. */
    private enum Leaves { CANCELS, CLOSES }

    /** A request the server left unanswered, and the end of its connection. */
    private record Arrived(Socket connection, CountDownLatch ended) {}

    /** The client's request, sent. */
    private interface Sent {
        void leave(Leaves how) throws Exception;

        /** The status it is answered with. */
        int status() throws Exception;
    }

    private final RecordedFlows flows = new RecordedFlows();
    private final BlockingQueue<Arrived> arrivals = new LinkedBlockingQueue<>();
    private final List<AutoCloseable> closing = new ArrayList<>();
    private final SelfSignedSslContextSource listener = new SelfSignedSslContextSource();
    private HttpProxyServer proxy;
    private int serverPort;
    /** What the server does with a request for {@code /slow}, once it has read its head. */
    private TestSupport.RawHandler slow = s -> {
        CountDownLatch ended = new CountDownLatch(1);
        arrivals.add(new Arrived(s, ended));
        try {
            while (s.getInputStream().read() >= 0) { }
        } finally {
            ended.countDown();
        }
    };

    @AfterEach
    void tearDown() throws Exception {
        Http3Probe.awaitEnds(false);
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    // ---- the server, the proxy and its clients ------------------------------------------------------

    /** A server that answers {@code /now} with 200 and {@code /fail} with 503, one request a connection. */
    private void server(boolean tls) throws IOException {
        ServerSocket l = tls ? SERVER_TLS.getServerSocketFactory().createServerSocket(0, 50, TestSupport.LOOPBACK)
                : new ServerSocket(0, 50, TestSupport.LOOPBACK);
        closing.add(l);
        serverPort = l.getLocalPort();
        Thread.ofVirtual().start(() -> {
            try {
                while (true) {
                    Socket s = l.accept();
                    closing.add(s);
                    Thread.ofVirtual().start(() -> {
                        try (s) {
                            String head = readUntil(s.getInputStream(), "\r\n\r\n");
                            if (head.contains(" /now ")) write(s.getOutputStream(), OK);
                            else if (head.contains(" /fail ")) write(s.getOutputStream(), FAILED);
                            else if (head.contains(" /slow ")) slow.handle(s);
                        } catch (Exception e) {
                            // the connection's end
                        }
                    });
                }
            } catch (IOException e) {
                // the test's end
            }
        });
    }

    private void start(Client client, int failures, Consumer<HttpProxyServerBootstrap> more) throws Exception {
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).plusActivityTracker(flows)
                .withOutlierDetection(OutlierDetection.builder().consecutive5xx(failures).maxEjectionPercent(100).build());
        if (client == Client.INTERCEPTED) {
            b.withHttp2(true).withManInTheMiddle(new CertificateAuthorityMitmManager(CA, CA.clientContext()));
        } else {
            b.withReverseProxy("http://localhost:" + serverPort);
        }
        if (client == Client.HTTP2) b.withHttp2Cleartext(true);
        if (client == Client.HTTP3) b.withSslContextSource(listener).withHttp3(true);
        more.accept(b);
        proxy = b.start();
        closing.add(proxy::abort);
    }

    private Sent send(Client client, Request request, String path) throws Exception {
        return switch (client) {
            case HTTP1 -> http1(request, path);
            case HTTP2 -> http2(H2StreamClient.cleartext(proxy.getListenAddress(), "localhost"), request, path);
            case INTERCEPTED -> http2(H2StreamClient.intercepted(proxy.getListenAddress(), "localhost:" + serverPort,
                    CA.clientContext()), request, path);
            case HTTP3 -> http3(request, path);
        };
    }

    private Sent http1(Request request, String path) throws Exception {
        InetSocketAddress address = proxy.getListenAddress();
        Socket s = new Socket(address.getAddress(), address.getPort());
        closing.add(s);
        s.setSoTimeout(30_000);
        write(s.getOutputStream(), (request == Request.UNFINISHED_POST ? "POST " : "GET ") + path
                + " HTTP/1.1\r\nHost: localhost\r\n" + switch (request) {
                    case GET -> "\r\n";
                    case UNFINISHED_POST -> "Content-Length: 5\r\n\r\n12";
                    case WEB_SOCKET -> "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
                            + "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
                });
        return new Sent() {
            @Override
            public void leave(Leaves how) throws IOException {
                if (how == Leaves.CANCELS) s.setSoLinger(true, 0);
                s.close();
            }

            @Override
            public int status() throws IOException {
                return Integer.parseInt(readUntil(s.getInputStream(), "\r\n\r\n").split(" ")[1]);
            }
        };
    }

    private Sent http2(H2StreamClient h2, Request request, String path) throws Exception {
        closing.add(h2);
        H2StreamClient.Stream s = switch (request) {
            case GET -> h2.open(h2.request("GET", path), true);
            case UNFINISHED_POST -> h2.open(h2.request("POST", path, "content-length", "5"), false);
            case WEB_SOCKET -> h2.open(h2.webSocket(path), false);
        };
        if (request == Request.UNFINISHED_POST) write(s.out(), "12");
        return new Sent() {
            @Override
            public void leave(Leaves how) throws Exception {
                if (how == Leaves.CANCELS) s.reset(ErrorCode.CANCEL);
                else h2.close();
            }

            @Override
            public int status() throws IOException {
                return s.status();
            }
        };
    }

    private Sent http3(Request request, String path) throws Exception {
        H3TestClient h3 = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort()),
                "localhost", listener.getCertificate());
        closing.add(h3);
        QuicStream s = switch (request) {
            // (Not ended before its answer is waited for: a stream sent whole has nothing left to reset.)
            case GET -> h3.send(h3.head("GET", path, List.of()), false);
            case UNFINISHED_POST -> h3.send(h3.head("POST", path, List.of()), false);
            case WEB_SOCKET -> h3.send(H3TestClient.extendedConnect("websocket", "https", "localhost", path,
                    new io.github.mahmoudimus.http3.HeaderField("sec-websocket-version", "13")), false);
        };
        if (request == Request.UNFINISHED_POST) {
            new Http3FrameWriter(s.getOutputStream()).writeData("12".getBytes(StandardCharsets.US_ASCII), 0, 2);
            s.getOutputStream().flush();
        }
        return new Sent() {
            @Override
            public void leave(Leaves how) throws IOException {
                if (how == Leaves.CLOSES) {
                    h3.close();
                    return;
                }
                s.stopSending(Http3ErrorCode.H3_REQUEST_CANCELLED.code());
                s.reset(Http3ErrorCode.H3_REQUEST_CANCELLED.code());
            }

            @Override
            public int status() throws IOException {
                if (request == Request.GET) H3TestClient.end(s);
                return h3.readResponse(s).status();
            }
        };
    }

    private Arrived arrival() throws InterruptedException {
        Arrived a = arrivals.poll(30, TimeUnit.SECONDS);
        assertNotNull(a, "no request at the server");
        return a;
    }

    /** The exchange of {@code path} is over: whatever it told outlier detection, it has. */
    private FlowRecord over(String path) {
        return flows.await(path, r -> r.request() != null && r.request().uri().endsWith(path));
    }

    private boolean ejected() {
        return OutlierDetectionProbe.ejected(proxy, null, "localhost:" + serverPort);
    }

    private int answered(Client client, String path) throws Exception {
        return send(client, Request.GET, path).status();
    }

    // ---- the client leaves ----------------------------------------------------------------------------

    static Stream<Arguments> leaving() {
        List<Arguments> all = new ArrayList<>();
        for (Client c : Client.values()) {
            for (Request r : Request.values()) {
                for (Leaves l : Leaves.values()) all.add(Arguments.of(c, r, l));
            }
        }
        return all.stream();
    }

    @ParameterizedTest
    @MethodSource("leaving")
    void aClientThatLeavesIsNoFailureOfTheServers(Client client, Request request, Leaves how) throws Exception {
        server(client == Client.INTERCEPTED);
        start(client, 1, b -> { });
        Sent sent = send(client, request, "/slow");
        Arrived a = arrival();
        sent.leave(how);
        assertTrue(a.ended.await(30, TimeUnit.SECONDS), "the request to the server goes on");
        over("/slow");
        assertFalse(ejected(), "the server's fault");
        assertEquals(200, answered(client, "/now"));
    }

    /** Nor a success: a failure before it and one after it are two in a row. */
    @ParameterizedTest
    @EnumSource(Client.class)
    void norASuccess(Client client) throws Exception {
        server(client == Client.INTERCEPTED);
        start(client, 2, b -> { });
        assertEquals(503, answered(client, "/fail"));
        Sent sent = send(client, Request.GET, "/slow");
        Arrived a = arrival();
        sent.leave(Leaves.CANCELS);
        assertTrue(a.ended.await(30, TimeUnit.SECONDS), "the request to the server goes on");
        over("/slow");
        assertFalse(ejected(), "after one failure");
        assertEquals(503, answered(client, "/fail"));
        assertTrue(ejected(), "after two");
    }

    /** As with one to an HTTP/1.1 server, whose connection the proxy closes: here the stream is reset. */
    @ParameterizedTest
    @EnumSource(value = Client.class, names = {"HTTP1", "HTTP2", "HTTP3"})
    void aClientThatLeavesAnHttp2ServersStream(Client client) throws Exception {
        CountDownLatch arrived = new CountDownLatch(1);
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        H2TestOrigin server = new H2TestOrigin(null, options, s -> arrived.countDown());
        closing.add(server);
        serverPort = server.port();
        start(client, 1, b -> b.withReverseProxy("h2c://localhost:" + serverPort));
        Sent sent = send(client, Request.GET, "/slow");
        assertTrue(arrived.await(30, TimeUnit.SECONDS));
        sent.leave(Leaves.CANCELS);
        over("/slow");
        assertFalse(ejected(), "the server's fault");
    }

    // ---- the proxy ends it, for the client's side -----------------------------------------------------

    /** The {@code drain_timeout} of the client's connection. */
    @ParameterizedTest
    @EnumSource(Client.class)
    void aClientTheProxyDrainsIsNoFailureOfTheServers(Client client) throws Exception {
        server(client == Client.INTERCEPTED);
        start(client, 1, b -> { });
        send(client, Request.GET, "/slow");
        Arrived a = arrival();
        ClientWatchProbe.drainTimeout(proxy);
        assertTrue(a.ended.await(30, TimeUnit.SECONDS), "the request to the server goes on");
        over("/slow");
        assertFalse(ejected(), "the server's fault");
        assertEquals(200, answered(client, "/now"));
    }

    /** The same while the proxy's TLS handshake with the server, which the client's ClientHello began, waits. */
    @Test
    void norIsOneDrainedDuringTheServersHandshake() throws Exception {
        CountDownLatch hello = new CountDownLatch(1);
        CountDownLatch ended = new CountDownLatch(1);
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            try {
                if (s.getInputStream().read() >= 0) hello.countDown();
                while (s.getInputStream().read() >= 0) { }
            } finally {
                ended.countDown();
            }
        });
        closing.add(server);
        serverPort = server.port();
        start(Client.INTERCEPTED, 1, b -> { });
        InetSocketAddress address = proxy.getListenAddress();
        Socket s = new Socket(address.getAddress(), address.getPort());
        closing.add(s);
        write(s.getOutputStream(), "CONNECT localhost:" + serverPort + " HTTP/1.1\r\n\r\n");
        assertTrue(readUntil(s.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
        SSLSocket tls = (SSLSocket) CA.clientContext().getSocketFactory().createSocket(s, "localhost", serverPort, true);
        Thread.ofVirtual().start(() -> {
            try {
                tls.startHandshake();
            } catch (IOException e) {
                // the proxy's end of it
            }
        });
        assertTrue(hello.await(30, TimeUnit.SECONDS), "no ClientHello at the server");
        ClientWatchProbe.drainTimeout(proxy);
        assertTrue(ended.await(30, TimeUnit.SECONDS), "the handshake goes on");
        flows.await("the CONNECT", r -> r.request() != null && r.request().method().name().equals("CONNECT"));
        assertFalse(ejected(), "the server's fault");
    }

    /** {@code max_stream_duration}, before the response: a {@code 408}. */
    @ParameterizedTest
    @EnumSource(Client.class)
    void norIsOneOverItsMaxStreamDuration(Client client) throws Exception {
        server(client == Client.INTERCEPTED);
        start(client, 1, b -> b.withMaxStreamDuration(Duration.ofSeconds(1)));
        assertEquals(408, answered(client, "/slow"));
        over("/slow");
        assertFalse(ejected(), "the server's fault");
    }

    /** {@code request_timeout}: the client does not send its body in time. */
    @ParameterizedTest
    @EnumSource(Client.class)
    void norIsOneWhoseRequestTakesTooLong(Client client) throws Exception {
        server(client == Client.INTERCEPTED);
        start(client, 1, b -> b.withRequestTimeout(Duration.ofSeconds(1)));
        assertEquals(408, send(client, Request.UNFINISHED_POST, "/slow").status());
        over("/slow");
        assertFalse(ejected(), "the server's fault");
    }

    // ---- the server fails -------------------------------------------------------------------------------

    private enum Fault { STATUS_503, CLOSES, RESETS, TIMES_OUT, TIMES_OUT_PER_TRY, REFUSES }

    static Stream<Arguments> failing() {
        List<Arguments> all = new ArrayList<>();
        for (Client c : List.of(Client.HTTP1, Client.HTTP2, Client.HTTP3)) {
            for (Fault f : Fault.values()) all.add(Arguments.of(c, f));
        }
        return all.stream();
    }

    /** A client that stays: whatever the server does wrong ejects it, a server that never answers too. */
    @ParameterizedTest
    @MethodSource("failing")
    void aFailureOfTheServersStillCounts(Client client, Fault fault) throws Exception {
        if (fault == Fault.REFUSES) {
            Socket refusing = TestSupport.refusingPort();
            closing.add(refusing);
            serverPort = refusing.getLocalPort();
        } else {
            server(false);
        }
        switch (fault) {
            case CLOSES -> slow = s -> { };
            case RESETS -> slow = s -> s.setSoLinger(true, 0);
            default -> { }
        }
        start(client, 1, b -> {
            // (An HTTP/3 client agrees on this one for its connection, which is not to end first.)
            if (fault == Fault.TIMES_OUT) b.withIdleConnectionTimeout(Duration.ofSeconds(3));
            if (fault == Fault.TIMES_OUT_PER_TRY) {
                b.withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.RESET).numRetries(0)
                        .perTryTimeout(Duration.ofMillis(300)).build());
            }
        });
        if (fault == Fault.TIMES_OUT) proxy.setIdleConnectionTimeout(Duration.ofSeconds(1)); // (the server's from now on)
        // (The timeout of a try is only for a request that could go again: not for one taken to have a body, its end being late.)
        if (fault == Fault.TIMES_OUT_PER_TRY) Http3Probe.awaitEnds(true);
        assertEquals(switch (fault) {
            case STATUS_503 -> 503;
            case TIMES_OUT, TIMES_OUT_PER_TRY -> 504;
            default -> 502;
        }, answered(client, fault == Fault.STATUS_503 ? "/fail" : "/slow"));
        assertTrue(ejected(), "not counted");
        assertEquals(503, answered(client, "/now"));
    }
}
