package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import io.github.mahmoudimus.http2.ErrorCode;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Predicate;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.impl.TrackedBytesProbe;
import org.microproxy.tls.CertificateAuthority;

/**
 * The activity trackers' bytes of an HTTP/2 or HTTP/3 client connection are each stream's, with
 * the stream's own user, and the rest the connection's: per stream, the frames of its exchange
 * (HEADERS with their CONTINUATIONs, DATA, the client's RST_STREAM), reported before its {@code
 * flowEnded}; the connection's, the preface, SETTINGS, PING, GOAWAY, WINDOW_UPDATE, extension
 * frames, the RST_STREAM the proxy sends, and frames of a stream whose exchange has ended. Per
 * stream and per connection they add up to what went over the socket.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class StreamBytesTest {

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final HttpServer origin = TestSupport.origin(TestSupport.echo());
    private final String authority = "127.0.0.1:" + origin.getAddress().getPort();

    @AfterEach
    void tearDown() {
        proxies.close();
        origin.stop(0);
    }

    private static String basic(String user) {
        return "Basic " + Base64.getEncoder().encodeToString((user + ":" + user + "-pw").getBytes(StandardCharsets.UTF_8));
    }

    private HttpProxyServerBootstrap authenticating(ActivityTracker tracker) {
        return TestBootstrap.bootstrap().withHttp2Cleartext(true)
                .withProxyAuthenticator((user, password) -> password.equals(user + "-pw"))
                .plusActivityTracker(tracker);
    }

    @Test
    void anHttp2ClientsBytesAreEachStreamsUsersAndTheRestTheConnections() throws Exception {
        perStreamTotals(false);
    }

    @Test
    void anHttp2ClientsBytesOverTlsAreEachStreamsUsersAndTheRestTheConnections() throws Exception {
        perStreamTotals(true);
    }

    private void perStreamTotals(boolean tls) throws Exception {
        Recorder recorder = new Recorder();
        CertificateAuthority ca = tls ? CertificateAuthority.generate("Stream Bytes CA") : null;
        HttpProxyServerBootstrap bootstrap = authenticating(recorder);
        if (tls) bootstrap.withSslContextSource(() -> ca.serverContext("localhost", "127.0.0.1"));
        HttpProxyServer proxy = proxies.start(bootstrap);
        Tap tap = tls ? Tap.client(tlsH2(proxy.getListenAddress(), ca)) : Tap.client(proxy.getListenAddress());
        String[] users = {"alice", "bob", "alice"};
        long late;
        try (H2TestClient c = H2TestClient.cleartextOver(tap, authority).handshake()) {
            for (int i = 0; i < users.length; i++) {
                int id = 2 * i + 1;
                c.get(id, "/" + i, "proxy-authorization", basic(users[i]));
                assertEquals(200, c.response(id).status());
                recorder.awaitEnded(id);
            }
            // A stream's WINDOW_UPDATE and an extension frame on it are the connection's.
            c.headers(7, c.request("POST", "/up", "proxy-authorization", basic("bob")), false);
            tap.inject(frame(0x8, 0, 7, new byte[] {0, 0, 0x10, 0}));
            tap.inject(frame(0xee, 0, 7, new byte[5]));
            c.data(7, "body".getBytes(StandardCharsets.UTF_8), true);
            assertEquals(200, c.response(7).status());
            recorder.awaitEnded(7);
            // Refused before its body: the proxy answers, then resets the stream, which is the connection's.
            c.headers(9, c.request("POST", "/refused", "proxy-authorization", basic("mallory") + "x"), false);
            assertEquals(407, c.response(9).status());
            recorder.awaitEnded(9);
            // A frame of a stream whose exchange has ended is the connection's.
            late = tap.up.total();
            c.rst(1, ErrorCode.CANCEL);
            late = tap.up.total() - late;
            c.ping(42);
            c.awaitFrame(f -> f instanceof io.github.mahmoudimus.http2.Frame.Ping p && p.ack());
            tap.inject(frame(0x7, 0, 0, new byte[8]));
            tap.drain();
        }
        assertEquals(1, tap.down.rsts(9), "the proxy reset stream 9");
        Map<Integer, String> userOf = Map.of(1, "alice", 3, "bob", 5, "alice", 7, "bob");
        long[] totals = {tap.up.total(), tap.down.total()};
        TestSupport.eventually("every byte reported",
                () -> recorder.total(true) == totals[0] && recorder.total(false) == totals[1]);
        for (int id : List.of(1, 3, 5, 7, 9)) {
            long expectedUp = tap.up.stream(id) - (id == 1 ? late : 0);
            assertEquals(expectedUp, recorder.stream(id, true), "received on stream " + id);
            assertEquals(tap.down.stream(id), recorder.stream(id, false), "sent on stream " + id);
            if (userOf.containsKey(id)) assertEquals(Set.of(userOf.get(id)), recorder.users(id), "the user of stream " + id);
        }
        assertEquals(tap.up.connection() + late, recorder.connection(true), "received on the connection");
        assertEquals(tap.down.connection(), recorder.connection(false), "sent on the connection");
        TestSupport.eventually("the connection's end", () -> recorder.disconnectedCount() == 1);
        assertEquals(List.of(), recorder.afterEnd(), "bytes of a stream after its flowEnded, or of the connection after its end");
        // (Each stream authenticated on its own: the connection's bytes, an ended stream's late ones
        // included, are no one's, not the last user's accepted.)
        assertEquals(Set.of("null"), recorder.connectionUsers());
    }

    /**
     * A stream's opening HEADERS are its own even when its exchange ends before the frame that
     * opened it has been acted on to the end: they are counted before it starts.
     */
    @Test
    @Timeout(60)
    void anOpeningHeadersIsItsStreamsWhenItsExchangeEndsFirst() throws Exception {
        Recorder recorder = new Recorder();
        HttpProxyServer proxy = proxies.start(authenticating(recorder));
        AtomicBoolean once = new AtomicBoolean();
        // (The reading thread waits, once stream 1 is open, until its exchange has ended.)
        TrackedBytesProbe.onDispatched(id -> {
            if (id != 1 || !once.compareAndSet(false, true)) return;
            try {
                recorder.awaitEnded(1);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        Tap tap = Tap.client(proxy.getListenAddress());
        try (H2TestClient c = H2TestClient.cleartextOver(tap, authority).handshake()) {
            c.get(1, "/opening", "proxy-authorization", basic("alice"));
            assertEquals(200, c.response(1).status());
            recorder.awaitEnded(1);
            c.ping(7);
            c.awaitFrame(f -> f instanceof io.github.mahmoudimus.http2.Frame.Ping p && p.ack());
            tap.inject(frame(0x7, 0, 0, new byte[8]));
            tap.drain();
        } finally {
            TrackedBytesProbe.onDispatched(null);
        }
        long[] totals = {tap.up.total(), tap.down.total()};
        TestSupport.eventually("every byte reported",
                () -> recorder.total(true) == totals[0] && recorder.total(false) == totals[1]);
        assertEquals(tap.up.stream(1), recorder.stream(1, true), "received on stream 1, its HEADERS included");
        assertEquals(tap.up.connection(), recorder.connection(true), "received on the connection");
        assertEquals(List.of(), recorder.afterEnd(), "bytes of a stream after its flowEnded");
    }

    /**
     * Extension frames a frame interceptor adds after a stream's HEADERS or DATA are the
     * connection's, as the extension frames a peer sends are: the stream's bytes are its own frames.
     */
    @Test
    void extensionFramesAnInterceptorAddsAreTheConnections() throws Exception {
        Recorder recorder = new Recorder();
        org.microproxy.frames.FrameInterceptor adding = (f, d, ctx) -> {
            if (d == org.microproxy.frames.FrameDirection.TO_CLIENT
                    && (f instanceof org.microproxy.frames.Http2Frame.Headers || f instanceof org.microproxy.frames.Http2Frame.Data)) {
                int stream = ((org.microproxy.frames.Http2Frame) f).streamId();
                // (Larger than the proxy's buffer: part of it goes out before all of it was written.)
                ctx.send(new org.microproxy.frames.Http2Frame.Unknown(0xee, 0, 0, new byte[16_376]));
                ctx.send(new org.microproxy.frames.Http2Frame.Unknown(0xef, 0, stream, new byte[5]));
            }
            return f;
        };
        HttpProxyServer proxy = proxies.start(authenticating(recorder).withFrameInterceptor(adding));
        Tap tap = Tap.client(proxy.getListenAddress());
        try (H2TestClient c = H2TestClient.cleartextOver(tap, authority).handshake()) {
            c.headers(1, c.request("POST", "/ext", "proxy-authorization", basic("alice")), false);
            c.data(1, "body".getBytes(StandardCharsets.UTF_8), true);
            assertEquals(200, c.response(1).status());
            recorder.awaitEnded(1);
            c.ping(9);
            c.awaitFrame(f -> f instanceof io.github.mahmoudimus.http2.Frame.Ping p && p.ack());
            tap.inject(frame(0x7, 0, 0, new byte[8]));
            tap.drain();
        }
        long[] totals = {tap.up.total(), tap.down.total()};
        TestSupport.eventually("every byte reported",
                () -> recorder.total(true) == totals[0] && recorder.total(false) == totals[1]);
        assertTrue(tap.down.connection() > 2 * 16_376, "the frames were added");
        assertEquals(tap.down.stream(1), recorder.stream(1, false), "sent on stream 1: its own frames");
        assertEquals(tap.down.connection(), recorder.connection(false), "sent on the connection, the extension frames included");
    }

    /** A TLS connection to the proxy's listener that negotiated {@code h2}. */
    private static Socket tlsH2(InetSocketAddress proxy, CertificateAuthority ca) throws Exception {
        javax.net.ssl.SSLSocket socket = (javax.net.ssl.SSLSocket) ca.clientContext().getSocketFactory()
                .createSocket(proxy.getAddress(), proxy.getPort());
        socket.setSoTimeout(10_000);
        javax.net.ssl.SSLParameters params = socket.getSSLParameters();
        params.setApplicationProtocols(new String[] {"h2"});
        socket.setSSLParameters(params);
        socket.startHandshake();
        assertEquals("h2", socket.getApplicationProtocol());
        return socket;
    }

    /**
     * An HTTP/2 connection to a server: each exchange's HEADERS and DATA are its server context's
     * (and the server's RST_STREAM), the rest the context of the exchange that opened the
     * connection; together, what went over the server's socket, an extension frame from the server
     * included.
     */
    @Test
    void anHttp2ServersBytesAreEachExchangesAndTheRestTheConnections() throws Exception {
        ServerRecorder recorder = new ServerRecorder();
        Map<String, Integer> streamOf = new java.util.concurrent.ConcurrentHashMap<>();
        List<Tap> taps = new java.util.concurrent.CopyOnWriteArrayList<>();
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        H2TestOrigin origin = new H2TestOrigin(options, stream -> {
            String path = stream.headers.stream().filter(f -> f.name().equals(":path")).findFirst().orElseThrow().value();
            streamOf.put(path, stream.id);
            if (path.equals("/ext")) stream.conn.write(() -> taps.getFirst().inject(frame(0xee, 0, stream.id, new byte[7])));
            stream.respond(200, false, "content-type", "text/plain");
            stream.data(("answer to " + path).getBytes(StandardCharsets.UTF_8), true);
        });
        try (java.net.ServerSocket listener = new java.net.ServerSocket(0, 50, TestSupport.LOOPBACK)) {
            Thread.ofVirtual().start(() -> {
                while (!listener.isClosed()) {
                    try {
                        Tap tap = Tap.server(listener.accept());
                        taps.add(tap);
                        origin.serve(tap);
                    } catch (IOException e) {
                        return;
                    }
                }
            });
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withHttp2Cleartext(true)
                    .withReverseProxy("h2c://127.0.0.1:" + listener.getLocalPort()).plusActivityTracker(recorder));
            List<String> paths = List.of("/first", "/ext", "/third");
            try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), "client.test").handshake()) {
                for (int i = 0; i < paths.size(); i++) {
                    int id = 2 * i + 1;
                    c.get(id, paths.get(i));
                    H2TestClient.Response response = c.response(id);
                    assertEquals(200, response.status());
                    assertEquals("answer to " + paths.get(i), new String(response.body(), StandardCharsets.UTF_8));
                }
                // (Checked with the client connected: when it leaves, the server connection's GOAWAY follows.)
                assertEquals(1, taps.size(), "one connection to the server");
                Tap tap = taps.getFirst();
                java.util.function.BooleanSupplier agree = () -> {
                    for (boolean received : new boolean[] {true, false}) {
                        Tally tally = received ? tap.up : tap.down;
                        if (recorder.total(received) != tally.total()) return false;
                        for (String path : paths) {
                            if (recorder.of(path, received) != tally.stream(streamOf.get(path))) return false;
                        }
                        if (recorder.connection(received) != tally.connection()) return false;
                    }
                    return true;
                };
                TestSupport.eventually("every byte reported, each exchange's its own", agree);
                assertEquals(tap.up.total(), recorder.total(true), "received in all");
                assertTrue(tap.up.connection() >= 9 + 7, "the extension frame is the connection's");
                assertEquals(tap.up.connection(), recorder.connection(true));
                assertEquals(List.of(), recorder.afterEnd(), "bytes on an exchange's context after its flowEnded");
                assertEquals(Set.of("null"), recorder.connectionUsers(), "no client's user on the connection's own");
            }
        } finally {
            origin.close();
        }
    }

    /**
     * The byte reports of one stream in order, sent ones negative; {@code answered} opens with the
     * {@code reads}th received one. Its writer is held until then ({@link TrackedBytesProbe#onWrote}).
     */
    private static class Order implements ActivityTracker {
        private final int id;
        private final CountDownLatch answered;
        private final List<Integer> reports = Collections.synchronizedList(new ArrayList<>());
        private final CountDownLatch warm = new CountDownLatch(1);
        private final CountDownLatch ended = new CountDownLatch(1);

        Order(int id, int reads) {
            this.id = id;
            answered = new CountDownLatch(reads);
        }

        final void add(FlowContext flow, int n) {
            if (flow.getConnectionId() == 0 || flow.getStreamId() != id) return;
            reports.add(n);
            if (n > 0) answered.countDown();
        }

        /**
         * Holds each write of the stream to the servers, or to the clients, until the answer was
         * reported, but for the first {@code but}. Not for ever, so that a failure is one.
         */
        void holdWrites(boolean upstream, int but) {
            AtomicInteger left = new AtomicInteger(but);
            TrackedBytesProbe.onWrote(upstream, stream -> {
                if (stream != id || left.getAndDecrement() > 0) return;
                try {
                    TestSupport.await(answered, 20, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            });
        }

        @Override
        public void flowEnded(FlowRecord record) {
            (record.context().getStreamId() == id ? ended : warm).countDown();
        }
    }

    /** A server's answer is reported after the request, though the request's writer has not come to report it. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aServersAnswerIsReportedAfterWhatItAnswers(boolean body) throws Exception {
        Order order = new Order(3, 1) {
            @Override
            public void bytesReceivedFromServer(FullFlowContext flow, int n) {
                add(flow.getClientContext(), n);
            }

            @Override
            public void bytesSentToServer(FullFlowContext flow, int n) {
                add(flow.getClientContext(), -n);
            }
        };
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        // (It answers the first DATA frame. The first two pieces of the body, 4 KB and the rest of a frame, wait in the proxy's
        // buffer; the third is as large as that, so all of them go out before any flush.)
        try (H2TestOrigin origin = new H2TestOrigin(null, options, stream -> {
            if (stream.header(":method").equals("POST")) stream.read();
            stream.respond(200, false);
            stream.readBody();
            stream.data("ok".getBytes(StandardCharsets.UTF_8), true);
        })) {
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withHttp2Cleartext(true)
                    .withReverseProxy("h2c://127.0.0.1:" + origin.port()).plusActivityTracker(order));
            try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), "client.test").handshake()) {
                c.get(1, "/");
                assertEquals(200, c.response(1).status());
                order.warm.await();
                order.holdWrites(true, body ? 3 : 0);
                if (body) {
                    c.headers(3, c.request("POST", "/"), false);
                    c.data(3, new byte[16_384], false);
                    c.data(3, new byte[16_384], false);
                    c.data(3, new byte[10], true);
                } else {
                    c.get(3, "/");
                }
                assertEquals(200, c.response(3).status());
                order.ended.await();
                int sent = 0;
                for (int n : order.reports) {
                    if (n > 0) break;
                    sent -= n;
                }
                assertTrue(sent >= (body ? 9 + 16_384 : 9), "sent before the answer: " + order.reports);
            }
        } finally {
            TrackedBytesProbe.onWrote(true, null);
        }
    }

    /** A client's DATA sent once it had the response's head is reported after that head. */
    @Test
    void aClientsAnswerIsReportedAfterWhatItAnswers() throws Exception {
        Order order = new Order(3, 2) {
            @Override
            public void bytesReceivedFromClient(FlowContext flow, int n) {
                add(flow, n);
            }

            @Override
            public void bytesSentToClient(FlowContext flow, int n) {
                add(flow, -n);
            }
        };
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        try (H2TestOrigin origin = new H2TestOrigin(null, options, stream -> {
            stream.respond(200, false);
            stream.readBody();
            stream.data("ok".getBytes(StandardCharsets.UTF_8), true);
        })) {
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withHttp2Cleartext(true)
                    .withReverseProxy("h2c://127.0.0.1:" + origin.port()).plusActivityTracker(order));
            try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), "client.test").handshake()) {
                c.get(1, "/");
                assertEquals(200, c.response(1).status());
                order.warm.await();
                order.holdWrites(false, 0);
                c.headers(3, c.request("POST", "/"), false);
                c.awaitFrame(f -> f instanceof io.github.mahmoudimus.http2.Frame.Headers && f.streamId() == 3);
                c.data(3, new byte[10], true);
                order.ended.await();
                assertEquals(List.of(1, -1, 1), order.reports.stream().map(Integer::signum).limit(3).toList(),
                        "the request's head, the response's, the DATA: " + order.reports);
            }
        } finally {
            TrackedBytesProbe.onWrote(false, null);
        }
    }

    /** A frame of a server's that fails to decode is reported before the RST_STREAM that answers it. */
    @Test
    void aServersMalformedFrameIsReportedBeforeTheResetThatAnswersIt() throws Exception {
        List<Integer> reports = Collections.synchronizedList(new ArrayList<>());
        CountDownLatch reset = new CountDownLatch(1);
        AtomicBoolean malformed = new AtomicBoolean();
        ActivityTracker tracker = new ActivityTracker() {
            @Override
            public void bytesReceivedFromServer(FullFlowContext flow, int n) {
                if (flow.getClientContext().getConnectionId() == 0 && malformed.get()) reports.add(n);
            }

            @Override
            public void bytesSentToServer(FullFlowContext flow, int n) {
                // (A RST_STREAM is 13 bytes long; the SETTINGS' acknowledgement, which may come late, 9.)
                if (flow.getClientContext().getConnectionId() != 0 || !malformed.get() || n != 13) return;
                reports.add(-n);
                reset.countDown();
            }
        };
        List<Tap> taps = new java.util.concurrent.CopyOnWriteArrayList<>();
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        try (java.net.ServerSocket listener = new java.net.ServerSocket(0, 50, TestSupport.LOOPBACK);
                H2TestOrigin origin = new H2TestOrigin(options, stream -> {
                    malformed.set(true);
                    // PRIORITY of a stream that depends on itself: a stream error.
                    stream.conn.write(() -> taps.getFirst().inject(
                            frame(0x2, 0, stream.id, new byte[] {0, 0, 0, (byte) stream.id, 15})));
                })) {
            Thread.ofVirtual().start(() -> {
                try {
                    Tap tap = Tap.server(listener.accept());
                    taps.add(tap);
                    origin.serve(tap);
                } catch (IOException e) {
                    // the test is over
                }
            });
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withHttp2Cleartext(true)
                    .withReverseProxy("h2c://127.0.0.1:" + listener.getLocalPort()).plusActivityTracker(tracker));
            try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), "client.test").handshake()) {
                c.get(1, "/");
                assertEquals(502, c.response(1).status());
                reset.await();
                assertEquals(List.of(9 + 5, -13), reports.stream().filter(n -> n == 14 || n < 0).toList(), "of " + reports);
            }
        }
    }

    /**
     * An HTTP/2 connection to a server that fails (a preface that is no SETTINGS, a frame cut
     * short) reports every byte it read: the server's bytes, all of them the connection's.
     */
    @Test
    void anHttp2ServerConnectionThatFailsReportsWhatItRead() throws Exception {
        byte[] settings = frame(0x4, 0, 0, new byte[0]);
        byte[] ping = frame(0x6, 0, 0, new byte[8]);
        byte[] cutShort = java.util.Arrays.copyOf(frame(0x1, 0x4, 1, new byte[20]), 14);
        for (byte[] answer : List.of(ping, concat(settings, cutShort))) {
            ServerRecorder recorder = new ServerRecorder();
            try (java.net.ServerSocket listener = new java.net.ServerSocket(0, 50, TestSupport.LOOPBACK)) {
                Thread.ofVirtual().start(() -> {
                    try (Socket s = listener.accept()) {
                        // (Once the request is there: one not sent when its connection ends goes on another.)
                        if (answer != ping) awaitRequest(s, settings);
                        s.getOutputStream().write(answer == ping ? ping : cutShort);
                        s.getOutputStream().flush();
                        // (Its half closed, the rest read: no reset takes what it wrote from the proxy.)
                        s.shutdownOutput();
                        s.getInputStream().transferTo(java.io.OutputStream.nullOutputStream());
                    } catch (IOException e) {
                        // the proxy closed
                    }
                });
                HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                        .withReverseProxy("h2c://127.0.0.1:" + listener.getLocalPort()).plusActivityTracker(recorder));
                String response = TestSupport.rawExchange(proxy.getListenAddress(),
                        "GET / HTTP/1.1\r\nHost: client.test\r\nConnection: close\r\n\r\n");
                assertTrue(response.startsWith("HTTP/1.1 502"), response);
                TestSupport.eventually("the " + answer.length + " bytes the server wrote reported",
                        () -> recorder.total(true) == answer.length);
                assertEquals(answer.length, recorder.connection(true), "all the connection's");
            }
        }
    }

    /** Sends {@code settings}, and reads the client's frames up to its request. */
    private static void awaitRequest(Socket s, byte[] settings) throws IOException {
        s.getOutputStream().write(settings);
        s.getOutputStream().flush();
        s.getInputStream().readNBytes(24); // the preface
        io.github.mahmoudimus.http2.FrameReader reader = new io.github.mahmoudimus.http2.FrameReader(s.getInputStream());
        io.github.mahmoudimus.http2.Frame f;
        do {
            f = reader.readFrame();
            if (f == null) throw new java.io.EOFException("no request");
        } while (!(f instanceof io.github.mahmoudimus.http2.Frame.Headers));
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] c = java.util.Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, c, a.length, b.length);
        return c;
    }

    /**
     * A session's bytes (a {@code CONNECT} stream the proxy serves itself, here plain HTTP inside
     * it) stay its stream's user's after its {@code CONNECT} is recorded and another user is
     * accepted on the connection.
     */
    @Test
    void aSessionsBytesStayItsUsersAfterAnotherIsAccepted() throws Exception {
        Recorder recorder = new Recorder();
        CertificateAuthority ca = CertificateAuthority.generate("Stream Bytes MITM CA");
        HttpProxyServer proxy = proxies.start(authenticating(recorder)
                .withManInTheMiddle(new org.microproxy.tls.CertificateAuthorityMitmManager(ca)));
        Tap tap = Tap.client(proxy.getListenAddress());
        try (H2TestClient c = H2TestClient.cleartextOver(tap, authority).handshake()) {
            c.headers(1, List.of(new io.github.mahmoudimus.http2.HeaderField(":method", "CONNECT"),
                    new io.github.mahmoudimus.http2.HeaderField(":authority", authority),
                    new io.github.mahmoudimus.http2.HeaderField("proxy-authorization", basic("alice"))), false);
            c.awaitFrame(f -> f instanceof io.github.mahmoudimus.http2.Frame.Headers h && h.streamId() == 1);
            // The session starts with its first request; the second comes after another user is accepted.
            sessionRequest(c, "/first");
            c.get(3, "/bob", "proxy-authorization", basic("bob"));
            assertEquals(200, c.response(3).status());
            recorder.awaitEnded(3);
            sessionRequest(c, "/second");
            TestSupport.eventually("the session's bytes reported", () -> recorder.stream(1, true) == tap.up.stream(1)
                    && recorder.stream(1, false) == tap.down.stream(1));
            assertEquals(Set.of("alice"), recorder.users(1), "the session's user");
        }
    }

    /**
     * Sends a request in the session on stream 1, and reads its whole answer: its body may come in a
     * DATA frame of its own, which the next request's answer would otherwise start with.
     */
    private void sessionRequest(H2TestClient c, String path) throws IOException {
        c.data(1, ("GET " + path + " HTTP/1.1\r\nHost: " + authority + "\r\n\r\n").getBytes(StandardCharsets.UTF_8), false);
        StringBuilder answer = new StringBuilder();
        while (answer.length() < answerLength(answer.toString())) {
            answer.append(new String(((io.github.mahmoudimus.http2.Frame.Data) c.awaitFrame(
                    f -> f instanceof io.github.mahmoudimus.http2.Frame.Data d && d.streamId() == 1)).data(),
                    StandardCharsets.ISO_8859_1));
        }
        assertEquals(answerLength(answer.toString()), answer.length(), answer.toString());
        assertTrue(answer.toString().startsWith("HTTP/1.1 200"), answer.toString());
    }

    /** {@return the length of {@code answer} by its Content-Length, or more than any while its head is not complete} */
    private static int answerLength(String answer) {
        int end = answer.indexOf("\r\n\r\n");
        if (end < 0) return Integer.MAX_VALUE;
        java.util.regex.Matcher length = java.util.regex.Pattern.compile("(?i)\r\ncontent-length: *(\\d+)\r\n")
                .matcher(answer.substring(0, end + 2));
        assertTrue(length.find(), answer);
        return end + 4 + Integer.parseInt(length.group(1));
    }

    /**
     * A tracker that blocks on one exchange's bytes to an HTTP/2 server holds up no other
     * exchange's request on that connection (no tracker runs under its write lock), and an
     * exchange's bytes to the server are all reported before its {@code flowEnded}.
     */
    @Test
    void aTrackerThatBlocksOnAServersBytesHoldsUpNoOtherExchange() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch blocked = new CountDownLatch(1);
        ServerRecorder recorder = new ServerRecorder() {
            @Override
            public void bytesSentToServer(FullFlowContext flow, int n) {
                if (flow.getClientContext().getStreamId() == 3 && blocked.getCount() > 0) {
                    blocked.countDown();
                    try {
                        release.await();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
                super.bytesSentToServer(flow, n);
            }
        };
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        H2TestOrigin origin = new H2TestOrigin(null, options, stream -> {
            stream.respond(200, false, "content-type", "text/plain");
            stream.data("answer".getBytes(StandardCharsets.UTF_8), true);
        });
        try {
            HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withHttp2Cleartext(true)
                    .withReverseProxy("h2c://127.0.0.1:" + origin.port()).plusActivityTracker(recorder));
            try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), "client.test").handshake()) {
                c.get(1, "/first");
                assertEquals(200, c.response(1).status());
                c.get(3, "/blocked");
                assertTrue(blocked.await(30, TimeUnit.SECONDS), "the tracker blocked");
                c.get(5, "/other");
                assertEquals(200, c.response(5).status(), "another exchange's answer");
                release.countDown();
                assertEquals(200, c.response(3).status());
                recorder.awaitEnded(5);
                recorder.awaitEnded(3);
            }
            assertEquals(List.of(), recorder.afterEnd(), "bytes of an exchange after its flowEnded");
        } finally {
            release.countDown();
            origin.close();
        }
    }

    /** A tracker that blocks in a stream's callback holds up no other stream's response. */
    @Test
    void aTrackerThatBlocksHoldsUpNoOtherStream() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch blocked = new CountDownLatch(1);
        AtomicBoolean once = new AtomicBoolean();
        ActivityTracker blocking = new ActivityTracker() {
            @Override
            public void bytesSentToClient(FlowContext flow, int n) {
                if (flow.getStreamId() == 1 && once.compareAndSet(false, true)) {
                    blocked.countDown();
                    try {
                        release.await();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
            }
        };
        HttpProxyServer proxy = proxies.start(
                TestBootstrap.bootstrap().withHttp2Cleartext(true).plusActivityTracker(blocking));
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), authority).handshake()) {
            c.get(1, "/one");
            assertTrue(blocked.await(30, TimeUnit.SECONDS), "the tracker blocked");
            c.get(3, "/three");
            assertEquals(200, c.response(3).status());
            release.countDown();
            assertEquals(200, c.response(1).status());
        } finally {
            release.countDown();
        }
    }

    /**
     * A tracker that blocks in one stream's callback until another stream has ended holds up
     * neither: the other stream's end waits for no report of the first one's.
     */
    @Test
    @Timeout(30)
    void aTrackerThatWaitsForAnotherStreamsEndHoldsUpNeither() throws Exception {
        CountDownLatch blocked = new CountDownLatch(1);
        CountDownLatch otherEnded = new CountDownLatch(1);
        AtomicBoolean once = new AtomicBoolean();
        ActivityTracker waiting = new ActivityTracker() {
            @Override
            public void bytesSentToClient(FlowContext flow, int n) {
                if (flow.getStreamId() == 1 && once.compareAndSet(false, true)) {
                    blocked.countDown();
                    try {
                        otherEnded.await();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
            }

            @Override
            public void flowEnded(FlowRecord record) {
                if (record.context().getStreamId() == 3) otherEnded.countDown();
            }
        };
        HttpProxyServer proxy = proxies.start(
                TestBootstrap.bootstrap().withHttp2Cleartext(true).plusActivityTracker(waiting));
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), authority).handshake()) {
            c.get(1, "/one");
            assertTrue(blocked.await(20, TimeUnit.SECONDS), "the tracker blocked");
            c.get(3, "/three");
            assertEquals(200, c.response(3).status());
            assertTrue(otherEnded.await(20, TimeUnit.SECONDS), "stream 3 ended");
            assertEquals(200, c.response(1).status());
        } finally {
            otherEnded.countDown();
        }
    }

    /** The first request with a body that is let in brings the connection's large window, from its own thread: perhaps after a PING's answer. */
    private static void awaitLargeWindow(H2TestClient c) throws IOException {
        c.awaitFrame(f -> f instanceof io.github.mahmoudimus.http2.Frame.WindowUpdate w && w.streamId() == 0);
    }

    /** The HEADERS of a stream refused are the connection's, reported before the RST_STREAM that refuses it. */
    @Test
    void aRefusedStreamsHeadersAreReportedBeforeItsReset() throws Exception {
        Recorder recorder = new Recorder();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withHttp2Cleartext(true)
                .withHttp2Options(Http2Options.builder().maxConcurrentStreams(1).build()).plusActivityTracker(recorder));
        Tap tap = Tap.client(proxy.getListenAddress());
        try (H2TestClient c = H2TestClient.cleartextOver(tap, authority).handshake()) {
            // (Stream 1 stays open, waiting for its body: the one stream allowed.)
            c.headers(1, c.request("POST", "/open"), false);
            awaitLargeWindow(c);
            // (Everything the proxy sent so far read, up to its answer to a PING.)
            c.ping(7);
            c.awaitFrame(f -> f instanceof io.github.mahmoudimus.http2.Frame.Ping p && p.ack());
            TestSupport.eventually("the connection's bytes so far reported",
                    () -> recorder.connection(true) == tap.up.connection() && recorder.connection(false) == tap.down.connection());
            int from = recorder.connectionEventCount();
            c.get(3, "/refused");
            assertEquals(ErrorCode.REFUSED_STREAM, c.awaitReset(3).error());
            TestSupport.eventually("the refusal reported",
                    () -> recorder.connection(true) == tap.up.connection() + tap.up.stream(3)
                            && recorder.connection(false) == tap.down.connection() + tap.down.stream(3));
            List<String> events = recorder.connectionEventsFrom(from);
            assertEquals("in", events.getFirst(), "the connection's reports after stream 3's HEADERS: " + events);
            assertTrue(events.contains("out"), "the RST_STREAM reported: " + events);
            c.data(1, new byte[0], true);
            assertEquals(200, c.response(1).status());
        }
    }

    /**
     * The HEADERS of a stream reset for a stream error before it opened (one that depends on
     * itself) are the connection's, reported before the RST_STREAM.
     */
    @Test
    void aStreamResetBeforeItOpenedHasItsHeadersReportedBeforeTheReset() throws Exception {
        Recorder recorder = new Recorder();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withHttp2Cleartext(true).plusActivityTracker(recorder));
        Tap tap = Tap.client(proxy.getListenAddress());
        try (H2TestClient c = H2TestClient.cleartextOver(tap, authority).handshake()) {
            c.ping(7);
            c.awaitFrame(f -> f instanceof io.github.mahmoudimus.http2.Frame.Ping p && p.ack());
            TestSupport.eventually("the connection's bytes so far reported",
                    () -> recorder.connection(true) == tap.up.connection() && recorder.connection(false) == tap.down.connection());
            int from = recorder.connectionEventCount();
            // HEADERS on stream 3, PRIORITY on itself: :method GET, :scheme http, :path /, and
            // :authority as a literal not indexed (the client's HPACK table stays as it is).
            byte[] value = authority.getBytes(StandardCharsets.US_ASCII);
            byte[] block = new byte[3 + 2 + value.length];
            block[0] = (byte) 0x82;
            block[1] = (byte) 0x86;
            block[2] = (byte) 0x84;
            block[3] = 0x01;
            block[4] = (byte) value.length;
            System.arraycopy(value, 0, block, 5, value.length);
            byte[] payload = new byte[5 + block.length];
            payload[3] = 3;
            payload[4] = 15;
            System.arraycopy(block, 0, payload, 5, block.length);
            tap.inject(frame(0x1, 0x25, 3, payload));
            assertEquals(ErrorCode.PROTOCOL_ERROR, c.awaitReset(3).error());
            TestSupport.eventually("the reset reported",
                    () -> recorder.connection(true) == tap.up.connection() + tap.up.stream(3)
                            && recorder.connection(false) == tap.down.connection() + tap.down.stream(3));
            List<String> events = recorder.connectionEventsFrom(from);
            assertEquals("in", events.getFirst(), "the connection's reports after stream 3's HEADERS: " + events);
        }
    }

    /**
     * HEADERS on a stream the client reset are the connection's, reported before the RST_STREAM
     * that answers them.
     */
    @Test
    void headersAfterTheClientResetAStreamAreReportedBeforeTheAnswer() throws Exception {
        Recorder recorder = new Recorder();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withHttp2Cleartext(true).withMetrics(true)
                .plusActivityTracker(recorder));
        Tap tap = Tap.client(proxy.getListenAddress());
        try (H2TestClient c = H2TestClient.cleartextOver(tap, authority).handshake()) {
            c.headers(1, c.request("POST", "/open"), false);
            // (Stream 1 open: the proxy has acted on its HEADERS before it answers this.)
            c.ping(6);
            c.awaitFrame(f -> f instanceof io.github.mahmoudimus.http2.Frame.Ping p && p.ack() && p.opaqueData() == 6);
            c.rst(1, ErrorCode.CANCEL);
            // (Stream 1 gone from the connection: HEADERS on it now open nothing.)
            TestSupport.eventually("stream 1 closed", () -> ((org.microproxy.stats.Gauge) proxy.getStats()
                    .get("http2.downstream.streams_active")).value() == 0);
            c.ping(7);
            c.awaitFrame(f -> f instanceof io.github.mahmoudimus.http2.Frame.Ping p && p.ack() && p.opaqueData() == 7);
            TestSupport.eventually("the connection's bytes so far reported",
                    () -> recorder.connection(true) == tap.up.connection() && recorder.connection(false) == tap.down.connection());
            int from = recorder.connectionEventCount();
            c.headers(1, c.request("POST", "/late"), true);
            assertEquals(ErrorCode.STREAM_CLOSED, c.awaitReset(1).error());
            TestSupport.eventually("the HEADERS and the answer reported", () -> {
                List<String> events = recorder.connectionEventsFrom(from);
                return events.contains("in") && events.contains("out");
            });
            List<String> events = recorder.connectionEventsFrom(from);
            assertEquals("in", events.getFirst(), "the connection's reports after the late HEADERS: " + events);
        }
    }

    /**
     * The HEADERS of a stream refused because the connection is going away (its last stream
     * taken) are the connection's, reported before the RST_STREAM that refuses it.
     */
    @Test
    void aStreamRefusedAsTheConnectionGoesAwayHasItsHeadersReportedBeforeItsReset() throws Exception {
        Recorder recorder = new Recorder();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withHttp2Cleartext(true)
                .withMaxRequestsPerConnection(1).plusActivityTracker(recorder));
        Tap tap = Tap.client(proxy.getListenAddress());
        try (H2TestClient c = H2TestClient.cleartextOver(tap, authority).handshake()) {
            // (Stream 1, the last, stays open waiting for its body, so the connection stays.)
            c.headers(1, c.request("POST", "/open"), false);
            assertEquals(1, c.awaitGoAway().lastStreamId());
            awaitLargeWindow(c);
            c.ping(7);
            c.awaitFrame(f -> f instanceof io.github.mahmoudimus.http2.Frame.Ping p && p.ack());
            TestSupport.eventually("the connection's bytes so far reported",
                    () -> recorder.connection(true) == tap.up.connection() && recorder.connection(false) == tap.down.connection());
            int from = recorder.connectionEventCount();
            c.get(3, "/refused");
            assertEquals(ErrorCode.REFUSED_STREAM, c.awaitReset(3).error());
            TestSupport.eventually("the refusal reported",
                    () -> recorder.connection(true) == tap.up.connection() + tap.up.stream(3)
                            && recorder.connection(false) == tap.down.connection() + tap.down.stream(3));
            List<String> events = recorder.connectionEventsFrom(from);
            assertEquals("in", events.getFirst(), "the connection's reports after stream 3's HEADERS: " + events);
            c.data(1, new byte[0], true);
            assertEquals(200, c.response(1).status());
        }
    }

    /** A stream answered 431 reports the head it read, then the response, all before its flowEnded. */
    @Test
    void aStreamAnswered431ReportsItsHeadThenItsResponse() throws Exception {
        Recorder recorder = new Recorder();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withHttp2Cleartext(true)
                .withMaxHeadersCount(3).plusActivityTracker(recorder));
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), authority).handshake()) {
            c.get(1, "/many", "x-a", "1", "x-b", "2", "x-c", "3", "x-d", "4");
            assertEquals(431, c.response(1).status());
            recorder.awaitEnded(1);
        }
        assertEquals(List.of("in", "out"), recorder.streamEvents(1).stream().distinct().toList(),
                "stream 1's head, then its response");
        assertEquals("in", recorder.streamEvents(1).getFirst());
        assertEquals(List.of(), recorder.afterEnd(), "bytes of stream 1 after its flowEnded");
    }

    /** An HTTP/3 stream answered 431 reports the head it read, then the response, all before its flowEnded. */
    @Test
    void anHttp3StreamAnswered431ReportsItsHeadThenItsResponse() throws Exception {
        Recorder recorder = new Recorder();
        org.microproxy.tls.SelfSignedSslContextSource tls = new org.microproxy.tls.SelfSignedSslContextSource();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withSslContextSource(tls).withHttp3(true)
                .withMaxHeadersCount(3).plusActivityTracker(recorder));
        H3TestClient.Options options = new H3TestClient.Options();
        options.authority = authority;
        InetSocketAddress address = new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        int id;
        try (H3TestClient client = H3TestClient.connect(address, "localhost", tls.getCertificate(), options)) {
            List<io.github.mahmoudimus.http3.HeaderField> head = new ArrayList<>(List.of(
                    new io.github.mahmoudimus.http3.HeaderField(":method", "GET"),
                    new io.github.mahmoudimus.http3.HeaderField(":scheme", "http"),
                    new io.github.mahmoudimus.http3.HeaderField(":authority", authority),
                    new io.github.mahmoudimus.http3.HeaderField(":path", "/many")));
            for (String n : List.of("x-a", "x-b", "x-c", "x-d")) head.add(new io.github.mahmoudimus.http3.HeaderField(n, "1"));
            var stream = client.send(head, true);
            id = (int) stream.id();
            assertEquals(431, client.readResponse(stream).status());
            recorder.awaitEnded(id);
        }
        assertEquals(List.of("in", "out"), recorder.streamEvents(id).stream().distinct().toList(),
                "the stream's head, then its response");
        assertEquals(List.of(), recorder.afterEnd(), "bytes of the stream after its flowEnded");
    }

    @Test
    void anHttp3ClientsReceivedBytesAreEachStreamsUsers() throws Exception {
        Recorder recorder = new Recorder();
        org.microproxy.tls.SelfSignedSslContextSource tls = new org.microproxy.tls.SelfSignedSslContextSource();
        HttpProxyServer proxy = proxies.start(authenticating(recorder).withSslContextSource(tls).withHttp3(true));
        H3TestClient.Options options = new H3TestClient.Options();
        options.authority = authority;
        InetSocketAddress address = new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        List<Integer> ids = new ArrayList<>();
        try (H3TestClient client = H3TestClient.connect(address, "localhost", tls.getCertificate(), options)) {
            for (String user : List.of("alice", "bob")) {
                List<io.github.mahmoudimus.http3.HeaderField> head = List.of(
                        new io.github.mahmoudimus.http3.HeaderField(":method", "GET"),
                        new io.github.mahmoudimus.http3.HeaderField(":scheme", "http"),
                        new io.github.mahmoudimus.http3.HeaderField(":authority", authority),
                        new io.github.mahmoudimus.http3.HeaderField(":path", "/" + user),
                        new io.github.mahmoudimus.http3.HeaderField("proxy-authorization", basic(user)));
                var stream = client.send(head, true);
                ids.add((int) stream.id());
                assertEquals(200, client.readResponse(stream).status());
                recorder.awaitEnded(ids.getLast());
            }
        }
        for (int i = 0; i < ids.size(); i++) {
            int id = ids.get(i);
            assertTrue(recorder.stream(id, true) > 0, "received on stream " + id);
            assertEquals(Set.of(i == 0 ? "alice" : "bob"), recorder.users(id), "the user of stream " + id);
        }
        assertEquals(0, recorder.connection(true), "received on the connection");
        assertEquals(List.of(), recorder.afterEnd(), "bytes of a stream after its flowEnded");
    }

    /** With no tracker, no stream keeps an account of its bytes (nor does its connection count them). */
    @Test
    void noTrackerNoCounting() throws Exception {
        for (boolean tracked : new boolean[] {false, true}) {
            List<Boolean> accounted = Collections.synchronizedList(new ArrayList<>());
            HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withHttp2Cleartext(true)
                    .withFiltersSource(new HttpFiltersSourceAdapter() {
                        @Override
                        public HttpFilters filterRequest(org.microproxy.http.HttpRequest original, FlowContext flow) {
                            accounted.add(TrackedBytesProbe.accounted(flow));
                            return null;
                        }
                    });
            if (tracked) b.plusActivityTracker(new ActivityTracker() {});
            HttpProxyServer proxy = proxies.start(b);
            try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), authority).handshake()) {
                c.get(1, "/");
                assertEquals(200, c.response(1).status());
            }
            assertEquals(List.of(tracked), accounted, "with a tracker: " + tracked);
        }
    }

    // -------------------------------------------------------------------------------------------

    private static byte[] frame(int type, int flags, int stream, byte[] payload) {
        byte[] f = new byte[9 + payload.length];
        f[0] = (byte) (payload.length >>> 16);
        f[1] = (byte) (payload.length >>> 8);
        f[2] = (byte) payload.length;
        f[3] = (byte) type;
        f[4] = (byte) flags;
        f[5] = (byte) (stream >>> 24);
        f[6] = (byte) (stream >>> 16);
        f[7] = (byte) (stream >>> 8);
        f[8] = (byte) stream;
        System.arraycopy(payload, 0, f, 9, payload.length);
        return f;
    }

    /**
     * Records the trackers' bytes by flow: each stream's (by its id) with the user it carried, and
     * the connections' (by identity), and any byte of a stream reported after its {@code flowEnded}.
     */
    static final class Recorder implements ActivityTracker {
        private final Set<FlowContext> connections = Collections.newSetFromMap(new IdentityHashMap<>());
        private final Map<Integer, long[]> streams = new HashMap<>();
        private final Map<Integer, Set<String>> users = new HashMap<>();
        private final long[] connectionBytes = new long[2];
        private final Set<String> connectionUsers = new java.util.HashSet<>();
        private final Set<Integer> ended = new java.util.HashSet<>();
        private final List<String> afterEnd = new ArrayList<>();
        private final Set<FlowContext> disconnected = Collections.newSetFromMap(new IdentityHashMap<>());
        /** The connections' reports in order, "in" or "out", and each stream's. */
        private final List<String> connectionEvents = new ArrayList<>();
        private final Map<Integer, List<String>> streamEvents = new HashMap<>();

        @Override
        public synchronized void clientConnected(FlowContext flow) {
            connections.add(flow);
        }

        @Override
        public synchronized void clientDisconnected(FlowContext flow, javax.net.ssl.SSLSession session) {
            disconnected.add(flow);
        }

        synchronized int connectionEventCount() {
            return connectionEvents.size();
        }

        synchronized List<String> connectionEventsFrom(int from) {
            return List.copyOf(connectionEvents.subList(from, connectionEvents.size()));
        }

        synchronized List<String> streamEvents(int id) {
            return List.copyOf(streamEvents.getOrDefault(id, List.of()));
        }

        @Override
        public void bytesReceivedFromClient(FlowContext flow, int n) {
            add(flow, true, n);
        }

        @Override
        public void bytesSentToClient(FlowContext flow, int n) {
            add(flow, false, n);
        }

        private synchronized void add(FlowContext flow, boolean received, int n) {
            int i = received ? 0 : 1;
            if (connections.contains(flow)) {
                connectionEvents.add(received ? "in" : "out");
                if (disconnected.contains(flow)) afterEnd.add((received ? "received " : "sent ") + n + " after clientDisconnected");
                connectionBytes[i] += n;
                ClientDetails details = flow.getClientDetails();
                connectionUsers.add(details == null ? "(none)" : String.valueOf(details.getUserName()));
                return;
            }
            int id = flow.getStreamId();
            streamEvents.computeIfAbsent(id, k -> new ArrayList<>()).add(received ? "in" : "out");
            if (ended.contains(id)) afterEnd.add((received ? "received " : "sent ") + n + " on stream " + id);
            streams.computeIfAbsent(id, k -> new long[2])[i] += n;
            ClientDetails details = flow.getClientDetails();
            users.computeIfAbsent(id, k -> new java.util.HashSet<>())
                    .add(details == null ? "(none)" : String.valueOf(details.getUserName()));
        }

        @Override
        public synchronized void flowEnded(FlowRecord record) {
            if (record.context().getStreamId() > 0 || record.context().getHttpVersion().majorVersion() == 3) {
                ended.add(record.context().getStreamId());
                notifyAll();
            }
        }

        synchronized void awaitEnded(int id) throws InterruptedException {
            while (!ended.contains(id)) wait();
        }

        synchronized long stream(int id, boolean received) {
            long[] b = streams.get(id);
            return b == null ? 0 : b[received ? 0 : 1];
        }

        synchronized Set<String> users(int id) {
            return Set.copyOf(users.getOrDefault(id, Set.of()));
        }

        synchronized long connection(boolean received) {
            return connectionBytes[received ? 0 : 1];
        }

        synchronized long total(boolean received) {
            long t = connection(received);
            for (long[] b : streams.values()) t += b[received ? 0 : 1];
            return t;
        }

        synchronized List<String> afterEnd() {
            return List.copyOf(afterEnd);
        }

        synchronized int disconnectedCount() {
            return disconnected.size();
        }

        synchronized Set<String> connectionUsers() {
            return Set.copyOf(connectionUsers);
        }
    }

    /** Records the trackers' bytes to and from servers by the path of the exchange they were reported for. */
    static class ServerRecorder implements ActivityTracker {
        private final Map<FlowContext, String> paths = new IdentityHashMap<>();
        private final Map<FlowContext, long[]> bytes = new IdentityHashMap<>();
        private final Set<Integer> ended = new java.util.HashSet<>();
        private final List<String> afterEnd = new ArrayList<>();

        @Override
        public synchronized void flowEnded(FlowRecord record) {
            ended.add(record.context().getStreamId());
            notifyAll();
        }

        synchronized void awaitEnded(int id) throws InterruptedException {
            while (!ended.contains(id)) wait();
        }

        synchronized List<String> afterEnd() {
            return List.copyOf(afterEnd);
        }

        @Override
        public synchronized void requestReceivedFromClient(FlowContext flow, org.microproxy.http.HttpRequest request) {
            paths.put(flow, request.uri());
        }

        @Override
        public void bytesReceivedFromServer(FullFlowContext flow, int n) {
            add(flow, 0, n);
        }

        @Override
        public void bytesSentToServer(FullFlowContext flow, int n) {
            add(flow, 1, n);
        }

        private final Map<FlowContext, long[]> connectionBytes = new IdentityHashMap<>();
        private final Set<String> connectionUsers = new java.util.HashSet<>();

        private synchronized void add(FullFlowContext flow, int i, int n) {
            FlowContext client = flow.getClientContext();
            if (client.getConnectionId() == 0) {
                // (A connection's own bytes: a context of its own, no exchange's.)
                connectionBytes.computeIfAbsent(client, k -> new long[2])[i] += n;
                connectionUsers.add(String.valueOf(client.getClientDetails() == null ? null
                        : client.getClientDetails().getUserName()));
                return;
            }
            int id = client.getStreamId();
            if (ended.contains(id)) afterEnd.add((i == 0 ? "received " : "sent ") + n + " for stream " + id);
            bytes.computeIfAbsent(client, k -> new long[2])[i] += n;
        }

        synchronized long connection(boolean received) {
            long t = 0;
            for (long[] b : connectionBytes.values()) t += b[received ? 0 : 1];
            return t;
        }

        synchronized Set<String> connectionUsers() {
            return Set.copyOf(connectionUsers);
        }

        synchronized long of(String path, boolean received) {
            long t = 0;
            for (Map.Entry<FlowContext, long[]> e : bytes.entrySet()) {
                String uri = paths.get(e.getKey());
                if (uri != null && uri.endsWith(path)) t += e.getValue()[received ? 0 : 1];
            }
            return t;
        }

        synchronized long total(boolean received) {
            long t = connection(received);
            for (long[] b : bytes.values()) t += b[received ? 0 : 1];
            return t;
        }
    }

    /**
     * Frames counted as they cross a socket, one direction: each stream's DATA, HEADERS,
     * CONTINUATION and (from the peer whose resets are the stream's) RST_STREAM by stream; the
     * rest, and a client preface, the connection's.
     */
    static final class Tally {
        private final boolean resetsOwn;
        private int prefaceLeft;
        private final byte[] header = new byte[9];
        private int headerFill;
        private long payloadLeft;
        private int frameStream;
        private boolean frameOwn;
        private final Map<Integer, Long> streams = new HashMap<>();
        private final Map<Integer, Integer> rsts = new HashMap<>();
        private long connection;
        private long total;

        /** With a client preface first if {@code preface}; RST_STREAMs their stream's if {@code resetsOwn}. */
        Tally(boolean preface, boolean resetsOwn) {
            this.resetsOwn = resetsOwn;
            this.prefaceLeft = preface ? 24 : 0;
        }

        synchronized void feed(byte[] b, int off, int len) {
            total += len;
            for (int i = off; i < off + len; i++) {
                if (prefaceLeft > 0) {
                    prefaceLeft--;
                    connection++;
                } else if (payloadLeft > 0) {
                    payloadLeft--;
                    count(1);
                } else {
                    header[headerFill++] = b[i];
                    if (headerFill == 9) {
                        headerFill = 0;
                        payloadLeft = ((header[0] & 0xffL) << 16) | ((header[1] & 0xffL) << 8) | (header[2] & 0xffL);
                        int type = header[3] & 0xff;
                        frameStream = ((header[5] & 0x7f) << 24) | ((header[6] & 0xff) << 16) | ((header[7] & 0xff) << 8)
                                | (header[8] & 0xff);
                        frameOwn = frameStream != 0
                                && (type == 0x0 || type == 0x1 || type == 0x9 || type == 0x3 && resetsOwn);
                        if (type == 0x3) rsts.merge(frameStream, 1, Integer::sum);
                        count(9);
                    }
                }
            }
        }

        private void count(long n) {
            if (frameOwn) {
                streams.merge(frameStream, n, Long::sum);
            } else {
                connection += n;
            }
        }

        synchronized long stream(int id) {
            return streams.getOrDefault(id, 0L);
        }

        synchronized long connection() {
            return connection;
        }

        synchronized int rsts(int id) {
            return rsts.getOrDefault(id, 0);
        }

        synchronized long total() {
            return total;
        }
    }

    /**
     * A connected socket whose bytes are tallied each way ({@link #up} written, {@link #down}
     * read), and that can send raw bytes.
     */
    static final class Tap extends Socket {
        private final Socket socket;
        final Tally up;
        final Tally down;
        private final OutputStream out;
        private final InputStream in;

        /** A client's connection to the proxy's plain listener. */
        static Tap client(InetSocketAddress proxy) throws IOException {
            Socket socket = new Socket(proxy.getAddress(), proxy.getPort());
            socket.setSoTimeout(10_000);
            return client(socket);
        }

        /** A client's connection to the proxy, past any handshake: it sends the preface and its resets are the stream's. */
        static Tap client(Socket socket) throws IOException {
            return new Tap(socket, new Tally(true, true), new Tally(false, false));
        }

        /** A server's connection from the proxy: the proxy sends the preface, and the server's resets are the stream's. */
        static Tap server(Socket socket) throws IOException {
            return new Tap(socket, new Tally(false, true), new Tally(true, false));
        }

        private Tap(Socket socket, Tally up, Tally down) throws IOException {
            this.socket = socket;
            this.up = up;
            this.down = down;
            OutputStream raw = socket.getOutputStream();
            InputStream rawIn = socket.getInputStream();
            out = new OutputStream() {
                @Override
                public void write(int b) throws IOException {
                    write(new byte[] {(byte) b}, 0, 1);
                }

                @Override
                public void write(byte[] b, int off, int len) throws IOException {
                    synchronized (Tap.this) {
                        raw.write(b, off, len);
                        up.feed(b, off, len);
                    }
                }

                @Override
                public void flush() throws IOException {
                    raw.flush();
                }
            };
            in = new InputStream() {
                @Override
                public int read() throws IOException {
                    byte[] one = new byte[1];
                    return read(one, 0, 1) < 0 ? -1 : one[0] & 0xff;
                }

                @Override
                public int read(byte[] b, int off, int len) throws IOException {
                    int n = rawIn.read(b, off, len);
                    if (n > 0) down.feed(b, off, n);
                    return n;
                }
            };
        }

        void inject(byte[] bytes) throws IOException {
            out.write(bytes, 0, bytes.length);
            out.flush();
        }

        /** Reads what the peer still sends until it closes the connection. */
        void drain() throws IOException {
            byte[] buf = new byte[4096];
            while (in.read(buf, 0, buf.length) >= 0) {
                // tallied
            }
        }

        @Override
        public InputStream getInputStream() {
            return in;
        }

        @Override
        public OutputStream getOutputStream() {
            return out;
        }

        @Override
        public void setSoTimeout(int timeout) throws java.net.SocketException {
            socket.setSoTimeout(timeout);
        }

        @Override
        public SocketAddress getRemoteSocketAddress() {
            return socket.getRemoteSocketAddress();
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }
    }
}
