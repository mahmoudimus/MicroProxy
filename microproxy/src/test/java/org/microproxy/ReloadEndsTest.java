package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.readUntil;
import static org.microproxy.TestSupport.write;

import io.github.mahmoudimus.http3.HeaderField;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.EnumSet;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.stream.Stream;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.extras.BasicCredentials;
import org.microproxy.impl.ConnectionLimitsProbe;
import org.microproxy.impl.ReloadProbe;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;
import org.microproxy.tls.SslContexts;

/**
 * What a reload ({@link HttpProxyServer#reload}) takes away from what is open: the rights that let
 * it in are asked about again, and what they do not allow any more ends at once, whatever carries
 * it. What the change is not about goes on.
 *
 * <p>There are two users, alice and bob, and two servers, one on 127.0.0.1 and one on 127.0.0.2. A
 * change is always about alice, or about the second server, where alice's traffic goes.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ReloadEndsTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("Reload CA");
    private static final SSLContext SERVER_TLS = CA.serverContext("localhost", "127.0.0.1", "127.0.0.2");

    /** What lasts, and what carries it. */
    enum Lasting {
        TUNNEL, SOCKS, WEBSOCKET, DOWNLOAD, UDP_IN_HTTP2, TUNNEL_IN_HTTP2, WEBSOCKET_IN_HTTP2, DOWNLOAD_IN_HTTP2,
        TUNNEL_IN_HTTP3, DOWNLOAD_IN_HTTP3, UDP_IN_HTTP3, DOWNLOAD_IN_A_SESSION;

        boolean udp() {
            return this == UDP_IN_HTTP2 || this == UDP_IN_HTTP3;
        }
    }

    /** What the reload takes away. */
    enum Change implements Consumer<HttpProxyServerBootstrap> {
        LOGIN_REMOVED(b -> b.withProxyAuthenticator(BasicCredentials.builder().add("bob", "pw").build())),
        PASSWORD_CHANGED(b -> b.withProxyAuthenticator(BasicCredentials.builder().add("alice", "other").add("bob", "pw").build())),
        BINDING_NARROWED(b -> b.withProxyAuthenticator(BasicCredentials.builder()
                .add("alice", "pw", CredentialBinding.builder().upstream("127.0.0.1").build()).add("bob", "pw").build())),
        DESTINATION_DENIED(b -> b.withDestinationPolicy(TestBootstrap.policy().toBuilder().deny("127.0.0.2/32").build()));

        private final Consumer<HttpProxyServerBootstrap> change;

        Change(Consumer<HttpProxyServerBootstrap> change) {
            this.change = change;
        }

        @Override
        public void accept(HttpProxyServerBootstrap b) {
            change.accept(b);
        }
    }

    /** An open thing: its client's side, and the server's. */
    private record Opened(InputStream in, OutputStream out, Served served, String more, String received) {

        /** Whether what the server sends still arrives. */
        void goesOn() throws Exception {
            CompletableFuture<String> read = CompletableFuture.supplyAsync(() -> {
                try {
                    return readUntil(in, received);
                } catch (IOException e) {
                    return "" + e;
                }
            }, r -> Thread.ofVirtual().start(r));
            served.send(more);
            String got = read.get(20, TimeUnit.SECONDS);
            assertTrue(got.endsWith(received), "it has ended: " + got);
        }

        /** Both sides have ended. */
        void hasEnded() throws Exception {
            served.ended.get(10, TimeUnit.SECONDS);
            CompletableFuture<Void> end = new CompletableFuture<>();
            Thread.ofVirtual().start(() -> {
                try {
                    in.transferTo(OutputStream.nullOutputStream());
                } catch (IOException e) {
                    // reset
                }
                end.complete(null);
            });
            end.get(10, TimeUnit.SECONDS);
        }
    }

    /** A server's side of what is open. */
    private abstract static class Served {
        final CompletableFuture<Void> ended = new CompletableFuture<>();

        abstract void send(String what) throws IOException;
    }

    private final SelfSignedSslContextSource listener = new SelfSignedSslContextSource();
    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    private final RecordedFlows flows = new RecordedFlows();
    private final BlockingQueue<Served> served = new LinkedBlockingQueue<>();
    private HttpProxyServer proxy;
    private int plainPort;
    private int tlsPort;
    private int udpPort;

    @AfterEach
    void tearDown() throws Exception {
        List<AutoCloseable> all = new ArrayList<>(closing);
        for (AutoCloseable c : all.reversed()) c.close();
    }

    // ---- the servers ----------------------------------------------------------------------------

    private static final String FIRST = "127.0.0.1";
    private static final String SECOND = "127.0.0.2";

    private void servers() throws IOException {
        plainPort = server(false);
        tlsPort = server(true);
        DatagramSocket udp;
        DatagramSocket other;
        for (int tries = 0; ; tries++) {
            udp = new DatagramSocket(new InetSocketAddress("127.0.0.2", 0));
            closing.add(udp);
            udpPort = udp.getLocalPort();
            try {
                // (Bob's traffic goes to the first server, on the same port.)
                other = new DatagramSocket(new InetSocketAddress("127.0.0.1", udpPort));
                break;
            } catch (java.net.BindException e) {
                // (Another process has it there.)
                if (tries == 50) throw e;
            }
        }
        closing.add(other);
        for (DatagramSocket s : List.of(udp, other)) Thread.ofVirtual().start(() -> udp(s));
    }

    private void udp(DatagramSocket s) {
        try {
            DatagramPacket p = new DatagramPacket(new byte[2000], 2000);
            s.receive(p);
            InetSocketAddress client = (InetSocketAddress) p.getSocketAddress();
            served.add(new Served() {
                @Override
                void send(String what) throws IOException {
                    byte[] b = what.getBytes(StandardCharsets.US_ASCII);
                    s.send(new DatagramPacket(b, b.length, client));
                }
            });
        } catch (IOException e) {
            // the test's end
        }
    }

    private int server(boolean tls) throws IOException {
        ServerSocket first;
        ServerSocket second;
        for (int tries = 0; ; tries++) {
            first = socket(tls, FIRST, 0);
            try {
                second = socket(tls, SECOND, first.getLocalPort());
                // (A name has this address too, where nobody answers.)
                TestSupport.reserve(InetAddress.getByName("127.0.0.3"), first.getLocalPort(), closing);
                break;
            } catch (java.net.BindException e) {
                // (Another process has it there.)
                if (tries == 50) throw e;
            }
        }
        for (ServerSocket listening : List.of(first, second)) {
            Thread.ofVirtual().start(() -> {
                try {
                    while (true) {
                        Socket s = listening.accept();
                        closing.add(s);
                        Thread.ofVirtual().start(() -> serve(s));
                    }
                } catch (IOException e) {
                    // the test's end
                }
            });
        }
        return first.getLocalPort();
    }

    private ServerSocket socket(boolean tls, String address, int port) throws IOException {
        InetAddress a = InetAddress.getByName(address);
        ServerSocket s = tls ? SERVER_TLS.getServerSocketFactory().createServerSocket(port, 50, a) : new ServerSocket(port, 50, a);
        closing.add(s);
        return s;
    }

    /** Answers /now at once, and has any other request, or a tunnel's hello, last until the test's end. */
    private void serve(Socket s) {
        Served one = new Served() {
            @Override
            void send(String what) throws IOException {
                write(s.getOutputStream(), what);
            }
        };
        try {
            InputStream in = s.getInputStream();
            while (true) {
                StringBuilder head = new StringBuilder();
                while (head.indexOf("\r\n\r\n") < 0 && head.indexOf("hello\n") != 0) {
                    int c = in.read();
                    if (c < 0) return;
                    head.append((char) c);
                }
                if (head.indexOf(" /now ") > 0 || head.indexOf("/now HTTP") > 0) {
                    write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                    continue;
                }
                if (head.indexOf("/wait HTTP") > 0) {
                    served.add(one);
                    in.transferTo(OutputStream.nullOutputStream());
                    return;
                }
                if (head.indexOf("hello") == 0) {
                    write(s.getOutputStream(), "begun");
                } else if (head.toString().toLowerCase().contains("upgrade: websocket")) {
                    String key = head.toString().replaceAll("(?is).*sec-websocket-key: *([^\r]*)\r.*", "$1");
                    write(s.getOutputStream(), "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                            + "Sec-WebSocket-Accept: " + accept(key) + "\r\n\r\n" + "\u0081\u0005begun");
                } else {
                    write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\nbegun");
                }
                served.add(one);
                in.transferTo(OutputStream.nullOutputStream());
                return;
            }
        } catch (IOException e) {
            // ended
        } finally {
            one.ended.complete(null);
        }
    }

    private static String accept(String key) {
        try {
            return Base64.getEncoder().encodeToString(java.security.MessageDigest.getInstance("SHA-1")
                    .digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").getBytes(StandardCharsets.US_ASCII)));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new AssertionError(e);
        }
    }

    // ---- the proxy ------------------------------------------------------------------------------

    private void start(Lasting lasting) throws IOException {
        start(lasting, b -> {});
    }

    private void start(Lasting lasting, Consumer<HttpProxyServerBootstrap> more) throws IOException {
        servers();
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withName("reload").withMetrics(true)
                .plusActivityTracker(flows).withIdleConnectionTimeout(Duration.ZERO)
                .withProxyAuthenticator(BasicCredentials.builder().add("alice", "pw").add("bob", "pw").build());
        if (lasting == Lasting.SOCKS) b.withSocksDetection(true);
        else b.withSslContextSource(listener).withHttp2(true).withHttp3(true);
        if (lasting == Lasting.DOWNLOAD_IN_A_SESSION) {
            b.withManInTheMiddle(new CertificateAuthorityMitmManager(CA, CA.clientContext()));
        }
        more.accept(b);
        proxy = b.start();
        closing.add(proxy::abort);
    }

    private static String basic(String user) {
        return "Basic " + Base64.getEncoder().encodeToString((user + ":pw").getBytes(StandardCharsets.UTF_8));
    }

    private InetSocketAddress address() {
        return new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
    }

    private Socket http1() throws IOException {
        SSLSocket s = (SSLSocket) SslContexts.trusting(listener.getCertificate()).getSocketFactory()
                .createSocket(address().getAddress(), address().getPort());
        s.startHandshake();
        closing.add(s);
        return s;
    }

    private H2StreamClient http2() throws IOException {
        H2StreamClient h2 = H2StreamClient.tls(address(), SslContexts.trusting(listener.getCertificate()), "unused.test");
        closing.add(h2);
        return h2;
    }

    private H3TestClient http3() throws IOException {
        H3TestClient h3 = H3TestClient.connect(address(), "localhost", listener.getCertificate());
        closing.add(h3);
        return h3;
    }

    /** The HTTP/2 and HTTP/3 connections, which alice and bob share as users of one front proxy do. */
    private H2StreamClient sharedHttp2;
    private H3TestClient sharedHttp3;

    private Opened open(Lasting lasting, String user, String server) throws Exception {
        String plain = server + ":" + plainPort;
        String auth = basic(user);
        InputStream in;
        OutputStream out;
        String more = "more";
        switch (lasting) {
            case TUNNEL -> {
                Socket s = http1();
                write(s.getOutputStream(), "CONNECT " + plain + " HTTP/1.1\r\nHost: " + plain + "\r\nProxy-Authorization: " + auth + "\r\n\r\n");
                assertStarts("HTTP/1.1 200", readUntil(s.getInputStream(), "\r\n\r\n"));
                write(s.getOutputStream(), "hello\n");
                in = s.getInputStream();
                out = s.getOutputStream();
            }
            case SOCKS -> {
                SocksClient c = new SocksClient(proxy);
                closing.add(c);
                assertEquals(SocksClient.USERNAME_PASSWORD, c.greet(SocksClient.USERNAME_PASSWORD));
                assertEquals(0, c.authenticate(user, "pw"));
                assertEquals(0, c.connect(server, plainPort));
                c.write("hello\n");
                in = c.input();
                out = null;
            }
            case WEBSOCKET, DOWNLOAD -> {
                Socket s = http1();
                write(s.getOutputStream(), "GET http://" + plain + "/slow HTTP/1.1\r\nHost: " + plain + "\r\nProxy-Authorization: " + auth
                        + "\r\n" + (lasting == Lasting.DOWNLOAD ? "" : "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                                + "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n") + "\r\n");
                in = s.getInputStream();
                out = s.getOutputStream();
            }
            case DOWNLOAD_IN_A_SESSION -> {
                Socket s = http1();
                String target = server + ":" + tlsPort;
                write(s.getOutputStream(), "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\nProxy-Authorization: " + auth + "\r\n\r\n");
                assertStarts("HTTP/1.1 200", readUntil(s.getInputStream(), "\r\n\r\n"));
                SSLSocket inner = (SSLSocket) CA.clientContext().getSocketFactory().createSocket(s, server, tlsPort, true);
                inner.startHandshake();
                write(inner.getOutputStream(), "GET /slow HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
                in = inner.getInputStream();
                out = inner.getOutputStream();
            }
            case TUNNEL_IN_HTTP2, DOWNLOAD_IN_HTTP2, WEBSOCKET_IN_HTTP2, UDP_IN_HTTP2 -> {
                if (sharedHttp2 == null) sharedHttp2 = http2();
                H2StreamClient.Stream s = switch (lasting) {
                    case TUNNEL_IN_HTTP2 -> sharedHttp2.open(H2StreamClient.connect(plain, "proxy-authorization", auth), false);
                    case DOWNLOAD_IN_HTTP2 -> sharedHttp2.open(h2(":method", "GET", ":scheme", "http", ":authority", plain,
                            ":path", "/slow", "proxy-authorization", auth), true);
                    case WEBSOCKET_IN_HTTP2 -> sharedHttp2.open(h2(":method", "CONNECT", ":protocol", "websocket", ":scheme", "http",
                            ":authority", plain, ":path", "/slow", "sec-websocket-version", "13", "proxy-authorization", auth), false);
                    default -> sharedHttp2.open(sharedHttp2.connectUdp("/.well-known/masque/udp/" + server + "/" + udpPort + "/",
                            "proxy-authorization", auth), false);
                };
                assertEquals(200, s.status());
                if (lasting == Lasting.TUNNEL_IN_HTTP2) write(s.out(), "hello\n");
                in = s.in();
                out = s.out();
                if (lasting == Lasting.UDP_IN_HTTP2) {
                    s.sendDatagramCapsule("hello".getBytes(StandardCharsets.US_ASCII));
                    return new Opened(in, out, served(), more, more);
                }
            }
            case UDP_IN_HTTP3 -> {
                if (sharedHttp3 == null) {
                    // (In capsules on the stream, as over HTTP/2: what arrives, and its end, is read there.)
                    H3TestClient.Options options = new H3TestClient.Options();
                    options.datagrams = false;
                    sharedHttp3 = H3TestClient.connect(address(), "localhost", listener.getCertificate(), options);
                    closing.add(sharedHttp3);
                }
                H3TestClient.Tunnel t = sharedHttp3.open(H3TestClient.extendedConnect("connect-udp", "https",
                        "localhost:" + address().getPort(), "/.well-known/masque/udp/" + server + "/" + udpPort + "/",
                        new HeaderField("capsule-protocol", "?1"), new HeaderField("proxy-authorization", auth)));
                assertEquals(200, t.status);
                t.sendDatagramCapsule("hello".getBytes(StandardCharsets.US_ASCII));
                return new Opened(t.in(), t.out(), served(), more, more);
            }
            case TUNNEL_IN_HTTP3, DOWNLOAD_IN_HTTP3 -> {
                if (sharedHttp3 == null) sharedHttp3 = http3();
                HeaderField login = new HeaderField("proxy-authorization", auth);
                H3TestClient.Tunnel t = sharedHttp3.open(lasting == Lasting.TUNNEL_IN_HTTP3 ? H3TestClient.connect(plain, login)
                        : List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "http"),
                                new HeaderField(":authority", plain), new HeaderField(":path", "/slow"), login));
                assertEquals(200, t.status);
                if (lasting == Lasting.TUNNEL_IN_HTTP3) write(t.out(), "hello\n");
                in = t.in();
                out = t.out();
            }
            default -> throw new AssertionError(lasting);
        }
        String begun = readUntil(in, "begun");
        assertTrue(begun.endsWith("begun"), begun);
        boolean frames = lasting == Lasting.WEBSOCKET || lasting == Lasting.WEBSOCKET_IN_HTTP2;
        return new Opened(in, out, served(), frames ? "\u0081\u0004more" : more, "more");
    }

    private static List<io.github.mahmoudimus.http2.HeaderField> h2(String... nameValues) {
        List<io.github.mahmoudimus.http2.HeaderField> fields = new ArrayList<>();
        for (int i = 0; i < nameValues.length; i += 2) {
            fields.add(new io.github.mahmoudimus.http2.HeaderField(nameValues[i], nameValues[i + 1]));
        }
        return fields;
    }

    private Served served() throws InterruptedException {
        Served s = served.poll(20, TimeUnit.SECONDS);
        assertTrue(s != null, "nothing at the server");
        return s;
    }

    private static void assertStarts(String start, String s) {
        assertTrue(s.startsWith(start), s);
    }

    // ---- what lasts -----------------------------------------------------------------------------

    static Stream<Arguments> all() {
        List<Arguments> all = new ArrayList<>();
        for (Change change : Change.values()) {
            for (Lasting lasting : Lasting.values()) all.add(Arguments.of(change, lasting));
        }
        return all.stream();
    }

    /** What alice has open to the second server ends, and what bob has open to the first goes on, also on one connection. */
    @ParameterizedTest
    @MethodSource("all")
    void whatIsNotAllowedAnyMoreEnds(Change change, Lasting lasting) throws Exception {
        start(lasting);
        Opened alices = open(lasting, "alice", SECOND);
        Opened bobs = open(lasting, "bob", FIRST);
        alices.goesOn();
        bobs.goesOn();
        int held = ReloadProbe.held(proxy);
        int servers = ConnectionLimitsProbe.servers(proxy);
        assertTrue(held >= 2, "not held: " + held);
        proxy.reload(change);
        if (lasting.udp()) {
            // (A server hears nothing of the end of a flow.)
            alices.served().ended.complete(null);
        }
        alices.hasEnded();
        bobs.goesOn();
        endedByTheReload(lasting == Lasting.DOWNLOAD_IN_A_SESSION);
        TestSupport.eventually("only bob's is held", () -> ReloadProbe.held(proxy) == held / 2);
        // (And what counted for hers is given back.)
        TestSupport.eventually("only bob's connection to a server", () -> ConnectionLimitsProbe.servers(proxy) == servers / 2);
    }

    /** The record of what a reload ended says so. */
    private void endedByTheReload(boolean session) {
        // (The CONNECT of an intercepted session has one of its own, which may be there first.)
        FlowRecord record = flows.await("a record", r -> !session || r.kind() != FlowRecord.Kind.TUNNEL);
        assertEquals("settings_changed", record.responseCodeDetails(), "" + record);
        assertEquals(EnumSet.of(ResponseFlag.DOWNSTREAM_CONNECTION_TERMINATION), record.responseFlags(), "" + record);
    }

    /** Of a name with two addresses the second answers: that one is what is connected to, and what a reload judges. */
    @ParameterizedTest
    @ValueSource(strings = {"127.0.0.2/32", "127.0.0.3/32"})
    void theAddressThatWonIsJudged(String denied) throws Exception {
        start(Lasting.TUNNEL, b -> b.withServerResolver(new HostResolver() {
            @Override
            public InetSocketAddress resolve(String host, int port) throws java.net.UnknownHostException {
                return resolveAll(host, port).getFirst();
            }

            @Override
            public List<InetSocketAddress> resolveAll(String host, int port) throws java.net.UnknownHostException {
                List<InetSocketAddress> all = new ArrayList<>();
                for (String a : host.equals("two.test") ? List.of("127.0.0.3", SECOND) : List.of(host)) {
                    all.add(new InetSocketAddress(InetAddress.getByName(a), port));
                }
                return all;
            }
        }));
        Opened alices = open(Lasting.TUNNEL, "alice", "two.test");
        alices.goesOn();
        proxy.reload(b -> b.withDestinationPolicy(TestBootstrap.policy().toBuilder().deny(denied).build()));
        if (denied.startsWith(SECOND)) alices.hasEnded();
        else alices.goesOn();
    }

    static Stream<Arguments> waiting() {
        List<Arguments> all = new ArrayList<>();
        for (Change change : Change.values()) {
            for (Speaks speaks : Speaks.values()) {
                for (boolean body : new boolean[] {false, true}) all.add(Arguments.of(change, speaks, body));
            }
        }
        return all.stream();
    }

    /**
     * A request that the server has not answered yet, with all of its body or half of it: it ends, is not sent again
     * by the retry policy, and is no failure of the server's, which a single one would eject.
     */
    @ParameterizedTest
    @MethodSource("waiting")
    void aRequestThatWaitsEndsAsNoFailureOfTheServers(Change change, Speaks speaks, boolean body) throws Exception {
        start(Lasting.TUNNEL, b -> {
            b.withOutlierDetection(OutlierDetection.builder().consecutive5xx(1).consecutiveGatewayFailure(1).maxEjectionPercent(100).build());
            // (With one, a body is sent once it is there whole.)
            if (!body) b.withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.values()).numRetries(3).build());
        });
        String target = SECOND + ":" + plainPort;
        String method = body ? "PUT" : "GET";
        InputStream in;
        switch (speaks) {
            case HTTP1 -> {
                Socket s = http1();
                write(s.getOutputStream(), method + " http://" + target + "/wait HTTP/1.1\r\nHost: " + target + "\r\nProxy-Authorization: "
                        + basic("alice") + "\r\n" + (body ? "Content-Length: 10\r\n\r\nhalf" : "\r\n"));
                in = s.getInputStream();
            }
            case HTTP2 -> in = http2().open(h2(":method", method, ":scheme", "http", ":authority", target, ":path", "/wait",
                    "proxy-authorization", basic("alice")), !body).in();
            default -> {
                http3().send(List.of(new HeaderField(":method", method), new HeaderField(":scheme", "http"),
                        new HeaderField(":authority", target), new HeaderField(":path", "/wait"),
                        new HeaderField("proxy-authorization", basic("alice"))), !body);
                in = InputStream.nullInputStream();
            }
        }
        Served waits = served();
        proxy.reload(change);
        waits.ended.get(10, TimeUnit.SECONDS);
        CompletableFuture.runAsync(() -> {
            try {
                in.transferTo(OutputStream.nullOutputStream());
            } catch (IOException e) {
                // reset
            }
        }, r -> Thread.ofVirtual().start(r)).get(10, TimeUnit.SECONDS);
        endedByTheReload(false);
        assertEquals(null, served.poll(300, TimeUnit.MILLISECONDS), "sent again");
        if (change != Change.DESTINATION_DENIED) {
            assertEquals(200, requests(speaks).status("bob", SECOND), "the server was ejected");
        }
    }

    /** Where a body that is held whole is as the reload comes. */
    enum HeldBody { HALF_A_REQUEST, A_REQUEST, FOR_A_RETRY, HALF_A_RESPONSE }

    static Stream<Arguments> held() {
        return java.util.Arrays.stream(HeldBody.values()).flatMap(h -> java.util.Arrays.stream(Speaks.values()).map(s -> Arguments.of(h, s)));
    }

    /** A request that ends gives back what it held of the memory for bodies, wherever it was. */
    @ParameterizedTest
    @MethodSource("held")
    void aBodyHeldWholeIsGivenBack(HeldBody held, Speaks speaks) throws Exception {
        start(Lasting.TUNNEL, b -> {
            if (held == HeldBody.FOR_A_RETRY) {
                b.withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.values()).numRetries(3).build());
                return;
            }
            b.withFiltersSource(new HttpFiltersSourceAdapter() {
                @Override
                public int getMaximumRequestBufferSizeInBytes() {
                    return held == HeldBody.HALF_A_RESPONSE ? 0 : 2_000_000;
                }

                @Override
                public int getMaximumResponseBufferSizeInBytes() {
                    return held == HeldBody.HALF_A_RESPONSE ? 2_000_000 : 0;
                }
            });
        });
        String target = SECOND + ":" + plainPort;
        boolean request = held != HeldBody.HALF_A_RESPONSE;
        String method = request ? "PUT" : "GET";
        String path = request ? "/wait" : "/slow";
        // (Little enough for the windows of a new stream.)
        byte[] body = new byte[held == HeldBody.HALF_A_REQUEST ? 20_000 : 40_000];
        switch (speaks) {
            case HTTP1 -> {
                Socket s = http1();
                write(s.getOutputStream(), method + " http://" + target + path + " HTTP/1.1\r\nHost: " + target + "\r\nProxy-Authorization: "
                        + basic("alice") + "\r\n" + (request ? "Content-Length: 40000\r\n" : "") + "\r\n");
                if (request) s.getOutputStream().write(body);
            }
            case HTTP2 -> {
                H2StreamClient.Stream s = http2().open(h2(":method", method, ":scheme", "http", ":authority", target, ":path", path,
                        "proxy-authorization", basic("alice")), !request);
                if (request) s.out().write(body);
                if (request && held != HeldBody.HALF_A_REQUEST) s.end();
            }
            default -> {
                H3TestClient h3 = http3();
                var s = h3.send(List.of(new HeaderField(":method", method), new HeaderField(":scheme", "http"),
                        new HeaderField(":authority", target), new HeaderField(":path", path),
                        new HeaderField("proxy-authorization", basic("alice"))), !request);
                if (request) new io.github.mahmoudimus.http3.Http3FrameWriter(s.getOutputStream()).writeData(body, 0, body.length);
                if (request && held != HeldBody.HALF_A_REQUEST) s.getOutputStream().close();
            }
        }
        if (held != HeldBody.HALF_A_REQUEST) served();
        TestSupport.eventually("the body is held", () -> org.microproxy.impl.HeldBytesProbe.held(proxy) >= (request ? body.length : 1));
        proxy.reload(Change.LOGIN_REMOVED);
        TestSupport.eventually("all is given back", () -> org.microproxy.impl.HeldBytesProbe.held(proxy) == 0);
        endedByTheReload(false);
    }

    static Stream<Arguments> lateComers() {
        List<Arguments> all = new ArrayList<>();
        for (Change change : List.of(Change.LOGIN_REMOVED, Change.DESTINATION_DENIED)) {
            for (String step : List.of("login", "destination", "connected")) {
                for (Lasting lasting : Lasting.values()) {
                    // (No address is connected to for a UDP flow; and SOCKS logs in before its request.)
                    if (step.equals("destination") && lasting.udp()) continue;
                    if (step.equals("login") && lasting == Lasting.SOCKS) continue;
                    all.add(Arguments.of(change, step, lasting));
                }
            }
        }
        return all.stream();
    }

    /**
     * The late comer: judged by the old settings, and holding something by them only after the reload has
     * looked through what is open. It is refused, or ends as the others do.
     */
    @ParameterizedTest
    @MethodSource("lateComers")
    void whatWasJudgedBeforeAndBeginsAfterEndsToo(Change change, String step, Lasting lasting) throws Exception {
        start(lasting);
        AtomicInteger reloads = new AtomicInteger();
        Opened alices = null;
        try (AutoCloseable hook = ReloadProbe.asItWasJudged(step, () -> {
            reloads.incrementAndGet(); // (first: the reload may end what this is about, and the test goes on)
            proxy.reload(change);
        })) {
            alices = open(lasting, "alice", SECOND);
        } catch (AssertionError | IOException e) {
            // refused, or ended before it had begun
        }
        assertEquals(1, reloads.get(), "the step was not met");
        if (alices != null) {
            if (lasting.udp()) alices.served().ended.complete(null);
            alices.hasEnded();
        } else {
            for (Served s; (s = served.poll(500, TimeUnit.MILLISECONDS)) != null; ) {
                if (!lasting.udp()) s.ended.get(10, TimeUnit.SECONDS);
            }
        }
        flows.await("a record of why", r -> "settings_changed".equals(r.responseCodeDetails()));
        open(lasting, "bob", FIRST).goesOn();
    }

    /** The same moment, with a reload that takes nothing away: what began goes on. */
    @ParameterizedTest
    @EnumSource(Lasting.class)
    void aReloadInThatMomentEndsNothingThatIsAllowed(Lasting lasting) throws Exception {
        start(lasting);
        AtomicInteger reloads = new AtomicInteger();
        Opened alices;
        try (AutoCloseable hook = ReloadProbe.asItWasJudged("connected", () -> {
            proxy.reload(b -> b.withDestinationPolicy(TestBootstrap.policy().toBuilder().deny("127.0.0.3/32").build()));
            reloads.incrementAndGet();
        })) {
            alices = open(lasting, "alice", SECOND);
        }
        assertEquals(1, reloads.get(), "the step was not met");
        alices.goesOn();
    }

    /** A reload that changes nothing for them ends neither. */
    @ParameterizedTest
    @EnumSource(Lasting.class)
    void whatIsStillAllowedGoesOn(Lasting lasting) throws Exception {
        start(lasting);
        Opened alices = open(lasting, "alice", SECOND);
        Opened bobs = open(lasting, "bob", FIRST);
        // (The same users with the same rights, read anew, and one more.)
        proxy.reload(b -> b.withProxyAuthenticator(
                BasicCredentials.builder().add("alice", "pw").add("bob", "pw").add("carol", "pw").build()));
        proxy.reload(b -> b.withDestinationPolicy(TestBootstrap.policy().toBuilder().deny("127.0.0.3/32").build()));
        alices.goesOn();
        bobs.goesOn();
    }

    // ---- the next request -----------------------------------------------------------------------

    /** A way to send requests one after another on one connection. */
    enum Speaks { HTTP1, HTTP2, HTTP3 }

    /** Sends requests for {@code /now} on one connection, each with the credentials given, or none. */
    private interface Requests {
        int status(String user, String server) throws Exception;
    }

    private Requests requests(Speaks speaks) throws Exception {
        return switch (speaks) {
            case HTTP1 -> {
                Socket s = http1();
                yield (user, server) -> {
                    String target = server + ":" + plainPort;
                    write(s.getOutputStream(), "GET http://" + target + "/now HTTP/1.1\r\nHost: " + target + "\r\n"
                            + (user == null ? "" : "Proxy-Authorization: " + basic(user) + "\r\n") + "\r\n");
                    String head;
                    try {
                        head = readUntil(s.getInputStream(), "\r\n\r\n");
                    } catch (IOException e) {
                        return 0;
                    }
                    if (head.isEmpty()) return 0;
                    int length = Integer.parseInt(head.replaceAll("(?is).*content-length: *(\\d+).*", "$1"));
                    s.getInputStream().readNBytes(length);
                    return Integer.parseInt(head.substring(9, 12));
                };
            }
            case HTTP2 -> {
                H2StreamClient h2 = http2();
                yield (user, server) -> {
                    List<io.github.mahmoudimus.http2.HeaderField> fields = new ArrayList<>(h2(":method", "GET", ":scheme", "http",
                            ":authority", server + ":" + plainPort, ":path", "/now"));
                    if (user != null) fields.addAll(h2("proxy-authorization", basic(user)));
                    H2StreamClient.Stream s = h2.open(fields, true);
                    int status = s.status();
                    s.readAll();
                    return status;
                };
            }
            case HTTP3 -> {
                H3TestClient h3 = http3();
                yield (user, server) -> {
                    List<HeaderField> fields = new ArrayList<>(List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "http"),
                            new HeaderField(":authority", server + ":" + plainPort), new HeaderField(":path", "/now")));
                    if (user != null) fields.add(new HeaderField("proxy-authorization", basic(user)));
                    return h3.readResponse(h3.send(fields, true)).status();
                };
            }
        };
    }

    static Stream<Arguments> nextRequests() {
        List<Arguments> all = new ArrayList<>();
        for (Change change : Change.values()) {
            for (Speaks speaks : Speaks.values()) all.add(Arguments.of(change, speaks));
        }
        return all.stream();
    }

    /** The next request on an open connection goes by the new settings, though the connection's user was let in by the old. */
    @ParameterizedTest
    @MethodSource("nextRequests")
    void theNextRequestGoesByTheNewSettings(Change change, Speaks speaks) throws Exception {
        start(Lasting.TUNNEL);
        Requests requests = requests(speaks);
        assertEquals(200, requests.status("alice", SECOND));
        proxy.reload(change);
        boolean loggedIn = change == Change.BINDING_NARROWED || change == Change.DESTINATION_DENIED;
        int status = requests.status("alice", SECOND);
        // (Over HTTP/1.1 the last request may have been under way still as the reload came: then the connection is closed.)
        assertTrue(status == (loggedIn ? 403 : 407) || status == 0 && speaks == Speaks.HTTP1, "" + status);
        // (Bob, whom the change is not about, on the same connection if it is still there, as HTTP/2's and HTTP/3's is.)
        if (speaks == Speaks.HTTP1) requests = requests(speaks);
        assertEquals(200, requests.status("bob", FIRST));
    }

    /** An HTTP/1.1 connection that alice logged in on: a request without credentials was hers, and is nobody's any more. */
    @ParameterizedTest
    @EnumSource(value = Change.class, names = {"LOGIN_REMOVED", "PASSWORD_CHANGED"})
    void aConnectionIsNotLoggedInAnyMore(Change change) throws Exception {
        start(Lasting.TUNNEL);
        Requests requests = requests(Speaks.HTTP1);
        assertEquals(200, requests.status("alice", SECOND));
        assertEquals(200, requests.status(null, SECOND), "logged in with the connection");
        proxy.reload(change);
        // (Its last request may have been under way still as the reload came: then the connection is closed.)
        int status = requests.status(null, SECOND);
        assertTrue(status == 407 || status == 0, "" + status);
    }

    /** A load balancer that is trusted no more: what it says of its clients counts for nothing from the next request on. */
    @org.junit.jupiter.api.Test
    void aConnectionOfAProxyTrustedNoMoreSpeaksForItself() throws Exception {
        List<String> clients = new CopyOnWriteArrayList<>();
        HttpProxyServer server = TestBootstrap.bootstrap().withPort(0).withTrustedProxies("127.0.0.0/8")
                .withFiltersSource(new HttpFiltersSourceAdapter() {
                    @Override
                    public HttpFilters filterRequest(org.microproxy.http.HttpRequest request, FlowContext flow) {
                        clients.add(flow.getClientAddress().getAddress().getHostAddress());
                        return new HttpFiltersAdapter(request, flow) {
                            @Override
                            public org.microproxy.http.HttpResponse clientToProxyRequest(org.microproxy.http.HttpObject o) {
                                return new org.microproxy.http.DefaultFullHttpResponse(org.microproxy.http.HttpVersion.HTTP_1_1,
                                        org.microproxy.http.HttpResponseStatus.OK);
                            }
                        };
                    }
                }).start();
        try (Socket s = new Socket(server.getListenAddress().getAddress(), server.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            for (int i = 0; i < 2; i++) {
                TestSupport.write(s.getOutputStream(), "GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\nX-Forwarded-For: 203.0.113.7\r\n\r\n");
                assertTrue(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
                if (i == 0) server.reload(b -> b.withTrustedProxies("192.0.2.1/32"));
            }
            assertEquals(List.of("203.0.113.7", "127.0.0.1"), clients);
        } finally {
            server.abort();
        }
    }

    /** The first login: a connection from before it, which has no user, is not taken for one that logged in. */
    @ParameterizedTest
    @EnumSource(Speaks.class)
    void aConnectionFromBeforeTheFirstLoginHasToLogIn(Speaks speaks) throws Exception {
        start(Lasting.TUNNEL);
        proxy.reload(b -> b.withProxyAuthenticator(null));
        Requests requests = requests(speaks);
        assertEquals(200, requests.status(null, FIRST));
        proxy.reload(b -> b.withProxyAuthenticator(BasicCredentials.builder().add("bob", "pw").build()));
        // (As above: it may have been closed instead.)
        int status = requests.status(null, FIRST);
        assertTrue(status == 407 || status == 0, "" + status);
        if (speaks == Speaks.HTTP1) requests = requests(speaks);
        assertEquals(200, requests.status("bob", FIRST));
    }

    /**
     * A session that alice opened: its client cannot log in inside it, so that its next request is refused
     * and it ends, where her login or her rights to the server are gone. Bob's goes on.
     */
    @ParameterizedTest
    @EnumSource(Change.class)
    void aSessionGoesOnOnlyWithItsUsersRights(Change change) throws Exception {
        start(Lasting.DOWNLOAD_IN_A_SESSION);
        Socket alices = session("alice", SECOND);
        Socket bobs = session("bob", FIRST);
        assertEquals(200, inSession(alices, SECOND));
        assertEquals(200, inSession(bobs, FIRST));
        proxy.reload(change);
        int status;
        try {
            status = inSession(alices, SECOND);
        } catch (IOException e) {
            status = 0; // (it had ended already)
        }
        assertTrue(status == 403 || status == 0, "" + status);
        try {
            assertEquals(-1, alices.getInputStream().read());
        } catch (IOException e) {
            // reset
        }
        assertEquals(200, inSession(bobs, FIRST));
    }

    private Socket session(String user, String server) throws Exception {
        Socket s = http1();
        s.setSoTimeout(20_000);
        String target = server + ":" + tlsPort;
        write(s.getOutputStream(), "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\nProxy-Authorization: " + basic(user) + "\r\n\r\n");
        assertStarts("HTTP/1.1 200", readUntil(s.getInputStream(), "\r\n\r\n"));
        SSLSocket inner = (SSLSocket) CA.clientContext().getSocketFactory().createSocket(s, server, tlsPort, true);
        inner.startHandshake();
        return inner;
    }

    private int inSession(Socket s, String server) throws IOException {
        write(s.getOutputStream(), "GET /now HTTP/1.1\r\nHost: " + server + ":" + tlsPort + "\r\n\r\n");
        String head = readUntil(s.getInputStream(), "\r\n\r\n");
        if (head.isEmpty()) return 0;
        s.getInputStream().readNBytes(Integer.parseInt(head.replaceAll("(?is).*content-length: *(\\d+).*", "$1")));
        return Integer.parseInt(head.substring(9, 12));
    }
}
