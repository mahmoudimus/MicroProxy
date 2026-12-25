package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.eventually;

import com.sun.net.httpserver.HttpsServer;
import java.io.IOException;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.WebSocketFrame;
import org.microproxy.http.WebSocketMessage;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tcp.TcpContext;
import org.microproxy.tcp.TcpInterceptor;
import org.microproxy.tcp.TcpMessage;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/** A hook that may change or drop traffic and fails has not judged it: nothing passes, whichever way it came. */
@Timeout(60)
class HookFailureTest {

    private static final HttpFilters BROKEN = new HttpFilters() {
        @Override
        public WebSocketMessage filterWebSocketMessage(WebSocketMessage message, boolean fromClient) {
            if (message.text().contains("FORBIDDEN")) throw new IllegalStateException("broken hook");
            return message;
        }
    };

    private final List<AutoCloseable> closeables = new CopyOnWriteArrayList<>();
    private final List<FlowRecord> records = new CopyOnWriteArrayList<>();
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables.reversed()) c.close();
    }

    private void start(HttpProxyServerBootstrap bootstrap, HttpFilters filters) {
        bootstrap.withPort(0).withMetrics(true).plusActivityTracker(new ActivityTracker() {
            @Override
            public void flowEnded(FlowRecord record) {
                records.add(record);
            }
        });
        if (filters != null) {
            bootstrap.withFiltersSource(new HttpFiltersSourceAdapter() {
                @Override
                public HttpFilters filterRequest(HttpRequest request, FlowContext flow) {
                    return filters;
                }
            });
        }
        proxy = bootstrap.start();
        closeables.add(proxy::abort);
    }

    private long stat(String name) {
        StatsRegistry r = proxy.getStats();
        return MetricsAssertions.value(r, name);
    }

    private FlowRecord record(FlowRecord.Kind kind) {
        eventually("a record of the " + kind, () -> records.stream().anyMatch(r -> r.kind() == kind));
        return records.stream().filter(r -> r.kind() == kind).findFirst().orElseThrow();
    }

    private static void assertClosed(int code, WebSocketPeer client, WebSocketPeer.Server server) throws Exception {
        assertEquals(code, client.readMessage().closeCode());
        eventually("the server to get the close", () -> !server.received.isEmpty());
        assertEquals(1, server.received.size(), server.texts().toString());
        assertEquals(code, server.received.getFirst().closeCode());
    }

    @Test
    void aWebSocketIsClosedLoggedAndCounted() throws Exception {
        start(TestBootstrap.bootstrap(), BROKEN);
        try (WebSocketPeer.Server server = new WebSocketPeer.Server(null);
                WebSocketPeer client = WebSocketPeer.connect(proxy, server.port(), null)) {
            client.sendText("FORBIDDEN");
            assertClosed(1011, client, server);
        }
        FlowRecord r = record(FlowRecord.Kind.WEBSOCKET);
        assertTrue(r.responseFlags().contains(ResponseFlag.LOCAL_RESET), r.responseFlags().toString());
        assertEquals("websocket_message_hook_failed", r.responseCodeDetails());
        assertEquals(1, stat("hooks.websocket_message.errors"));
    }

    /** The message hook, behind HTTP/2, inside an intercepted session, and through a chained proxy. */
    @ParameterizedTest
    @ValueSource(strings = {"h2", "tls", "chained"})
    void whicheverWayTheWebSocketCame(String way) throws Exception {
        HttpProxyServerBootstrap bootstrap = TestBootstrap.bootstrap();
        CertificateAuthority originCa = CertificateAuthority.generate("Hook Failure Origin CA");
        CertificateAuthority proxyCa = CertificateAuthority.generate("Hook Failure Proxy CA");
        switch (way) {
            case "h2" -> bootstrap.withHttp2Cleartext(true);
            case "tls" -> bootstrap.withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()));
            default -> {
                HttpProxyServer next = TestBootstrap.bootstrap().withPort(0).start();
                closeables.add(next::abort);
                bootstrap.withChainProxyManager((request, queue, details) ->
                        queue.add(ChainTestSupport.http(next.getListenAddress())));
            }
        }
        start(bootstrap, BROKEN);
        try (WebSocketPeer.Server server = new WebSocketPeer.Server(null, way.equals("tls")
                ? originCa.serverContext("localhost", "127.0.0.1") : null)) {
            switch (way) {
                case "h2" -> {
                    try (H2StreamClient c = H2StreamClient.cleartext(proxy.getListenAddress(), "127.0.0.1:" + server.port())) {
                        H2StreamClient.Stream ws = c.open(c.webSocket("/chat"), false);
                        assertEquals(200, ws.status());
                        WebSocketPeer peer = WebSocketPeer.client(ws.in(), ws.out(), null);
                        peer.sendText("FORBIDDEN");
                        assertClosed(1011, peer, server);
                    }
                }
                case "tls" -> {
                    try (SSLSocket tls = TlsHellos.throughConnect(proxy, "127.0.0.1:" + server.port(), "localhost",
                            proxyCa.clientContext(), "http/1.1")) {
                        TestSupport.write(tls.getOutputStream(), "GET /chat HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
                                + "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                                + "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n");
                        String head = TestSupport.readUntil(tls.getInputStream(), "\r\n\r\n");
                        assertTrue(head.startsWith("HTTP/1.1 101"), head);
                        WebSocketPeer peer = WebSocketPeer.client(tls.getInputStream(), tls.getOutputStream(), null);
                        peer.sendText("FORBIDDEN");
                        assertClosed(1011, peer, server);
                    }
                }
                default -> {
                    try (WebSocketPeer peer = WebSocketPeer.connect(proxy, server.port(), null)) {
                        peer.sendText("FORBIDDEN");
                        assertClosed(1011, peer, server);
                    }
                }
            }
        }
    }

    /** The frame hook alone: one it fails on, and ones RFC 6455 forbids, the first a length of 64 one-bits. */
    @ParameterizedTest
    @ValueSource(strings = {"FORBIDDEN", "82ffffffffffffffffff00000000", "838000000000", "c18000000000", "098000000000"})
    void framesWithoutAVerdict(String frame) throws Exception {
        start(TestBootstrap.bootstrap(), new HttpFilters() {
            @Override
            public WebSocketFrame filterWebSocketFrame(WebSocketFrame frame, boolean fromClient) {
                if (frame.payloadAsText().contains("FORBIDDEN")) throw new IllegalStateException("broken hook");
                return frame;
            }
        });
        boolean fails = frame.equals("FORBIDDEN");
        try (WebSocketPeer.Server server = new WebSocketPeer.Server(null);
                WebSocketPeer client = WebSocketPeer.connect(proxy, server.port(), null)) {
            if (fails) client.sendText(frame);
            else client.sendRaw(java.util.HexFormat.of().parseHex(frame));
            assertClosed(fails ? 1011 : 1002, client, server);
        }
        assertEquals(fails ? 0 : 1, stat("websocket.unjudged"));
        assertEquals(fails ? "websocket_frame_hook_failed" : "websocket_hook_failed",
                record(FlowRecord.Kind.WEBSOCKET).responseCodeDetails());
    }

    /** A control frame between a message's frames, and what comes after a close, change nothing. */
    @Test
    void inPiecesWithControlFramesBetween() throws Exception {
        start(TestBootstrap.bootstrap(), BROKEN);
        try (WebSocketPeer.Server server = new WebSocketPeer.Server(null);
                WebSocketPeer client = WebSocketPeer.connect(proxy, server.port(), null)) {
            client.send(WebSocketFrame.of(false, 0, WebSocketFrame.OPCODE_TEXT, "FORB".getBytes()));
            client.send(WebSocketFrame.of(true, 0, WebSocketFrame.OPCODE_PING, "x".getBytes()));
            client.send(WebSocketFrame.of(true, 0, WebSocketFrame.OPCODE_CONTINUATION, "IDDEN".getBytes()));
            assertEquals(1011, client.readMessage().closeCode());
            eventually("the server to get the close", () -> server.received.size() == 2);
            assertEquals(WebSocketFrame.OPCODE_PING, server.received.getFirst().opcode());
            assertEquals(1011, server.received.getLast().closeCode());
        }
        try (WebSocketPeer.Server server = new WebSocketPeer.Server(null);
                WebSocketPeer client = WebSocketPeer.connect(proxy, server.port(), null)) {
            client.send(WebSocketFrame.close(1000, ""));
            client.sendText("FORBIDDEN");
            eventually("the server to get the closes", () -> !server.received.isEmpty());
            assertTrue(server.texts().stream().noneMatch(t -> t.contains("FORBIDDEN")), server.texts().toString());
        }
    }

    /** A filter that only watches frames disturbs nothing: not by throwing, nor by what it could not make sense of. */
    @Test
    void watchersDoNotDisturb() throws Exception {
        AtomicInteger seen = new AtomicInteger();
        start(TestBootstrap.bootstrap(), new HttpFilters() {
            @Override
            public void webSocketFrameReceived(WebSocketFrame frame, boolean fromClient) {
                seen.incrementAndGet();
                throw new IllegalStateException("broken watcher");
            }
        });
        try (WebSocketPeer.Server server = new WebSocketPeer.Server("x-own");
                WebSocketPeer client = WebSocketPeer.connect(proxy, server.port(), "x-own")) {
            client.sendText("ping");
            assertEquals("echo:ping", client.readMessage().text());
            client.send(WebSocketFrame.of(true, 2, WebSocketFrame.OPCODE_TEXT, "ping again".getBytes()));
            assertEquals("echo:ping again", client.readMessage().text());
            assertEquals(4, seen.get());
        }
    }

    /** One filter that watches and throws, and one that judges: the frame is judged, whatever the failure mode. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aBrokenWatcherIsNoVerdict(boolean allow) throws Exception {
        start(TestBootstrap.bootstrap().withHookFailureModeAllow(allow), new HttpFilters() {
            @Override
            public void webSocketFrameReceived(WebSocketFrame frame, boolean fromClient) {
                throw new AssertionError("broken watcher");
            }

            @Override
            public WebSocketFrame filterWebSocketFrame(WebSocketFrame frame, boolean fromClient) {
                return new String(frame.payload()).contains("FORBIDDEN") ? null : frame;
            }
        });
        try (WebSocketPeer.Server server = new WebSocketPeer.Server(null);
                WebSocketPeer client = WebSocketPeer.connect(proxy, server.port(), null)) {
            client.sendText("ping FORBIDDEN");
            client.sendText("ping");
            assertEquals("echo:ping", client.readMessage().text());
            assertEquals(List.of("ping"), server.texts());
        }
    }

    /** A frame too large to be shown is not judged by its absence, unless every filter says that it knows. */
    @ParameterizedTest
    @ValueSource(strings = {"unaware", "aware", "both"})
    void aFrameTooLargeToBeShown(String who) throws Exception {
        class Judge implements HttpFilters {
            final boolean aware;

            Judge(boolean aware) {
                this.aware = aware;
            }

            @Override
            public WebSocketFrame filterWebSocketFrame(WebSocketFrame frame, boolean fromClient) {
                if (aware && frame.isTruncated()) return null;
                return frame.payload() != null && new String(frame.payload()).contains("FORBIDDEN") ? null : frame;
            }

            @Override
            public boolean takesTruncatedWebSocketFrames() {
                return aware;
            }
        }
        HttpFilters aware = new Judge(true);
        HttpFilters unaware = new Judge(false);
        proxy = TestBootstrap.bootstrap().withPort(0).withMaxWebSocketFrameBufferSize(1000).withFiltersSource(switch (who) {
            case "both" -> HttpFiltersChain.of((r, f) -> aware, (r, f) -> unaware);
            case "aware" -> HttpFiltersChain.of((r, f) -> aware, (r, f) -> new HttpFilters() {});
            default -> (r, f) -> unaware;
        }).start();
        closeables.add(proxy::abort);
        try (WebSocketPeer.Server server = new WebSocketPeer.Server(null);
                WebSocketPeer client = WebSocketPeer.connect(proxy, server.port(), null)) {
            client.sendText("FORBIDDEN" + " ".repeat(1000));
            if (who.equals("aware")) {
                client.sendText("ping");
                assertEquals("echo:ping", client.readMessage().text());
                assertEquals(List.of("ping"), server.texts());
            } else {
                assertClosed(1009, client, server);
            }
        }
    }

    /** Memory that runs out is no hook's failure to be waved through. */
    @Test
    void whatIsFatalToTheJvmNeverPasses() throws Exception {
        start(TestBootstrap.bootstrap().withHookFailureModeAllow(true), new HttpFilters() {
            @Override
            public WebSocketMessage filterWebSocketMessage(WebSocketMessage message, boolean fromClient) {
                throw new OutOfMemoryError("none left");
            }
        });
        try (WebSocketPeer.Server server = new WebSocketPeer.Server(null);
                WebSocketPeer client = WebSocketPeer.connect(proxy, server.port(), null)) {
            client.sendText("FORBIDDEN");
            assertClosed(1011, client, server);
        }
    }

    @Test
    void aServerThatAgreesOnAnExtensionOfItsOwn() throws Exception {
        start(TestBootstrap.bootstrap(), BROKEN);
        try (WebSocketPeer.Server server = new WebSocketPeer.Server("x-own")) {
            IOException e = assertThrows(IOException.class, () -> WebSocketPeer.connect(proxy, server.port(), "x-own"));
            assertTrue(e.getMessage().contains("HTTP/1.1 502"), e.getMessage());
        }
    }

    @Test
    void aServerThatSwitchesToSomethingElse() throws Exception {
        start(TestBootstrap.bootstrap(), BROKEN);
        try (TestSupport.RawServer server = TestSupport.rawServer(s -> {
            TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 101 Switching\r\nUpgrade: websocket2\r\nConnection: Upgrade\r\n\r\nFORBIDDEN");
        })) {
            IOException e = assertThrows(IOException.class, () -> WebSocketPeer.connect(proxy, server.port(), null));
            assertTrue(e.getMessage().contains("HTTP/1.1 502"), e.getMessage());
            assertEquals(1, stat("websocket.unjudged"));
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aTunnelEnds(boolean atStart) throws Exception {
        AtomicInteger ended = new AtomicInteger();
        List<String> events = new CopyOnWriteArrayList<>();
        start(TestBootstrap.bootstrap().withTcpInterceptor(new TcpInterceptor() {
            @Override
            public void tcpStart(TcpContext ctx) {
                if (atStart) throw new IllegalStateException("broken hook");
            }

            @Override
            public byte[] tcpMessage(TcpMessage m, TcpContext ctx) {
                if (!atStart) throw new IllegalStateException("broken hook");
                return m.data();
            }

            @Override
            public void tcpError(TcpContext ctx, Throwable e) {
                events.add(e.getMessage());
            }
        }), null);
        StringBuffer got = new StringBuffer();
        try (TestSupport.RawServer server = TestSupport.rawServer(s -> {
            try {
                for (int b; (b = s.getInputStream().read()) >= 0; ) got.append((char) b);
            } finally {
                ended.incrementAndGet();
            }
        }); Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, "127.0.0.1:" + server.port())));
            try {
                TestSupport.write(client.getOutputStream(), "FORBIDDEN");
            } catch (IOException closed) {
                // (Closed before it was sent.)
            }
            eventually("the tunnel to end", () -> ended.get() == 1 && !events.isEmpty());
            assertEquals("", got.toString());
            assertEquals(List.of("the TCP hook failed"), events);
        }
        FlowRecord r = record(FlowRecord.Kind.TCP);
        assertTrue(r.responseFlags().contains(ResponseFlag.LOCAL_RESET), r.responseFlags().toString());
        assertEquals("tcp_hook_failed", r.responseCodeDetails());
    }

    enum Decision { CONNECT, HELLO, MANAGER }

    /** No answer whether to intercept is neither yes nor no: the client is refused, unless tunnels unseen are asked for. */
    @ParameterizedTest
    @EnumSource(Decision.class)
    void aDecisionToInterceptThatFails(Decision which) throws Exception {
        CertificateAuthority originCa = CertificateAuthority.generate("Undecided Origin CA");
        CertificateAuthority proxyCa = CertificateAuthority.generate("Undecided Proxy CA");
        HttpsServer origin = TestSupport.httpsOrigin(originCa.serverContext("localhost", "127.0.0.1"), TestSupport.echo());
        closeables.add(() -> origin.stop(0));
        String target = "127.0.0.1:" + origin.getAddress().getPort();
        HttpFilters filters = new HttpFilters() {
            @Override
            public boolean proxyToServerAllowMitm() {
                if (which == Decision.CONNECT) throw new IllegalStateException("broken hook");
                return true;
            }

            @Override
            public boolean proxyToServerAllowMitm(ClientHello hello) {
                if (which == Decision.HELLO) throw new IllegalStateException("broken hook");
                return true;
            }
        };
        for (boolean allow : new boolean[] {false, true}) {
            start(TestBootstrap.bootstrap().withHookFailureModeAllow(allow).withManInTheMiddle(
                    new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()) {
                        @Override
                        public boolean shouldIntercept(ClientHello hello, FlowContext flow) {
                            if (which == Decision.MANAGER) throw new IllegalStateException("broken manager");
                            return true;
                        }
                    }), filters);
            if (allow) {
                try (SSLSocket tls = TlsHellos.throughConnect(proxy, target, "localhost", originCa.clientContext())) {
                    assertTrue(TlsHellos.issuer(tls).contains("Undecided Origin CA"), "a tunnel");
                }
            } else {
                assertThrows(IOException.class,
                        () -> TlsHellos.throughConnect(proxy, target, "localhost", originCa.clientContext()).close());
                assertEquals("interception_hook_failed", record(FlowRecord.Kind.TUNNEL).responseCodeDetails());
                if (which == Decision.CONNECT) {
                    try (Socket s = ChainTestSupport.open(proxy.getListenAddress())) {
                        assertEquals(500, ChainTestSupport.status(ChainTestSupport.connect(s, target)));
                    }
                }
            }
        }
    }

    /** The option lets everything pass that the proxy can still read, and the log says so when it starts. */
    @Test
    void theOptionNamesWhatItLetsThrough() throws Exception {
        List<String> warnings = new CopyOnWriteArrayList<>();
        Handler handler = new Handler() {
            @Override
            public void publish(LogRecord record) {
                if (record.getLevel().intValue() >= 900) warnings.add(record.getMessage());
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        Logger logger = Logger.getLogger("org.microproxy.impl.DefaultHttpProxyServer");
        logger.addHandler(handler);
        closeables.add(() -> logger.removeHandler(handler));
        start(TestBootstrap.bootstrap(), null);
        assertFalse(warnings.stream().anyMatch(w -> w.contains("hook_failure_mode_allow")), warnings.toString());
        start(TestBootstrap.bootstrap().withHookFailureModeAllow(true).withMaxWebSocketFrameBufferSize(1000), new HttpFilters() {
            @Override
            public WebSocketFrame filterWebSocketFrame(WebSocketFrame frame, boolean fromClient) {
                throw new IllegalStateException("broken hook");
            }
        });
        assertEquals(1, warnings.stream().filter(w -> w.contains("hook_failure_mode_allow") && w.contains("WebSocket")
                && w.contains("HTTPS")).count(), warnings.toString());
        try (WebSocketPeer.Server server = new WebSocketPeer.Server(null);
                WebSocketPeer client = WebSocketPeer.connect(proxy, server.port(), null)) {
            client.sendText("ping" + " ".repeat(2000));
            assertEquals(2009, client.readMessage().text().length(), "too large to be shown");
            client.sendRaw(java.util.HexFormat.of().parseHex("83800000" + "0000"));
            assertEquals(1002, client.readMessage().closeCode(), "no frame of RFC 6455");
        }
    }

    @Test
    void theOptionAsFlagPropertyAndInTheDump() throws Exception {
        java.util.Properties p = new java.util.Properties();
        p.setProperty("hook_failure_mode_allow", "true");
        java.net.InetSocketAddress any = new java.net.InetSocketAddress(TestSupport.LOOPBACK, 0);
        Launcher.Parsed parsed = Launcher.parse(new String[] {"--hook-failure-mode-allow"},
                new java.io.PrintStream(new java.io.ByteArrayOutputStream()));
        closeables.addAll(parsed.resources());
        assertEquals(List.of(true, true, false), List.of(dumped(org.microproxy.impl.BootstrapView.fromProperties(p).withAdmin(any)),
                dumped(parsed.bootstrap().withPort(0).withAdmin(any)), dumped(TestBootstrap.bootstrap().withAdmin(any))));
    }

    private Object dumped(HttpProxyServerBootstrap bootstrap) throws Exception {
        start(bootstrap, null);
        String dump = java.net.http.HttpClient.newHttpClient().send(java.net.http.HttpRequest.newBuilder(java.net.URI.create(
                "http://127.0.0.1:" + proxy.getAdminAddress().getPort() + "/config_dump")).build(),
                java.net.http.HttpResponse.BodyHandlers.ofString()).body();
        java.util.Map<?, ?> boot = (java.util.Map<?, ?>) ((java.util.Map<?, ?>) ((List<?>) ((java.util.Map<?, ?>)
                AdminTest.Json.parse(dump)).get("configs")).get(0)).get("bootstrap");
        return ((java.util.Map<?, ?>) boot.get("interceptors")).get("failure_mode_allow");
    }
}
