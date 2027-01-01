package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.eventually;
import static org.microproxy.TestSupport.readUntil;
import static org.microproxy.TestSupport.write;

import io.github.mahmoudimus.http3.HeaderField;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;
import org.microproxy.impl.ProxyUtils;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * A server may switch protocols only to one that the request's {@code Upgrade} names (RFC 9110
 * section 15.2.2). Any other {@code 101} would turn the connection into a tunnel that no filter sees,
 * for a client that goes on sending requests over it.
 */
@Timeout(60)
class UninvitedUpgradeTest {

    private final List<AutoCloseable> closeables = new CopyOnWriteArrayList<>();
    /** Request heads the server read, and what came after its {@code 101}. */
    private final List<String> requests = new CopyOnWriteArrayList<>();
    private final StringBuffer after = new StringBuffer();
    private final AtomicInteger closed = new AtomicInteger();
    private HttpProxyServer proxy;

    /** Refuses what has {@code secret} in its target, and judges WebSocket messages. */
    private static final HttpFiltersSource JUDGE = HttpFilters.builder()
            .onRequest(r -> r.uri().contains("secret") ? ProxyUtils.createFullHttpResponse(HttpVersion.HTTP_1_1,
                    HttpResponseStatus.FORBIDDEN, "blocked") : null)
            .onWebSocketMessage((m, fromClient) -> m.text().contains("secret") ? null : m)
            .build();

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables.reversed()) c.close();
    }

    private void start(HttpProxyServerBootstrap bootstrap) {
        proxy = bootstrap.withPort(0).start();
        closeables.add(proxy::abort);
    }

    /** A server that answers every request with {@code 101} and {@code fields}, and keeps what follows. */
    private TestSupport.RawServer server(String fields, javax.net.ssl.SSLContext tls) {
        TestSupport.RawServer server = TestSupport.rawServer(accepted -> {
            Socket s = accepted;
            if (tls != null) {
                SSLSocket secure = (SSLSocket) tls.getSocketFactory().createSocket(accepted, null, true);
                secure.setUseClientMode(false);
                s = secure;
            }
            String head = readUntil(s.getInputStream(), "\r\n\r\n");
            if (head.isEmpty()) return;
            requests.add(head);
            String key = WebSocketTestSupport.header(head, "Sec-WebSocket-Key");
            write(s.getOutputStream(), "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n" + fields
                    + (key == null ? "" : "Sec-WebSocket-Accept: " + WebSocketTestSupport.accept(key) + "\r\n") + "\r\n");
            try {
                for (int b; (b = s.getInputStream().read()) >= 0; ) after.append((char) b);
            } catch (IOException e) {
                // (Reset is closed too.)
            }
            closed.incrementAndGet();
        });
        closeables.add(server);
        return server;
    }

    private void assertRefused(String answer) {
        assertTrue(answer.startsWith("HTTP/1.1 502"), answer);
        eventually("the server's connection to close", () -> closed.get() == 1);
        assertEquals("", after.toString());
    }

    private Socket open() throws IOException {
        Socket s = ChainTestSupport.open(proxy.getListenAddress());
        closeables.add(s);
        s.setSoTimeout(10_000);
        return s;
    }

    /** Sends a request nobody may see pass, on a connection whose first request was answered with {@code 101}. */
    private String then(java.io.InputStream in, java.io.OutputStream out, String target) throws IOException {
        try {
            write(out, "GET " + target + " HTTP/1.1\r\nHost: x\r\n\r\n");
            return readUntil(in, "\r\n\r\n");
        } catch (SocketTimeoutException e) {
            return "nothing";
        } catch (IOException e) {
            return "";
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"plain", "post", "chained", "tls", "transparent", "connect"})
    void aPlainRequestAnsweredWith101(String way) throws Exception {
        CertificateAuthority originCa = CertificateAuthority.generate("Uninvited Origin CA");
        CertificateAuthority proxyCa = CertificateAuthority.generate("Uninvited Proxy CA");
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withFiltersSource(JUDGE);
        if (way.equals("tls")) b.withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()));
        if (way.equals("transparent")) b.withTransparent(true);
        TestSupport.RawServer server = server("Upgrade: websocket\r\n",
                way.equals("tls") ? originCa.serverContext("localhost", "127.0.0.1") : null);
        if (way.equals("chained") || way.equals("connect")) {
            // (A chained proxy that is the hostile server itself.)
            b.withChainProxyManager((request, queue, details) -> queue.add(ChainTestSupport.http(server.address())));
        }
        start(b);
        if (way.equals("tls")) {
            try (SSLSocket tls = TlsHellos.throughConnect(proxy, "127.0.0.1:" + server.port(), "localhost",
                    proxyCa.clientContext(), "http/1.1")) {
                write(tls.getOutputStream(), "GET /ok HTTP/1.1\r\nHost: localhost\r\n\r\n");
                String answer = readUntil(tls.getInputStream(), "\r\n\r\n");
                then(tls.getInputStream(), tls.getOutputStream(), "/secret");
                assertRefused(answer);
            }
            return;
        }
        String base = way.equals("chained") ? "http://example.test" : "http://127.0.0.1:" + server.port();
        Socket s = open();
        write(s.getOutputStream(), switch (way) {
            case "post" -> "POST " + base + "/ok HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nbody";
            case "connect" -> "CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: x\r\n\r\n";
            default -> "GET " + base + "/ok HTTP/1.1\r\nHost: x\r\n\r\n";
        });
        String answer = readUntil(s.getInputStream(), "\r\n\r\n");
        then(s.getInputStream(), s.getOutputStream(), base + "/secret");
        if (way.equals("post")) after.replace(0, Math.min(4, after.length()), "");
        assertRefused(answer);
    }

    @Test
    void overHttp2() throws Exception {
        start(TestBootstrap.bootstrap().withHttp2Cleartext(true).withFiltersSource(JUDGE));
        TestSupport.RawServer server = server("Upgrade: websocket\r\n", null);
        try (H2StreamClient c = H2StreamClient.cleartext(proxy.getListenAddress(), "127.0.0.1:" + server.port())) {
            H2StreamClient.Stream get = c.open(c.request("GET", "/ok"), true);
            assertEquals(502, get.status());
            eventually("the server's connection to close", () -> closed.get() == 1);
            assertEquals(403, c.open(c.request("GET", "/secret"), true).status(), "the connection goes on");
        }
        assertEquals("", after.toString());
    }

    @Test
    void overHttp3() throws Exception {
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        start(TestBootstrap.bootstrap().withSslContextSource(tls).withHttp3(true).withFiltersSource(JUDGE));
        TestSupport.RawServer server = server("Upgrade: websocket\r\n", null);
        InetSocketAddress at = new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        try (H3TestClient c = H3TestClient.connect(at, "localhost", tls.getCertificate())) {
            assertEquals(502, c.readResponse(c.send(List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "http"),
                    new HeaderField(":authority", "127.0.0.1:" + server.port()), new HeaderField(":path", "/ok")), true)).status());
            eventually("the server's connection to close", () -> closed.get() == 1);
        }
        // (The end of a stream that came a while after its head has gone on as a last chunk.)
        assertTrue(List.of("", "0\r\n\r\n").contains(after.toString()), after.toString());
    }

    /** What the request names, in full, and nothing else; without {@code Connection: Upgrade} it names nothing. */
    @ParameterizedTest
    @CsvSource({
        "websocket,Upgrade,websocket,true",
        "websocket,Upgrade,WebSocket,true",
        "websocket,Upgrade,foo,false",
        "websocket,Upgrade,'websocket, foo',false",
        "websocket,Upgrade,'',false",
        "chat/2,Upgrade,chat/2,true",
        "chat/2,Upgrade,chat/1,false",
        "chat/2,Upgrade,chat,false",
        "'foo, bar',Upgrade,bar,true",
        "chat/2,close,chat/2,false"})
    void onlyWhatTheRequestNames(String asked, String connection, String answered, boolean switches) throws Exception {
        // (Only a transparent proxy sends on other upgrades than to WebSocket.)
        start(TestBootstrap.bootstrap().withTransparent(true));
        TestSupport.RawServer server = server(answered.isEmpty() ? "" : "Upgrade: " + answered + "\r\n", null);
        Socket s = open();
        write(s.getOutputStream(), "GET http://127.0.0.1:" + server.port() + "/ok HTTP/1.1\r\nHost: x\r\nUpgrade: " + asked
                + "\r\nConnection: " + connection + "\r\nSec-WebSocket-Version: 13\r\n"
                + "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n");
        String answer = readUntil(s.getInputStream(), "\r\n\r\n");
        if (switches) {
            assertTrue(answer.startsWith("HTTP/1.1 101"), answer);
            write(s.getOutputStream(), "more");
            eventually("the bytes to pass", () -> after.toString().equals("more"));
        } else {
            assertRefused(answer);
        }
    }

    @Test
    void anUpgradeThatAFilterTookOut() throws Exception {
        start(TestBootstrap.bootstrap().withFiltersSource(HttpFilters.builder().beforeSending(r -> {
            r.headers().remove("Upgrade");
            r.headers().remove("Connection");
            return null;
        }).build()));
        TestSupport.RawServer server = server("Upgrade: websocket\r\n", null);
        IOException e = org.junit.jupiter.api.Assertions.assertThrows(IOException.class,
                () -> WebSocketPeer.connect(proxy, server.port(), null));
        assertEquals(null, WebSocketTestSupport.header(requests.getFirst(), "Upgrade"));
        assertRefused(e.getMessage().replace("no upgrade: ", ""));
    }

    /**
     * An ordinary proxy offers servers no other protocol than WebSocket, filters or not. A server that keeps to what it was
     * asked answers the request as any other, body and all; one that switches all the same is refused.
     */
    @ParameterizedTest
    @CsvSource({"none,true", "filter,true", "none,false", "filter,false"})
    void anOrdinaryProxyOffersNoOtherProtocol(String judge, boolean honours) throws Exception {
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap();
        if (judge.equals("filter")) b.withFiltersSource(JUDGE);
        start(b);
        TestSupport.RawServer server = !honours ? server("Upgrade: custom-proto\r\n", null) : TestSupport.rawServer(s -> {
            String head = readUntil(s.getInputStream(), "\r\n\r\n");
            requests.add(head);
            String body = new String(s.getInputStream().readNBytes(5), java.nio.charset.StandardCharsets.US_ASCII);
            write(s.getOutputStream(), WebSocketTestSupport.header(head, "Upgrade") == null
                    ? "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n" + body
                    : "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: custom-proto\r\n\r\n");
        });
        if (honours) closeables.add(server);
        Socket s = open();
        write(s.getOutputStream(), "POST http://127.0.0.1:" + server.port() + "/ok HTTP/1.1\r\nHost: x\r\nUpgrade: custom-proto\r\n"
                + "Connection: Upgrade\r\nContent-Length: 5\r\n\r\n");
        if (!honours) {
            // (It switches at the head, and would keep the body as what follows.)
            assertTrue(readUntil(s.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 502"));
        } else {
            write(s.getOutputStream(), "hello");
            String answer = readUntil(s.getInputStream(), "\r\n\r\n");
            assertTrue(answer.startsWith("HTTP/1.1 200"), answer);
            assertEquals("hello", new String(s.getInputStream().readNBytes(5), java.nio.charset.StandardCharsets.US_ASCII));
        }
        assertEquals(null, WebSocketTestSupport.header(requests.getFirst(), "Upgrade"));
    }

    /** What is left of a client's offers with a transparent proxy that looks at requests, and one that does not. */
    @ParameterizedTest
    @CsvSource({
        "filter,'websocket, h2c','Upgrade, HTTP2-Settings, keep-alive',websocket,'Upgrade, keep-alive'",
        "filter,h2c,'keep-alive, Upgrade, HTTP2-Settings',,keep-alive",
        "filter,H2C,'Upgrade, HTTP2-Settings',,",
        "filter,foo,Upgrade,foo,Upgrade",
        "none,'websocket, h2c','Upgrade, HTTP2-Settings','websocket, h2c','Upgrade, HTTP2-Settings'"})
    void whatATransparentProxyOffers(String judge, String upgrade, String connection, String upgradeSent, String connectionSent)
            throws Exception {
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withTransparent(true);
        if (judge.equals("filter")) b.withFiltersSource(JUDGE);
        start(b);
        TestSupport.RawServer server = server("Upgrade: h2c\r\n", null);
        Socket s = open();
        write(s.getOutputStream(), "GET http://127.0.0.1:" + server.port() + "/ok HTTP/1.1\r\nHost: x\r\nUpgrade: " + upgrade
                + "\r\nConnection: " + connection + "\r\nHTTP2-Settings: AAMAAABk\r\n\r\n");
        String answer = readUntil(s.getInputStream(), "\r\n\r\n");
        String sent = requests.getFirst();
        assertEquals(upgradeSent, WebSocketTestSupport.header(sent, "Upgrade"));
        assertEquals(connectionSent, WebSocketTestSupport.header(sent, "Connection"));
        assertEquals(judge.equals("filter") ? null : "AAMAAABk", WebSocketTestSupport.header(sent, "HTTP2-Settings"));
        if (judge.equals("filter")) assertRefused(answer); // (This server switches all the same.)
        else assertTrue(answer.startsWith("HTTP/1.1 101"), answer);
    }

    /** Another protocol, which a transparent proxy asks for as the client does, is one its filter would not see. */
    @Test
    void aProtocolThatNoFilterSees() throws Exception {
        start(TestBootstrap.bootstrap().withTransparent(true).withFiltersSource(JUDGE));
        TestSupport.RawServer server = server("Upgrade: foo\r\n", null);
        Socket s = open();
        write(s.getOutputStream(), "GET http://127.0.0.1:" + server.port() + "/ok HTTP/1.1\r\nHost: x\r\nUpgrade: foo\r\n"
                + "Connection: Upgrade\r\n\r\n");
        String answer = readUntil(s.getInputStream(), "\r\n\r\n");
        assertEquals("foo", WebSocketTestSupport.header(requests.getFirst(), "Upgrade"));
        assertRefused(answer);
    }

    /** {@code h2c} beside {@code websocket} would let a server speak HTTP/2 with the client, unseen by every filter. */
    @ParameterizedTest
    @ValueSource(strings = {"Upgrade: h2c\r\nUpgrade: websocket\r\n", "Upgrade: websocket, h2c\r\n", "Upgrade: h2c, WebSocket\r\n"})
    void onlyWebSocketIsAskedFor(String asked) throws Exception {
        start(TestBootstrap.bootstrap().withFiltersSource(JUDGE));
        TestSupport.RawServer server = server("Upgrade: h2c\r\n", null);
        Socket s = open();
        write(s.getOutputStream(), "GET http://127.0.0.1:" + server.port() + "/ok HTTP/1.1\r\nHost: x\r\n"
                + asked + "Connection: Upgrade, HTTP2-Settings\r\nHTTP2-Settings: AAMAAABk\r\n"
                + "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n");
        assertRefused(readUntil(s.getInputStream(), "\r\n\r\n"));
        assertEquals("websocket", WebSocketTestSupport.header(requests.getFirst(), "Upgrade"));
        assertEquals(1, requests.getFirst().toLowerCase(java.util.Locale.ROOT).split("\r\nupgrade:").length - 1);
        assertEquals(null, WebSocketTestSupport.header(requests.getFirst(), "HTTP2-Settings"));
    }

    /**
     * The JDK's HTTP client asks for {@code h2c} by itself, and this server takes it up. The proxy leaves the
     * offer out, and nobody notices; one that leaves headers alone lets the two speak HTTP/2 if nothing here
     * is to see the requests.
     */
    @ParameterizedTest
    @CsvSource({"false,filter,HTTP_1_1 200", "false,none,HTTP_1_1 200", "true,filter,HTTP_1_1 200", "true,login,HTTP_1_1 200",
        "true,tcp,HTTP_1_1 200", "true,none,HTTP_2 200"})
    void anH2cServer(boolean transparent, String judge, String expected) throws Exception {
        List<String> overHttp2 = new CopyOnWriteArrayList<>();
        H2TestOrigin http2 = new H2TestOrigin(new H2TestOrigin.Options(), s -> {
            overHttp2.add(s.headers.stream().filter(h -> h.name().equals(":path")).findFirst().orElseThrow().value());
            s.respond(200, true);
        });
        closeables.add(http2);
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            String head = readUntil(s.getInputStream(), "\r\n\r\n");
            requests.add(head);
            if (!"h2c".equals(WebSocketTestSupport.header(head, "Upgrade"))) {
                write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                return;
            }
            write(s.getOutputStream(), "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n");
            // (Stream 1 is the request that asked, RFC 7540 section 3.2.)
            http2.serveUpgraded(s, List.of(new io.github.mahmoudimus.http2.HeaderField(":method", "GET"),
                    new io.github.mahmoudimus.http2.HeaderField(":path", head.split(" ")[1])));
        });
        closeables.add(server);
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withReverseProxy("http://127.0.0.1:" + server.port())
                .withTransparent(transparent);
        switch (judge) {
            case "filter" -> b.withFiltersSource(JUDGE);
            case "tcp" -> b.withTcpInterceptor((m, ctx) -> m.data());
            case "login" -> b.withProxyAuthenticator(new ProxyAuthenticator() {
                @Override
                public AuthResult authenticate(HttpRequest request, FlowContext flow) {
                    return AuthResult.accept("ann");
                }

                @Override
                public boolean authenticate(String user, String password) {
                    return true;
                }

                @Override
                public String getRealm() {
                    return null;
                }
            });
            default -> { }
        }
        start(b);
        java.net.http.HttpClient client = java.net.http.HttpClient.newHttpClient();
        java.net.http.HttpRequest.Builder ask = java.net.http.HttpRequest.newBuilder(java.net.URI.create("http://127.0.0.1:"
                + proxy.getListenAddress().getPort() + "/ok"));
        java.net.http.HttpResponse<String> r = client.send(ask.build(), java.net.http.HttpResponse.BodyHandlers.ofString());
        assertEquals(expected, r.version() + " " + r.statusCode());
        assertEquals(expected.startsWith("HTTP_2") ? List.of("/ok") : List.of(), overHttp2);
    }
}
