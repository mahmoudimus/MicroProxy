package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.frames.FrameDirection;
import org.microproxy.frames.FrameInterceptor;
import org.microproxy.frames.Http2Frame;
import org.microproxy.http.WebSocketFrame;

/**
 * WebSockets through a reverse tunnel: a user's WebSocket reaches the relay as an HTTP/1.1
 * {@code Upgrade} or an HTTP/2 extended {@code CONNECT}, crosses the tunnel as an RFC 8441
 * extended {@code CONNECT} stream, and the agent opens it to a {@code ws} origin with an HTTP/1.1
 * upgrade. Messages then flow both ways, and a close ends the session on both sides.
 */
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class ReverseTunnelWebSocketTest {

    private static final String KEY = "dGhlIHNhbXBsZSBub25jZQ==";

    private ReverseTunnelHarness tunnel;

    @AfterEach
    void tearDown() {
        if (tunnel != null) tunnel.close();
    }

    /** Records the extended CONNECTs the agent receives from the relay: {@code :protocol :path}. */
    private static FrameInterceptor extendedConnects(List<String> seen) {
        return (frame, direction, ctx) -> {
            if (direction == FrameDirection.FROM_CLIENT && frame instanceof Http2Frame.Headers h
                    && "CONNECT".equals(h.get(":method"))) {
                seen.add(h.get(":protocol") + " " + h.get(":path"));
            }
            return frame;
        };
    }

    private ReverseTunnelHarness start(WebSocketTestSupport.EchoServer origin, List<String> connects,
            java.util.function.Consumer<HttpProxyServerBootstrap> relay) {
        return ReverseTunnelHarness.builder("http://127.0.0.1:" + origin.raw().port()).origin(origin)
                .relay(relay).agent(b -> b.withFrameInterceptor(extendedConnects(connects))).start();
    }

    @Test
    void anHttp1UsersWebSocketCrossesTheTunnelAsAnExtendedConnect() throws Exception {
        WebSocketTestSupport.EchoServer origin = new WebSocketTestSupport.EchoServer();
        origin.echoBinary = true;
        List<String> connects = new CopyOnWriteArrayList<>();
        tunnel = start(origin, connects, b -> {});
        byte[] binary = new byte[48 * 1024];
        for (int i = 0; i < binary.length; i++) binary[i] = (byte) (i * 7);

        try (Socket s = new Socket(TestSupport.LOOPBACK, tunnel.userAddress().getPort())) {
            s.setSoTimeout(30_000);
            InputStream in = s.getInputStream();
            OutputStream out = s.getOutputStream();
            TestSupport.write(out, "GET /chat?room=1 HTTP/1.1\r\nHost: " + ReverseTunnelEndToEndTest.HOST + "\r\n"
                    + "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                    + "Sec-WebSocket-Key: " + KEY + "\r\n\r\n");
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(head.startsWith("HTTP/1.1 101"), head);
            assertEquals(WebSocketTestSupport.accept(KEY), WebSocketTestSupport.header(head, "Sec-WebSocket-Accept"));

            WebSocketTestSupport.sendFromClient(out, WebSocketFrame.text("ping through the tunnel"));
            assertEquals("echo:ping through the tunnel", WebSocketTestSupport.readFrame(in).payloadAsText());
            WebSocketTestSupport.sendFromClient(out, WebSocketFrame.binary(binary));
            WebSocketFrame echoed = WebSocketTestSupport.readFrame(in);
            assertTrue(echoed.isBinary());
            assertArrayEquals(binary, echoed.payload());

            WebSocketTestSupport.sendFromClient(out, WebSocketFrame.close(1000, "done"));
            WebSocketFrame close = WebSocketTestSupport.readFrame(in);
            assertTrue(close.isClose(), String.valueOf(close));
        }
        // The relay asked the agent with an extended CONNECT; the agent upgraded to the origin in HTTP/1.1.
        assertEquals(List.of("websocket /chat?room=1"), connects);
        assertTrue(origin.upgradeRequest.startsWith("GET /chat?room=1 HTTP/1.1\r\n"), origin.upgradeRequest);
        assertTrue(WebSocketTestSupport.header(origin.upgradeRequest, "Upgrade").equalsIgnoreCase("websocket"),
                origin.upgradeRequest);
        List<String> received = origin.received.stream().map(f -> f.isText() ? f.payloadAsText()
                : f.isBinary() ? "binary " + f.payload().length : "close").toList();
        assertEquals(List.of("ping through the tunnel", "binary " + binary.length, "close"), received);
        ReverseTunnelHarness.await("the tunnel's stream to close", () -> tunnel.activeStreams() == 0);
    }

    @Test
    void anHttp2UsersWebSocketCrossesTheTunnelToo() throws Exception {
        WebSocketTestSupport.EchoServer origin = new WebSocketTestSupport.EchoServer();
        List<String> connects = new CopyOnWriteArrayList<>();
        tunnel = start(origin, connects, b -> b.withHttp2Cleartext(true));

        try (H2StreamClient client = H2StreamClient.cleartext(tunnel.userAddress(), ReverseTunnelEndToEndTest.HOST)) {
            assertEquals(1L, client.setting(0x8), "the relay offers extended CONNECT (SETTINGS_ENABLE_CONNECT_PROTOCOL)");
            H2StreamClient.Stream ws = client.open(client.webSocket("/h2chat"), false);
            assertEquals(200, ws.status());
            WebSocketTestSupport.sendFromClient(ws.out(), WebSocketFrame.text("ping over h2"));
            assertEquals("echo:ping over h2", WebSocketTestSupport.readFrame(ws.in()).payloadAsText());
            WebSocketTestSupport.sendFromClient(ws.out(), WebSocketFrame.close(1000, "done"));
            assertTrue(WebSocketTestSupport.readFrame(ws.in()).isClose());
        }
        assertEquals(List.of("websocket /h2chat"), connects);
        assertTrue(origin.upgradeRequest.startsWith("GET /h2chat HTTP/1.1\r\n"), origin.upgradeRequest);
    }

    @Test
    void anHttp2WebSocketGetsNoCookieFromAHashPolicy() throws Exception {
        WebSocketTestSupport.EchoServer origin = new WebSocketTestSupport.EchoServer();
        List<String> connects = new CopyOnWriteArrayList<>();
        tunnel = ReverseTunnelHarness.builder("http://127.0.0.1:" + origin.raw().port()).origin(origin)
                .relayOptions(o -> o.backend(ReverseTunnelHarness.BACKEND).hashPolicies(
                        List.of(HashPolicy.cookie("nb", java.time.Duration.ofMinutes(1), "/"))))
                .relay(b -> b.withHttp2Cleartext(true))
                .agent(b -> b.withFrameInterceptor(extendedConnects(connects))).start();

        try (H2StreamClient client = H2StreamClient.cleartext(tunnel.userAddress(), ReverseTunnelEndToEndTest.HOST)) {
            H2StreamClient.Stream ws = client.open(client.webSocket("/h2chat"), false);
            assertEquals(200, ws.status());
            assertNull(ws.header("set-cookie"), "a tunnel's answer: no cookie");
            WebSocketTestSupport.sendFromClient(ws.out(), WebSocketFrame.text("ping over h2"));
            assertEquals("echo:ping over h2", WebSocketTestSupport.readFrame(ws.in()).payloadAsText());
            WebSocketTestSupport.sendFromClient(ws.out(), WebSocketFrame.close(1000, "done"));
            assertTrue(WebSocketTestSupport.readFrame(ws.in()).isClose());
        }
        assertEquals(List.of("websocket /h2chat"), connects);
    }

    /** A relay's cookie is as a route's ({@link ReverseRoutesHashTest}). */
    @Test
    void aRelaysCookieIsSecureIfTheClientUsesHttpsToATrustedHop() throws Exception {
        com.sun.net.httpserver.HttpServer origin = TestSupport.origin(TestSupport.fixed(200, "ok"));
        try (ReverseTunnelHarness h = ReverseTunnelHarness.builder("http://127.0.0.1:" + origin.getAddress().getPort())
                .origin(() -> origin.stop(0)).relay(b -> b.withTrustedProxies("127.0.0.1"))
                .relayOptions(o -> o.backend(ReverseTunnelHarness.BACKEND).hashPolicies(
                        List.of(HashPolicy.cookie("sid", java.time.Duration.ofSeconds(60), null)))).start()) {
            for (String scheme : List.of("https", "http")) {
                String response = TestSupport.rawExchange(h.userAddress(), "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n"
                        + "X-Forwarded-For: 203.0.113.1\r\nX-Forwarded-Proto: " + scheme + "\r\n\r\n");
                String cookie = response.lines().filter(l -> l.toLowerCase(java.util.Locale.ROOT).startsWith("set-cookie: sid=")).findFirst().orElse(response);
                assertEquals(scheme.equals("https"), cookie.endsWith("; Secure"), cookie);
                assertTrue(cookie.contains("; HttpOnly"), cookie);
            }
        }
    }
}
