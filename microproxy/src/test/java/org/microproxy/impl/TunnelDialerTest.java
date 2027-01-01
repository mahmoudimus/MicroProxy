package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ProtocolException;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.microproxy.AgentOptions;
import org.microproxy.TestSupport;

/**
 * {@link TunnelDialer} through an outbound proxy: what each answer to {@code CONNECT} becomes. The
 * proxy here answers and then keeps the connection open, as a real one may, so a refusal that were
 * taken for a tunnel would show as a wrong exception or a wait, not pass as a TLS failure.
 */
class TunnelDialerTest {

    private static final String PASSWORD = "hunter2";
    /** Long enough that a dial which waits for it fails {@link #PROMPTLY}. */
    private static final Duration HANDSHAKE_TIMEOUT = Duration.ofSeconds(30);
    private static final Duration PROMPTLY = Duration.ofSeconds(10);

    private final List<AutoCloseable> closeAfter = new CopyOnWriteArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeAfter) c.close();
    }

    /**
     * Accepts one connection, reads the {@code CONNECT} head (unless {@code speaksFirst}), writes
     * {@code reply} and holds the connection open until the test ends.
     */
    private ServerSocket proxy(String reply, boolean speaksFirst) throws IOException {
        ServerSocket server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        closeAfter.add(server);
        Thread.ofVirtual().start(() -> {
            try {
                Socket s = server.accept();
                closeAfter.add(s);
                if (!speaksFirst) readHead(s.getInputStream());
                s.getOutputStream().write(reply.getBytes(StandardCharsets.ISO_8859_1));
                s.getOutputStream().flush();
            } catch (IOException e) {
                // the test failed or ended
            }
        });
        return server;
    }

    private static void readHead(InputStream in) throws IOException {
        ByteArrayOutputStream head = new ByteArrayOutputStream();
        int b;
        while ((b = in.read()) >= 0) {
            head.write(b);
            byte[] h = head.toByteArray();
            int n = h.length;
            if (n >= 4 && h[n - 4] == '\r' && h[n - 3] == '\n' && h[n - 2] == '\r' && h[n - 1] == '\n') return;
        }
    }

    private static TunnelDialer dialer(String relay, ServerSocket proxy) {
        return new TunnelDialer(AgentOptions.builder().relay(URI.create(relay)).backend("notebooks")
                .allowPlaintextForTests(true)
                .via(URI.create("http://agent:" + PASSWORD + "@127.0.0.1:" + proxy.getLocalPort())).build(), new HappyEyeballs(250));
    }

    private Socket dial(TunnelDialer dialer, String relay) throws IOException {
        Socket s = dialer.dial(TunnelDialer.Relay.of(URI.create(relay)), 5000, HANDSHAKE_TIMEOUT, x -> {});
        closeAfter.add(s);
        return s;
    }

    /** A relay that listens on the last of its name's addresses only; nobody else does on the others. */
    @Test
    void aRelayIsDialedAtEveryAddressOfItsName() throws Exception {
        java.net.InetAddress[] all = java.net.InetAddress.getAllByName("localhost");
        org.junit.jupiter.api.Assumptions.assumeTrue(all.length > 1, "localhost has one address here");
        ServerSocket relay = TestSupport.onFreePorts(() -> {
            ServerSocket s = new ServerSocket(0, 1, all[all.length - 1]);
            closeAfter.add(s);
            for (int i = 0; i < all.length - 1; i++) TestSupport.reserve(all[i], s.getLocalPort(), closeAfter);
            return s;
        });
        String url = "http://localhost:" + relay.getLocalPort();
        List<Socket> opened = new java.util.concurrent.CopyOnWriteArrayList<>();
        TunnelDialer dialer = new TunnelDialer(AgentOptions.builder().relay(URI.create(url)).backend("notebooks")
                .allowPlaintextForTests(true).build(), new HappyEyeballs(250));
        Socket s = dialer.dial(TunnelDialer.Relay.of(URI.create(url)), 5000, HANDSHAKE_TIMEOUT, opened::add);
        closeAfter.add(s);
        assertEquals(all[all.length - 1], s.getInetAddress());
        assertEquals(all.length, opened.size(), "a stop can close each socket");
    }

    static List<Arguments> refusals() {
        return List.of(
                Arguments.of(403, "HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\n\r\nForbidden"),
                Arguments.of(407, "HTTP/1.1 407 Proxy Authentication Required\r\n"
                        + "Proxy-Authenticate: Basic realm=\"corp\"\r\nContent-Length: 0\r\n\r\n"),
                Arguments.of(101, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\n"),
                Arguments.of(502, "HTTP/1.0 502 Bad Gateway\r\n\r\n"),
                Arguments.of(407, "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 407 Proxy Authentication Required\r\n\r\n"));
    }

    @ParameterizedTest
    @MethodSource("refusals")
    void anAnswerButTwoHundredIsARefusalWithItsStatus(int status, String reply) throws Exception {
        ServerSocket proxy = proxy(reply, false);
        String relay = "https://relay.test:8443";
        TunnelDialer dialer = dialer(relay, proxy);
        TunnelDialer.ProxyRefusedException e = assertTimeoutPreemptively(PROMPTLY,
                () -> assertThrows(TunnelDialer.ProxyRefusedException.class, () -> dial(dialer, relay)));
        assertEquals(status, e.status());
        assertEquals("proxy http://***@127.0.0.1:" + proxy.getLocalPort() + " answered CONNECT relay.test:8443"
                + " with status " + status, e.getMessage());
    }

    @Test
    void aServerThatSpeaksAnotherProtocolFirstIsRefusedAtItsFirstByte() throws Exception {
        // An SSH server sends one line and waits for the client's.
        ServerSocket proxy = proxy("SSH-2.0-OpenSSH_9.6\r\n", true);
        String relay = "https://relay.test:8443";
        TunnelDialer dialer = dialer(relay, proxy);
        TunnelDialer.ProxyRefusedException e = assertTimeoutPreemptively(PROMPTLY,
                () -> assertThrows(TunnelDialer.ProxyRefusedException.class, () -> dial(dialer, relay)));
        assertEquals(0, e.status());
        assertTrue(e.getMessage().startsWith("proxy http://***@127.0.0.1:" + proxy.getLocalPort()
                + " gave no HTTP/1 answer to CONNECT relay.test:8443: "), e.getMessage());
        assertFalse(e.getMessage().contains(PASSWORD), e.getMessage());
    }

    @Test
    void aTwoHundredLeavesTheRelaysBytesInTheStream() throws Exception {
        ServerSocket proxy = proxy("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nX: y\r\n\r\nrelay-bytes", false);
        String relay = "http://relay.test:8080";
        Socket s = assertTimeoutPreemptively(PROMPTLY, () -> dial(dialer(relay, proxy), relay));
        assertEquals("relay-bytes", new String(s.getInputStream().readNBytes(11), StandardCharsets.ISO_8859_1));
        assertEquals(0, s.getSoTimeout(), "the read timeout for the proxy's answer is undone");
    }

    @Test
    void readConnectResponseChecksEachHead() throws Exception {
        assertEquals(200, read("HTTP/1.0 200 Connection established\r\n\r\n"));
        assertEquals(407, read("HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 407 x\r\n\r\n"));
        for (String bad : List.of("SSH-2.0-x\r\n\r\n", "HTTP/2 200\r\n\r\n", "HTTP/1.1 20 x\r\n\r\n",
                "HTTP/1.1 100 Continue\r\n\r\nSSH-2.0-x\r\n\r\n", "http/1.1 200 OK\r\n\r\n")) {
            assertThrows(ProtocolException.class, () -> read(bad), bad);
        }
        String huge = "HTTP/1.1 200 OK\r\nX: " + "a".repeat(TunnelDialer.MAX_PROXY_HEAD_BYTES) + "\r\n\r\n";
        assertThrows(ProtocolException.class, () -> read(huge));
        assertThrows(EOFException.class, () -> read(""));
        assertThrows(EOFException.class, () -> read("HTTP/"));
        assertThrows(EOFException.class, () -> read("HTTP/1.1 200 OK\r\n"));
    }

    @Test
    void aProxyThatClosesBeforeItAnswersIsNoRefusal() throws Exception {
        ServerSocket server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        closeAfter.add(server);
        Thread.ofVirtual().start(() -> {
            try (Socket s = server.accept()) {
                readHead(s.getInputStream());
            } catch (IOException e) {
                // the test failed or ended
            }
        });
        String relay = "https://relay.test:8443";
        TunnelDialer dialer = dialer(relay, server);
        IOException e = assertTimeoutPreemptively(PROMPTLY, () -> assertThrows(IOException.class, () -> dial(dialer, relay)));
        assertFalse(e instanceof TunnelDialer.ProxyRefusedException, e.toString());
        assertTrue(e instanceof EOFException, e.toString());
    }

    private static int read(String answer) throws IOException {
        InputStream in = new ByteArrayInputStream(answer.getBytes(StandardCharsets.ISO_8859_1));
        return TunnelDialer.readConnectResponse(in);
    }
}
