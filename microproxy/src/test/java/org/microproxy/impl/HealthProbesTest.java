package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.ConnectException;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.HttpProxyServer;
import org.microproxy.ReverseProxyMode;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;

/**
 * What a health check sends and reads ({@link HealthProbes}): only what the check names, no
 * redirect followed and no body read, at most so much of an answer's head or a TCP answer, and
 * the TCP check's blocks matched in order.
 */
class HealthProbesTest {

    private final List<AutoCloseable> closing = new ArrayList<>();
    /** Ends the raw servers' waits. */
    private final CountDownLatch done = new CountDownLatch(1);

    @AfterEach
    void close() throws Exception {
        done.countDown();
        for (AutoCloseable c : closing) c.close();
    }

    private DefaultHttpProxyServer server() {
        HttpProxyServer server = TestBootstrap.bootstrap().withPort(0).start();
        closing.add(server::abort);
        return (DefaultHttpProxyServer) server;
    }

    private TestSupport.RawServer raw(TestSupport.RawHandler handler) {
        TestSupport.RawServer s = TestSupport.rawServer(handler);
        closing.add(s);
        return s;
    }

    private static HealthProbes.Dial dial(DefaultHttpProxyServer server, int port) {
        return HealthProbes.Dial.of(server, new ReverseProxyMode("http", "127.0.0.1", port));
    }

    private static long in30s() {
        return System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
    }

    private static byte[] ascii(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }

    private static boolean holds(String answer, String... blocks) {
        byte[] a = ascii(answer);
        return HealthProbes.holds(a, a.length, java.util.Arrays.stream(blocks).map(HealthProbesTest::ascii).toList());
    }

    @Test
    void theBlocksAreFoundInOrderNotNecessarilyTogether() {
        assertTrue(holds("xxABxxCDxx", "AB", "CD"));
        assertTrue(holds("ABCD", "AB", "CD"));
        assertFalse(holds("xxABxxCDxx", "CD", "AB"));
        assertFalse(holds("xxABx", "AB", "B"), "after the block before");
        assertTrue(holds("x"));
        assertFalse(holds("A", "AB"));
        byte[] a = ascii("ABCD");
        assertFalse(HealthProbes.holds(a, 3, List.of(ascii("CD"))), "within what was read");
    }

    @Test
    void aTcpCheckSendsAndReadsUntilTheAnswerHoldsTheBlocks() throws Exception {
        List<String> got = new CopyOnWriteArrayList<>();
        TestSupport.RawServer s = raw(socket -> {
            got.add(new String(socket.getInputStream().readNBytes(6), StandardCharsets.US_ASCII));
            OutputStream out = socket.getOutputStream();
            out.write(ascii("+"));
            out.flush();
            out.write(ascii("PONG\r\n"));
            out.flush();
            done.await();
        });
        DefaultHttpProxyServer server = server();
        assertNull(HealthProbes.tcp(server, dial(server, s.port()), ascii("PING\r\n"),
                List.of(ascii("+"), ascii("PONG")), in30s()));
        assertEquals(List.of("PING\r\n"), got);
    }

    @Test
    void aTcpCheckReadsAtMostSoMuchOfTheAnswer() throws Exception {
        AtomicInteger written = new AtomicInteger();
        TestSupport.RawServer s = raw(socket -> {
            OutputStream out = socket.getOutputStream();
            byte[] chunk = new byte[4096];
            java.util.Arrays.fill(chunk, (byte) 'x');
            try {
                for (int i = 0; i < 64; i++) {
                    out.write(chunk);
                    written.addAndGet(chunk.length);
                }
                out.flush();
                done.await();
            } catch (IOException e) {
                // the check stopped reading
            }
        });
        DefaultHttpProxyServer server = server();
        String failure = HealthProbes.tcp(server, dial(server, s.port()), null, List.of(ascii("PONG")), in30s());
        assertEquals("the first 65536 bytes of the answer did not hold what was expected", failure);
    }

    @Test
    void aTcpAnswerCutShortFailsAndAConnectionAloneIsEnough() throws Exception {
        TestSupport.RawServer s = raw(socket -> {
            socket.getOutputStream().write(ascii("+"));
            socket.getOutputStream().flush();
        });
        DefaultHttpProxyServer server = server();
        String failure = HealthProbes.tcp(server, dial(server, s.port()), null, List.of(ascii("PONG")), in30s());
        assertTrue(failure.startsWith("the server closed the connection"), failure);
        assertNull(HealthProbes.tcp(server, dial(server, s.port()), null, List.of(), in30s()));
        Socket refusing = TestSupport.refusingPort();
        closing.add(refusing);
        assertThrows(ConnectException.class,
                () -> HealthProbes.tcp(server, dial(server, refusing.getLocalPort()), null, List.of(), in30s()));
    }

    @Test
    void anHttpCheckReadsAtMostSoMuchOfTheAnswersHeads() throws Exception {
        TestSupport.RawServer s = raw(socket -> {
            readHead(socket);
            OutputStream out = socket.getOutputStream();
            out.write(ascii("HTTP/1.1 100 Continue\r\n"));
            try {
                for (int i = 0; i < 20_000; i++) out.write(ascii("X-Filler: yyyyyyyy\r\n"));
                out.flush();
                done.await();
            } catch (IOException e) {
                // the check stopped reading
            }
        });
        DefaultHttpProxyServer server = server();
        IOException e = assertThrows(IOException.class,
                () -> HealthProbes.http(server, dial(server, s.port()), "/h", null, in30s()));
        assertTrue(e.getMessage().contains("longer than 65536 bytes"), e.getMessage());
    }

    @Test
    void anHttpCheckFollowsNoRedirectReadsNoBodyAndSendsOnlyWhatItNames() throws Exception {
        List<String> head = new CopyOnWriteArrayList<>();
        AtomicInteger connections = new AtomicInteger();
        TestSupport.RawServer s = raw(socket -> {
            connections.incrementAndGet();
            head.addAll(readHead(socket));
            OutputStream out = socket.getOutputStream();
            // (A body promised and never sent: the check does not wait for it.)
            out.write(ascii("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/elsewhere\r\nContent-Length: 1000000\r\n\r\n"));
            out.flush();
            done.await();
        });
        DefaultHttpProxyServer server = server();
        assertEquals(302, HealthProbes.http(server, dial(server, s.port()), "/h?x=1", "web.test:8080", in30s()));
        assertEquals(1, connections.get());
        assertEquals("GET /h?x=1 HTTP/1.1", head.getFirst());
        List<String> fields = head.subList(1, head.size()).stream().map(l -> l.toLowerCase(Locale.ROOT)).toList();
        assertEquals(List.of("host: web.test:8080", "user-agent: microproxy-health-check", "accept: */*",
                "connection: close"), fields);
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n",
        "HTTP/1.1 200 OK\r\nno colon here\r\n\r\n",
        "HTTP/1.1 200 OK\r\n folded: x\r\n\r\n",
        "HTTP/1.1 200 OK\r\nX: a\u0001b\r\n\r\n",
        "HTTP/1.1 200OK\r\n\r\n",
        "HTTP/1.1 099 Early\r\n\r\n",
        "HTTP/1.1 100 Continue\r\nno colon\r\n\r\nHTTP/1.1 200 OK\r\n\r\n",
        "HTTP/1.X 200 OK\r\n\r\n",
        "HTTP/1.1 200 O\u0001K\r\n\r\n",
        "HTTP/1.1 200 OK\u007f\r\n\r\n",
        "HTTP/1.1 200 OK\r\nX: a\r\n b\u0001\r\n\r\n",
    })
    void anHttpCheckPassesOnlyOnAWholeWellFormedHead(String answer) throws Exception {
        TestSupport.RawServer s = raw(socket -> {
            readHead(socket);
            OutputStream out = socket.getOutputStream();
            out.write(ascii(answer));
            out.flush();
            // (Then nothing more: the head ends here, or never.)
            socket.shutdownOutput();
            done.await();
        });
        DefaultHttpProxyServer server = server();
        assertThrows(IOException.class, () -> HealthProbes.http(server, dial(server, s.port()), "/h", null, in30s()));
    }

    @Test
    void anHttpCheckReadsTheHeadThroughItsBlankLine() throws Exception {
        TestSupport.RawServer s = raw(socket -> {
            readHead(socket);
            OutputStream out = socket.getOutputStream();
            out.write(ascii("HTTP/1.1 100 Continue\r\nX-A: 1\r\n\r\nHTTP/1.1 204\r\nX-B:\t2 \r\nX-C:\r\n\r\n"));
            out.flush();
            done.await();
        });
        DefaultHttpProxyServer server = server();
        assertEquals(204, HealthProbes.http(server, dial(server, s.port()), "/h", null, in30s()));
    }

    /**
     * What the proxy takes in a response's head, a check takes too: a folded line goes on the field
     * before it, and a reason phrase may have obs-text.
     */
    @Test
    void aFoldedFieldAndObsTextInTheReasonPass() throws Exception {
        TestSupport.RawServer s = raw(socket -> {
            readHead(socket);
            OutputStream out = socket.getOutputStream();
            out.write("HTTP/1.1 200 \u00e9t\u00e9\r\nX-A: a\r\n b\r\n\tc\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
            done.await();
        });
        DefaultHttpProxyServer server = server();
        assertEquals(200, HealthProbes.http(server, dial(server, s.port()), "/h", null, in30s()));
    }

    /**
     * The head's budget, 64 KiB with each line's CRLF, bounds its lines too: a line longer than 8
     * KiB is fine, a head of exactly the budget passes, and one byte more fails.
     */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(ints = {0, 1})
    void theHeadsBudgetIsExact(int over) throws Exception {
        String status = "HTTP/1.1 200 OK\r\n";
        String field = "X-Long: ";
        // (The status line, the field's line with its CRLF, and the blank line: MAX_HEAD bytes, or one more.)
        int value = HealthProbes.MAX_HEAD + over - status.length() - field.length() - 2 - 2;
        String head = status + field + "y".repeat(value) + "\r\n\r\n";
        assertEquals(HealthProbes.MAX_HEAD + over, head.length());
        TestSupport.RawServer s = raw(socket -> {
            readHead(socket);
            OutputStream out = socket.getOutputStream();
            try {
                out.write(ascii(head));
                out.flush();
                done.await();
            } catch (IOException e) {
                // the check stopped reading
            }
        });
        DefaultHttpProxyServer server = server();
        if (over == 0) {
            assertEquals(200, HealthProbes.http(server, dial(server, s.port()), "/h", null, in30s()));
        } else {
            IOException e = assertThrows(IOException.class,
                    () -> HealthProbes.http(server, dial(server, s.port()), "/h", null, in30s()));
            assertTrue(e.getMessage().contains("longer than 65536 bytes"), e.getMessage());
        }
    }

    @Test
    void theTimeLeftRoundsUpToAWholeMillisecond() throws Exception {
        long now = 1_000_000_000L;
        assertEquals(1, HealthProbes.remainingMillis(now + 1, now));
        assertEquals(1, HealthProbes.remainingMillis(now + 999_999, now));
        assertEquals(1, HealthProbes.remainingMillis(now + 1_000_000, now));
        assertEquals(2, HealthProbes.remainingMillis(now + 1_000_001, now));
        assertEquals(Integer.MAX_VALUE, HealthProbes.remainingMillis(Long.MAX_VALUE, 0));
        assertThrows(java.net.SocketTimeoutException.class, () -> HealthProbes.remainingMillis(now, now));
        assertThrows(java.net.SocketTimeoutException.class, () -> HealthProbes.remainingMillis(now - 1, now));
    }

    /**
     * The TLS names of a check: a member a name was looked up to sends that name and checks the
     * certificate against it, as its requests do; a check's own name goes before it.
     */
    @Test
    void aChecksTlsNamesAreTheMembersOrItsOwn() {
        DefaultHttpProxyServer server = server();
        ClusterBalancer.Member named = new ClusterBalancer.Member(new ReverseProxyMode("https", "127.0.0.1", 443),
                "api.test", 1, new AtomicInteger());
        assertEquals(List.of("api.test", "api.test"), List.of(HealthProbes.tlsNames(HealthProbes.Dial.of(server, named))));
        assertEquals(List.of("127.0.0.1", "127.0.0.1"), List.of(HealthProbes.tlsNames(
                HealthProbes.Dial.of(server, new ReverseProxyMode("https", "127.0.0.1", 443)))));
        assertEquals(List.of("other.test", "other.test"), List.of(HealthProbes.tlsNames(HealthProbes.Dial.of(server, named)
                .withIdentity(org.microproxy.TlsServerIdentity.of("other.test")))));
        assertEquals(List.of("other.test", "cert.test"), List.of(HealthProbes.tlsNames(HealthProbes.Dial.of(server, named)
                .withIdentity(org.microproxy.TlsServerIdentity.of("other.test", "cert.test")))));
    }

    /**
     * An https check's TLS is as its requests': the MITM manager's socket settings, and the TLS
     * server name it is told, in its ClientHello.
     */
    @Test
    void anHttpsCheckHasTheManagersSocketSettingsAndItsServerName() throws Exception {
        List<byte[]> hellos = new CopyOnWriteArrayList<>();
        TestSupport.RawServer s = raw(socket -> {
            java.io.DataInputStream in = new java.io.DataInputStream(socket.getInputStream());
            byte[] header = new byte[5];
            in.readFully(header);
            byte[] body = new byte[((header[3] & 0xff) << 8) | (header[4] & 0xff)];
            in.readFully(body);
            hellos.add(body);
            // (No TLS here: closed, which fails the check.)
        });
        AtomicInteger configured = new AtomicInteger();
        org.microproxy.MitmManager recording = new org.microproxy.MitmManager() {
            @Override
            public javax.net.ssl.SSLContext serverSslContext(String peerHost, int peerPort) {
                try {
                    return javax.net.ssl.SSLContext.getDefault();
                } catch (java.security.NoSuchAlgorithmException e) {
                    throw new AssertionError(e);
                }
            }

            @Override
            public javax.net.ssl.SSLContext clientSslContextFor(org.microproxy.http.HttpRequest connectRequest,
                    javax.net.ssl.SSLSession serverSslSession) {
                throw new UnsupportedOperationException();
            }

            @Override
            public void configureServerSocket(javax.net.ssl.SSLSocket socket) {
                configured.incrementAndGet();
            }
        };
        HttpProxyServer started = TestBootstrap.bootstrap().withPort(0).withManInTheMiddle(recording).start();
        closing.add(started::abort);
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) started;
        HealthProbes.Dial dial = HealthProbes.Dial.of(server, new ReverseProxyMode("https", "127.0.0.1", s.port()))
                .withIdentity(org.microproxy.TlsServerIdentity.of("other.test"));
        assertThrows(IOException.class, () -> HealthProbes.http(server, dial, "/h", null, in30s()));
        assertEquals(1, configured.get(), "the manager's socket settings");
        assertEquals(1, hellos.size());
        assertTrue(new String(hellos.getFirst(), StandardCharsets.ISO_8859_1).contains("other.test"), "its SNI");
    }

    /**
     * A gRPC check of an https member offers ALPN h2 alone, whatever the proxy offers servers
     * otherwise, and fails when the server does not choose it (here, chooses none).
     */
    @Test
    void aGrpcCheckOverTlsOffersH2AloneAndNeedsIt() throws Exception {
        org.microproxy.tls.CertificateAuthority ca = org.microproxy.tls.CertificateAuthority.generate("Check CA");
        javax.net.ssl.SSLContext context = ca.serverContext("localhost", "127.0.0.1");
        List<List<String>> offered = new CopyOnWriteArrayList<>();
        TestSupport.RawServer s = raw(socket -> {
            javax.net.ssl.SSLSocket tls = (javax.net.ssl.SSLSocket) context.getSocketFactory()
                    .createSocket(socket, null, socket.getPort(), true);
            tls.setUseClientMode(false);
            tls.setHandshakeApplicationProtocolSelector((engine, protocols) -> {
                offered.add(List.copyOf(protocols));
                return "";
            });
            tls.startHandshake();
            done.await();
        });
        HttpProxyServer started = TestBootstrap.bootstrap().withPort(0).withManInTheMiddle(
                new org.microproxy.tls.CertificateAuthorityMitmManager(ca, ca.clientContext())).start();
        closing.add(started::abort);
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) started;
        HealthProbes.Dial dial = HealthProbes.Dial.of(server, new ReverseProxyMode("https", "127.0.0.1", s.port()))
                .withIdentity(org.microproxy.TlsServerIdentity.of("localhost"));
        IOException e = assertThrows(IOException.class, () -> HealthProbes.grpc(server, dial, null, null, in30s()));
        assertTrue(e.getMessage().contains("did not choose HTTP/2"), e.getMessage());
        assertEquals(List.of(List.of("h2")), offered);
    }

    /** Reads a request's head: its lines, without the empty one. */
    private static List<String> readHead(Socket socket) throws IOException {
        BufferedReader in = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
        List<String> lines = new ArrayList<>();
        for (String line = in.readLine(); line != null && !line.isEmpty(); line = in.readLine()) lines.add(line);
        return lines;
    }

    /** The request goes out once the peer's SETTINGS are acknowledged: its field block keeps to the table they allow. */
    @org.junit.jupiter.api.Test
    @org.junit.jupiter.api.Timeout(30)
    void anHttp2RequestKeepsToThePeersHeaderTable() throws Exception {
        org.microproxy.TestSupport.RawServer server = org.microproxy.TestSupport.rawServer(s -> {
            var reader = new io.github.mahmoudimus.http2.FrameReader(s.getInputStream());
            var writer = new io.github.mahmoudimus.http2.FrameWriter(s.getOutputStream());
            writer.writeSettings(java.util.Map.of(io.github.mahmoudimus.http2.Http2Settings.HEADER_TABLE_SIZE, 0L));
            writer.flush();
            reader.readClientPreface();
            var decoder = new io.github.mahmoudimus.http2.HpackDecoder();
            for (io.github.mahmoudimus.http2.Frame f; (f = reader.readFrame()) != null; ) {
                if (f instanceof io.github.mahmoudimus.http2.Frame.Settings ack && ack.ack()) decoder.setMaxHeaderTableSize(0);
                if (!(f instanceof io.github.mahmoudimus.http2.Frame.Headers h)) continue;
                int status = 200;
                try {
                    decoder.decode(1, h.fieldBlock());
                } catch (io.github.mahmoudimus.http2.Http2Exception e) {
                    status = 599;
                }
                writer.writeHeaders(1, new io.github.mahmoudimus.http2.HpackEncoder().encode(java.util.List.of(
                        new io.github.mahmoudimus.http2.HeaderField(":status", "" + status))), true);
                writer.flush();
            }
        });
        try (server; java.net.Socket socket = new java.net.Socket(org.microproxy.TestSupport.LOOPBACK, server.port())) {
            assertEquals(200, HealthProbes.h2(socket, "a.test", "/up", "http"));
        }
    }
}
