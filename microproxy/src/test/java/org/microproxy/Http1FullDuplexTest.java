package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.cache.HttpCache;
import org.microproxy.extras.AccessLogFormat;
import org.microproxy.http.FullHttpRequest;
import org.microproxy.http.HttpContent;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.LastHttpContent;
import org.microproxy.stats.Counter;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * Full-duplex streaming when the user, the origin, or both speak HTTP/1.1 (#243): interleaved
 * request/response streaming across all four {h2c, HTTP/1.1} x {h2c, HTTP/1.1} pairings for both
 * reverse proxy and reverse tunnel, early error and early 200 responses mid-upload, TLS, Expect:
 * 100-continue, timeouts/retries, filters, HttpCache, access-log timings, and connection reuse.
 */
@Timeout(value = 90, unit = TimeUnit.SECONDS)
class Http1FullDuplexTest {

    private static final String HOST = ReverseTunnelEndToEndTest.HOST;

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    private HttpProxyServer proxy;
    private ReverseTunnelHarness tunnel;

    @AfterEach
    void tearDown() throws Exception {
        if (tunnel != null) {
            tunnel.close();
            tunnel = null;
        }
        if (proxy != null) {
            proxy.stop();
            proxy = null;
        }
        for (int i = closing.size() - 1; i >= 0; i--) {
            closing.get(i).close();
        }
        closing.clear();
    }

    // ---- origins -------------------------------------------------------------------------------

    /**
     * An HTTP/1.1 chunked full-duplex echo origin that handles multiple keep-alive requests on one
     * TCP connection. Immediately sends {@code 200 OK} chunked headers upon receiving request
     * headers, echoes each incoming chunk as {@code "echo:<chunk>\n"} before waiting for the next
     * chunk, then sends {@code "end\n"} and the terminating chunk once the request body ends.
     */
    private TestSupport.RawServer http1DuplexOrigin(AtomicInteger connections, List<String> pieces) {
        TestSupport.RawServer origin = TestSupport.rawServer(socket -> {
            connections.incrementAndGet();
            socket.setSoTimeout(15_000);
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            while (true) {
                String head;
                try {
                    head = readHeadOrEof(in);
                } catch (IOException e) {
                    return;
                }
                if (head == null) return;
                String requestLine = head.substring(0, head.indexOf("\r\n"));
                Map<String, String> headers = parseHeaders(head);
                if (requestLine.startsWith("GET ")) {
                    byte[] body = "ok".getBytes(StandardCharsets.US_ASCII);
                    writeAscii(out, "HTTP/1.1 200 OK\r\nContent-Length: " + body.length + "\r\n\r\n");
                    out.write(body);
                    out.flush();
                    continue;
                }
                if ("100-continue".equalsIgnoreCase(headers.get("expect"))) {
                    writeAscii(out, "HTTP/1.1 100 Continue\r\n\r\n");
                    out.flush();
                }
                writeAscii(out, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n");
                out.flush();
                if (headers.getOrDefault("transfer-encoding", "").toLowerCase(Locale.ROOT).contains("chunked")) {
                    while (true) {
                        byte[] chunk = readChunk(in);
                        if (chunk == null) break;
                        String text = new String(chunk, StandardCharsets.UTF_8);
                        if (pieces != null) pieces.add(text);
                        writeChunk(out, ("echo:" + text + "\n").getBytes(StandardCharsets.UTF_8));
                    }
                } else {
                    int remaining = Integer.parseInt(headers.getOrDefault("content-length", "0"));
                    byte[] buf = new byte[4096];
                    while (remaining > 0) {
                        int n = in.read(buf, 0, Math.min(buf.length, remaining));
                        if (n < 0) return;
                        remaining -= n;
                        String text = new String(buf, 0, n, StandardCharsets.UTF_8);
                        if (pieces != null) pieces.add(text);
                        writeChunk(out, ("echo:" + text + "\n").getBytes(StandardCharsets.UTF_8));
                    }
                }
                writeChunk(out, "end\n".getBytes(StandardCharsets.UTF_8));
                writeAscii(out, "0\r\n\r\n");
                out.flush();
                if ("close".equalsIgnoreCase(headers.get("connection"))) return;
            }
        });
        closing.add(origin);
        return origin;
    }

    /** An h2c full-duplex echo origin (handles both GET /ping and POST /duplex). */
    private H2TestOrigin h2cDuplexOrigin(List<String> pieces) throws IOException {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        H2TestOrigin origin = new H2TestOrigin(null, options, stream -> {
            if ("GET".equalsIgnoreCase(stream.header(":method"))) {
                stream.respond(200, false, "content-type", "text/plain");
                stream.data("ok".getBytes(StandardCharsets.UTF_8), true);
                return;
            }
            stream.respond(200, false, "content-type", "text/plain");
            for (byte[] piece; (piece = stream.read()) != null; ) {
                String text = new String(piece, StandardCharsets.UTF_8);
                if (pieces != null) pieces.add(text);
                stream.data(("echo:" + text + "\n").getBytes(StandardCharsets.UTF_8), false);
            }
            stream.data("end\n".getBytes(StandardCharsets.UTF_8), true);
        });
        closing.add(origin);
        return origin;
    }

    // ---- 4 protocol pairings: reverse proxy ----------------------------------------------------

    @Test
    void reverseProxyFullDuplex_h2cToH2c() throws Exception {
        List<String> pieces = new CopyOnWriteArrayList<>();
        H2TestOrigin origin = h2cDuplexOrigin(pieces);
        proxy = bootstrap("h2c://127.0.0.1:" + origin.port()).withHttp2Cleartext(true).start();
        assertH2cDuplexExchange(proxy.getListenAddress(), pieces);
    }

    @Test
    void reverseProxyFullDuplex_h2cToHttp1_streamsAndReusesOriginConnection() throws Exception {
        AtomicInteger originConnections = new AtomicInteger();
        List<String> pieces = new CopyOnWriteArrayList<>();
        TestSupport.RawServer origin = http1DuplexOrigin(originConnections, pieces);
        proxy = bootstrap("http://127.0.0.1:" + origin.port()).withHttp2Cleartext(true).start();
        try (H2StreamClient client = H2StreamClient.cleartext(proxy.getListenAddress(), HOST)) {
            runH2cDuplex(client, pieces);
            // Completed full-duplex exchange leaves the HTTP/1.1 origin socket reusable.
            H2StreamClient.Stream followUp = client.open(client.request("GET", "/ping"), true);
            assertEquals(200, followUp.status());
            assertEquals("ok", followUp.text());
        }
        assertEquals(1, originConnections.get(), "cleanly completed HTTP/1.1 full-duplex reuses upstream socket");
    }

    @Test
    void reverseProxyFullDuplex_http1ToH2c_streamsAndReusesClientConnection() throws Exception {
        List<String> pieces = new CopyOnWriteArrayList<>();
        H2TestOrigin origin = h2cDuplexOrigin(pieces);
        proxy = bootstrap("h2c://127.0.0.1:" + origin.port()).start();
        assertHttp1DuplexAndKeepAliveReuse(proxy.getListenAddress(), pieces);
    }

    @Test
    void reverseProxyFullDuplex_http1ToHttp1_streamsAndReusesBothConnections() throws Exception {
        AtomicInteger originConnections = new AtomicInteger();
        List<String> pieces = new CopyOnWriteArrayList<>();
        TestSupport.RawServer origin = http1DuplexOrigin(originConnections, pieces);
        proxy = bootstrap("http://127.0.0.1:" + origin.port()).start();
        assertHttp1DuplexAndKeepAliveReuse(proxy.getListenAddress(), pieces);
        assertEquals(1, originConnections.get(), "cleanly completed HTTP/1.1 full-duplex reuses upstream socket");
    }

    // ---- 4 protocol pairings: reverse tunnel (#94) ---------------------------------------------

    @Test
    void reverseTunnelFullDuplex_h2cToH2c() throws Exception {
        List<String> pieces = new CopyOnWriteArrayList<>();
        H2TestOrigin origin = h2cDuplexOrigin(pieces);
        tunnel = ReverseTunnelHarness.builder("h2c://127.0.0.1:" + origin.port())
                .relay(b -> b.withHttp2Cleartext(true)).start();
        assertH2cDuplexExchange(tunnel.userAddress(), pieces);
    }

    @Test
    void reverseTunnelFullDuplex_h2cToHttp1() throws Exception {
        AtomicInteger originConnections = new AtomicInteger();
        List<String> pieces = new CopyOnWriteArrayList<>();
        TestSupport.RawServer origin = http1DuplexOrigin(originConnections, pieces);
        tunnel = ReverseTunnelHarness.builder("http://127.0.0.1:" + origin.port())
                .relay(b -> b.withHttp2Cleartext(true)).start();
        assertH2cDuplexExchange(tunnel.userAddress(), pieces);
    }

    @Test
    void reverseTunnelFullDuplex_http1ToH2c() throws Exception {
        List<String> pieces = new CopyOnWriteArrayList<>();
        H2TestOrigin origin = h2cDuplexOrigin(pieces);
        tunnel = ReverseTunnelHarness.builder("h2c://127.0.0.1:" + origin.port()).start();
        assertHttp1DuplexAndKeepAliveReuse(tunnel.userAddress(), pieces);
    }

    @Test
    void reverseTunnelFullDuplex_http1ToHttp1() throws Exception {
        AtomicInteger originConnections = new AtomicInteger();
        List<String> pieces = new CopyOnWriteArrayList<>();
        TestSupport.RawServer origin = http1DuplexOrigin(originConnections, pieces);
        tunnel = ReverseTunnelHarness.builder("http://127.0.0.1:" + origin.port()).start();
        assertHttp1DuplexAndKeepAliveReuse(tunnel.userAddress(), pieces);
        assertEquals(1, originConnections.get(), "cleanly completed tunnel HTTP/1.1 full-duplex reuses origin socket");
    }

    // ---- early responses mid-upload (413, 401, early 200) --------------------------------------

    @Test
    void early413MidUploadHttp1ToHttp1_deliversResponseAndClosesNonReusableSockets() throws Exception {
        AtomicInteger originConnections = new AtomicInteger();
        CountDownLatch uploadStopped = new CountDownLatch(1);
        TestSupport.RawServer origin = TestSupport.rawServer(socket -> {
            int connNum = originConnections.incrementAndGet();
            socket.setSoTimeout(10_000);
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            if (connNum == 1) {
                // Read just one byte of the 100 MB upload, then answer 413 WITHOUT Connection: close.
                in.read();
                String body = "payload rejected mid-upload";
                writeAscii(out, "HTTP/1.1 413 Content Too Large\r\nContent-Length: " + body.length() + "\r\n\r\n" + body);
                out.flush();
                // Wait for the proxy to close this upstream socket (not reuse it).
                byte[] drain = new byte[4096];
                try {
                    while (in.read(drain) >= 0) {
                        // discard whatever was already in flight
                    }
                } catch (IOException ignored) {
                    // closed/reset by proxy
                }
                uploadStopped.countDown();
            } else {
                assertTrue(head.startsWith("GET /after "), head);
                writeAscii(out, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                out.flush();
            }
        });
        closing.add(origin);
        proxy = bootstrap("http://127.0.0.1:" + origin.port()).start();

        try (Socket client = openSocket(proxy.getListenAddress())) {
            OutputStream out = client.getOutputStream();
            InputStream in = client.getInputStream();
            writeAscii(out, "POST /upload HTTP/1.1\r\nHost: " + HOST + "\r\nContent-Length: 100000000\r\n\r\n");
            out.write("start-of-body".getBytes(StandardCharsets.US_ASCII));
            out.flush();

            // Response arrives immediately while the client still has ~100 MB unsent.
            String respHead = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(respHead.startsWith("HTTP/1.1 413 "), respHead);
            Map<String, String> headers = parseHeaders(respHead);
            assertEquals("close", headers.getOrDefault("connection", "").toLowerCase(Locale.ROOT),
                    "proxy must advertise Connection: close on early mid-upload error");
            int len = Integer.parseInt(headers.get("content-length"));
            assertEquals("payload rejected mid-upload",
                    new String(in.readNBytes(len), StandardCharsets.UTF_8));
            assertEquals(-1, in.read(), "proxy must shut down output cleanly after early 413");
        }
        assertTrue(uploadStopped.await(5, TimeUnit.SECONDS), "abandoned HTTP/1.1 upstream socket must close");

        // Follow-up request on a new client connection must use a fresh upstream connection.
        try (Socket client2 = openSocket(proxy.getListenAddress())) {
            writeAscii(client2.getOutputStream(), "GET /after HTTP/1.1\r\nHost: " + HOST + "\r\nConnection: close\r\n\r\n");
            client2.getOutputStream().flush();
            String resp = new String(client2.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            assertTrue(resp.startsWith("HTTP/1.1 200 ") && resp.endsWith("\r\n\r\nok"), resp);
        }
        assertEquals(2, originConnections.get(), "abandoned upstream socket must never be reused");
    }

    @Test
    void early401MidUploadHttp1ToH2c_reverseTunnelDelivers401AndStaysHealthy() throws Exception {
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        H2TestOrigin origin = new H2TestOrigin(null, options, stream -> {
            if ("GET".equalsIgnoreCase(stream.header(":method"))) {
                stream.respond(200, false, "content-type", "text/plain");
                stream.data("healthy".getBytes(StandardCharsets.UTF_8), true);
                return;
            }
            // Reject mid-upload without waiting for END_STREAM.
            stream.read();
            stream.respond(401, false, "www-authenticate", "Bearer realm=\"test\"");
            stream.data("unauthorized".getBytes(StandardCharsets.UTF_8), true);
        });
        closing.add(origin);
        tunnel = ReverseTunnelHarness.builder("h2c://127.0.0.1:" + origin.port()).start();

        try (Socket client = openSocket(tunnel.userAddress())) {
            OutputStream out = client.getOutputStream();
            InputStream in = client.getInputStream();
            writeAscii(out, "POST /secret HTTP/1.1\r\nHost: " + HOST + "\r\nTransfer-Encoding: chunked\r\n\r\n");
            writeChunk(out, "first-chunk".getBytes(StandardCharsets.UTF_8));
            // Do NOT send terminating chunk: 401 must still arrive immediately.
            String respHead = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(respHead.startsWith("HTTP/1.1 401 "), respHead);
            Map<String, String> headers = parseHeaders(respHead);
            assertEquals("close", headers.getOrDefault("connection", "").toLowerCase(Locale.ROOT));
            assertEquals("unauthorized", readResponseBody(in, headers));
            assertEquals(-1, in.read());
        }

        // Tunnel stays healthy for subsequent requests.
        assertEquals("healthy", simpleGet(tunnel.userAddress(), "/ok"));
    }

    @Test
    void early413MidUploadH2cToHttp1_keepsH2ConnectionAndReplacesOriginSocket() throws Exception {
        AtomicInteger originConnections = new AtomicInteger();
        TestSupport.RawServer origin = TestSupport.rawServer(socket -> {
            int n = originConnections.incrementAndGet();
            socket.setSoTimeout(10_000);
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            TestSupport.readUntil(in, "\r\n\r\n");
            if (n == 1) {
                in.read();
                writeAscii(out, "HTTP/1.1 413 Content Too Large\r\nContent-Length: 3\r\n\r\nbig");
                out.flush();
                // Keep socket open briefly so only proxy abandonment closes it.
                byte[] buf = new byte[1024];
                try {
                    while (in.read(buf) >= 0) {
                        // wait for proxy close
                    }
                } catch (IOException ignored) {
                    // closed by proxy
                }
            } else {
                writeAscii(out, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                out.flush();
            }
        });
        closing.add(origin);
        proxy = bootstrap("http://127.0.0.1:" + origin.port()).withHttp2Cleartext(true).start();

        try (H2StreamClient client = H2StreamClient.cleartext(proxy.getListenAddress(), HOST)) {
            H2StreamClient.Stream upload = client.open(client.request("POST", "/big"), false);
            upload.out().write("chunk-1".getBytes(StandardCharsets.UTF_8));
            assertEquals(413, upload.status());
            assertEquals("big", upload.text());

            // Sibling stream on the SAME HTTP/2 connection succeeds on a fresh HTTP/1.1 origin socket.
            H2StreamClient.Stream sibling = client.open(client.request("GET", "/after"), true);
            assertEquals(200, sibling.status());
            assertEquals("ok", sibling.text());
        }
        assertEquals(2, originConnections.get());
    }

    @Test
    void early200MidUploadHttp1ToHttp1_deliversResponseAndClosesNonReusableSockets() throws Exception {
        AtomicInteger originConnections = new AtomicInteger();
        TestSupport.RawServer origin = TestSupport.rawServer(socket -> {
            int n = originConnections.incrementAndGet();
            socket.setSoTimeout(10_000);
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            TestSupport.readUntil(in, "\r\n\r\n");
            if (n == 1) {
                in.read();
                // Early 200 OK without reading the rest of the 10 MB body.
                writeAscii(out, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                out.flush();
                byte[] buf = new byte[1024];
                try {
                    while (in.read(buf) >= 0) {
                        // wait for proxy close
                    }
                } catch (IOException ignored) {
                    // closed by proxy
                }
            } else {
                writeAscii(out, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfresh");
                out.flush();
            }
        });
        closing.add(origin);
        proxy = bootstrap("http://127.0.0.1:" + origin.port()).start();

        try (Socket client = openSocket(proxy.getListenAddress())) {
            OutputStream out = client.getOutputStream();
            InputStream in = client.getInputStream();
            writeAscii(out, "POST /early-ok HTTP/1.1\r\nHost: " + HOST + "\r\nContent-Length: 10000000\r\n\r\n");
            out.write("x".getBytes(StandardCharsets.US_ASCII));
            out.flush();

            String respHead = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(respHead.startsWith("HTTP/1.1 200 "), respHead);
            assertEquals("ok", new String(in.readNBytes(2), StandardCharsets.US_ASCII));
            assertEquals(-1, in.read(), "HTTP/1.1 client connection must close when upload was incomplete");
        }

        try (Socket client2 = openSocket(proxy.getListenAddress())) {
            writeAscii(client2.getOutputStream(), "GET /second HTTP/1.1\r\nHost: " + HOST + "\r\nConnection: close\r\n\r\n");
            client2.getOutputStream().flush();
            String resp = new String(client2.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            assertTrue(resp.startsWith("HTTP/1.1 200 ") && resp.endsWith("fresh"), resp);
        }
        assertEquals(2, originConnections.get(), "upstream socket with unfinished upload must not be reused");
    }

    // ---- TLS (SSLSocket) HTTP/1.1 full-duplex & early 413 --------------------------------------

    @Test
    void httpsHttp1ToHttp1_fullDuplexAndEarly413OverTls() throws Exception {
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        AtomicInteger originConnections = new AtomicInteger();
        List<String> pieces = new CopyOnWriteArrayList<>();
        TestSupport.RawServer origin = http1DuplexOrigin(originConnections, pieces);
        proxy = bootstrap("http://127.0.0.1:" + origin.port())
                .withSslContextSource(tls)
                .start();

        SSLContext clientCtx = trustAllContext();
        try (SSLSocket s = (SSLSocket) clientCtx.getSocketFactory().createSocket(
                proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            s.setSoTimeout(15_000);
            s.startHandshake();
            runHttp1DuplexAndFollowUp(s, pieces);
        }
        assertEquals(List.of("piece-1", "piece-2", "piece-3", "piece-4"), pieces);
        assertEquals(1, originConnections.get());

        // Early 413 over TLS (verifying lingering close does not deadlock SSLSocket).
        TestSupport.RawServer rejectOrigin = TestSupport.rawServer(socket -> {
            socket.setSoTimeout(10_000);
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            TestSupport.readUntil(in, "\r\n\r\n");
            in.read();
            writeAscii(out, "HTTP/1.1 413 Content Too Large\r\nContent-Length: 6\r\n\r\ntoobig");
            out.flush();
        });
        closing.add(rejectOrigin);
        proxy.stop();
        proxy = bootstrap("http://127.0.0.1:" + rejectOrigin.port())
                .withSslContextSource(tls)
                .start();
        try (SSLSocket s = (SSLSocket) clientCtx.getSocketFactory().createSocket(
                proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            s.setSoTimeout(10_000);
            s.startHandshake();
            OutputStream out = s.getOutputStream();
            InputStream in = s.getInputStream();
            writeAscii(out, "POST /tls-413 HTTP/1.1\r\nHost: " + HOST + "\r\nContent-Length: 50000000\r\n\r\n");
            out.write("abc".getBytes(StandardCharsets.US_ASCII));
            out.flush();
            String respHead = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(respHead.startsWith("HTTP/1.1 413 "), respHead);
            assertEquals("toobig", new String(in.readNBytes(6), StandardCharsets.US_ASCII));
            assertEquals(-1, in.read());
        }
    }

    // ---- Expect: 100-continue interactions -----------------------------------------------------

    @Test
    void expect100ContinueThenFullDuplexHttp1ToHttp1() throws Exception {
        AtomicInteger originConnections = new AtomicInteger();
        List<String> pieces = new CopyOnWriteArrayList<>();
        TestSupport.RawServer origin = http1DuplexOrigin(originConnections, pieces);
        proxy = bootstrap("http://127.0.0.1:" + origin.port()).start();

        try (Socket client = openSocket(proxy.getListenAddress())) {
            OutputStream out = client.getOutputStream();
            InputStream in = client.getInputStream();
            writeAscii(out, "POST /duplex HTTP/1.1\r\nHost: " + HOST
                    + "\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n");
            out.flush();
            String interim = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(interim.startsWith("HTTP/1.1 100 "), interim);

            // Now stream chunks and read echoes before the upload finishes.
            writeChunk(out, "one".getBytes(StandardCharsets.UTF_8));
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(head.startsWith("HTTP/1.1 200 "), head);
            assertEquals("echo:one\n", new String(readChunk(in), StandardCharsets.UTF_8));
            writeChunk(out, "two".getBytes(StandardCharsets.UTF_8));
            assertEquals("echo:two\n", new String(readChunk(in), StandardCharsets.UTF_8));
            writeAscii(out, "0\r\n\r\n");
            out.flush();
            assertEquals("end\n", new String(readChunk(in), StandardCharsets.UTF_8));
            assertNull(readChunk(in));
        }
        assertEquals(List.of("one", "two"), pieces);
    }

    @Test
    void expect100ContinueMidUpload413AfterContinue() throws Exception {
        TestSupport.RawServer origin = TestSupport.rawServer(socket -> {
            socket.setSoTimeout(10_000);
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            TestSupport.readUntil(in, "\r\n\r\n");
            writeAscii(out, "HTTP/1.1 100 Continue\r\n\r\n");
            out.flush();
            in.read();
            writeAscii(out, "HTTP/1.1 413 Content Too Large\r\nContent-Length: 4\r\n\r\nstop");
            out.flush();
        });
        closing.add(origin);
        proxy = bootstrap("http://127.0.0.1:" + origin.port()).start();

        try (Socket client = openSocket(proxy.getListenAddress())) {
            OutputStream out = client.getOutputStream();
            InputStream in = client.getInputStream();
            writeAscii(out, "POST /upload HTTP/1.1\r\nHost: " + HOST
                    + "\r\nExpect: 100-continue\r\nContent-Length: 50000000\r\n\r\n");
            out.flush();
            String interim = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(interim.startsWith("HTTP/1.1 100 "), interim);

            out.write("part1".getBytes(StandardCharsets.US_ASCII));
            out.flush();
            String respHead = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(respHead.startsWith("HTTP/1.1 413 "), respHead);
            assertEquals("close", parseHeaders(respHead).getOrDefault("connection", "").toLowerCase(Locale.ROOT));
            assertEquals("stop", new String(in.readNBytes(4), StandardCharsets.US_ASCII));
            assertEquals(-1, in.read());
        }
    }

    @Test
    void expect100ContinueSynthesizedThenLateServer100NotDuplicated() throws Exception {
        // Server delays 100 Continue past proxy's 500ms Expect wait, then streams response once body starts.
        TestSupport.RawServer origin = TestSupport.rawServer(socket -> {
            socket.setSoTimeout(10_000);
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            TestSupport.readUntil(in, "\r\n\r\n");
            byte[] first = readChunk(in);
            writeAscii(out, "HTTP/1.1 100 Continue\r\n\r\n");
            writeAscii(out, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
            writeChunk(out, ("got:" + new String(first, StandardCharsets.UTF_8)).getBytes(StandardCharsets.UTF_8));
            assertNull(readChunk(in));
            writeAscii(out, "0\r\n\r\n");
            out.flush();
        });
        closing.add(origin);
        proxy = bootstrap("http://127.0.0.1:" + origin.port()).start();

        try (Socket client = openSocket(proxy.getListenAddress())) {
            OutputStream out = client.getOutputStream();
            InputStream in = client.getInputStream();
            writeAscii(out, "POST /late100 HTTP/1.1\r\nHost: " + HOST
                    + "\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n");
            out.flush();
            String interim = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(interim.startsWith("HTTP/1.1 100 "), interim);
            writeChunk(out, "hi".getBytes(StandardCharsets.UTF_8));
            // Must receive 200 directly (no duplicate 100 Continue).
            String respHead = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(respHead.startsWith("HTTP/1.1 200 "), "expected 200 without duplicate 100, got: " + respHead);
            assertEquals("got:hi", new String(readChunk(in), StandardCharsets.UTF_8));
            writeAscii(out, "0\r\n\r\n");
            out.flush();
            assertNull(readChunk(in));
        }
    }

    // ---- #93 timeouts, max_stream_duration, slow upload, and retries ---------------------------

    @Test
    void http1FullDuplex_notCutOffByRequestTimeoutOnceResponseStarts() throws Exception {
        Duration timeout = Duration.ofMillis(300);
        AtomicInteger originConnections = new AtomicInteger();
        TestSupport.RawServer origin = http1DuplexOrigin(originConnections, null);
        proxy = bootstrap("http://127.0.0.1:" + origin.port())
                .withRequestTimeout(timeout)
                .start();

        try (Socket client = openSocket(proxy.getListenAddress())) {
            OutputStream out = client.getOutputStream();
            InputStream in = client.getInputStream();
            long started = System.nanoTime();
            writeAscii(out, "POST /duplex HTTP/1.1\r\nHost: " + HOST + "\r\nTransfer-Encoding: chunked\r\n\r\n");
            out.flush();
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(head.startsWith("HTTP/1.1 200 "), head);

            // Pause longer than request_timeout between chunks: once response started, request_timeout ends.
            for (String p : List.of("a", "b", "c")) {
                Thread.sleep(timeout.toMillis() + 50);
                writeChunk(out, p.getBytes(StandardCharsets.US_ASCII));
                assertEquals("echo:" + p + "\n", new String(readChunk(in), StandardCharsets.US_ASCII));
            }
            assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) > 2 * timeout.toMillis());
            writeAscii(out, "0\r\n\r\n");
            out.flush();
            assertEquals("end\n", new String(readChunk(in), StandardCharsets.US_ASCII));
            assertNull(readChunk(in));
        }
        assertEquals(0, counter("downstream_rq_timeout"));
    }

    @Test
    void http1UploadStalledBeforeResponse_gets408RequestTimeout() throws Exception {
        Duration timeout = Duration.ofMillis(300);
        TestSupport.RawServer origin = TestSupport.rawServer(socket -> {
            socket.setSoTimeout(10_000);
            InputStream in = socket.getInputStream();
            TestSupport.readUntil(in, "\r\n\r\n");
            // Half-duplex origin: waits for all 100 bytes before answering.
            in.readNBytes(100);
        });
        closing.add(origin);
        proxy = bootstrap("http://127.0.0.1:" + origin.port())
                .withRequestTimeout(timeout)
                .start();

        try (Socket client = openSocket(proxy.getListenAddress())) {
            OutputStream out = client.getOutputStream();
            InputStream in = client.getInputStream();
            writeAscii(out, "POST /stall HTTP/1.1\r\nHost: " + HOST + "\r\nContent-Length: 100\r\n\r\n");
            out.write("ab".getBytes(StandardCharsets.US_ASCII));
            out.flush();

            String respHead = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(respHead.startsWith("HTTP/1.1 408 "), respHead);
        }
        assertEquals(1, counter("downstream_rq_timeout"));
    }

    @Test
    void http1FullDuplex_cutOffByMaxStreamDuration() throws Exception {
        Duration maxDuration = Duration.ofMillis(300);
        AtomicInteger originConnections = new AtomicInteger();
        TestSupport.RawServer origin = http1DuplexOrigin(originConnections, null);
        List<FlowRecord> records = new CopyOnWriteArrayList<>();
        proxy = bootstrap("http://127.0.0.1:" + origin.port())
                .withMaxStreamDuration(maxDuration)
                .plusActivityTracker(new ActivityTracker() {
                    @Override
                    public void flowEnded(FlowRecord record) {
                        records.add(record);
                    }
                })
                .start();

        try (Socket client = openSocket(proxy.getListenAddress())) {
            OutputStream out = client.getOutputStream();
            InputStream in = client.getInputStream();
            writeAscii(out, "POST /duplex HTTP/1.1\r\nHost: " + HOST + "\r\nTransfer-Encoding: chunked\r\n\r\n");
            writeChunk(out, "p1".getBytes(StandardCharsets.US_ASCII));
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(head.startsWith("HTTP/1.1 200 "), head);
            assertEquals("echo:p1\n", new String(readChunk(in), StandardCharsets.US_ASCII));

            // Hold open past max_stream_duration; proxy closes connection mid-stream.
            int next;
            try {
                next = in.read();
            } catch (IOException closed) {
                next = -1;
            }
            assertEquals(-1, next, "connection must be cut off at max_stream_duration");
        }
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (records.isEmpty() && System.nanoTime() < deadline) Thread.sleep(10);
        assertEquals(1, records.size());
        assertTrue(records.getFirst().responseFlags().contains(ResponseFlag.DURATION_TIMEOUT));
        assertEquals(1, counter("downstream_rq_max_duration_reached"));
    }

    @Test
    void slowHttp1UploadExceedingIdleTimeout_succeedsWithoutSpurious504() throws Exception {
        // idleConnectionTimeout is 350ms, upload takes ~850ms (chunks every 100ms), half-duplex origin
        // answers only after the whole body arrives. Must NOT spuriously 504 mid-upload.
        TestSupport.RawServer origin = TestSupport.rawServer(socket -> {
            socket.setSoTimeout(10_000);
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            TestSupport.readUntil(in, "\r\n\r\n");
            ByteArrayOutputStream body = new ByteArrayOutputStream();
            for (byte[] chunk; (chunk = readChunk(in)) != null; ) {
                body.write(chunk);
            }
            byte[] resp = body.toByteArray();
            writeAscii(out, "HTTP/1.1 200 OK\r\nContent-Length: " + resp.length + "\r\n\r\n");
            out.write(resp);
            out.flush();
        });
        closing.add(origin);
        proxy = bootstrap("http://127.0.0.1:" + origin.port())
                .withIdleConnectionTimeout(Duration.ofMillis(350))
                .start();

        try (Socket client = openSocket(proxy.getListenAddress())) {
            OutputStream out = client.getOutputStream();
            InputStream in = client.getInputStream();
            writeAscii(out, "POST /slow-upload HTTP/1.1\r\nHost: " + HOST + "\r\nTransfer-Encoding: chunked\r\n\r\n");
            StringBuilder expected = new StringBuilder();
            for (int i = 0; i < 8; i++) {
                Thread.sleep(100);
                String part = "chunk-" + i + ";";
                expected.append(part);
                writeChunk(out, part.getBytes(StandardCharsets.US_ASCII));
            }
            writeAscii(out, "0\r\n\r\n");
            out.flush();
            String respHead = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(respHead.startsWith("HTTP/1.1 200 "), respHead);
            int len = Integer.parseInt(parseHeaders(respHead).get("content-length"));
            assertEquals(expected.toString(), new String(in.readNBytes(len), StandardCharsets.US_ASCII));
        }
    }

    @Test
    void hungOriginAfterUploadFinishes_stillTimesOutWith504() throws Exception {
        CountDownLatch releaseOrigin = new CountDownLatch(1);
        TestSupport.RawServer origin = TestSupport.rawServer(socket -> {
            socket.setSoTimeout(10_000);
            InputStream in = socket.getInputStream();
            TestSupport.readUntil(in, "\r\n\r\n");
            while (readChunk(in) != null) {
                // read whole upload, then hang without answering
            }
            try {
                TestSupport.await(releaseOrigin, 10, TimeUnit.SECONDS);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
        });
        closing.add(origin);
        closing.add(releaseOrigin::countDown);
        proxy = bootstrap("http://127.0.0.1:" + origin.port())
                .withIdleConnectionTimeout(Duration.ofMillis(350))
                .start();

        try (Socket client = openSocket(proxy.getListenAddress())) {
            OutputStream out = client.getOutputStream();
            InputStream in = client.getInputStream();
            writeAscii(out, "POST /hang HTTP/1.1\r\nHost: " + HOST + "\r\nTransfer-Encoding: chunked\r\n\r\n");
            writeChunk(out, "done".getBytes(StandardCharsets.US_ASCII));
            writeAscii(out, "0\r\n\r\n");
            out.flush();
            String respHead = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(respHead.startsWith("HTTP/1.1 504 "), respHead);
        }
    }

    @Test
    void malformedChunkedRequestBody_returns400() throws Exception {
        TestSupport.RawServer origin = TestSupport.rawServer(socket -> {
            socket.setSoTimeout(10_000);
            InputStream in = socket.getInputStream();
            TestSupport.readUntil(in, "\r\n\r\n");
            byte[] buf = new byte[1024];
            try {
                while (in.read(buf) >= 0) {
                    // wait for body (never answers before bad chunk)
                }
            } catch (IOException ignored) {
                // proxy closes when client sends invalid chunk
            }
        });
        closing.add(origin);
        proxy = bootstrap("http://127.0.0.1:" + origin.port()).start();

        try (Socket client = openSocket(proxy.getListenAddress())) {
            OutputStream out = client.getOutputStream();
            InputStream in = client.getInputStream();
            writeAscii(out, "POST /bad-chunk HTTP/1.1\r\nHost: " + HOST + "\r\nTransfer-Encoding: chunked\r\n\r\n");
            writeAscii(out, "ZZZZ\r\nbad\r\n");
            out.flush();
            String respHead = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(respHead.startsWith("HTTP/1.1 400 "), respHead);
        }
    }

    @Test
    void early413WithContinuouslyBlastingClient_lingeringCloseDelivers413Cleanly() throws Exception {
        TestSupport.RawServer origin = TestSupport.rawServer(socket -> {
            socket.setSoTimeout(10_000);
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            TestSupport.readUntil(in, "\r\n\r\n");
            in.read();
            String msg = "too-large";
            writeAscii(out, "HTTP/1.1 413 Content Too Large\r\nContent-Length: " + msg.length() + "\r\n\r\n" + msg);
            out.flush();
        });
        closing.add(origin);
        proxy = bootstrap("http://127.0.0.1:" + origin.port()).start();

        try (Socket client = openSocket(proxy.getListenAddress())) {
            OutputStream out = client.getOutputStream();
            InputStream in = client.getInputStream();
            writeAscii(out, "POST /blast HTTP/1.1\r\nHost: " + HOST + "\r\nContent-Length: 100000000\r\n\r\n");
            out.flush();
            AtomicBoolean stopBlasting = new AtomicBoolean();
            Thread blaster = Thread.ofVirtual().start(() -> {
                byte[] junk = new byte[4096];
                try {
                    while (!stopBlasting.get()) {
                        out.write(junk);
                        out.flush();
                        Thread.sleep(5);
                    }
                } catch (IOException | InterruptedException ignored) {
                    // expected once client closes or stops
                }
            });
            try {
                String respHead = TestSupport.readUntil(in, "\r\n\r\n");
                assertTrue(respHead.startsWith("HTTP/1.1 413 "), respHead);
                assertEquals("too-large", new String(in.readNBytes(9), StandardCharsets.US_ASCII));
                assertEquals(-1, in.read());
            } finally {
                stopBlasting.set(true);
                blaster.interrupt();
                blaster.join(2000);
            }
        }
    }

    @Test
    void retryPolicy_doesNotRetryAfterResponseHasStarted() throws Exception {
        AtomicInteger attempts = new AtomicInteger();
        TestSupport.RawServer origin = TestSupport.rawServer(socket -> {
            attempts.incrementAndGet();
            socket.setSoTimeout(10_000);
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            TestSupport.readUntil(in, "\r\n\r\n");
            // Send response head and partial body while upload is still arriving, then drop connection.
            writeAscii(out, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npart");
            out.flush();
            in.read();
            socket.close();
        });
        closing.add(origin);
        proxy = bootstrap("http://127.0.0.1:" + origin.port())
                .withRetryPolicy(RetryPolicy.builder()
                        .retryOn(RetryPolicy.RetryOn.RESET)
                        .retryNonIdempotent(true)
                        .maxReplayBytes(1024)
                        .numRetries(3)
                        .build())
                .start();

        // 1. Streaming upload (> maxReplayBytes, so full-duplex active): origin answers 200 + partial
        //    body then resets mid-upload; must not retry.
        try (Socket client = openSocket(proxy.getListenAddress())) {
            OutputStream out = client.getOutputStream();
            InputStream in = client.getInputStream();
            writeAscii(out, "POST /reset-mid HTTP/1.1\r\nHost: " + HOST + "\r\nContent-Length: 100000\r\n\r\n");
            out.write("x".getBytes(StandardCharsets.US_ASCII));
            out.flush();
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(head.startsWith("HTTP/1.1 200 "), head);
            assertEquals("part", new String(in.readNBytes(4), StandardCharsets.US_ASCII));
            byte[] rest = in.readAllBytes();
            assertTrue(rest.length < 96);
        }
        assertEquals(1, attempts.get(), "streaming upload must not retry once response head has started");

        // 2. Small replayable upload (<= maxReplayBytes, ex.retries active): origin sends 200 + partial
        //    body then resets; must not retry once response started.
        attempts.set(0);
        try (Socket client = openSocket(proxy.getListenAddress())) {
            OutputStream out = client.getOutputStream();
            InputStream in = client.getInputStream();
            writeAscii(out, "POST /reset-small HTTP/1.1\r\nHost: " + HOST + "\r\nContent-Length: 4\r\n\r\nbody");
            out.flush();
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(head.startsWith("HTTP/1.1 200 "), head);
            assertEquals("part", new String(in.readNBytes(4), StandardCharsets.US_ASCII));
            byte[] rest = in.readAllBytes();
            assertTrue(rest.length < 96);
        }
        assertEquals(1, attempts.get(), "replayable upload must not retry once response head has started");
    }

    // ---- filters & HttpCache -------------------------------------------------------------------

    @Test
    void bufferingFilter_stillReceivesWholeRequestBodyBeforeUpstream() throws Exception {
        AtomicReference<String> filterSaw = new AtomicReference<>();
        AtomicInteger originConnections = new AtomicInteger();
        TestSupport.RawServer origin = http1DuplexOrigin(originConnections, null);
        proxy = bootstrap("http://127.0.0.1:" + origin.port())
                .withFiltersSource(new HttpFiltersSourceAdapter() {
                    @Override
                    public int getMaximumRequestBufferSizeInBytes() {
                        return 1024 * 1024;
                    }

                    @Override
                    public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext flowContext) {
                        return new HttpFiltersAdapter(originalRequest, flowContext) {
                            @Override
                            public HttpResponse proxyToServerRequest(HttpObject httpObject) {
                                if (httpObject instanceof FullHttpRequest full) {
                                    filterSaw.set(new String(full.content(), StandardCharsets.UTF_8));
                                }
                                return null;
                            }
                        };
                    }
                })
                .start();

        try (Socket client = openSocket(proxy.getListenAddress())) {
            OutputStream out = client.getOutputStream();
            InputStream in = client.getInputStream();
            writeAscii(out, "POST /buffered HTTP/1.1\r\nHost: " + HOST + "\r\nTransfer-Encoding: chunked\r\n\r\n");
            writeChunk(out, "hello-".getBytes(StandardCharsets.UTF_8));
            writeChunk(out, "world".getBytes(StandardCharsets.UTF_8));
            writeAscii(out, "0\r\n\r\n");
            out.flush();
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(head.startsWith("HTTP/1.1 200 "), head);
            String body = readResponseBody(in, parseHeaders(head));
            assertEquals("echo:hello-world\nend\n", body);
        }
        assertEquals("hello-world", filterSaw.get());
    }

    @Test
    void contentObservingFilter_staysSynchronousWithoutConcurrentCallbacks() throws Exception {
        AtomicBoolean inRequestHook = new AtomicBoolean();
        AtomicBoolean concurrentCall = new AtomicBoolean();
        List<String> seenChunks = new CopyOnWriteArrayList<>();
        TestSupport.RawServer origin = http1DuplexOrigin(new AtomicInteger(), null);
        proxy = bootstrap("http://127.0.0.1:" + origin.port())
                .withFiltersSource(new HttpFiltersSourceAdapter() {
                    @Override
                    public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext flowContext) {
                        return new HttpFiltersAdapter(originalRequest, flowContext) {
                            @Override
                            public HttpResponse proxyToServerRequest(HttpObject httpObject) {
                                if (!inRequestHook.compareAndSet(false, true)) concurrentCall.set(true);
                                try {
                                    if (httpObject instanceof HttpContent content && content.contentLength() > 0) {
                                        seenChunks.add(new String(content.content(), StandardCharsets.UTF_8));
                                    }
                                } finally {
                                    inRequestHook.set(false);
                                }
                                return null;
                            }

                            @Override
                            public HttpObject serverToProxyResponse(HttpObject httpObject) {
                                if (inRequestHook.get()) concurrentCall.set(true);
                                return httpObject;
                            }
                        };
                    }
                })
                .start();

        try (Socket client = openSocket(proxy.getListenAddress())) {
            OutputStream out = client.getOutputStream();
            InputStream in = client.getInputStream();
            writeAscii(out, "POST /filtered HTTP/1.1\r\nHost: " + HOST + "\r\nTransfer-Encoding: chunked\r\n\r\n");
            writeChunk(out, "c1".getBytes(StandardCharsets.UTF_8));
            writeChunk(out, "c2".getBytes(StandardCharsets.UTF_8));
            writeAscii(out, "0\r\n\r\n");
            out.flush();
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(head.startsWith("HTTP/1.1 200 "), head);
            readResponseBody(in, parseHeaders(head));
        }
        assertFalse(concurrentCall.get(), "content-observing filters must never run concurrently across threads");
        assertEquals("c1c2", String.join("", seenChunks));
    }

    @Test
    void httpCache_allowsHttp1FullDuplexAndInvalidatesOnStreamingPost() throws Exception {
        AtomicInteger gets = new AtomicInteger();
        List<String> pieces = new CopyOnWriteArrayList<>();
        TestSupport.RawServer origin = TestSupport.rawServer(socket -> {
            socket.setSoTimeout(15_000);
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            while (true) {
                String head = readHeadOrEof(in);
                if (head == null) return;
                if (head.startsWith("GET ")) {
                    String body = "v" + gets.incrementAndGet();
                    writeAscii(out, "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: "
                            + body.length() + "\r\n\r\n" + body);
                    out.flush();
                } else {
                    writeAscii(out, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
                    out.flush();
                    for (byte[] chunk; (chunk = readChunk(in)) != null; ) {
                        String text = new String(chunk, StandardCharsets.UTF_8);
                        pieces.add(text);
                        writeChunk(out, ("echo:" + text + "\n").getBytes(StandardCharsets.UTF_8));
                    }
                    writeChunk(out, "end\n".getBytes(StandardCharsets.UTF_8));
                    writeAscii(out, "0\r\n\r\n");
                    out.flush();
                }
            }
        });
        closing.add(origin);
        HttpCache cache = HttpCache.builder().build();
        proxy = bootstrap("http://127.0.0.1:" + origin.port())
                .withHttpCache(cache)
                .start();

        // 1. Prime cache with GET /resource
        assertEquals("v1", simpleGet(proxy.getListenAddress(), "/resource"));
        assertEquals("v1", simpleGet(proxy.getListenAddress(), "/resource"));
        assertEquals(1, gets.get(), "second GET must hit cache");

        // 2. Full-duplex POST /resource works EVEN WITH HttpCache installed, and invalidates cache
        try (Socket client = openSocket(proxy.getListenAddress())) {
            OutputStream out = client.getOutputStream();
            InputStream in = client.getInputStream();
            writeAscii(out, "POST /resource HTTP/1.1\r\nHost: " + HOST + "\r\nTransfer-Encoding: chunked\r\n\r\n");
            writeChunk(out, "m1".getBytes(StandardCharsets.UTF_8));
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(head.startsWith("HTTP/1.1 200 "), head);
            assertEquals("echo:m1\n", new String(readChunk(in), StandardCharsets.UTF_8));
            writeChunk(out, "m2".getBytes(StandardCharsets.UTF_8));
            assertEquals("echo:m2\n", new String(readChunk(in), StandardCharsets.UTF_8));
            writeAscii(out, "0\r\n\r\n");
            out.flush();
            assertEquals("end\n", new String(readChunk(in), StandardCharsets.UTF_8));
            assertNull(readChunk(in));
        }
        assertEquals(List.of("m1", "m2"), pieces);

        // 3. Cached GET /resource was invalidated by the 200 POST.
        assertEquals("v2", simpleGet(proxy.getListenAddress(), "/resource"));
        assertEquals(2, gets.get());
    }

    // ---- access-log timings --------------------------------------------------------------------

    @Test
    void accessLogTimings_recordFirstResponseBeforeRequestSentAndAbsentWhenAbandoned() throws Exception {
        List<FlowRecord> records = new CopyOnWriteArrayList<>();
        TestSupport.RawServer duplexOrigin = http1DuplexOrigin(new AtomicInteger(), null);
        proxy = bootstrap("http://127.0.0.1:" + duplexOrigin.port())
                .plusActivityTracker(new ActivityTracker() {
                    @Override
                    public void flowEnded(FlowRecord record) {
                        records.add(record);
                    }
                })
                .start();

        // 1. Full-duplex exchange where response starts before upload finishes.
        try (Socket client = openSocket(proxy.getListenAddress())) {
            OutputStream out = client.getOutputStream();
            InputStream in = client.getInputStream();
            writeAscii(out, "POST /duplex HTTP/1.1\r\nHost: " + HOST + "\r\nTransfer-Encoding: chunked\r\n\r\n");
            writeChunk(out, "first".getBytes(StandardCharsets.UTF_8));
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(head.startsWith("HTTP/1.1 200 "), head);
            assertEquals("echo:first\n", new String(readChunk(in), StandardCharsets.UTF_8));
            Thread.sleep(40);
            writeChunk(out, "second".getBytes(StandardCharsets.UTF_8));
            assertEquals("echo:second\n", new String(readChunk(in), StandardCharsets.UTF_8));
            writeAscii(out, "0\r\n\r\n");
            out.flush();
            assertEquals("end\n", new String(readChunk(in), StandardCharsets.UTF_8));
            assertNull(readChunk(in));
        }
        long wait = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (records.isEmpty() && System.nanoTime() < wait) Thread.sleep(10);
        assertEquals(1, records.size());
        FlowRecord duplexRecord = records.getFirst();
        FlowTimings t = duplexRecord.timings();
        assertTrue(t.firstResponseByteNanos() > 0, "firstResponseByteNanos must be recorded: " + t);
        assertTrue(t.requestSentNanos() > t.firstResponseByteNanos(),
                "full-duplex response started before request finished: " + t);
        assertTrue(t.responseCompleteNanos() >= t.firstResponseByteNanos(), t.toString());

        AccessLogFormat fmt = AccessLogFormat.envoy(
                "%REQUEST_DURATION% %RESPONSE_DURATION% %COMMON_DURATION(US_TX_END:US_RX_BEG:ms)%");
        String rendered = fmt.format(duplexRecord);
        String[] parts = rendered.split(" ");
        assertEquals(3, parts.length, rendered);
        assertNotEquals("-", parts[0], rendered);
        assertNotEquals("-", parts[1], rendered);
        assertEquals("-", parts[2], "inverted US_TX_END -> US_RX_BEG renders '-' rather than negative: " + rendered);

        // 2. Early 413 mid-upload: requestSentNanos must be -1 (upload abandoned).
        TestSupport.RawServer rejectOrigin = TestSupport.rawServer(socket -> {
            socket.setSoTimeout(10_000);
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            TestSupport.readUntil(in, "\r\n\r\n");
            in.read();
            writeAscii(out, "HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n");
            out.flush();
        });
        closing.add(rejectOrigin);
        proxy.stop();
        records.clear();
        proxy = bootstrap("http://127.0.0.1:" + rejectOrigin.port())
                .plusActivityTracker(new ActivityTracker() {
                    @Override
                    public void flowEnded(FlowRecord record) {
                        records.add(record);
                    }
                })
                .start();
        try (Socket client = openSocket(proxy.getListenAddress())) {
            OutputStream out = client.getOutputStream();
            InputStream in = client.getInputStream();
            writeAscii(out, "POST /reject HTTP/1.1\r\nHost: " + HOST + "\r\nContent-Length: 50000000\r\n\r\n");
            out.write("x".getBytes(StandardCharsets.US_ASCII));
            out.flush();
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(head.startsWith("HTTP/1.1 413 "), head);
            assertEquals(-1, in.read());
        }
        wait = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (records.isEmpty() && System.nanoTime() < wait) Thread.sleep(10);
        assertEquals(1, records.size());
        FlowTimings t413 = records.getFirst().timings();
        assertEquals(-1, t413.requestSentNanos(), "abandoned upload must not mark REQUEST_SENT: " + t413);
        assertTrue(t413.firstResponseByteNanos() >= 0, t413.toString());
        assertTrue(t413.responseCompleteNanos() >= t413.firstResponseByteNanos(), t413.toString());
    }

    // ---- regression tests for edge cases & concurrency invariants ------------------------------

    @Test
    void requestTimeoutCancelledMidChunkedRead_preservesPartialChunkLine() throws Exception {
        Duration timeout = Duration.ofMillis(200);
        List<String> pieces = new CopyOnWriteArrayList<>();
        TestSupport.RawServer origin = http1DuplexOrigin(new AtomicInteger(), pieces);
        proxy = bootstrap("http://127.0.0.1:" + origin.port())
                .withRequestTimeout(timeout)
                .start();

        try (Socket client = openSocket(proxy.getListenAddress())) {
            OutputStream out = client.getOutputStream();
            InputStream in = client.getInputStream();
            writeAscii(out, "POST /duplex HTTP/1.1\r\nHost: " + HOST + "\r\nTransfer-Encoding: chunked\r\n\r\n");
            writeChunk(out, "first".getBytes(StandardCharsets.US_ASCII));
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(head.startsWith("HTTP/1.1 200 "), head);
            assertEquals("echo:first\n", new String(readChunk(in), StandardCharsets.US_ASCII));

            // Send the first byte of the next chunk size line ("4") while RequestPump is reading
            // under request_timeout, then sleep past request_timeout so SO_TIMEOUT fires mid-readLine.
            writeAscii(out, "4");
            out.flush();
            Thread.sleep(timeout.toMillis() + 120);
            writeAscii(out, "\r\nbody\r\n");
            out.flush();
            assertEquals("echo:body\n", new String(readChunk(in), StandardCharsets.US_ASCII));

            Thread.sleep(timeout.toMillis() + 80);
            writeChunk(out, "last".getBytes(StandardCharsets.US_ASCII));
            assertEquals("echo:last\n", new String(readChunk(in), StandardCharsets.US_ASCII));
            writeAscii(out, "0\r\n\r\n");
            out.flush();
            assertEquals("end\n", new String(readChunk(in), StandardCharsets.US_ASCII));
            assertNull(readChunk(in));
        }
        assertEquals(List.of("first", "body", "last"), pieces);
        assertEquals(0, counter("downstream_rq_timeout"));
    }

    @Test
    void upgradeRequestWithBody_101SwitchingProtocols_completesCleanly() throws Exception {
        AtomicReference<String> receivedBody = new AtomicReference<>();
        TestSupport.RawServer origin = TestSupport.rawServer(socket -> {
            socket.setSoTimeout(10_000);
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            TestSupport.readUntil(in, "\r\n\r\n");
            receivedBody.set(new String(in.readNBytes(5), StandardCharsets.US_ASCII));
            writeAscii(out, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: custom-proto\r\n\r\n");
            out.flush();
            byte[] upgraded = in.readNBytes(4);
            assertEquals("ping", new String(upgraded, StandardCharsets.US_ASCII));
            writeAscii(out, "pong");
            out.flush();
        });
        closing.add(origin);
        // (Only a transparent proxy sends on an offer of another protocol than WebSocket.)
        proxy = bootstrap("http://127.0.0.1:" + origin.port()).withTransparent(true).start();

        try (Socket client = openSocket(proxy.getListenAddress())) {
            OutputStream out = client.getOutputStream();
            InputStream in = client.getInputStream();
            writeAscii(out, "POST /upgrade HTTP/1.1\r\nHost: " + HOST
                    + "\r\nConnection: Upgrade\r\nUpgrade: custom-proto\r\nContent-Length: 5\r\n\r\n");
            out.flush();
            // Send the request body slightly after headers so it cannot be pre-drained synchronously.
            Thread.sleep(40);
            writeAscii(out, "hello");
            out.flush();

            String head = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(head.startsWith("HTTP/1.1 101 "), head);
            writeAscii(out, "ping");
            out.flush();
            assertEquals("pong", new String(in.readNBytes(4), StandardCharsets.US_ASCII));
        }
        assertEquals("hello", receivedBody.get());
    }

    @Test
    void httpsUpstreamEarly413WhileUploadFillsTlsBuffer_doesNotDeadlock() throws Exception {
        CertificateAuthority originCa = CertificateAuthority.generate("test-origin-ca");
        SSLContext serverCtx = originCa.serverContext("localhost", "127.0.0.1");
        CountDownLatch releaseOrigin = new CountDownLatch(1);
        SSLServerSocket ss = (SSLServerSocket) serverCtx.getServerSocketFactory()
                .createServerSocket(0, 50, InetAddress.getLoopbackAddress());
        closing.add(releaseOrigin::countDown);
        closing.add(ss);
        Thread acceptThread = Thread.ofVirtual().start(() -> {
            try (SSLSocket s = (SSLSocket) ss.accept()) {
                s.setSoTimeout(10_000);
                s.startHandshake();
                InputStream in = s.getInputStream();
                OutputStream out = s.getOutputStream();
                TestSupport.readUntil(in, "\r\n\r\n");
                in.read();
                // Wait briefly so the client's upload fills the upstream TLS write buffer.
                Thread.sleep(150);
                String msg = "tls-too-large";
                writeAscii(out, "HTTP/1.1 413 Content Too Large\r\nContent-Length: " + msg.length() + "\r\n\r\n" + msg);
                out.flush();
                // Deliberately stop reading without closing yet: proxy's conn.close() must break
                // any blocked SSLSocketOutputRecord.deliver() without deadlocking on recordLock.
                TestSupport.await(releaseOrigin, 15, TimeUnit.SECONDS);
            } catch (Exception ignored) {
                // closed when test tears down or proxy aborts the TCP socket
            }
        });
        closing.add(() -> {
            releaseOrigin.countDown();
            acceptThread.join(2000);
        });

        proxy = bootstrap("https://127.0.0.1:" + ss.getLocalPort())
                .withManInTheMiddle(new CertificateAuthorityMitmManager(
                        CertificateAuthority.generate("unused"), originCa.clientContext()))
                .start();

        long started = System.nanoTime();
        try (Socket client = openSocket(proxy.getListenAddress())) {
            client.setSoTimeout(5_000);
            OutputStream out = client.getOutputStream();
            InputStream in = client.getInputStream();
            writeAscii(out, "POST /big-tls HTTP/1.1\r\nHost: " + HOST + "\r\nContent-Length: 50000000\r\n\r\n");
            out.flush();
            AtomicBoolean stopBlasting = new AtomicBoolean();
            Thread blaster = Thread.ofVirtual().start(() -> {
                byte[] chunk = new byte[32 * 1024];
                try {
                    while (!stopBlasting.get()) {
                        out.write(chunk);
                        out.flush();
                    }
                } catch (IOException ignored) {
                    // expected once proxy shuts down or closes socket
                }
            });
            try {
                String head = TestSupport.readUntil(in, "\r\n\r\n");
                assertTrue(head.startsWith("HTTP/1.1 413 "), head);
                assertEquals("close", parseHeaders(head).getOrDefault("connection", "").toLowerCase(Locale.ROOT));
                assertEquals("tls-too-large", new String(in.readNBytes(13), StandardCharsets.US_ASCII));
                assertEquals(-1, in.read());
            } finally {
                stopBlasting.set(true);
                blaster.interrupt();
                blaster.join(2000);
            }
        }
        long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        assertTrue(elapsedMs < 5_000, "TLS early 413 close took " + elapsedMs + "ms (possible SSLSocket deadlock)");
    }

    @Test
    void fixedLengthPost_normal200And404_reusesBothSocketsWithoutSpuriousClose() throws Exception {
        AtomicInteger originConnections = new AtomicInteger();
        TestSupport.RawServer origin = TestSupport.rawServer(socket -> {
            originConnections.incrementAndGet();
            socket.setSoTimeout(10_000);
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            while (true) {
                String head = readHeadOrEof(in);
                if (head == null) return;
                Map<String, String> headers = parseHeaders(head);
                int len = Integer.parseInt(headers.getOrDefault("content-length", "0"));
                if (len > 0) in.readNBytes(len);
                if (head.startsWith("POST /len-404 ")) {
                    writeAscii(out, "HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\nnope");
                } else if (head.startsWith("POST /len-ok ")) {
                    writeAscii(out, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                } else {
                    writeAscii(out, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong");
                }
                out.flush();
            }
        });
        closing.add(origin);
        proxy = bootstrap("http://127.0.0.1:" + origin.port()).start();

        byte[] half = new byte[512];
        java.util.Arrays.fill(half, (byte) 'a');
        try (Socket client = openSocket(proxy.getListenAddress())) {
            OutputStream out = client.getOutputStream();
            InputStream in = client.getInputStream();

            // 1. Fixed-length POST (200) split across two writes so RequestPump runs.
            writeAscii(out, "POST /len-ok HTTP/1.1\r\nHost: " + HOST + "\r\nContent-Length: 1024\r\n\r\n");
            out.write(half);
            out.flush();
            Thread.sleep(20);
            out.write(half);
            out.flush();
            String h1 = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(h1.startsWith("HTTP/1.1 200 "), h1);
            assertNotEquals("close", parseHeaders(h1).getOrDefault("connection", "").toLowerCase(Locale.ROOT), h1);
            assertEquals("ok", new String(in.readNBytes(2), StandardCharsets.US_ASCII));

            // 2. Fixed-length POST (normal 404 after full body) on the SAME client socket.
            writeAscii(out, "POST /len-404 HTTP/1.1\r\nHost: " + HOST + "\r\nContent-Length: 1024\r\n\r\n");
            out.write(half);
            out.flush();
            Thread.sleep(20);
            out.write(half);
            out.flush();
            String h2 = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(h2.startsWith("HTTP/1.1 404 "), h2);
            assertNotEquals("close", parseHeaders(h2).getOrDefault("connection", "").toLowerCase(Locale.ROOT), h2);
            assertEquals("nope", new String(in.readNBytes(4), StandardCharsets.US_ASCII));

            // 3. Follow-up GET on the SAME client socket proves both sockets stayed reusable.
            writeAscii(out, "GET /ping HTTP/1.1\r\nHost: " + HOST + "\r\nConnection: close\r\n\r\n");
            out.flush();
            String h3 = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(h3.startsWith("HTTP/1.1 200 "), h3);
            assertEquals("pong", new String(in.readNBytes(4), StandardCharsets.US_ASCII));
        }
        assertEquals(1, originConnections.get(), "completed fixed-length POSTs (200 and 404) must reuse origin socket");
    }

    @Test
    void slowUploadFinishingNearIdleBoundary_doesNotSpuriously504() throws Exception {
        // idle=350ms; upload finishes at ~310ms; origin takes 90ms after EOF so response arrives at
        // ~400ms (past the first 350ms tick, after pump.isDone() became true). Must return 200.
        TestSupport.RawServer origin = TestSupport.rawServer(socket -> {
            socket.setSoTimeout(10_000);
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            TestSupport.readUntil(in, "\r\n\r\n");
            ByteArrayOutputStream body = new ByteArrayOutputStream();
            for (byte[] chunk; (chunk = readChunk(in)) != null; ) {
                body.write(chunk);
            }
            try {
                Thread.sleep(90);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
            byte[] resp = body.toByteArray();
            writeAscii(out, "HTTP/1.1 200 OK\r\nContent-Length: " + resp.length + "\r\n\r\n");
            out.write(resp);
            out.flush();
        });
        closing.add(origin);
        proxy = bootstrap("http://127.0.0.1:" + origin.port())
                .withIdleConnectionTimeout(Duration.ofMillis(350))
                .start();

        try (Socket client = openSocket(proxy.getListenAddress())) {
            OutputStream out = client.getOutputStream();
            InputStream in = client.getInputStream();
            writeAscii(out, "POST /near-boundary HTTP/1.1\r\nHost: " + HOST + "\r\nTransfer-Encoding: chunked\r\n\r\n");
            writeChunk(out, "a".getBytes(StandardCharsets.US_ASCII));
            Thread.sleep(150);
            writeChunk(out, "b".getBytes(StandardCharsets.US_ASCII));
            Thread.sleep(150);
            writeChunk(out, "c".getBytes(StandardCharsets.US_ASCII));
            writeAscii(out, "0\r\n\r\n");
            out.flush();

            String head = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(head.startsWith("HTTP/1.1 200 "), "expected 200 across idle boundary, got: " + head);
            assertEquals("abc", new String(in.readNBytes(3), StandardCharsets.US_ASCII));
        }
    }

    @Test
    void stalledClientWithEqualIdleTimeout_doesNotEjectHealthyUpstream() throws Exception {
        TestSupport.RawServer origin = TestSupport.rawServer(socket -> {
            socket.setSoTimeout(10_000);
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            String head = readHeadOrEof(in);
            if (head == null) return;
            if (head.startsWith("GET /health ")) {
                writeAscii(out, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                out.flush();
                return;
            }
            // Wait for the stalled POST body; never sends 5xx.
            try {
                in.readNBytes(1000);
            } catch (IOException ignored) {
                // proxy closes when client times out
            }
        });
        closing.add(origin);
        proxy = bootstrap("http://127.0.0.1:" + origin.port())
                .withIdleConnectionTimeout(Duration.ofMillis(300))
                .withOutlierDetection(OutlierDetection.builder()
                        .consecutive5xx(1)
                        .baseEjectionTime(Duration.ofSeconds(10))
                        .maxEjectionPercent(100)
                        .build())
                .start();

        // Client sends headers for 1000-byte POST, then stalls without sending a single body byte.
        try (Socket stalled = openSocket(proxy.getListenAddress())) {
            writeAscii(stalled.getOutputStream(),
                    "POST /stall HTTP/1.1\r\nHost: " + HOST + "\r\nContent-Length: 1000\r\n\r\n");
            stalled.getOutputStream().flush();
            byte[] resp = stalled.getInputStream().readAllBytes();
            String text = new String(resp, StandardCharsets.ISO_8859_1);
            assertFalse(text.startsWith("HTTP/1.1 504 "), "stalled client must not produce 504: " + text);
        }

        // Healthy upstream must NOT have been ejected by outlier detection.
        assertEquals("ok", simpleGet(proxy.getListenAddress(), "/health"));
    }

    @Test
    void early307AndEarly204MidUpload_advertiseConnectionCloseAndDoNotReuse() throws Exception {
        AtomicInteger originConnections = new AtomicInteger();
        TestSupport.RawServer origin = TestSupport.rawServer(socket -> {
            originConnections.incrementAndGet();
            socket.setSoTimeout(10_000);
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            if (head.startsWith("POST /redir ")) {
                in.read();
                writeAscii(out, "HTTP/1.1 307 Temporary Redirect\r\nLocation: /other\r\nContent-Length: 4\r\n\r\nmove");
                out.flush();
                try {
                    while (in.read(new byte[1024]) >= 0) {
                        // wait for proxy close
                    }
                } catch (IOException ignored) {
                    // closed by proxy
                }
            } else if (head.startsWith("POST /nocontent ")) {
                in.read();
                writeAscii(out, "HTTP/1.1 204 No Content\r\n\r\n");
                out.flush();
                try {
                    while (in.read(new byte[1024]) >= 0) {
                        // wait for proxy close
                    }
                } catch (IOException ignored) {
                    // closed by proxy
                }
            } else {
                writeAscii(out, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                out.flush();
            }
        });
        closing.add(origin);
        proxy = bootstrap("http://127.0.0.1:" + origin.port()).start();

        // 1. Early 307 mid-upload
        try (Socket client = openSocket(proxy.getListenAddress())) {
            OutputStream out = client.getOutputStream();
            InputStream in = client.getInputStream();
            writeAscii(out, "POST /redir HTTP/1.1\r\nHost: " + HOST + "\r\nContent-Length: 10000000\r\n\r\n");
            out.write('x');
            out.flush();
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(head.startsWith("HTTP/1.1 307 "), head);
            assertEquals("close", parseHeaders(head).getOrDefault("connection", "").toLowerCase(Locale.ROOT), head);
            assertEquals("move", new String(in.readNBytes(4), StandardCharsets.US_ASCII));
            assertEquals(-1, in.read());
        }

        // 2. Early bodyless 204 mid-upload
        try (Socket client = openSocket(proxy.getListenAddress())) {
            OutputStream out = client.getOutputStream();
            InputStream in = client.getInputStream();
            writeAscii(out, "POST /nocontent HTTP/1.1\r\nHost: " + HOST + "\r\nContent-Length: 10000000\r\n\r\n");
            out.write('y');
            out.flush();
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(head.startsWith("HTTP/1.1 204 "), head);
            assertEquals("close", parseHeaders(head).getOrDefault("connection", "").toLowerCase(Locale.ROOT), head);
            assertEquals(-1, in.read());
        }

        // 3. Follow-up GET must open a 3rd upstream socket (neither early-abandoned socket reused).
        assertEquals("ok", simpleGet(proxy.getListenAddress(), "/check"));
        assertEquals(3, originConnections.get());
    }

    @Test
    void completedFullDuplex_recordsRequestSentBeforeResponseCompleteInTracker() throws Exception {
        AtomicLong requestSentAtCallback = new AtomicLong(-99);
        AtomicLong responseCompleteAtCallback = new AtomicLong(-99);
        CountDownLatch completedLatch = new CountDownLatch(1);
        TestSupport.RawServer origin = TestSupport.rawServer(socket -> {
            socket.setSoTimeout(10_000);
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            int len = Integer.parseInt(parseHeaders(head).get("content-length"));
            in.readNBytes(len);
            writeAscii(out, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone");
            out.flush();
        });
        closing.add(origin);
        proxy = bootstrap("http://127.0.0.1:" + origin.port())
                .plusActivityTracker(new ActivityTracker() {
                    @Override
                    public void responseCompleted(FlowContext flowContext, HttpResponse httpResponse) {
                        FlowTimings t = flowContext.timings();
                        requestSentAtCallback.set(t.requestSentNanos());
                        responseCompleteAtCallback.set(t.responseCompleteNanos());
                        completedLatch.countDown();
                    }
                })
                .start();

        try (Socket client = openSocket(proxy.getListenAddress())) {
            OutputStream out = client.getOutputStream();
            InputStream in = client.getInputStream();
            writeAscii(out, "POST /timing HTTP/1.1\r\nHost: " + HOST + "\r\nContent-Length: 10\r\n\r\n");
            writeAscii(out, "12345");
            out.flush();
            Thread.sleep(30);
            writeAscii(out, "67890");
            out.flush();
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(head.startsWith("HTTP/1.1 200 "), head);
            assertEquals("done", new String(in.readNBytes(4), StandardCharsets.US_ASCII));
        }
        assertTrue(completedLatch.await(5, TimeUnit.SECONDS));
        assertTrue(requestSentAtCallback.get() >= 0,
                "REQUEST_SENT must be marked before responseCompleted fires: " + requestSentAtCallback.get());
        assertTrue(requestSentAtCallback.get() <= responseCompleteAtCallback.get(),
                "REQUEST_SENT (" + requestSentAtCallback.get() + ") must precede RESPONSE_COMPLETE ("
                        + responseCompleteAtCallback.get() + ")");
    }

    @Test
    void tls12ClientMidResponseUpstreamReset_doesNotDeadlockOnReadLock() throws Exception {
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        TestSupport.RawServer origin = TestSupport.rawServer(socket -> {
            socket.setSoTimeout(10_000);
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            TestSupport.readUntil(in, "\r\n\r\n");
            readChunk(in);
            // Send 200 OK with partial fixed-length body, then drop upstream mid-response while
            // the TLS 1.2 client is still paused uploading (RequestPump blocked holding readLock).
            writeAscii(out, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npart");
            out.flush();
            socket.close();
        });
        closing.add(origin);
        proxy = bootstrap("http://127.0.0.1:" + origin.port())
                .withSslContextSource(tls)
                .withIdleConnectionTimeout(Duration.ofSeconds(15))
                .start();

        SSLContext clientCtx = trustAllContext();
        long started = System.nanoTime();
        try (SSLSocket s = (SSLSocket) clientCtx.getSocketFactory().createSocket(
                proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            s.setEnabledProtocols(new String[] {"TLSv1.2"});
            s.setSoTimeout(5_000);
            s.startHandshake();
            OutputStream out = s.getOutputStream();
            InputStream in = s.getInputStream();
            writeAscii(out, "POST /tls12-reset HTTP/1.1\r\nHost: " + HOST + "\r\nTransfer-Encoding: chunked\r\n\r\n");
            writeChunk(out, "p1".getBytes(StandardCharsets.US_ASCII));
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(head.startsWith("HTTP/1.1 200 "), head);
            assertEquals("part", new String(in.readNBytes(4), StandardCharsets.US_ASCII));
            // Do not send more upload bytes; proxy must abort TLS 1.2 client immediately without waiting 15s.
            int next;
            try {
                next = in.read();
            } catch (IOException closed) {
                next = -1;
            }
            assertEquals(-1, next);
        }
        long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        assertTrue(elapsedMs < 3_000, "TLS 1.2 mid-response abort took " + elapsedMs + "ms (possible readLock deadlock)");
    }

    @Test
    void chunkedSizeNonBwsWhitespaceBeforeExtension_rejectedImmediatelyWithoutBlocking() throws Exception {
        TestSupport.RawServer origin = TestSupport.rawServer(socket -> {
            socket.setSoTimeout(10_000);
            InputStream in = socket.getInputStream();
            TestSupport.readUntil(in, "\r\n\r\n");
            try {
                while (in.read(new byte[1024]) >= 0) {
                    // never answers before bad chunk size
                }
            } catch (IOException ignored) {
                // proxy closes when client sends invalid chunk size
            }
        });
        closing.add(origin);
        proxy = bootstrap("http://127.0.0.1:" + origin.port()).start();

        try (Socket client = openSocket(proxy.getListenAddress())) {
            client.setSoTimeout(3_000);
            OutputStream out = client.getOutputStream();
            InputStream in = client.getInputStream();
            // Form feed (0x0C) before ';' is not RFC 9112 BWS: must be rejected 400 immediately without waiting for data.
            writeAscii(out, "POST /bad-bws HTTP/1.1\r\nHost: " + HOST + "\r\nTransfer-Encoding: chunked\r\n\r\n5\u000c;ext\r\n");
            out.flush();
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            assertTrue(head.startsWith("HTTP/1.1 400 "), head);
        }
    }

    // ---- helpers -------------------------------------------------------------------------------

    private HttpProxyServerBootstrap bootstrap(String target) {
        return TestBootstrap.bootstrap()
                .withPort(0)
                .withReverseProxy(target)
                .withMetrics(true);
    }

    private long counter(String name) {
        return ((Counter) proxy.getStats().get("http.MicroProxy." + name)).value();
    }

    private void assertH2cDuplexExchange(InetSocketAddress address, List<String> pieces) throws Exception {
        try (H2StreamClient client = H2StreamClient.cleartext(address, HOST)) {
            runH2cDuplex(client, pieces);
        }
    }

    private static void runH2cDuplex(H2StreamClient client, List<String> pieces) throws Exception {
        H2StreamClient.Stream stream = client.open(client.request("POST", "/duplex", "content-type", "text/plain"), false);
        for (int i = 1; i <= 4; i++) {
            String piece = "piece-" + i;
            stream.out().write(piece.getBytes(StandardCharsets.UTF_8));
            if (i == 1) assertEquals(200, stream.status());
            byte[] expected = ("echo:" + piece + "\n").getBytes(StandardCharsets.UTF_8);
            assertEquals(new String(expected, StandardCharsets.UTF_8),
                    new String(stream.in().readNBytes(expected.length), StandardCharsets.UTF_8));
            assertEquals(i, pieces.size());
        }
        stream.end();
        assertEquals("end\n", stream.text());
        assertNull(stream.awaitEnd());
        assertEquals(List.of("piece-1", "piece-2", "piece-3", "piece-4"), pieces);
    }

    private static void assertHttp1DuplexAndKeepAliveReuse(InetSocketAddress address, List<String> pieces)
            throws Exception {
        try (Socket client = openSocket(address)) {
            runHttp1DuplexAndFollowUp(client, pieces);
        }
        assertEquals(List.of("piece-1", "piece-2", "piece-3", "piece-4"), pieces);
    }

    private static void runHttp1DuplexAndFollowUp(Socket client, List<String> pieces) throws Exception {
        OutputStream out = client.getOutputStream();
        InputStream in = client.getInputStream();
        writeAscii(out, "POST /duplex HTTP/1.1\r\nHost: " + HOST + "\r\nTransfer-Encoding: chunked\r\n\r\n");
        for (int i = 1; i <= 4; i++) {
            String piece = "piece-" + i;
            writeChunk(out, piece.getBytes(StandardCharsets.UTF_8));
            if (i == 1) {
                String head = TestSupport.readUntil(in, "\r\n\r\n");
                assertTrue(head.startsWith("HTTP/1.1 200 "), head);
            }
            byte[] echo = readChunk(in);
            assertEquals("echo:" + piece + "\n", new String(echo, StandardCharsets.UTF_8));
            assertEquals(i, pieces.size());
        }
        writeAscii(out, "0\r\n\r\n");
        out.flush();
        assertEquals("end\n", new String(readChunk(in), StandardCharsets.UTF_8));
        assertNull(readChunk(in));

        // Reuse the SAME HTTP/1.1 client socket for a second request after clean duplex completion.
        writeAscii(out, "GET /ping HTTP/1.1\r\nHost: " + HOST + "\r\nConnection: close\r\n\r\n");
        out.flush();
        String head2 = TestSupport.readUntil(in, "\r\n\r\n");
        assertTrue(head2.startsWith("HTTP/1.1 200 "), head2);
        assertEquals("ok", readResponseBody(in, parseHeaders(head2)));
    }

    private static String simpleGet(InetSocketAddress address, String path) throws Exception {
        try (Socket s = openSocket(address)) {
            writeAscii(s.getOutputStream(), "GET " + path + " HTTP/1.1\r\nHost: " + HOST + "\r\nConnection: close\r\n\r\n");
            s.getOutputStream().flush();
            String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            assertTrue(head.startsWith("HTTP/1.1 200 "), head);
            return readResponseBody(s.getInputStream(), parseHeaders(head));
        }
    }

    private static Socket openSocket(InetSocketAddress address) throws IOException {
        Socket s = new Socket(address.getAddress(), address.getPort());
        s.setSoTimeout(15_000);
        return s;
    }

    private static void writeAscii(OutputStream out, String text) throws IOException {
        out.write(text.getBytes(StandardCharsets.ISO_8859_1));
    }

    private static void writeChunk(OutputStream out, byte[] data) throws IOException {
        writeAscii(out, Integer.toHexString(data.length) + "\r\n");
        out.write(data);
        writeAscii(out, "\r\n");
        out.flush();
    }

    private static byte[] readChunk(InputStream in) throws IOException {
        String line = readLine(in);
        if (line == null) throw new EOFException("EOF reading chunk size");
        int semi = line.indexOf(';');
        int size = Integer.parseInt((semi < 0 ? line : line.substring(0, semi)).strip(), 16);
        if (size == 0) {
            while (true) {
                String trailer = readLine(in);
                if (trailer == null || trailer.isEmpty()) return null;
            }
        }
        byte[] data = in.readNBytes(size);
        if (data.length != size) throw new EOFException("truncated chunk");
        if (in.read() != '\r' || in.read() != '\n') throw new IOException("missing CRLF after chunk");
        return data;
    }

    private static String readHeadOrEof(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int b = in.read();
        if (b < 0) return null;
        buf.write(b);
        while (true) {
            byte[] arr = buf.toByteArray();
            int n = arr.length;
            if (n >= 4 && arr[n - 4] == '\r' && arr[n - 3] == '\n' && arr[n - 2] == '\r' && arr[n - 1] == '\n') {
                return new String(arr, StandardCharsets.ISO_8859_1);
            }
            int next = in.read();
            if (next < 0) throw new EOFException("EOF mid-headers");
            buf.write(next);
        }
    }

    private static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int b;
        while ((b = in.read()) >= 0) {
            if (b == '\n') {
                byte[] arr = buf.toByteArray();
                int len = arr.length > 0 && arr[arr.length - 1] == '\r' ? arr.length - 1 : arr.length;
                return new String(arr, 0, len, StandardCharsets.ISO_8859_1);
            }
            buf.write(b);
        }
        return buf.size() == 0 ? null : new String(buf.toByteArray(), StandardCharsets.ISO_8859_1);
    }

    private static Map<String, String> parseHeaders(String head) {
        Map<String, String> map = new TreeMap<>();
        String[] lines = head.split("\r\n");
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon > 0) {
                map.put(lines[i].substring(0, colon).strip().toLowerCase(Locale.ROOT),
                        lines[i].substring(colon + 1).strip());
            }
        }
        return map;
    }

    private static String readResponseBody(InputStream in, Map<String, String> headers) throws IOException {
        if (headers.getOrDefault("transfer-encoding", "").toLowerCase(Locale.ROOT).contains("chunked")) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            for (byte[] chunk; (chunk = readChunk(in)) != null; ) {
                out.write(chunk);
            }
            return out.toString(StandardCharsets.UTF_8);
        }
        if (headers.containsKey("content-length")) {
            int len = Integer.parseInt(headers.get("content-length"));
            return new String(in.readNBytes(len), StandardCharsets.UTF_8);
        }
        return new String(in.readAllBytes(), StandardCharsets.UTF_8);
    }

    private static SSLContext trustAllContext() throws Exception {
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, new TrustManager[] {
            new X509TrustManager() {
                @Override
                public void checkClientTrusted(java.security.cert.X509Certificate[] c, String a) {}

                @Override
                public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a) {}

                @Override
                public java.security.cert.X509Certificate[] getAcceptedIssuers() {
                    return new java.security.cert.X509Certificate[0];
                }
            }
        }, null);
        return ctx;
    }
}
