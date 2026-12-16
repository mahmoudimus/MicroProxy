package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.echoedUri;
import static org.microproxy.TestSupport.write;

import com.sun.net.httpserver.HttpsServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.stats.Counter;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * The request and stream timeouts and an intercepted {@code CONNECT} stream: the TLS session inside
 * is a client connection of its own, which an idle client leaves as an idle HTTP/1 connection
 * does, quietly, without a {@code 408} or a request timeout counted for it; and which keeps the
 * idle connection timeout, as tunnels do, rather than the stream idle timeout, and is not under
 * the {@code CONNECT} stream's {@code request_timeout}.
 */
@Timeout(60)
class InterceptedStreamTimeoutTest {

    private final RecordedFlows flows = new RecordedFlows();
    private final List<AutoCloseable> closing = new ArrayList<>();
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    private HttpsServer httpsOrigin() {
        HttpsServer origin = TestSupport.httpsOrigin(
                Http2ConnectTest.originCa.serverContext("localhost", "127.0.0.1"), TestSupport.echo());
        closing.add(() -> origin.stop(0));
        return origin;
    }

    /** An h2c forward proxy that intercepts CONNECT streams. */
    private HttpProxyServerBootstrap h2c() {
        return TestBootstrap.bootstrap().withPort(0).withMetrics(true).plusActivityTracker(flows)
                .withHttp2Cleartext(true).withManInTheMiddle(new CertificateAuthorityMitmManager(
                        Http2ConnectTest.proxyCa, Http2ConnectTest.originCa.clientContext()));
    }

    private long counter(String name) {
        return ((Counter) proxy.getStats().get("http.MicroProxy." + name)).value();
    }

    /** Opens a CONNECT stream to {@code origin}, intercepted: TLS (HTTP/1.1) with the proxy inside. */
    private SSLSocket interceptedSession(HttpsServer origin) throws IOException {
        H2StreamClient client = H2StreamClient.cleartext(proxy.getListenAddress(), "unused:1");
        closing.add(client);
        H2StreamClient.Stream tunnel = client.open(H2StreamClient.connect(target(origin)), false);
        assertEquals(200, tunnel.status());
        SSLSocket tls = (SSLSocket) Http2ConnectTest.proxyCa.clientContext().getSocketFactory()
                .createSocket(tunnel.asSocket(), "localhost", origin.getAddress().getPort(), true);
        tls.setUseClientMode(true);
        SSLParameters params = tls.getSSLParameters();
        params.setApplicationProtocols(new String[] {"http/1.1"});
        tls.setSSLParameters(params);
        tls.setSoTimeout(10_000);
        tls.startHandshake();
        closing.add(tls);
        return tls;
    }

    private static String target(HttpsServer origin) {
        return "localhost:" + origin.getAddress().getPort();
    }

    /** Sends a GET inside the session and checks its answer. */
    private static void get(SSLSocket tls, HttpsServer origin, String path) throws IOException {
        write(tls.getOutputStream(), "GET " + path + " HTTP/1.1\r\nHost: " + target(origin) + "\r\n\r\n");
        String head = TestSupport.readUntil(tls.getInputStream(), "\r\n\r\n");
        assertTrue(head.startsWith("HTTP/1.1 200"), head);
        int length = Integer.parseInt(WebSocketTestSupport.header(head, "Content-Length"));
        assertEquals(path, echoedUri(new String(tls.getInputStream().readNBytes(length), StandardCharsets.UTF_8)));
    }

    /** What the proxy sends until it ends the session (a read that fails ends it too). */
    private static String rest(InputStream in) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try {
            int b;
            while ((b = in.read()) >= 0) out.write(b);
        } catch (java.net.SocketTimeoutException e) {
            throw new AssertionError("the session did not end: " + out.toString(StandardCharsets.ISO_8859_1), e);
        } catch (IOException ended) {
            // the stream was closed under the TLS session
        }
        return out.toString(StandardCharsets.ISO_8859_1);
    }

    private void assertNoRequestTimedOut() {
        assertEquals(0, counter("downstream_rq_timeout"));
        assertEquals(0, counter("downstream_rq_idle_timeout"));
        assertTrue(flows.records.stream().noneMatch(r -> r.responseCode() == 408), flows.records.toString());
    }

    @Test
    void anIdleSessionAfterARequestClosesQuietlyAtTheIdleTimeout() throws Exception {
        // Defaults: no request_timeout, stream_idle_timeout unset (the idle connection timeout).
        HttpsServer origin = httpsOrigin();
        proxy = h2c().withIdleConnectionTimeout(Duration.ofMillis(500)).start();
        SSLSocket tls = interceptedSession(origin);
        get(tls, origin, "/first");
        long started = System.nanoTime();
        assertEquals("", rest(tls.getInputStream()), "nothing, not a 408, ends the idle session");
        long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        assertTrue(elapsed >= 400, "ended after " + elapsed + " ms");
        assertNoRequestTimedOut();
    }

    @Test
    void aPartialHeadLeftIdleClosesQuietlyAtTheIdleTimeout() throws Exception {
        HttpsServer origin = httpsOrigin();
        proxy = h2c().withIdleConnectionTimeout(Duration.ofMillis(500)).start();
        SSLSocket tls = interceptedSession(origin);
        write(tls.getOutputStream(), "GET /partial HTTP/1.1\r\nHost: ");
        assertEquals("", rest(tls.getInputStream()), "nothing, not a 408, ends the idle session");
        assertNoRequestTimedOut();
    }

    @Test
    void theSessionKeepsTheIdleConnectionTimeoutNotTheStreamIdleTimeout() throws Exception {
        HttpsServer origin = httpsOrigin();
        Duration streamIdle = Duration.ofMillis(200);
        proxy = h2c().withIdleConnectionTimeout(Duration.ofSeconds(30)).withStreamIdleTimeout(streamIdle).start();
        SSLSocket tls = interceptedSession(origin);
        get(tls, origin, "/first");
        // Idle for many stream idle timeouts: a tunnel is not under it.
        Thread.sleep(streamIdle.toMillis() * 5);
        get(tls, origin, "/after-idle");
        assertNoRequestTimedOut();
    }

    @Test
    void theSessionIsNotUnderItsConnectStreamsRequestTimeout() throws Exception {
        // The CONNECT stream's request_timeout ends with its 200; the session's own requests
        // (each well within it) go on for longer.
        HttpsServer origin = httpsOrigin();
        Duration timeout = Duration.ofMillis(500);
        proxy = h2c().withIdleConnectionTimeout(Duration.ofSeconds(30)).withRequestTimeout(timeout).start();
        SSLSocket tls = interceptedSession(origin);
        long started = System.nanoTime();
        for (int i = 0; i < 6; i++) {
            Thread.sleep(timeout.toMillis() / 2);
            get(tls, origin, "/request-" + i);
        }
        long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        assertTrue(elapsed > 2 * timeout.toMillis(), "the session outlasted request_timeout: " + elapsed + " ms");
        assertNoRequestTimedOut();
    }
}
