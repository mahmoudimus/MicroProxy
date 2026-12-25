package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.net.Socket;
import java.net.URI;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.HttpProxyServer;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/** The timer of a TLS handshake's limit that runs late, the handshake done meanwhile. */
@Timeout(60)
class HandshakeLimitTest {

    /** The connection is in the pool by then, for the next request: the timer leaves it alone. */
    @Test
    void aLateTimerLeavesThePooledConnectionAlone() throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("Late Timer CA");
        SSLContext context = ca.serverContext("localhost");
        CountDownLatch up = new CountDownLatch(1);
        CountDownLatch decide = new CountDownLatch(1);
        CountDownLatch over = new CountDownLatch(1);
        AtomicInteger connections = new AtomicInteger();
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            connections.incrementAndGet();
            // (The handshake completes while the timer, already running, has yet to decide.)
            up.await();
            SSLSocket tls = (SSLSocket) context.getSocketFactory().createSocket(s, null, s.getPort(), true);
            tls.setUseClientMode(false);
            while (TestSupport.readUntil(tls.getInputStream(), "\r\n\r\n").endsWith("\r\n\r\n")) {
                TestSupport.write(tls.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        });
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0).withReverseProxy("https://localhost:" + server.port())
                .withManInTheMiddle(new CertificateAuthorityMitmManager(ca, ca.clientContext()))
                .withSharedServerConnectionPool(true).withPoolSharedMitmConnections(true)
                .withTlsHandshakeTimeout(Duration.ofMillis(300)).start();
        Tls.TimeLimit.timeUp = () -> {
            up.countDown();
            try {
                decide.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        };
        try {
            assertEquals(200, status(proxy));
            TestSupport.eventually("the connection is pooled", () -> proxy.getServerConnectionPoolMetrics().idleConnections() == 1);
            // (The timers have one thread: a task after the late one's runs once that one is done.)
            Tls.TimeLimit.timeUp = over::countDown;
            decide.countDown();
            try (Tls.TimeLimit next = new Tls.TimeLimit(new Socket(), 1)) {
                TestSupport.await(over, 30, TimeUnit.SECONDS);
            }
            assertEquals(200, status(proxy));
            assertEquals(1, connections.get(), "the pooled connection was cut");
        } finally {
            decide.countDown();
            Tls.TimeLimit.timeUp = () -> { };
            proxy.abort();
            server.close();
        }
    }

    private static int status(HttpProxyServer proxy) throws Exception {
        java.net.HttpURLConnection c = (java.net.HttpURLConnection) URI.create(
                "http://127.0.0.1:" + proxy.getListenAddress().getPort() + "/").toURL().openConnection();
        c.setRequestProperty("Connection", "close");
        try {
            return c.getResponseCode();
        } finally {
            c.disconnect();
        }
    }
}
