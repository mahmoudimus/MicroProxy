package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.impl.Http2OriginsProbe;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * A request that could not make the HTTP/2 connection others wait for has given that up once its client
 * has the answer: they do not wait until the client has read it and closed.
 */
class Http2ClaimAnsweredTest {

    private static final CertificateAuthority originCa = CertificateAuthority.generate("Claim Origin CA");
    private static final CertificateAuthority proxyCa = CertificateAuthority.generate("Claim Proxy CA");

    private final List<AutoCloseable> closing = new ArrayList<>();
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    private <T extends AutoCloseable> T closing(T c) {
        closing.add(c);
        return c;
    }

    private static HttpProxyServerBootstrap bootstrap() {
        return TestBootstrap.bootstrap().withPort(0).withHttp2Upstream(true)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()));
    }

    /** Sends {@code request} and reads its answer, on a connection left open: nothing is being made then. */
    private void assertGivenUp(int status, String request) throws IOException {
        Socket client = closing(new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort()));
        client.setSoTimeout(20_000);
        assertEquals(status, RawProxyClient.exchange(client, request).status());
        assertEquals(0, Http2OriginsProbe.claims(proxy), "connections being made");
    }

    private static int refusingPort() throws IOException {
        try (ServerSocket s = new ServerSocket(0, 1, TestSupport.LOOPBACK)) {
            return s.getLocalPort();
        }
    }

    private static String connect(int port) {
        return "CONNECT 127.0.0.1:" + port + " HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nConnection: close\r\n\r\n";
    }

    /** The server says nothing in its TLS handshake until the request's limit. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void atItsLimit(boolean pooled) throws Exception {
        TestSupport.RawServer silent = closing(TestSupport.rawServer(s -> s.getInputStream().readAllBytes()));
        proxy = bootstrap().withReverseProxy("https://localhost:" + silent.port())
                .withSharedServerConnectionPool(pooled).withPoolSharedMitmConnections(pooled)
                .withMaxStreamDuration(Duration.ofMillis(300)).start();
        assertGivenUp(408, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    }

    @Test
    void afterAFailedConnect() throws Exception {
        proxy = bootstrap().withReverseProxy("https://localhost:" + refusingPort()).start();
        assertGivenUp(502, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    }

    @Test
    void aConnectWhoseServerRefuses() throws Exception {
        proxy = bootstrap().start();
        assertGivenUp(502, connect(refusingPort()));
    }

    /** An open circuit breaker refuses it before it connects. */
    @Test
    void aConnectWithNoRoomToWait() throws Exception {
        proxy = bootstrap().withCircuitBreakers(CircuitBreakers.of(new CircuitBreakers.Thresholds(1, 0, 1, 0))).start();
        assertGivenUp(503, connect(refusingPort()));
    }

    /** Outlier detection ejected its server. */
    @Test
    void aConnectToAnEjectedServer() throws Exception {
        proxy = bootstrap().withOutlierDetection(OutlierDetection.builder().consecutive5xx(1).maxEjectionPercent(100)
                .build()).start();
        int port = refusingPort();
        assertGivenUp(502, connect(port));
        assertGivenUp(503, connect(port));
    }
}
