package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.microproxy.impl.Http3Probe;
import org.microproxy.tls.SelfSignedSslContextSource;

/** The HTTP/3 listener goes on accepting whatever befalls its thread or one connection, as the TCP listener does. */
class Http3AcceptLoopTest {

    private final SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
    private HttpServer origin;
    private HttpProxyServer proxy;

    @BeforeEach
    void start() {
        origin = TestSupport.origin(TestSupport.fixed(200, "ok"));
        proxy = TestBootstrap.bootstrap().withPort(0).withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort())
                .withSslContextSource(tls).withHttp3(true).withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0)).start();
    }

    @AfterEach
    void stop() {
        proxy.abort();
        origin.stop(0);
    }

    private String get() throws Exception {
        H3TestClient.Options options = new H3TestClient.Options();
        options.authority = "localhost";
        try (H3TestClient c = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort()),
                "localhost", tls.getCertificate(), options)) {
            return c.request("GET", "/", java.util.List.of(), null, java.util.List.of()).text();
        }
    }

    private String ready() throws IOException {
        return TestSupport.rawExchange(proxy.getAdminAddress(), "GET /ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    }

    @Test
    void anInterruptIsNotTheEndOfTheListener() throws Exception {
        assertEquals("ok", get());
        Http3Probe.interruptAcceptor(proxy);
        assertEquals("ok", get());
    }

    @Test
    void aConnectionThatFindsNoThreadLeavesNothingBehind() throws Exception {
        Http3Probe.refuseThreads(proxy, 1);
        org.junit.jupiter.api.Assertions.assertThrows(IOException.class, this::get);
        TestSupport.eventually("nothing is counted", () -> Http3Probe.leftBehind(proxy) == 0);
        assertTrue(ready().startsWith("HTTP/1.1 200"), "one connection says nothing of the port");
        assertEquals("ok", get());
    }
}
