package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.Socket;
import java.util.List;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/** What is taken out of a final response's fields, or put into them, is so in an interim response's too. */
@Timeout(60)
class InterimResponseFieldsTest {

    private static final CertificateAuthority ORIGIN_CA = CertificateAuthority.generate("Interim Origin CA");
    private static final CertificateAuthority PROXY_CA = CertificateAuthority.generate("Interim Proxy CA");
    private static final String FINAL = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

    private HttpProxyServer proxy;
    private TestSupport.RawServer origin;

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        if (origin != null) origin.close();
    }

    /** A server that answers one request with {@code interim} and a final response. */
    private void origin(boolean tls, String interim) {
        origin = TestSupport.rawServer(s -> {
            Socket socket = s;
            if (tls) {
                SSLSocket t = (SSLSocket) ORIGIN_CA.serverContext("127.0.0.1").getSocketFactory().createSocket(s, null, s.getPort(), true);
                t.setUseClientMode(false);
                socket = t;
            }
            if (!TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n").endsWith("\r\n\r\n")) return;
            TestSupport.write(socket.getOutputStream(), interim + FINAL);
            // (Open until the proxy has read it all.)
            socket.getInputStream().read();
        });
    }

    /** What a client of the intercepting proxy gets up to the final response's body. */
    private String intercepted() throws Exception {
        try (Socket plain = RawProxyClient.open(proxy.getListenAddress())) {
            assertEquals(200, RawProxyClient.connect(plain, "127.0.0.1:" + origin.port()).status());
            SSLSocket tls = RawProxyClient.tls(plain, PROXY_CA.clientContext(), "127.0.0.1", origin.port());
            TestSupport.write(tls.getOutputStream(), "GET / HTTP/1.1\r\nHost: 127.0.0.1:" + origin.port() + "\r\n\r\n");
            return TestSupport.readUntil(tls.getInputStream(), "ok");
        }
    }

    private static CertificateAuthorityMitmManager mitm() {
        return new CertificateAuthorityMitmManager(PROXY_CA, ORIGIN_CA.clientContext());
    }

    private static final String HINTS = "HTTP/1.1 103 Early Hints\r\nAlt-Svc: h3=\":443\", h2=\":444\"\r\nLink: </a>\r\n\r\n";

    /** A client that followed it would go round the proxy. */
    @Test
    void aClientIsNotSentToHttp3ByAnInterimResponse() throws Exception {
        origin(true, HINTS);
        proxy = TestBootstrap.bootstrap().withPort(0).withManInTheMiddle(mitm()).start();
        String all = intercepted();
        assertTrue(all.startsWith("HTTP/1.1 103 "), all);
        assertTrue(all.contains("Link: </a>") && all.contains("h2=\":444\""), all);
        assertFalse(all.contains("h3="), all);
    }

    @Test
    void itIsKeptWhereTheOperatorKeepsIt() throws Exception {
        origin(true, HINTS);
        proxy = TestBootstrap.bootstrap().withPort(0).withManInTheMiddle(mitm()).withAltSvcH3Stripping(false).start();
        String all = intercepted();
        assertTrue(all.contains("h3=\":443\""), all);
    }

    private String routed(String route, String interim) throws Exception {
        origin(false, interim);
        proxy = MicroProxy.bootstrap().withPort(0).withReverseRoutes(ReverseRoutes.of(List.of(ReverseRoutes.Route.parse(route,
                List.of(UpstreamCluster.builder("api", "http").endpoint("127.0.0.1", origin.port()).build()))))).start();
        return TestSupport.rawExchange(proxy.getListenAddress(), "GET / HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n");
    }

    @Test
    void aRouteChangesTheFieldsOfInterimResponsesToo() throws Exception {
        String all = routed("any -> api response_headers_to_remove:X-Internal response_headers_to_add:X-Edge=yes",
                "HTTP/1.1 103 Early Hints\r\nX-Internal: secret\r\nX-Edge: no\r\nLink: </a>\r\n\r\n");
        String interim = all.substring(0, all.indexOf("\r\n\r\n"));
        assertTrue(interim.startsWith("HTTP/1.1 103 "), all);
        assertTrue(interim.contains("Link: </a>") && interim.contains("X-Edge: yes"), all);
        assertFalse(interim.contains("secret") || interim.contains("X-Edge: no"), all);
    }

    @Test
    void nothingIsAddedToA100() throws Exception {
        String all = routed("any -> api response_headers_to_remove:X-Internal response_headers_to_add:X-Edge=yes",
                "HTTP/1.1 100 Continue\r\nX-Internal: secret\r\n\r\n");
        String interim = all.substring(0, all.indexOf("\r\n\r\n"));
        assertEquals("HTTP/1.1 100 Continue", interim, all);
    }

    /** A filter sees final responses only. What it takes out of them is not to pass by it in an interim one. */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"103 Early Hints", "102 Processing", "104 Upload Resumption", "100 Continue"})
    void withFiltersOnlyTheLinkPasses(String status) throws Exception {
        origin(false, "HTTP/1.1 " + status + "\r\nX-Internal: secret\r\nSet-Cookie: a=b\r\nLINK: </a>\r\nLink: </b>\r\n\r\n");
        proxy = MicroProxy.bootstrap().withPort(0).withReverseProxy("http://127.0.0.1:" + origin.port())
                .plusFiltersSource((request, flow) -> HttpFilters.builder().onResponse(r -> {
                    r.headers().remove("X-Internal");
                    return r;
                }).build()).start();
        String all = TestSupport.rawExchange(proxy.getListenAddress(), "GET / HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n");
        assertEquals("HTTP/1.1 " + status + "\r\nLINK: </a>\r\nLink: </b>", all.substring(0, all.indexOf("\r\n\r\n")), all);
    }
}
