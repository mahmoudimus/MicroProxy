package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.MetricsAssertions.value;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.extras.RequestMirror;

/**
 * Regressions of the review of the denylist: the exemption of a configured destination belongs to
 * the operator's own connection to it and to nothing a client chooses (even a name or address equal
 * to it, and whether or not the chained proxy has been used yet), a literal in a transparent
 * connection's SNI is a client's choice of a literal, and a denylist entry is an A-label.
 */
@Timeout(value = 90, unit = TimeUnit.SECONDS)
class OwnPlatformExemptionScopeTest {

    private final List<AutoCloseable> closeables = new CopyOnWriteArrayList<>();
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables) c.close();
        if (proxy != null) proxy.abort();
    }

    /** An HTTP server that counts the requests it gets. */
    private HttpServer counting(AtomicInteger requests) {
        HttpServer server = TestSupport.origin(exchange -> {
            requests.incrementAndGet();
            exchange.getRequestBody().readAllBytes();
            byte[] out = "PLATFORM-INTERNAL".getBytes();
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        closeables.add(() -> server.stop(0));
        return server;
    }

    private HostResolver resolver(Map<String, InetSocketAddress> names) {
        return (host, port) -> {
            InetSocketAddress to = names.get(host);
            if (to == null) throw new UnknownHostException(host);
            return to;
        };
    }

    private String exchange(String request) throws IOException {
        return TestSupport.rawExchange(proxy.getListenAddress(), request);
    }

    private String forward(String authority) throws IOException {
        return exchange("GET http://" + authority + "/x HTTP/1.1\r\nHost: " + authority + "\r\nConnection: close\r\n\r\n");
    }

    private String connect(String authority) throws IOException {
        return exchange("CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\nConnection: close\r\n\r\n");
    }

    private static String status(String response) {
        int sp = response.indexOf(' ');
        return response.substring(sp + 1, Math.min(response.length(), sp + 4));
    }

    // ---- F1: the mirror's target is the mirror's, not a client's ---------------------------------------

    @Test
    void aClientCannotReachTheMirrorsTargetByNameOrByTunnel() throws Exception {
        AtomicInteger requests = new AtomicInteger();
        HttpServer origin = counting(requests);
        int port = origin.getAddress().getPort();
        InetSocketAddress at = new InetSocketAddress(TestSupport.LOOPBACK, port);
        proxy = MicroProxy.bootstrap().withPort(0).withMetrics(true)
                .withDestinationPolicy(DestinationPolicy.builder().permitAll(true).connectAnyPort(true).denyHost("*.platform.example").build())
                .withServerResolver(resolver(Map.of("mirror.platform.example", at, "other.platform.example", at)))
                .withRequestMirror(RequestMirror.of("http://mirror.platform.example:" + port + ",0")).start();
        for (String name : List.of("mirror.platform.example", "MIRROR.platform.example.", "other.platform.example")) {
            assertEquals("403", status(forward(name + ":" + port)), name);
            assertEquals("403", status(connect(name + ":" + port)), name);
        }
        assertEquals(0, requests.get(), "nothing reached the platform's server");
        assertEquals(6, value(proxy.getStats(), "destination.denied.own_platform"));
    }

    @Test
    void aClientCannotReachTheMirrorsLiteralTargetEitherWayItIsSpelled() throws Exception {
        AtomicInteger requests = new AtomicInteger();
        HttpServer origin = counting(requests);
        int port = origin.getAddress().getPort();
        InetSocketAddress at = new InetSocketAddress(TestSupport.LOOPBACK, port);
        proxy = MicroProxy.bootstrap().withPort(0).withMetrics(true)
                .withDestinationPolicy(DestinationPolicy.builder().permitAll(true).connectAnyPort(true).connectIpLiterals(true)
                        .deny("127.0.0.0/8").build())
                .withServerResolver(resolver(Map.of("innocent.example", at)))
                .withRequestMirror(RequestMirror.of("http://127.0.0.1:" + port + ",0")).start();
        assertEquals("403", status(forward("127.0.0.1:" + port)), "the literal itself");
        assertEquals("502", status(forward("innocent.example:" + port)), "a name that resolves to it: an unknown name's answer");
        assertEquals("403", status(connect("127.0.0.1:" + port)));
        assertEquals("502", status(connect("innocent.example:" + port)));
        assertEquals(0, requests.get());
        assertEquals(4, value(proxy.getStats(), "destination.denied.own_platform"));
    }

    // ---- F2: the chained proxy's host is not exempt for a client, before or after its first use --------------

    @Test
    void anUpstreamProxysHostIsNeverReachableByAClientWhetherOrNotTheChainWasUsed() throws Exception {
        AtomicInteger requests = new AtomicInteger();
        HttpServer upstream = counting(requests);
        int port = upstream.getAddress().getPort();
        InetSocketAddress at = new InetSocketAddress(TestSupport.LOOPBACK, port);
        proxy = MicroProxy.bootstrap().withPort(0).withMetrics(true)
                .withDestinationPolicy(DestinationPolicy.builder().permitAll(true).denyHost("*.platform.example").build())
                .withServerResolver(resolver(Map.of("up.platform.example", at, "public.example", at)))
                .withChainProxyManager(new UpstreamProxyManager("http://up.platform.example:" + port, null,
                        NoProxyRules.parse("up.platform.example"))).start();
        assertEquals("403", status(forward("up.platform.example:" + port)), "before the chain was used");
        assertEquals(0, requests.get());
        // a request that goes through the chain reaches the upstream proxy: its own connection is the operator's
        String viaChain = forward("public.example:80");
        assertEquals("200", status(viaChain), viaChain);
        assertEquals(1, requests.get(), "the chained proxy was connected to, exempt as configured");
        assertEquals("403", status(forward("up.platform.example:" + port)), "after it was used");
        assertEquals("403", status(connect("up.platform.example:" + port)));
        assertEquals(1, requests.get(), "no client request reached it");
    }

    // ---- F3: an IP literal in a transparent connection's SNI ------------------------------------------------

    private static SSLContext trustAll() throws Exception {
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, new TrustManager[] {new X509TrustManager() {
            public void checkClientTrusted(java.security.cert.X509Certificate[] a, String b) {}

            public void checkServerTrusted(java.security.cert.X509Certificate[] a, String b) {}

            public java.security.cert.X509Certificate[] getAcceptedIssuers() {
                return new java.security.cert.X509Certificate[0];
            }
        }}, null);
        return ctx;
    }

    private void clientHelloWithSni(String sni) throws Exception {
        try (Socket raw = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            raw.setSoTimeout(3000);
            SSLSocket s = (SSLSocket) trustAll().getSocketFactory().createSocket(raw, "x", 443, true);
            SSLParameters params = s.getSSLParameters();
            params.setServerNames(List.of(new SNIHostName(sni)));
            s.setSSLParameters(params);
            try {
                s.startHandshake();
            } catch (IOException e) {
                // the listener that the proxy connects to closes: the handshake does not complete
            }
        }
    }

    @Test
    void aLiteralInTheSniOfATransparentConnectionIsAnIpLiteralTheClientChose() throws Exception {
        AtomicInteger accepted = new AtomicInteger();
        ServerSocket listener = new ServerSocket(0, 50, TestSupport.LOOPBACK);
        closeables.add(listener);
        Thread t = new Thread(() -> {
            try {
                while (true) {
                    listener.accept().close();
                    accepted.incrementAndGet();
                }
            } catch (IOException e) {
                // closed
            }
        });
        t.setDaemon(true);
        t.start();
        InetSocketAddress at = new InetSocketAddress(TestSupport.LOOPBACK, listener.getLocalPort());
        // everything is permitted and any port: only the literal rule refuses; the port is the listener's, the operator's
        proxy = MicroProxy.bootstrap().withPort(0).withMetrics(true)
                .withDestinationPolicy(DestinationPolicy.builder().permitAll(true).connectAnyPort(true).build())
                .withServerResolver((host, port) -> at).withTransparent(true).withTransparentTlsPort(listener.getLocalPort()).start();
        for (String sni : List.of("127.0.0.1", "2130706433", "0x7f.1", "8.8.8.8")) clientHelloWithSni(sni);
        Thread.sleep(300);
        assertEquals(0, accepted.get(), "a literal in the SNI was connected to");
        assertEquals(4, value(proxy.getStats(), "destination.denied.connect_ip_literal"));
        assertEquals(0, value(proxy.getStats(), "destination.denied.connect_port"), "the listener's port is not judged");
        // a name still goes (the port rule is not applied), and the operator can accept literals
        clientHelloWithSni("service.example");
        TestSupport.eventually("the name was connected to", () -> accepted.get() == 1);
        proxy.abort();
        proxy = MicroProxy.bootstrap().withPort(0).withMetrics(true)
                .withDestinationPolicy(DestinationPolicy.builder().permitAll(true).connectAnyPort(true).connectIpLiterals(true).build())
                .withServerResolver((host, port) -> at).withTransparent(true).withTransparentTlsPort(listener.getLocalPort()).start();
        clientHelloWithSni("127.0.0.1");
        TestSupport.eventually("a literal, accepted by the operator, was connected to", () -> accepted.get() == 2);
    }

    // ---- F4: denylist entries are A-labels -------------------------------------------------------------------

    @Test
    void anInternationalizedEntryIsRefusedWithAClearErrorAndTheALabelWorks() {
        // IDNA2003 reads this as strasse.example, IDNA2008 as xn--strae-oqa.example: no entry may guess
        for (String entry : List.of("straße.example", "*.straße.example", ".bücher.example")) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> DestinationPolicy.builder().denyHost(entry), entry);
            assertTrue(e.getMessage().contains("A-label"), e.getMessage());
        }
        DestinationPolicy p = DestinationPolicy.builder().denyHost("xn--strae-oqa.example", "*.xn--bcher-kva.example").build();
        assertTrue(p.checkName("xn--strae-oqa.example").denied());
        assertTrue(p.checkName("www.xn--bcher-kva.example").denied());
    }
}
