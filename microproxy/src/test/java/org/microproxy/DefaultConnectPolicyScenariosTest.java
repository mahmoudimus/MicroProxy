package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.MetricsAssertions.value;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * Ordinary deployments under the production defaults of the destination policy and of the {@code
 * CONNECT} policy (443 only, no IP literal), with no opt-out: a forward proxy to a server the
 * operator allowed, a tunnel and an intercepted session to an allowed name on port 443 through a
 * resolver of the test, and a reverse proxy. Relays and agents are in {@link
 * DefaultPolicyScenariosTest}, which runs under the same defaults.
 */
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class DefaultConnectPolicyScenariosTest {

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();

    @AfterEach
    void tearDown() {
        for (int i = closing.size() - 1; i >= 0; i--) {
            try {
                closing.get(i).close();
            } catch (Exception e) {
                // next
            }
        }
    }

    private HttpProxyServer start(HttpProxyServerBootstrap bootstrap) {
        HttpProxyServer proxy = bootstrap.start();
        closing.add(proxy::abort);
        return proxy;
    }

    /** The server names of the test, answered by loopback servers on ephemeral ports. */
    private static HostResolver names(String name, InetSocketAddress at) {
        return (host, port) -> {
            if (host.equals(name)) return at;
            throw new UnknownHostException(host);
        };
    }

    private static String status(String response) {
        return response.substring(response.indexOf(' ') + 1, Math.min(response.length(), response.indexOf(' ') + 4));
    }

    @Test
    void aForwardProxyReachesAnAllowedServerOnAnyPortAndByIpLiteral() throws Exception {
        HttpServer origin = TestSupport.origin(TestSupport.fixed(200, "plain-origin"));
        closing.add(() -> origin.stop(0));
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withPort(0).withMetrics(true)
                .withDestinationPolicy(DestinationPolicy.builder().allow("127.0.0.0/8").build()));
        for (String authority : List.of("127.0.0.1:" + origin.getAddress().getPort(), "localhost:" + origin.getAddress().getPort())) {
            HttpResponse<String> response = TestSupport.get(TestSupport.client(proxy), "http://" + authority + "/");
            // (localhost is a reserved name: only an allowed host opens it, the literal is the allowed block's)
            assertEquals(authority.startsWith("127") ? 200 : 403, response.statusCode(), authority);
        }
        assertEquals(0, value(proxy.getStats(), "destination.denied.connect_port"));
        assertEquals(0, value(proxy.getStats(), "destination.denied.connect_ip_literal"));
    }

    @Test
    void aTunnelToAnAllowedNameOnPort443Works() throws Exception {
        HttpServer origin = TestSupport.origin(TestSupport.fixed(200, "tunnelled"));
        closing.add(() -> origin.stop(0));
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withPort(0).withMetrics(true)
                .withDestinationPolicy(DestinationPolicy.builder().allow("127.0.0.0/8").build())
                .withServerResolver(names("service.example", new InetSocketAddress(TestSupport.LOOPBACK, origin.getAddress().getPort()))));
        try (java.net.Socket s = new java.net.Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            s.setSoTimeout(10_000);
            TestSupport.write(s.getOutputStream(), "CONNECT service.example:443 HTTP/1.1\r\nHost: service.example:443\r\n\r\n");
            assertTrue(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
            TestSupport.write(s.getOutputStream(), "GET / HTTP/1.1\r\nHost: service.example\r\nConnection: close\r\n\r\n");
            String body = new String(s.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
            assertTrue(body.contains("tunnelled"), body);
        }
        assertEquals(0, value(proxy.getStats(), "destination.denied"));
    }

    @Test
    void anInterceptedSessionToAnAllowedNameOnPort443Works() throws Exception {
        CertificateAuthority originCa = CertificateAuthority.generate("scenario-origin-ca");
        CertificateAuthority proxyCa = CertificateAuthority.generate("scenario-proxy-ca");
        HttpsServer origin = TestSupport.httpsOrigin(originCa.serverContext("mitm.example"), TestSupport.fixed(200, "intercepted"));
        closing.add(() -> origin.stop(0));
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withPort(0).withMetrics(true)
                .withDestinationPolicy(DestinationPolicy.builder().allow("127.0.0.0/8").build())
                .withServerResolver(names("mitm.example", new InetSocketAddress(TestSupport.LOOPBACK, origin.getAddress().getPort())))
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext())));
        // the client's CONNECT is to mitm.example:443, which the resolver of the test answers with the server's ephemeral port
        HttpResponse<String> response = TestSupport.get(TestSupport.client(proxy, proxyCa.clientContext()), "https://mitm.example/");
        assertEquals(200, response.statusCode(), response.body());
        assertEquals("intercepted", response.body());
        assertEquals(0, value(proxy.getStats(), "destination.denied"));
    }

    @Test
    void aReverseProxyToAnOperatorConfiguredBackendWorks() throws Exception {
        HttpServer origin = TestSupport.origin(TestSupport.fixed(200, "backend"));
        closing.add(() -> origin.stop(0));
        HttpProxyServer proxy = start(MicroProxy.bootstrap().withPort(0).withMetrics(true)
                .withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort()));
        String response = TestSupport.rawExchange(proxy.getListenAddress(),
                "GET /x HTTP/1.1\r\nHost: api.example\r\nConnection: close\r\n\r\n");
        assertEquals("200", status(response), response);
        assertTrue(response.contains("backend"));
        assertEquals(0, value(proxy.getStats(), "destination.denied"));
    }

    @Test
    @SuppressWarnings("unused")
    void theDefaultsAreWhatTheyAreMeantToBe() throws IOException {
        DestinationPolicy defaults = DestinationPolicy.denyInternal();
        assertEquals(List.of("443"), defaults.connectPorts());
        assertEquals(List.of("443"), defaults.connectUdpPorts());
        assertEquals(false, defaults.connectsToIpLiterals());
        assertEquals(false, defaults.hasDenylist());
        // permitAll turns the address rules off, not the CONNECT ones
        assertEquals(List.of("443"), DestinationPolicy.permitAll().connectPorts());
        assertEquals(false, DestinationPolicy.permitAll().connectsToIpLiterals());
    }
}
