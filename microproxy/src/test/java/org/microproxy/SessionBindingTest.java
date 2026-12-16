package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsServer;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.microproxy.extras.BasicCredentials;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * What a credential is bound to holds inside an intercepted session as well, over HTTP/1.1 and over
 * the HTTP/2 streams of the session: a request there that an operator's filter sends elsewhere is
 * judged for the credential of the {@code CONNECT} that opened the session, counted for it, and logged
 * with it.
 */
class SessionBindingTest {

    static CertificateAuthority originCa;
    static CertificateAuthority proxyCa;

    private HttpsServer origin;
    private HttpServer other;
    private HttpProxyServer proxy;
    private int port;
    private int otherPort;

    @BeforeAll
    static void authorities() {
        originCa = CertificateAuthority.generate("Session Binding Origin CA");
        proxyCa = CertificateAuthority.generate("Session Binding Proxy CA");
    }

    @BeforeEach
    void startOrigins() {
        origin = TestSupport.httpsOrigin(originCa.serverContext("127.0.0.1"), TestSupport.echo());
        other = TestSupport.origin(TestSupport.fixed(200, "other"));
        port = origin.getAddress().getPort();
        otherPort = other.getAddress().getPort();
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).withHttp2(true).withTrustedProxies("127.0.0.1")
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext()))
                .withProxyAuthenticator(BasicCredentials.parse("t", List.of("alice:pw upstream=127.0.0.1/32 ports=" + port, "erin:pw")))
                .withFiltersSource((request, ctx) -> new HttpFiltersAdapter(request, ctx) {
                    @Override
                    public HttpResponse clientToProxyRequest(HttpObject o) {
                        // The operator's filter sends this one somewhere else, in plain HTTP.
                        if (o instanceof HttpRequest r && r.uri().endsWith("/elsewhere")) {
                            r.setUri("http://127.0.0.1:" + otherPort + "/");
                        }
                        return null;
                    }
                }).start();
    }

    @AfterEach
    void tearDown() {
        proxy.abort();
        origin.stop(0);
        other.stop(0);
    }

    private static String basic(String user) {
        return "Basic " + Base64.getEncoder().encodeToString((user + ":pw").getBytes(StandardCharsets.UTF_8));
    }

    private long stat(String name) {
        return MetricsAssertions.value(proxy.getStats(), name);
    }

    @Test
    void anHttp2StreamInTheSessionIsJudgedForTheCredentialOfItsConnect() throws Exception {
        try (PolicyLines lines = new PolicyLines(false)) {
            for (String user : List.of("alice", "erin")) {
                try (H2TestClient h2 = H2TestClient.connect(proxy.getListenAddress(), "127.0.0.1:" + port, proxyCa.clientContext(),
                        "Proxy-Authorization: " + basic(user), "X-Forwarded-For: 203.0.113.9").handshake()) {
                    h2.get(1, "/here");
                    h2.get(3, "/elsewhere");
                    assertEquals(200, h2.response(1).status(), user);
                    assertEquals(user.equals("alice") ? 403 : 200, h2.response(3).status(), user);
                }
            }
            List<String> refused = lines.with("decision=denied", "kind=credential", "reason=credential_upstream");
            assertEquals(1, refused.size(), lines.all().toString());
            assertEquals("alice", PolicyLines.fields(refused.getFirst()).get("user"));
            // the client the trusted hop named for the CONNECT, as for the session's streams
            assertTrue(PolicyLines.fields(refused.getFirst()).get("client").startsWith("203.0.113.9"), refused.toString());
            assertTrue(PolicyLines.fields(refused.getFirst()).get("direct").startsWith("127.0.0.1:"), refused.toString());
        }
        assertEquals(1, stat("destination.denied.credential_upstream"));
        assertEquals(1, stat("credential.alice.rq_denied"));
        // the CONNECT and both streams are the credential's, each as the exchange it is
        TestSupport.eventually("the credential's exchanges counted", () -> stat("credential.alice.rq_total") == 3 && stat("credential.erin.rq_total") == 3);
        assertEquals(0, stat("credential.other.rq_total"));
    }

    @Test
    void anHttp1RequestInTheSessionIsJudgedTheSame() throws Exception {
        for (String user : List.of("alice", "erin")) {
            try (Socket raw = RawProxyClient.open(proxy.getListenAddress())) {
                assertEquals(200, RawProxyClient.connect(raw, "127.0.0.1:" + port, "Proxy-Authorization: " + basic(user)).status());
                SSLSocket tls = RawProxyClient.tls(raw, proxyCa.clientContext(), "127.0.0.1", port);
                String host = "127.0.0.1:" + port;
                assertEquals(200, RawProxyClient.exchange(tls, "GET /here HTTP/1.1\r\nHost: " + host + "\r\n\r\n").status());
                assertEquals(user.equals("alice") ? 403 : 200,
                        RawProxyClient.exchange(tls, "GET /elsewhere HTTP/1.1\r\nHost: " + host + "\r\n\r\n").status(), user);
            }
        }
        assertEquals(1, stat("destination.denied.credential_upstream"));
    }
}
