package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.microproxy.extras.BasicCredentials;

/**
 * One client connection, several requests, several credentials. Each request is served as the
 * credential it carries: a request that carries another {@code Proxy-Authorization} than the one
 * that authenticated the connection is authenticated again, and where a credential is bound, or the
 * peer is a trusted hop that sends the requests of many clients down one connection, every request
 * is, so that a request without credentials is asked for them ({@code 407}) rather than served as
 * the credential of the one before.
 */
class KeepAliveCredentialTest {

    private HttpServer origin;
    private HttpServer other;
    private HttpProxyServer proxy;
    private int port;
    private int otherPort;

    @BeforeEach
    void startOrigins() {
        origin = TestSupport.origin(TestSupport.echo());
        other = TestSupport.origin(TestSupport.fixed(200, "other"));
        port = origin.getAddress().getPort();
        otherPort = other.getAddress().getPort();
    }

    @AfterEach
    void tearDown() {
        if (proxy != null) proxy.abort();
        origin.stop(0);
        other.stop(0);
    }

    private static String basic(String user, String password) {
        return "Proxy-Authorization: Basic " + Base64.getEncoder().encodeToString((user + ":" + password).getBytes(StandardCharsets.UTF_8));
    }

    private int send(Socket s, int toPort, String... headers) throws Exception {
        StringBuilder b = new StringBuilder("GET http://127.0.0.1:" + toPort + "/ HTTP/1.1\r\nHost: x\r\n");
        for (String h : headers) b.append(h).append("\r\n");
        return RawProxyClient.exchange(s, b.append("\r\n").toString()).status();
    }

    private long stat(String name) {
        return MetricsAssertions.value(proxy.getStats(), name);
    }

    /** A request is counted once its exchange is recorded, which may be after the client has read the answer. */
    private void awaitRequests(long bob, long alice) {
        TestSupport.eventually("the credentials' requests counted",
                () -> stat("credential.bob.rq_total") >= bob && stat("credential.alice.rq_total") >= alice);
    }

    @Test
    void aBoundCredentialIsNotServedAsTheCredentialOfTheRequestBeforeIt() throws Exception {
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).withTrustedProxies("127.0.0.1")
                .withProxyAuthenticator(BasicCredentials.parse("t", List.of("alice:pw upstream=127.0.0.1/32 ports=" + port, "bob:pw")))
                .start();
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            assertEquals(200, send(s, otherPort, basic("bob", "pw")));
            // no credentials: asked for them, not served as bob
            assertEquals(407, send(s, otherPort));
            // alice, outside her binding: refused, not served as bob
            assertEquals(403, send(s, otherPort, basic("alice", "pw")));
            // alice, wrong password: refused
            assertEquals(407, send(s, port, basic("alice", "wrong")));
            // alice inside her binding is alice, and then bob again is bob
            assertEquals(200, send(s, port, basic("alice", "pw")));
            assertEquals(200, send(s, otherPort, basic("bob", "pw")));
        }
        awaitRequests(2, 2);
        assertEquals(2, stat("credential.bob.rq_total"));
        assertEquals(2, stat("credential.alice.rq_total"), "the one refused by her binding and the one she was served");
        assertEquals(1, stat("credential.alice.rq_denied"));
        assertEquals(2, stat("auth.failures"));
        assertEquals(1, stat("auth.failures.missing"));
        assertEquals(1, stat("auth.failures.rejected"));
        assertEquals(1, stat("destination.denied.credential_upstream"));
    }

    @Test
    void whereNothingIsBoundAndNoHopIsTrustedAConnectionKeepsItsCredentialUntilAnotherIsPresented() throws Exception {
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true)
                .withProxyAuthenticator(BasicCredentials.parse("t", List.of("alice:pw", "bob:pw"))).start();
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            assertEquals(200, send(s, port, basic("bob", "pw")));
            // as before: a request without credentials is served on the connection's
            assertEquals(200, send(s, port));
            // another credential is authenticated, whether it is wrong or right
            assertEquals(407, send(s, port, basic("alice", "wrong")));
            assertEquals(407, send(s, port), "and a failure is not forgotten");
            assertEquals(200, send(s, port, basic("alice", "pw")));
            assertEquals(200, send(s, port));
            assertEquals(200, send(s, port, basic("alice", "pw")));
        }
        awaitRequests(2, 3);
        assertEquals(2, stat("credential.bob.rq_total"));
        assertEquals(3, stat("credential.alice.rq_total"));
        assertEquals(2, stat("auth.failures"));
    }

    @Test
    void aTrustedHopsConnectionAuthenticatesEveryRequestEvenWhereNothingIsBound() throws Exception {
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).withTrustedProxies("127.0.0.1")
                .withProxyAuthenticator(BasicCredentials.parse("t", List.of("alice:pw", "bob:pw"))).start();
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            assertEquals(200, send(s, port, basic("bob", "pw")));
            assertEquals(407, send(s, port));
            assertEquals(200, send(s, port, basic("bob", "pw")));
        }
        proxy.abort();
        // not a trusted peer: the connection's credential is kept, as above
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).withTrustedProxies("192.0.2.0/24")
                .withProxyAuthenticator(BasicCredentials.parse("t", List.of("alice:pw", "bob:pw"))).start();
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            assertEquals(200, send(s, port, basic("bob", "pw")));
            assertEquals(200, send(s, port));
        }
    }

    @Test
    void anAuthenticatorThatAsksForEveryRequestStillDoes() throws Exception {
        proxy = TestBootstrap.bootstrap().withPort(0).withProxyAuthenticator(new ProxyAuthenticator() {
            @Override
            public boolean authenticate(String user, String password) {
                return "pw".equals(password);
            }

            @Override
            public boolean authenticateEveryRequest() {
                return true;
            }
        }).start();
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            assertEquals(200, send(s, port, basic("x", "pw")));
            assertEquals(407, send(s, port));
        }
        assertTrue(true);
    }
}
