package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import io.github.mahmoudimus.http2.HeaderField;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.extras.BlockList;
import org.microproxy.http.HttpRequest;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * Hosts written so that a rule reads another name than the proxy would connect to: percent-encoded,
 * with characters that are not ASCII, or a name in brackets. Every one is refused with {@code 400}
 * before a rule sees it, wherever the client writes it.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class EncodedHostTest {

    /** Spellings of {@code x.test}, and of IPv6 addresses, that no rule for them matches. (Characters above 0x7f are sent as one byte.) */
    private static final List<String> SPELLINGS = List.of("%78.test", "x%2etest", "x.test%2e", "%EF%BD%98.test",
            "x%E3%80%82test", "x%C2%AD.test", "x\u00ad.test", "[x.test]", "[%78.test]",
            "[%3a%3a1]", "[::1]%78", "[x.test:80]", "[2001:db8::1%25x]", "[2001:db8::1%x]", "[::1%25lo]",
            "[192.0.2.1]", "[::ffff:169.254.1.1%25x]");

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final List<AutoCloseable> closeables = new ArrayList<>();
    private final List<String> seen = new CopyOnWriteArrayList<>();
    private final List<String> filtered = new CopyOnWriteArrayList<>();
    private final TestSupport.RawServer server = TestSupport.rawServer(s -> {
        while (true) {
            String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            if (head.isEmpty()) return;
            seen.add(head);
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        }
    });

    @AfterEach
    void tearDown() throws Exception {
        proxies.close();
        for (AutoCloseable c : closeables.reversed()) c.close();
        server.close();
    }

    /** A proxy that judges destinations, where names in {@code .test} are the server, with rules by name. */
    private HttpProxyServerBootstrap rules() {
        BlockList blocked = BlockList.of("|~d ^x\\.test$|451");
        return MicroProxy.bootstrap().withPort(0)
                .withDestinationPolicy(DestinationPolicy.builder().allow("127.0.0.0/8").connectAnyPort(true).build())
                .withServerResolver((host, port) -> new InetSocketAddress(TestSupport.LOOPBACK, server.port()))
                .withFiltersSource((request, flow) -> {
                    filtered.add(request.uri());
                    return blocked.filterRequest(request, flow);
                });
    }

    private static String raw(HttpProxyServer proxy, String request) throws Exception {
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            client.getOutputStream().write(request.getBytes(StandardCharsets.ISO_8859_1));
            return TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
        }
    }

    private static int status(HttpProxyServer proxy, String target, String host) throws Exception {
        return ChainTestSupport.status(raw(proxy, target + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n"));
    }

    private void assertNothingWentOn() {
        assertEquals(List.of(), seen);
        assertEquals(List.of(), filtered);
    }

    @Test
    void inAnAbsoluteUri() throws Exception {
        RecordedFlows flows = new RecordedFlows();
        HttpProxyServer proxy = proxies.start(rules().plusActivityTracker(flows));
        for (String host : SPELLINGS) {
            assertEquals(400, status(proxy, "GET http://" + host + ":81/a", host + ":81"), host);
            assertEquals(400, status(proxy, "GET http://" + host + "/a", "other.test"), host);
        }
        assertNothingWentOn();
        FlowRecord record = flows.await("the refusal", r -> r.request() != null && r.request().uri().equals("http://%78.test/a"));
        assertEquals("invalid_request_target", record.responseCodeDetails());
        assertEquals(451, status(proxy, "GET http://x.test/a", "x.test"));
    }

    @Test
    void inAConnect() throws Exception {
        HttpProxyServer proxy = proxies.start(rules());
        for (String host : SPELLINGS) {
            assertEquals(400, status(proxy, "CONNECT " + host + ":443", host + ":443"), host);
            assertEquals(400, status(proxy, "CONNECT " + host + ":443", "other.test"), host);
        }
        assertNothingWentOn();
    }

    /** In {@code Host}: that of a path, for a reverse proxy and for a proxy that takes them, and a {@code CONNECT}'s. */
    @Test
    void inHost() throws Exception {
        HttpProxyServer forward = proxies.start(rules().withAllowRequestToOriginServer(true));
        HttpProxyServer reverse = proxies.start(rules().withReverseProxy("http://127.0.0.1:" + server.port()));
        for (String host : SPELLINGS) {
            assertEquals(400, status(forward, "GET /a", host), host);
            assertEquals(400, status(forward, "CONNECT other.test:443", host), host);
            assertEquals(400, status(reverse, "GET /a", host + ":80"), host);
        }
        assertNothingWentOn();
        // One next to an absolute URI counts for nothing: the URI's host takes its place.
        assertEquals(200, status(forward, "GET http://other.test/a", "%78.test"));
        assertEquals(true, seen.getFirst().contains("\r\nHost: other.test\r\n"), seen.getFirst());
    }

    @Test
    void overHttp2() throws Exception {
        HttpProxyServer proxy = proxies.start(rules().withHttp2Cleartext(true));
        for (String host : SPELLINGS) {
            try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), "app.test").handshake()) {
                c.headers(1, List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "http"),
                        new HeaderField(":authority", host), new HeaderField(":path", "/a")), true);
                assertEquals(400, c.response(1).status(), host);
                c.headers(3, List.of(new HeaderField(":method", "CONNECT"), new HeaderField(":authority", host + ":443")), false);
                assertEquals(400, c.response(3).status(), host);
            }
        }
        assertNothingWentOn();
    }

    @Test
    void overHttp3() throws Exception {
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        HttpProxyServer proxy = proxies.start(rules().withSslContextSource(tls).withHttp3(true));
        InetSocketAddress address = new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        try (H3TestClient c = H3TestClient.connect(address, "localhost", tls.getCertificate())) {
            for (String host : SPELLINGS) {
                assertEquals(400, c.readResponse(c.send(List.of(http3(":method", "GET"), http3(":scheme", "http"),
                        http3(":authority", host), http3(":path", "/a")), true)).status(), host);
                assertEquals(400, c.readResponse(c.send(List.of(http3(":method", "CONNECT"),
                        http3(":authority", host + ":443")), true)).status(), host);
            }
        }
        assertNothingWentOn();
    }

    private static io.github.mahmoudimus.http3.HeaderField http3(String name, String value) {
        return new io.github.mahmoudimus.http3.HeaderField(name, value);
    }

    @Test
    void insideASession() throws Exception {
        HttpProxyServer proxy = proxies.start(rules().withManInTheMiddle(new CertificateAuthorityMitmManager(
                Http2ChainedProxyTest.proxyCa, Http2ChainedProxyTest.originCa.clientContext())));
        for (String host : SPELLINGS) {
            for (String target : List.of("/a", "http://" + host + "/a")) {
                // (A plain-text session, whose requests are judged as any other's.)
                try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
                    assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, "app.test:80")));
                    filtered.clear();
                    client.getOutputStream().write(("GET " + target + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
                            .getBytes(StandardCharsets.ISO_8859_1));
                    assertEquals(400, ChainTestSupport.status(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n")), host);
                }
                assertNothingWentOn();
            }
        }
    }

    /** A SOCKS client sends its name as bytes, read as UTF-8. */
    @ParameterizedTest
    @ValueSource(strings = {"%78.test", "\uff58.test", "x\u3002test", "x\u00ad.test"})
    void inASocksRequest(String host) throws Exception {
        HttpProxyServer proxy = proxies.start(rules().withSocksServer(true));
        try (SocksClient c = new SocksClient(proxy)) {
            assertNotEquals(0, c.open(host, 443), host);
        }
        assertNothingWentOn();
    }

    /** Through a chained proxy, which would read the name in its own way. */
    @Test
    void towardsAChainedProxy() throws Exception {
        HttpProxyServer proxy = proxies.start(rules().withChainProxyManager(
                ChainTestSupport.always(ChainTestSupport.http(server.address()))));
        for (String host : SPELLINGS) assertEquals(400, status(proxy, "GET http://" + host + "/a", host), host);
        assertNothingWentOn();
    }

    /** What hosts may look like, and escapes elsewhere. */
    @Test
    void theseGoOn() throws Exception {
        HttpProxyServer proxy = proxies.start(rules().withAllowRequestToOriginServer(true));
        for (String host : List.of("xn--mnchen-3ya.test", "A_b-c.test", "app.test.", "127.0.0.1", "app.test:81")) {
            assertEquals(200, status(proxy, "GET http://" + host + "/%78?%79=\u00e9#".replace("#", ""), host), host);
            assertEquals(200, status(proxy, "GET /%2F", host), host);
        }
        assertEquals(10, seen.size());
        // An IPv6 address, and one with a zone, are no name: the policy refuses these two, not the target's form.
        for (String host : List.of("[::1]", "[fe80::1%25eth0]:81")) {
            assertEquals(403, status(proxy, "GET http://" + host + "/", host), host);
        }
        // User information is refused as such.
        assertEquals(403, status(proxy, "GET http://us%65r@app.test/", "app.test"));
    }

    /** Names the operator and filters write are theirs: an internationalized one is looked up as before. */
    @Test
    void aFiltersOwnHostGoesOn() throws Exception {
        List<String> looked = new CopyOnWriteArrayList<>();
        HttpProxyServer proxy = proxies.start(rules().withServerResolver((host, port) -> {
            looked.add(host);
            return new InetSocketAddress(TestSupport.LOOPBACK, server.port());
        }).withFiltersSource(HttpFilters.builder().onRequest((HttpRequest request) -> {
            request.setUri("http://m\u00fcnchen.test/");
            return null;
        }).build()));
        assertEquals(200, status(proxy, "GET http://app.test/", "app.test"));
        assertEquals(List.of("xn--mnchen-3ya.test"), looked);
        looked.clear();
        HttpProxyServer reverse = proxies.start(MicroProxy.bootstrap().withPort(0)
                .withReverseProxy("http://m\u00fcnchen.test:81").withServerResolver((host, port) -> {
                    looked.add(host);
                    return new InetSocketAddress(TestSupport.LOOPBACK, server.port());
                }).withDestinationPolicy(DestinationPolicy.builder().allow("127.0.0.0/8").build()));
        assertEquals(200, status(reverse, "GET /", "app.test"));
        assertEquals("xn--mnchen-3ya.test", looked.getLast());
    }
}
