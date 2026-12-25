package org.microproxy.starlark;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.HttpProxyServer;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;

/** What a script takes out of a request's headers, or sets there, does not reach the server in its trailers. */
@Timeout(60)
class ScriptedTrailersTest {

    @ParameterizedTest
    @ValueSource(strings = {"req.headers.remove('X-User')", "req.headers['x-user'] = 'guest'", "req.headers.set('X-User', 'guest')"})
    void whatAScriptTakesOutIsNoTrailerEither(String change) throws Exception {
        List<String> got = new CopyOnWriteArrayList<>();
        String script = "def on_request(req, ctx):\n    " + change + "\n    return None\n";
        try (TestSupport.RawServer origin = TestSupport.rawServer(s -> {
            String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            if (!head.endsWith("\r\n\r\n")) return;
            got.add(head + TestSupport.readUntil(s.getInputStream(), "\r\n\r\n"));
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        })) {
            HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0).withReverseProxy("http://127.0.0.1:" + origin.port())
                    .withFiltersSource(ScriptedProxy.builder(script, "trailers.star").build()).start();
            try {
                String answer = TestSupport.rawExchange(proxy.getListenAddress(), "POST /x HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n"
                        + "Transfer-Encoding: chunked\r\nX-User: admin\r\n\r\n4\r\nbody\r\n0\r\nX-User: admin\r\nX-Checksum: 1\r\n\r\n");
                assertTrue(answer.startsWith("HTTP/1.1 200 "), answer);
            } finally {
                proxy.abort();
            }
        }
        assertTrue(got.getFirst().contains("X-Checksum: 1"), got.getFirst());
        assertFalse(got.getFirst().contains("admin"), got.getFirst());
    }

    /** An upload's checksum, as object stores take it: nobody touched it, so it arrives. */
    @ParameterizedTest
    @ValueSource(strings = {"HTTP/1.1", "HTTP/2", "HTTP/3"})
    void anHonestTrailerArrives(String version) throws Exception {
        List<String> got = new CopyOnWriteArrayList<>();
        String script = "def on_request(req, ctx):\n    req.headers['x-other'] = 'set'\n    req.headers.remove('X-User')\n    return None\n";
        String sum = "x-amz-checksum-sha256";
        String value = "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=";
        org.microproxy.tls.SelfSignedSslContextSource tls = new org.microproxy.tls.SelfSignedSslContextSource();
        try (TestSupport.RawServer origin = TestSupport.rawServer(s -> {
            String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            if (!head.endsWith("\r\n\r\n")) return;
            got.add(head + TestSupport.readUntil(s.getInputStream(), "\r\n\r\n"));
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        })) {
            org.microproxy.HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0)
                    .withReverseProxy("http://127.0.0.1:" + origin.port()).withFiltersSource(org.microproxy.HttpFiltersChain.of(
                            ScriptedProxy.builder(script, "trailers.star").build(), org.microproxy.extras.ModifyHeaders.of("/x-third/1")));
            HttpProxyServer proxy = (version.equals("HTTP/3") ? b.withSslContextSource(tls).withHttp3(true) : b.withHttp2Cleartext(true)).start();
            try {
                java.net.InetSocketAddress at = proxy.getListenAddress();
                switch (version) {
                    case "HTTP/1.1" -> {
                        String answer = TestSupport.rawExchange(at, "PUT /object HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n"
                                + "Trailer: " + sum + "\r\n\r\n4\r\nbody\r\n0\r\n" + sum + ": " + value + "\r\nx-user: admin\r\n\r\n");
                        assertTrue(answer.startsWith("HTTP/1.1 200 "), answer);
                    }
                    case "HTTP/2" -> {
                        try (RawH2 client = new RawH2(at, "h.test")) {
                            client.post(1, "/object", List.of("trailer", sum), "body", List.of(sum, value, "x-user", "admin"));
                            assertTrue("200".equals(client.response(1).header(":status")));
                        }
                    }
                    default -> {
                        try (org.microproxy.H3TestClient client = org.microproxy.H3TestClient.connect(new java.net.InetSocketAddress(
                                TestSupport.LOOPBACK, at.getPort()), "localhost", tls.getCertificate())) {
                            assertTrue(client.request("POST", "/object",
                                    List.of(new io.github.mahmoudimus.http3.HeaderField("trailer", sum)), "body".getBytes(),
                                    List.of(new io.github.mahmoudimus.http3.HeaderField(sum, value),
                                            new io.github.mahmoudimus.http3.HeaderField("x-user", "admin"))).status() == 200);
                        }
                    }
                }
            } finally {
                proxy.abort();
            }
        }
        String request = got.getFirst();
        assertTrue(request.endsWith("\r\n0\r\n" + sum + ": " + value + "\r\n\r\n"), request);
        assertTrue(request.contains("x-other: set") && request.contains("x-third: 1"), request);
    }
}
