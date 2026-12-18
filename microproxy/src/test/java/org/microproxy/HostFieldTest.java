package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** The {@code Host} field of an HTTP/1 request: one, and only one (RFC 9112 section 3.2). */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class HostFieldTest {

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final List<String> seen = new CopyOnWriteArrayList<>();
    private final TestSupport.RawServer server = TestSupport.rawServer(s -> {
        String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
        if (head.isEmpty()) return;
        seen.add(head.substring(0, head.indexOf("\r\n")));
        TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    });
    private final String at = "127.0.0.1:" + server.port();

    @AfterEach
    void tearDown() throws Exception {
        proxies.close();
        server.close();
    }

    private int send(HttpProxyServer proxy, String head) throws Exception {
        return ChainTestSupport.status(TestSupport.rawExchange(proxy.getListenAddress(), head + "Connection: close\r\n\r\n"));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void twoHostFieldsAreRefusedEvenWhenEqual(boolean reverse) throws Exception {
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap();
        if (reverse) b.withReverseProxy("http://" + at);
        HttpProxyServer proxy = proxies.start(b);
        String target = reverse ? "/a" : "http://" + at + "/a";
        List<String> statuses = new ArrayList<>();
        for (String head : List.of("GET " + target + " HTTP/1.1\r\nHost: " + at + "\r\nHost: " + at + "\r\n",
                "GET " + target + " HTTP/1.0\r\nHost: " + at + "\r\nhost: " + at + "\r\n",
                "GET " + target + " HTTP/1.1\r\nHost: " + at + ", " + at + "\r\n")) {
            statuses.add(Integer.toString(send(proxy, head)));
        }
        assertEquals(List.of("400", "400", "400"), statuses);
        assertEquals(List.of(), seen);
        assertEquals(200, send(proxy, "GET " + target + " HTTP/1.1\r\nHost: " + at + "\r\n"));
    }

    /**
     * An HTTP/2 request with two {@code host} fields, or one holding a list, never reaches an
     * HTTP/1.1 server with them: the codec finds it malformed (a stream error), as HTTP/3's does.
     */
    @org.junit.jupiter.api.Test
    void anHttp2RequestWithTwoHostFieldsNeverReachesTheServer() throws Exception {
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withHttp2Cleartext(true));
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), at).handshake()) {
            c.get(1, "/a", "host", at, "host", at);
            H2TestClient.Response r = c.response(1);
            assertEquals("0 PROTOCOL_ERROR", r.status() + " " + r.reset());
            c.get(3, "/b", "host", at + ", " + at);
            r = c.response(3);
            assertEquals("0 PROTOCOL_ERROR", r.status() + " " + r.reset());
            c.get(5, "/c", "host", at);
            assertEquals(200, c.response(5).status());
        }
        assertEquals(List.of("GET /c HTTP/1.1"), seen);
    }
}
