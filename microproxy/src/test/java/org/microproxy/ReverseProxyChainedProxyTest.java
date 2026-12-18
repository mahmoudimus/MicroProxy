package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.sun.net.httpserver.HttpServer;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * A reverse proxy whose {@code http://} upstream is reached through an HTTP chained proxy: the
 * chained proxy gets the request in absolute-form (RFC 9112 section 3.2.2), naming the configured
 * upstream, never the {@code Host} the client sent.
 */
class ReverseProxyChainedProxyTest {

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final List<AutoCloseable> closeables = new ArrayList<>();
    /** The target and {@code Host} of each request the chained proxy got. */
    private final List<String> chained = new CopyOnWriteArrayList<>();
    /** The same for the upstream itself. */
    private final List<String> direct = new CopyOnWriteArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables) c.close();
        proxies.close();
    }

    private HttpServer recording(List<String> seen, String name) {
        HttpServer server = TestSupport.origin(exchange -> {
            seen.add(exchange.getRequestURI() + " " + exchange.getRequestHeaders().getFirst("Host"));
            TestSupport.fixed(200, name).handle(exchange);
        });
        closeables.add(() -> server.stop(0));
        return server;
    }

    private ChainedProxy chainedProxy() {
        return ChainTestSupport.http(recording(chained, "chained").getAddress());
    }

    private int refusingPort() {
        Socket refusing = TestSupport.refusingPort();
        closeables.add(refusing);
        return refusing.getLocalPort();
    }

    private static String get(HttpProxyServer proxy, String target, String host) throws Exception {
        return exchange(proxy, "GET " + target, host);
    }

    private static String exchange(HttpProxyServer proxy, String methodAndTarget, String host) throws Exception {
        String response = TestSupport.rawExchange(proxy.getListenAddress(),
                methodAndTarget + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n");
        return response.substring(response.indexOf("\r\n\r\n") + 4);
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void theChainedProxyIsToldTheUpstream(boolean keepHost) throws Exception {
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://10.9.8.1:8080")
                .withKeepHostHeader(keepHost).withHttp2Cleartext(true)
                .withChainProxyManager(ChainTestSupport.always(chainedProxy())));
        assertEquals("chained", get(proxy, "/p?q", "client.test"));
        // An absolute-form target's authority is the client's Host too.
        assertEquals("chained", get(proxy, "http://client.test/p?q", "client.test"));
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), "client.test").handshake()) {
            c.get(1, "/p?q");
            assertEquals("chained", c.response(1).text());
        }
        String expected = "http://10.9.8.1:8080/p?q " + (keepHost ? "client.test" : "10.9.8.1:8080");
        assertEquals(List.of(expected, expected, expected), chained);
    }

    @Test
    void theDefaultPortIsLeftOut() throws Exception {
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://10.9.8.1")
                .withChainProxyManager(ChainTestSupport.always(chainedProxy())));
        assertEquals("chained", get(proxy, "/", "client.test"));
        assertEquals(List.of("http://10.9.8.1/ 10.9.8.1"), chained);
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aFallbackToAChainedProxyTellsItTheUpstream(boolean keepHost) throws Exception {
        int port = refusingPort();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://127.0.0.1:" + port)
                .withKeepHostHeader(keepHost).withChainProxyManager(ChainTestSupport.always(
                        ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION, chainedProxy())));
        assertEquals("chained", get(proxy, "/p?q", "client.test"));
        assertEquals(List.of("http://127.0.0.1:" + port + "/p?q " + (keepHost ? "client.test" : "127.0.0.1:" + port)),
                chained);
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aFallbackToADirectConnectionSendsThePathAlone(boolean keepHost) throws Exception {
        String upstream = "127.0.0.1:" + recording(direct, "direct").getAddress().getPort();
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://" + upstream)
                .withKeepHostHeader(keepHost).withChainProxyManager(ChainTestSupport.always(
                        ChainTestSupport.http(new InetSocketAddress(TestSupport.LOOPBACK, refusingPort())),
                        ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION)));
        assertEquals("direct", get(proxy, "/p?q", "client.test"));
        assertEquals(List.of("/p?q " + (keepHost ? "client.test" : upstream)), direct);
    }

    /** {@code OPTIONS *} to a proxy is a target without a path, and the asterisk again to the server (RFC 9112 section 3.2.4). */
    @Test
    void anAsteriskTargetHasNoPathForTheChainedProxy() throws Exception {
        List<String> lines = new CopyOnWriteArrayList<>();
        TestSupport.RawServer server = TestSupport.rawServer(socket -> {
            BufferedReader in = new BufferedReader(
                    new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
            lines.add(in.readLine());
            for (String line = in.readLine(); line != null && !line.isEmpty(); ) line = in.readLine();
            socket.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    .getBytes(StandardCharsets.US_ASCII));
        });
        closeables.add(server);
        InetSocketAddress address = new InetSocketAddress(TestSupport.LOOPBACK, server.port());
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap().withReverseProxy("http://10.9.8.1:8080")
                .withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(address))));
        assertEquals("ok", exchange(proxy, "OPTIONS *", "client.test"));
        HttpProxyServer falling = proxies.start(TestBootstrap.bootstrap()
                .withReverseProxy("http://127.0.0.1:" + server.port()).withChainProxyManager(ChainTestSupport.always(
                        ChainTestSupport.http(new InetSocketAddress(TestSupport.LOOPBACK, refusingPort())),
                        ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION)));
        assertEquals("ok", exchange(falling, "OPTIONS *", "client.test"));
        assertEquals(List.of("OPTIONS http://10.9.8.1:8080 HTTP/1.1", "OPTIONS * HTTP/1.1"), lines);
    }

    /** So it is for a forward proxy's client, whose {@code OPTIONS *} is an absolute URI without a path. */
    @Test
    void aForwardedOptionsWithoutAPathIsTheServersAsterisk() throws Exception {
        List<String> lines = new CopyOnWriteArrayList<>();
        TestSupport.RawServer server = TestSupport.rawServer(socket -> {
            lines.add(TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n").lines().findFirst().orElse(""));
            TestSupport.write(socket.getOutputStream(),
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        });
        closeables.add(server);
        ChainedProxy up = ChainTestSupport.http(new InetSocketAddress(TestSupport.LOOPBACK, server.port()));
        ChainedProxy down = ChainTestSupport.http(new InetSocketAddress(TestSupport.LOOPBACK, refusingPort()));
        ChainedProxy direct = ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION;
        String here = "http://127.0.0.1:" + server.port();
        String nowhere = "http://127.0.0.1:" + refusingPort();
        assertEquals("ok", exchange(proxies.start(TestBootstrap.bootstrap()), "OPTIONS " + here, "x"));
        assertEquals("ok", exchange(through(up), "OPTIONS " + here, "x"));
        assertEquals("ok", exchange(through(down, direct), "OPTIONS " + here, "x"));
        assertEquals("ok", exchange(through(direct, up), "OPTIONS " + nowhere, "x"));
        assertEquals("ok", exchange(through(down, direct), "OPTIONS " + here + "/", "x"));
        assertEquals(List.of("OPTIONS * HTTP/1.1", "OPTIONS " + here + " HTTP/1.1", "OPTIONS * HTTP/1.1",
                "OPTIONS " + nowhere + " HTTP/1.1", "OPTIONS / HTTP/1.1"), lines);
    }

    private HttpProxyServer through(ChainedProxy... ways) {
        return proxies.start(TestBootstrap.bootstrap().withChainProxyManager(ChainTestSupport.always(ways)));
    }

    /** A filter that gives the request a URI of its own chooses the server: the chained proxy is told that one. */
    @Test
    void aFiltersOwnTargetStays() throws Exception {
        String other = "127.0.0.1:" + refusingPort();
        HttpProxyServerBootstrap bootstrap = TestBootstrap.bootstrap().withReverseProxy("http://10.9.8.1:8080")
                .withKeepHostHeader(true)
                .withFiltersSource(HttpFilters.builder().onRequest(request -> {
                    request.setUri("http://" + other + "/other");
                    return null;
                }).build());
        ChainedProxy chainedProxy = chainedProxy();
        HttpProxyServer through = proxies.start(bootstrap.withChainProxyManager(ChainTestSupport.always(chainedProxy)));
        assertEquals("chained", get(through, "/p?q", "client.test"));
        HttpProxyServer fallingBack = proxies.start(bootstrap.withChainProxyManager(ChainTestSupport.always(
                ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION, chainedProxy)));
        assertEquals("chained", get(fallingBack, "/p?q", "client.test"));
        String expected = "http://" + other + "/other " + other;
        assertEquals(List.of(expected, expected), chained);
    }
}
