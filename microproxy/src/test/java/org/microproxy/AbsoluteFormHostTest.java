package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.http3.HeaderField;
import io.github.mahmoudimus.quic.QuicStreamException;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.extras.ActivityLogger;
import org.microproxy.extras.BlockList;
import org.microproxy.extras.LogFormat;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * The {@code Host} of an absolute-form request is its target's authority, whatever the client's said
 * (RFC 9112 section 3.2.2), for all that judge or record the request, not only for the server.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class AbsoluteFormHostTest {

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final List<AutoCloseable> closeables = new ArrayList<>();
    private final RecordedFlows flows = new RecordedFlows();
    private final List<String> lines = new CopyOnWriteArrayList<>();
    /** The {@code Host}s each stage saw, in order. */
    private final List<String> hosts = new CopyOnWriteArrayList<>();
    /** The heads the server got. */
    private final List<String> served = new CopyOnWriteArrayList<>();
    private final TestSupport.RawServer server = server(served);
    private final String at = "127.0.0.1:" + server.port();

    @AfterEach
    void tearDown() throws Exception {
        proxies.close();
        for (AutoCloseable c : closeables) c.close();
    }

    private TestSupport.RawServer server(List<String> heads) {
        TestSupport.RawServer raw = TestSupport.rawServer(s -> answer(s, heads));
        closeables.add(raw);
        return raw;
    }

    private static void answer(Socket s, List<String> heads) throws IOException {
        while (true) {
            String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            if (head.isEmpty()) return;
            heads.add(head);
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        }
    }

    private static List<String> hostsOf(String head) {
        return head.lines().filter(l -> l.regionMatches(true, 0, "host:", 0, 5)).map(l -> l.substring(5).strip()).toList();
    }

    /** How an HTTP/1.1 client's absolute-form requests go to their server. */
    enum Way {
        FORWARD, CHAINED,
        /** Inside a {@code CONNECT}'s plain HTTP. */
        PLAIN_SESSION,
        /** Inside intercepted TLS. */
        TLS_SESSION
    }

    /** A proxy for {@code way}, whose trackers and access log are this test's. */
    private HttpProxyServerBootstrap proxy(Way way) {
        HttpProxyServerBootstrap b = logged(TestBootstrap.bootstrap());
        if (way == Way.CHAINED) b.withChainProxyManager(ChainTestSupport.always(ChainTestSupport.http(server.address())));
        if (way == Way.PLAIN_SESSION || way == Way.TLS_SESSION) {
            b.withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                    Http2ChainedProxyTest.originCa.clientContext()));
        }
        return b;
    }

    private HttpProxyServerBootstrap logged(HttpProxyServerBootstrap b) {
        return b.plusActivityTracker(flows).plusActivityTracker(ActivityLogger.builder()
                .format(LogFormat.envoy("%REQ(:METHOD)% %REQ(:AUTHORITY)% %REQ(HOST)% %RESPONSE_CODE%"))
                .sink(lines::add).build());
    }

    /** The status of the answer to {@code head}, sent by {@code way}; {@code tls} is the TLS server's authority. */
    private int send(HttpProxyServer proxy, Way way, String tls, String head) throws Exception {
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            Socket s = client;
            if (way == Way.PLAIN_SESSION || way == Way.TLS_SESSION) {
                String target = way == Way.TLS_SESSION ? tls : at;
                assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, target)));
                if (way == Way.TLS_SESSION) {
                    s = RawProxyClient.tls(client, Http2ChainedProxyTest.proxyCa.clientContext(), "127.0.0.1",
                            Integer.parseInt(target.substring(target.indexOf(':') + 1)));
                }
            }
            return RawProxyClient.exchange(s, head).status();
        }
    }

    /** A TLS server as {@link #server}: its authority. */
    private String tlsServer() throws Exception {
        javax.net.ssl.SSLServerSocket ss = (javax.net.ssl.SSLServerSocket) Http2ChainedProxyTest.originCa
                .serverContext("127.0.0.1").getServerSocketFactory().createServerSocket(0, 50, TestSupport.LOOPBACK);
        closeables.add(ss);
        Thread.ofVirtual().start(() -> {
            while (!ss.isClosed()) {
                try {
                    Socket s = ss.accept();
                    Thread.ofVirtual().start(() -> {
                        try (s) {
                            answer(s, served);
                        } catch (IOException e) {
                            // the proxy's connection ended
                        }
                    });
                } catch (IOException e) {
                    return;
                }
            }
        });
        return "127.0.0.1:" + ss.getLocalPort();
    }

    private void awaitLine(String line) {
        TestSupport.eventually(line + " in " + lines, () -> lines.contains(line));
    }

    /** Notes the {@code Host} at each stage that sees requests other than {@code CONNECT}s. */
    private HttpFiltersSource noting() {
        return new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest original, FlowContext flow) {
                if (original.method().name().equals("CONNECT")) return null;
                note("source", original);
                return new HttpFilters() {
                    @Override
                    public HttpResponse clientToProxyRequest(HttpObject o) {
                        if (o instanceof HttpRequest r) note("client", r);
                        return null;
                    }

                    @Override
                    public HttpResponse proxyToServerRequest(HttpObject o) {
                        if (o instanceof HttpRequest r) note("server", r);
                        return null;
                    }
                };
            }
        };
    }

    private void note(String stage, HttpRequest r) {
        hosts.add(stage + " " + r.headers().getAll(HttpHeaderNames.HOST));
    }

    @ParameterizedTest
    @EnumSource(Way.class)
    void aRuleOnTheHostIsNotPassedByWithAnother(Way way) throws Exception {
        String tls = way == Way.TLS_SESSION ? tlsServer() : null;
        HttpProxyServer proxy = proxies.start(proxy(way).withFiltersSource(BlockList.of("/!~d ^allowed\\.example$/403")));
        String target = "http://" + at + "/a";
        assertEquals(403, send(proxy, way, tls, "GET " + target + " HTTP/1.1\r\nHost: allowed.example\r\n\r\n"));
        assertEquals(List.of(), served);
        // (As with the true one.)
        assertEquals(403, send(proxy, way, tls, "GET " + target + " HTTP/1.1\r\nHost: " + at + "\r\n\r\n"));
    }

    @ParameterizedTest
    @EnumSource(Way.class)
    void theFiltersTheTrackersAndTheLogSeeTheTargetsAuthority(Way way) throws Exception {
        String tls = way == Way.TLS_SESSION ? tlsServer() : null;
        String target = way == Way.TLS_SESSION ? tls : at;
        HttpProxyServer proxy = proxies.start(proxy(way).withFiltersSource(noting()).plusActivityTracker(new ActivityTracker() {
            @Override
            public void requestReceivedFromClient(FlowContext flow, HttpRequest r) {
                if (!r.method().name().equals("CONNECT")) note("tracker", r);
            }
        }));
        List<String> all = List.of("tracker [" + target + "]", "source [" + target + "]", "client [" + target + "]",
                "server [" + target + "]");
        // (A client's own, an empty and a missing one; and what comes before the target's host is not its.)
        for (String head : List.of("GET http://" + target + "/a HTTP/1.1\r\nHost: b.example\r\n\r\n",
                "GET http://" + target + "/a HTTP/1.1\r\nHost:\r\n\r\n", "GET http://" + target + "/a HTTP/1.1\r\n\r\n",
                "GET http://user:secret@" + target + "/a HTTP/1.1\r\nHost: b.example\r\n\r\n",
                "GET http://" + target + "?u=x@y HTTP/1.1\r\nHost: b.example\r\n\r\n")) {
            hosts.clear();
            lines.clear();
            served.clear();
            assertEquals(200, send(proxy, way, tls, head), head);
            assertEquals(all, hosts, head);
            assertEquals(List.of(target), hostsOf(served.getFirst()), head);
            awaitLine("GET " + target + " " + target + " 200");
        }
    }

    /** The port is the target's as written: a default one is not added, nor the client's kept. */
    @Test
    void aTargetWithoutAPortGivesAHostWithoutOne() throws Exception {
        HttpProxyServer proxy = proxies.start(proxy(Way.CHAINED).withFiltersSource(noting()));
        assertEquals(200, send(proxy, Way.CHAINED, null, "GET http://a.example/ HTTP/1.1\r\nHost: a.example:81\r\n\r\n"));
        assertEquals(List.of("source [a.example]", "client [a.example]", "server [a.example]"), hosts);
        assertEquals(List.of("a.example"), hostsOf(served.getFirst()));
    }

    /** A URL in an origin-form request's query is not its authority. */
    @Test
    void anOriginFormRequestIsLoggedByItsHost() throws Exception {
        HttpProxyServer proxy = proxies.start(proxy(Way.FORWARD).withAllowRequestToOriginServer(true));
        assertEquals(200, send(proxy, Way.FORWARD, null, "GET /a?to=http://b.example/ HTTP/1.1\r\nHost: " + at + "\r\n\r\n"));
        awaitLine("GET " + at + " " + at + " 200");
    }

    /** Two are refused as before, not made one. */
    @Test
    void severalHostsAreStillRefused() throws Exception {
        HttpProxyServer proxy = proxies.start(proxy(Way.FORWARD).withFiltersSource(noting()));
        for (String fields : List.of("Host: " + at + "\r\nHost: " + at, "Host: a.example\r\nHost: b.example", "Host: a.example, b.example")) {
            assertEquals(400, send(proxy, Way.FORWARD, null, "GET http://" + at + "/ HTTP/1.1\r\n" + fields + "\r\n\r\n"), fields);
        }
        assertEquals(List.of(), hosts);
        assertEquals(List.of(), served);
        // (Logged as for where they would have gone.)
        TestSupport.eventually("three lines in " + lines, () -> lines.size() == 3);
        for (String line : lines) assertTrue(line.startsWith("GET " + at + " "), line);
    }

    /** A filter's own URI names the server it sends the request to; the {@code Host} follows it. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void theHostFollowsAFiltersUri(boolean setsHost) throws Exception {
        List<String> other = new CopyOnWriteArrayList<>();
        String to = "127.0.0.1:" + server(other).port();
        for (boolean transparent : new boolean[] {false, true}) {
            other.clear();
            HttpProxyServer proxy = proxies.start(proxy(Way.FORWARD).withTransparent(transparent)
                    .withFiltersSource(HttpFilters.builder().onRequest(r -> {
                        note("client", r);
                        r.setUri("http://user:secret@" + to + "/b");
                        if (setsHost) r.headers().set(HttpHeaderNames.HOST, "c.example");
                        return null;
                    }).build()));
            assertEquals(200, send(proxy, Way.FORWARD, null, "GET http://" + at + "/a HTTP/1.1\r\nHost: b.example\r\n\r\n"));
            assertTrue(other.getFirst().startsWith("GET /b HTTP/1.1\r\n"), other.getFirst());
            assertEquals(List.of(to), hostsOf(other.getFirst()));
        }
        assertEquals(List.of("client [" + at + "]", "client [" + at + "]"), hosts);
        assertEquals(List.of(), served);
    }

    /** A reverse proxy's target is its upstream's; the log has the authority the client asked for. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aReverseProxysLogHasTheTargetsAuthority(boolean keepHost) throws Exception {
        HttpProxyServer proxy = proxies.start(logged(TestBootstrap.bootstrap()).withReverseProxy("http://" + at)
                .withKeepHostHeader(keepHost).withFiltersSource(noting()));
        String sent = keepHost ? "a.example" : at;
        assertEquals(200, send(proxy, Way.FORWARD, null, "GET http://a.example/a HTTP/1.1\r\nHost: b.example\r\n\r\n"));
        assertEquals(List.of("source [" + sent + "]", "client [" + sent + "]", "server [" + sent + "]"), hosts);
        assertEquals(List.of(sent), hostsOf(served.getFirst()));
        awaitLine("GET a.example a.example 200");
        // (One that is no host and port is still refused.)
        assertEquals(400, send(proxy, Way.FORWARD, null, "GET http://a.example/a HTTP/1.1\r\nHost: b.example/x\r\n\r\n"));
        assertEquals(1, served.size());
    }

    /** HTTP/2 and HTTP/3 have no two to choose from: a {@code host} other than {@code :authority} is malformed. */
    @Test
    void anotherHostThanTheAuthorityReachesNothing() throws Exception {
        HttpProxyServer http2 = proxies.start(proxy(Way.FORWARD).withHttp2Cleartext(true).withFiltersSource(noting()));
        try (H2TestClient c = H2TestClient.cleartext(http2.getListenAddress(), at).handshake()) {
            c.get(1, "/a", "host", "b.example");
            H2TestClient.Response r = c.response(1);
            assertEquals("0 PROTOCOL_ERROR", r.status() + " " + r.reset());
            assertEquals(List.of(), hosts);
            c.get(3, "/a");
            assertEquals(200, c.response(3).status());
        }
        List<String> all = List.of("source [" + at + "]", "client [" + at + "]", "server [" + at + "]");
        assertEquals(all, hosts);
        awaitLine("GET " + at + " " + at + " 200");

        hosts.clear();
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        HttpProxyServer http3 = proxies.start(proxy(Way.FORWARD).withSslContextSource(tls).withHttp3(true)
                .withFiltersSource(noting()));
        try (H3TestClient c = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK,
                http3.getListenAddress().getPort()), "localhost", tls.getCertificate())) {
            assertThrows(QuicStreamException.class, () -> c.readResponse(c.send(http3("b.example"), true)));
            assertEquals(List.of(), hosts);
            assertEquals(200, c.readResponse(c.send(http3(at), true)).status());
        }
        assertEquals(all, hosts);
        assertEquals(2, served.size());
    }

    private List<HeaderField> http3(String host) {
        return List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "http"),
                new HeaderField(":authority", at), new HeaderField(":path", "/a"), new HeaderField("host", host));
    }
}
