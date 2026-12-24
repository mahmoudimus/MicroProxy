package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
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
import java.util.function.Function;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.extras.ActivityLogger;
import org.microproxy.extras.BlockList;
import org.microproxy.extras.LogFormat;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;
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

    /** {@code first}, and a filter after it that notes the {@code Host}. */
    private HttpFiltersSource chain(Function<HttpRequest, HttpResponse> first) {
        return HttpFiltersChain.of(onRequest(first), noting());
    }

    /** What a filter does to a request, the next one sees: its {@code Host} is the new URI's too. */
    @ParameterizedTest
    @EnumSource(Way.class)
    void theNextFilterSeesTheHostOfAFiltersUri(Way way) throws Exception {
        List<String> other = new CopyOnWriteArrayList<>();
        String to = "127.0.0.1:" + server(other).port();
        String tls = way == Way.TLS_SESSION ? tlsServer() : null;
        String target = way == Way.TLS_SESSION ? tls : at;
        for (boolean transparent : new boolean[] {false, true}) {
            hosts.clear();
            HttpProxyServer proxy = proxies.start(proxy(way).withTransparent(transparent).withFiltersSource(chain(r -> {
                if (!r.method().name().equals("CONNECT")) r.setUri("http://user:secret@" + to + "/b");
                return null;
            })));
            boolean session = way == Way.PLAIN_SESSION || way == Way.TLS_SESSION;
            assertEquals(200, send(proxy, way, tls, "GET " + (session ? "" : "http://" + target) + "/a HTTP/1.1\r\nHost: "
                    + target + "\r\n\r\n"));
            assertEquals(List.of("source [" + target + "]", "client [" + to + "]", "server [" + to + "]"), hosts);
            String head = (way == Way.CHAINED ? served : other).getLast();
            assertEquals(List.of(to), hostsOf(head), head);
        }
    }

    @Test
    void theNextFilterSeesItOverHttp2AndHttp3() throws Exception {
        String to = "127.0.0.1:" + server(new CopyOnWriteArrayList<>()).port();
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        HttpFiltersSource chain = chain(r -> {
            r.setUri("http://" + to + "/b");
            return null;
        });
        List<String> all = List.of("source [" + at + "]", "client [" + to + "]", "server [" + to + "]");
        HttpProxyServer http2 = proxies.start(proxy(Way.FORWARD).withHttp2Cleartext(true).withFiltersSource(chain));
        try (H2TestClient c = H2TestClient.cleartext(http2.getListenAddress(), at).handshake()) {
            c.get(1, "/a");
            assertEquals(200, c.response(1).status());
        }
        assertEquals(all, hosts);
        hosts.clear();
        HttpProxyServer http3 = proxies.start(proxy(Way.FORWARD).withSslContextSource(tls).withHttp3(true).withFiltersSource(chain));
        try (H3TestClient c = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK,
                http3.getListenAddress().getPort()), "localhost", tls.getCertificate())) {
            assertEquals(200, c.readResponse(c.send(http3(at), true)).status());
        }
        assertEquals(all, hosts);
    }

    /** What each filter wrote counts from then on, also when another one in between left the request alone. */
    @Test
    void theHostOfAnEarlierFilterIsTheOneThatComesBack() throws Exception {
        Function<HttpRequest, HttpResponse> leaving = r -> null;
        for (boolean back : new boolean[] {false, true}) {
            hosts.clear();
            HttpProxyServer proxy = proxies.start(proxy(Way.FORWARD).withReverseProxy("http://" + at).withKeepHostHeader(true)
                    .withFiltersSource(HttpFiltersChain.of(onRequest(r -> {
                        if (!back) r.setUri("http://" + at + "/b");
                        r.headers().set(HttpHeaderNames.HOST, "c.example");
                        return null;
                    }), onRequest(leaving), onRequest(r -> {
                        if (back) r.setUri("http://d.example/d");
                        return null;
                    }), onRequest(r -> {
                        if (back) r.setUri("/b");
                        return null;
                    }), noting())));
            assertEquals(200, send(proxy, Way.FORWARD, null, "GET /a HTTP/1.1\r\nHost: a.example\r\n\r\n"));
            assertEquals(List.of("source [a.example]", "client [c.example]"), hosts.subList(0, 2));
            assertEquals(List.of(back ? "c.example" : at), hostsOf(served.getLast()));
        }
    }

    /** The upstream of a reverse proxy that keeps the {@code Host} gets the one a filter wrote, whatever URI another makes a path of. */
    @Test
    void aReverseProxysServerGetsTheHostAFilterWrote() throws Exception {
        HttpProxyServer proxy = proxies.start(proxy(Way.FORWARD).withReverseProxy("http://" + at).withKeepHostHeader(true)
                .withFiltersSource(HttpFiltersChain.of(onRequest(r -> {
                    r.headers().set(HttpHeaderNames.HOST, "c.example");
                    return null;
                }), onRequest(r -> {
                    r.setUri("http://a.example/b");
                    return null;
                }), noting())));
        assertEquals(200, send(proxy, Way.FORWARD, null, "GET /a HTTP/1.1\r\nHost: a.example\r\n\r\n"));
        assertEquals("client [a.example]", hosts.get(1));
        assertTrue(served.getFirst().startsWith("GET /b HTTP/1.1\r\n"), served.getFirst());
        assertEquals(List.of("c.example"), hostsOf(served.getFirst()));
    }

    /** Only the members see it: after them, however they end, the request has the {@code Host} it was given. */
    @Test
    void afterTheChainTheHostIsAsItWasWritten() {
        HttpResponse answer = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.FORBIDDEN);
        HttpFiltersSource elsewhere = onRequest(r -> {
            r.setUri("http://c.example/c");
            return null;
        });
        HttpFiltersSource nested = (request, flow) -> HttpFiltersChain.of(elsewhere, noting()).filterRequest(request, flow);
        for (String host : new String[] {"a.example", null}) {
            HttpRequest r = request(HttpMethod.GET, "/a", host);
            hosts.clear();
            assertNull(run(r, elsewhere, noting()));
            assertEquals(host, r.headers().get(HttpHeaderNames.HOST));
            assertEquals("client [c.example]", hosts.get(1));

            r = request(HttpMethod.GET, "/a", host);
            assertSame(answer, run(r, elsewhere, onRequest(any -> answer)));
            assertEquals(host, r.headers().get(HttpHeaderNames.HOST));

            // (The answering member's own one stays.)
            r = request(HttpMethod.GET, "/a", host);
            assertSame(answer, run(r, elsewhere, onRequest(any -> {
                any.headers().set(HttpHeaderNames.HOST, "d.example");
                return answer;
            })));
            assertEquals("d.example", r.headers().get(HttpHeaderNames.HOST));

            HttpRequest failing = request(HttpMethod.GET, "/a", host);
            assertThrows(IllegalStateException.class, () -> run(failing, elsewhere, onRequest(any -> {
                throw new IllegalStateException();
            })));
            assertEquals(host, failing.headers().get(HttpHeaderNames.HOST));

            r = request(HttpMethod.GET, "/a", host);
            hosts.clear();
            assertNull(run(r, nested, noting()));
            assertEquals(host, r.headers().get(HttpHeaderNames.HOST));
            assertEquals(List.of("client [c.example]", "client [c.example]"), hosts.stream().filter(h -> h.startsWith("client")).toList());
        }
    }

    /** Every {@code Host} there was is back, in a chain that a filter gave a second one. */
    @Test
    void aSecondHostIsNotLost() {
        HttpFiltersSource second = onRequest(r -> {
            r.headers().add(HttpHeaderNames.HOST, "b.example");
            return null;
        });
        HttpRequest r = request(HttpMethod.GET, "/a", "a.example");
        assertNull(run(r, second, onRequest(any -> {
            any.setUri("http://c.example/c");
            return null;
        }), noting()));
        assertEquals("client [c.example]", hosts.get(1));
        assertEquals(List.of("a.example", "b.example"), r.headers().getAll(HttpHeaderNames.HOST));
        // An edit of the path leaves what there is, or that there is none.
        HttpFiltersSource path = onRequest(any -> {
            any.setUri("/b");
            return null;
        });
        hosts.clear();
        assertNull(run(request(HttpMethod.GET, "/a", "a.example"), second, path, noting()));
        assertNull(run(request(HttpMethod.GET, "/a", null), path, noting()));
        assertEquals(List.of("client [a.example, b.example]", "client []"), hosts.stream().filter(h -> h.startsWith("client")).toList());
        // One that comes after the other server's is the member's own choice, with that before it.
        r = request(HttpMethod.GET, "/a", "a.example");
        assertNull(run(r, onRequest(any -> {
            any.setUri("http://c.example/c");
            return null;
        }), second));
        assertEquals(List.of("c.example", "b.example"), r.headers().getAll(HttpHeaderNames.HOST));
    }

    /** A chain that a source of another returns: its members see and show what they would in one chain. */
    @Test
    void aChainInAChainIsOneChain() {
        HttpFiltersSource[] members = {onRequest(r -> {
            r.headers().set(HttpHeaderNames.HOST, "c.example");
            return null;
        }), onRequest(r -> {
            r.setUri("http://b.example/b");
            return null;
        })};
        HttpFiltersSource nested = (request, flow) -> HttpFiltersChain.of(members).filterRequest(request, flow);
        for (HttpFiltersSource[] chain : new HttpFiltersSource[][] {{members[0], members[1], noting()}, {nested, noting()}}) {
            hosts.clear();
            HttpRequest r = request(HttpMethod.GET, "/a", "a.example");
            assertNull(run(r, chain));
            assertEquals("client [b.example]", hosts.get(1));
            assertEquals("c.example", r.headers().get(HttpHeaderNames.HOST));
        }
    }

    /** A {@code CONNECT}'s target is no URI, whatever a filter makes of it. */
    @Test
    void aConnectsHostIsLeftAlone() {
        HttpRequest r = request(HttpMethod.CONNECT, "a.example:443", "a.example:443");
        run(r, onRequest(connect -> {
            connect.setUri("http://c.example/");
            return null;
        }), onRequest(connect -> {
            note("client", connect);
            return null;
        }));
        assertEquals(List.of("client [a.example:443]"), hosts);
    }

    private static HttpRequest request(HttpMethod method, String uri, String host) {
        HttpRequest r = new DefaultHttpRequest(HttpVersion.HTTP_1_1, method, uri);
        if (host != null) r.headers().set(HttpHeaderNames.HOST, host);
        return r;
    }

    private static HttpResponse run(HttpRequest request, HttpFiltersSource... sources) {
        return HttpFiltersChain.of(sources).filterRequest(request, null).clientToProxyRequest(request);
    }

    private static HttpFiltersSource onRequest(Function<HttpRequest, HttpResponse> hook) {
        return HttpFilters.builder().onRequest(hook).build();
    }

    /** The next filter sees what the filter wrote where it set the {@code Host} too; the server gets the URI's. */
    @Test
    void aHostThatTheFilterSetStaysForTheNext() throws Exception {
        HttpProxyServer proxy = proxies.start(proxy(Way.FORWARD).withFiltersSource(chain(r -> {
            r.setUri("http://" + at + "/b");
            r.headers().set(HttpHeaderNames.HOST, "c.example");
            return null;
        })));
        assertEquals(200, send(proxy, Way.FORWARD, null, "GET http://a.example/a HTTP/1.1\r\nHost: b.example\r\n\r\n"));
        assertEquals(List.of("source [a.example]", "client [c.example]", "server [" + at + "]"), hosts);
        assertEquals(List.of(at), hostsOf(served.getFirst()));
    }

    /** A filter that takes another's URI back to a path takes its host back too: what goes on is the client's. */
    @ParameterizedTest
    @ValueSource(strings = {"/b", "http::", "http:///b", "http://::1:80/b"})
    void aUriThatNamesNoHostLeavesTheClientsHost(String uri) throws Exception {
        for (boolean first : new boolean[] {true, false}) {
            hosts.clear();
            served.clear();
            HttpProxyServer proxy = proxies.start(proxy(Way.FORWARD).withReverseProxy("http://" + at).withKeepHostHeader(true)
                    .withFiltersSource(HttpFiltersChain.of(onRequest(r -> {
                        r.setUri(first ? uri : "http://c.example/c");
                        return null;
                    }), onRequest(r -> {
                        r.setUri(uri);
                        return null;
                    }), noting())));
            assertEquals(200, send(proxy, Way.FORWARD, null, "GET /a HTTP/1.1\r\nHost: a.example\r\n\r\n"));
            assertEquals("client [a.example]", hosts.get(1));
            assertEquals(List.of("a.example"), hostsOf(served.getFirst()));
        }
    }

    /** Its own URL, with another path, in another spelling, is no other host: the {@code Host} stays as it is. */
    @Test
    void aPathEditLeavesTheHostAsWritten() throws Exception {
        HttpProxyServer proxy = proxies.start(proxy(Way.FORWARD).withReverseProxy("http://" + at).withKeepHostHeader(true)
                .withFiltersSource(chain(r -> {
                    r.setUri("http://a.example:80/b");
                    return null;
                })));
        assertEquals(200, send(proxy, Way.FORWARD, null, "GET /a HTTP/1.1\r\nHost: A.Example\r\n\r\n"));
        assertEquals(List.of("source [A.Example]", "client [A.Example]", "server [A.Example]"), hosts);
        assertEquals(List.of("A.Example"), hostsOf(served.getFirst()));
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
