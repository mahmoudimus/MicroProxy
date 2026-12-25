package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.http3.HeaderField;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.extras.RequestMirror;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;
import org.microproxy.tls.SslContexts;

/**
 * A filter that picks the server's address for each request ({@link
 * HttpFilters#proxyToServerResolutionStarted}), by the tenant a field names: no request goes to
 * another's server because a connection to that is at hand, whoever opened it.
 */
@Timeout(60)
class FilterAddressReuseTest {

    private static final CertificateAuthority ORIGIN_CA = CertificateAuthority.generate("Tenants Origin CA");
    private static final CertificateAuthority PROXY_CA = CertificateAuthority.generate("Tenants Proxy CA");
    private static final String TENANT = "x-tenant";

    private final List<AutoCloseable> closing = new ArrayList<>();
    /** Where each tenant's requests go, and what its server answers; the resolver sends all others to {@code default}. */
    private final Map<String, InetSocketAddress> servers = new ConcurrentHashMap<>();
    private final Map<String, AtomicInteger> connections = new ConcurrentHashMap<>();
    private final List<String> events = new CopyOnWriteArrayList<>();
    private final SelfSignedSslContextSource listener = new SelfSignedSslContextSource();
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    private <T extends AutoCloseable> T closing(T c) {
        closing.add(c);
        return c;
    }

    /** What the servers of the tenants speak. */
    private enum Origin { HTTP, HTTPS, HTTP2 }

    /** A server that answers {@code tenant}'s name to every request. */
    private void server(String tenant, Origin speaks) throws Exception {
        AtomicInteger accepted = new AtomicInteger();
        connections.put(tenant, accepted);
        if (speaks == Origin.HTTP2) {
            H2TestOrigin origin = closing(new H2TestOrigin(ORIGIN_CA.serverContext("bank.test"), stream -> {
                stream.respond(200, false, "x-served-by", tenant);
                stream.data(tenant.getBytes(StandardCharsets.UTF_8), true);
            }));
            servers.put(tenant, origin.address());
            return;
        }
        servers.put(tenant, closing(TestSupport.rawServer(s -> {
            accepted.incrementAndGet();
            Socket socket = s;
            if (speaks == Origin.HTTPS) {
                SSLSocket tls = (SSLSocket) ORIGIN_CA.serverContext("bank.test").getSocketFactory()
                        .createSocket(s, null, s.getPort(), true);
                tls.setUseClientMode(false);
                socket = tls;
            }
            InputStream in = socket.getInputStream();
            while (TestSupport.readUntil(in, "\r\n\r\n").endsWith("\r\n\r\n")) {
                TestSupport.write(socket.getOutputStream(),
                        "HTTP/1.1 200 OK\r\nContent-Length: " + tenant.length() + "\r\n\r\n" + tenant);
            }
        })).address());
    }

    private void servers(Origin speak) throws Exception {
        for (String tenant : List.of("a", "b", "default")) server(tenant, speak);
    }

    private HttpProxyServerBootstrap bootstrap() {
        return TestBootstrap.bootstrap().withPort(0).withMetrics(true)
                .withServerResolver((host, port) -> servers.get(host.equals("mirror.test") ? "mirror" : "default"))
                .withFiltersSource(filters());
    }

    private HttpFiltersSource filters() {
        return new HttpFiltersSourceAdapter() {
                    @Override
                    public HttpFilters filterRequest(HttpRequest request, FlowContext flow) {
                        return new HttpFilters() {
                            private String tenant;

                            /** (Known only from here on, as a filter may find it out in any hook before.) */
                            @Override
                            public HttpResponse proxyToServerRequest(HttpObject object) {
                                if (object instanceof HttpRequest head) {
                                    tenant = head.headers().get(TENANT);
                                    events.add("request " + tenant);
                                }
                                return null;
                            }

                            @Override
                            public InetSocketAddress proxyToServerResolutionStarted(String hostAndPort) {
                                events.add("resolution " + tenant);
                                return tenant == null ? null : servers.get(tenant);
                            }
                        };
                    }
        };
    }

    private static CertificateAuthorityMitmManager mitm() {
        return new CertificateAuthorityMitmManager(PROXY_CA, ORIGIN_CA.clientContext());
    }

    /** For servers of names that their certificates are not for. */
    private static CertificateAuthorityMitmManager trustingAll() {
        return new CertificateAuthorityMitmManager(PROXY_CA, SslContexts.trustAll());
    }

    private static String get(String url, String tenant) {
        return get(url, "bank.test", tenant);
    }

    private static String get(String url, String host, String tenant) {
        return "GET " + url + " HTTP/1.1\r\nHost: " + host + "\r\n" + (tenant == null ? "" : TENANT + ": " + tenant + "\r\n") + "\r\n";
    }

    /** A client connection whose requests name a tenant each, and are answered by a server's name. */
    private interface Client {
        String ask(String tenant) throws Exception;
    }

    private Client http1(String url) throws IOException {
        Socket s = closing(RawProxyClient.open(proxy.getListenAddress()));
        return tenant -> {
            RawProxyClient.Response r = RawProxyClient.exchange(s, get(url, tenant));
            assertEquals(200, r.status(), r.body());
            return r.body();
        };
    }

    private Client http2() throws Exception {
        H2TestClient c = closing(H2TestClient.cleartext(proxy.getListenAddress(), "bank.test").handshake());
        AtomicInteger ids = new AtomicInteger(1);
        return tenant -> {
            int id = ids.getAndAdd(2);
            if (tenant == null) c.get(id, "/");
            else c.get(id, "/", TENANT, tenant);
            H2TestClient.Response r = c.response(id);
            assertEquals(200, r.status());
            return r.text();
        };
    }

    private Client http3() throws Exception {
        H3TestClient c = closing(H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK,
                proxy.getListenAddress().getPort()), "localhost", listener.getCertificate()));
        return tenant -> {
            H3TestClient.Response r = c.request("GET", "/",
                    tenant == null ? List.of() : List.of(new HeaderField(TENANT, tenant)), new byte[0], List.of());
            assertEquals(200, r.status());
            return r.text();
        };
    }

    /** Each tenant gets its own server, and one without a tenant what the name resolves to. */
    private static void assertOwnServers(Client client) throws Exception {
        assertEquals("a", client.ask("a"));
        assertEquals("b", client.ask("b"));
        assertEquals("default", client.ask(null));
        assertEquals("a", client.ask("a"));
    }

    // ---------------------------------------------------------------------------------------
    // On one client connection, and from one to another
    // ---------------------------------------------------------------------------------------

    @ParameterizedTest
    @CsvSource({"HTTP,false", "HTTP,true", "HTTPS,false", "HTTPS,true", "HTTP2,false", "HTTP2,true"})
    void http1Client(Origin speaks, boolean shared) throws Exception {
        servers(speaks);
        proxy = bootstrap().withSharedServerConnectionPool(shared).withPoolSharedMitmConnections(shared)
                .withManInTheMiddle(mitm()).start();
        String url = (speaks == Origin.HTTP ? "http" : "https") + "://bank.test/";
        assertOwnServers(http1(url));
        assertOwnServers(http1(url));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void http2Client(boolean shared) throws Exception {
        servers(Origin.HTTP);
        proxy = bootstrap().withSharedServerConnectionPool(shared).withHttp2Cleartext(true).start();
        assertOwnServers(http2());
        assertOwnServers(http2());
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void http3Client(boolean shared) throws Exception {
        servers(Origin.HTTPS);
        proxy = bootstrap().withSharedServerConnectionPool(shared).withSslContextSource(listener).withHttp3(true)
                .withReverseProxy("https://bank.test").withManInTheMiddle(mitm()).start();
        assertOwnServers(http3());
        assertOwnServers(http3());
    }

    /**
     * The HTTP/3 server known for a name is no server a filter chose, though it be at the same IP
     * address: a's and b's differ from it, and from each other, by their ports. Those requests go to
     * the very address, over TCP; one without a choice goes over HTTP/3.
     */
    @ParameterizedTest
    @CsvSource({"false,false", "false,true", "true,false", "true,true"})
    void http3Server(boolean oneClient, boolean first) throws Exception {
        server("a", Origin.HTTPS);
        server("b", Origin.HTTP2);
        H3TestOrigin h3 = closing(new H3TestOrigin(ORIGIN_CA, new InetSocketAddress(TestSupport.LOOPBACK, 0)));
        servers.put("default", new InetSocketAddress(TestSupport.LOOPBACK, h3.port()));
        proxy = http3Upstream().onAllProtocols(p -> p.resolveBeforeProxyToServerRequest(first)).withFiltersSource(first
                ? asked(events) : filters()).start();
        String url = "https://origin.test:" + h3.port() + "/hello";
        Socket one = closing(RawProxyClient.open(proxy.getListenAddress()));
        int overHttp3 = 0;
        for (String tenant : new String[] {"a", "b", null, "a", null, "b", null}) {
            Socket s = oneClient ? one : closing(RawProxyClient.open(proxy.getListenAddress()));
            RawProxyClient.Response response = RawProxyClient.exchange(s, get(url, tenant));
            assertEquals(200, response.status());
            assertEquals(tenant == null ? "hello over h3" : tenant, response.body());
            if (tenant == null) overHttp3++;
            assertEquals(overHttp3, h3.requests.get());
        }
        assertEquals(7, events.stream().filter(e -> e.startsWith("resolution")).count(), "asked once for each request");
    }

    /** Chooses by the field of the request as it came, which is known from the start. */
    private HttpFiltersSource asked(List<String> events) {
        return (request, flow) -> HttpFilters.builder().resolveWith(host -> {
            String tenant = request.headers().get(TENANT);
            events.add("resolution " + tenant);
            return tenant == null ? null : servers.get(tenant);
        }).build();
    }

    /** A retry asks again, and goes where the filter says then: not where the attempt before it would have. */
    @ParameterizedTest
    @CsvSource({"false,false", "false,true", "true,false", "true,true"})
    void aRetryGoesToItsOwnAnswer(boolean first, boolean shared) throws Exception {
        AtomicInteger failing = new AtomicInteger();
        servers.put("a", closing(TestSupport.rawServer(s -> {
            while (TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").endsWith("\r\n\r\n")) {
                boolean fails = failing.getAndIncrement() > 0;
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 " + (fails ? "503 No" : "200 OK")
                        + "\r\nContent-Length: 1\r\n\r\na");
            }
        })).address());
        server("b", Origin.HTTP);
        proxy = TestBootstrap.bootstrap().withPort(0).withSharedServerConnectionPool(shared)
                .onAllProtocols(p -> p.resolveBeforeProxyToServerRequest(first))
                .withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.GATEWAY_ERROR).backoff(RetryBackoff.none()).build())
                .withFiltersSource((request, flow) -> {
                    AtomicInteger answers = new AtomicInteger();
                    return HttpFilters.builder().resolveWith(host -> servers.get(answers.getAndIncrement() == 0 ? "a" : "b")).build();
                }).start();
        Client client = http1("http://bank.test/");
        assertEquals("a", client.ask("x"));
        // (On a's open connection, which answers 503.)
        assertEquals("b", client.ask("x"));
        assertEquals("b", client.ask("x"));
        assertEquals(3, failing.get());
    }

    /**
     * A request that has waited for an HTTP/3 stream in vain goes over TCP, where its filter said; so
     * does its retry, for which the filter is asked again: here for another server, or it throws.
     */
    @ParameterizedTest
    @CsvSource({"false,false", "false,true", "true,false", "true,true"})
    void afterAWaitForAnHttp3Stream(boolean first, boolean fails) throws Exception {
        server("a", Origin.HTTPS);
        TestSupport.SamePort<H3TestOrigin> server = TestSupport.onSamePort(() -> TestSupport.httpsOrigin(
                ORIGIN_CA.serverContext("bank.test"), TestSupport.fixed(503, "over tcp")), port -> new H3TestOrigin(ORIGIN_CA, port,
                io.github.mahmoudimus.quic.connection.TransportConfig.builder().maxConcurrentBidiStreams(0).build()));
        closing.add(() -> server.tcp().stop(0));
        closing(server.udp());
        servers.put("default", new InetSocketAddress(TestSupport.LOOPBACK, server.udp().port()));
        AtomicInteger asked = new AtomicInteger();
        proxy = http3Upstream().withConnectTimeout(500).onAllProtocols(p -> p.resolveBeforeProxyToServerRequest(first))
                .withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.GATEWAY_ERROR).backoff(RetryBackoff.none()).build())
                .withFiltersSource((request, flow) -> HttpFilters.builder().resolveWith(host -> {
                    if (asked.incrementAndGet() == 1) return null;
                    if (fails) throw new IllegalStateException("boom");
                    return servers.get("a");
                }).build()).start();
        Socket s = closing(RawProxyClient.open(proxy.getListenAddress()));
        TestSupport.write(s.getOutputStream(), get("https://origin.test:" + server.udp().port() + "/", null));
        if (fails) {
            int status;
            try {
                status = RawProxyClient.read(s.getInputStream(), false).status();
            } catch (IOException closed) {
                status = 0;
            }
            assertTrue(status == 0 || status >= 500, "answered " + status);
        } else {
            assertEquals("a", RawProxyClient.read(s.getInputStream(), false).body());
        }
        assertEquals(2, asked.get());
        assertEquals(1, server.udp().connections.get());
        assertEquals(0, server.udp().requests.get());
        assertEquals(fails ? 0 : 1, connections.get("a").get());
    }

    /** A filter that throws does not say where the request goes: it goes nowhere. */
    @ParameterizedTest
    @CsvSource({"false,false", "false,true", "true,false", "true,true"})
    void aFilterThatThrows(boolean http3, boolean first) throws Exception {
        H3TestOrigin h3 = closing(new H3TestOrigin(ORIGIN_CA, new InetSocketAddress(TestSupport.LOOPBACK, 0)));
        server("default", Origin.HTTPS);
        AtomicInteger asked = new AtomicInteger();
        proxy = (http3 ? http3Upstream() : bootstrap().withManInTheMiddle(trustingAll()))
                .onAllProtocols(p -> p.resolveBeforeProxyToServerRequest(first))
                .withFiltersSource((request, flow) -> HttpFilters.builder().resolveWith(host -> {
                    asked.incrementAndGet();
                    if (request.headers().contains("x-throw")) throw new IllegalStateException("boom");
                    return null;
                }).build()).start();
        String url = "https://origin.test:" + h3.port() + "/hello";
        for (boolean open : new boolean[] {false, true}) {
            Socket s = closing(RawProxyClient.open(proxy.getListenAddress()));
            if (open) assertEquals(200, RawProxyClient.exchange(s, get(url, null)).status());
            int before = asked.get();
            int reached = h3.requests.get() + connections.get("default").get();
            TestSupport.write(s.getOutputStream(), get(url, null).replaceFirst("\r\n", "\r\nx-throw: 1\r\n"));
            int status;
            try {
                status = RawProxyClient.read(s.getInputStream(), false).status();
            } catch (IOException closed) {
                status = 0;
            }
            assertTrue(status == 0 || status >= 500, "answered " + status);
            assertEquals(before + 1, asked.get());
            assertEquals(reached, h3.requests.get() + connections.get("default").get());
        }
    }

    /** With a request mirror each tenant still gets its own server, and the mirror a copy of each request, not a server. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void withARequestMirror(boolean shared) throws Exception {
        servers(Origin.HTTP);
        server("mirror", Origin.HTTP);
        RequestMirror mirror = RequestMirror.builder().target("http://mirror.test:81").build();
        proxy = bootstrap().withSharedServerConnectionPool(shared).withRequestMirror(mirror).start();
        assertOwnServers(http1("http://bank.test/"));
        assertOwnServers(http1("http://bank.test/"));
        TestSupport.eventually("the copies", () -> mirror.sent() == 8);
        assertEquals(8, connections.get("mirror").get());
    }

    private HttpProxyServerBootstrap http3Upstream() {
        return bootstrap().withManInTheMiddle(trustingAll()).withHttp3Upstream(true).withHttp3UpstreamHosts("^origin\\.test:");
    }

    // ---------------------------------------------------------------------------------------
    // The TLS identity a filter chooses
    // ---------------------------------------------------------------------------------------

    /** The server name sent, and the name the certificate is checked for, by the field; null for the usual ones. */
    private static TlsServerIdentity identity(String field) {
        if (field == null) return null;
        String[] names = field.split("/");
        return TlsServerIdentity.of(names[0], names[1]);
    }

    private HttpProxyServerBootstrap identities(HttpProxyServerBootstrap b, boolean shared) {
        return b.withSharedServerConnectionPool(shared).withPoolSharedMitmConnections(shared)
                .withFiltersSource((request, flow) -> HttpFilters.builder()
                        .tlsIdentity(host -> identity(request.headers().get(TENANT))).build());
    }

    /** The server answers the name it was sent. Its certificate is for a.test, b.test and bank.test. */
    @ParameterizedTest
    @CsvSource({"false,false", "false,true", "true,false", "true,true"})
    void aTlsIdentity(boolean http2, boolean shared) throws Exception {
        javax.net.ssl.SSLContext tls = ORIGIN_CA.serverContext("bank.test", "a.test", "b.test");
        AtomicInteger served = new AtomicInteger();
        InetSocketAddress at;
        List<String> sent = new CopyOnWriteArrayList<>();
        if (http2) {
            at = closing(new H2TestOrigin(tls, stream -> {
                served.incrementAndGet();
                stream.respond(200, true);
            })).address();
        } else {
            at = closing(TestSupport.rawServer(s -> {
                SSLSocket socket = (SSLSocket) tls.getSocketFactory().createSocket(s, null, s.getPort(), true);
                socket.setUseClientMode(false);
                socket.startHandshake();
                String name = new String(((javax.net.ssl.ExtendedSSLSession) socket.getSession())
                        .getRequestedServerNames().getFirst().getEncoded(), StandardCharsets.US_ASCII);
                while (TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n").endsWith("\r\n\r\n")) {
                    served.incrementAndGet();
                    sent.add(name);
                    TestSupport.write(socket.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                }
            })).address();
        }
        servers.put("default", at);
        proxy = identities(bootstrap(), shared).withManInTheMiddle(mitm()).start();
        for (int client = 0; client < 2; client++) {
            Socket s = closing(RawProxyClient.open(proxy.getListenAddress()));
            int before = served.get();
            for (String names : new String[] {null, "a.test/a.test", "b.test/b.test", null, "a.test/a.test"}) {
                assertEquals(200, RawProxyClient.exchange(s, get("https://bank.test/", names)).status());
            }
            // (The certificate is not for that name: a connection that was checked for another is no way round it.)
            assertEquals(502, RawProxyClient.exchange(s, get("https://bank.test/", "bank.test/other.test")).status());
            assertEquals(502, RawProxyClient.exchange(s, get("https://bank.test/", "a.test/other.test")).status());
            assertEquals(before + 5, served.get());
        }
        if (!http2) {
            List<String> each = List.of("bank.test", "a.test", "b.test", "bank.test", "a.test");
            assertEquals(java.util.stream.Stream.concat(each.stream(), each.stream()).toList(), sent);
        }
    }

    /** A request with a TLS identity goes over TCP, where nothing listens here, not on the HTTP/3 connection. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aTlsIdentityAndAnHttp3Server(boolean oneClient) throws Exception {
        H3TestOrigin h3 = closing(new H3TestOrigin(ORIGIN_CA, new InetSocketAddress(TestSupport.LOOPBACK, 0)));
        servers.put("default", new InetSocketAddress(TestSupport.LOOPBACK, h3.port()));
        proxy = identities(http3Upstream(), true).start();
        String url = "https://origin.test:" + h3.port() + "/hello";
        Socket s = closing(RawProxyClient.open(proxy.getListenAddress()));
        assertEquals(200, RawProxyClient.exchange(s, get(url, null)).status());
        if (!oneClient) s = closing(RawProxyClient.open(proxy.getListenAddress()));
        assertEquals(502, RawProxyClient.exchange(s, get(url, "a.test/other.test")).status());
        assertEquals(1, h3.requests.get());
    }

    // ---------------------------------------------------------------------------------------
    // Sessions
    // ---------------------------------------------------------------------------------------

    /**
     * In a session, {@code CONNECT}'s connection serves the requests its filters send there, and
     * those they say nothing of: these go where the {@code CONNECT} did, on any connection.
     */
    @ParameterizedTest
    @CsvSource({"HTTP,false", "HTTP,true", "HTTPS,false", "HTTPS,true", "HTTP2,false", "HTTP2,true"})
    void inASession(Origin speaks, boolean shared) throws Exception {
        servers(speaks);
        proxy = bootstrap().withSharedServerConnectionPool(shared).withPoolSharedMitmConnections(shared)
                .withManInTheMiddle(mitm()).start();
        String target = speaks == Origin.HTTP ? "bank.test:80" : "bank.test:443";
        for (int i = 0; i < 2; i++) {
            Socket plain = closing(RawProxyClient.open(proxy.getListenAddress()));
            assertEquals(200, RawProxyClient.connect(plain, target, TENANT + ": a").status());
            Socket s = speaks == Origin.HTTP ? plain
                    : closing(RawProxyClient.tls(plain, PROXY_CA.clientContext(), "bank.test", 443));
            assertEquals("a", RawProxyClient.exchange(s, get("/", null)).body());
            assertEquals("b", RawProxyClient.exchange(s, get("/", "b")).body());
            assertEquals("a", RawProxyClient.exchange(s, get("/", null)).body());
            assertEquals("a", RawProxyClient.exchange(s, get("/", "a")).body());
        }
    }

    /** The session's server is the client's proxy: the tunnel a {@code CONNECT} opens there goes to its tenant's. */
    @Test
    void throughAProxyOfTheClients() throws Exception {
        for (String tenant : List.of("a", "b", "default")) {
            servers.put(tenant, closing(TestSupport.rawServer(s -> {
                String head;
                while ((head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")).endsWith("\r\n\r\n")) {
                    // (Its own proxy, which accepts a CONNECT, and answers for the server behind it.)
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: " + tenant.length()
                            + "\r\nX-Proxy: " + tenant + "\r\n\r\n" + (head.startsWith("CONNECT ") ? "" : tenant));
                    if (head.startsWith("GET /last ")) return;
                }
            })).address());
        }
        proxy = bootstrap().withManInTheMiddle(mitm()).start();
        for (String tenant : List.of("a", "b")) {
            Socket s = closing(RawProxyClient.open(proxy.getListenAddress()));
            assertEquals(200, RawProxyClient.connect(s, "proxy.test:80", TENANT + ": a").status());
            assertEquals("a", RawProxyClient.exchange(s, get("/", "proxy.test", "a")).body());
            assertEquals(tenant, RawProxyClient.connect(s, "bank.test:80", TENANT + ": " + tenant).header("x-proxy"));
        }
        // A new tunnel for a request that the filter says nothing of goes where the client's proxy was.
        Socket s = closing(RawProxyClient.open(proxy.getListenAddress()));
        assertEquals(200, RawProxyClient.connect(s, "proxy.test:80", TENANT + ": a").status());
        assertEquals("a", RawProxyClient.connect(s, "bank.test:80").header("x-proxy"));
        assertEquals("a", RawProxyClient.exchange(s, get("/last", null)).body());
        assertEquals("a", RawProxyClient.exchange(s, get("/", null)).body());
    }

    // ---------------------------------------------------------------------------------------
    // What it costs
    // ---------------------------------------------------------------------------------------

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aConnectionServesTheRequestsThatGoThere(boolean shared) throws Exception {
        servers(Origin.HTTP);
        proxy = bootstrap().withSharedServerConnectionPool(shared).start();
        Client client = http1("http://bank.test/");
        for (int i = 0; i < 3; i++) assertEquals("a", client.ask("a"));
        assertEquals(1, connections.get("a").get());
        // The filters are asked once for each request, once they have seen it.
        assertEquals(List.of("request a", "resolution a", "request a", "resolution a", "request a", "resolution a"), events);
        for (int i = 0; i < 3; i++) assertEquals("default", client.ask(null));
        assertEquals(1, connections.get("default").get());
        if (!shared) return;
        // The pool keeps a connection for each address.
        for (int i = 0; i < 3; i++) assertOwnServers(client);
        assertEquals(List.of(1, 1, 1), List.of(connections.get("a").get(), connections.get("b").get(),
                connections.get("default").get()));
    }

    /** Where names are looked up first, the filters are asked first too, on an open connection as well. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void whereNamesAreLookedUpFirst(boolean shared) throws Exception {
        servers(Origin.HTTP);
        proxy = TestBootstrap.bootstrap().withPort(0).withSharedServerConnectionPool(shared)
                .onAllProtocols(p -> p.resolveBeforeProxyToServerRequest(true))
                .withFiltersSource((request, flow) -> HttpFilters.builder().resolveWith(host -> {
                    String tenant = request.headers().get(TENANT);
                    return tenant == null ? null : servers.get(tenant);
                }).build())
                .withServerResolver((host, port) -> servers.get("default")).start();
        Client client = http1("http://bank.test/");
        assertEquals("default", client.ask(null));
        assertOwnServers(client);
        assertEquals("default", client.ask(null));
        assertOwnServers(client);
    }
}
