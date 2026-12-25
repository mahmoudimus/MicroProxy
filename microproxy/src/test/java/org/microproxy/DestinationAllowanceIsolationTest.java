package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.DestinationPolicy.Allowance;
import org.microproxy.cache.HttpCache;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * What one exchange fetched or opened under its {@link DestinationPolicy.Allowance} stays out of
 * reach of an exchange without it, on the paths {@link DestinationAllowanceProxyTest} leaves out:
 * the HTTP cache, HTTP/3 upstream, the connection a {@code CONNECT} leaves to its session, tunnels
 * through a chained proxy and transparent QUIC. Every origin is at an internal address, which the
 * name {@code origin.test} resolves to.
 */
@Timeout(value = 90, unit = TimeUnit.SECONDS)
class DestinationAllowanceIsolationTest {

    private static final CertificateAuthority ORIGIN_CA = CertificateAuthority.generate("Isolation Origin CA");
    private static final CertificateAuthority PROXY_CA = CertificateAuthority.generate("Isolation Proxy CA");
    private static final DestinationPolicy ANY_CONNECT_PORT = DestinationPolicy.builder().connectAnyPort(true).build();

    private final List<AutoCloseable> closeables = new CopyOnWriteArrayList<>();
    private InetAddress internal;
    private Allowance granted;
    /** What the next exchange is granted. */
    private volatile Allowance allowance = Allowance.NONE;
    /** Whether the granting filter buffers responses, so that the filters after it get them whole. */
    private boolean bufferResponses;
    private HttpProxyServer proxy;

    @BeforeEach
    void findInternalAddress() throws IOException {
        internal = DestinationAllowanceProxyTest.findPrivateAddress();
        assumeTrue(internal != null, "no internal address on this host");
        granted = Allowance.of(internal.getHostAddress());
    }

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closeables) c.close();
    }

    @ParameterizedTest(name = "another filter buffers: {0}")
    @ValueSource(booleans = {false, true})
    void theCacheKeepsNothingFetchedUnderAnAllowance(boolean buffered) throws Exception {
        bufferResponses = buffered;
        Origin origin = origin("Cache-Control: max-age=60\r\n");
        HttpCache cache = HttpCache.builder().build();
        start(bootstrap().withFiltersSource(HttpFiltersChain.of(filters(), cache)));
        String url = "http://origin.test:" + origin.port() + "/internal";
        assertEquals(502, get(url), "refused without the allowance");
        allowance = granted;
        assertEquals(200, get(url));
        assertEquals(200, get(url));
        assertEquals(2, origin.requests.get(), "both came from the origin");
        assertEquals(0, cache.stats().stores());
        allowance = Allowance.NONE;
        assertEquals(502, get(url), "still refused");
    }

    @Test
    void anExchangeWithAnAllowanceIsAnsweredFromWhatOthersStored() throws Exception {
        Origin origin = origin("Cache-Control: max-age=60\r\n");
        HttpCache cache = HttpCache.builder().build();
        start(bootstrap().withDestinationPolicy(DestinationPolicy.builder().allow(internal.getHostAddress()).build())
                .withFiltersSource(HttpFiltersChain.of(filters(), cache)));
        String url = "http://origin.test:" + origin.port() + "/public";
        assertEquals(200, get(url));
        allowance = Allowance.of("10.9.0.0/16");
        assertEquals(200, get(url));
        assertEquals(1, origin.requests.get());
        assertEquals(1, cache.stats().hits());
    }

    @Test
    void aRevalidationUnderAnAllowanceDoesNotRefreshTheStoredResponse() throws Exception {
        Origin origin = origin("Cache-Control: max-age=0\r\nETag: \"1\"\r\n");
        HttpCache cache = HttpCache.builder().build();
        start(bootstrap().withDestinationPolicy(DestinationPolicy.builder().allow(internal.getHostAddress()).build())
                .withFiltersSource(HttpFiltersChain.of(filters(), cache)));
        String url = "http://origin.test:" + origin.port() + "/";
        assertEquals(200, get(url));
        origin.notModified = "Cache-Control: max-age=60\r\nETag: \"1\"\r\n";
        allowance = Allowance.of("10.9.0.0/16");
        assertEquals(200, get(url));
        allowance = Allowance.NONE;
        assertEquals(200, get(url));
        assertEquals(3, origin.requests.get(), "the entry was as stale as before");
        assertEquals(200, get(url));
        assertEquals(3, origin.requests.get(), "a revalidation without an allowance refreshed it");
    }

    @Test
    void anHttp3ConnectionServesOnlyItsAllowance() throws Exception {
        H3TestOrigin h3 = atInternal(at -> new H3TestOrigin(ORIGIN_CA, at));
        closeables.add(h3);
        Origin origin = new Origin(tlsSocket(), "Alt-Svc: h3=\":" + h3.port() + "\"; ma=60\r\n");
        start(bootstrap().withHttp3Upstream(true).withManInTheMiddle(mitm()).withFiltersSource(filters()));
        String url = "https://origin.test:" + origin.port() + "/hello";
        allowance = granted;
        assertEquals(200, get(url));
        assertEquals(200, get(url));
        assertEquals(1, h3.requests.get(), "the second went over HTTP/3");
        allowance = Allowance.NONE;
        assertEquals(502, get(url));
        assertEquals(1, h3.requests.get());
        allowance = granted;
        assertEquals(200, get(url));
        assertEquals(1, h3.connections.get());
    }

    @Test
    void theConnectionOfAnInterceptedConnectServesOnlyItsAllowance() throws Exception {
        Origin origin = new Origin(tlsSocket(), "");
        start(bootstrap().withDestinationPolicy(ANY_CONNECT_PORT).withManInTheMiddle(mitm())
                .withFiltersSource(connectGranted()));
        String target = "origin.test:" + origin.port();
        try (Socket raw = RawProxyClient.open(proxy.getListenAddress())) {
            assertEquals(200, RawProxyClient.connect(raw, target).status());
            SSLSocket tls = RawProxyClient.tls(raw, PROXY_CA.clientContext(), "origin.test", origin.port());
            assertEquals(502, exchange(tls, target));
            assertEquals(0, origin.requests.get());
            allowance = granted;
            assertEquals(200, exchange(tls, target));
            assertEquals(1, origin.accepts.get(), "the CONNECT's own connection serves the same allowance");
        }
    }

    @Test
    void theConnectionOfAPlainSessionServesOnlyItsAllowance() throws Exception {
        Origin origin = origin("");
        start(bootstrap().withDestinationPolicy(ANY_CONNECT_PORT).withManInTheMiddle(mitm())
                .withFiltersSource(connectGranted()));
        String target = "origin.test:" + origin.port();
        try (Socket raw = RawProxyClient.open(proxy.getListenAddress())) {
            assertEquals(200, RawProxyClient.connect(raw, target).status());
            assertEquals(502, exchange(raw, target));
            assertEquals(0, origin.requests.get());
        }
        allowance = granted;
        try (Socket raw = RawProxyClient.open(proxy.getListenAddress())) {
            assertEquals(200, RawProxyClient.connect(raw, target).status());
            assertEquals(200, exchange(raw, target));
        }
    }

    /** The allowance opens the address of the chained proxy, so the tunnels through it are the allowance's too. */
    @Test
    void aTunnelThroughAChainedProxyServesOnlyItsAllowance() throws Exception {
        Origin origin = new Origin(tlsSocket(), "");
        HttpProxyServer next = atInternal(at -> bootstrap().withAddress(at)
                .withDestinationPolicy(DestinationPolicy.builder().allow(internal.getHostAddress()).connectAnyPort(true).build())
                .start());
        closeables.add(next::abort);
        ChainedProxy hop = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return next.getListenAddress();
            }
        };
        start(bootstrap().withDestinationPolicy(ANY_CONNECT_PORT).withManInTheMiddle(mitm())
                .withChainProxyManager((request, chain, client) -> chain.add(hop)).withFiltersSource(connectGranted()));
        String target = "origin.test:" + origin.port();
        try (Socket raw = RawProxyClient.open(proxy.getListenAddress())) {
            assertEquals(200, RawProxyClient.connect(raw, target).status());
            SSLSocket tls = RawProxyClient.tls(raw, PROXY_CA.clientContext(), "origin.test", origin.port());
            assertEquals(403, exchange(tls, target));
            allowance = granted;
            assertEquals(200, exchange(tls, target));
            allowance = Allowance.NONE;
            assertEquals(403, exchange(tls, target));
            assertEquals(1, origin.requests.get());
        }
        // A tunnel the proxy opens by itself, for a request that names an https URL.
        String request = "GET https://" + target + "/ HTTP/1.1\r\nHost: " + target + "\r\n\r\n";
        try (Socket client = RawProxyClient.open(proxy.getListenAddress())) {
            allowance = granted;
            assertEquals(200, RawProxyClient.exchange(client, request).status());
            allowance = Allowance.NONE;
            assertEquals(403, RawProxyClient.exchange(client, request).status());
            assertEquals(2, origin.requests.get());
        }
    }

    /** A session's server is the client's proxy too: a CONNECT inside the session opens a tunnel through it. */
    @Test
    void aTunnelThroughASessionsServerServesOnlyItsAllowance() throws Exception {
        Origin origin = new Origin(tlsSocket(), "");
        HttpProxyServer next = atInternal(at -> bootstrap().withAddress(at)
                .withDestinationPolicy(DestinationPolicy.builder().allow(internal.getHostAddress()).connectAnyPort(true).build())
                .start());
        closeables.add(next::abort);
        start(bootstrap().withDestinationPolicy(ANY_CONNECT_PORT).withManInTheMiddle(mitm())
                .withFiltersSource(connectGranted()));
        String target = "origin.test:" + origin.port();
        try (Socket raw = RawProxyClient.open(proxy.getListenAddress())) {
            assertEquals(200, RawProxyClient.connect(raw, "next.test:" + next.getListenAddress().getPort()).status());
            assertEquals(200, RawProxyClient.connect(raw, target).status());
            SSLSocket tls = RawProxyClient.tls(raw, PROXY_CA.clientContext(), "origin.test", origin.port());
            assertEquals(502, exchange(tls, target));
            assertEquals(0, origin.requests.get());
            allowance = granted;
            assertEquals(200, exchange(tls, target));
        }
    }

    @Test
    void aTransparentQuicFlowHasItsOwnAllowance() throws Exception {
        H3TestOrigin h3 = atInternal(at -> new H3TestOrigin(ORIGIN_CA, at));
        closeables.add(h3);
        start(bootstrap().withTransparent(true).withTransparentTlsPort(h3.port()).withTransparentQuicPort(0)
                .withFiltersSource(filters()));
        InetSocketAddress at = new InetSocketAddress(TestSupport.LOOPBACK, proxy.getTransparentQuicAddress().getPort());
        allowance = granted;
        try (H3TestClient client = H3TestClient.connect(at, "origin.test", ORIGIN_CA.getCertificate())) {
            assertEquals("hello over h3", client.get("/hello").text());
        }
        allowance = Allowance.NONE;
        assertThrows(IOException.class, () -> {
            try (H3TestClient client = H3TestClient.connect(at, "origin.test", ORIGIN_CA.getCertificate())) {
                client.get("/hello");
            }
        });
        assertEquals(1, h3.connections.get());
    }

    private HttpProxyServerBootstrap bootstrap() {
        return MicroProxy.bootstrap().withPort(0).withServerResolver((host, port) -> new InetSocketAddress(internal, port));
    }

    private void start(HttpProxyServerBootstrap bootstrap) {
        proxy = bootstrap.start();
    }

    private static CertificateAuthorityMitmManager mitm() {
        return new CertificateAuthorityMitmManager(PROXY_CA, ORIGIN_CA.clientContext());
    }

    /** Every exchange gets {@link #allowance}. */
    private HttpFiltersSource filters() {
        return (request, flow) -> granting(request, flow, false);
    }

    /** A {@code CONNECT} gets {@link #granted}, and the requests inside its session {@link #allowance}. */
    private HttpFiltersSource connectGranted() {
        return (request, flow) -> granting(request, flow, request.method().name().equals("CONNECT"));
    }

    private HttpFilters granting(HttpRequest request, FlowContext flow, boolean always) {
        return new HttpFiltersAdapter(request, flow) {
            @Override
            public Allowance destinationAllowance() {
                return always ? granted : allowance;
            }

            @Override
            public int responseBufferSizeInBytes(HttpResponse response) {
                return bufferResponses ? 1024 : 0;
            }
        };
    }

    private int get(String url) throws IOException {
        String authority = java.net.URI.create(url).getAuthority();
        String response = TestSupport.rawExchange(proxy.getListenAddress(),
                "GET " + url + " HTTP/1.1\r\nHost: " + authority + "\r\nConnection: close\r\n\r\n");
        assertTrue(response.startsWith("HTTP/1.1 "), response);
        return Integer.parseInt(response.substring(9, 12));
    }

    private static int exchange(Socket session, String host) throws IOException {
        return RawProxyClient.exchange(session, "GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n").status();
    }

    private Origin origin(String fields) throws IOException {
        return new Origin(atInternal(at -> new ServerSocket(at.getPort(), 50, at.getAddress())), fields);
    }

    private ServerSocket tlsSocket() throws IOException {
        return atInternal(at -> ORIGIN_CA.serverContext("origin.test").getServerSocketFactory()
                .createServerSocket(at.getPort(), 50, at.getAddress()));
    }

    private <T> T atInternal(TestSupport.AddressBinder<T> server) throws IOException {
        return TestSupport.atLocalAddress(internal, closeables::add, server);
    }

    /** A keep-alive HTTP/1.1 origin. */
    private final class Origin implements AutoCloseable {
        private final ServerSocket socket;
        private final String fields;
        final AtomicInteger accepts = new AtomicInteger();
        final AtomicInteger requests = new AtomicInteger();
        /** The fields of the {@code 304} that answers a conditional request; null to answer it as any other. */
        volatile String notModified;

        Origin(ServerSocket socket, String fields) {
            this.socket = socket;
            this.fields = fields;
            closeables.add(this);
            Thread.ofVirtual().start(() -> {
                try {
                    while (true) {
                        Socket client = socket.accept();
                        accepts.incrementAndGet();
                        Thread.ofVirtual().start(() -> serve(client));
                    }
                } catch (IOException e) {
                    // closed
                }
            });
        }

        private void serve(Socket client) {
            try (client) {
                InputStream in = new BufferedInputStream(client.getInputStream());
                while (true) {
                    String head = TestSupport.readUntil(in, "\r\n\r\n");
                    if (!head.endsWith("\r\n\r\n")) return;
                    requests.incrementAndGet();
                    boolean conditional = notModified != null && head.toLowerCase().contains("if-none-match");
                    String response = conditional ? "HTTP/1.1 304 Not Modified\r\n" + notModified + "\r\n"
                            : "HTTP/1.1 200 OK\r\n" + fields + "Content-Length: 6\r\n\r\nsecret";
                    client.getOutputStream().write(response.getBytes(StandardCharsets.US_ASCII));
                    client.getOutputStream().flush();
                }
            } catch (IOException e) {
                // the proxy is gone
            }
        }

        int port() {
            return socket.getLocalPort();
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }
    }
}
