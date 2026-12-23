package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;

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
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.http.HttpRequest;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/** A client's {@code CONNECT} names a host and a valid port, or gets {@code 400} (RFC 9110 section 9.3.6). */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ConnectTargetPortTest {

    /** Targets without a valid port. */
    private static final List<String> BAD = List.of("name.example", "name.example:", "name.example:+443", "name.example:-443",
            "name.example:0", "name.example:00", "name.example:65536", "name.example:4294967739", "name.example:443x",
            "name.example:https", "name.example:0x1bb", "443", "127.0.0.1", "[::1]", "[::1]:", "[::1]:+443", "::1", "::1:443", ":");

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final List<AutoCloseable> closeables = new ArrayList<>();
    /** What the filters, the trackers' records and the server's side saw. */
    private final List<String> filtered = new CopyOnWriteArrayList<>();
    private final List<String> resolved = new CopyOnWriteArrayList<>();
    private final RecordedFlows flows = new RecordedFlows();
    private final TestSupport.RawServer echo = closing(TestSupport.rawServer(
            s -> s.getInputStream().transferTo(s.getOutputStream())));

    @AfterEach
    void tearDown() throws Exception {
        proxies.close();
        for (AutoCloseable c : closeables.reversed()) c.close();
    }

    private <T extends AutoCloseable> T closing(T c) {
        closeables.add(c);
        return c;
    }

    /** Every name is the echo server's, whatever the port. */
    private HttpProxyServerBootstrap proxy() {
        return TestBootstrap.bootstrap().withServerResolver((host, port) -> {
            resolved.add(host + " " + port);
            return echo.address();
        }).plusActivityTracker(flows).withFiltersSource(new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest request, FlowContext flow) {
                filtered.add(request.uri());
                return null;
            }
        });
    }

    private static int status(HttpProxyServer proxy, String target) throws Exception {
        return ChainTestSupport.connectStatus(proxy.getListenAddress(), target);
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void overHttp1(boolean chained) throws Exception {
        HttpProxyServerBootstrap b = proxy();
        if (chained) {
            b.withChainProxyManager(ChainTestSupport.always(ChainTestSupport.socks(echo.address(), ChainedProxyType.SOCKS5, null, null)));
        }
        HttpProxyServer proxy = proxies.start(b);
        for (String bad : BAD) assertEquals(400, status(proxy, bad), bad);
        assertEquals(List.of(), filtered);
        assertEquals(List.of(), resolved);
        FlowRecord record = flows.await("the refusal", r -> r.request() != null && r.request().uri().equals("name.example"));
        assertEquals("invalid_request_target", record.responseCodeDetails());
        if (chained) return;
        for (String good : List.of("name.example:443", "name.example:1", "name.example:65535", "[::1]:443")) {
            assertEquals(200, status(proxy, good), good);
        }
        assertEquals(List.of("name.example 443", "name.example 1", "name.example 65535", "::1 443"), resolved);
    }

    @Test
    void overHttp2() throws Exception {
        HttpProxyServer proxy = proxies.start(proxy().withHttp2Cleartext(true));
        try (H2StreamClient c = H2StreamClient.cleartext(proxy.getListenAddress(), "unused:1")) {
            for (String bad : BAD) assertEquals(400, c.open(H2StreamClient.connect(bad), false).status(), bad);
            assertEquals(List.of(), filtered);
            assertEquals(200, c.open(H2StreamClient.connect("name.example:443"), false).status());
        }
        assertEquals(List.of("name.example 443"), resolved);
    }

    @Test
    void overHttp3() throws Exception {
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        HttpProxyServer proxy = proxies.start(proxy().withSslContextSource(tls).withHttp3(true));
        try (H3TestClient c = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK,
                proxy.getListenAddress().getPort()), "localhost", tls.getCertificate())) {
            for (String bad : BAD) assertEquals(400, c.open(H3TestClient.connect(bad)).status, bad);
            assertEquals(List.of(), filtered);
            assertEquals(200, c.open(H3TestClient.connect("name.example:443")).status);
        }
        assertEquals(List.of("name.example 443"), resolved);
    }

    /** Inside a session, where the {@code CONNECT} is for the session's server. */
    @Test
    void insideASession() throws Exception {
        List<String> seen = new CopyOnWriteArrayList<>();
        TestSupport.RawServer corp = closing(TestSupport.rawServer(s -> {
            String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            if (!head.isEmpty()) seen.add(head.substring(0, head.indexOf("\r\n")));
            TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\n\r\n");
        }));
        HttpProxyServer proxy = proxies.start(TestBootstrap.bootstrap()
                .withManInTheMiddle(new CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa)));
        for (String bad : BAD) assertEquals(400, inside(proxy, corp, bad), bad);
        assertEquals(List.of(), seen);
        assertEquals(200, inside(proxy, corp, "name.example:443"));
        assertEquals(List.of("CONNECT name.example:443 HTTP/1.1"), seen);
    }

    private static int inside(HttpProxyServer proxy, TestSupport.RawServer corp, String target) throws Exception {
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(client, "127.0.0.1:" + corp.port())));
            return ChainTestSupport.status(ChainTestSupport.connect(client, target));
        }
    }

    /** What a filter writes is its own, as for other targets: without a port it is 443's. */
    @Test
    void aFiltersOwnTargetMayLeaveThePortOut() throws Exception {
        HttpProxyServer proxy = proxies.start(proxy().withFiltersSource(HttpFilters.builder().onRequest(r -> {
            r.setUri("other.example");
            return null;
        }).build()));
        assertEquals(200, status(proxy, "name.example:444"));
        assertEquals(List.of("other.example 443"), resolved);
    }

    /** With a destination policy, user information is refused as such, as it was. */
    @Test
    void userInformationIsStillThePolicysToRefuse() throws Exception {
        HttpProxyServer proxy = proxies.start(MicroProxy.bootstrap());
        assertEquals(403, status(proxy, "user@name.example:443"));
        assertEquals(403, status(proxy, "user:pw@name.example:443"));
    }
}
