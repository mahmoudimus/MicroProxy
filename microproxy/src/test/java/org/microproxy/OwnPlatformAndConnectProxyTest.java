package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.MetricsAssertions.value;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * The denylist of the platform's own hosts and the {@code CONNECT} policy through a running proxy:
 * what is refused, how it is answered and counted, that nothing is connected to what is refused,
 * and that no header of a client moves a destination. Every proxy starts from a policy that these
 * tests build, not from {@link TestBootstrap}: {@link DestinationPolicy#permitAll()} where the
 * address rules would get in the way of what is tested, whose {@code CONNECT} rules are still the
 * production defaults unless a test says otherwise.
 */
@Timeout(value = 90, unit = TimeUnit.SECONDS)
class OwnPlatformAndConnectProxyTest {

    private final List<AutoCloseable> closeables = new CopyOnWriteArrayList<>();
    /** The names the proxy's resolver was asked for. */
    private final List<String> lookups = new CopyOnWriteArrayList<>();
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables) c.close();
        if (proxy != null) proxy.abort();
    }

    /** A TCP listener on loopback that counts the connections it gets (and closes them). */
    private final class Listener implements AutoCloseable {
        final ServerSocket socket;
        final AtomicInteger accepted = new AtomicInteger();

        Listener() throws IOException {
            socket = new ServerSocket(0, 50, TestSupport.LOOPBACK);
            Thread t = new Thread(() -> {
                try {
                    while (true) {
                        socket.accept().close();
                        accepted.incrementAndGet();
                    }
                } catch (IOException e) {
                    // closed
                }
            }, "connect-policy-listener");
            t.setDaemon(true);
            t.start();
            closeables.add(this);
        }

        int port() {
            return socket.getLocalPort();
        }

        InetSocketAddress address() {
            return new InetSocketAddress(TestSupport.LOOPBACK, port());
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }
    }

    /** A resolver that records every name it is asked for, and answers {@code names} (any port: the answer's is used). */
    private HostResolver resolver(Map<String, InetSocketAddress> names) {
        return (host, port) -> {
            lookups.add(host);
            InetSocketAddress to = names.get(host);
            if (to == null) throw new UnknownHostException(host);
            return to;
        };
    }

    /** A resolver that answers every name and every literal with {@code to}. */
    private HostResolver everything(InetSocketAddress to) {
        return (host, port) -> {
            lookups.add(host);
            return to;
        };
    }

    /** The production {@code CONNECT} defaults, with every address judged as permitted: only the rules under test refuse. */
    private static DestinationPolicy.Builder permitted() {
        return DestinationPolicy.builder().permitAll(true);
    }

    /** As {@link #permitted()}, and any {@code CONNECT} port and IP literal: only the denylist refuses. */
    private static DestinationPolicy.Builder anywhere() {
        return TestBootstrap.policy().toBuilder();
    }

    private HttpProxyServerBootstrap bootstrap(DestinationPolicy policy, HostResolver resolver) {
        return MicroProxy.bootstrap().withPort(0).withMetrics(true).withDestinationPolicy(policy).withServerResolver(resolver);
    }

    private String exchange(String request) throws IOException {
        return TestSupport.rawExchange(proxy.getListenAddress(), request);
    }

    private String forward(String authority) throws IOException {
        return exchange("GET http://" + authority + "/x HTTP/1.1\r\nHost: " + authority + "\r\nConnection: close\r\n\r\n");
    }

    private String connect(String authority) throws IOException {
        return exchange("CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\nConnection: close\r\n\r\n");
    }

    private static String status(String response) {
        int sp = response.indexOf(' ');
        return response.substring(sp + 1, Math.min(response.length(), sp + 4));
    }

    private static String withoutDate(String response) {
        return response.replaceAll("(?im)^date:.*\r\n", "");
    }

    private static void assertNoConnection(Listener listener) throws InterruptedException {
        Thread.sleep(200);
        assertEquals(0, listener.accepted.get(), "the proxy connected to a destination it refused");
    }

    private static long denied(HttpProxyServer proxy, String reason) {
        return value(proxy.getStats(), "destination.denied." + reason);
    }

    // ---- the denylist: names -----------------------------------------------------------------

    @Test
    void aDenylistedNameIsRefusedBeforeItIsResolvedForForwardRequestsAndTunnels() throws Exception {
        Listener listener = new Listener();
        proxy = bootstrap(anywhere().denyHost("auth.platform.example", "*.internal-api.example").build(),
                everything(listener.address())).start();
        List<String> names = List.of("auth.platform.example", "AUTH.Platform.Example", "auth.platform.example.",
                "internal-api.example", "x.internal-api.example", "a.b.INTERNAL-API.example.");
        for (String name : names) {
            String forwarded = forward(name + ":8080");
            assertEquals("403", status(forwarded), name + ": " + forwarded);
            assertTrue(forwarded.contains("Forbidden") && !forwarded.contains("platform"), forwarded);
            assertEquals("403", status(connect(name + ":443")), name);
        }
        assertEquals(List.of(), lookups, "a denylisted name is not even looked up");
        assertNoConnection(listener);
        assertEquals(2 * names.size(), denied(proxy, "own_platform"));
        assertEquals(2 * names.size(), value(proxy.getStats(), "destination.denied"));
        // a name that is not listed, by the same proxy, is resolved and connected to
        assertNotEquals("403", status(forward("unlisted.example:8080")));
        assertEquals(List.of("unlisted.example"), lookups);
        assertEquals("200", status(connect("unlisted.example:443")));
        TestSupport.eventually("the tunnel reached the listener", () -> listener.accepted.get() >= 1);
    }

    @Test
    void aDenylistedAddressLiteralIsForbiddenInEverySpellingAndNothingIsConnected() throws Exception {
        Listener listener = new Listener();
        proxy = bootstrap(anywhere().deny("127.0.0.0/8", "203.0.113.7").build(), everything(listener.address())).start();
        List<String> literals = List.of("127.0.0.1", "[::ffff:127.0.0.1]", "[64:ff9b::7f00:1]", "[2002:7f00:1::]", "203.0.113.7",
                "[::ffff:203.0.113.7]");
        for (String literal : literals) {
            assertEquals("403", status(forward(literal + ":" + listener.port())), literal);
            assertEquals("403", status(connect(literal + ":443")), literal);
        }
        assertEquals(List.of(), lookups);
        assertNoConnection(listener);
        assertEquals(2 * literals.size(), denied(proxy, "own_platform"));
    }

    // ---- the denylist: addresses ---------------------------------------------------------------

    @Test
    void aNameOutsideTheListThatResolvesIntoAListedBlockIsAnsweredAsAnUnknownNameIs() throws Exception {
        Listener listener = new Listener();
        proxy = bootstrap(anywhere().deny("127.0.0.0/8").build(),
                resolver(Map.of("innocent.example", listener.address()))).start();
        String internal = forward("innocent.example:80");
        String unknown = forward("unknown.example:80");
        assertEquals("502", status(unknown));
        assertEquals(withoutDate(unknown), withoutDate(internal), "the same answer");
        assertEquals(withoutDate(connect("unknown.example:443")), withoutDate(connect("innocent.example:443")));
        assertNoConnection(listener);
        assertEquals(2, denied(proxy, "own_platform"), "the stats keep the real reason");
        // an IP literal in the block, or a listed name, are told what they are
        assertEquals("403", status(forward("127.0.0.1:" + listener.port())));
    }

    @Test
    void permitAllAndEveryAllowanceLoseToTheDenylist() throws Exception {
        Listener listener = new Listener();
        // permitAll
        proxy = bootstrap(anywhere().denyHost("api.platform.example").deny("127.0.0.0/8").build(),
                resolver(Map.of("api.platform.example", listener.address(), "other.example", listener.address()))).start();
        assertEquals("403", status(forward("api.platform.example:80")));
        assertNotEquals("403", status(forward("other.example:80")), "unlisted names are still permitted");
        assertEquals("502", status(forward("other.example:80")), "... but this one resolves into the listed block");
        assertNoConnection(listener);
        proxy.abort();
        // allowances
        proxy = bootstrap(DestinationPolicy.builder().allow("127.0.0.0/8").allowHost("*.platform.example").connectAnyPort(true)
                .connectIpLiterals(true).denyHost("api.platform.example").deny("127.0.0.2/32").build(),
                resolver(Map.of("api.platform.example", listener.address(), "db.platform.example", listener.address(),
                        "elsewhere.example", new InetSocketAddress(java.net.InetAddress.getByName("127.0.0.2"), listener.port())))).start();
        assertEquals("403", status(forward("api.platform.example:80")), "the listed name, though allowed by a wildcard");
        assertEquals("403", status(forward("127.0.0.2:80")), "the listed address, though in an allowed block");
        assertEquals("502", status(forward("elsewhere.example:80")), "resolved into the listed address");
        assertNoConnection(listener);
        assertNotEquals("403", status(forward("db.platform.example:80")), "an allowed name that is not listed");
    }

    @Test
    void aConfiguredUpstreamOnTheDenylistIsExemptOnlyAsConfigured() throws Exception {
        HttpServer origin = TestSupport.origin(TestSupport.fixed(200, "backend"));
        closeables.add(() -> origin.stop(0));
        int port = origin.getAddress().getPort();
        DestinationPolicy policy = DestinationPolicy.builder().deny("127.0.0.0/8").denyHost("api.platform.example").build();
        // a reverse proxy to the listed address, and to the listed name: the operator named them
        proxy = MicroProxy.bootstrap().withPort(0).withDestinationPolicy(policy).withReverseProxy("http://127.0.0.1:" + port).start();
        String viaLiteral = exchange("GET /x HTTP/1.1\r\nHost: proxy.test\r\nConnection: close\r\n\r\n");
        assertEquals("200", status(viaLiteral), viaLiteral);
        assertTrue(viaLiteral.contains("backend"));
        proxy.abort();
        proxy = MicroProxy.bootstrap().withPort(0).withDestinationPolicy(policy)
                .withServerResolver(resolver(Map.of("api.platform.example", new InetSocketAddress(TestSupport.LOOPBACK, port))))
                .withReverseProxy("http://api.platform.example:" + port).start();
        String viaName = exchange("GET /x HTTP/1.1\r\nHost: proxy.test\r\nConnection: close\r\n\r\n");
        assertEquals("200", status(viaName), viaName);
        proxy.abort();
        // ... while a forward proxy with the same list has no such exemption
        proxy = MicroProxy.bootstrap().withPort(0).withDestinationPolicy(policy).start();
        assertEquals("403", status(forward("127.0.0.1:" + port)));
        assertEquals("403", status(forward("api.platform.example:" + port)));
    }

    // ---- CONNECT: ports ------------------------------------------------------------------------

    @Test
    void connectToAPortOtherThan443IsForbiddenByDefault() throws Exception {
        Listener listener = new Listener();
        proxy = bootstrap(permitted().build(), everything(listener.address())).start();
        for (int port : List.of(80, 8080, 8443, 444, 442, 65535, 1)) {
            String response = connect("service.example:" + port);
            assertEquals("403", status(response), port + ": " + response);
            assertTrue(response.contains("Forbidden"), response);
        }
        assertEquals(List.of(), lookups, "refused before it is resolved");
        assertNoConnection(listener);
        assertEquals(7, denied(proxy, "connect_port"));
        assertEquals("200", status(connect("service.example:443")));
        TestSupport.eventually("the tunnel reached the listener", () -> listener.accepted.get() == 1);
        assertEquals(7, value(proxy.getStats(), "destination.denied"));
    }

    @Test
    void connectPortOpensThatPortAndARangeOpensItsPortsAndNoOthers() throws Exception {
        Listener listener = new Listener();
        proxy = bootstrap(permitted().connectPort(8443).connectPorts("9000-9002").build(), everything(listener.address())).start();
        for (int port : List.of(443, 8443, 9000, 9001, 9002)) {
            assertEquals("200", status(connect("service.example:" + port)), "" + port);
        }
        for (int port : List.of(80, 8444, 8999, 9003)) {
            assertEquals("403", status(connect("service.example:" + port)), "" + port);
        }
        assertEquals(4, denied(proxy, "connect_port"));
        // connectAnyPort
        proxy.abort();
        proxy = bootstrap(permitted().connectAnyPort(true).build(), everything(listener.address())).start();
        for (int port : List.of(1, 80, 8080, 65535)) assertEquals("200", status(connect("service.example:" + port)), "" + port);
        assertEquals(0, denied(proxy, "connect_port"));
    }

    @Test
    void thePortRuleIsForTunnelsAndNotForForwardRequests() throws Exception {
        HttpServer origin = TestSupport.origin(TestSupport.fixed(200, "from-origin"));
        closeables.add(() -> origin.stop(0));
        InetSocketAddress at = new InetSocketAddress(TestSupport.LOOPBACK, origin.getAddress().getPort());
        proxy = bootstrap(permitted().build(), everything(at)).start();
        // absolute-form requests to any port, and to an IP literal, are the destination policy's alone
        for (String authority : List.of("service.example:8080", "service.example:80", "service.example", "203.0.113.7:8080",
                "203.0.113.7", "[2001:db8::1]:9000")) {
            String response = forward(authority);
            assertEquals("200", status(response), authority + ": " + response);
            assertTrue(response.contains("from-origin"), response);
        }
        assertEquals(0, denied(proxy, "connect_port") + denied(proxy, "connect_ip_literal"));
        assertEquals("403", status(connect("service.example:8080")));
    }

    // ---- CONNECT: IP literals --------------------------------------------------------------------

    @Test
    void connectToAnIpLiteralIsForbiddenByDefaultAndAllowedByTheFlag() throws Exception {
        Listener listener = new Listener();
        // (the resolver stands in for the network: 203.0.113.7 is a documentation address, nothing is ever sent to it)
        proxy = bootstrap(permitted().build(), everything(listener.address())).start();
        for (String literal : List.of("203.0.113.7:443", "[2001:db8::1]:443", "[::ffff:203.0.113.7]:443", "2130706433:443",
                "0x7f.1:443", "127.1:443", "8.8.8.8:443")) {
            String response = connect(literal);
            assertEquals("403", status(response), literal + ": " + response);
        }
        assertEquals(List.of(), lookups);
        assertNoConnection(listener);
        assertEquals(7, denied(proxy, "connect_ip_literal"));
        assertEquals("200", status(connect("service.example:443")), "a name is not an IP literal");
        proxy.abort();

        lookups.clear();
        proxy = bootstrap(permitted().connectIpLiterals(true).build(), everything(listener.address())).start();
        assertEquals("200", status(connect("203.0.113.7:443")));
        assertTrue(lookups.contains("203.0.113.7"), lookups.toString());
        TestSupport.eventually("the tunnel reached the listener", () -> listener.accepted.get() >= 1);
        // (the port rule is another one: 203.0.113.7:8443 is still refused)
        assertEquals("403", status(connect("203.0.113.7:8443")));
        assertEquals(1, denied(proxy, "connect_port"));
    }

    @Test
    void anAddressAllowanceThatCoversTheLiteralAllowsItAndOnlyIt() throws Exception {
        Listener listener = new Listener();
        proxy = bootstrap(DestinationPolicy.builder().allow("203.0.113.0/24", "127.0.0.0/8").build(), everything(listener.address()))
                .start();
        assertEquals("200", status(connect("203.0.113.7:443")), "covered by --allow-internal 203.0.113.0/24");
        assertEquals("200", status(connect("[::ffff:203.0.113.8]:443")), "an IPv6 form of a covered address");
        String uncovered = connect("203.0.114.7:443");
        assertEquals("403", status(uncovered), uncovered);
        assertEquals("403", status(connect("8.8.8.8:443")));
        assertEquals(2, denied(proxy, "connect_ip_literal"));
        // a host allowance is none for a literal
        proxy.abort();
        proxy = bootstrap(DestinationPolicy.builder().allowHost("*.example").allow("127.0.0.0/8").build(), everything(listener.address())).start();
        assertEquals("403", status(connect("203.0.113.7:443")));
    }

    // ---- SOCKS ---------------------------------------------------------------------------------

    private int socks(int type, byte[] host, int port) throws IOException {
        try (Socket s = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            s.setSoTimeout(10_000);
            s.getOutputStream().write(new byte[] {5, 1, 0});
            s.getInputStream().readNBytes(2);
            int length = type == 3 ? host.length + 1 : host.length;
            byte[] request = new byte[6 + length];
            request[0] = 5;
            request[1] = 1;
            request[3] = (byte) type;
            int at = 4;
            if (type == 3) request[at++] = (byte) host.length;
            System.arraycopy(host, 0, request, at, host.length);
            request[at + host.length] = (byte) (port >> 8);
            request[at + host.length + 1] = (byte) port;
            s.getOutputStream().write(request);
            return s.getInputStream().readNBytes(10)[1];
        }
    }

    private int socksName(String name, int port) throws IOException {
        return socks(3, name.getBytes(StandardCharsets.US_ASCII), port);
    }

    @Test
    void socksConnectFollowsTheSamePortAndIpLiteralRules() throws Exception {
        Listener listener = new Listener();
        proxy = bootstrap(permitted().build(), everything(listener.address())).withSocksServer(true).start();
        assertEquals(0, socksName("service.example", 443));
        assertEquals(2, socksName("service.example", 8443), "connection not allowed by ruleset");
        assertEquals(2, socks(1, new byte[] {(byte) 203, 0, 113, 7}, 443), "an IPv4 literal");
        assertEquals(2, socks(4, new byte[16], 443), "an IPv6 literal");
        assertEquals(1, denied(proxy, "connect_port") - 0);
        assertEquals(2, denied(proxy, "connect_ip_literal"));
        proxy.abort();

        proxy = bootstrap(permitted().connectPort(8443).connectIpLiterals(true).build(), everything(listener.address()))
                .withSocksServer(true).start();
        assertEquals(0, socksName("service.example", 8443));
        assertEquals(0, socks(1, new byte[] {(byte) 203, 0, 113, 7}, 443));
        assertEquals(2, socksName("service.example", 8444));
    }

    // ---- CONNECT-UDP (MASQUE) ----------------------------------------------------------------------

    private int masqueStatus(String host, int port) throws IOException {
        try (H2StreamClient c = H2StreamClient.cleartext(proxy.getListenAddress(), "localhost:" + proxy.getListenAddress().getPort())) {
            H2StreamClient.Stream flow = c.open(c.connectUdp("/.well-known/masque/udp/" + host + "/" + port + "/"), false);
            return flow.status();
        }
    }

    @Test
    void connectUdpHasItsOwnPortSetThatDefaultsTo443AndTheSameIpLiteralRule() throws Exception {
        try (DatagramSocket udp = new DatagramSocket(0, TestSupport.LOOPBACK)) {
            InetSocketAddress target = new InetSocketAddress(TestSupport.LOOPBACK, udp.getLocalPort());
            proxy = bootstrap(permitted().connectPort(5353).connectAnyPort(false).build(), everything(target))
                    .withHttp2Cleartext(true).withConnectUdp(true).start();
            assertEquals(200, masqueStatus("service.example", 443));
            assertEquals(403, masqueStatus("service.example", 5353), "the TCP port set does not open UDP ports");
            assertEquals(403, masqueStatus("service.example", 3478));
            assertEquals(403, masqueStatus("203.0.113.7", 443), "an IP literal");
            assertEquals(2, denied(proxy, "connect_port"));
            assertEquals(1, denied(proxy, "connect_ip_literal"));
            proxy.abort();

            proxy = bootstrap(permitted().connectUdpPort(3478).connectUdpPorts("10000-10001").connectIpLiterals(true).build(),
                    everything(target)).withHttp2Cleartext(true).withConnectUdp(true).start();
            assertEquals(200, masqueStatus("service.example", 3478));
            assertEquals(200, masqueStatus("service.example", 10001));
            assertEquals(200, masqueStatus("203.0.113.7", 443));
            assertEquals(403, masqueStatus("service.example", 10002));
            assertEquals(403, masqueStatus("service.example", 5353));
            proxy.abort();

            proxy = bootstrap(permitted().connectUdpAnyPort(true).build(), everything(target)).withHttp2Cleartext(true).withConnectUdp(true)
                    .start();
            assertEquals(200, masqueStatus("service.example", 1));
            assertEquals(0, denied(proxy, "connect_port"));
        }
    }

    @Test
    void aDenylistedNameOrAddressIsRefusedForConnectUdpToo() throws Exception {
        try (DatagramSocket udp = new DatagramSocket(0, TestSupport.LOOPBACK)) {
            InetSocketAddress target = new InetSocketAddress(TestSupport.LOOPBACK, udp.getLocalPort());
            proxy = bootstrap(anywhere().denyHost("auth.platform.example").deny("127.0.0.0/8").build(),
                    resolver(Map.of("auth.platform.example", target, "innocent.example", target))).withHttp2Cleartext(true)
                    .withConnectUdp(true).start();
            assertEquals(403, masqueStatus("auth.platform.example", 443));
            assertEquals(403, masqueStatus("127.0.0.1", 443));
            assertEquals(502, masqueStatus("innocent.example", 443), "resolved into the listed block: an unknown name's answer");
            assertEquals(List.of("innocent.example"), lookups);
        }
    }

    // ---- no client-controlled destination ----------------------------------------------------------

    private static final List<String> OVERRIDES = List.of("X-Forwarded-Host: b.example", "X-Forwarded-Host: b.example:8080",
            "X-Original-URL: http://b.example/x", "X-Original-URL: /x", "X-Rewrite-URL: http://b.example/x", "X-Rewrite-URL: //b.example/x",
            "X-Host: b.example", "X-Forwarded-Server: b.example", "X-HTTP-Host-Override: b.example", "X-Forwarded-Uri: http://b.example/x",
            "Forwarded: for=192.0.2.1;host=b.example;proto=http", "X-Forwarded-For: 127.0.0.1", "X-Real-IP: 10.0.0.1",
            "X-Forwarded-Port: 9", "X-Forwarded-Proto: https", "X-Forwarded-Scheme: https", "Destination: http://b.example/x",
            "Origin: http://b.example", "Referer: http://b.example/", "Via: 1.1 b.example", "Proxy-Connection: b.example",
            "Forwarded: host=\"b.example\"", "X-Proxy-Url: http://b.example/x", "Location: http://b.example/x",
            "Host: b.example", "X-Forwarded-Host: auth.platform.example");

    @Test
    void noHeaderMovesAForwardRequestAwayFromItsRequestTarget() throws Exception {
        HttpServer a = TestSupport.origin(TestSupport.fixed(200, "this-is-a"));
        HttpServer b = TestSupport.origin(TestSupport.fixed(200, "this-is-b"));
        closeables.add(() -> a.stop(0));
        closeables.add(() -> b.stop(0));
        proxy = bootstrap(permitted().denyHost("auth.platform.example").build(), resolver(Map.of(
                "a.example", new InetSocketAddress(TestSupport.LOOPBACK, a.getAddress().getPort()),
                "b.example", new InetSocketAddress(TestSupport.LOOPBACK, b.getAddress().getPort()),
                "auth.platform.example", new InetSocketAddress(TestSupport.LOOPBACK, b.getAddress().getPort())))).start();
        for (String header : OVERRIDES) {
            String hostLine = header.startsWith("Host:") ? "" : "Host: a.example:8080\r\n";
            // (a client's second Host would be a bad request: the header that replaces it is the one tried instead)
            String response = exchange("GET http://a.example:8080/x HTTP/1.1\r\n" + (header.startsWith("Host:") ? header + "\r\n" : hostLine
                    + header + "\r\n") + "Connection: close\r\n\r\n");
            assertEquals("200", status(response), header + ": " + response);
            assertTrue(response.contains("this-is-a") && !response.contains("this-is-b"), header + ": " + response);
        }
        assertEquals(java.util.Set.of("a.example"), new java.util.HashSet<>(lookups), "no other name was even looked up: " + lookups);
        assertEquals(0, value(proxy.getStats(), "destination.denied"));
        // origin-form requests are no proxy requests, whatever else they say
        lookups.clear();
        String originForm = exchange("GET /x HTTP/1.1\r\nHost: a.example\r\nX-Forwarded-Host: a.example\r\nX-Original-URL: http://a.example/\r\n"
                + "Connection: close\r\n\r\n");
        assertEquals("400", status(originForm), originForm);
        assertEquals(List.of(), lookups);
    }

    @Test
    void noHeaderMovesATunnelAwayFromItsConnectAuthority() throws Exception {
        HttpServer a = TestSupport.origin(TestSupport.fixed(200, "this-is-a"));
        HttpServer b = TestSupport.origin(TestSupport.fixed(200, "this-is-b"));
        closeables.add(() -> a.stop(0));
        closeables.add(() -> b.stop(0));
        proxy = bootstrap(permitted().build(), resolver(Map.of(
                "a.example", new InetSocketAddress(TestSupport.LOOPBACK, a.getAddress().getPort()),
                "b.example", new InetSocketAddress(TestSupport.LOOPBACK, b.getAddress().getPort())))).start();
        for (String header : OVERRIDES) {
            String hostLine = header.startsWith("Host:") ? header : "Host: a.example:443";
            String extra = header.startsWith("Host:") ? "" : header + "\r\n";
            try (Socket s = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
                s.setSoTimeout(10_000);
                TestSupport.write(s.getOutputStream(), "CONNECT a.example:443 HTTP/1.1\r\n" + hostLine + "\r\n" + extra + "\r\n");
                String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
                assertTrue(head.startsWith("HTTP/1.1 200"), header + ": " + head);
                TestSupport.write(s.getOutputStream(), "GET /x HTTP/1.1\r\nHost: b.example\r\nConnection: close\r\n\r\n");
                String body = new String(s.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
                assertTrue(body.contains("this-is-a") && !body.contains("this-is-b"), header + ": " + body);
            }
        }
        assertEquals(java.util.Set.of("a.example"), new java.util.HashSet<>(lookups), lookups.toString());
        assertFalse(lookups.contains("b.example"));
    }

    @Test
    void insideAnInterceptedSessionNeitherAHostNorAnyHeaderMovesTheDestination() throws Exception {
        CertificateAuthority originCa = CertificateAuthority.generate("override-origin-ca");
        CertificateAuthority proxyCa = CertificateAuthority.generate("override-proxy-ca");
        com.sun.net.httpserver.HttpsServer a = TestSupport.httpsOrigin(originCa.serverContext("a.example"), TestSupport.fixed(200, "secure-a"));
        HttpServer b = TestSupport.origin(TestSupport.fixed(200, "this-is-b"));
        closeables.add(() -> a.stop(0));
        closeables.add(() -> b.stop(0));
        proxy = bootstrap(permitted().build(), resolver(Map.of(
                "a.example", new InetSocketAddress(TestSupport.LOOPBACK, a.getAddress().getPort()),
                "b.example", new InetSocketAddress(TestSupport.LOOPBACK, b.getAddress().getPort()))))
                .withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, originCa.clientContext())).start();
        SSLSocketFactory tls = proxyCa.clientContext().getSocketFactory();
        List<String> requests = List.of(
                "GET /x HTTP/1.1\r\nHost: b.example\r\nConnection: close\r\n\r\n",
                "GET /x HTTP/1.1\r\nHost: b.example:8080\r\nX-Forwarded-Host: b.example\r\nX-Original-URL: http://b.example/x\r\n"
                        + "X-Rewrite-URL: http://b.example/x\r\nConnection: close\r\n\r\n",
                "GET http://b.example/x HTTP/1.1\r\nHost: b.example\r\nConnection: close\r\n\r\n");
        for (String request : requests) {
            try (Socket raw = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
                raw.setSoTimeout(10_000);
                TestSupport.write(raw.getOutputStream(), "CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n\r\n");
                String head = TestSupport.readUntil(raw.getInputStream(), "\r\n\r\n");
                assertTrue(head.startsWith("HTTP/1.1 200"), head);
                try (SSLSocket session = (SSLSocket) tls.createSocket(raw, "a.example", 443, true)) {
                    session.startHandshake();
                    TestSupport.write(session.getOutputStream(), request);
                    String response = new String(session.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
                    if (request.startsWith("GET /")) {
                        // A Host for another origin is refused (421), never forwarded to a.example and never resolved.
                        assertTrue(response.startsWith("HTTP/1.1 421") && !response.contains("this-is-b"), request + " -> " + response);
                    } else {
                        // An absolute URI is a proxy request for the session's server: it stays there.
                        assertTrue(response.contains("secure-a") && !response.contains("this-is-b"), request + " -> " + response);
                    }
                }
            }
        }
        assertEquals(java.util.Set.of("a.example"), new java.util.HashSet<>(lookups), lookups.toString());
    }
}
