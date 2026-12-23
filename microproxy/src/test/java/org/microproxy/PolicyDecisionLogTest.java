package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.microproxy.extras.ActivityLogger;
import org.microproxy.extras.LogFormat;
import org.microproxy.impl.DecisionLogProbe;

/**
 * Every policy decision is one {@code key=value} line, with the reason, the client and the resolved
 * upstream: destinations denied by address or by name, {@code CONNECT} ports and literals, failed
 * authentication, the loop guard, and (at DEBUG) the connections the policy let through. Each
 * denial is counted under the same reason, and the access log has the resolved upstream.
 */
class PolicyDecisionLogTest {

    private HttpServer origin;
    private HttpProxyServer proxy;
    private int port;

    @BeforeEach
    void startOrigin() {
        origin = TestSupport.origin(TestSupport.echo());
        port = origin.getAddress().getPort();
    }

    @AfterEach
    void tearDown() {
        if (proxy != null) proxy.abort();
        origin.stop(0);
    }

    private HttpProxyServerBootstrap defaults() {
        // The proxy's own defaults: internal destinations denied, CONNECT to 443 only.
        return MicroProxy.bootstrap().withPort(0).withMetrics(true);
    }

    private long stat(String name) {
        return MetricsAssertions.value(proxy.getStats(), name);
    }

    private String send(String request) throws Exception {
        return TestSupport.rawExchange(proxy.getListenAddress(), request);
    }

    private static String get(String url, String... headers) {
        StringBuilder b = new StringBuilder("GET ").append(url).append(" HTTP/1.1\r\nHost: x\r\nConnection: close\r\n");
        for (String h : headers) b.append(h).append("\r\n");
        return b.append("\r\n").toString();
    }

    private static String basic(String user, String password) {
        return "Proxy-Authorization: Basic "
                + Base64.getEncoder().encodeToString((user + ":" + password).getBytes(StandardCharsets.UTF_8));
    }

    // --- destinations ------------------------------------------------------------------------

    @Test
    void aDeniedAddressIsOneLineWithTheReasonTheClientAndTheAddress() throws Exception {
        proxy = defaults().start();
        try (PolicyLines lines = new PolicyLines(false)) {
            String answer = send(get("http://127.0.0.1:" + port + "/"));
            assertTrue(answer.startsWith("HTTP/1.1 403"), answer);
            assertEquals(1, lines.all().size(), lines.all().toString());
            Map<String, String> f = PolicyLines.fields(lines.all().getFirst());
            assertEquals("denied", f.get("decision"));
            assertEquals("destination", f.get("kind"));
            assertEquals("loopback", f.get("reason"));
            assertEquals("127.0.0.1:" + port, f.get("upstream"));
            assertEquals("127.0.0.1", f.get("host"));
            assertTrue(f.get("client").startsWith("127.0.0.1:"), f.toString());
        }
        assertEquals(1, stat("destination.denied.loopback"));
        assertEquals(1, stat("destination.denied"));
    }

    @Test
    void aNameThatResolvedToADeniedAddressIsOneLineWithTheResolvedAddress() throws Exception {
        proxy = defaults().withServerResolver((host, p) -> new InetSocketAddress(InetAddress.getByAddress(new byte[] {10, 1, 2, 3}), p))
                .start();
        try (PolicyLines lines = new PolicyLines(false)) {
            String answer = send(get("http://rebind.example:" + port + "/"));
            // answered as a name that did not resolve (the answer says nothing of why)
            assertTrue(answer.startsWith("HTTP/1.1 502"), answer);
            assertEquals(1, lines.all().size(), lines.all().toString());
            Map<String, String> f = PolicyLines.fields(lines.all().getFirst());
            assertEquals("private_network", f.get("reason"));
            assertEquals("rebind.example", f.get("host"));
            assertEquals("10.1.2.3:" + port, f.get("upstream"));
        }
        assertEquals(1, stat("destination.denied.private_network"));
    }

    @Test
    void aReservedNameIsOneLineWithoutAnAddress() throws Exception {
        proxy = defaults().start();
        try (PolicyLines lines = new PolicyLines(false)) {
            assertTrue(send(get("http://localhost:" + port + "/")).startsWith("HTTP/1.1 403"));
            assertEquals(1, lines.with("reason=reserved_name", "kind=destination", "host=localhost").size(), lines.all().toString());
            assertEquals(1, lines.all().size());
            assertEquals(null, PolicyLines.fields(lines.all().getFirst()).get("upstream"));
        }
    }

    @Test
    void aConnectToAnotherPortAndToALiteralAreOneLineEach() throws Exception {
        proxy = defaults().start();
        try (PolicyLines lines = new PolicyLines(false)) {
            try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
                assertEquals(403, RawProxyClient.connect(s, "example.com:8080").status());
            }
            try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
                assertEquals(403, RawProxyClient.connect(s, "203.0.113.7:443").status());
            }
            assertEquals(2, lines.all().size(), lines.all().toString());
            assertEquals(1, lines.with("reason=connect_port", "kind=destination", "host=example.com", "port=8080").size());
            assertEquals(1, lines.with("reason=connect_ip_literal", "kind=destination", "host=203.0.113.7", "port=443").size());
            assertTrue(lines.all().stream().allMatch(l -> PolicyLines.fields(l).get("client").startsWith("127.0.0.1:")));
        }
        assertEquals(1, stat("destination.denied.connect_port"));
        assertEquals(1, stat("destination.denied.connect_ip_literal"));
    }

    @Test
    void aConnectionThePolicyLetThroughIsOneDebugLineWithTheResolvedAddress() throws Exception {
        proxy = defaults().withDestinationPolicy(DestinationPolicy.builder().allow("127.0.0.1/32").build()).start();
        try (PolicyLines lines = new PolicyLines(true)) {
            String answer = send(get("http://127.0.0.1:" + port + "/ok"));
            assertTrue(answer.startsWith("HTTP/1.1 200"), answer);
            assertEquals(1, lines.all().size(), lines.all().toString());
            Map<String, String> f = PolicyLines.fields(lines.all().getFirst());
            assertEquals("allowed", f.get("decision"));
            assertEquals("allowed_by_cidr", f.get("reason"));
            assertEquals("127.0.0.1:" + port, f.get("upstream"));
        }
        // At the default level the connection is not logged: the access log is its record.
        try (PolicyLines lines = new PolicyLines(false)) {
            assertTrue(send(get("http://127.0.0.1:" + port + "/again")).startsWith("HTTP/1.1 200"));
            assertEquals(List.of(), lines.all());
        }
        assertEquals(2, stat("destination.allowed_by_operator"));
    }

    // --- authentication ----------------------------------------------------------------------

    @Test
    void failedAuthenticationIsOneLineWithTheKindOfFailure() throws Exception {
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true)
                .withProxyAuthenticator(new ProxyAuthenticator() {
                    @Override
                    public boolean authenticate(String userName, String password) {
                        return "alice".equals(userName) && "secret".equals(password);
                    }
                }).start();
        try (PolicyLines lines = new PolicyLines(false)) {
            assertTrue(send(get("http://127.0.0.1:" + port + "/")).startsWith("HTTP/1.1 407"));
            assertTrue(send(get("http://127.0.0.1:" + port + "/", basic("alice", "wrong"))).startsWith("HTTP/1.1 407"));
            assertTrue(send(get("http://127.0.0.1:" + port + "/", basic("alice", "secret"))).startsWith("HTTP/1.1 200"));
            assertEquals(2, lines.all().size(), lines.all().toString());
            assertEquals(1, lines.with("kind=auth", "reason=missing", "decision=denied", "host=127.0.0.1", "port=" + port).size());
            assertEquals(1, lines.with("kind=auth", "reason=rejected", "decision=denied", "host=127.0.0.1", "port=" + port).size());
            assertTrue(lines.all().stream().allMatch(l -> PolicyLines.fields(l).get("client").startsWith("127.0.0.1:")));
        }
        assertEquals(2, stat("auth.failures"));
        assertEquals(1, stat("auth.failures.missing"));
        assertEquals(1, stat("auth.failures.rejected"));
    }

    @Test
    void aConnectIsLoggedByItsTargetNotItsHost() throws Exception {
        proxy = TestBootstrap.bootstrap().withPort(0).withProxyAlias("loopy")
                .withProxyAuthenticator((user, password) -> "secret".equals(password)).start();
        String fields = " HTTP/1.1\r\nHost: b.example:81\r\nConnection: close\r\n";
        try (PolicyLines lines = new PolicyLines(false)) {
            assertTrue(send("CONNECT a.example:444" + fields + "\r\n").startsWith("HTTP/1.1 407"));
            assertEquals(1, lines.with("kind=auth", "host=a.example", "port=444").size(), lines.all().toString());
            assertTrue(send("CONNECT a.example:444" + fields + basic("alice", "secret") + "\r\nVia: 1.1 loopy\r\n\r\n")
                    .startsWith("HTTP/1.1 508"));
            assertEquals(1, lines.with("kind=loop", "host=a.example", "port=444").size(), lines.all().toString());
        }
    }

    @Test
    void aRequestInOriginFormIsRefusedAsALoopAndLogged() throws Exception {
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).start();
        try (PolicyLines lines = new PolicyLines(false)) {
            String answer = send("GET /somewhere HTTP/1.1\r\nHost: " + proxy.getListenAddress().getHostString() + ":"
                    + proxy.getListenAddress().getPort() + "\r\nConnection: close\r\n\r\n");
            assertTrue(answer.startsWith("HTTP/1.1 400"), answer);
            assertEquals(1, lines.with("kind=loop", "reason=origin_form", "decision=denied").size(), lines.all().toString());
            assertEquals(1, lines.all().size());
        }
    }

    // --- what the proxy does not forward ------------------------------------------------------

    @Test
    void aViaLoopATraceAndABadMaxForwardsAreOneLineEach() throws Exception {
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).withProxyAlias("loopy").start();
        String target = "http://127.0.0.1:" + port + "/";
        try (PolicyLines lines = new PolicyLines(false)) {
            assertTrue(send(get(target, "Via: 1.1 loopy")).startsWith("HTTP/1.1 508"));
            assertTrue(send("TRACE " + target + " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").startsWith("HTTP/1.1 405"));
            assertTrue(send("OPTIONS " + target + " HTTP/1.1\r\nHost: x\r\nMax-Forwards: x\r\nConnection: close\r\n\r\n")
                    .startsWith("HTTP/1.1 400"));
            // a refusal is not a request that is merely answered here, nor one that goes on
            assertTrue(send("OPTIONS " + target + " HTTP/1.1\r\nHost: x\r\nMax-Forwards: 0\r\nConnection: close\r\n\r\n")
                    .startsWith("HTTP/1.1 200"));
            assertEquals(3, lines.all().size(), lines.all().toString());
            assertEquals(1, lines.with("decision=denied", "kind=loop", "reason=via", "host=127.0.0.1", "port=" + port, "method=GET").size());
            assertEquals(1, lines.with("decision=denied", "kind=trace", "reason=not_allowed", "host=127.0.0.1", "method=TRACE").size());
            assertEquals(1, lines.with("decision=denied", "kind=loop", "reason=invalid_max_forwards", "method=OPTIONS").size());
            assertTrue(lines.all().stream().allMatch(l -> PolicyLines.fields(l).get("client").startsWith("127.0.0.1:")));
        }
    }

    // --- the access log ----------------------------------------------------------------------

    @Test
    void theAccessLogHasTheResolvedUpstreamAndTheClientTheProxyActsOn() throws Exception {
        List<String> access = new CopyOnWriteArrayList<>();
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true)
                .plusActivityTracker(ActivityLogger.builder().format(LogFormat.envoy(
                        "%REQ(:METHOD)% %RESPONSE_CODE% up=%UPSTREAM_REMOTE_ADDRESS% client=%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%"
                                + " direct=%DOWNSTREAM_DIRECT_REMOTE_ADDRESS_WITHOUT_PORT%"))
                        .sink(access::add).build())
                .withTrustedProxies("127.0.0.1")
                .start();
        assertTrue(send(get("http://localhost:" + port + "/", "X-Forwarded-For: 203.0.113.9")).startsWith("HTTP/1.1 200"));
        TestSupport.eventually("an access log line", () -> !access.isEmpty());
        // The name was resolved by the proxy: the line has the address it connected to, and the client is the hop's claim.
        assertEquals("GET 200 up=127.0.0.1:" + port + " client=203.0.113.9 direct=127.0.0.1", access.getFirst().strip());
    }

    @Test
    void everyRequestOnAReusedConnectionHasTheUpstreamToo() throws Exception {
        List<String> access = new CopyOnWriteArrayList<>();
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true)
                .plusActivityTracker(ActivityLogger.builder().format(LogFormat.envoy(
                        "%REQ(:METHOD)% %RESPONSE_CODE% up=%UPSTREAM_REMOTE_ADDRESS%")).sink(access::add).build())
                .start();
        java.net.http.HttpClient client = TestSupport.client(proxy);
        for (int i = 0; i < 4; i++) assertEquals(200, TestSupport.get(client, TestSupport.url(origin, "/" + i)).statusCode());
        // and over one client connection, several requests, the server's connection pooled between them
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            for (int i = 0; i < 3; i++) {
                assertEquals(200, RawProxyClient.exchange(s, "GET http://127.0.0.1:" + port + "/k" + i
                        + " HTTP/1.1\r\nHost: x\r\n\r\n").status());
            }
        }
        TestSupport.eventually("seven access log lines", () -> access.size() == 7);
        for (String line : access) assertEquals("GET 200 up=127.0.0.1:" + port, line.strip());
    }

    @Test
    void theAccessLogHasTheUpstreamOfATunnelAndNoneForARefusedRequest() throws Exception {
        List<String> access = new CopyOnWriteArrayList<>();
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true)
                .withDestinationPolicy(TestBootstrap.policy().toBuilder().permitAll(false).allow("127.0.0.1/32").deny("127.0.0.2").build())
                .plusActivityTracker(ActivityLogger.builder().format(LogFormat.envoy(
                        "%REQ(:METHOD)% %RESPONSE_CODE% up=%UPSTREAM_REMOTE_ADDRESS%")).sink(access::add).build())
                .start();
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            assertEquals(200, RawProxyClient.connect(s, "127.0.0.1:" + port).status());
        }
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            assertEquals(403, RawProxyClient.connect(s, "127.0.0.2:" + port).status());
        }
        TestSupport.eventually("two access log lines", () -> access.size() == 2);
        List<String> sorted = access.stream().map(String::strip).sorted().toList();
        assertEquals(List.of("CONNECT 200 up=127.0.0.1:" + port, "CONNECT 403 up=-"), sorted);
    }

    // --- the rate limit ----------------------------------------------------------------------

    @Test
    void aBurstFollowedByQuietIsSaidWhenItsWindowEndsNotWhenTheNextDenialComes() {
        long[] now = {0};
        List<Runnable> tasks = new ArrayList<>();
        List<Long> delays = new ArrayList<>();
        try (PolicyLines lines = new PolicyLines(false)) {
            DecisionLogProbe probe = new DecisionLogProbe(() -> now[0], 10, tasks, delays);
            for (int i = 0; i < 25; i++) probe.deny("destination", "loopback", "h" + i);
            assertEquals(10, lines.all().size());
            // one task, for the end of the window, scheduled by the first line that was left out
            assertEquals(List.of(1_000_000_000L), delays);
            // run early (the clock has not got there), it waits for the rest of the window and says nothing
            now[0] = 400_000_000L;
            tasks.get(0).run();
            assertEquals(10, lines.all().size());
            assertEquals(List.of(1_000_000_000L, 600_000_000L), delays);
            // at the end of the window it says how many, though nothing else was denied
            now[0] = 1_000_000_000L;
            tasks.get(1).run();
            assertEquals(11, lines.all().size(), lines.all().toString());
            assertEquals("policy decision=suppressed kind=destination count=15 window=1s", lines.all().get(10));
            // said once: neither a second run nor the next denial says it again
            tasks.get(1).run();
            now[0] = 2_500_000_000L;
            probe.deny("destination", "loopback", "later");
            assertEquals(12, lines.all().size(), lines.all().toString());
            assertTrue(lines.all().get(11).contains("host=later"));
            assertEquals(2, delays.size(), "no more bursts, no more tasks");
        }
    }

    @Test
    void everyValueIsCutAtTheSameLengthQuotedOrNot() {
        try (PolicyLines lines = new PolicyLines(false)) {
            DecisionLogProbe probe = new DecisionLogProbe(System::nanoTime, 10);
            probe.deny("auth", "rejected", "h".repeat(5000), "user", "u".repeat(5000), "method", "M".repeat(5000), "port", "443",
                    "spaced", "a b ".repeat(2000));
            String line = lines.all().getFirst();
            assertTrue(line.length() < 1200, "" + line.length());
            Map<String, String> f = PolicyLines.fields(line);
            for (String key : List.of("host", "user", "method")) assertEquals(200, f.get(key).length(), key);
            assertEquals(200, f.get("spaced").length());
            assertEquals("443", f.get("port"));
        }
    }

    @Test
    void denialsAreRateLimitedPerKindAndSaySoNextTime() {
        long[] now = {0};
        try (PolicyLines lines = new PolicyLines(false)) {
            DecisionLogProbe probe = new DecisionLogProbe(() -> now[0], 10);
            for (int i = 0; i < 25; i++) probe.deny("destination", "loopback", "h" + i);
            // another kind has its own allowance
            probe.deny("auth", "missing", "x");
            assertEquals(11, lines.all().size(), lines.all().toString());
            assertEquals(List.of(10L, 15L), List.of(probe.lines("destination")[0], probe.lines("destination")[1]));
            now[0] += 1_500_000_000L;
            probe.deny("destination", "loopback", "later");
            List<String> all = lines.all();
            assertEquals("policy decision=suppressed kind=destination count=15 window=1s", all.get(11));
            assertTrue(all.get(12).contains("host=later"), all.toString());
            assertEquals(13, all.size());
        }
    }
}
