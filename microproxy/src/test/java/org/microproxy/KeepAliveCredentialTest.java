package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.microproxy.extras.BasicCredentials;

/**
 * One client connection, several requests, several credentials. Each request is served as the
 * credential it carries: a request that carries another {@code Proxy-Authorization} than the one
 * that authenticated the connection is authenticated again, and where a credential is bound, or the
 * peer is a trusted hop that sends the requests of many clients down one connection, every request
 * is, so that a request without credentials is asked for them ({@code 407}) rather than served as
 * the credential of the one before.
 */
class KeepAliveCredentialTest {

    private HttpServer origin;
    private HttpServer other;
    private HttpProxyServer proxy;
    private int port;
    private int otherPort;

    @BeforeEach
    void startOrigins() {
        origin = TestSupport.origin(TestSupport.echo());
        other = TestSupport.origin(TestSupport.fixed(200, "other"));
        port = origin.getAddress().getPort();
        otherPort = other.getAddress().getPort();
    }

    @AfterEach
    void tearDown() {
        if (proxy != null) proxy.abort();
        origin.stop(0);
        other.stop(0);
    }

    private static String basic(String user, String password) {
        return "Proxy-Authorization: Basic " + Base64.getEncoder().encodeToString((user + ":" + password).getBytes(StandardCharsets.UTF_8));
    }

    private int send(Socket s, int toPort, String... headers) throws Exception {
        StringBuilder b = new StringBuilder("GET http://127.0.0.1:" + toPort + "/ HTTP/1.1\r\nHost: x\r\n");
        for (String h : headers) b.append(h).append("\r\n");
        return RawProxyClient.exchange(s, b.append("\r\n").toString()).status();
    }

    private long stat(String name) {
        return MetricsAssertions.value(proxy.getStats(), name);
    }

    /** A request is counted once its exchange is recorded, which may be after the client has read the answer. */
    private void awaitRequests(long bob, long alice) {
        TestSupport.eventually("the credentials' requests counted",
                () -> stat("credential.bob.rq_total") >= bob && stat("credential.alice.rq_total") >= alice);
    }

    @Test
    void aBoundCredentialIsNotServedAsTheCredentialOfTheRequestBeforeIt() throws Exception {
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).withTrustedProxies("127.0.0.1")
                .withProxyAuthenticator(BasicCredentials.parse("t", List.of("alice:pw upstream=127.0.0.1/32 ports=" + port, "bob:pw")))
                .start();
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            assertEquals(200, send(s, otherPort, basic("bob", "pw")));
            // no credentials: asked for them, not served as bob
            assertEquals(407, send(s, otherPort));
            // alice, outside her binding: refused, not served as bob
            assertEquals(403, send(s, otherPort, basic("alice", "pw")));
            // alice, wrong password: refused
            assertEquals(407, send(s, port, basic("alice", "wrong")));
            // alice inside her binding is alice, and then bob again is bob
            assertEquals(200, send(s, port, basic("alice", "pw")));
            assertEquals(200, send(s, otherPort, basic("bob", "pw")));
        }
        awaitRequests(2, 2);
        assertEquals(2, stat("credential.bob.rq_total"));
        assertEquals(2, stat("credential.alice.rq_total"), "the one refused by her binding and the one she was served");
        assertEquals(1, stat("credential.alice.rq_denied"));
        assertEquals(2, stat("auth.failures"));
        assertEquals(1, stat("auth.failures.missing"));
        assertEquals(1, stat("auth.failures.rejected"));
        assertEquals(1, stat("destination.denied.credential_upstream"));
    }

    /**
     * Where every request is authenticated, one refused before its authentication (its path, say)
     * is no one's: neither logged nor counted as the user of the request before it on the connection.
     */
    @Test
    void aRequestRefusedBeforeItsAuthenticationIsNotTheCredentialOfTheRequestBefore() throws Exception {
        List<String> users = new java.util.concurrent.CopyOnWriteArrayList<>();
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).withTrustedProxies("127.0.0.1")
                .withNormalizePath(true)
                .plusActivityTracker(new ActivityTracker() {
                    @Override
                    public void flowEnded(FlowRecord record) {
                        users.add(record.responseCode() + " " + record.context().getClientDetails().getUserName());
                    }
                })
                .withProxyAuthenticator(BasicCredentials.parse("t", List.of("alice:pw", "bob:pw"))).start();
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            assertEquals(200, send(s, port, basic("bob", "pw")));
            assertEquals(400, RawProxyClient.exchange(s, "GET http://127.0.0.1:" + port + "/xyz/.%00../admin HTTP/1.1\r\n"
                    + "Host: x\r\n\r\n").status());
            assertEquals(200, send(s, port, basic("bob", "pw")));
        }
        awaitRequests(2, 0);
        TestSupport.eventually("three records", () -> users.size() == 3);
        assertEquals(List.of("200 bob", "400 null", "200 bob"), users);
        assertEquals(2, stat("credential.bob.rq_total"));
    }

    /**
     * However a request is refused before its authentication (an underscore in a field name, its
     * body's framing, its target, two Hosts, a head that cannot be read, is too large or comes too
     * slowly), it is no one's, read as the record is made or any time after; and the connection,
     * once the refusal is recorded, is its user's again when it ends.
     */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(
            strings = {"underscore", "framing", "target", "host", "malformed", "large", "slow"})
    void aRequestRefusedBeforeItsAuthenticationInAnyWayIsNoOnes(String how) throws Exception {
        List<String> users = new java.util.concurrent.CopyOnWriteArrayList<>();
        List<FlowRecord> records = new java.util.concurrent.CopyOnWriteArrayList<>();
        List<String> disconnected = new java.util.concurrent.CopyOnWriteArrayList<>();
        java.util.concurrent.CountDownLatch gone = new java.util.concurrent.CountDownLatch(1);
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).withTrustedProxies("127.0.0.1")
                .withHeadersWithUnderscoresAction(HeadersWithUnderscoresAction.REJECT_REQUEST)
                .withMaxHeaderSize(4096).withRequestHeadTimeout(java.time.Duration.ofMillis(300))
                .plusActivityTracker(new ActivityTracker() {
                    @Override
                    public void flowEnded(FlowRecord record) {
                        users.add(record.responseCode() + " " + record.context().getClientDetails().getUserName());
                        records.add(record);
                    }

                    @Override
                    public void clientDisconnected(FlowContext flowContext, javax.net.ssl.SSLSession sslSession) {
                        disconnected.add(String.valueOf(flowContext.getClientDetails().getUserName()));
                        gone.countDown();
                    }
                })
                .withProxyAuthenticator(BasicCredentials.parse("t", List.of("alice:pw", "bob:pw"))).start();
        String get = "GET http://127.0.0.1:" + port + "/ HTTP/1.1\r\n";
        String refused = switch (how) {
            case "underscore" -> get + "Host: x\r\nX_Bad: 1\r\n\r\n";
            case "framing" -> get + "Host: x\r\nContent-Length: abc\r\n\r\n";
            case "target" -> "GET ftp://127.0.0.1/ HTTP/1.1\r\nHost: x\r\n\r\n";
            case "malformed" -> get + "Host: x\r\nno colon here\r\n\r\n";
            case "large" -> get + "Host: x\r\nX-Big: " + "a".repeat(8192) + "\r\n\r\n";
            // (The head's end never comes: the head timeout answers.)
            case "slow" -> get + "Host: x\r\n";
            default -> get + "Host: x\r\nHost: y\r\n\r\n";
        };
        int status = switch (how) {
            case "large" -> 431;
            case "slow" -> 408;
            default -> 400;
        };
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            assertEquals(200, send(s, port, basic("bob", "pw")));
            assertEquals(status, RawProxyClient.exchange(s, refused).status());
        }
        assertTrue(gone.await(10, java.util.concurrent.TimeUnit.SECONDS));
        TestSupport.eventually("two records", () -> users.size() == 2);
        assertEquals(List.of("200 bob", status + " null"), users);
        // (Read again once the connection is its user's again: the refusal's record is still no one's.)
        assertEquals(List.of("200 bob", status + " null"), records.stream()
                .map(r -> r.responseCode() + " " + r.context().getClientDetails().getUserName()).toList());
        assertEquals(List.of("bob"), disconnected, "the connection's user once the refusal is recorded");
    }

    /**
     * Where the connection's user carries over to its requests (no binding, no trusted hop, not
     * every request authenticated), a head that cannot be read is refused as the connection's
     * user's, as one refused after its head was read is: what decides is the request, not how
     * far it was read.
     */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"underscore", "malformed", "large", "slow"})
    void whereTheUserCarriesOverAnUnreadableHeadIsTheUsersAsAnyRefusal(String how) throws Exception {
        List<String> users = new java.util.concurrent.CopyOnWriteArrayList<>();
        proxy = TestBootstrap.bootstrap().withPort(0)
                .withHeadersWithUnderscoresAction(HeadersWithUnderscoresAction.REJECT_REQUEST)
                .withMaxHeaderSize(4096).withRequestHeadTimeout(java.time.Duration.ofMillis(300))
                .plusActivityTracker(new ActivityTracker() {
                    @Override
                    public void flowEnded(FlowRecord record) {
                        users.add(record.responseCode() + " " + record.context().getClientDetails().getUserName());
                    }
                })
                .withProxyAuthenticator(BasicCredentials.parse("t", List.of("alice:pw", "bob:pw"))).start();
        String get = "GET http://127.0.0.1:" + port + "/ HTTP/1.1\r\n";
        String refused = switch (how) {
            case "underscore" -> get + "Host: x\r\nX_Bad: 1\r\n\r\n";
            case "malformed" -> get + "Host: x\r\nno colon here\r\n\r\n";
            case "large" -> get + "Host: x\r\nX-Big: " + "a".repeat(8192) + "\r\n\r\n";
            default -> get + "Host: x\r\n";
        };
        int status = switch (how) {
            case "large" -> 431;
            case "slow" -> 408;
            default -> 400;
        };
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            assertEquals(200, send(s, port, basic("bob", "pw")));
            assertEquals(status, RawProxyClient.exchange(s, refused).status());
        }
        TestSupport.eventually("two records", () -> users.size() == 2);
        assertEquals(List.of("200 bob", status + " bob"), users);
    }

    /**
     * Where every request is authenticated, an unreadable head's refusal is no one's from its first
     * byte; the record of the user's request before it keeps the user, and its client address,
     * whatever the connection's next exchanges are; and the refusal's client address is the
     * connection's, its head's forwarding fields unread.
     */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"malformed", "large", "slow"})
    void anUnreadableHeadsRefusalIsNoOnesThroughoutAndLeavesTheRecordBeforeIt(String how) throws Exception {
        List<String> sent = new java.util.concurrent.CopyOnWriteArrayList<>();
        List<FlowRecord> records = new java.util.concurrent.CopyOnWriteArrayList<>();
        List<String> earlierDuringRefusal = new java.util.concurrent.CopyOnWriteArrayList<>();
        proxy = TestBootstrap.bootstrap().withPort(0).withTrustedProxies("127.0.0.1")
                .withMaxHeaderSize(4096).withRequestHeadTimeout(java.time.Duration.ofMillis(300))
                .plusActivityTracker(new ActivityTrackerAdapter() {
                    @Override
                    public void bytesSentToClient(FlowContext flowContext, int numberOfBytes) {
                        sent.add(String.valueOf(flowContext.getClientDetails().getUserName()));
                    }

                    @Override
                    public void flowEnded(FlowRecord record) {
                        if (!records.isEmpty()) {
                            FlowRecord earlier = records.getFirst();
                            earlierDuringRefusal.add(earlier.context().getClientDetails().getUserName() + " "
                                    + earlier.context().getClientAddress().getAddress().getHostAddress());
                        }
                        records.add(record);
                    }
                })
                .withProxyAuthenticator(BasicCredentials.parse("t", List.of("alice:pw", "bob:pw"))).start();
        String get = "GET http://127.0.0.1:" + port + "/ HTTP/1.1\r\n";
        String refused = switch (how) {
            case "malformed" -> get + "Host: x\r\nX-Forwarded-For: 10.0.0.2\r\nno colon here\r\n\r\n";
            case "large" -> get + "Host: x\r\nX-Forwarded-For: 10.0.0.2\r\nX-Big: " + "a".repeat(8192) + "\r\n\r\n";
            default -> get + "Host: x\r\nX-Forwarded-For: 10.0.0.2\r\n";
        };
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            assertEquals(200, send(s, port, basic("bob", "pw"), "X-Forwarded-For: 10.0.0.1"));
            // The user's bytes are counted as they are written, which may be after the client has
            // read them: its record, made once they are all written, comes first.
            TestSupport.eventually("the user's record", () -> records.size() == 1);
            sent.clear();
            RawProxyClient.exchange(s, refused);
        }
        TestSupport.eventually("two records", () -> records.size() == 2);
        assertEquals(List.of("bob 10.0.0.1"), earlierDuringRefusal, "the user's record, read during the refusal's");
        assertEquals("bob", records.get(0).context().getClientDetails().getUserName());
        assertEquals("10.0.0.1", records.get(0).context().getClientAddress().getAddress().getHostAddress());
        assertEquals(null, records.get(1).context().getClientDetails().getUserName());
        assertEquals("127.0.0.1", records.get(1).context().getClientAddress().getAddress().getHostAddress(),
                "the refusal's client address");
        assertTrue(!sent.isEmpty() && sent.stream().allMatch("null"::equals), "the refusal's bytes: " + sent);
    }

    /**
     * An HTTP/2 stream refused before it is served (its head over the field count) is no one's,
     * not the user another stream of the connection authenticated as.
     */
    @Test
    void anHttp2StreamRefusedBeforeItIsServedIsNotAnotherStreamsUser() throws Exception {
        List<String> users = new java.util.concurrent.CopyOnWriteArrayList<>();
        proxy = TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true).withMaxHeadersCount(8)
                .plusActivityTracker(new ActivityTracker() {
                    @Override
                    public void flowEnded(FlowRecord record) {
                        users.add(record.responseCode() + " " + record.context().getClientDetails().getUserName());
                    }
                })
                .withProxyAuthenticator(BasicCredentials.parse("t", List.of("alice:pw", "bob:pw"))).start();
        String credentials = basic("bob", "pw").substring("Proxy-Authorization: ".length());
        try (H2TestClient h2 = H2TestClient.cleartext(proxy.getListenAddress(), "127.0.0.1:" + port).handshake()) {
            h2.get(1, "/", "proxy-authorization", credentials);
            assertEquals(200, h2.response(1).status());
            String[] many = new String[20];
            for (int i = 0; i < many.length; i += 2) {
                many[i] = "x-field-" + i;
                many[i + 1] = "v";
            }
            h2.headers(3, h2.request("GET", "/", many), true);
            assertEquals(431, h2.response(3).status());
        }
        TestSupport.eventually("two records", () -> users.size() == 2);
        // (In either order: the first stream's record may follow the second's answer.)
        assertEquals(java.util.Set.of("200 bob", "431 null"), java.util.Set.copyOf(users));
    }

    /**
     * Two streams of one h2c connection, alice's and bob's, the second accepted while the first
     * is still being served, then a stream refused: each record is its own stream's user, and the
     * refusal no one's.
     */
    @Test
    void interleavedStreamsAreEachTheirOwnUsers() throws Exception {
        java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch arrived = new java.util.concurrent.CountDownLatch(1);
        HttpServer slow = TestSupport.origin(exchange -> {
            arrived.countDown();
            try {
                release.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        List<String> users = new java.util.concurrent.CopyOnWriteArrayList<>();
        try {
            proxy = TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true)
                    .plusActivityTracker(new ActivityTrackerAdapter() {
                        @Override
                        public void flowEnded(FlowRecord record) {
                            users.add(record.responseCode() + " " + record.context().getClientDetails().getUserName());
                        }
                    })
                    .withProxyAuthenticator(BasicCredentials.parse("t", List.of("alice:pw", "bob:pw"))).start();
            String alice = basic("alice", "pw").substring("Proxy-Authorization: ".length());
            String bob = basic("bob", "pw").substring("Proxy-Authorization: ".length());
            String slowAt = "127.0.0.1:" + slow.getAddress().getPort();
            try (H2TestClient h2 = H2TestClient.cleartext(proxy.getListenAddress(), slowAt).handshake()) {
                h2.get(1, "/", "proxy-authorization", alice);
                // Alice's stream, authenticated, is at the origin when bob's is.
                assertTrue(arrived.await(30, java.util.concurrent.TimeUnit.SECONDS), "alice's request at the origin");
                h2.headers(3, List.of(new io.github.mahmoudimus.http2.HeaderField(":method", "GET"),
                        new io.github.mahmoudimus.http2.HeaderField(":scheme", "http"),
                        new io.github.mahmoudimus.http2.HeaderField(":authority", "127.0.0.1:" + port),
                        new io.github.mahmoudimus.http2.HeaderField(":path", "/"),
                        new io.github.mahmoudimus.http2.HeaderField("proxy-authorization", bob)), true);
                assertEquals(200, h2.response(3).status());
                TestSupport.eventually("bob's record", () -> users.size() == 1);
                release.countDown();
                assertEquals(200, h2.response(1).status());
                TestSupport.eventually("alice's record", () -> users.size() == 2);
                h2.get(5, "/", "proxy-authorization", basic("alice", "wrong").substring("Proxy-Authorization: ".length()));
                assertEquals(407, h2.response(5).status());
            }
            TestSupport.eventually("three records", () -> users.size() == 3);
            assertEquals(List.of("200 bob", "200 alice", "407 null"), users);
        } finally {
            release.countDown();
            slow.stop(0);
        }
    }

    /**
     * Inside a plain session whose CONNECT a trusted hop named the client of, an unreadable head's
     * refusal keeps the session's client address: no request derives one there.
     */
    @Test
    void anUnreadableHeadInASessionKeepsTheSessionsClientAddress() throws Exception {
        List<FlowRecord> records = new java.util.concurrent.CopyOnWriteArrayList<>();
        proxy = TestBootstrap.bootstrap().withPort(0).withTrustedProxies("127.0.0.1").withMaxHeaderSize(4096)
                .withManInTheMiddle(new org.microproxy.tls.CertificateAuthorityMitmManager(Http2ChainedProxyTest.proxyCa,
                        Http2ChainedProxyTest.originCa.clientContext()))
                .plusActivityTracker(new ActivityTrackerAdapter() {
                    @Override
                    public void flowEnded(FlowRecord record) {
                        records.add(record);
                    }
                }).start();
        String target = "127.0.0.1:" + port;
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            assertEquals(200, RawProxyClient.exchange(s, "CONNECT " + target + " HTTP/1.1\r\nHost: " + target
                    + "\r\nX-Forwarded-For: 10.0.0.1\r\n\r\n").status());
            assertEquals(431, RawProxyClient.exchange(s, "GET / HTTP/1.1\r\nHost: x\r\nX-Big: " + "a".repeat(8192)
                    + "\r\n\r\n").status());
        }
        TestSupport.eventually("the refusal's record", () -> records.stream().anyMatch(r -> r.responseCode() == 431));
        FlowRecord refusal = records.stream().filter(r -> r.responseCode() == 431).findFirst().orElseThrow();
        assertEquals("10.0.0.1", refusal.context().getClientAddress().getAddress().getHostAddress());
    }

    /**
     * An HTTP/2 stream's bytes are told to trackers as its own: a stream refused before it is
     * served sends its answer as no one's, though bob's stream went before on the connection ({@link
     * #anHttp2StreamRefusedBeforeItIsServedIsNotAnotherStreamsUser}).
     */
    @Test
    void anHttp2StreamsBytesAreItsOwnUsers() throws Exception {
        List<String> sent = new java.util.concurrent.CopyOnWriteArrayList<>();
        java.util.concurrent.CountDownLatch firstEnded = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch refusalEnded = new java.util.concurrent.CountDownLatch(1);
        proxy = TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true).withMaxHeadersCount(8)
                .plusActivityTracker(new ActivityTrackerAdapter() {
                    @Override
                    public void bytesSentToClient(FlowContext flowContext, int numberOfBytes) {
                        sent.add(flowContext.getStreamId() + " " + flowContext.getClientDetails().getUserName());
                    }

                    @Override
                    public void flowEnded(FlowRecord record) {
                        if (record.context().getStreamId() == 1) firstEnded.countDown();
                        if (record.context().getStreamId() == 3) refusalEnded.countDown();
                    }
                })
                .withProxyAuthenticator(BasicCredentials.parse("t", List.of("alice:pw", "bob:pw"))).start();
        String credentials = basic("bob", "pw").substring("Proxy-Authorization: ".length());
        try (H2TestClient h2 = H2TestClient.cleartext(proxy.getListenAddress(), "127.0.0.1:" + port).handshake()) {
            h2.get(1, "/", "proxy-authorization", credentials);
            assertEquals(200, h2.response(1).status());
            // A stream's bytes are counted as they are written, which may be after the client has
            // read them: all of them are told before its record.
            await(firstEnded);
            sent.clear();
            String[] many = new String[20];
            for (int i = 0; i < many.length; i += 2) {
                many[i] = "x-field-" + i;
                many[i + 1] = "v";
            }
            h2.headers(3, h2.request("GET", "/", many), true);
            assertEquals(431, h2.response(3).status());
        }
        await(refusalEnded);
        assertTrue(sent.contains("3 null") && sent.stream().noneMatch(s -> s.endsWith(" bob")),
                "the refusal's bytes: " + sent);
    }

    /** Waits for {@code latch}, for at most 30 seconds. */
    private static void await(java.util.concurrent.CountDownLatch latch) {
        try {
            if (!latch.await(30, java.util.concurrent.TimeUnit.SECONDS)) throw new AssertionError("timed out");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AssertionError(e);
        }
    }

    /**
     * The authenticator judging an HTTP/2 stream without credentials sees it as no one's, though
     * the connection's last accepted user is bob.
     */
    @Test
    void theAuthenticatorSeesAStreamWithoutCredentialsAsNoOnes() throws Exception {
        List<String> seen = new java.util.concurrent.CopyOnWriteArrayList<>();
        org.microproxy.ProxyAuthenticator basic = BasicCredentials.parse("t", List.of("bob:pw"));
        proxy = TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true)
                .withProxyAuthenticator(new org.microproxy.ProxyAuthenticator() {
                    @Override
                    public boolean authenticate(String userName, String password) {
                        return basic.authenticate(userName, password);
                    }

                    @Override
                    public org.microproxy.AuthResult authenticate(org.microproxy.http.HttpRequest request,
                            FlowContext flow) {
                        seen.add(String.valueOf(flow.getClientDetails().getUserName()));
                        return basic.authenticate(request, flow);
                    }
                }).start();
        String credentials = basic("bob", "pw").substring("Proxy-Authorization: ".length());
        try (H2TestClient h2 = H2TestClient.cleartext(proxy.getListenAddress(), "127.0.0.1:" + port).handshake()) {
            h2.get(1, "/", "proxy-authorization", credentials);
            assertEquals(200, h2.response(1).status());
            h2.get(3, "/");
            assertEquals(407, h2.response(3).status());
        }
        assertEquals(List.of("null", "null"), seen);
    }

    /**
     * A stream accepted as no one (an authenticator that names no user) reports its bytes as no
     * one's, after bob's stream reported its own as bob's.
     */
    @Test
    void aStreamAcceptedAsNoOneReportsItsBytesAsNoOnes() throws Exception {
        List<String> sent = new java.util.concurrent.CopyOnWriteArrayList<>();
        org.microproxy.ProxyAuthenticator basic = BasicCredentials.parse("t", List.of("bob:pw"));
        proxy = TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true)
                .plusActivityTracker(new ActivityTrackerAdapter() {
                    @Override
                    public void bytesSentToClient(FlowContext flowContext, int numberOfBytes) {
                        sent.add(flowContext.getStreamId() + " " + flowContext.getClientDetails().getUserName());
                    }
                })
                .withProxyAuthenticator(new org.microproxy.ProxyAuthenticator() {
                    @Override
                    public boolean authenticate(String userName, String password) {
                        return basic.authenticate(userName, password);
                    }

                    @Override
                    public org.microproxy.AuthResult authenticate(org.microproxy.http.HttpRequest request,
                            FlowContext flow) {
                        // (Anyone without credentials is let in, as no one.)
                        return request.headers().contains("proxy-authorization") ? basic.authenticate(request, flow)
                                : org.microproxy.AuthResult.accept(null);
                    }
                }).start();
        String credentials = basic("bob", "pw").substring("Proxy-Authorization: ".length());
        try (H2TestClient h2 = H2TestClient.cleartext(proxy.getListenAddress(), "127.0.0.1:" + port).handshake()) {
            h2.get(1, "/", "proxy-authorization", credentials);
            assertEquals(200, h2.response(1).status());
            assertTrue(sent.contains("1 bob"), "bob's: " + sent);
            h2.get(3, "/");
            assertEquals(200, h2.response(3).status());
        }
        assertTrue(sent.contains("3 null") && sent.stream().noneMatch(s -> s.startsWith("3 ") && !s.equals("3 null")),
                sent.toString());
    }

    /**
     * A record's script totals are its exchange's, as they were when it was recorded: the
     * connection's next exchange, which calls scripts more, does not change them.
     */
    @Test
    void aRecordsScriptTotalsAreItsExchangesOwn() throws Exception {
        List<FlowRecord> records = new java.util.concurrent.CopyOnWriteArrayList<>();
        proxy = TestBootstrap.bootstrap().withPort(0)
                .withFiltersSource((request, ctx) -> {
                    int calls = request.uri().contains("three") ? 3 : 1;
                    for (int i = 0; i < calls; i++) ctx.recordScriptCall(1, 1, 1);
                    return new HttpFiltersAdapter(request, ctx);
                })
                .plusActivityTracker(new ActivityTrackerAdapter() {
                    @Override
                    public void flowEnded(FlowRecord record) {
                        records.add(record);
                    }
                }).start();
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            assertEquals(200, RawProxyClient.exchange(s, "GET http://127.0.0.1:" + port + "/one HTTP/1.1\r\nHost: x\r\n\r\n").status());
            TestSupport.eventually("the first record", () -> records.size() == 1);
            assertEquals(200, RawProxyClient.exchange(s, "GET http://127.0.0.1:" + port + "/three HTTP/1.1\r\nHost: x\r\n\r\n").status());
        }
        TestSupport.eventually("two records", () -> records.size() == 2);
        assertEquals(1, records.get(0).context().scriptStats().calls());
        assertEquals(3, records.get(1).context().scriptStats().calls());
    }

    @Test
    void whereNothingIsBoundAndNoHopIsTrustedAConnectionKeepsItsCredentialUntilAnotherIsPresented() throws Exception {
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true)
                .withProxyAuthenticator(BasicCredentials.parse("t", List.of("alice:pw", "bob:pw"))).start();
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            assertEquals(200, send(s, port, basic("bob", "pw")));
            // as before: a request without credentials is served on the connection's
            assertEquals(200, send(s, port));
            // another credential is authenticated, whether it is wrong or right
            assertEquals(407, send(s, port, basic("alice", "wrong")));
            assertEquals(407, send(s, port), "and a failure is not forgotten");
            assertEquals(200, send(s, port, basic("alice", "pw")));
            assertEquals(200, send(s, port));
            assertEquals(200, send(s, port, basic("alice", "pw")));
        }
        awaitRequests(2, 3);
        assertEquals(2, stat("credential.bob.rq_total"));
        assertEquals(3, stat("credential.alice.rq_total"));
        assertEquals(2, stat("auth.failures"));
    }

    @Test
    void aTrustedHopsConnectionAuthenticatesEveryRequestEvenWhereNothingIsBound() throws Exception {
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).withTrustedProxies("127.0.0.1")
                .withProxyAuthenticator(BasicCredentials.parse("t", List.of("alice:pw", "bob:pw"))).start();
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            assertEquals(200, send(s, port, basic("bob", "pw")));
            assertEquals(407, send(s, port));
            assertEquals(200, send(s, port, basic("bob", "pw")));
        }
        proxy.abort();
        // not a trusted peer: the connection's credential is kept, as above
        proxy = TestBootstrap.bootstrap().withPort(0).withMetrics(true).withTrustedProxies("192.0.2.0/24")
                .withProxyAuthenticator(BasicCredentials.parse("t", List.of("alice:pw", "bob:pw"))).start();
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            assertEquals(200, send(s, port, basic("bob", "pw")));
            assertEquals(200, send(s, port));
        }
    }

    @Test
    void anAuthenticatorThatAsksForEveryRequestStillDoes() throws Exception {
        proxy = TestBootstrap.bootstrap().withPort(0).withProxyAuthenticator(new ProxyAuthenticator() {
            @Override
            public boolean authenticate(String user, String password) {
                return "pw".equals(password);
            }

            @Override
            public boolean authenticateEveryRequest() {
                return true;
            }
        }).start();
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            assertEquals(200, send(s, port, basic("x", "pw")));
            assertEquals(407, send(s, port));
        }
        assertTrue(true);
    }
}
