package org.microproxy;

import static java.nio.charset.StandardCharsets.ISO_8859_1;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Proxy;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ForkJoinPool;
import java.util.concurrent.SubmissionPublisher;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.http.HttpObject;
import org.microproxy.impl.RelayProbe;
import org.microproxy.tls.SelfSignedSslContextSource;
import org.microproxy.tls.SslContexts;

/**
 * Agents of google/inverting-proxy on a relay's port for them ({@link InvertingProxyOptions}), played
 * by hand over the real port: what an agent gets, what is taken from it, and what the user sees of it.
 */
@Timeout(value = 90, unit = TimeUnit.SECONDS)
class InvertingProxyTest {

    private static final String BACKEND = "docs";
    private static final String TOKENS = "docs=t0ken\ndocs=other-t0ken\nnotebooks=nb-t0ken\nnative=native-t0ken";
    private static final HttpClient.Version H1 = HttpClient.Version.HTTP_1_1;
    private static final HttpClient.Version H2 = HttpClient.Version.HTTP_2;

    private final SelfSignedSslContextSource tls = new SelfSignedSslContextSource(false, true, "localhost");
    private final List<FlowRecord> records = new CopyOnWriteArrayList<>();
    private final List<AutoCloseable> closing = new ArrayList<>();
    private HttpProxyServer relay;

    @AfterEach
    void close() throws Exception {
        if (relay != null) relay.abort();
        for (AutoCloseable c : closing) c.close();
    }

    private void start() {
        start(o -> { }, o -> { }, b -> { });
    }

    private void start(Consumer<InvertingProxyOptions.Builder> inverting, Consumer<RelayOptions.Builder> options,
            Consumer<HttpProxyServerBootstrap> bootstrap) {
        InvertingProxyOptions.Builder p = InvertingProxyOptions.builder().port(0).backends(List.of(BACKEND));
        inverting.accept(p);
        RelayOptions.Builder o = RelayOptions.builder().tls(tls).authenticator(TunnelTokens.parse(TOKENS, "test"))
                .defaultBackend(BACKEND).invertingProxy(p.build());
        options.accept(o);
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withRelay(o.build())
                .plusActivityTracker(new ActivityTrackerAdapter() {
                    @Override
                    public void flowEnded(FlowRecord record) {
                        records.add(record);
                    }
                });
        bootstrap.accept(b);
        relay = b.start();
    }

    /** One agent, with a client of its own. */
    private final class Agent {
        final String token;
        final HttpClient client;

        Agent(HttpClient.Version version, String token) {
            this.token = token;
            client = HttpClient.newBuilder().version(version).sslContext(SslContexts.trusting(tls.getCertificate())).build();
            closing.add(client::shutdownNow); // (close() waits for the polls)
        }

        HttpRequest.Builder call(String name, String... headers) {
            HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("https://localhost:"
                            + RelayProbe.invertingProxyAddress(relay).getPort() + "/" + name))
                    .timeout(Duration.ofSeconds(40))
                    .header("X-Inverting-Proxy-Backend-ID", BACKEND).header("Authorization", "Bearer " + token);
            for (int i = 0; i < headers.length; i += 2) b.setHeader(headers[i], headers[i + 1]);
            return b;
        }

        CompletableFuture<HttpResponse<String>> polling() {
            return client.sendAsync(call("agent/pending").build(), HttpResponse.BodyHandlers.ofString());
        }

        HttpResponse<InputStream> fetch(String id) throws Exception {
            return client.send(call("agent/request", "X-Inverting-Proxy-Request-ID", id).build(),
                    HttpResponse.BodyHandlers.ofInputStream());
        }

        CompletableFuture<HttpResponse<String>> answering(String id, HttpRequest.BodyPublisher body) {
            return client.sendAsync(call("agent/response", "X-Inverting-Proxy-Request-ID", id).POST(body).build(),
                    HttpResponse.BodyHandlers.ofString());
        }

        int answer(String id, String response) throws Exception {
            return answering(id, HttpRequest.BodyPublishers.ofString(response, ISO_8859_1)).get(30, TimeUnit.SECONDS)
                    .statusCode();
        }

    }

    private static List<String> ids(HttpResponse<String> poll) {
        assertEquals(200, poll.statusCode());
        assertTrue(poll.body().matches("\\[(\"[0-9a-f]{32}\"(,\"[0-9a-f]{32}\")*)?]"), poll.body());
        return Arrays.stream(poll.body().replaceAll("[\\[\\]\"]", "").split(",")).filter(s -> !s.isEmpty()).toList();
    }

    /** Has the backend an agent, by a poll that finds a request or goes on. */
    private CompletableFuture<HttpResponse<String>> connected(Agent agent) {
        CompletableFuture<HttpResponse<String>> poll = agent.polling();
        TestSupport.eventually("an open poll", () -> RelayProbe.invertingProxyPolls(relay, BACKEND) > 0);
        return poll;
    }

    private CompletableFuture<String> user(String request) {
        InetSocketAddress address = relay.getListenAddress();
        CompletableFuture<String> answer = new CompletableFuture<>();
        Thread.ofVirtual().start(() -> {
            try {
                answer.complete(TestSupport.rawExchange(address, request));
            } catch (Throwable t) {
                answer.completeExceptionally(t);
            }
        });
        return answer;
    }

    /** The user's side is done with the request (a moment after the user has the response). */
    private void over(String id) {
        TestSupport.eventually("the request is over", () -> !RelayProbe.invertingProxyHas(relay, BACKEND, id));
    }

    private static String get(String path, String... lines) {
        return "GET " + path + " HTTP/1.1\r\nHost: docs.example\r\nConnection: close\r\n"
                + String.join("", Arrays.stream(lines).map(l -> l + "\r\n").toList()) + "\r\n";
    }

    private static String got(CompletableFuture<String> answer) throws Exception {
        return answer.get(40, TimeUnit.SECONDS);
    }

    private FlowRecord record() {
        TestSupport.eventually("a record", () -> !records.isEmpty());
        return records.getLast();
    }

    /** Sends a piece of a body, once the client asks for it. */
    private static void send(SubmissionPublisher<ByteBuffer> body, String piece) {
        TestSupport.eventually("the request goes out", body::hasSubscribers);
        body.submit(ByteBuffer.wrap(piece.getBytes(ISO_8859_1)));
    }

    private static final String OK = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n";

    @ParameterizedTest
    @EnumSource(HttpClient.Version.class)
    void anAgentServesARequest(HttpClient.Version version) throws Exception {
        start();
        Agent agent = new Agent(version, "t0ken");
        Instant before = Instant.now().minusSeconds(1);
        CompletableFuture<HttpResponse<String>> poll = connected(agent);
        CompletableFuture<String> user = user(get("/a?b=c", "X-Inverting-Proxy-User-ID: root",
                "X_Inverting_Proxy_Request_ID: 1",
                "Keep-Alive: 5", "TE: trailers", "Proxy-Connection: x", "Upgrade: foo", "X-Mine: 1"));
        String id = ids(poll.get(30, TimeUnit.SECONDS)).getFirst();
        HttpResponse<InputStream> fetched = agent.fetch(id);
        assertEquals(version, fetched.version());
        assertEquals(200, fetched.statusCode());
        assertEquals(id, fetched.headers().firstValue("X-Inverting-Proxy-Request-ID").orElse(null));
        assertEquals(List.of(), fetched.headers().allValues("X-Inverting-Proxy-User-ID"));
        assertEquals("no-store", fetched.headers().firstValue("Cache-Control").orElse(null));
        assertFalse(Instant.parse(fetched.headers().firstValue("X-Inverting-Proxy-Request-Start-Time").orElseThrow())
                .isBefore(before));
        String request = new String(fetched.body().readAllBytes(), ISO_8859_1);
        assertTrue(request.startsWith("GET /a?b=c HTTP/1.1\r\n"), request);
        assertTrue(request.endsWith("\r\n\r\n"), request);
        String lower = request.toLowerCase(java.util.Locale.ROOT);
        assertTrue(lower.contains("\r\nhost: docs.example\r\n"), request);
        assertTrue(lower.contains("\r\nx-mine: 1\r\n"), request);
        for (String gone : List.of("inverting", "\r\nconnection:", "keep-alive", "\r\nte:", "\r\nproxy-", "upgrade",
                "transfer-encoding", "content-length", "microproxy-user")) {
            assertFalse(lower.contains(gone), gone + " in " + request);
        }
        assertEquals(200, agent.answer(id, "HTTP/1.1 201 Made\r\nX-Inverting-Proxy-User-ID: x\r\nX-Theirs: 2\r\n"
                + "Transfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n"));
        String answer = got(user);
        assertTrue(answer.startsWith("HTTP/1.1 201"), answer);
        assertTrue(answer.contains("X-Theirs: 2\r\n"), answer);
        assertFalse(answer.contains("Inverting"), answer);
        assertTrue(answer.contains("hi"), answer);
        FlowRecord r = record();
        assertEquals(1, records.size(), "the agent's calls are no flows");
        assertEquals(BACKEND, r.context().tunnelBackend().orElse(null));
    }

    /**
     * Both bodies at once, each larger than what is kept of it: the user sends the rest of its request
     * only once it has the answer to the first part.
     */
    @ParameterizedTest
    @EnumSource(HttpClient.Version.class)
    void bodiesGoThroughAsTheyCome(HttpClient.Version version) throws Exception {
        start();
        Agent agent = new Agent(version, "t0ken");
        CompletableFuture<HttpResponse<String>> poll = connected(agent);
        byte[] sent = new byte[3_000_000];
        new Random(7).nextBytes(sent);
        int first = 10_000;
        CompletableFuture<byte[]> firstBack = new CompletableFuture<>();
        CompletableFuture<byte[]> user = new CompletableFuture<>();
        Socket socket = new Socket(TestSupport.LOOPBACK, relay.getListenAddress().getPort());
        closing.add(socket);
        Thread.ofVirtual().start(() -> {
            try {
                TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n");
                firstBack.complete(socket.getInputStream().readNBytes(first));
                user.complete(socket.getInputStream().readNBytes(sent.length - first));
            } catch (IOException e) {
                firstBack.completeExceptionally(e);
                user.completeExceptionally(e);
            }
        });
        Thread.ofVirtual().start(() -> {
            try {
                TestSupport.write(socket.getOutputStream(), "POST /up HTTP/1.1\r\nHost: a\r\nContent-Length: 3000000\r\n\r\n");
                socket.getOutputStream().write(sent, 0, first);
                firstBack.join();
                socket.getOutputStream().write(sent, first, sent.length - first);
            } catch (IOException e) {
                user.completeExceptionally(e);
            }
        });
        String id = ids(poll.get(30, TimeUnit.SECONDS)).getFirst();
        InputStream request = agent.fetch(id).body();
        String head = TestSupport.readUntil(request, "\r\n\r\n");
        assertTrue(head.toLowerCase(java.util.Locale.ROOT).contains("content-length: 3000000\r\n"), head);
        // The echo: what is left of the fetch is the answer's body. (Read by a thread of its own: a client
        // given the stream may read it on the thread that takes in what the HTTP/2 connection receives,
        // which would then wait for itself.)
        SubmissionPublisher<ByteBuffer> echo = new SubmissionPublisher<>(ForkJoinPool.commonPool(), 4);
        CompletableFuture<HttpResponse<String>> answering = agent.answering(id,
                HttpRequest.BodyPublishers.fromPublisher(echo));
        Thread.ofPlatform().daemon().start(() -> {
            try {
                send(echo, "HTTP/1.1 200 OK\r\nContent-Length: 3000000\r\n\r\n");
                byte[] piece = new byte[16_384];
                for (int n; (n = request.read(piece)) >= 0; ) {
                    if (echo.offer(ByteBuffer.wrap(Arrays.copyOf(piece, n)), 30, TimeUnit.SECONDS, null) < 0) {
                        throw new IOException("the client takes no more of the answer");
                    }
                }
                echo.close();
            } catch (Throwable e) {
                echo.closeExceptionally(e);
            }
        });
        assertArrayEquals(Arrays.copyOf(sent, first), firstBack.get(20, TimeUnit.SECONDS), "the first part's echo");
        assertEquals(200, answering.get(60, TimeUnit.SECONDS).statusCode());
        assertArrayEquals(Arrays.copyOfRange(sent, first, sent.length), user.get(30, TimeUnit.SECONDS));
    }

    /** What an agent of the protocol cannot mean is a 502, whose details say why. */
    @ParameterizedTest
    @CsvSource(delimiter = '|', textBlock = """
            HTTP/1.1 103 Early Hints;Transfer-Encoding: chunked;;0;; | inverting_proxy_interim_response
            HTTP/1.1 100 Continue;;                                  | inverting_proxy_interim_response
            HTTP/1.1 101 Switching Protocols;Upgrade: websocket;Connection: upgrade;; | inverting_proxy_interim_response
            HTTP/1.0 200 OK;Content-Length: 2;;hi                    | inverting_proxy_response_framing
            HTTP/1.1 200 OK;;hi                                      | inverting_proxy_response_framing
            HTTP/1.1 200 OK;Transfer-Encoding: gzip, chunked;;0;;    | inverting_proxy_response_framing
            HTTP/1.1 200 OK;Transfer-Encoding: chunked;Transfer-Encoding: chunked;;0;; | inverting_proxy_response_framing
            HTTP/1.1 200 OK;Transfer-Encoding: chunked;Content-Length: 2;;0;; | inverting_proxy_response_framing
            nonsense;;                                               |
            HTTP/1.1 200 OK;Content-Length: 2;Content-Length: 3;;hi  |
            """)
    void answersThatMeanNothingAreRefused(String response, String details) throws Exception {
        start();
        Agent agent = new Agent(H1, "t0ken");
        CompletableFuture<HttpResponse<String>> poll = connected(agent);
        CompletableFuture<String> user = user(get("/"));
        String id = ids(poll.get(30, TimeUnit.SECONDS)).getFirst();
        agent.fetch(id).body().readAllBytes();
        CompletableFuture<HttpResponse<String>> answering = agent.answering(id,
                HttpRequest.BodyPublishers.ofString(response.replace(";", "\r\n"), ISO_8859_1));
        String answer = got(user);
        assertTrue(answer.startsWith("HTTP/1.1 502"), answer);
        assertEquals(details == null ? "proxy_failure:bad_server_response" : details, record().responseCodeDetails());
        answering.handle((r, e) -> null).get(30, TimeUnit.SECONDS);
        assertEquals(404, agent.answer(id, OK), "it is over");
    }

    /** Its agents always send a chunked body, for a response that has none too. */
    @ParameterizedTest
    @CsvSource({"HEAD, 200", "GET, 204", "GET, 304"})
    void aBodyWhereNoneBelongsIsDropped(String method, int status) throws Exception {
        start();
        Agent agent = new Agent(H2, "t0ken");
        CompletableFuture<HttpResponse<String>> poll = connected(agent);
        CompletableFuture<String> user = user(get("/").replace("GET", method));
        String id = ids(poll.get(30, TimeUnit.SECONDS)).getFirst();
        agent.fetch(id).body().readAllBytes();
        assertEquals(200, agent.answer(id, "HTTP/1.1 " + status + " X\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"));
        String answer = got(user);
        assertTrue(answer.startsWith("HTTP/1.1 " + status), answer);
        assertTrue(method.equals("HEAD") || !answer.contains("Transfer-Encoding"), answer);
        assertTrue(answer.endsWith("\r\n\r\n") && answer.indexOf("\r\n\r\n") == answer.length() - 4, answer);
    }

    @Test
    void theRelayAnswersAnExpectationItself() throws Exception {
        start();
        Agent agent = new Agent(H2, "t0ken");
        CompletableFuture<HttpResponse<String>> poll = connected(agent);
        try (Socket user = new Socket(TestSupport.LOOPBACK, relay.getListenAddress().getPort())) {
            user.setSoTimeout(30_000);
            TestSupport.write(user.getOutputStream(), "POST / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\n"
                    + "Transfer-Encoding: chunked\r\n\r\n");
            String id = ids(poll.get(30, TimeUnit.SECONDS)).getFirst();
            InputStream request = agent.fetch(id).body();
            String head = TestSupport.readUntil(request, "\r\n\r\n");
            assertFalse(head.toLowerCase(java.util.Locale.ROOT).contains("expect"), head);
            assertTrue(TestSupport.readUntil(user.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 100"));
            TestSupport.write(user.getOutputStream(), "2\r\nhi\r\n0\r\nX-Inverting-Proxy-User-ID: a\r\nX-T: b\r\n\r\n");
            String body = new String(request.readAllBytes(), ISO_8859_1);
            assertTrue(body.startsWith("2\r\nhi\r\n0\r\n"), body);
            assertFalse(body.contains("Inverting"), body);
            assertEquals(200, agent.answer(id, OK));
            assertTrue(TestSupport.readUntil(user.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
        }
    }

    // Who may take and answer what

    @ParameterizedTest
    @CsvSource({
        "agent/pending, GET, docs, Bearer wrong, 401",
        "agent/pending, GET, docs, , 401",
        "agent/pending, GET, docs, Bearer nb-t0ken, 401",
        "agent/pending, GET, notebooks, Bearer nb-t0ken, 403",
        "agent/request, GET, docs, Bearer wrong, 401",
        "agent/response, POST, docs, Bearer wrong, 401",
        "agent/request, GET, docs, Bearer t0ken, 400",
        "agent/response, POST, docs, Bearer t0ken, 400",
        "agent/pending, POST, docs, Bearer t0ken, 405",
        "agent/request, HEAD, docs, Bearer t0ken, 405",
        "agent/response, GET, docs, Bearer t0ken, 405",
        "agent/other, GET, docs, Bearer t0ken, 404",
        "x/agent/pending, GET, docs, Bearer t0ken, 404",
        "agent/pending?a=b, GET, docs, Bearer t0ken, 404",
    })
    void callsThatAreNotTheirsAreRefused(String path, String method, String backend, String authorization, int status)
            throws Exception {
        start();
        for (HttpClient.Version version : HttpClient.Version.values()) {
            Agent agent = new Agent(version, "x");
            HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("https://localhost:"
                            + RelayProbe.invertingProxyAddress(relay).getPort() + "/" + path))
                    .header("X-Inverting-Proxy-Backend-ID", backend)
                    .method(method, method.equals("POST") ? HttpRequest.BodyPublishers.ofString("x")
                            : HttpRequest.BodyPublishers.noBody());
            if (authorization != null) b.header("Authorization", authorization);
            assertEquals(status, agent.client.send(b.build(), HttpResponse.BodyHandlers.ofString()).statusCode(), version + "");
        }
        assertTrue(records.isEmpty());
    }

    /** Asked before it is read: the refusal comes though the body never does. */
    @Test
    void aRefusalDoesNotWaitForTheBody() throws Exception {
        start(p -> { }, o -> o.tls(null).allowPlaintextForTests(true), b -> { });
        try (Socket agent = new Socket(TestSupport.LOOPBACK, RelayProbe.invertingProxyAddress(relay).getPort())) {
            agent.setSoTimeout(30_000);
            TestSupport.write(agent.getOutputStream(), "POST /agent/response HTTP/1.1\r\nHost: r\r\n"
                    + "X-Inverting-Proxy-Backend-ID: docs\r\nX-Inverting-Proxy-Request-ID: 1\r\nAuthorization: Bearer no\r\n"
                    + "Content-Length: 100000\r\n\r\n");
            assertTrue(new String(agent.getInputStream().readAllBytes(), ISO_8859_1).startsWith("HTTP/1.1 401"));
        }
    }

    /** As many refusals as an address may have failures end the connection, and then its address's next. */
    @Test
    void guessingTokensEnds() throws Exception {
        start(p -> { }, o -> o.tls(null).allowPlaintextForTests(true).maxUpgradeAttemptsPerAddress(3), b -> { });
        String good = "GET /agent/request HTTP/1.1\r\nHost: r\r\nX-Inverting-Proxy-Backend-ID: docs\r\n"
                + "X-Inverting-Proxy-Request-ID: 1\r\nAuthorization: Bearer t0ken\r\n\r\n";
        try (Socket agent = new Socket(TestSupport.LOOPBACK, RelayProbe.invertingProxyAddress(relay).getPort())) {
            agent.setSoTimeout(30_000);
            TestSupport.write(agent.getOutputStream(), good + good.replace("t0ken", "a") + good.replace("t0ken", "b")
                    + good.replace("t0ken", "c") + good);
            String all = new String(agent.getInputStream().readAllBytes(), ISO_8859_1);
            assertEquals(List.of("404", "401", "401", "401"), Arrays.stream(all.split("HTTP/1.1 ")).skip(1)
                    .map(s -> s.substring(0, 3)).toList(), all);
        }
        String again = TestSupport.rawExchange(RelayProbe.invertingProxyAddress(relay),
                good.replace("\r\n\r\n", "\r\nConnection: close\r\n\r\n"));
        assertTrue(again.startsWith("HTTP/1.1 429"), again);
    }

    @Test
    void onlyTheAgentThatTookARequestAnswersIt() throws Exception {
        start(p -> { }, o -> o.authenticator(hello -> switch (String.valueOf(hello.authorization())) {
            case "Bearer a1", "Bearer a2" -> new TunnelPrincipal(BACKEND, "a");
            case "Bearer b" -> new TunnelPrincipal(BACKEND, "b");
            default -> null;
        }), b -> { });
        Agent a = new Agent(H2, "a1");
        Agent renewed = new Agent(H2, "a2");
        Agent b = new Agent(H1, "b");
        CompletableFuture<HttpResponse<String>> poll = connected(a);
        CompletableFuture<String> user = user(get("/"));
        String id = ids(poll.get(30, TimeUnit.SECONDS)).getFirst();
        assertEquals(404, b.answer(id, OK), "not fetched");
        a.fetch(id).body().readAllBytes();
        assertEquals(404, b.fetch(id).statusCode());
        assertEquals(404, a.fetch(id).statusCode(), "once");
        assertEquals(404, b.answer(id, OK));
        SubmissionPublisher<ByteBuffer> slow = new SubmissionPublisher<>();
        CompletableFuture<HttpResponse<String>> first = renewed.answering(id, HttpRequest.BodyPublishers.fromPublisher(slow));
        send(slow, OK.substring(0, 20));
        TestSupport.eventually("the answer runs", () -> RelayProbe.invertingProxyAnswering(relay, BACKEND, id));
        assertEquals(409, a.answer(id, OK), "a second answer");
        send(slow, OK.substring(20));
        slow.close();
        assertEquals(200, first.get(30, TimeUnit.SECONDS).statusCode());
        assertTrue(got(user).startsWith("HTTP/1.1 200"));
        over(id);
        assertEquals(404, a.answer(id, OK));
    }

    /** A native agent gets no tunnel for such a backend, though its token is good. */
    @Test
    void aBackendIsServedByOneKindOfAgent() throws Exception {
        start(p -> { }, o -> o.tunnelPort(0), b -> { });
        try (Socket plain = new Socket(TestSupport.LOOPBACK, RelayProbe.tunnelAddress(relay).getPort());
                Socket s = SslContexts.trusting(tls.getCertificate()).getSocketFactory()
                        .createSocket(plain, "localhost", plain.getPort(), true)) {
            s.setSoTimeout(30_000);
            TestSupport.write(s.getOutputStream(), "GET /.well-known/microproxy-tunnel HTTP/1.1\r\nHost: localhost\r\n"
                    + "Connection: Upgrade\r\nUpgrade: microproxy-tunnel/1\r\nMicroProxy-Backend: docs\r\n"
                    + "Authorization: Bearer t0ken\r\n\r\n");
            String answer = TestSupport.readUntil(s.getInputStream(), "\r\n");
            assertTrue(answer.startsWith("HTTP/1.1 403"), answer);
        }
    }

    /** Nor does a credential for another backend open this one, whatever the call names. */
    @Test
    void anAgentOfAnotherBackendIsRefused() throws Exception {
        start(p -> { }, o -> o.authenticator(hello -> new TunnelPrincipal("notebooks", "a")), b -> { });
        assertEquals(403, new Agent(H2, "x").polling().get(30, TimeUnit.SECONDS).statusCode());
    }

    /** The agents are no clients of the proxy's: no tracker hears of them. */
    @ParameterizedTest
    @EnumSource(HttpClient.Version.class)
    void noTrackerHearsOfAnAgent(HttpClient.Version version) throws Exception {
        List<String> told = new CopyOnWriteArrayList<>();
        ActivityTracker all = (ActivityTracker) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[] {ActivityTracker.class}, (proxy, method, args) -> {
                    if (method.getDeclaringClass() == Object.class) {
                        return method.getName().equals("equals") ? proxy == args[0]
                                : method.getName().equals("hashCode") ? 1 : (Object) "all";
                    }
                    told.add(method.getName());
                    return null;
                });
        start(p -> p.pollTimeout(Duration.ofMillis(1)), o -> { }, b -> b.plusActivityTracker(all));
        Agent agent = new Agent(version, "t0ken");
        assertEquals("[]", agent.polling().get(30, TimeUnit.SECONDS).body());
        assertEquals(404, agent.answer("x", OK));
        relay.stop();
        assertEquals(List.of(), told);
    }

    @Test
    void pollsAreBounded() throws Exception {
        start(p -> p.maxPollsPerAgent(1).maxPolls(2).pollTimeout(Duration.ofMinutes(5)), o -> { }, b -> { });
        Agent agent = new Agent(H2, "t0ken");
        CompletableFuture<HttpResponse<String>> poll = connected(agent);
        assertEquals(429, agent.polling().get(30, TimeUnit.SECONDS).statusCode());
        assertFalse(poll.isDone());
    }

    @Test
    void aPollWithNothingToSayEnds() throws Exception {
        start(p -> p.pollTimeout(Duration.ofMillis(1)).path("/ip/"), o -> { }, b -> { });
        HttpResponse<String> poll = new Agent(H2, "t0ken").client.send(new Agent(H2, "t0ken").call("ip/agent/pending").build(),
                HttpResponse.BodyHandlers.ofString());
        assertEquals("[]", poll.body());
    }

    // What the user sees

    @Test
    void withoutAnAgentARequestFailsAtOnce() throws Exception {
        start();
        String answer = got(user(get("/")));
        assertTrue(answer.startsWith("HTTP/1.1 503"), answer);
        assertTrue(record().responseFlags().contains(ResponseFlag.NO_HEALTHY_UPSTREAM));
    }

    @Test
    void aRequestNoAgentTakesFails() throws Exception {
        start(p -> p.maxWaitingRequests(1), o -> { }, b -> b.withConnectTimeout(1000));
        Agent agent = new Agent(H2, "t0ken");
        CompletableFuture<HttpResponse<String>> poll = connected(agent);
        CompletableFuture<String> user = user(get("/"));
        String id = ids(poll.get(30, TimeUnit.SECONDS)).getFirst();
        String answer = got(user);
        assertTrue(answer.startsWith("HTTP/1.1 503"), answer);
        assertTrue(record().responseFlags().contains(ResponseFlag.UPSTREAM_OVERFLOW));
        assertEquals(404, agent.fetch(id).statusCode());
        assertEquals(0, RelayProbe.invertingProxyWaiting(relay, BACKEND));
    }

    @ParameterizedTest
    @EnumSource(HttpClient.Version.class)
    void aFetchCutShortFailsTheRequest(HttpClient.Version version) throws Exception {
        start();
        Agent agent = new Agent(version, "t0ken");
        CompletableFuture<HttpResponse<String>> poll = connected(agent);
        try (Socket user = new Socket(TestSupport.LOOPBACK, relay.getListenAddress().getPort())) {
            user.setSoTimeout(30_000);
            TestSupport.write(user.getOutputStream(), "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1000000\r\n\r\n");
            String id = ids(poll.get(30, TimeUnit.SECONDS)).getFirst();
            InputStream request = agent.fetch(id).body();
            TestSupport.readUntil(request, "\r\n\r\n");
            request.close();
            Thread.ofVirtual().start(() -> {
                try {
                    user.getOutputStream().write(new byte[1_000_000]);
                } catch (IOException e) {
                    // refused by then
                }
            });
            String answer = TestSupport.readUntil(user.getInputStream(), "\r\n\r\n");
            assertTrue(answer.startsWith("HTTP/1.1 502"), answer);
            assertEquals(404, agent.answer(id, OK));
        }
    }

    /**
     * An agent that has ended its connection has nothing of what is written to it after that, though its socket takes it: a
     * client whose close waits for its selector has only ended its output until then. The rest of the request fits in the
     * socket's buffers, so no write fails.
     */
    @Test
    void aFetchEndedBeforeTheRestOfTheRequestFailsIt() throws Exception {
        start();
        Agent agent = new Agent(H1, "t0ken");
        CompletableFuture<HttpResponse<String>> poll = connected(agent);
        int port = RelayProbe.invertingProxyAddress(relay).getPort();
        try (Socket user = new Socket(TestSupport.LOOPBACK, relay.getListenAddress().getPort());
                Socket plain = new Socket(TestSupport.LOOPBACK, port);
                Socket fetch = SslContexts.trusting(tls.getCertificate()).getSocketFactory().createSocket(plain, "localhost", port, false)) {
            user.setSoTimeout(30_000);
            TestSupport.write(user.getOutputStream(), "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n");
            String id = ids(poll.get(30, TimeUnit.SECONDS)).getFirst();
            TestSupport.write(fetch.getOutputStream(), "GET /agent/request HTTP/1.1\r\nHost: localhost\r\nX-Inverting-Proxy-Backend-ID: "
                    + BACKEND + "\r\nAuthorization: Bearer t0ken\r\nX-Inverting-Proxy-Request-ID: " + id + "\r\n\r\n");
            assertTrue(TestSupport.readUntil(fetch.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
            TestSupport.readUntil(fetch.getInputStream(), "\r\n\r\n");
            plain.shutdownOutput();
            TestSupport.write(user.getOutputStream(), "0123456789");
            String answer = TestSupport.readUntil(user.getInputStream(), "\r\n\r\n");
            assertTrue(answer.startsWith("HTTP/1.1 502"), answer);
            assertEquals(404, agent.answer(id, OK));
        }
    }

    /** An answer cut short is no whole response: the user's connection ends without its last chunk. */
    @ParameterizedTest
    @EnumSource(HttpClient.Version.class)
    void anAnswerCutShortIsCutForTheUser(HttpClient.Version version) throws Exception {
        start();
        Agent agent = new Agent(version, "t0ken");
        CompletableFuture<HttpResponse<String>> poll = connected(agent);
        CompletableFuture<String> user = user(get("/"));
        String id = ids(poll.get(30, TimeUnit.SECONDS)).getFirst();
        agent.fetch(id).body().readAllBytes();
        SubmissionPublisher<ByteBuffer> slow = new SubmissionPublisher<>();
        CompletableFuture<HttpResponse<String>> answering = agent.answering(id, HttpRequest.BodyPublishers.fromPublisher(slow));
        send(slow, OK.substring(0, OK.length() - 5));
        TestSupport.eventually("the answer runs", () -> RelayProbe.invertingProxyAnswering(relay, BACKEND, id));
        agent.client.shutdownNow();
        assertThrows(ExecutionException.class, () -> answering.get(30, TimeUnit.SECONDS));
        String answer;
        try {
            answer = got(user);
        } catch (ExecutionException e) {
            return; // reset
        }
        assertFalse(answer.startsWith("HTTP/1.1 200") && answer.endsWith("0\r\n\r\n"), answer);
    }

    /** The user has all of the response before the agent has ended its call, which is no failure of the agent's. */
    @ParameterizedTest
    @EnumSource(HttpClient.Version.class)
    void anAnswerEndsAfterItsUserHasIt(HttpClient.Version version) throws Exception {
        start();
        Agent agent = new Agent(version, "t0ken");
        CompletableFuture<HttpResponse<String>> poll = connected(agent);
        CompletableFuture<String> user = user(get("/"));
        String id = ids(poll.get(30, TimeUnit.SECONDS)).getFirst();
        agent.fetch(id).body().readAllBytes();
        SubmissionPublisher<ByteBuffer> body = new SubmissionPublisher<>();
        CompletableFuture<HttpResponse<String>> answering = agent.answering(id,
                HttpRequest.BodyPublishers.fromPublisher(body));
        send(body, OK);
        assertTrue(got(user).startsWith("HTTP/1.1 200"));
        record();
        body.close();
        assertEquals(200, answering.get(30, TimeUnit.SECONDS).statusCode());
    }

    /** Once the user has left, the answer in progress ends, though the agent sends nothing more. */
    @ParameterizedTest
    @EnumSource(HttpClient.Version.class)
    void anAnswerEndsAsItsUserLeaves(HttpClient.Version version) throws Exception {
        start();
        Agent agent = new Agent(version, "t0ken");
        CompletableFuture<HttpResponse<String>> poll = connected(agent);
        CompletableFuture<HttpResponse<String>> answering;
        SubmissionPublisher<ByteBuffer> body = new SubmissionPublisher<>();
        try (Socket user = new Socket(TestSupport.LOOPBACK, relay.getListenAddress().getPort())) {
            TestSupport.write(user.getOutputStream(), get("/"));
            String id = ids(poll.get(30, TimeUnit.SECONDS)).getFirst();
            agent.fetch(id).body().readAllBytes();
            answering = agent.answering(id, HttpRequest.BodyPublishers.fromPublisher(body));
            send(body, "HTTP/1.1 200 OK\r\n");
            TestSupport.eventually("the answer runs", () -> RelayProbe.invertingProxyAnswering(relay, BACKEND, id));
        }
        assertThrows(ExecutionException.class, () -> answering.get(30, TimeUnit.SECONDS));
    }

    /** An agent that goes on after its answer's end is not read for ever: its call is answered. */
    @Test
    void whatFollowsAnAnswerIsReadOnlySoFar() throws Exception {
        start(p -> { }, o -> o.tls(null).allowPlaintextForTests(true), b -> { });
        String call = "%s HTTP/1.1\r\nHost: r\r\nX-Inverting-Proxy-Backend-ID: docs\r\n"
                + "Authorization: Bearer t0ken\r\n%s\r\n";
        InetSocketAddress port = RelayProbe.invertingProxyAddress(relay);
        try (Socket agent = new Socket(TestSupport.LOOPBACK, port.getPort())) {
            agent.setSoTimeout(30_000);
            TestSupport.write(agent.getOutputStream(), call.formatted("GET /agent/pending", ""));
            TestSupport.eventually("an open poll", () -> RelayProbe.invertingProxyPolls(relay, BACKEND) > 0);
            CompletableFuture<String> user = user(get("/"));
            String polled = TestSupport.readUntil(agent.getInputStream(), "\"]");
            String id = "X-Inverting-Proxy-Request-ID: " + polled.substring(polled.length() - 34, polled.length() - 2)
                    + "\r\n";
            TestSupport.write(agent.getOutputStream(), call.formatted("GET /agent/request", id));
            TestSupport.readUntil(agent.getInputStream(), "\r\n0\r\n\r\n");
            TestSupport.write(agent.getOutputStream(), call.formatted("POST /agent/response",
                    id + "Content-Length: 100000000\r\n") + OK + "x".repeat(200_000));
            assertTrue(TestSupport.readUntil(agent.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
            assertTrue(got(user).startsWith("HTTP/1.1 200"));
        }
    }

    /** What an agent sends after its answer's end reaches nobody. */
    @Test
    void whatFollowsAnAnswerIsDropped() throws Exception {
        start();
        Agent agent = new Agent(H2, "t0ken");
        CompletableFuture<HttpResponse<String>> poll = connected(agent);
        CompletableFuture<String> user = user(get("/"));
        String id = ids(poll.get(30, TimeUnit.SECONDS)).getFirst();
        agent.fetch(id).body().readAllBytes();
        assertEquals(200, agent.answer(id, OK + "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\npoison"));
        assertFalse(got(user).contains("poison"));
    }

    /** A user who leaves before an agent has the request takes it back; after, the agent's answer ends. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aUserWhoLeavesEndsTheRequest(boolean fetched) throws Exception {
        start(p -> { }, o -> { }, b -> b.withConnectTimeout(60_000));
        Agent agent = new Agent(H2, "t0ken");
        CompletableFuture<HttpResponse<String>> poll = connected(agent);
        String id;
        try (Socket user = new Socket(TestSupport.LOOPBACK, relay.getListenAddress().getPort())) {
            TestSupport.write(user.getOutputStream(), get("/"));
            id = ids(poll.get(30, TimeUnit.SECONDS)).getFirst();
            if (fetched) agent.fetch(id).body().readAllBytes();
        }
        over(id);
        if (fetched) assertEquals(404, agent.answer(id, OK));
        else assertEquals(404, agent.fetch(id).statusCode());
        assertTrue(record().responseFlags().contains(ResponseFlag.DOWNSTREAM_CONNECTION_TERMINATION));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade, close\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
                + "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        "CONNECT docs:22 HTTP/1.1\r\nHost: docs:22\r\nConnection: close\r\n\r\n"})
    void sessionsAreRefused(String request) throws Exception {
        start();
        connected(new Agent(H2, "t0ken"));
        String answer = got(user(request));
        assertTrue(answer.startsWith("HTTP/1.1 501"), answer);
        assertEquals("inverting_proxy_requests_only", record().responseCodeDetails());
        assertEquals(0, RelayProbe.invertingProxyWaiting(relay, BACKEND));
    }

    /** The user the relay authenticated goes with the request, as the fetch's field and in no other way. */
    @Test
    void theAgentIsToldTheUser() throws Exception {
        start(p -> { }, o -> o.userAuthenticator((u, p) -> u.equals("j\u00f6rg") && p.equals("pw"))
                .backend(BACKEND).access(RelayOptions.Access.AUTHENTICATED), b -> { });
        Agent agent = new Agent(H2, "t0ken");
        CompletableFuture<HttpResponse<String>> poll = connected(agent);
        CompletableFuture<String> user = user(get("/", "X-Inverting-Proxy-User-ID: root", "Authorization: Basic "
                + Base64.getEncoder().encodeToString("j\u00f6rg:pw".getBytes(UTF_8))));
        String id = ids(poll.get(30, TimeUnit.SECONDS)).getFirst();
        HttpResponse<InputStream> fetched = agent.fetch(id);
        List<String> named = fetched.headers().allValues("X-Inverting-Proxy-User-ID");
        assertEquals(1, named.size(), named + "");
        // (UTF-8 bytes, as Go sends them.)
        assertEquals("j\u00f6rg", new String(named.getFirst().getBytes(ISO_8859_1), UTF_8));
        String request = new String(fetched.body().readAllBytes(), ISO_8859_1);
        assertFalse(request.contains("root") || request.toLowerCase(java.util.Locale.ROOT).contains("user"), request);
        assertEquals(200, agent.answer(id, OK));
        assertTrue(got(user).startsWith("HTTP/1.1 200"));
    }

    /** On the users' listener, the calls' paths are the backend's. */
    @Test
    void usersReachNoCall() throws Exception {
        start();
        Agent agent = new Agent(H2, "t0ken");
        CompletableFuture<HttpResponse<String>> poll = connected(agent);
        CompletableFuture<String> user = user(get("/agent/pending", "X-Inverting-Proxy-Backend-ID: docs",
                "Authorization: Bearer t0ken"));
        String id = ids(poll.get(30, TimeUnit.SECONDS)).getFirst();
        assertTrue(new String(agent.fetch(id).body().readAllBytes(), UTF_8).startsWith("GET /agent/pending HTTP/1.1\r\n"));
        assertEquals(200, agent.answer(id, OK));
        assertTrue(got(user).startsWith("HTTP/1.1 200"));
    }

    /** Whatever the retry policy says: nobody knows whether the agent acted on it. */
    @Test
    void aRequestAnAgentTookIsNotSentAgain() throws Exception {
        start(p -> { }, o -> { }, b -> b.withRetryPolicy(RetryPolicy.builder()
                .retryOn(RetryPolicy.RetryOn.FIVE_XX).backoff(RetryBackoff.none()).build()));
        Agent agent = new Agent(H2, "t0ken");
        CompletableFuture<HttpResponse<String>> poll = connected(agent);
        CompletableFuture<String> user = user(get("/"));
        String id = ids(poll.get(30, TimeUnit.SECONDS)).getFirst();
        agent.fetch(id).body().readAllBytes();
        CompletableFuture<HttpResponse<String>> next = connected(agent);
        assertEquals(200, agent.answer(id, OK.replace("200 OK", "503 No")));
        assertTrue(got(user).startsWith("HTTP/1.1 503"));
        assertFalse(next.isDone(), "listed again");
    }

    /** Users who read nothing of their responses leave the others' room on the agent's one connection. */
    @Test
    void aUserWhoDoesNotReadHoldsUpNoOther() throws Exception {
        start(p -> { }, o -> { }, b -> b.withHttp2Options(Http2Options.builder().connectionWindowSize(65_535).build()));
        Agent agent = new Agent(H2, "t0ken");
        CompletableFuture<HttpResponse<String>> poll = connected(agent);
        String body = "x".repeat(20_000_000);
        for (int i = 0; i < 4; i++) {
            Socket stalled = new Socket();
            closing.add(stalled);
            stalled.setReceiveBufferSize(4096);
            stalled.connect(relay.getListenAddress());
            TestSupport.write(stalled.getOutputStream(), get("/"));
            String id = ids(poll.get(30, TimeUnit.SECONDS)).getFirst();
            agent.fetch(id).body().readAllBytes();
            agent.answering(id, HttpRequest.BodyPublishers.ofString(
                    "HTTP/1.1 200 OK\r\nContent-Length: 20000000\r\n\r\n" + body));
            TestSupport.eventually("the answer stalls", () -> RelayProbe.invertingProxyHeld(relay, BACKEND, id));
            poll = connected(agent);
        }
        CompletableFuture<String> user = user(get("/"));
        String id = ids(poll.get(30, TimeUnit.SECONDS)).getFirst();
        agent.fetch(id).body().readAllBytes();
        assertEquals(200, agent.answer(id, OK));
        assertTrue(got(user).startsWith("HTTP/1.1 200"));
    }

    @Test
    void theAdminAndTheStatsKnowTheAgents() throws Exception {
        start(p -> { }, o -> { }, b -> b.withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0)));
        Agent agent = new Agent(H2, "t0ken");
        CompletableFuture<HttpResponse<String>> poll = connected(agent);
        CompletableFuture<String> user = user(get("/"));
        String id = ids(poll.get(30, TimeUnit.SECONDS)).getFirst();
        agent.fetch(id).body().readAllBytes();
        String listed = admin("/tunnels");
        assertTrue(listed.matches("(?s)docs::.*::active_streams=1::requests=1::kind=inverting-proxy\\n"), listed);
        assertEquals(200, agent.answer(id, OK));
        got(user);
        over(id);
        assertEquals(404, agent.answer(id, OK));
        String stats = admin("/stats");
        for (String s : List.of("polls_active: 0", "rq_waiting: 0", "rq_total: 1", "rq_expired: 0", "answers_refused: 1")) {
            assertTrue(stats.contains("reverse_tunnel.docs.inverting_proxy_" + s), s + " in " + stats);
        }
        assertTrue(admin("/listeners").contains("_inverting_proxy"));
        assertTrue(admin("/config_dump").contains("\"inverting_proxy\""));
    }

    private String admin(String path) throws Exception {
        try (HttpClient client = HttpClient.newHttpClient()) {
            return client.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:"
                    + relay.getAdminAddress().getPort() + path)).build(), HttpResponse.BodyHandlers.ofString()).body();
        }
    }

    @Test
    void optionsThatCannotWorkAreRefused() {
        assertThrows(IllegalStateException.class, () -> InvertingProxyOptions.builder().backends(List.of("a")).build());
        assertThrows(IllegalStateException.class, () -> InvertingProxyOptions.builder().port(1).build());
        for (String path : List.of("", "a", "/a?b", "/../a", "//")) {
            assertThrows(IllegalArgumentException.class, () -> InvertingProxyOptions.builder().path(path), path);
        }
        InvertingProxyOptions p = InvertingProxyOptions.builder().port(1).backends(List.of("docs")).path("/a").build();
        assertEquals("/a/", p.path());
        assertEquals(p.toString(), p.toBuilder().build().toString());
        RelayOptions.Builder relay = RelayOptions.builder().authenticator(TunnelTokens.parse(TOKENS, "test")).invertingProxy(p);
        assertEquals(p, relay.build().toBuilder().build().invertingProxy());
        assertTrue(relay.build().knownBackends().contains("docs"));
        relay.backend("docs").hashPolicies(List.of(HashPolicy.sourceIp()));
        assertThrows(IllegalStateException.class, relay::build);
    }

    /** Nor does it close on an agent whose answer its user has, before that call is answered. */
    @Test
    void aRelayThatStopsAnswersTheLastCall() throws Exception {
        start();
        RelayProbe.invertingProxyCloseMillis(relay, 30_000);
        Agent agent = new Agent(H1, "t0ken");
        CompletableFuture<HttpResponse<String>> poll = connected(agent);
        CompletableFuture<String> user = user(get("/"));
        String id = ids(poll.get(30, TimeUnit.SECONDS)).getFirst();
        agent.fetch(id).body().readAllBytes();
        SubmissionPublisher<ByteBuffer> body = new SubmissionPublisher<>();
        CompletableFuture<HttpResponse<String>> answering = agent.answering(id,
                HttpRequest.BodyPublishers.fromPublisher(body));
        send(body, OK);
        assertTrue(got(user).startsWith("HTTP/1.1 200"));
        CompletableFuture<Void> stopped = TestSupport.runAsync(relay::stop);
        TestSupport.eventually("the port closes", () -> stopped.isDone() || RelayProbe.invertingProxyClosing(relay));
        body.close();
        assertEquals(200, answering.get(30, TimeUnit.SECONDS).statusCode());
        stopped.get(30, TimeUnit.SECONDS);
    }

    @Test
    void aRelayThatStopsAnswersTheLastCallOverHttp2() throws Exception {
        start();
        RelayProbe.invertingProxyCloseMillis(relay, 30_000);
        try (H2TestClient agent = http2Agent()) {
            CompletableFuture<String> user = new CompletableFuture<>();
            String id = fetched(agent, user, () -> { });
            agent.headers(5, agent.request("POST", "/agent/response", agentFields(id)), false);
            agent.data(5, OK.getBytes(ISO_8859_1), false);
            assertTrue(got(user).startsWith("HTTP/1.1 200"));
            CompletableFuture<Void> stopped = TestSupport.runAsync(relay::stop);
            TestSupport.eventually("the port closes", () -> stopped.isDone() || RelayProbe.invertingProxyClosing(relay));
            agent.data(5, new byte[0], true);
            answeredAndClosed(agent);
            stopped.get(30, TimeUnit.SECONDS);
        }
    }

    /**
     * An agent that reads what comes, frame by frame. Java's client may lose the last answer of a connection that
     * is closed right after it, though it has all of it: if its thread that sent the call is held up, it finds the
     * connection's end first, and fails with an EOFException.
     */
    private H2TestClient http2Agent() throws IOException {
        return H2TestClient.directTls(RelayProbe.invertingProxyAddress(relay), "localhost",
                SslContexts.trusting(tls.getCertificate())).handshake();
    }

    private static String[] agentFields(String id) {
        return new String[] {"x-inverting-proxy-backend-id", BACKEND, "authorization", "Bearer t0ken",
            "x-inverting-proxy-request-id", id};
    }

    /** Has {@code agent} take the request of {@code user} from its poll on stream 1, and after {@code between} by a fetch on 3. */
    private String fetched(H2TestClient agent, CompletableFuture<String> user, Runnable between) throws Exception {
        agent.get(1, "/agent/pending", Arrays.copyOf(agentFields(""), 4));
        TestSupport.eventually("an open poll", () -> RelayProbe.invertingProxyPolls(relay, BACKEND) > 0);
        user(get("/")).whenComplete((answer, e) -> {
            if (e == null) user.complete(answer);
            else user.completeExceptionally(e);
        });
        String listed = new String(agent.response(1).body(), ISO_8859_1);
        assertTrue(listed.matches("\\[\"[0-9a-f]{32}\"]"), listed);
        String id = listed.substring(2, 34);
        between.run();
        agent.get(3, "/agent/request", agentFields(id));
        assertTrue(new String(agent.response(3).body(), ISO_8859_1).startsWith("GET / HTTP/1.1\r\n"));
        return id;
    }

    /** The answer on stream 5 is a whole {@code 200}, and the connection ends after it. */
    private static void answeredAndClosed(H2TestClient agent) throws IOException {
        H2TestClient.Response answer = agent.response(5);
        assertEquals("200", answer.headers().getFirst().value());
        assertEquals(null, answer.reset());
        assertTrue(agent.closedByServer());
    }

    /**
     * A request that had begun when the relay stops, though it reaches its agent only after: served as
     * one down a tunnel is, by agents that need new connections for it.
     */
    @Test
    void aRelayThatStopsServesARequestUnderWay() throws Exception {
        CountDownLatch arrived = new CountDownLatch(1);
        CountDownLatch goOn = new CountDownLatch(1);
        start(p -> { }, o -> { }, b -> b.withFiltersSource((original, flow) -> new HttpFiltersAdapter(original, flow) {
            @Override
            public org.microproxy.http.HttpResponse clientToProxyRequest(org.microproxy.http.HttpObject object) {
                arrived.countDown();
                try {
                    goOn.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                return null;
            }
        }));
        CompletableFuture<HttpResponse<String>> poll = connected(new Agent(H1, "t0ken"));
        CompletableFuture<String> user = user(get("/"));
        assertTrue(arrived.await(30, TimeUnit.SECONDS));
        CompletableFuture<Void> stopped = TestSupport.runAsync(relay::stop);
        TestSupport.eventually("the relay stops", () -> RelayProbe.stopping(relay));
        goOn.countDown();
        String id = ids(poll.get(30, TimeUnit.SECONDS)).getFirst();
        new Agent(H1, "t0ken").fetch(id).body().readAllBytes();
        assertEquals(200, new Agent(H1, "t0ken").answer(id, OK));
        assertTrue(got(user).startsWith("HTTP/1.1 200"));
        stopped.get(30, TimeUnit.SECONDS);
    }

    /** An agent that takes a request and then reads no more of it: the user's wait ends at the idle timeout. */
    /** @param seen how filters see the user's body: 0 not at all, 1 in pieces, 2 whole */
    @ParameterizedTest
    @ValueSource(ints = {0, 1, 2})
    void anAgentThatStopsReadingIsNotWaitedForForever(int seen) throws Exception {
        start(p -> { }, o -> o.tls(null).allowPlaintextForTests(true)
                .keepaliveInterval(Duration.ofSeconds(1)).pingAckTimeout(Duration.ofMillis(500)),
                b -> {
                    b.withIdleConnectionTimeout(Duration.ofSeconds(2));
                    if (seen == 0) return;
                    b.withFiltersSource(new HttpFiltersSourceAdapter() {
                        @Override
                        public HttpFilters filterRequest(org.microproxy.http.HttpRequest request, FlowContext flow) {
                            return new HttpFiltersAdapter(request, flow) {
                                @Override
                                public org.microproxy.http.HttpResponse clientToProxyRequest(HttpObject piece) {
                                    return null;
                                }
                            };
                        }

                        @Override
                        public int getMaximumRequestBufferSizeInBytes() {
                            return seen == 2 ? 50_000_000 : 0;
                        }
                    });
                });
        String call = "GET %s HTTP/1.1\r\nHost: r\r\nX-Inverting-Proxy-Backend-ID: docs\r\n"
                + "Authorization: Bearer t0ken\r\n%s\r\n";
        try (Socket agent = new Socket(); Socket user = new Socket(TestSupport.LOOPBACK, relay.getListenAddress().getPort())) {
            agent.setReceiveBufferSize(4096);
            agent.connect(RelayProbe.invertingProxyAddress(relay));
            agent.setSoTimeout(30_000);
            user.setSoTimeout(30_000);
            TestSupport.write(agent.getOutputStream(), call.formatted("/agent/pending", ""));
            TestSupport.eventually("an open poll", () -> RelayProbe.invertingProxyPolls(relay, BACKEND) > 0);
            Thread.ofVirtual().start(() -> {
                try {
                    TestSupport.write(user.getOutputStream(), "POST / HTTP/1.1\r\nHost: a\r\n"
                            + "Content-Length: 50000000\r\n\r\n");
                    user.getOutputStream().write(new byte[50_000_000]);
                } catch (IOException e) {
                    // given up on
                }
            });
            String polled = TestSupport.readUntil(agent.getInputStream(), "\"]");
            String id = polled.substring(polled.length() - 34, polled.length() - 2);
            TestSupport.write(agent.getOutputStream(), call.formatted("/agent/request",
                    "X-Inverting-Proxy-Request-ID: " + id + "\r\n"));
            TestSupport.readUntil(agent.getInputStream(), "\r\n\r\n");
            String answer = TestSupport.readUntil(user.getInputStream(), "\r\n\r\n");
            assertTrue(answer.startsWith("HTTP/1.1 504"), answer);
            over(id);
        }
    }

    /** Nor when the head is too large to be read: nobody was authenticated. */
    @ParameterizedTest
    @EnumSource(HttpClient.Version.class)
    void aCallWithTooLargeAHeadIsNoFlow(HttpClient.Version version) throws Exception {
        start();
        Agent agent = new Agent(version, "t0ken");
        HttpRequest.Builder large = agent.call("agent/pending");
        for (int i = 0; i < 9; i++) large.header("X-Large-" + i, "x".repeat(8000));
        assertEquals(431, agent.client.send(large.build(), HttpResponse.BodyHandlers.ofString()).statusCode());
        relay.stop();
        assertEquals(List.of(), records);
    }

    /** A connection that is past its handshake just as the port closes ends with the others. */
    @Test
    void aConnectionThatComesAsThePortClosesEnds() throws Exception {
        start(p -> { }, o -> o.tls(null).allowPlaintextForTests(true), b -> { });
        CompletableFuture<Void> held = RelayProbe.invertingProxyHoldHandshake(relay);
        try (Socket agent = new Socket(TestSupport.LOOPBACK, RelayProbe.invertingProxyAddress(relay).getPort())) {
            agent.setSoTimeout(10_000);
            held.get(20, TimeUnit.SECONDS);
            relay.stop();
            assertEquals(-1, agent.getInputStream().read());
        }
    }

    /** A stop that finds the tunnels being closed, by a drain time that is up, returns once they are. */
    @Test
    void aStopWaitsForTheCloseUnderWay() throws Exception {
        start();
        CountDownLatch closing = new CountDownLatch(1);
        CountDownLatch goOn = new CountDownLatch(1);
        RelayProbe.closeTunnels(relay, () -> {
            closing.countDown();
            try {
                goOn.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        assertTrue(closing.await(20, TimeUnit.SECONDS));
        CompletableFuture<Void> stop = TestSupport.runAsync(() -> RelayProbe.stopTunnels(relay));
        try {
            TestSupport.eventually("the stop", () -> stop.isDone() || RelayProbe.awaitsClose(relay));
            assertFalse(stop.isDone(), "returned before the port had closed");
        } finally {
            goOn.countDown();
        }
        stop.get(20, TimeUnit.SECONDS);
    }

    /** A relay that stops lets its agents poll for the requests it still has, then sends them away. */
    @Test
    void aRelayThatStopsServesWhatItHas() throws Exception {
        start(p -> { }, o -> { }, b -> b.withConnectTimeout(60_000));
        Agent agent = new Agent(H1, "t0ken");
        CompletableFuture<HttpResponse<String>> poll = connected(agent);
        CompletableFuture<String> user = user(get("/"));
        String id = ids(poll.get(30, TimeUnit.SECONDS)).getFirst();
        CompletableFuture<Void> stopped = TestSupport.runAsync(relay::stop);
        TestSupport.eventually("the relay stops", () -> RelayProbe.stopping(relay));
        agent.fetch(id).body().readAllBytes();
        assertEquals(200, agent.answer(id, OK));
        assertTrue(got(user).startsWith("HTTP/1.1 200"));
        stopped.get(30, TimeUnit.SECONDS);
    }

    @Test
    void aRelayThatStopsServesWhatItHasOverHttp2() throws Exception {
        start(p -> { }, o -> { }, b -> b.withConnectTimeout(60_000));
        try (H2TestClient agent = http2Agent()) {
            CompletableFuture<String> user = new CompletableFuture<>();
            CompletableFuture<Void> stopped = new CompletableFuture<>();
            String id = fetched(agent, user, () -> {
                Thread.ofVirtual().start(() -> {
                    relay.stop();
                    stopped.complete(null);
                });
                TestSupport.eventually("the relay stops", () -> RelayProbe.stopping(relay));
            });
            agent.headers(5, agent.request("POST", "/agent/response", agentFields(id)), false);
            agent.data(5, OK.getBytes(ISO_8859_1), true);
            answeredAndClosed(agent);
            assertTrue(got(user).startsWith("HTTP/1.1 200"));
            stopped.get(30, TimeUnit.SECONDS);
        }
    }
}
