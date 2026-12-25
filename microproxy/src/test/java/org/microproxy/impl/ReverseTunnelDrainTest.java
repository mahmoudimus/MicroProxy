package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.SSLContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.AgentOptions;
import org.microproxy.FlowContext;
import org.microproxy.FlowRecord;
import org.microproxy.Http2Options;
import org.microproxy.HttpFilters;
import org.microproxy.HttpFiltersAdapter;
import org.microproxy.HttpFiltersSource;
import org.microproxy.HttpFiltersSourceAdapter;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.MicroProxy;
import org.microproxy.RecordedFlows;
import org.microproxy.RelayOptions;
import org.microproxy.ResponseFlag;
import org.microproxy.RetryBackoff;
import org.microproxy.ReverseProxyMode;
import org.microproxy.SslContextSource;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.TunnelTokens;
import org.microproxy.frames.FrameDirection;
import org.microproxy.frames.FrameInterceptor;
import org.microproxy.frames.Http2Frame;
import org.microproxy.http.HttpRequest;
import org.microproxy.tls.CertificateAuthority;

/**
 * Several agents of one backend on a real relay, each a real agent in front of an origin of its
 * own, and users on the relay's HTTP/1 listener: an agent that stops (GOAWAY) gets no new streams
 * while its stream in flight finishes; one that drops abruptly fails its request in flight with
 * {@code 502} and the others take the rest; an agent whose target fails its health checks pauses
 * its tunnel (SETTINGS_MAX_CONCURRENT_STREAMS 0) and the relay routes around it, answering {@code
 * 503 UH} once every agent has paused; and a request that crosses the pause goes again on another
 * agent.
 */
class ReverseTunnelDrainTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("drain-test-ca");
    private static final SSLContext TUNNEL_TLS = CA.serverContext("localhost");
    private static final SSLContext AGENT_TLS = CA.clientContext();
    private static final String TOKEN = "n0tebooks-t0ken";
    private static final TunnelTokens TOKENS = TunnelTokens.parse("notebooks=" + TOKEN, "test");
    /** The body of /big: 1 MiB that no two offsets repeat within 251 bytes. */
    private static final byte[] BIG = big(1 << 20);

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    private final RecordedFlows flows = new RecordedFlows();
    private DefaultHttpProxyServer relay;

    @AfterEach
    void tearDown() throws Exception {
        for (int i = closing.size() - 1; i >= 0; i--) {
            try {
                closing.get(i).close();
            } catch (Exception e) {
                // next
            }
        }
    }

    private static byte[] big(int n) {
        byte[] b = new byte[n];
        for (int i = 0; i < n; i++) b[i] = (byte) (i % 251);
        return b;
    }

    // ---- origins ----------------------------------------------------------------------------------

    /**
     * An agent's origin: /who answers its name; /hang waits for {@link #release} before it
     * answers its name; /big sends half of {@link #BIG}, waits for {@link #release}, and sends the
     * rest; /healthz answers {@link #health}.
     */
    final class Origin {
        final String name;
        final AtomicInteger health = new AtomicInteger(200);
        final AtomicInteger whoHits = new AtomicInteger();
        final AtomicInteger entered = new AtomicInteger();
        final CountDownLatch release = new CountDownLatch(1);
        final HttpServer server;

        Origin(String name) {
            this.name = name;
            server = TestSupport.origin(exchange -> {
                String path = exchange.getRequestURI().getPath();
                byte[] body = name.getBytes(StandardCharsets.UTF_8);
                switch (path) {
                    case "/healthz" -> {
                        exchange.sendResponseHeaders(health.get(), -1);
                        exchange.close();
                        return;
                    }
                    case "/who" -> whoHits.incrementAndGet();
                    case "/hang" -> {
                        entered.incrementAndGet();
                        await(release);
                    }
                    case "/big" -> {
                        exchange.sendResponseHeaders(200, BIG.length);
                        OutputStream out = exchange.getResponseBody();
                        out.write(BIG, 0, BIG.length / 2);
                        out.flush();
                        entered.incrementAndGet();
                        await(release);
                        out.write(BIG, BIG.length / 2, BIG.length - BIG.length / 2);
                        exchange.close();
                        return;
                    }
                    default -> {
                        // the name
                    }
                }
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
                exchange.close();
            });
            closing.add(() -> server.stop(0));
            closing.add(release::countDown);
        }

        ReverseProxyMode target() {
            return ReverseProxyMode.parse("http://127.0.0.1:" + server.getAddress().getPort());
        }
    }

    private static void await(CountDownLatch latch) {
        try {
            TestSupport.await(latch, 30, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    // ---- relay and agents -------------------------------------------------------------------------

    private DefaultHttpProxyServer relay(FrameInterceptor interceptor) {
        return relay(interceptor, null);
    }

    private DefaultHttpProxyServer relay(FrameInterceptor interceptor, HttpFiltersSource filters) {
        SslContextSource tls = () -> TUNNEL_TLS;
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0)
                .withRelay(RelayOptions.builder().authenticator(TOKENS).tunnelPort(0).tls(tls)
                        .defaultBackend("notebooks").build())
                .plusActivityTracker(flows);
        if (interceptor != null) b.withFrameInterceptor(interceptor);
        if (filters != null) b.withFiltersSource(filters);
        relay = (DefaultHttpProxyServer) b.start();
        closing.add(relay::abort);
        return relay;
    }

    private TunnelRegistry registry() {
        return relay.tunnels;
    }

    /** A real agent of backend notebooks in front of {@code origin}, with one tunnel, connected once this returns. */
    private HttpProxyServer agent(Origin origin, boolean healthCheck) {
        return agent(origin, healthCheck, 100);
    }

    /** {@link #agent(Origin, boolean)} that takes {@code streams} requests at once. */
    private HttpProxyServer agent(Origin origin, boolean healthCheck, int streams) {
        int before = registry().tunnels("notebooks").size();
        AgentOptions.Builder options = AgentOptions.builder()
                .relay(URI.create("https://localhost:" + ((TunnelListener) relay.tunnel).address().getPort()))
                .backend("notebooks").target(origin.target()).token(() -> TOKEN).trust(AGENT_TLS).connections(1)
                .backoff(RetryBackoff.fixed(Duration.ofMillis(50)));
        if (healthCheck) options.healthCheck("/healthz", Duration.ofMillis(25), Duration.ofSeconds(2), 2, 2);
        // (The window is an hour, so that no limit depends on how fast a test is.)
        HttpProxyServer agent = TestBootstrap.bootstrap().withDrainTime(Duration.ofSeconds(20)).withAgent(options.build())
                .withHttp2Options(Http2Options.builder().rateWindow(Duration.ofHours(1)).maxConcurrentStreams(streams).build()).start();
        closing.add(agent::abort);
        TestSupport.eventually("the tunnel of agent " + origin.name,
                () -> registry().tunnels("notebooks").size() == before + 1);
        return agent;
    }

    /** How many of the backend's tunnels take new streams and are paused (SETTINGS_MAX_CONCURRENT_STREAMS 0). */
    private long paused() {
        return registry().tunnels("notebooks").stream().filter(Http2UpstreamConnection::refusesStreams).count();
    }

    // ---- users ------------------------------------------------------------------------------------

    record Response(int status, Map<String, String> headers, byte[] body) {
        String text() {
            return new String(body, StandardCharsets.UTF_8);
        }
    }

    private Response get(String path) throws IOException {
        try (Socket s = new Socket(TestSupport.LOOPBACK, relay.getListenAddress().getPort())) {
            s.setSoTimeout(30_000);
            TestSupport.write(s.getOutputStream(), "GET " + path + " HTTP/1.1\r\nHost: notebooks.relay.test\r\n\r\n");
            return read(s.getInputStream());
        }
    }

    private CompletableFuture<Response> getAsync(String path) {
        CompletableFuture<Response> f = new CompletableFuture<>();
        Thread.ofVirtual().start(() -> {
            try {
                f.complete(get(path));
            } catch (Throwable e) {
                f.completeExceptionally(e);
            }
        });
        return f;
    }

    private static Response read(InputStream in) throws IOException {
        String head = TestSupport.readUntil(in, "\r\n\r\n");
        if (head.isEmpty()) throw new IOException("the relay closed the connection without a response");
        String[] lines = head.split("\r\n");
        int status = Integer.parseInt(lines[0].split(" ")[1]);
        Map<String, String> headers = new TreeMap<>();
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon > 0) {
                headers.put(lines[i].substring(0, colon).strip().toLowerCase(Locale.ROOT), lines[i].substring(colon + 1).strip());
            }
        }
        String length = headers.get("content-length");
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        if (length != null) {
            body.write(in.readNBytes(Integer.parseInt(length)));
        } else if ("chunked".equalsIgnoreCase(headers.get("transfer-encoding"))) {
            while (true) {
                int size = Integer.parseInt(TestSupport.readUntil(in, "\r\n").strip(), 16);
                body.write(in.readNBytes(size));
                TestSupport.readUntil(in, "\r\n");
                if (size == 0) break;
            }
        }
        return new Response(status, headers, body.toByteArray());
    }

    /** Sends {@code n} requests for /who one after another; the names that answered. */
    private List<String> who(int n) throws IOException {
        List<String> names = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            Response r = get("/who");
            assertEquals(200, r.status(), r.text());
            names.add(r.text());
        }
        return names;
    }

    /** The one of {@code origins} whose /hang or /big has been entered, once one has. */
    private static Origin entered(Origin... origins) {
        TestSupport.eventually("a request at an origin", () -> {
            for (Origin o : origins) if (o.entered.get() > 0) return true;
            return false;
        });
        for (Origin o : origins) if (o.entered.get() > 0) return o;
        throw new AssertionError();
    }

    // ---- tests --------------------------------------------------------------------------------------

    @Test
    void anAgentThatStopsGetsNoNewStreamsAndItsStreamInFlightFinishesByteExact() throws Exception {
        relay(null);
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        HttpProxyServer agentA = agent(a, false);
        HttpProxyServer agentB = agent(b, false);

        CompletableFuture<Response> big = getAsync("/big");
        Origin x = entered(a, b);
        Origin y = x == a ? b : a;
        HttpProxyServer stopping = x == a ? agentA : agentB;

        // Its stop sends GOAWAY: the relay takes it out of the backend's tunnels at once.
        Thread stopper = Thread.ofVirtual().start(stopping::stop);
        TestSupport.eventually("the relay sees the GOAWAY", () -> registry().tunnels("notebooks").size() == 1);
        List<TunnelRegistry.Agent> listed = registry().snapshot();
        assertEquals(2, listed.size(), "still listed while its stream is in flight: " + listed);
        assertEquals(1, listed.stream().filter(ag -> ag.goingAway() && ag.activeStreams() == 1).count(), listed.toString());

        assertEquals(java.util.Collections.nCopies(10, y.name), who(10), "every new request goes to the other agent");
        assertEquals(0, x.whoHits.get());

        x.release.countDown();
        Response r = big.get(30, TimeUnit.SECONDS);
        assertEquals(200, r.status());
        assertEquals(BIG.length, r.body().length);
        assertArrayEquals(BIG, r.body(), "the body in flight finished byte-exact");
        stopper.join(30_000);
        assertFalse(stopper.isAlive(), "the agent's stop returned once its stream finished");
        TestSupport.eventually("the stopped agent's tunnel closed", () -> registry().snapshot().size() == 1);
        assertEquals(java.util.Collections.nCopies(3, y.name), who(3));
    }

    @Test
    void anAgentThatDropsFailsItsRequestInFlightWith502AndTheOthersTakeTheRest() throws Exception {
        relay(null);
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        HttpProxyServer agentA = agent(a, false);
        HttpProxyServer agentB = agent(b, false);

        CompletableFuture<Response> hung = getAsync("/hang");
        Origin x = entered(a, b);
        Origin y = x == a ? b : a;
        (x == a ? agentA : agentB).abort();

        Response r = hung.get(30, TimeUnit.SECONDS);
        assertEquals(502, r.status(), r.text());
        assertEquals(1, x.entered.get());
        assertEquals(0, y.entered.get(), "the request in flight was not sent again");
        TestSupport.eventually("the relay forgets the dropped tunnel", () -> registry().tunnels("notebooks").size() == 1);
        assertEquals(java.util.Collections.nCopies(10, y.name), who(10));
    }

    @Test
    void anAgentWhoseTargetIsUnhealthyIsRoutedAroundAndAllPausedIs503Uh() throws Exception {
        relay(null);
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        agent(a, true);
        agent(b, true);
        assertEquals(0, paused());

        // a's target fails its checks: within the threshold (2 x 25 ms, plus a round trip) its
        // tunnel tells the relay it takes no streams, and every request goes to b.
        long start = System.nanoTime();
        a.health.set(500);
        TestSupport.eventually("a's tunnel paused", () -> paused() == 1);
        long tookMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
        assertTrue(tookMillis < 5_000, "paused after " + tookMillis + " ms");
        assertEquals(2, registry().tunnels("notebooks").size(), "a's tunnel stays connected");
        assertEquals(java.util.Collections.nCopies(10, "b"), who(10));
        assertEquals(0, a.whoHits.get());

        // Both paused: no agent takes streams, 503 with UH (not UO, which would wait for room).
        b.health.set(500);
        TestSupport.eventually("both paused", () -> paused() == 2);
        Response none = get("/who?none");
        assertEquals(503, none.status());
        FlowRecord record = flows.await("the record of /who?none",
                f -> f.request() != null && "/who?none".equals(f.request().uri()));
        assertEquals(Set.of(ResponseFlag.NO_HEALTHY_UPSTREAM), record.responseFlags());
        assertEquals("proxy_failure:no_tunnel_agent", record.responseCodeDetails());

        // Healthy again: both tunnels take streams, two requests at once go one to each agent.
        a.health.set(200);
        b.health.set(200);
        TestSupport.eventually("both resumed", () -> paused() == 0);
        CompletableFuture<Response> first = getAsync("/hang");
        entered(a, b);
        CompletableFuture<Response> second = getAsync("/hang");
        TestSupport.eventually("one request at each origin", () -> a.entered.get() == 1 && b.entered.get() == 1);
        a.release.countDown();
        b.release.countDown();
        List<String> names = new ArrayList<>(List.of(first.get(30, TimeUnit.SECONDS).text(),
                second.get(30, TimeUnit.SECONDS).text()));
        names.sort(null);
        assertEquals(List.of("a", "b"), names);
    }

    @Test
    void aRequestThatCrossesThePauseIsSentAgainOnAnotherAgent() throws Exception {
        // The relay reads a's SETTINGS_MAX_CONCURRENT_STREAMS 0 only once the test lets it: until
        // then it still sends a requests, which a's agent refuses (REFUSED_STREAM).
        CountDownLatch held = new CountDownLatch(1);
        CountDownLatch letGo = new CountDownLatch(1);
        AtomicInteger headersWhileHeld = new AtomicInteger();
        closing.add(letGo::countDown);
        FrameInterceptor interceptor = (frame, direction, context) -> {
            if (direction == FrameDirection.FROM_SERVER && frame instanceof Http2Frame.Settings s && !s.ack()
                    && Long.valueOf(0).equals(s.values().get(io.github.mahmoudimus.http2.Http2Settings.MAX_CONCURRENT_STREAMS))) {
                held.countDown();
                await(letGo);
            } else if (direction == FrameDirection.TO_SERVER && frame instanceof Http2Frame.Headers
                    && held.getCount() == 0 && letGo.getCount() > 0) {
                headersWhileHeld.incrementAndGet();
            }
            return frame;
        };
        relay(interceptor);
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        agent(b, false);
        // b has a stream open, so the relay's next request goes to a, which has none.
        CompletableFuture<Response> hung = getAsync("/hang");
        TestSupport.eventually("b's /hang", () -> b.entered.get() == 1);
        agent(a, true);

        a.health.set(500);
        assertTrue(held.await(10, TimeUnit.SECONDS), "a paused");
        assertEquals(0, paused(), "the relay has not read it");
        CompletableFuture<Response> crossing = getAsync("/who");
        TestSupport.eventually("the request sent to a", () -> headersWhileHeld.get() == 1);
        letGo.countDown();

        Response r = crossing.get(30, TimeUnit.SECONDS);
        assertEquals(200, r.status(), r.text());
        assertEquals("b", r.text(), "sent again on b");
        assertEquals(0, a.whoHits.get(), "a's agent refused it unprocessed");
        assertEquals(1, b.whoHits.get());
        TestSupport.eventually("a's tunnel paused", () -> paused() == 1);
        b.release.countDown();
        assertEquals(200, hung.get(30, TimeUnit.SECONDS).status());
    }

    /**
     * Requests that have a place on a tunnel as its agent pauses go to another agent. Sent all the
     * same, they would be refused, and once the pause is acknowledged the agent counts refusals: two
     * pauses with 60 requests each would be over its 100, and end the tunnel.
     */
    @Test
    void requestsWithAPlaceOnATunnelThatPausesAreSentOnAnotherAgent() throws Exception {
        AtomicInteger refused = new AtomicInteger();
        FrameInterceptor interceptor = (frame, direction, context) -> {
            if (direction == FrameDirection.FROM_SERVER && frame instanceof Http2Frame.RstStream) refused.incrementAndGet();
            return frame;
        };
        AtomicInteger placed = new AtomicInteger();
        AtomicReference<CountDownLatch> send = new AtomicReference<>(new CountDownLatch(1));
        closing.add(() -> send.get().countDown());
        relay(interceptor, new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest request, FlowContext flow) {
                return new HttpFiltersAdapter(request) {
                    @Override
                    public void proxyToServerRequestSending() {
                        CountDownLatch latch = send.get();
                        placed.incrementAndGet();
                        // (For as long as the test takes: it, or its end, opens every latch.)
                        try {
                            latch.await();
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                    }
                };
            }
        });
        Origin a = new Origin("a");
        Origin b = new Origin("b");
        agent(a, true);
        // (Room for all: a place the relay has back, b may not have back yet.)
        agent(b, false, 240);
        for (int round = 1; round <= 2; round++) {
            // The relay's requests go to the tunnel with the fewest: 60 to each.
            List<CompletableFuture<Response>> requests = new ArrayList<>();
            for (int i = 0; i < 120; i++) requests.add(getAsync("/who"));
            TestSupport.eventually("a place for each", () -> placed.get() == 120);
            assertEquals(List.of(60, 60), registry().snapshot().stream().map(TunnelRegistry.Agent::activeStreams).toList());
            a.health.set(500);
            TestSupport.eventually("a's tunnel paused", () -> paused() == 1);

            CountDownLatch now = send.getAndSet(new CountDownLatch(1));
            placed.set(0);
            now.countDown();
            // (Those sent again pass the filter again.)
            TestSupport.eventually("a's requests sent again, round " + round, () -> placed.get() == 60);
            send.getAndSet(new CountDownLatch(1)).countDown();
            for (CompletableFuture<Response> r : requests) assertEquals("b", r.get(30, TimeUnit.SECONDS).text());
            placed.set(0);
            a.health.set(200);
            TestSupport.eventually("a's tunnel resumed, all places free", () -> paused() == 0
                    && registry().snapshot().stream().allMatch(t -> t.activeStreams() == 0));
        }
        assertEquals(0, refused.get(), "sent to the paused agent");
        assertEquals(0, a.whoHits.get());
        assertEquals(2, registry().tunnels("notebooks").size());
    }
}
