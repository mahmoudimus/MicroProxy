package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http2.Frame;
import io.github.mahmoudimus.http2.HeaderField;
import java.io.IOException;
import java.net.Socket;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.impl.TunnelProbe;

/**
 * Users who cancel their requests, and what an agent's tunnel, which all of them share, makes of it: one
 * opened over HTTP/1.1, or over HTTP/2.
 */
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class ReverseTunnelCancelTest {

    private static final String HOST = "notebooks.relay.test";

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    private final CountDownLatch release = new CountDownLatch(1);
    private ReverseTunnelHarness tunnel;

    @AfterEach
    void tearDown() throws Exception {
        release.countDown();
        if (tunnel != null) tunnel.close();
        for (int i = closing.size() - 1; i >= 0; i--) closing.get(i).close();
    }

    /**
     * A backend that counts requests in {@code arrived}, answers {@code /answered} once released, and
     * counts the connections of the others as they are closed, in {@code left}.
     */
    private String backend(AtomicInteger arrived, AtomicInteger left) {
        TestSupport.RawServer origin = TestSupport.rawServer(socket -> {
            String head = TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n");
            arrived.incrementAndGet();
            if (head.startsWith("GET /answered ")) {
                release.await();
                TestSupport.write(socket.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                return;
            }
            // (Never answered: this ends only as the agent closes the connection.)
            try {
                if (socket.getInputStream().read() < 0) left.incrementAndGet();
            } catch (IOException e) {
                left.incrementAndGet();
            }
        });
        closing.add(origin);
        return "http://127.0.0.1:" + origin.port();
    }

    private H2TestClient user() throws IOException {
        H2TestClient c = H2TestClient.cleartext(tunnel.userAddress(), HOST).handshake();
        closing.add(c);
        c.tls.setSoTimeout(60_000);
        return c;
    }

    private final org.microproxy.stats.StatsRegistry stats = org.microproxy.stats.StatsRegistry.builder().build();

    private void relay(HttpProxyServerBootstrap b) {
        b.withHttp2Cleartext(true).withStats(stats).withIdleConnectionTimeout(Duration.ofMinutes(10));
    }

    /** The tunnels there were at the start are there still: none closed, and was dialled again. */
    private void assertSameTunnels(int tunnels, boolean http2) {
        assertEquals(http2 ? tunnels : 0, TunnelProbe.agentStreams(tunnel.relay()), "opened over HTTP/2");
        assertEquals(tunnels, tunnel.agentsConnected());
        assertEquals(tunnels, MetricsAssertions.value(stats, "reverse_tunnel." + ReverseTunnelHarness.BACKEND + ".cx_total"));
    }

    private static void await(String what, java.util.function.BooleanSupplier condition) {
        ReverseTunnelHarness.await(what, condition);
    }

    /** The rate window is an hour, so that no limit depends on how fast the test is. */
    private static Http2Options.Builder limits() {
        return Http2Options.builder().rateWindow(Duration.ofHours(1));
    }

    /** Every user stays within the relay's limit; all of them together are over the agent's. */
    @ParameterizedTest
    @CsvSource({"false, 1, 3, 50", "false, 2, 60, 4", "true, 1, 3, 50"})
    void aTunnelOutlivesItsUsersCancelledRequests(boolean http2, int tunnels, int connections, int requests) throws Exception {
        AtomicInteger arrived = new AtomicInteger();
        AtomicInteger left = new AtomicInteger();
        Set<Long> carrying = ConcurrentHashMap.newKeySet();
        tunnel = ReverseTunnelHarness.builder(backend(arrived, left)).connections(tunnels).relay(this::relay)
                .agentOptions(o -> o.http2(http2))
                .agent(b -> b.withHttp2Options(limits().build()).withIdleConnectionTimeout(Duration.ofMinutes(10))
                        .withFiltersSource(new HttpFiltersSourceAdapter() {
                            @Override
                            public HttpFilters filterRequest(HttpRequest request, FlowContext flow) {
                                if (request.uri().endsWith("/answered")) carrying.add(flow.getConnectionId());
                                return new HttpFiltersAdapter(request);
                            }
                        })).start();
        // Every tunnel has a waiting request, whichever of them the cancelled ones cross: the relay
        // sends each to the tunnel with the fewest, so one that has none yet.
        List<H2TestClient> others = new ArrayList<>();
        while (others.size() < tunnels) {
            H2TestClient other = user();
            other.get(1, "/answered");
            others.add(other);
            await("the others' requests", () -> arrived.get() == others.size());
        }
        assertEquals(tunnels, carrying.size());

        List<H2TestClient> users = new ArrayList<>();
        for (int i = 0; i < connections; i++) users.add(user());
        for (int n = 0; n < requests; n++) {
            for (H2TestClient u : users) u.get(2 * n + 1, "/never");
            int sent = (n + 1) * connections;
            await("the backend to have " + sent + " requests", () -> arrived.get() >= others.size() + sent);
            for (H2TestClient u : users) u.rst(2 * n + 1, ErrorCode.CANCEL);
            await("their connections to the backend closed", () -> left.get() >= sent);
        }

        release.countDown();
        for (H2TestClient other : others) assertEquals("200 ok", summary(other.response(1)));
        assertSameTunnels(tunnels, http2);
        assertEquals(others.size() + connections * requests, arrived.get());
    }

    private static String summary(H2TestClient.Response r) {
        return r.reset() != null ? r.reset().toString() : r.status() + " " + r.text();
    }

    /** What a user reads, and stops reading, costs the tunnel none of the agent's limits on its relay. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aTunnelOutlivesItsUsersDownloads(boolean http2) throws Exception {
        int size = 4 << 20;
        TestSupport.RawServer origin = TestSupport.rawServer(socket -> {
            TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n");
            TestSupport.write(socket.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: " + size + "\r\n\r\n");
            socket.getOutputStream().write(new byte[size]);
        });
        closing.add(origin);
        tunnel = ReverseTunnelHarness.builder("http://127.0.0.1:" + origin.port()).relay(this::relay)
                .agentOptions(o -> o.http2(http2))
                .agent(b -> b.withHttp2Options(limits().maxWindowUpdates(5).maxResets(3).build())).start();
        H2TestClient other = user();
        other.get(1, "/all");
        Frame first = other.awaitFrame(f -> f instanceof Frame.Data);
        other.pending.add(first);
        H2TestClient user = user();
        user.writer.writeWindowUpdate(0, 16 << 20); // (Ten responses' first windows fit.)
        for (int id = 1; id <= 19; id += 2) {
            user.get(id, "/some");
            int stream = id;
            user.awaitFrame(f -> f instanceof Frame.Data d && d.streamId() == stream);
        }
        // (All at once: of the resets that their streams account for, no more than the limit are kept.)
        for (int id = 1; id <= 19; id += 2) user.rst(id, ErrorCode.CANCEL);
        // (On the tunnel the others were cancelled on: a new one would not have it.)
        H2TestClient.Response all = other.response(1);
        assertEquals(200, all.status());
        assertEquals(size, all.body().length);
        assertSameTunnels(1, http2);
    }

    /**
     * To the relay, the agent whose tunnel is a stream of an HTTP/2 connection is a client, and it
     * sends WINDOW_UPDATEs as it reads what users upload: the more, the smaller its window.
     */
    @ParameterizedTest
    @ValueSource(ints = {65_535, 1 << 20})
    void aTunnelOverHttp2OutlivesItsUsersUploads(int window) throws Exception {
        int size = 8 << 20;
        TestSupport.RawServer origin = TestSupport.rawServer(socket -> {
            TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n");
            socket.getInputStream().skipNBytes(size);
            TestSupport.write(socket.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        });
        closing.add(origin);
        tunnel = ReverseTunnelHarness.builder("http://127.0.0.1:" + origin.port())
                .relay(b -> {
                    relay(b);
                    b.withHttp2Options(limits().maxWindowUpdates(5).build());
                })
                .agentOptions(o -> o.http2(true))
                .agent(b -> b.withHttp2Options(limits().initialWindowSize(window).connectionWindowSize(window).build()))
                .start();
        try (Socket user = new Socket(tunnel.userAddress().getAddress(), tunnel.userAddress().getPort())) {
            user.setSoTimeout(60_000);
            TestSupport.write(user.getOutputStream(), "POST /all HTTP/1.1\r\nHost: " + HOST + "\r\nContent-Length: "
                    + size + "\r\n\r\n");
            user.getOutputStream().write(new byte[size]);
            assertTrue(TestSupport.readUntil(user.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200 "));
        }
        assertSameTunnels(1, true);
    }

    /**
     * A cancelled request has its place among the tunnel's streams until the agent has finished its
     * exchange, so that users who cancel start no more of it at once than those who wait.
     */
    @Test
    void aCancelledRequestKeepsItsPlaceInTheTunnelUntilTheAgentIsDoneWithIt() throws Exception {
        AtomicInteger arrived = new AtomicInteger();
        AtomicInteger working = new AtomicInteger();
        AtomicInteger most = new AtomicInteger();
        CountDownLatch done = new CountDownLatch(1);
        // (A filter's work cannot be interrupted, as a backend's connection can be closed.)
        HttpFiltersSourceAdapter busy = new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest request, FlowContext flow) {
                return new HttpFiltersAdapter(request) {
                    @Override
                    public HttpResponse clientToProxyRequest(HttpObject o) {
                        if (request.uri().contains("/answered")) return null;
                        most.accumulateAndGet(working.incrementAndGet(), Math::max);
                        try {
                            done.await();
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                        working.decrementAndGet();
                        return null;
                    }
                };
            }
        };
        tunnel = ReverseTunnelHarness.builder(backend(arrived, new AtomicInteger()))
                .relay(this::relay)
                .agent(b -> b.withFiltersSource(busy).withHttp2Options(limits().maxConcurrentStreams(6)
                        .maxRapidResets(5).build())).start();
        H2TestClient other = user();
        other.get(1, "/answered");
        await("the other's request", () -> arrived.get() == 1);
        try {
            H2TestClient user = user();
            for (int id = 1; id <= 9; id += 2) user.get(id, "/never");
            await("five at work", () -> working.get() == 5);
            for (int id = 1; id <= 9; id += 2) user.rst(id, ErrorCode.CANCEL);
            // Their places are free as far as the relay knows, so it asks the agent, which refuses.
            for (int id = 11; id <= 29; id += 2) {
                user.get(id, "/never");
                assertEquals(502, user.response(id).status());
            }
            assertEquals(5, most.get());
        } finally {
            done.countDown();
        }
        await("the agent done with them", () -> working.get() == 0);
        // (Neither the cancelled nor the refused closed the tunnel.)
        release.countDown();
        assertEquals("200 ok", summary(other.response(1)));
        H2TestClient next = user();
        AtomicInteger id = new AtomicInteger(1);
        await("a place again", () -> {
            try {
                next.get(id.get(), "/answered");
                return next.response(id.getAndAdd(2)).status() == 200;
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        });
        assertSameTunnels(1, false);
    }

    /** Trailers of which HTTP/2 carries no field: the relay ends the request without them. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aTunnelOutlivesItsUsersEmptyTrailers(boolean http2) throws Exception {
        com.sun.net.httpserver.HttpServer origin = TestSupport.origin(TestSupport.echo());
        closing.add(() -> origin.stop(0));
        tunnel = ReverseTunnelHarness.builder("http://127.0.0.1:" + origin.getAddress().getPort()).relay(this::relay)
                .agentOptions(o -> o.http2(http2))
                .agent(b -> b.withHttp2Options(limits().maxEmptyFrames(5).build())).start();
        H2TestClient user = user();
        for (int id = 1; id <= 19; id += 2) {
            user.headers(id, user.request("POST", "/h2"), false);
            user.headers(id, List.of(new HeaderField("te", "trailers")), true);
            assertEquals(200, user.response(id).status());
        }
        for (int i = 0; i < 10; i++) {
            String answer = TestSupport.rawExchange(tunnel.userAddress(), "POST /h1 HTTP/1.1\r\nHost: " + HOST
                    + "\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\nTE: trailers\r\n\r\n");
            assertTrue(answer.startsWith("HTTP/1.1 200 "), answer);
        }
        assertSameTunnels(1, http2);
    }

    /**
     * An agent answers a cancelled request until it reads that it was. The users may have cancelled
     * any number of others meanwhile: more than the relay remembers.
     */
    @Test
    void theAnswerToARequestCancelledLongAgoDoesNotEndTheTunnel() throws Exception {
        tunnel = ReverseTunnelHarness.builder("http://127.0.0.1:1")
                .relay(b -> b.withHttp2Options(limits().maxRapidResets(10_000).maxResets(10_000).build())).relay(this::relay)
                .start();
        tunnel.agent().abort();
        tunnel.awaitAgents(0);
        AtomicInteger arrived = new AtomicInteger();
        H2TestOrigin agent = new H2TestOrigin(new H2TestOrigin.Options(), stream -> {
            if (stream.header(":path").equals("/answered")) stream.respond(200, true);
            else arrived.incrementAndGet();
        });
        closing.add(agent);
        Socket plain = new Socket(TestSupport.LOOPBACK, tunnel.tunnelPort());
        closing.add(plain);
        Socket socket = tunnel.tunnelTrust().getSocketFactory().createSocket(plain, "localhost", tunnel.tunnelPort(), true);
        closing.add(socket);
        TunnelProbe.upgrade(socket, ReverseTunnelHarness.BACKEND, ReverseTunnelHarness.TOKEN);
        H2TestOrigin.Conn conn = agent.serve(socket);
        tunnel.awaitAgents(1);

        H2TestClient user = user();
        int batch = 50;
        int cancelled = 0;
        for (int id = 1; cancelled < 1_100; ) {
            for (int i = 0; i < batch; i++) user.get(id + 2 * i, "/never");
            cancelled += batch;
            int sent = cancelled;
            await(sent + " requests", () -> arrived.get() == sent);
            for (int i = 0; i < batch; i++) user.rst(id + 2 * i, ErrorCode.CANCEL);
            await(sent + " cancelled", () -> agent.resets.size() == sent);
            id += 2 * batch;
        }
        conn.write(() -> {
            conn.writer.writeHeaders(1, new byte[] {(byte) 0x88}, false); // :status 200
            conn.writer.writeData(3, new byte[10], 0, 10, true);
        });
        conn.settle(); // (The relay has read them.)
        user.get(2 * cancelled + 1, "/answered");
        assertEquals(200, user.response(2 * cancelled + 1).status());
        assertEquals(cancelled, agent.resets.size());
        assertEquals(0, agent.goAways.get());
        assertEquals(1, tunnel.agentsConnected());
    }

    /** A user who leaves before an agent has answered the CONNECT: no failure of the agent's, and nothing else is tried. */
    @Test
    void aCancelledConnectIsNoFailure() throws Exception {
        RecordedFlows flows = new RecordedFlows();
        List<String> failures = new CopyOnWriteArrayList<>();
        tunnel = ReverseTunnelHarness.builder("http://127.0.0.1:1").relay(this::relay)
                .relay(b -> b.plusActivityTracker(flows).plusActivityTracker(new ActivityTracker() {
                    @Override
                    public void serverConnectionExceptionCaught(FullFlowContext flow, Throwable cause) {
                        failures.add(cause.toString());
                    }
                }).withFiltersSource(new HttpFiltersSourceAdapter() {
                    @Override
                    public HttpFilters filterRequest(HttpRequest request, FlowContext flow) {
                        return new HttpFiltersAdapter(request, flow) {
                            @Override
                            public HttpResponse proxyToServerFailure(ProxyFailure failure) {
                                failures.add(failure.toString());
                                return null;
                            }
                        };
                    }
                })).start();
        tunnel.agent().abort();
        tunnel.awaitAgents(0);
        AtomicInteger arrived = new AtomicInteger();
        H2TestOrigin agent = new H2TestOrigin(new H2TestOrigin.Options(), stream -> arrived.incrementAndGet());
        closing.add(agent);
        Socket plain = new Socket(TestSupport.LOOPBACK, tunnel.tunnelPort());
        closing.add(plain);
        Socket socket = tunnel.tunnelTrust().getSocketFactory().createSocket(plain, "localhost", tunnel.tunnelPort(), true);
        closing.add(socket);
        TunnelProbe.upgrade(socket, ReverseTunnelHarness.BACKEND, ReverseTunnelHarness.TOKEN);
        agent.serve(socket);
        tunnel.awaitAgents(1);

        H2TestClient user = user();
        user.headers(1, List.of(new HeaderField(":method", "CONNECT"), new HeaderField(":authority", HOST + ":443")), false);
        await("the CONNECT", () -> arrived.get() == 1);
        user.rst(1, ErrorCode.CANCEL);
        FlowRecord record = flows.await("its record", f -> f.request() != null && f.request().method().name().equals("CONNECT"));
        assertEquals(Set.of(ResponseFlag.DOWNSTREAM_REMOTE_RESET), record.responseFlags());
        assertEquals("downstream_remote_reset", record.responseCodeDetails());
        assertEquals(0, record.responseCode());
        await("the agent told", () -> agent.resets.equals(List.of(ErrorCode.CANCEL)));
        assertEquals(List.of(), failures);
        assertEquals(1, arrived.get());
        assertEquals(1, tunnel.agentsConnected());
    }
}
