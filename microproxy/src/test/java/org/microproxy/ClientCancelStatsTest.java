package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.eventually;
import static org.microproxy.TestSupport.readUntil;
import static org.microproxy.TestSupport.write;

import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http3.Http3ErrorCode;
import io.github.mahmoudimus.http3.Http3FrameReader;
import io.github.mahmoudimus.quic.QuicStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.stream.Stream;
import javax.net.ssl.SSLContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.microproxy.CircuitBreakers.Thresholds;
import org.microproxy.impl.ClientWatchProbe;
import org.microproxy.impl.IdleLookProbe;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * A request its client gives up while the server has it: the proxy closes the server's connection
 * for that, which is no failure of the server's. Nothing is sent again, no connection is made, and
 * the request counts as neither retried nor reset by the server, whatever the client speaks.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ClientCancelStatsTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("Client Cancel Stats CA");
    private static final SSLContext SERVER_TLS = CA.serverContext("localhost", "127.0.0.1");

    /** What the client speaks; over {@code INTERCEPTED}, HTTP/2 inside a {@code CONNECT} tunnel. */
    private enum Client { HTTP1, HTTP2, HTTP3, INTERCEPTED }

    /** How the proxy reaches the server: itself, or through another proxy. */
    private enum Way { DIRECT, CHAINED }

    /** A request the server holds, and the end of its connection. */
    private record Arrived(Socket connection, CountDownLatch ended) {}

    /** One client's connection. */
    private interface Requests {
        Sent send(String method, String path) throws Exception;

        default Sent get(String path) throws Exception {
            return send("GET", path);
        }
    }

    private interface Sent {
        void cancel() throws Exception;

        int status() throws Exception;
    }

    private final RecordedFlows flows = new RecordedFlows();
    private final StatsRegistry stats = StatsRegistry.create();
    private final BlockingQueue<Arrived> arrivals = new LinkedBlockingQueue<>();
    private final AtomicInteger connections = new AtomicInteger();
    /** How the attempts ended, for the tracer. */
    private final List<String> attempts = new CopyOnWriteArrayList<>();
    private final List<AutoCloseable> closing = new ArrayList<>();
    private final SelfSignedSslContextSource listener = new SelfSignedSslContextSource();
    private HttpProxyServer proxy;
    private int serverPort;
    /** The reverse proxy's server; null for one that {@link #server} makes. */
    private String upstream;
    private Consumer<HttpProxyServerBootstrap> more = b -> { };
    /** How many of the server's connections have ended. */
    private final AtomicInteger ended = new AtomicInteger();

    @AfterEach
    void tearDown() throws Exception {
        IdleLookProbe.always(false);
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    /** Answers {@code /now}, sends the head of an answer to {@code /begun}, and holds the rest; it keeps its connections. */
    private void server(boolean tls) throws IOException {
        ServerSocket l = tls ? SERVER_TLS.getServerSocketFactory().createServerSocket(0, 50, TestSupport.LOOPBACK)
                : new ServerSocket(0, 50, TestSupport.LOOPBACK);
        closing.add(l);
        serverPort = l.getLocalPort();
        Thread.ofVirtual().start(() -> {
            try {
                while (true) {
                    Socket s = l.accept();
                    closing.add(s);
                    connections.incrementAndGet();
                    Thread.ofVirtual().start(() -> serve(s));
                }
            } catch (IOException e) {
                // the test's end
            }
        });
    }

    private void serve(Socket s) {
        CountDownLatch ended = new CountDownLatch(1);
        try {
            InputStream in = s.getInputStream();
            while (true) {
                String head = TestSupport.readRequest(in);
                if (!head.endsWith("\r\n\r\n")) return;
                String line = head.split("\r\n")[0];
                if (line.contains("/now")) {
                    write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                    continue;
                }
                if (line.contains("/begun")) write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n");
                arrivals.add(new Arrived(s, ended));
            }
        } catch (IOException e) {
            // ended
        } finally {
            ended.countDown();
            this.ended.incrementAndGet();
        }
    }

    private Arrived arrival() throws InterruptedException {
        Arrived a = arrivals.poll(30, TimeUnit.SECONDS);
        assertNotNull(a, "no request at the server");
        return a;
    }

    private Requests start(Client client, Way way, RetryPolicy retries) throws Exception {
        if (upstream == null) {
            server(client == Client.INTERCEPTED);
            upstream = "http://localhost:" + serverPort;
        }
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withName("cancels").withStats(stats)
                .plusActivityTracker(flows).withTracer((flow, request) -> new FlowTrace() {
                    @Override
                    public void attemptEnded(int status, String errorType) {
                        if (request.uri().contains("/slow") || request.uri().contains("/begun")) attempts.add("" + errorType);
                    }
                });
        // (One request at a time: what a cancelled one holds has to come back.)
        if (retries != null) b.withRetryPolicy(retries).withCircuitBreakers(CircuitBreakers.of(new Thresholds(1024, 1024, 1, 3)));
        if (client == Client.INTERCEPTED) {
            b.withHttp2(true).withManInTheMiddle(new CertificateAuthorityMitmManager(CA, CA.clientContext()));
        } else {
            b.withReverseProxy(upstream);
        }
        if (client == Client.HTTP2) b.withHttp2Cleartext(true);
        if (client == Client.HTTP3) b.withSslContextSource(listener).withHttp3(true);
        if (way == Way.CHAINED) {
            HttpProxyServer second = TestBootstrap.bootstrap().withPort(0).start();
            closing.add(second::abort);
            b.withChainProxyManager((request, chain, details) -> chain.add(new ChainedProxyAdapter() {
                @Override
                public InetSocketAddress getChainedProxyAddress() {
                    return second.getListenAddress();
                }
            }));
        }
        more.accept(b);
        proxy = b.start();
        closing.add(proxy::abort);
        InetSocketAddress address = proxy.getListenAddress();
        return switch (client) {
            case HTTP1 -> http1(address);
            case HTTP2 -> http2(H2StreamClient.cleartext(address, "localhost"));
            case INTERCEPTED -> http2(H2StreamClient.intercepted(address, "localhost:" + serverPort, CA.clientContext()));
            case HTTP3 -> http3(address);
        };
    }

    private Requests http1(InetSocketAddress address) throws IOException {
        Socket s = new Socket(address.getAddress(), address.getPort());
        closing.add(s);
        s.setSoTimeout(30_000);
        return (method, path) -> {
            write(s.getOutputStream(), method + " " + path + " HTTP/1.1\r\nHost: localhost\r\n\r\n");
            return new Sent() {
                @Override
                public void cancel() throws IOException {
                    s.setSoLinger(true, 0);
                    s.close();
                }

                @Override
                public int status() throws IOException {
                    int status = Integer.parseInt(readUntil(s.getInputStream(), "\r\n\r\n").split(" ")[1]);
                    if (path.equals("/now")) s.getInputStream().readNBytes(2);
                    return status;
                }
            };
        };
    }

    private Requests http2(H2StreamClient h2) {
        closing.add(h2);
        return (method, path) -> {
            H2StreamClient.Stream s = h2.open(h2.request(method, path), true);
            return new Sent() {
                @Override
                public void cancel() throws Exception {
                    s.reset(ErrorCode.CANCEL);
                }

                @Override
                public int status() throws IOException {
                    return s.status();
                }
            };
        };
    }

    private Requests http3(InetSocketAddress address) throws Exception {
        H3TestClient h3 = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK, address.getPort()), "localhost",
                listener.getCertificate());
        closing.add(h3);
        return (method, path) -> {
            QuicStream s = h3.send(h3.head(method, path, List.of()), true);
            return new Sent() {
                @Override
                public void cancel() throws IOException {
                    s.stopSending(Http3ErrorCode.H3_REQUEST_CANCELLED.code());
                }

                @Override
                public int status() throws IOException {
                    if (path.equals("/begun")) return new Http3FrameReader(s.getInputStream()).readFrame() != null ? 200 : 0;
                    return h3.readResponse(s).status();
                }
            };
        };
    }

    /** Of the one cluster there is: direct connections, or the other proxy. */
    private long upstream(String stat) {
        return stats.metrics().stream().filter(m -> m.name().startsWith("cluster.") && m.name().endsWith("." + stat))
                .mapToLong(m -> MetricsAssertions.value(stats, m.name())).sum();
    }

    private FlowRecord over(String path) {
        return flows.await(path, r -> r.request() != null && r.request().uri().endsWith(path));
    }

    /** Which flag says that the client left: its connection ended, or its stream was reset. */
    private static ResponseFlag left(Client client) {
        return client == Client.HTTP1 ? ResponseFlag.DOWNSTREAM_CONNECTION_TERMINATION : ResponseFlag.DOWNSTREAM_REMOTE_RESET;
    }

    private void leftNoTrace(Client client, String path, int requests) {
        FlowRecord r = over(path);
        assertEquals(EnumSet.of(left(client)), r.responseFlags());
        assertEquals(client == Client.HTTP1 ? "downstream_remote_disconnect" : "downstream_remote_reset", r.responseCodeDetails());
        MetricsAssertions.awaitValue(stats, "http.cancels.downstream_rq_active", 0);
        assertEquals(0, upstream("upstream_rq_retry"), "retried");
        assertEquals(0, upstream("upstream_rq_rx_reset"), "reset by the server");
        assertEquals(requests, upstream("upstream_rq_total"), "requests sent");
        assertEquals(0, upstream("upstream_rq_active"));
        assertEquals(1, connections.get(), "connections made");
        assertEquals(Optional.empty(), r.failure());
        // (An HTTP/1 client's leaving is told by the flags alone.)
        assertEquals(List.of(client == Client.HTTP1 ? "null" : "downstream_disconnect"), attempts);
    }

    static Stream<Arguments> clients() {
        List<Arguments> all = new ArrayList<>();
        for (Client c : Client.values()) {
            for (Way w : Way.values()) all.add(Arguments.of(c, w));
        }
        return all.stream();
    }

    static Stream<Arguments> multiplexed() {
        return clients().filter(a -> a.get()[0] != Client.HTTP1);
    }

    /** On a kept connection to the server, whose failure alone would have the request sent again. */
    @ParameterizedTest
    @MethodSource("clients")
    void onAKeptConnectionNoOtherIsMade(Client client, Way way) throws Exception {
        Requests requests = start(client, way, null);
        assertEquals(200, requests.get("/now").status());
        over("/now"); // (its connection is there again)
        Sent slow = requests.get("/slow");
        Arrived a = arrival();
        slow.cancel();
        assertTrue(a.ended.await(30, TimeUnit.SECONDS), "the request to the server goes on");
        leftNoTrace(client, "/slow", 2);
    }

    @ParameterizedTest
    @MethodSource("clients")
    void theRetryPolicyRetriesNothing(Client client, Way way) throws Exception {
        Requests requests = start(client, way, RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.RESET).numRetries(2)
                .backoff(RetryBackoff.none()).build());
        Sent slow = requests.get("/slow");
        Arrived a = arrival();
        slow.cancel();
        assertTrue(a.ended.await(30, TimeUnit.SECONDS), "the request to the server goes on");
        leftNoTrace(client, "/slow", 1);
        if (client != Client.HTTP1) assertEquals(200, requests.get("/now").status(), "its place among max_requests");
    }

    /** To an HTTP/2 server, only a stream ends for it. */
    @ParameterizedTest
    @EnumSource(value = Client.class, names = {"HTTP1", "HTTP2", "HTTP3"})
    void aStreamToAnHttp2ServerCountsAlike(Client client) throws Exception {
        CountDownLatch arrived = new CountDownLatch(1);
        H2TestOrigin.Options options = new H2TestOrigin.Options();
        options.cleartext = true;
        H2TestOrigin server = new H2TestOrigin(null, options, s -> arrived.countDown());
        closing.add(server);
        connections.incrementAndGet();
        upstream = "h2c://localhost:" + server.port();
        Requests requests = start(client, Way.DIRECT, RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.RESET).numRetries(2)
                .backoff(RetryBackoff.none()).build());
        Sent slow = requests.get("/slow");
        assertTrue(arrived.await(30, TimeUnit.SECONDS), "no request at the server");
        slow.cancel();
        leftNoTrace(client, "/slow", 1);
    }

    /** (Of an HTTP/1 client's leaving the proxy learns only as it writes, once the response has begun.) */
    @ParameterizedTest
    @MethodSource("multiplexed")
    void inTheMiddleOfTheResponseToo(Client client, Way way) throws Exception {
        Requests requests = start(client, way, null);
        Sent begun = requests.get("/begun");
        arrival();
        assertEquals(200, begun.status());
        begun.cancel();
        leftNoTrace(client, "/begun", 1);
    }

    /** The client leaves as the kept connection is looked at, before anything is sent on it: it is closed then, too. */
    @ParameterizedTest
    @EnumSource(value = Client.class, names = "HTTP1", mode = EnumSource.Mode.EXCLUDE)
    void beforeTheRequestIsSentToo(Client client) throws Exception {
        IdleLookProbe.always(true);
        CountDownLatch sending = new CountDownLatch(1);
        more = b -> b.withFiltersSource((request, flow) -> new HttpFiltersAdapter(request, flow) {
            @Override
            public void proxyToServerRequestSending() {
                if (!request.uri().endsWith("/slow")) return;
                sending.countDown();
                eventually("the connection closed", () -> ended.get() == 1);
            }
        });
        Requests requests = start(client, Way.DIRECT, null);
        assertEquals(200, requests.get("/now").status());
        over("/now");
        // (One that is not sent again: hence the look.)
        Sent slow = requests.send("POST", "/slow");
        assertTrue(sending.await(30, TimeUnit.SECONDS));
        slow.cancel();
        leftNoTrace(client, "/slow", 1);
    }

    private enum Waits { FOR_THE_SERVER, FOR_A_RETRY }

    static Stream<Arguments> drained() {
        return Stream.of(Client.HTTP2, Client.HTTP3, Client.INTERCEPTED)
                .flatMap(c -> Stream.of(Waits.values()).map(w -> Arguments.of(c, w)));
    }

    /** The proxy ends the request at the client connection's {@code drain_timeout}: it says so, and no more. */
    @ParameterizedTest
    @MethodSource("drained")
    void aRequestThatIsDrainedHasItsFlagAlone(Client client, Waits waits) throws Exception {
        boolean retry = waits == Waits.FOR_A_RETRY;
        Requests requests = start(client, Way.DIRECT, !retry ? null : RetryPolicy.builder()
                .retryOn(RetryPolicy.RetryOn.RESET).numRetries(1)
                .backoff(RetryBackoff.fixed(Duration.ofHours(10)).unbudgeted()).build());
        requests.get("/slow");
        Arrived a = arrival();
        if (retry) {
            a.connection.close();
            eventually("the retry", () -> upstream("upstream_rq_retry") == 1);
        }
        ClientWatchProbe.drainTimeout(proxy);
        FlowRecord r = over("/slow");
        assertEquals(EnumSet.of(ResponseFlag.DURATION_TIMEOUT), r.responseFlags());
        assertEquals("max_requests_per_connection_reached", r.responseCodeDetails());
        assertEquals(retry ? 1 : 0, upstream("upstream_rq_retry"));
        assertEquals(retry ? 1 : 0, upstream("upstream_rq_rx_reset"));
    }

    /**
     * An HTTP/1 client whose connection the proxy closes, at its {@code drain_timeout} or as it stops, while
     * the request waits for the server: that closes the server's connection too, and nothing is sent again.
     */
    @ParameterizedTest
    @CsvSource({"true, true", "true, false", "false, true", "false, false"})
    void anHttp1ClientThatTheProxyClosesIsNotRetried(boolean drained, boolean kept) throws Exception {
        Requests requests = start(Client.HTTP1, Way.DIRECT, RetryPolicy.builder()
                .retryOn(RetryPolicy.RetryOn.RESET).numRetries(2).backoff(RetryBackoff.none()).build());
        if (kept) assertEquals(200, requests.get("/now").status());
        requests.get("/slow");
        Arrived a = arrival();
        if (drained) ClientWatchProbe.drainTimeout(proxy);
        else ClientWatchProbe.closeClients(proxy);
        assertTrue(a.ended.await(30, TimeUnit.SECONDS), "the request to the server goes on");
        FlowRecord r = over("/slow");
        assertTrue(r.responseFlags().contains(ResponseFlag.DOWNSTREAM_CONNECTION_TERMINATION), r.toString());
        assertEquals(drained, r.responseFlags().contains(ResponseFlag.DURATION_TIMEOUT), r.toString());
        assertEquals(1, connections.get());
        assertEquals(0, upstream("upstream_rq_retry"));
    }

    /** What the server does wrong still counts as its doing. */
    @ParameterizedTest
    @EnumSource(Client.class)
    void aServerThatClosesIsStillRetriedAndCounted(Client client) throws Exception {
        Requests requests = start(client, Way.DIRECT, RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.RESET).numRetries(1)
                .backoff(RetryBackoff.none()).build());
        Sent slow = requests.get("/slow");
        arrival().connection.close();
        arrival().connection.close();
        assertEquals(502, slow.status());
        over("/slow");
        assertEquals(1, upstream("upstream_rq_retry"));
        assertEquals(2, upstream("upstream_rq_rx_reset"));
        assertEquals(2, connections.get());
    }
}
