package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.http2.FrameWriter;
import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.UnaryOperator;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.ActivityTracker;
import org.microproxy.FlowContext;
import org.microproxy.FlowRecord;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.RecordedFlows;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * Deadlines of a client's request over TLS ({@link DeadlineInput}): they hold inside a record too,
 * though the client sends it a byte at a time, each long before a read of the socket times out.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class TlsRecordDeadlineTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("Record Deadline CA");
    /** At the pace of its pieces, a record of more than this takes 20 seconds. */
    private static final int LONG = TlsRecordInPieces.LONG;

    private final RecordedFlows flows = new RecordedFlows();
    private final List<AutoCloseable> closing = new ArrayList<>();
    private DefaultHttpProxyServer proxy;
    private TlsRecordInPieces between;

    @AfterEach
    void close() throws Exception {
        // (First, or the client's TLS waits for the proxy's end, which the proxy cannot know it wants.)
        if (between != null) between.close();
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    private <T extends AutoCloseable> T closing(T c) {
        closing.add(c);
        return c;
    }

    /** A TLS client of a proxy with an idle timeout of 30 s. */
    private SSLSocket client(UnaryOperator<HttpProxyServerBootstrap> options, String... protocols) throws Exception {
        proxy = (DefaultHttpProxyServer) options.apply(TestBootstrap.bootstrap().withPort(0).plusActivityTracker(flows)
                .withSslContextSource(() -> CA.serverContext("127.0.0.1")).withAuthenticateSslClients(false)
                .withIdleConnectionTimeout(Duration.ofSeconds(30))).start();
        closing.add(proxy::abort);
        between = closing(new TlsRecordInPieces(closing(
                new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort()))));
        SSLSocket client = closing((SSLSocket) CA.clientContext().getSocketFactory()
                .createSocket(TestSupport.LOOPBACK, between.port()));
        client.setSoTimeout(15_000);
        javax.net.ssl.SSLParameters params = client.getSSLParameters();
        params.setApplicationProtocols(protocols);
        client.setSSLParameters(params);
        client.startHandshake();
        return client;
    }

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }

    private static String head(SSLSocket client) throws IOException {
        return TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
    }

    /** What ended the client's request, which was not whole then. */
    private String timedOut(SSLSocket client) throws Exception {
        String answer = head(client);
        assertTrue(answer.startsWith("HTTP/1.1 408"), answer);
        assertTrue(between.rest() > 0, "only once the record was whole");
        FlowRecord r = flows.await("a record", x -> x.responseCodeDetails() != null);
        return r.responseCodeDetails();
    }

    /** A head of one record: its first bytes start its time, though none of it can be read yet. */
    @ParameterizedTest
    @CsvSource({"1, false, downstream_rq_head_timeout", "100, false, downstream_rq_head_timeout",
        "1, true, request_overall_timeout"})
    void aHeadInOneRecordHasItsTime(int sent, boolean wholeRequest, String details) throws Exception {
        SSLSocket client = client(b -> wholeRequest ? b.withRequestTimeout(Duration.ofSeconds(1))
                : b.withRequestHeadTimeout(Duration.ofSeconds(1)));
        between.nextInPieces(sent);
        client.getOutputStream().write(bytes("GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\nX: " + "x".repeat(LONG)));
        assertEquals(details, timedOut(client));
    }

    /** The idle timeout changes nothing: one shorter than the head's time never runs out as bytes come. */
    @ParameterizedTest
    @CsvSource({"1, 30", "3, 2"})
    void aHeadsSecondRecordHasTheSameTime(int headSeconds, int idleSeconds) throws Exception {
        SSLSocket client = client(b -> b.withRequestHeadTimeout(Duration.ofSeconds(headSeconds))
                .withIdleConnectionTimeout(Duration.ofSeconds(idleSeconds)));
        client.getOutputStream().write(bytes("GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\n"));
        between.nextInPieces(1);
        client.getOutputStream().write(bytes("X: " + "x".repeat(LONG)));
        assertEquals("downstream_rq_head_timeout", timedOut(client));
    }

    private int origin(CountDownLatch goOn) throws IOException {
        TestSupport.RawServer s = closing(TestSupport.rawServer(socket -> {
            while (true) {
                String head = TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n");
                if (head.isEmpty()) return;
                if (head.startsWith("POST")) {
                    socket.getInputStream().readAllBytes();
                    return;
                }
                goOn.await();
                TestSupport.write(socket.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        }));
        return s.port();
    }

    @ParameterizedTest
    @CsvSource({"false, request_overall_timeout", "true, max_duration_timeout"})
    void aBodysRecordHasTheRequestsTime(boolean duration, String details) throws Exception {
        SSLSocket client = client(b -> duration ? b.withMaxStreamDuration(Duration.ofSeconds(1))
                : b.withRequestTimeout(Duration.ofSeconds(1)));
        String origin = "127.0.0.1:" + origin(new CountDownLatch(0));
        client.getOutputStream().write(bytes("POST http://" + origin + "/ HTTP/1.1\r\nHost: " + origin
                + "\r\nContent-Length: " + LONG + "\r\n\r\n"));
        between.nextInPieces(1);
        client.getOutputStream().write(new byte[LONG]);
        assertEquals(details, timedOut(client));
    }

    /** A request read with the one before it has its time from when its turn comes, not from its first byte. */
    @Test
    void aPipelinedRequestIsNotLate() throws Exception {
        SSLSocket client = client(b -> b.withRequestHeadTimeout(Duration.ofSeconds(1)));
        CountDownLatch goOn = new CountDownLatch(1);
        String origin = "127.0.0.1:" + origin(goOn);
        String get = "GET http://" + origin + "/ HTTP/1.1\r\nHost: " + origin + "\r\n\r\n";
        client.getOutputStream().write(bytes(get + get));
        Thread.ofVirtual().start(() -> {
            // (Longer than a head has.)
            java.util.concurrent.locks.LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(1_200));
            goOn.countDown();
        });
        for (int i = 0; i < 2; i++) {
            String answer = head(client);
            assertTrue(answer.startsWith("HTTP/1.1 200"), i + ": " + answer);
            assertEquals("ok", new String(client.getInputStream().readNBytes(2), StandardCharsets.US_ASCII));
        }
    }

    /** The wait for a server watches the client: a record in pieces does not keep the reader from the exchange. */
    @Test
    void aRecordInPiecesDoesNotKeepTheReader() throws Exception {
        SSLSocket client = client(b -> b);
        CountDownLatch goOn = new CountDownLatch(1);
        String origin = "127.0.0.1:" + origin(goOn);
        String get = "GET http://" + origin + "/ HTTP/1.1\r\nHost: " + origin + "\r\n";
        client.getOutputStream().write(bytes(get + "\r\n"));
        TestSupport.eventually("the client watched", () -> ClientWatchProbe.watching(proxy) == 1);
        between.nextInPieces(1);
        client.getOutputStream().write(bytes(get + "X: " + "x".repeat(LONG) + "\r\n\r\n"));
        between.begun.get(20, TimeUnit.SECONDS);
        goOn.countDown();
        assertTrue(head(client).startsWith("HTTP/1.1 200"));
        TestSupport.eventually("the reader is back", () -> ClientWatchProbe.watching(proxy) == 0);
        assertEquals("ok", new String(client.getInputStream().readNBytes(2), StandardCharsets.US_ASCII));
        assertTrue(between.rest() > 0, "only once the record was whole");
        // (Which the next read goes on with.)
        assertTrue(head(client).startsWith("HTTP/1.1 200"));
    }

    /** The next request's first record has a head's time, though the client was watched as it began. */
    @Test
    void aRequestThatBeginsWhileTheClientIsWatchedHasItsTime() throws Exception {
        SSLSocket client = client(b -> b.withRequestHeadTimeout(Duration.ofSeconds(1)));
        CountDownLatch goOn = new CountDownLatch(1);
        String origin = "127.0.0.1:" + origin(goOn);
        String get = "GET http://" + origin + "/ HTTP/1.1\r\nHost: " + origin + "\r\n";
        client.getOutputStream().write(bytes(get + "\r\n"));
        TestSupport.eventually("the client watched", () -> ClientWatchProbe.watching(proxy) == 1);
        between.nextInPieces(1);
        client.getOutputStream().write(bytes(get + "X: " + "x".repeat(LONG) + "\r\n\r\n"));
        between.begun.get(20, TimeUnit.SECONDS);
        goOn.countDown();
        assertTrue(head(client).startsWith("HTTP/1.1 200"));
        assertEquals("ok", new String(client.getInputStream().readNBytes(2), StandardCharsets.US_ASCII));
        assertTrue(head(client).startsWith("HTTP/1.1 408"));
        assertTrue(between.rest() > 0, "only once the record was whole");
        // Its record is its own, not the exchange's before it.
        FlowRecord r = flows.await("the 408's record", x -> x.responseCode() == 408);
        assertEquals("downstream_rq_head_timeout", r.responseCodeDetails());
        assertEquals(0, r.bytesSent());
        assertEquals(2, flows.await("the 200's record", x -> x.responseCode() == 200).bytesSent());
    }

    /** A session intercepted inside a TLS connection to the proxy: the records of the connection have the deadlines too. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aRecordAroundTheSessionsHasTheDeadlines(boolean secondRecord) throws Exception {
        var origin = TestSupport.httpsOrigin(CA.serverContext("127.0.0.1"), TestSupport.echo());
        closing(() -> origin.stop(0));
        SSLSocket outer = client(b -> b.withRequestHeadTimeout(Duration.ofSeconds(1))
                .withManInTheMiddle(new CertificateAuthorityMitmManager(CA, CA.clientContext())));
        String target = "127.0.0.1:" + origin.getAddress().getPort();
        outer.getOutputStream().write(bytes("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"));
        assertTrue(head(outer).startsWith("HTTP/1.1 200"));
        SSLSocket client = closing((SSLSocket) CA.clientContext().getSocketFactory()
                .createSocket(outer, "127.0.0.1", origin.getAddress().getPort(), false));
        client.startHandshake();
        String head = "GET / HTTP/1.1\r\nHost: " + target + "\r\n";
        // (The session's first bytes are looked for in another way: theFirstBytesOfASessionHaveTheirTime.)
        client.getOutputStream().write(bytes("HEAD" + head.substring(3) + "\r\n"));
        assertTrue(head(client).startsWith("HTTP/1.1 200"));
        if (secondRecord) client.getOutputStream().write(bytes(head));
        between.nextInPieces(1);
        client.getOutputStream().write(bytes((secondRecord ? "" : head) + "X: " + "x".repeat(LONG)));
        assertTrue(head(client).startsWith("HTTP/1.1 408"));
        assertTrue(between.rest() > 0, "only once the record was whole");
    }

    /** Before a session's first bytes are known to be TLS or HTTP, too: they are looked for in the records around them. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void theFirstBytesOfASessionHaveTheirTime(boolean hello) throws Exception {
        var origin = TestSupport.httpsOrigin(CA.serverContext("127.0.0.1"), TestSupport.echo());
        closing(() -> origin.stop(0));
        SSLSocket client = client(b -> b.withManInTheMiddle(new CertificateAuthorityMitmManager(CA, CA.clientContext()))
                .withTlsHandshakeTimeout(Duration.ofSeconds(hello ? 2 : 30))
                .withIdleConnectionTimeout(Duration.ofSeconds(hello ? 30 : 2)));
        String target = "127.0.0.1:" + origin.getAddress().getPort();
        client.getOutputStream().write(bytes("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"));
        assertTrue(head(client).startsWith("HTTP/1.1 200"));
        if (hello) client.getOutputStream().write(new byte[] {22, 3, 1, 8, 0, 1, 0, 7}); // a ClientHello of 2 KB
        between.nextInPieces(1);
        client.getOutputStream().write(new byte[LONG]);
        assertEquals(-1, client.getInputStream().read(), "closed");
        assertTrue(between.rest() > 0, "only once the record was whole");
    }

    /** Types {@code text} into {@code to}, a byte every 700 ms; returns how many went. */
    private AtomicInteger typing(Socket to, String text) {
        AtomicInteger typed = new AtomicInteger();
        ScheduledExecutorService pace = Executors.newSingleThreadScheduledExecutor();
        closing(pace::shutdownNow);
        pace.scheduleAtFixedRate(() -> {
            if (typed.get() == text.length()) return;
            try {
                to.getOutputStream().write(text.charAt(typed.get()));
                typed.incrementAndGet();
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        }, 0, 700, TimeUnit.MILLISECONDS);
        return typed;
    }

    /** A plain client inside a session, whose request is recognised by its method. */
    private Socket session(UnaryOperator<HttpProxyServerBootstrap> options, String target) throws Exception {
        proxy = (DefaultHttpProxyServer) options.apply(TestBootstrap.bootstrap().withPort(0)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(CA, CA.clientContext()))).start();
        closing.add(proxy::abort);
        Socket client = closing(new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort()));
        client.setSoTimeout(30_000);
        TestSupport.write(client.getOutputStream(), "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
        assertTrue(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
        return client;
    }

    /** A client that types its request's first bytes is not idle between them, though they take longer than the idle time. */
    @Test
    void aClientThatTypesItsMethodIsNotIdle() throws Exception {
        String target = "127.0.0.1:" + origin(new CountDownLatch(0));
        Socket client = session(b -> b.withIdleConnectionTimeout(Duration.ofSeconds(2)), target);
        AtomicInteger typed = typing(client, "GET ");
        TestSupport.eventually("typed", () -> typed.get() == 4);
        TestSupport.write(client.getOutputStream(), "/ HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
        String answer = TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
        assertTrue(answer.startsWith("HTTP/1.1 200"), answer);
    }

    /** But it has no more time for them than for a head. */
    @Test
    void aMethodHasNoMoreTimeThanAHead() throws Exception {
        String target = "127.0.0.1:" + origin(new CountDownLatch(0));
        Socket client = session(b -> b.withRequestHeadTimeout(Duration.ofSeconds(2)), target);
        AtomicInteger typed = typing(client, "A".repeat(20));
        assertEquals(-1, client.getInputStream().read(), "closed");
        assertTrue(typed.get() < 20, "only once it was no method");
    }

    /** An idle connection's end belongs to no exchange: what trackers hear of it has the last one's context still. */
    @Test
    void anIdleConnectionEndsWithItsLastExchange() throws Exception {
        CompletableFuture<Long> sent = new CompletableFuture<>();
        String origin = "127.0.0.1:" + origin(new CountDownLatch(0));
        proxy = (DefaultHttpProxyServer) TestBootstrap.bootstrap().withPort(0).withIdleConnectionTimeout(Duration.ofSeconds(1))
                .plusActivityTracker(new ActivityTracker() {
                    @Override
                    public void connectionTimedOut(FlowContext flow) {
                        sent.complete(((ClientFlowContext) flow).bytesSent());
                    }
                }).start();
        closing.add(proxy::abort);
        Socket client = closing(new Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort()));
        TestSupport.write(client.getOutputStream(), "GET http://" + origin + "/ HTTP/1.1\r\nHost: " + origin + "\r\n\r\n");
        assertTrue(TestSupport.readUntil(client.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
        assertEquals(2, sent.get(30, TimeUnit.SECONDS));
    }

    /** An HTTP/2 connection whose client completes no frame ends by the idle timeout: at its preface, or later. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void anHttp2ConnectionThatCompletesNoFrameEnds(boolean afterThePreface) throws Exception {
        SSLSocket client = client(b -> b.withHttp2(true).withIdleConnectionTimeout(Duration.ofSeconds(1)), "h2");
        assertEquals("h2", client.getApplicationProtocol());
        java.io.ByteArrayOutputStream frames = new java.io.ByteArrayOutputStream();
        FrameWriter writer = new FrameWriter(frames);
        writer.writeClientPreface();
        writer.writeSettings(java.util.Map.of());
        writer.flush();
        if (afterThePreface) {
            client.getOutputStream().write(frames.toByteArray());
            frames.reset();
        }
        writer.writeData(1, new byte[LONG], 0, LONG, false);
        writer.flush();
        between.nextInPieces(1);
        client.getOutputStream().write(frames.toByteArray());
        client.getInputStream().readAllBytes();
        assertTrue(between.rest() > 0, "only once the record was whole");
    }

    /** Records without a request keep no idle connection. */
    @Test
    void emptyRecordsKeepNoConnection() throws Exception {
        SSLSocket client = client(b -> b.withIdleConnectionTimeout(Duration.ofSeconds(2)));
        java.util.concurrent.ScheduledExecutorService sends = java.util.concurrent.Executors.newSingleThreadScheduledExecutor();
        closing(sends::shutdownNow);
        sends.scheduleAtFixedRate(() -> {
            try {
                client.getOutputStream().write(new byte[0]);
                client.startHandshake(); // (TLS 1.3: a key update)
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        }, 0, 100, TimeUnit.MILLISECONDS);
        // (Not by a read timeout: the proxy's answers to the key updates would restart it.)
        CompletableFuture<Integer> read = CompletableFuture.supplyAsync(() -> {
            try {
                return client.getInputStream().read();
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        });
        assertEquals(-1, read.get(20, TimeUnit.SECONDS), "closed");
    }

    /** Closing the TLS closes what is under it, whatever the JDK still asks of the stream then. */
    @ParameterizedTest
    @ValueSource(strings = {"TLSv1.2", "TLSv1.3"})
    void closingTheTlsClosesItsSocket(String protocol) throws Exception {
        ServerSocket listener = closing(new ServerSocket(0, 1, TestSupport.LOOPBACK));
        SSLSocket client = closing((SSLSocket) CA.clientContext().getSocketFactory()
                .createSocket(TestSupport.LOOPBACK, listener.getLocalPort()));
        client.setEnabledProtocols(new String[] {protocol});
        Socket accepted = closing(listener.accept());
        Thread.ofVirtual().start(() -> {
            try {
                client.startHandshake();
            } catch (IOException e) {
                // the server's handshake fails too
            }
        });
        SSLSocket tls = Tls.serverHandshake(CA.serverContext("127.0.0.1"), accepted, new byte[0], false, null, null,
                Duration.ofSeconds(20), new TlsLog.Peer("", "client", "127.0.0.1"));
        assertEquals(protocol, tls.getSession().getProtocol());
        tls.close();
        assertTrue(accepted.isClosed());
    }
}
