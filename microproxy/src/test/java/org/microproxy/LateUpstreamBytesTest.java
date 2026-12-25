package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.impl.IdleSweepProbe;

/**
 * A server that sends more than it was asked for, some time after its answer: the extra bytes must
 * not be read as the answer to the next request, whoever sends it (another client through the shared
 * pool, or the same client on its kept connection). The look before each request on a reused
 * connection catches what arrived by then; the sweeper closes an idle connection the server wrote
 * to without waiting for a request. What neither can catch is a byte that arrives between the last
 * look and the write of the request: HTTP/1.1 offers no way to tell.
 */
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class LateUpstreamBytesTest {

    private static final String POISON = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nPOISON";

    private RecordingOrigin origin;
    private HttpProxyServer proxy;

    @BeforeEach
    void start() {
        origin = new RecordingOrigin();
    }

    @AfterEach
    void stop() throws IOException {
        IdleSweepProbe.enable(true);
        if (proxy != null) proxy.abort();
        origin.close();
    }

    private record Case(String name, String method, String first) {}

    private static List<Case> cases() {
        return List.of(
                new Case("after_a_complete_answer", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
                new Case("after_a_100", "GET", "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
                new Case("after_a_204_with_a_length", "GET", "HTTP/1.1 204 No Content\r\nContent-Length: 40\r\n\r\n"),
                new Case("after_a_304_with_chunked", "GET", "HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n"),
                new Case("after_a_head_answer_with_a_body", "HEAD", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"));
    }

    /** The status and body of the final response; the body is not read for HEAD, 204 and 304. */
    private static String[] read(InputStream in, String method) throws IOException {
        while (true) {
            String head = TestSupport.readUntil(in, "\r\n\r\n");
            if (!head.endsWith("\r\n\r\n")) return new String[] {"closed", ""};
            int status = Integer.parseInt(head.substring(9, 12));
            if (status / 100 == 1) continue;
            long length = 0;
            boolean chunked = false;
            for (String line : head.split("\r\n")) {
                String l = line.toLowerCase(Locale.ROOT);
                if (l.startsWith("content-length:")) length = Long.parseLong(l.substring(15).strip());
                if (l.startsWith("transfer-encoding:") && l.contains("chunked")) chunked = true;
            }
            ByteArrayOutputStream body = new ByteArrayOutputStream();
            if (method.equals("HEAD") || status == 204 || status == 304) {
                // no body
            } else if (chunked) {
                while (true) {
                    int size = Integer.parseInt(TestSupport.readUntil(in, "\r\n").strip().split(";")[0], 16);
                    if (size == 0) {
                        TestSupport.readUntil(in, "\r\n");
                        break;
                    }
                    body.write(in.readNBytes(size));
                    TestSupport.readUntil(in, "\r\n");
                }
            } else {
                body.write(in.readNBytes((int) length));
            }
            return new String[] {Integer.toString(status), body.toString(StandardCharsets.ISO_8859_1)};
        }
    }

    private static void send(Socket s, String method, String authority, String target) throws IOException {
        s.getOutputStream().write((method + " http://" + authority + target + " HTTP/1.1\r\nHost: " + authority + "\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1));
        s.getOutputStream().flush();
    }

    private Socket client() throws IOException {
        Socket s = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort());
        s.setSoTimeout(10_000);
        return s;
    }

    /**
     * Runs every case at every delay: the server answers, writes {@link #POISON} {@code delay} ms
     * later, and the next request goes out after that. With {@code shared} it is another client's, on
     * a pool both use; otherwise the same client's, on the upstream connection it keeps.
     */
    private void run(boolean shared) throws Exception {
        List<String> failures = new ArrayList<>();
        for (Case c : cases()) {
            for (int delay : new int[] {0, 50, 200}) {
                String target = "/late-" + c.name() + "-" + delay;
                origin.scriptThen(target, c.first(), delay, POISON);
                try (Socket a = client(); Socket b = shared ? client() : a) {
                    send(a, c.method(), origin.authority(), target);
                    String[] first = read(a.getInputStream(), c.method());
                    Thread.sleep(delay + 150);
                    String next = "/benign-" + c.name() + "-" + delay;
                    send(b, "GET", origin.authority(), next);
                    String[] second = read(b.getInputStream(), "GET");
                    System.out.println("LATE " + (shared ? "shared" : "own") + " " + c.name() + " delay=" + delay + ": first="
                            + first[0] + " next=" + second[0] + " " + second[1]);
                    if (!second[0].equals("200") || !second[1].equals("ok:" + next)) {
                        failures.add(c.name() + " delay " + delay + ": the next request got " + second[0] + " '" + second[1] + "'");
                    }
                }
            }
        }
        assertEquals(List.of(), failures);
    }

    @Test
    void anotherClientsNextRequestIsNotAnsweredWithLateBytes() throws Exception {
        // Only the look before the request: the late bytes are already there when it is made.
        IdleSweepProbe.enable(false);
        proxy = TestBootstrap.bootstrap().withPort(0).withSharedServerConnectionPool(true).start();
        run(true);
    }

    @Test
    void theSameClientsNextRequestIsNotAnsweredWithLateBytes() throws Exception {
        IdleSweepProbe.enable(false);
        proxy = TestBootstrap.bootstrap().withPort(0).start();
        run(false);
    }

    @Test
    void anIdleConnectionTheServerWroteToIsClosedWithoutARequest() throws Exception {
        proxy = TestBootstrap.bootstrap().withPort(0).withSharedServerConnectionPool(true).start();
        origin.scriptThen("/late", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", 150, POISON);
        try (Socket a = client()) {
            send(a, "GET", origin.authority(), "/late");
            assertEquals("ok", read(a.getInputStream(), "GET")[1]);
        }
        assertEquals(0, origin.idleCloses(), "the connection is idle in the pool, open");
        TestSupport.eventually("the proxy closed the idle connection the server wrote to", () -> origin.idleCloses() == 1);
    }

    @Test
    void aByteThatArrivesBetweenTheLeaseAndTheWriteIsCaught() throws Exception {
        // The look right before the request is written, after the connection was leased and the
        // filters ran: a filter holds the request until the server's late bytes have arrived.
        IdleSweepProbe.enable(false);
        java.util.concurrent.atomic.AtomicInteger held = new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.CountDownLatch leased = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.atomic.AtomicReference<java.util.function.BooleanSupplier> arrived = new java.util.concurrent.atomic.AtomicReference<>();
        proxy = TestBootstrap.bootstrap().withPort(0).withSharedServerConnectionPool(true)
                .withFiltersSource(new HttpFiltersSourceAdapter() {
                    @Override
                    public HttpFilters filterRequest(org.microproxy.http.HttpRequest request, FlowContext ctx) {
                        if (!request.uri().endsWith("/benign-held")) return null;
                        return new HttpFilters() {
                            @Override
                            public void proxyToServerRequestSending() {
                                if (held.incrementAndGet() > 1) return;
                                leased.countDown();
                                TestSupport.eventually("the late bytes have arrived", arrived.get());
                            }
                        };
                    }
                }).start();
        origin.scriptThen("/late", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", leased::await, POISON);
        try (Socket a = client(); Socket b = client()) {
            send(a, "GET", origin.authority(), "/late");
            assertEquals("ok", read(a.getInputStream(), "GET")[1]);
            arrived.set(IdleSweepProbe.pooled(proxy));
            // Leased with nothing waiting; the late bytes are sent, and arrive, while the filter holds the request.
            send(b, "GET", origin.authority(), "/benign-held");
            String[] answer = read(b.getInputStream(), "GET");
            assertEquals("200", answer[0]);
            assertEquals("ok:/benign-held", answer[1]);
        }
        assertEquals(2, held.get(), "the request was sent again on another connection");
    }

    @Test
    void aWellBehavedIdleConnectionIsKept() throws Exception {
        proxy = TestBootstrap.bootstrap().withPort(0).withSharedServerConnectionPool(true).start();
        for (int i = 0; i < 3; i++) {
            try (Socket a = client()) {
                send(a, "GET", origin.authority(), "/quiet-" + i);
                assertEquals("ok:/quiet-" + i, read(a.getInputStream(), "GET")[1]);
            }
            Thread.sleep(120);
        }
        assertEquals(1, origin.connections(), "one connection served all three");
        assertEquals(0, origin.idleCloses());
    }
}
