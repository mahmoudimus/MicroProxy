package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.http2.ErrorCode;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLSession;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.impl.GroupRulesProbe;
import org.microproxy.impl.OutlierDetectionProbe;
import org.microproxy.impl.WaitsProbe;

/** A client leaves, or its group is sealed, while a connection to a server is made that others of the group may share. */
@Timeout(120)
class InboundGroupsClientLeavesTest extends InboundGroupsSetup {

    private final RecordedFlows flows = new RecordedFlows();
    /** What trackers were told of attempts to connect that are over. */
    private final List<String> told = new CopyOnWriteArrayList<>();
    private final AtomicInteger left = new AtomicInteger();
    private Changing groups;
    /** Run as a request has come, before the proxy does anything for it. */
    private volatile Runnable received = () -> { };

    @BeforeEach
    void addresses() {
        dns.put("app.test", List.of(new InetSocketAddress("127.0.0.1", 1)));
    }

    private void start(Groups now) throws Exception {
        groups = new Changing(now);
        serve(groups, b -> sharing(false).apply(b).withTlsHandshakeTimeout(Duration.ofSeconds(60))
                .withOutlierDetection(OutlierDetection.builder().consecutive5xx(1).maxEjectionPercent(100).build()).plusActivityTracker(flows)
                .plusActivityTracker(new ActivityTracker() {
                    @Override
                    public void serverConnectionExceptionCaught(FullFlowContext server, Throwable cause) {
                        told.add(cause.getMessage());
                    }

                    @Override
                    public void requestReceivedFromClient(FlowContext flow, org.microproxy.http.HttpRequest request) {
                        received.run();
                    }

                    @Override
                    public void clientDisconnected(FlowContext flow, SSLSession session) {
                        left.incrementAndGet();
                    }
                }));
    }

    private static Groups both(String server, GroupSettings.State red) {
        return groups(at(RED, "https", server).state(red), group(BLUE, "127.0.0.3:1"));
    }

    private H2StreamClient client() throws IOException {
        H2StreamClient c = H2StreamClient.on(connect("red.test", "h2"), "red.test");
        closing.add(c);
        return c;
    }

    private void leave(H2StreamClient client) throws Exception {
        int before = left.get();
        client.close();
        TestSupport.eventually("the client left", () -> left.get() == before + 1);
    }

    /** Returns once what the groups say now has been asked for, and done. */
    private void watched() throws Exception {
        AtomicInteger asked = new AtomicInteger();
        groups.asked = g -> asked.incrementAndGet();
        TestSupport.eventually("the watch goes on", () -> asked.get() >= 3);
    }

    enum Waiting { HTTP1, HTTP2, HTTP2_LEFT }

    /**
     * The group is sealed while the TLS handshake with its server is under way: that ends, whether or not the client that asked
     * for the connection is still there.
     */
    @ParameterizedTest
    @EnumSource(Waiting.class)
    void aSealEndsAConnectionThatIsBeingMade(Waiting waiting) throws Exception {
        GroupRulesProbe.watch(Duration.ofMillis(50), Duration.ofSeconds(10));
        ServerSocket silent = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        closing.add(silent);
        String server = "app.test:" + silent.getLocalPort() + " 127.0.0.0/8";
        start(both(server, GroupSettings.State.ACTIVE));
        if (waiting == Waiting.HTTP1) {
            TestSupport.write(connect("red.test").getOutputStream(), "GET / HTTP/1.1\r\nHost: red.test\r\n\r\n");
        }
        H2StreamClient client = waiting == Waiting.HTTP1 ? null : client();
        if (client != null) client.open(client.request("GET", "/"), true);
        try (Socket made = silent.accept()) {
            TestSupport.readUntil(made.getInputStream(), "app.test"); // (the ClientHello has come)
            if (waiting == Waiting.HTTP2_LEFT) {
                leave(client);
                // (Others of the group may wait for it.)
                watched();
                made.setSoTimeout(200);
                assertThrows(SocketTimeoutException.class, () -> {
                    while (made.getInputStream().read() >= 0) {
                        // the rest of the ClientHello
                    }
                });
            }
            groups.now = both(server, GroupSettings.State.SEALED);
            made.setSoTimeout(5_000);
            try {
                while (made.getInputStream().read() >= 0) {
                    // the rest of the ClientHello
                }
            } catch (SocketTimeoutException e) {
                throw new AssertionError("it is still being made", e);
            } catch (IOException reset) {
                // ended
            }
        }
        flows.await("the record", r -> r.request() != null);
        assertEquals(List.of("the settings changed, and do not allow the request any more"), told);
        TestSupport.eventually("nobody is left", () -> GroupRulesProbe.connections(proxy, RED) == 0);
        assertFalse(OutlierDetectionProbe.ejected(proxy, null, "app.test:" + silent.getLocalPort()));
    }

    /** Takes connections for {@code app} and counts them. */
    private int counting(H2TestOrigin app, AtomicInteger accepted) throws IOException {
        ServerSocket before = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        closing.add(before);
        Thread.ofVirtual().start(() -> {
            try {
                while (true) {
                    Socket from = before.accept();
                    closing.add(from);
                    accepted.incrementAndGet();
                    Socket to = new Socket(TestSupport.LOOPBACK, app.port());
                    closing.add(to);
                    Thread.ofVirtual().start(() -> copy(from, to));
                    Thread.ofVirtual().start(() -> copy(to, from));
                }
            } catch (IOException over) {
                // closed
            }
        });
        return before.getLocalPort();
    }

    private static void copy(Socket from, Socket to) {
        try (from; to) {
            from.getInputStream().transferTo(to.getOutputStream());
        } catch (IOException over) {
            // closed
        }
    }

    /**
     * The client leaves while it is asked whose the server's address is, at each such question before the connect. If the group is
     * sealed then, whether or not the client left, nothing connects. Else a connection that was begun is made, and another of
     * the group has it.
     */
    @ParameterizedTest
    @CsvSource({"false, false, true", "false, true, true", "true, false, true", "true, true, true", "true, false, false", "true, true, false"})
    void leavesDuringTheLastLook(boolean sealed, boolean several, boolean leaves) throws Exception {
        // (So that only requests ask whose an address is.)
        GroupRulesProbe.watch(Duration.ofDays(100), Duration.ofDays(200));
        // (Nobody listens at the first address.)
        if (several) dns.put("app.test", List.of(new InetSocketAddress("127.0.0.2", 1), new InetSocketAddress("127.0.0.1", 1)));
        AtomicInteger accepted = new AtomicInteger();
        String server = "app.test:" + counting(http2(), accepted) + " 127.0.0.0/8";
        Groups active = both(server, GroupSettings.State.ACTIVE);
        start(active);
        AtomicInteger asked = new AtomicInteger();
        groups.to = (address, port) -> asked.incrementAndGet();
        H2StreamClient first = client();
        assertEquals(200, first.open(first.request("GET", "/"), true).status());
        // (The last one comes once there is a connection.)
        int questions = asked.get() - 1;
        assertTrue(questions >= 2, questions + " questions");
        for (int n = 1; n <= questions; n++) {
            proxy.abort();
            start(active);
            told.clear();
            int before = accepted.get();
            int at = n;
            asked.set(0);
            CountDownLatch reached = new CountDownLatch(1);
            CountDownLatch go = new CountDownLatch(1);
            groups.to = (address, port) -> {
                if (asked.incrementAndGet() != at) return;
                reached.countDown();
                try {
                    go.await();
                } catch (InterruptedException e) {
                    // (Its time is up, and with it the answer's.)
                }
            };
            int records = flows.records.size();
            H2StreamClient client = client();
            H2StreamClient.Stream request = client.open(client.request("GET", "/"), true);
            assertTrue(reached.await(20, TimeUnit.SECONDS));
            // (A connection that closes waits for its requests for longer than the answer may take.)
            if (leaves) {
                request.reset(ErrorCode.CANCEL);
                client.ping();
            }
            if (sealed) groups.now = both(server, GroupSettings.State.SEALED);
            go.countDown();
            if (!leaves) TestSupport.eventually("the record", () -> flows.records.size() > records);
            client.close();
            String question = "question " + n + " of " + questions;
            if (!sealed) {
                H2StreamClient another = client();
                assertEquals(200, another.open(another.request("GET", "/"), true).status(), question);
                assertEquals(before + 1, accepted.get(), question);
            }
            TestSupport.eventually("nobody is left, " + question,
                    () -> GroupRulesProbe.connections(proxy, RED) == (sealed ? 0 : 1));
            if (sealed) assertEquals(before, accepted.get(), question);
            // (No server and no address is at fault.)
            assertTrue(told.stream().allMatch(t -> t.equals("the client left") || t.contains("do not allow")), question + ": " + told);
        }
    }

    /** The client has left, and the group's watch does not know of its connection any more, before its request asks for anything. */
    @Test
    void leavesBeforeItsRequestBegins() throws Exception {
        AtomicInteger accepted = new AtomicInteger();
        start(both("app.test:" + counting(http2(), accepted) + " 127.0.0.0/8", GroupSettings.State.ACTIVE));
        CountDownLatch reached = new CountDownLatch(1);
        CountDownLatch go = new CountDownLatch(1);
        received = () -> {
            reached.countDown();
            try {
                TestSupport.await(go, 60, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                // (as its thread is to end)
            }
        };
        H2StreamClient client = client();
        client.open(client.request("GET", "/"), true);
        assertTrue(reached.await(20, TimeUnit.SECONDS));
        client.close();
        TestSupport.eventually("nobody is left", () -> GroupRulesProbe.connections(proxy, RED) == 0);
        received = () -> { };
        go.countDown();
        flows.await("the record", r -> r.request() != null);
        assertEquals(0, accepted.get());
        H2StreamClient another = client();
        assertEquals(200, another.open(another.request("GET", "/"), true).status());
        assertEquals(1, accepted.get());
    }

    /** Another of the group waits for the connection: with its maker gone, and then with the group sealed, which ends both waits. */
    @Test
    void whoWaitsForItEndsToo() throws Exception {
        GroupRulesProbe.watch(Duration.ofMillis(50), Duration.ofSeconds(10));
        ServerSocket silent = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        closing.add(silent);
        String server = "app.test:" + silent.getLocalPort() + " 127.0.0.0/8";
        start(both(server, GroupSettings.State.ACTIVE));
        H2StreamClient maker = client();
        maker.open(maker.request("GET", "/maker"), true);
        Socket made = silent.accept();
        closing.add(made);
        H2StreamClient waiter = client();
        FutureTask<Integer> answer = new FutureTask<>(() -> waiter.open(waiter.request("GET", "/waiter"), true).status());
        Thread.ofVirtual().start(answer);
        TestSupport.eventually("it waits", () -> WaitsProbe.waiting(proxy) == 1);
        leave(maker);
        assertFalse(answer.isDone());
        groups.now = both(server, GroupSettings.State.SEALED);
        flows.await("the maker's record", r -> r.request() != null && r.request().uri().endsWith("/maker"));
        flows.await("the waiter's record", r -> r.request() != null && r.request().uri().endsWith("/waiter"));
        TestSupport.eventually("nobody is left", () -> GroupRulesProbe.connections(proxy, RED) == 0);
        silent.setSoTimeout(200);
        assertThrows(SocketTimeoutException.class, silent::accept, "no other connection");
    }

    /** With a connection for one client alone, which is ended as that leaves, nothing connects after the last look either. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aConnectionOfItsOwnIsNotMade(boolean sealed) throws Exception {
        GroupRulesProbe.watch(Duration.ofMillis(50), Duration.ofSeconds(10));
        ServerSocket app = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        closing.add(app);
        String server = "app.test:" + app.getLocalPort() + " 127.0.0.0/8";
        Groups active = groups(at(RED, "http", server), group(BLUE, "127.0.0.3:1"));
        start(active);
        AtomicInteger asked = new AtomicInteger();
        CountDownLatch reached = new CountDownLatch(1);
        CountDownLatch go = new CountDownLatch(1);
        groups.to = (address, port) -> {
            // (The first is the name's; the last look is the second.)
            if (asked.incrementAndGet() != 2) return;
            reached.countDown();
            try {
                go.await();
            } catch (InterruptedException e) {
                // (Its time is up, and with it the answer's.)
            }
        };
        H2StreamClient client = client();
        H2StreamClient.Stream request = client.open(client.request("GET", "/"), true);
        assertTrue(reached.await(20, TimeUnit.SECONDS));
        request.reset(ErrorCode.CANCEL);
        client.ping();
        if (sealed) {
            groups.now = groups(at(RED, "http", server).state(GroupSettings.State.SEALED), group(BLUE, "127.0.0.3:1"));
            watched();
        }
        go.countDown();
        flows.await("the record", r -> r.request() != null);
        app.setSoTimeout(200);
        assertThrows(SocketTimeoutException.class, app::accept);
    }
}
