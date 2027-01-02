package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.microproxy.impl.GroupRulesProbe;

/** What a client tries in order to go on when its group is sealed or has lost what it uses. */
class InboundGroupsSealTest extends InboundGroupsSetup {

    private static final Duration SOON = Duration.ofMillis(50);

    /** How what the groups are changes. */
    enum By { RELOAD, THE_PROGRAM }

    private Server red;
    private Server blue;
    /** Takes connections, answers a head, and then only says what it is given. */
    private ServerSocket slow;
    private final List<Socket> atSlow = new java.util.concurrent.CopyOnWriteArrayList<>();
    private final AtomicInteger accepted = new AtomicInteger();
    private Changing groups;

    @BeforeEach
    void serve() throws Exception {
        GroupRulesProbe.watch(SOON, Duration.ofSeconds(10));
        red = server("red");
        blue = server("blue");
        slow = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        closing.add(slow);
        Thread.ofVirtual().start(() -> {
            try {
                while (true) {
                    Socket s = slow.accept();
                    accepted.incrementAndGet();
                    Thread.ofVirtual().start(() -> answer(s));
                }
            } catch (IOException over) {
                // closed
            }
        });
    }

    private void answer(Socket s) {
        try {
            String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            if (head.toLowerCase(java.util.Locale.ROOT).contains("upgrade: websocket")) {
                String key = head.lines().filter(l -> l.toLowerCase(java.util.Locale.ROOT).startsWith("sec-websocket-key:")).findFirst().orElseThrow();
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: "
                        + accept(key.substring(key.indexOf(':') + 1).strip()) + "\r\n\r\n");
            } else {
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nx");
            }
            atSlow.add(s);
        } catch (IOException e) {
            // the proxy went
        }
    }

    private String slowAt() {
        return "127.0.0.1:" + slow.getLocalPort();
    }

    private void start(By by, boolean http3) throws Exception {
        groups = new Changing(both());
        serve(by == By.RELOAD ? groups.now : groups, http3);
    }

    private Groups both() {
        return groups(group(RED, red.at()), group(BLUE, blue.at()));
    }

    private void change(By by, Groups to) throws Exception {
        if (by == By.RELOAD) {
            proxy.reload(b -> b.withGroups(to, GroupDirection.INBOUND));
        } else {
            groups.now = to;
        }
    }

    private Groups sealed() {
        return groups(group(RED, red.at()).state(GroupSettings.State.SEALED), group(BLUE, blue.at()));
    }

    private static void ends(Socket s) throws IOException {
        s.setSoTimeout(5_000);
        try {
            while (s.getInputStream().read() >= 0) {
                // what was on its way
            }
        } catch (SocketTimeoutException e) {
            throw new AssertionError("it is still open", e);
        } catch (IOException over) {
            // ended
        }
    }

    @ParameterizedTest
    @EnumSource
    void everyOpenConnectionEnds(By by) throws Exception {
        groups = new Changing(groups(group(RED, slowAt()), group(BLUE, blue.at())));
        serve(by == By.RELOAD ? groups.now : groups, true);
        SSLSocket idle = connect("red.test");
        SSLSocket streaming = connect("red.test");
        TestSupport.write(streaming.getOutputStream(), "GET / HTTP/1.1\r\nHost: red.test\r\n\r\n");
        TestSupport.readUntil(streaming.getInputStream(), "\r\n\r\n");
        SSLSocket webSocket = connect("red.test");
        TestSupport.write(webSocket.getOutputStream(), "GET / HTTP/1.1\r\nHost: red.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                + "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n");
        assertTrue(TestSupport.readUntil(webSocket.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 101"));
        SSLSocket http2 = connect("red.test", "h2");
        H2TestClient h2 = H2TestClient.over(http2, "red.test").handshake();
        h2.get(1, "/");
        H3TestClient h3 = H3TestClient.connect(at(), "red.test", CA.getCertificate());
        closing.add(h3);
        h3.send(h3.head("GET", "/", List.of()), true);
        SSLSocket others = connect("blue.test");
        assertEquals("blue", ask(others, "blue.test"));
        TestSupport.eventually("all requests at the server", () -> atSlow.size() == 4);
        assertEquals(5, GroupRulesProbe.connections(proxy, RED));

        change(by, groups(group(RED, slowAt()).state(GroupSettings.State.SEALED), group(BLUE, blue.at())));
        for (Socket s : List.of(idle, streaming, webSocket, http2)) ends(s);
        h3.quic.awaitClosed(Duration.ofSeconds(5));
        // (The server's side goes too: nobody is left to read.)
        for (Socket s : atSlow) ends(s);
        assertEquals("blue", ask(others, "blue.test"));
        TestSupport.eventually("nothing kept", () -> GroupRulesProbe.connections(proxy, RED) == 0);
        assertThrows(IOException.class, () -> connect("red.test"));
    }

    @ParameterizedTest
    @EnumSource
    void aNameThatMovedTakesNothingAlong(By by) throws Exception {
        start(by, false);
        SSLSocket s = connect("red.test");
        assertEquals("red", ask(s, "red.test"));
        change(by, groups(GroupSettings.builder(RED).serverNames("other.red.test").routes(app(red.at())).servers(red.at()),
                GroupSettings.builder(BLUE).serverNames("blue.test", "red.test").routes(app(blue.at())).servers(blue.at())));
        ends(s);
        try (SSLSocket again = connect("red.test")) {
            assertEquals("blue", ask(again, "red.test"));
        }
    }

    @ParameterizedTest
    @EnumSource
    void aServerThatMovedIsNotReachedByWhoHadIt(By by) throws Exception {
        groups = new Changing(groups(group(RED, slowAt()), group(BLUE, blue.at())));
        serve(by == By.RELOAD ? groups.now : groups, false);
        SSLSocket s = connect("red.test");
        TestSupport.write(s.getOutputStream(), "GET / HTTP/1.1\r\nHost: red.test\r\n\r\n");
        TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
        change(by, groups(group(RED, red.at()), group(BLUE, slowAt())));
        ends(s);
        TestSupport.eventually("the server", () -> atSlow.size() == 1);
        ends(atSlow.get(0));
        try (SSLSocket again = connect("red.test")) {
            assertEquals("red", ask(again, "red.test"));
        }
    }

    /** Nothing answers for a while: what is open goes on, and ends when it has lasted too long. */
    @Test
    void whoKnowsTheGroupsIsSilent() throws Exception {
        GroupRulesProbe.answers(null);
        GroupRulesProbe.watch(SOON, Duration.ofSeconds(2));
        start(By.THE_PROGRAM, false);
        SSLSocket s = connect("red.test");
        SSLSocket t = connect("blue.test");
        CountDownLatch over = new CountDownLatch(1);
        closing.add(over::countDown);
        AtomicInteger open = new AtomicInteger();
        AtomicInteger most = new AtomicInteger();
        groups.asked = g -> {
            if (!g.equals(RED)) return;
            most.accumulateAndGet(open.incrementAndGet(), Math::max);
            try {
                over.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } finally {
                open.decrementAndGet();
            }
        };
        ends(s);
        assertTrue(most.get() <= 2, "one question after the other, not " + most);
        // (Another group is asked for as before, and a seal of its own takes effect.)
        assertEquals("blue", ask(t, "blue.test"));
        groups.now = groups(group(RED, red.at()), group(BLUE, blue.at()).state(GroupSettings.State.SEALED));
        ends(t);
    }

    @Test
    void whoKnowsTheGroupsFails() throws Exception {
        GroupRulesProbe.watch(SOON, Duration.ofSeconds(1));
        start(By.THE_PROGRAM, false);
        SSLSocket s = connect("red.test");
        SSLSocket t = connect("blue.test");
        groups.asked = g -> {
            if (g.equals(RED)) throw new IllegalStateException("s3cret");
        };
        TestSupport.write(s.getOutputStream(), "GET / HTTP/1.1\r\nHost: red.test\r\n\r\n");
        String answer = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
        assertTrue(answer.startsWith("HTTP/1.1 503"), answer);
        assertEquals(0, red.asked().get());
        ends(s);
        assertEquals("blue", ask(t, "blue.test"));
        groups.asked = g -> {
            if (g.equals(BLUE)) throw new StackOverflowError("s3cret");
        };
        ends(t);
        groups.asked = g -> { };
        try (SSLSocket again = connect("red.test")) {
            assertEquals("red", ask(again, "red.test"));
        }
    }

    /** A connection is bound as its group is sealed: it is refused, or ends. */
    @Test
    void sealedWhileConnecting() throws Exception {
        start(By.RELOAD, false);
        for (int i = 0; i < 20; i++) {
            List<Thread> clients = new ArrayList<>();
            List<SSLSocket> in = new java.util.concurrent.CopyOnWriteArrayList<>();
            for (int k = 0; k < 8; k++) {
                clients.add(Thread.ofVirtual().start(() -> {
                    try {
                        in.add(connect("red.test"));
                    } catch (IOException refused) {
                        // sealed before
                    }
                }));
            }
            change(By.RELOAD, sealed());
            for (Thread c : clients) c.join();
            for (SSLSocket s : in) ends(s);
            assertEquals(0, red.asked().get());
            change(By.RELOAD, both());
        }
    }

    /** The first server takes no connection, and the group is sealed before the next one in the cluster is tried. */
    @Test
    void aLaterAttemptDoesNotOutliveASeal() throws Exception {
        GroupRulesProbe.watch(Duration.ofDays(100), Duration.ofDays(200));
        try (Socket closed = TestSupport.refusingPort()) {
            int nobody = closed.getLocalPort();
            String first = "127.0.0.1:" + nobody;
            Groups both = groups(group(RED, first, red.at()), group(BLUE, blue.at()));
            groups = new Changing(both);
            AtomicInteger tried = new AtomicInteger();
            groups.to = (address, port) -> {
                if (port == nobody) {
                    tried.incrementAndGet();
                    groups.now = groups(group(RED, first, red.at()).state(GroupSettings.State.SEALED), group(BLUE, blue.at()));
                }
            };
            serve(groups, false);
            // (Whichever the cluster begins with.)
            for (int i = 0; i < 8 && tried.get() == 0; i++) {
                try (SSLSocket s = connect("red.test")) {
                    TestSupport.write(s.getOutputStream(), "GET / HTTP/1.1\r\nHost: red.test\r\nConnection: close\r\n\r\n");
                    if (tried.get() > 0 || red.asked().get() == i) ends(s);
                    else assertEquals("red", body(new String(s.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1)));
                }
            }
            assertTrue(tried.get() > 0);
            int before = red.asked().get();
            groups.to = (address, port) -> { };
            groups.now = both;
            try (SSLSocket s = connect("red.test")) {
                assertEquals("red", ask(s, "red.test"));
            }
            assertEquals(before + 1, red.asked().get());
        }
    }

    /** A name has two addresses, and the group is sealed as the first one fails: the second one is not connected to. */
    @Test
    void noAddressIsTriedAfterASeal() throws Exception {
        GroupRulesProbe.watch(Duration.ofDays(100), Duration.ofDays(200));
        GroupRulesProbe.anySettings();
        String server = "app.test:" + slow.getLocalPort() + " 127.0.0.0/8";
        Groups both = groups(group(RED, server), group(BLUE, blue.at()));
        groups = new Changing(both);
        AtomicInteger asked = new AtomicInteger();
        // (The second address is looked at once the first one, where nobody listens, has failed.)
        groups.to = (address, port) -> {
            if (port == slow.getLocalPort() && address.getHostAddress().equals("127.0.0.1") && asked.incrementAndGet() == 1) {
                groups.now = groups(group(RED, server).state(GroupSettings.State.SEALED), group(BLUE, blue.at()));
            }
        };
        serve(groups, b -> b.withServerResolver(new HostResolver() {
            @Override
            public java.net.InetSocketAddress resolve(String host, int port) throws java.net.UnknownHostException {
                return resolveAll(host, port).getFirst();
            }

            @Override
            public List<java.net.InetSocketAddress> resolveAll(String host, int port) throws java.net.UnknownHostException {
                return List.of(new java.net.InetSocketAddress(InetAddress.getByName("127.0.0.2"), port),
                        new java.net.InetSocketAddress(InetAddress.getByName("127.0.0.1"), port));
            }
        }));
        try (SSLSocket s = connect("red.test")) {
            TestSupport.write(s.getOutputStream(), "GET / HTTP/1.1\r\nHost: red.test\r\n\r\n");
            ends(s);
        }
        assertTrue(asked.get() > 0);
        assertEquals(0, accepted.get());
    }

    /** The group is sealed after it was found, and before the connection is among those that a seal ends. */
    @Test
    void sealedAsItIsBound() throws Exception {
        start(By.THE_PROGRAM, false);
        AtomicInteger times = new AtomicInteger();
        groups.asked = g -> {
            if (times.incrementAndGet() == 1) groups.now = sealed();
        };
        assertThrows(IOException.class, () -> connect("red.test"));
        assertTrue(times.get() >= 1);
    }

    /** What is asked for a group that is not the one meant is no answer. */
    @Test
    void anAnswerForAnotherGroup() throws Exception {
        start(By.THE_PROGRAM, false);
        Groups right = groups.now;
        // (It has the name, so that nothing but whose it is tells.)
        GroupSettings others = GroupSettings.builder(BLUE).serverNames("red.test", "blue.test").servers(blue.at()).routes(app(blue.at())).build();
        groups.now = new Changing(right) {
            @Override
            public java.util.Optional<GroupSettings> current(Group group) {
                return java.util.Optional.of(others);
            }
        };
        assertThrows(IOException.class, () -> connect("red.test"));
        assertEquals(0, blue.asked().get());
    }
}
