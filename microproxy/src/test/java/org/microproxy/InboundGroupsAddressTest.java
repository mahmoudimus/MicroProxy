package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.time.Duration;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.microproxy.impl.GroupRulesProbe;

/**
 * An address was one group's and is another's now, while its server keeps its name: the first one's requests do not reach it, by
 * no connection of before and by none that is being made.
 */
class InboundGroupsAddressTest extends InboundGroupsSetup {

    /** What says whose an address is now. */
    enum Moves {
        /** The first group has other addresses after its server's name. */
        ITS_SETTINGS,
        /** They are as they were, and the address is the other group's alone. */
        THE_OWNERS
    }

    private final AtomicBoolean moved = new AtomicBoolean();
    /** How often it was asked what a group has. */
    private final AtomicInteger looks = new AtomicInteger();

    /** (Nothing here is for the watcher to find.) */
    @BeforeEach
    void quiet() {
        GroupRulesProbe.watch(Duration.ofDays(100), Duration.ofDays(200));
    }

    /** Red's server {@code app.test} is at 127.0.0.1, and once it has moved that address is blue's. */
    private Groups moving(Moves moves, String scheme, int port) {
        Groups before = groups(at(RED, scheme, "app.test:" + port + " 127.0.0.0/8"), group(BLUE, "127.0.0.3:1"));
        Groups after = groups(at(RED, scheme, "app.test:" + port + " 127.0.0.2/32"), at(BLUE, scheme, "127.0.0.1:" + port));
        return new Groups() {
            private Groups now() {
                return moves == Moves.ITS_SETTINGS && moved.get() ? after : before;
            }

            @Override
            public java.util.Optional<Group> byServerName(String serverName) {
                return now().byServerName(serverName);
            }

            @Override
            public java.util.Optional<Login> byLogin(String user, String password) {
                return java.util.Optional.empty();
            }

            @Override
            public java.util.Optional<GroupSettings> current(Group group) {
                looks.incrementAndGet();
                return now().current(group);
            }

            @Override
            public java.util.Optional<Group> ownerOf(String host, int port) {
                return now().ownerOf(host, port);
            }

            @Override
            public Set<Owner> ownersOf(InetAddress address, int port) {
                Set<Owner> owners = new HashSet<>(now().ownersOf(address, port));
                if (moved.get() && address.getHostAddress().equals("127.0.0.1")) owners.add(new Owner(BLUE, false));
                return owners;
            }
        };
    }

    private void refused(SSLSocket s) throws IOException {
        TestSupport.write(s.getOutputStream(), "GET / HTTP/1.1\r\nHost: red.test\r\n\r\n");
        String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
        assertTrue(head.startsWith("HTTP/1.1 403") || head.startsWith("HTTP/1.1 50"), head);
        int length = Integer.parseInt(head.toLowerCase(java.util.Locale.ROOT).split("content-length: ")[1].split("\r\n")[0]);
        s.getInputStream().readNBytes(length);
    }

    /** The same connection of the client, and another: the connection to the server is kept for both. */
    @ParameterizedTest
    @EnumSource
    void anIdleHttp2Connection(Moves moves) throws Exception {
        H2TestOrigin app = http2();
        dns.put("app.test", List.of(new InetSocketAddress("127.0.0.1", 1)));
        serve(moving(moves, "https", app.port()), sharing(false));
        try (SSLSocket s = connect("red.test"); SSLSocket t = connect("red.test")) {
            assertEquals("0", ask(s, "red.test"));
            assertEquals("0", ask(t, "red.test"), "the connection is kept");
            moved.set(true);
            refused(s);
            refused(t);
            assertEquals(1, app.accepts.get());
            TestSupport.eventually("the connection is not kept", () -> org.microproxy.impl.Http2OriginsProbe.open(proxy) == 0);
            moved.set(false);
            assertEquals("1", ask(s, "red.test"), "another connection");
        }
        assertEquals(2, app.accepts.get());
    }

    /** As the client's own idle connection to a server over HTTP/1.1, and one that is kept for all. */
    @ParameterizedTest
    @EnumSource
    void anIdleHttp1Connection(Moves moves) throws Exception {
        for (boolean shared : new boolean[] {false, true}) {
            moved.set(false);
            Server app = server("red");
            dns.put("app.test", List.of(new InetSocketAddress("127.0.0.1", 1)));
            GroupRulesProbe.anySettings();
            serve(moving(moves, "http", app.port()), b -> b.withServerResolver(resolver()).withSharedServerConnectionPool(shared));
            try (SSLSocket s = connect("red.test")) {
                assertEquals("red", ask(s, "red.test"));
                assertEquals("red", ask(s, "red.test"));
                moved.set(true);
                refused(s);
                assertEquals(2, app.asked().get(), "shared " + shared);
                moved.set(false);
                assertEquals("red", ask(s, "red.test"));
            }
        }
    }

    /** The name has two addresses. The second one is another group's by the time that the first one has failed. */
    @Test
    void betweenTwoAttempts() throws Exception {
        AtomicInteger accepted = new AtomicInteger();
        try (ServerSocket second = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))) {
            Thread.ofVirtual().start(() -> {
                try {
                    while (true) {
                        second.accept().close();
                        accepted.incrementAndGet();
                    }
                } catch (IOException over) {
                    // closed
                }
            });
            int port = second.getLocalPort();
            Groups before = groups(at(RED, "http", "app.test:" + port + " 127.0.0.0/8"), group(BLUE, "127.0.0.3:1"));
            Groups after = groups(at(RED, "http", "app.test:" + port + " 127.0.0.2/32"), group(BLUE, "127.0.0.1:" + port));
            GroupRulesProbe.anySettings();
            dns.put("app.test", List.of(new InetSocketAddress("127.0.0.2", 1), new InetSocketAddress("127.0.0.1", 1)));
            HostResolver names = resolver();
            AtomicInteger looked = new AtomicInteger();
            serve(before, b -> b.withServerResolver(new HostResolver() {
                @Override
                public InetSocketAddress resolve(String host, int port) throws java.net.UnknownHostException {
                    return resolveAll(host, port).getFirst();
                }

                @Override
                public List<InetSocketAddress> resolveAll(String host, int port) throws java.net.UnknownHostException {
                    // (The request has its settings by now, and has connected to nothing.)
                    if (looked.getAndIncrement() == 0) proxy.reload(b -> b.withGroups(after, GroupDirection.INBOUND));
                    return names.resolveAll(host, port);
                }
            }));
            try (SSLSocket s = connect("red.test")) {
                TestSupport.write(s.getOutputStream(), "GET / HTTP/1.1\r\nHost: red.test\r\nConnection: close\r\n\r\n");
                String answer = new String(s.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.ISO_8859_1);
                assertFalse(answer.startsWith("HTTP/1.1 200"), answer);
            }
            assertTrue(looked.get() > 0);
            assertEquals(0, accepted.get());
        }
    }

    /** Both addresses of a name are another group's by the time that they are connected to. */
    @Test
    void allAddressesHaveMoved() throws Exception {
        Server red = server("red");
        GroupRulesProbe.anySettings();
        dns.put("app.test", List.of(new InetSocketAddress("127.0.0.1", 1), new InetSocketAddress("127.0.0.2", 1)));
        AtomicInteger questions = new AtomicInteger();
        // (The first address is judged as it is looked up.)
        Groups moves = new Changing(groups(at(RED, "http", "app.test:" + red.port() + " 127.0.0.0/8"))) {
            @Override
            public java.util.Set<Owner> ownersOf(InetAddress address, int port) {
                return questions.incrementAndGet() > 1 ? java.util.Set.of(new Owner(BLUE, false)) : super.ownersOf(address, port);
            }
        };
        serve(moves, b -> b.withServerResolver(resolver()));
        String answer = get("red.test");
        // (As for any name that leads where it may not.)
        assertTrue(answer.startsWith("HTTP/1.1 502"), answer);
        assertEquals(0, red.asked().get());
    }

    /** Whose an address is changes each time a connection to it has been made: that ends, and nothing is sent. */
    @Test
    void anAddressThatMovesEachTime() throws Exception {
        Server red = server("red");
        AtomicInteger questions = new AtomicInteger();
        // (The server is an address. It is judged as the request starts, and then three times for each connection until that is made.)
        Groups moves = new Changing(groups(group(RED, red.at()))) {
            @Override
            public java.util.Set<Owner> ownersOf(InetAddress address, int port) {
                int n = questions.incrementAndGet();
                return n > 1 && (n - 1) % 4 == 0 ? java.util.Set.of(new Owner(BLUE, false)) : super.ownersOf(address, port);
            }
        };
        serve(moves);
        String answer = get("red.test");
        assertEquals("", answer, "it ends as a request that is not allowed any more");
        assertTrue(questions.get() > 20 && questions.get() < 60, questions + " questions");
        assertEquals(0, red.asked().get());
    }

    /** What of a request is under way. */
    enum Open { RESPONSE, UPLOAD, WEB_SOCKET, HTTP2_STREAM }

    static Stream<Arguments> allThatIsOpen() {
        return Arrays.stream(Open.values()).flatMap(what -> Arrays.stream(Moves.values()).map(moves -> Arguments.of(what, moves)));
    }

    /** Something is under way to a server as its address moves: the watch finds it, whatever says so, and ends it on both sides. */
    @ParameterizedTest
    @MethodSource("allThatIsOpen")
    void whatIsUnderWay(Open what, Moves moves) throws Exception {
        GroupRulesProbe.watch(Duration.ofMillis(50), Duration.ofMinutes(5));
        GroupRulesProbe.anySettings();
        CountDownLatch ended = new CountDownLatch(1);
        CountDownLatch begun = new CountDownLatch(1);
        boolean http2 = what == Open.HTTP2_STREAM;
        int port = http2 ? streaming(begun, ended) : serving(what, begun, ended);
        dns.put("app.test", List.of(new InetSocketAddress("127.0.0.1", 1)));
        Groups moving = moving(moves, http2 ? "https" : "http", port);
        if (http2) serve(moving, sharing(false));
        else serve(moving, b -> b.withServerResolver(resolver()));
        SSLSocket s = connect("red.test");
        TestSupport.write(s.getOutputStream(), switch (what) {
            case RESPONSE, HTTP2_STREAM -> "GET / HTTP/1.1\r\nHost: red.test\r\n\r\n";
            case UPLOAD -> "POST / HTTP/1.1\r\nHost: red.test\r\nContent-Length: 1000\r\n\r\nx";
            case WEB_SOCKET -> "GET / HTTP/1.1\r\nHost: red.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                    + "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
        });
        if (what != Open.UPLOAD) {
            String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            assertTrue(head.startsWith(what == Open.WEB_SOCKET ? "HTTP/1.1 101" : "HTTP/1.1 200"), head);
        }
        assertTrue(begun.await(20, TimeUnit.SECONDS));
        int before = looks.get();
        TestSupport.eventually("looks that find nothing", () -> looks.get() > before + 2);
        moved.set(true);
        assertTrue(ended.await(20, TimeUnit.SECONDS), "the server's side is still open");
        s.setSoTimeout(20_000);
        try {
            while (s.getInputStream().read() >= 0) {
                // what was on its way
            }
        } catch (java.net.SocketTimeoutException e) {
            throw new AssertionError("the client's side is still open", e);
        } catch (IOException over) {
            // ended
        }
    }

    /** A server over HTTP/1.1 that has begun once it has a request, and a byte of an upload, and then reads to the end. */
    private int serving(Open what, CountDownLatch begun, CountDownLatch ended) throws IOException {
        ServerSocket listening = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        closing.add(listening);
        Thread.ofVirtual().start(() -> {
            try (java.net.Socket s = listening.accept()) {
                String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
                if (what == Open.RESPONSE) TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nx");
                if (what == Open.WEB_SOCKET) {
                    String key = head.lines().filter(l -> l.toLowerCase(java.util.Locale.ROOT).startsWith("sec-websocket-key:")).findFirst().orElseThrow();
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                            + "Sec-WebSocket-Accept: " + accept(key.substring(key.indexOf(':') + 1).strip()) + "\r\n\r\n");
                }
                if (what == Open.UPLOAD) s.getInputStream().read();
                begun.countDown();
                s.getInputStream().readAllBytes();
            } catch (IOException over) {
                // closed
            } finally {
                ended.countDown();
            }
        });
        return listening.getLocalPort();
    }

    /** A server over HTTP/2 whose answer goes on until its stream is reset. */
    private int streaming(CountDownLatch begun, CountDownLatch ended) throws IOException {
        H2TestOrigin app = new H2TestOrigin(SERVERS.serverContext("app.test"), s -> {
            s.respond(200, false);
            s.data(new byte[] {'x'}, false);
            begun.countDown();
            try {
                while (true) {
                    // (A byte now and then: that is how it finds out.)
                    ended.await(20, TimeUnit.MILLISECONDS);
                    s.data(new byte[] {'x'}, false);
                }
            } catch (IOException | RuntimeException | InterruptedException over) {
                ended.countDown();
            }
        });
        closing.add(app);
        return app.port();
    }
}
