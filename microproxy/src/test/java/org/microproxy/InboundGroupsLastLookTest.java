package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.http.HttpRequest;
import org.microproxy.impl.GroupRulesProbe;
import org.microproxy.impl.Http2OriginsProbe;
import org.microproxy.impl.ReloadProbe;

/** What changes at the last moment: right before a request is sent, and while its answer is on its way. */
class InboundGroupsLastLookTest extends InboundGroupsSetup {

    /** What happens as the request has its connection, and nothing has been written to it. */
    enum Last {
        SEALED, NO_ANSWER, ANOTHERS_ADDRESS, NO_ANSWER_ABOUT_THE_ADDRESS, INTERRUPTED
    }

    private final AtomicReference<Last> last = new AtomicReference<>();
    private volatile Runnable sending = () -> { };
    private Changing groups;

    /** (Nothing here is for the watcher to find, but where a test says so.) */
    @BeforeEach
    void quiet() {
        GroupRulesProbe.watch(Duration.ofDays(100), Duration.ofDays(200));
        GroupRulesProbe.anySettings();
    }

    private void groups(Groups now) {
        groups = new Changing(now) {
            @Override
            public Set<Owner> ownersOf(InetAddress address, int port) {
                if (last.get() == Last.NO_ANSWER_ABOUT_THE_ADDRESS) throw new IllegalStateException("not now");
                return last.get() == Last.ANOTHERS_ADDRESS ? Set.of(new Owner(BLUE, false)) : super.ownersOf(address, port);
            }
        };
    }

    private HttpProxyServerBootstrap sending(HttpProxyServerBootstrap b) {
        return b.withFiltersSource(new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest request, FlowContext flow) {
                return new HttpFiltersAdapter(request, flow) {
                    @Override
                    public void proxyToServerRequestSending() {
                        sending.run();
                    }
                };
            }
        });
    }

    /** A request on a connection that was kept, and one on a connection made for it. */
    @ParameterizedTest
    @EnumSource
    void nothingIsSentAnyMore(Last what) throws Exception {
        Server red = server("red");
        groups(groups(group(RED, red.at()), group(BLUE, "127.0.0.3:1")));
        Groups before = groups.now;
        serve(groups, this::sending);
        for (boolean kept : new boolean[] {true, false}) {
            SSLSocket s = connect("red.test");
            if (kept) assertEquals("red", ask(s, "red.test"));
            int asked = red.asked().get();
            AtomicBoolean once = new AtomicBoolean();
            sending = () -> {
                if (!once.compareAndSet(false, true)) return;
                last.set(what);
                switch (what) {
                    case SEALED -> groups.now = groups(group(RED, red.at()).state(GroupSettings.State.SEALED));
                    case NO_ANSWER -> groups.asked = g -> {
                        throw new IllegalStateException("not now");
                    };
                    case INTERRUPTED -> Thread.currentThread().interrupt();
                    default -> { }
                }
            };
            TestSupport.write(s.getOutputStream(), "GET / HTTP/1.1\r\nHost: red.test\r\nConnection: close\r\n\r\n");
            String answer;
            try {
                answer = new String(s.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.ISO_8859_1);
            } catch (IOException ended) {
                answer = "";
            }
            assertTrue(once.get());
            assertEquals(asked, red.asked().get(), "kept " + kept);
            switch (what) {
                case SEALED, INTERRUPTED -> assertEquals("", answer);
                case NO_ANSWER, NO_ANSWER_ABOUT_THE_ADDRESS -> assertTrue(answer.startsWith("HTTP/1.1 503"), answer);
                // (Its server is an address, as the operator wrote it: that one is not its any more.)
                case ANOTHERS_ADDRESS -> assertTrue(answer.startsWith("HTTP/1.1 403"), answer);
            }
            last.set(null);
            groups.now = before;
            groups.asked = g -> { };
            sending = () -> { };
            assertEquals("red", asked(RED));
        }
    }

    /** The settings are another object as the request is to be sent: whose the address is, is asked once then, and that decides. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void oneQuestionDecides(boolean first) throws Exception {
        Server red = server("red");
        groups(groups(group(RED, red.at()), group(BLUE, "127.0.0.3:1")));
        serve(groups, this::sending);
        SSLSocket s = connect("red.test");
        assertEquals("red", ask(s, "red.test"));
        AtomicInteger asked = new AtomicInteger();
        sending = () -> {
            groups.now = groups(group(RED, red.at()), group(BLUE, "127.0.0.3:1"));
            groups.to = (address, port) -> {
                if (asked.incrementAndGet() == (first ? 1 : 2)) throw new IllegalStateException("not now");
            };
        };
        TestSupport.write(s.getOutputStream(), "GET / HTTP/1.1\r\nHost: red.test\r\n\r\n");
        String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
        assertTrue(head.startsWith(first ? "HTTP/1.1 503" : "HTTP/1.1 200"), head);
        assertEquals(1, asked.get());
        assertEquals(first ? 1 : 2, red.asked().get());
    }

    /** A WebSocket's server has answered, and nobody says whose its address is by then: the WebSocket does not open. */
    @Test
    void noAnswerAsAWebSocketOpens() throws Exception {
        try (ServerSocket app = new ServerSocket(0, 50, InetAddress.getLoopbackAddress())) {
            Thread.ofVirtual().start(() -> {
                try (Socket s = app.accept()) {
                    String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
                    String key = head.lines().filter(l -> l.toLowerCase(java.util.Locale.ROOT).startsWith("sec-websocket-key:")).findFirst().orElseThrow();
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                            + "Sec-WebSocket-Accept: " + accept(key.substring(key.indexOf(':') + 1).strip()) + "\r\n\r\n");
                    s.getInputStream().read();
                } catch (IOException over) {
                    // closed
                }
            });
            String at = "127.0.0.1:" + app.getLocalPort();
            groups(groups(group(RED, at), group(BLUE, "127.0.0.3:1")));
            serve(groups, this::sending);
            AtomicInteger asked = new AtomicInteger();
            sending = () -> {
                groups.now = groups(group(RED, at), group(BLUE, "127.0.0.3:1"));
                groups.to = (address, port) -> {
                    if (asked.incrementAndGet() > 1) throw new IllegalStateException("not now");
                };
            };
            SSLSocket s = connect("red.test");
            TestSupport.write(s.getOutputStream(), "GET / HTTP/1.1\r\nHost: red.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                    + "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n");
            ends(s);
            assertEquals(2, asked.get());
        }
    }

    /**
     * The group is sealed while it is asked whose an address is, and the answer, which is that of before, allows it: no connection is
     * made after that, at whichever question before the connect it comes. With one address, and with one after another that failed.
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void sealedWhileAnAddressIsAskedAbout(boolean several) throws Exception {
        AtomicInteger accepted = new AtomicInteger();
        try (ServerSocket app = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))) {
            Thread.ofVirtual().start(() -> {
                try {
                    while (true) {
                        Socket s = app.accept();
                        accepted.incrementAndGet();
                        Thread.ofVirtual().start(() -> {
                            try (s) {
                                TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
                                TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                            } catch (IOException over) {
                                // closed
                            }
                        });
                    }
                } catch (IOException over) {
                    // closed
                }
            });
            // (Nobody listens at the first address.)
            dns.put("app.test", several ? List.of(new InetSocketAddress("127.0.0.2", 1), new InetSocketAddress("127.0.0.1", 1))
                    : List.of(new InetSocketAddress("127.0.0.1", 1)));
            String server = "app.test:" + app.getLocalPort() + " 127.0.0.0/8";
            groups(groups(at(RED, "http", server), group(BLUE, "127.0.0.3:1")));
            Groups sealed = groups(at(RED, "http", server).state(GroupSettings.State.SEALED), group(BLUE, "127.0.0.3:1"));
            // (Nothing remembers which address has won before.)
            serve(groups, b -> b.withServerResolver(resolver()));
            AtomicInteger asked = new AtomicInteger();
            groups.to = (address, port) -> asked.incrementAndGet();
            assertEquals("ok", asked(RED));
            // (The last one comes once there is a connection.)
            int questions = asked.get() - 1;
            assertTrue(questions >= 2, questions + " questions");
            for (int n = 1; n <= questions; n++) {
                proxy.abort();
                serve(groups, b -> b.withServerResolver(resolver()));
                int before = accepted.get();
                int at = n;
                asked.set(0);
                groups.to = (address, port) -> {
                    if (asked.incrementAndGet() != at) return;
                    try {
                        Thread.ofVirtual().start(() -> proxy.reload(b -> b.withGroups(sealed, GroupDirection.INBOUND))).join();
                    } catch (InterruptedException e) {
                        // (Its time is up, and with it the answer's.)
                    }
                };
                String answer;
                try {
                    answer = get("red.test");
                } catch (IOException ended) {
                    answer = "";
                }
                assertEquals("", answer, "question " + n);
                TestSupport.eventually("nobody is left", () -> GroupRulesProbe.clients(proxy) == 0);
                assertEquals(before, accepted.get(), "question " + n + " of " + questions);
                groups.to = (address, port) -> { };
            }
        }
    }

    /**
     * The watch asks whose the address is that an answer comes from. That ends, and its client's next request is under way, by the
     * time it hears that the address is another group's: it does not end that one for it.
     */
    @Test
    void theNextRequestIsNotEndedForTheOneBefore() throws Exception {
        GroupRulesProbe.watch(Duration.ofMillis(50), Duration.ofMinutes(5));
        java.util.concurrent.CountDownLatch first = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch second = new java.util.concurrent.CountDownLatch(1);
        try (ServerSocket app = new ServerSocket(0, 50, InetAddress.getLoopbackAddress())) {
            Thread.ofVirtual().start(() -> {
                try (Socket s = app.accept()) {
                    for (java.util.concurrent.CountDownLatch go : List.of(first, second)) {
                        TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
                        TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\no");
                        go.await();
                        TestSupport.write(s.getOutputStream(), "k");
                    }
                    s.getInputStream().read();
                } catch (IOException | InterruptedException over) {
                    // closed
                }
            });
            java.util.concurrent.CountDownLatch answer = new java.util.concurrent.CountDownLatch(1);
            java.util.concurrent.CountDownLatch answered = new java.util.concurrent.CountDownLatch(1);
            AtomicInteger owners = new AtomicInteger();
            AtomicBoolean watching = new AtomicBoolean();
            groups(groups(group(RED, "127.0.0.1:" + app.getLocalPort()), group(BLUE, "127.0.0.3:1")));
            Changing own = groups;
            groups = new Changing(own.now) {
                @Override
                public Set<Owner> ownersOf(InetAddress address, int port) {
                    // (Nothing else asks while the first answer is on its way.)
                    if (!watching.get() || owners.incrementAndGet() > 1) return super.ownersOf(address, port);
                    try {
                        answer.await();
                    } catch (InterruptedException e) {
                        // (Its time is up: no answer.)
                    }
                    answered.countDown();
                    return Set.of(new Owner(BLUE, false));
                }
            };
            serve(groups, false);
            SSLSocket s = streaming();
            watching.set(true);
            TestSupport.eventually("the watch asks", () -> owners.get() > 0);
            first.countDown();
            assertEquals("ok", new String(s.getInputStream().readNBytes(2), java.nio.charset.StandardCharsets.US_ASCII));
            TestSupport.write(s.getOutputStream(), "GET / HTTP/1.1\r\nHost: red.test\r\n\r\n");
            assertTrue(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
            answer.countDown();
            answered.await();
            // (Two looks later what came of that answer has been done.)
            int looks = owners.get();
            TestSupport.eventually("more looks", () -> owners.get() > looks + 2);
            second.countDown();
            assertEquals("ok", new String(s.getInputStream().readNBytes(2), java.nio.charset.StandardCharsets.US_ASCII));
        }
    }

    /** What counts refusals for groups is there with groups only. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void countersOfGroups(boolean with) throws Exception {
        org.microproxy.stats.StatsRegistry stats = org.microproxy.stats.StatsRegistry.create();
        if (with) {
            serve(groups(group(RED, "127.0.0.1:1")), b -> b.withStats(stats));
        } else {
            proxy = MicroProxy.bootstrap().withPort(0).withStats(stats).start();
            closing.add(proxy::abort);
        }
        for (String name : List.of("destination.denied.another_group", "destination.denied.no_answer", "host.mismatch.group")) {
            assertEquals(with, stats.get(name) != null, name);
        }
        assertTrue(stats.get("host.mismatch.mitm") != null);
    }

    /** Whoever does not say whose an address is has not said that it is another's: {@code 503}, wherever it is asked. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void noAnswerAboutAnAddress(boolean name) throws Exception {
        Server red = server("red");
        dns.put("app.test", List.of(new InetSocketAddress("127.0.0.1", 1)));
        groups(groups(name ? at(RED, "http", "app.test:" + red.port() + " 127.0.0.0/8") : group(RED, red.at()), group(BLUE, "127.0.0.3:1")));
        serve(groups, b -> b.withServerResolver(resolver()));
        SSLSocket s = connect("red.test");
        assertEquals("red", ask(s, "red.test"));
        List<String> lines = logged(() -> {
            // (Each of them in turn is the one without an answer, as a connection is made.)
            AtomicInteger asked = new AtomicInteger();
            for (int n = 1; ; n++) {
                int silent = n;
                asked.set(0);
                groups.to = (address, port) -> {
                    if (asked.incrementAndGet() == silent) throw new IllegalStateException("not now");
                };
                String answer = get("red.test");
                if (asked.get() < silent) {
                    // (That is all of them.)
                    assertTrue(silent > 3 && answer.startsWith("HTTP/1.1 200"), n + ": " + answer);
                    break;
                }
                assertTrue(answer.startsWith("HTTP/1.1 503"), n + ": " + answer);
            }
            groups.to = (address, port) -> {
                throw new IllegalStateException("not now");
            };
            TestSupport.write(s.getOutputStream(), "GET / HTTP/1.1\r\nHost: red.test\r\n\r\n");
            String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            assertTrue(head.startsWith("HTTP/1.1 503"), head);
        });
        assertEquals(2, red.asked().get());
        List<String> judged = lines.stream().filter(l -> l.startsWith("DestinationGuard")).toList();
        List<String> servers = lines.stream().filter(l -> l.contains("ServerConnection[")).toList();
        assertFalse(judged.isEmpty());
        assertFalse(servers.isEmpty());
        for (String line : judged) assertTrue(line.contains("group red"), line);
        for (String line : servers) assertTrue(line.matches("(?s).*ServerConnection\\[[^]]*\\] of the group red.*"), line);
    }

    /** From some question of a request on, nobody says what the group has: {@code 503}, whichever it is, and nothing is sent. */
    @Test
    void noAnswerAboutTheGroup() throws Exception {
        Server red = server("red");
        groups(groups(group(RED, red.at()), group(BLUE, "127.0.0.3:1")));
        serve(groups, false);
        for (int n = 1; n <= 4; n++) {
            SSLSocket s = connect("red.test");
            int silent = n;
            AtomicInteger asked = new AtomicInteger();
            groups.asked = g -> {
                if (asked.incrementAndGet() >= silent) throw new IllegalStateException("not now");
            };
            TestSupport.write(s.getOutputStream(), "GET / HTTP/1.1\r\nHost: red.test\r\n\r\n");
            String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            assertTrue(head.startsWith("HTTP/1.1 503"), n + ": " + head);
            groups.asked = g -> { };
        }
        assertEquals(0, red.asked().get());
    }

    /**
     * An answer is on its way as the address of the server becomes another group's, and nothing else of the first one's settings is
     * another: it ends. Each look asks about the address once, however many requests are there.
     */
    @Test
    void anOpenRequestWhoseAddressMoves() throws Exception {
        GroupRulesProbe.watch(Duration.ofMillis(200), Duration.ofSeconds(60));
        String at = slow();
        groups(groups(group(RED, at), group(BLUE, "127.0.0.3:1")));
        serve(groups, false);
        List<SSLSocket> all = new ArrayList<>();
        for (int i = 0; i < 20; i++) all.add(streaming());
        AtomicInteger settings = new AtomicInteger();
        AtomicInteger owners = new AtomicInteger();
        groups.asked = g -> settings.incrementAndGet();
        groups.to = (address, port) -> owners.incrementAndGet();
        // (Also as its settings are another object, by which each request is judged.)
        groups.now = groups(group(RED, at), group(BLUE, "127.0.0.3:1"));
        TestSupport.eventually("some looks", () -> owners.get() >= 4);
        // (One look may have begun before they were counted, and have asked about the address after.)
        int times = owners.get();
        assertTrue(times <= settings.get() + 1, times + " times, in " + settings + " looks");
        last.set(Last.ANOTHERS_ADDRESS);
        for (SSLSocket s : all) ends(s);
    }

    /** Nothing says whose the address is that an answer comes from: that goes on for a while, and ends when it has lasted too long. */
    @Test
    void anOpenRequestWithoutAnAnswerAboutItsAddress() throws Exception {
        GroupRulesProbe.watch(Duration.ofMillis(50), Duration.ofSeconds(2));
        groups(groups(group(RED, slow()), group(BLUE, "127.0.0.3:1")));
        serve(groups, false);
        SSLSocket s = streaming();
        long began = System.nanoTime();
        last.set(Last.NO_ANSWER_ABOUT_THE_ADDRESS);
        java.util.concurrent.CountDownLatch over = new java.util.concurrent.CountDownLatch(1);
        // (Not even a log that blocks keeps it.)
        whileLogging("DestinationGuard", record -> {
            try {
                over.await();
            } catch (InterruptedException e) {
                // over
            }
        }, () -> {
            try {
                ends(s);
            } finally {
                over.countDown();
            }
        });
        assertTrue(System.nanoTime() - began > Duration.ofMillis(1_500).toNanos(), "it ended at once");
    }

    /** A reload judges what is open itself: without an answer about its address a request ends at once, as without one about its group. */
    @Test
    void anOpenRequestAsAReloadHasNoAnswer() throws Exception {
        GroupRulesProbe.watch(Duration.ofDays(100), Duration.ofDays(100));
        groups(groups(group(RED, slow()), group(BLUE, "127.0.0.3:1")));
        serve(groups, false);
        SSLSocket s = streaming();
        proxy.reload(b -> { });
        AtomicInteger asked = new AtomicInteger();
        groups.to = (address, port) -> {
            asked.incrementAndGet();
            throw new IllegalStateException("not now");
        };
        assertEquals(1, proxy.reload(b -> { }).ended());
        ends(s);
        assertTrue(asked.get() > 0);
    }

    private SSLSocket streaming() throws IOException {
        SSLSocket s = connect("red.test");
        TestSupport.write(s.getOutputStream(), "GET / HTTP/1.1\r\nHost: red.test\r\n\r\n");
        assertTrue(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
        return s;
    }

    private static void ends(SSLSocket s) throws IOException {
        s.setSoTimeout(10_000);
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

    /** Whatever is thrown once a request has a stream of a connection that is kept, and has sent nothing: the stream goes back. */
    @Test
    void aStreamThatIsNotUsed() throws Exception {
        H2TestOrigin app = http2();
        dns.put("app.test", List.of(new InetSocketAddress("127.0.0.1", 1)));
        groups(groups(at(RED, "https", "app.test:" + app.port() + " 127.0.0.0/8"), group(BLUE, "127.0.0.3:1")));
        serve(groups, sharing(false));
        assertEquals("0", asked(RED));
        TestSupport.eventually("no stream", () -> Http2OriginsProbe.streams(proxy) == 0);
        try (AutoCloseable hook = ReloadProbe.asItWasJudged("connected", () -> {
            throw new InternalError("for a test");
        })) {
            try (SSLSocket s = connect("red.test")) {
                TestSupport.write(s.getOutputStream(), "GET / HTTP/1.1\r\nHost: red.test\r\nConnection: close\r\n\r\n");
                s.getInputStream().readAllBytes();
            } catch (IOException ended) {
                // as it may
            }
        }
        TestSupport.eventually("no stream is left", () -> Http2OriginsProbe.streams(proxy) == 0);
        assertEquals("0", asked(RED));
    }
}
