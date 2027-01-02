package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.impl.GroupRulesProbe;

/** What a program's own {@link Groups} does that hangs or fails: nobody gets in by it, and it stops nothing else. */
class InboundGroupsSourceTest extends InboundGroupsSetup {

    private Server red;
    private Server blue;
    private Changing groups;
    private final CountDownLatch over = new CountDownLatch(1);

    /** (Before anything is closed, which may wait for what hangs.) */
    @AfterEach
    void goOn() {
        over.countDown();
    }

    @BeforeEach
    void serve() throws Exception {
        GroupRulesProbe.watch(Duration.ofMillis(50), Duration.ofSeconds(10));
        red = server("red");
        blue = server("blue");
        groups = new Changing(groups(group(RED, red.at()), group(BLUE, blue.at())));
    }

    /** As one that waits for what never comes, and heeds no interrupt. */
    private void hang() {
        boolean interrupted = false;
        while (true) {
            try {
                over.await();
                break;
            } catch (InterruptedException e) {
                interrupted = true;
            }
        }
        if (interrupted) Thread.currentThread().interrupt();
    }

    private static void ends(SSLSocket s, int millis) throws IOException {
        s.setSoTimeout(millis);
        try {
            assertEquals(-1, s.getInputStream().read());
        } catch (SocketTimeoutException e) {
            throw new AssertionError("it is still open", e);
        } catch (IOException reset) {
            // ended
        }
    }

    private Groups sealed() {
        return groups(group(RED, red.at()).state(GroupSettings.State.SEALED), group(BLUE, blue.at()));
    }

    /** One question hangs for good. Those after it are answered: the connection goes on, and a seal is found. */
    @Test
    void oneQuestionHangs() throws Exception {
        serve(groups, false);
        SSLSocket s = connect("red.test");
        AtomicInteger asked = new AtomicInteger();
        groups.asked = g -> {
            if (g.equals(RED) && asked.incrementAndGet() == 1) hang();
        };
        TestSupport.eventually("the next questions", () -> asked.get() > 3);
        assertEquals("red", ask(s, "red.test"));
        groups.now = sealed();
        ends(s, 5_000);
    }

    /**
     * The watch's questions hang for good, the group is sealed, and its other connections go on asking and are answered: that is no
     * sign of life for the one whose response is under way.
     */
    @Test
    void answersToOthersDoNotKeepAConnection() throws Exception {
        GroupRulesProbe.watch(Duration.ofMillis(50), Duration.ofSeconds(2));
        String at = slow();
        groups.now = groups(group(RED, at));
        serve(groups, false);
        SSLSocket streaming = connect("red.test");
        TestSupport.write(streaming.getOutputStream(), "GET / HTTP/1.1\r\nHost: red.test\r\n\r\n");
        assertTrue(TestSupport.readUntil(streaming.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
        assertEquals('x', streaming.getInputStream().read());
        List<SSLSocket> others = new java.util.ArrayList<>();
        for (int i = 0; i < 120; i++) others.add(connect("red.test"));
        // (As many as hang here are fewer than may be open: the others' have places.)
        AtomicInteger hung = new AtomicInteger();
        groups.asked = g -> {
            if (hung.incrementAndGet() <= 4) hang();
        };
        TestSupport.eventually("questions that hang", () -> hung.get() > 0);
        groups.now = groups(group(RED, at).state(GroupSettings.State.SEALED));
        streaming.setSoTimeout(100);
        long began = System.nanoTime();
        boolean open = true;
        for (int i = 0; open && System.nanoTime() - began < TimeUnit.SECONDS.toNanos(8); i++) {
            try {
                TestSupport.write(others.get(i % others.size()).getOutputStream(), "GET / HTTP/1.1\r\nHost: red.test\r\n\r\n");
            } catch (IOException ended) {
                // (Each is ended by its own request.)
            }
            try {
                open = streaming.getInputStream().read() >= 0;
            } catch (SocketTimeoutException e) {
                // still
            } catch (IOException e) {
                open = false;
            }
        }
        assertFalse(open, "it is still open");
    }

    /** Requests are answered all the time, and never what the watch itself asks: that is silence. */
    @Test
    void onlyItsOwnQuestionsAreSignsOfLife() throws Exception {
        GroupRulesProbe.watch(Duration.ofMillis(50), Duration.ofSeconds(2));
        serve(groups, false);
        SSLSocket s = connect("red.test");
        assertEquals("red", ask(s, "red.test"));
        java.util.concurrent.atomic.AtomicBoolean requesting = new java.util.concurrent.atomic.AtomicBoolean();
        groups.asked = g -> {
            if (requesting.get()) return;
            try {
                over.await();
            } catch (InterruptedException e) {
                throw new IllegalStateException(e);
            }
        };
        long began = System.nanoTime();
        boolean open = true;
        while (open && System.nanoTime() - began < TimeUnit.SECONDS.toNanos(20)) {
            requesting.set(true);
            try {
                assertEquals("red", ask(s, "red.test"));
            } catch (IOException | AssertionError ended) {
                open = false;
            }
            requesting.set(false);
            // (Not for anything to happen: most of the time there is no request.)
            over.await(100, TimeUnit.MILLISECONDS);
        }
        assertFalse(open, "it is still open");
        assertTrue(System.nanoTime() - began > TimeUnit.SECONDS.toNanos(1), "it ended at once");
    }

    /** Whatever goes wrong with the one who knows the groups: a client sees what one sees whose name is nobody's. */
    @Test
    void aSourceThatFails() throws Exception {
        serve(groups, b -> b.withHttp3(true).withTlsProtocols("TLSv1.3", "TLSv1.2"));
        List<Groups> wrong = List.of(new Changing(groups.now) {
            @Override
            public java.util.Optional<Group> byServerName(String serverName) {
                throw new StackOverflowError("s3cret");
            }
        }, new Changing(groups.now) {
            @Override
            public java.util.Optional<Group> byServerName(String serverName) {
                return null;
            }
        }, new Changing(groups.now) {
            @Override
            public java.util.Optional<GroupSettings> current(Group group) {
                throw new StackOverflowError("s3cret");
            }
        }, new Changing(groups.now) {
            @Override
            public java.util.Optional<GroupSettings> current(Group group) {
                throw new IllegalStateException("s3cret");
            }
        }, new Changing(groups.now) {
            @Override
            public java.util.Optional<GroupSettings> current(Group group) {
                return null;
            }
        });
        String nobodys = quic("nobody.test");
        for (Groups w : wrong) {
            groups.now = w;
            assertEquals("15030300020270", java.util.HexFormat.of().formatHex(said(TlsHellos.records(TlsHellos.tls12(List.of("red.test"), new byte[0]), 16_000))));
            assertEquals(nobodys, quic("red.test"));
        }
        assertEquals(0, red.asked().get());
    }

    private String quic(String name) {
        return assertThrows(IOException.class, () -> H3TestClient.connect(at(), name, null).close()).getMessage();
    }

    /**
     * How often it is asked for a request. What the group has: as it starts, as its server is chosen, as it has a connection, as it is
     * sent, and as it connects, before and after the last question about the address. Whose the address is: as it is judged, and as
     * it has a connection, and three times as it connects.
     */
    @Test
    void howOftenItIsAsked() throws Exception {
        // (The first look of the watch comes at any moment before that. It asks too.)
        GroupRulesProbe.watch(Duration.ofDays(100), Duration.ofDays(200));
        serve(groups, false);
        SSLSocket s = connect("red.test");
        AtomicInteger settings = new AtomicInteger();
        AtomicInteger owners = new AtomicInteger();
        groups.asked = g -> settings.incrementAndGet();
        groups.to = (address, port) -> owners.incrementAndGet();
        assertEquals("red", ask(s, "red.test"));
        assertEquals("5 5", settings + " " + owners, "the first one, which connects");
        for (int i = 0; i < 10; i++) {
            settings.set(0);
            owners.set(0);
            assertEquals("red", ask(s, "red.test"));
            assertEquals("3 2", settings + " " + owners, "one on a connection that is kept");
        }
    }

    /** No answer came for a group for so long that its connections ended. One that comes later has all the time again. */
    @Test
    void aFreshWatchAfterSilence() throws Exception {
        GroupRulesProbe.watch(Duration.ofMillis(50), Duration.ofSeconds(2));
        serve(groups, false);
        SSLSocket s = connect("red.test");
        groups.asked = g -> {
            throw new IllegalStateException("not now");
        };
        ends(s, 10_000);
        groups.asked = g -> { };
        SSLSocket again = connect("red.test");
        AtomicInteger asked = new AtomicInteger();
        groups.asked = g -> asked.incrementAndGet();
        TestSupport.eventually("it is watched", () -> asked.get() > 3);
        assertEquals("red", ask(again, "red.test"));
        groups.now = sealed();
        ends(again, 5_000);
    }

    /** What logs, throws: a seal and silence end the connections all the same, and go on to do so. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aLogThatThrows(boolean silence) throws Exception {
        GroupRulesProbe.watch(Duration.ofMillis(50), Duration.ofSeconds(silence ? 1 : 10));
        serve(groups, false);
        Groups both = groups.now;
        whileLogging("GroupConnections", record -> {
            throw new InternalError("for a test");
        }, () -> {
            for (int i = 0; i < 2; i++) {
                SSLSocket s = connect("red.test");
                if (silence) {
                    groups.asked = g -> {
                        throw new IllegalStateException("not now");
                    };
                } else {
                    groups.now = sealed();
                }
                ends(s, 5_000);
                groups.asked = g -> { };
                groups.now = both;
            }
        });
    }

    /** A client whose name is being looked for is refused long before its handshake's time is up, and lets go of the connection. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void whoseNameItIsHangs(boolean quic) throws Exception {
        serve(groups, true);
        groups.asked = g -> hang();
        long began = System.nanoTime();
        assertThrows(IOException.class, () -> {
            if (quic) H3TestClient.connect(at(), "red.test", CA.getCertificate()).close();
            else connect("red.test").close();
        });
        long took = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - began);
        assertTrue(took < 5_000, took + " ms");
        TestSupport.eventually("no connection is left", () -> GroupRulesProbe.clients(proxy) == 0);
    }

    /**
     * A reload retires the connections to servers that are no group's any more, without waiting for a request. Who knows the groups is
     * asked about them with nothing held that other requests need.
     */
    @Test
    void aReloadRetiresWhatIsKept() throws Exception {
        GroupRulesProbe.watch(Duration.ofDays(100), Duration.ofDays(200));
        H2TestOrigin app = http2();
        dns.put("app.test", List.of(new InetSocketAddress("127.0.0.1", 1)));
        String server = "app.test:" + app.port() + " 127.0.0.0/8 shared";
        groups.now = apart(at(RED, "https", server), at(BLUE, "https", server));
        serve(groups, sharing(false));
        assertEquals("0", asked(RED));
        assertEquals("1", asked(BLUE));
        assertEquals(2, org.microproxy.impl.Http2OriginsProbe.open(proxy));
        AtomicInteger held = new AtomicInteger();
        groups.asked = g -> {
            Thread other = Thread.ofVirtual().start(() -> org.microproxy.impl.Http2OriginsProbe.open(proxy));
            try {
                if (!other.join(Duration.ofMillis(900))) held.incrementAndGet();
            } catch (InterruptedException e) {
                held.incrementAndGet();
            }
        };
        groups.now = apart(at(RED, "https", "app.test:1 127.0.0.0/8 shared"), at(BLUE, "https", server));
        proxy.reload(b -> b.withConnectTimeout(7_000));
        TestSupport.eventually("red's connection is not kept", () -> org.microproxy.impl.Http2OriginsProbe.open(proxy) == 1);
        assertEquals(0, held.get());
        assertEquals("1", asked(BLUE));
    }

    /** What is asked about a request in progress as settings are loaded again does not keep the next reload waiting. */
    @Test
    void aReloadAsksWithNothingHeld() throws Exception {
        GroupRulesProbe.watch(Duration.ofDays(100), Duration.ofDays(200));
        groups.now = groups(group(RED, slow()));
        serve(groups, false);
        SSLSocket s = connect("red.test");
        TestSupport.write(s.getOutputStream(), "GET / HTTP/1.1\r\nHost: red.test\r\n\r\n");
        assertTrue(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
        AtomicInteger reloaded = new AtomicInteger();
        // (Once would do, but for a machine that is so busy that the question's time is up.)
        for (int i = 0; i < 5 && reloaded.get() == 0; i++) {
            AtomicInteger asked = new AtomicInteger();
            groups.asked = g -> {
                if (asked.incrementAndGet() > 1) return;
                try {
                    Thread.ofVirtual().start(() -> proxy.reload(b -> b.withConnectTimeout(6_000))).join();
                    reloaded.incrementAndGet();
                } catch (InterruptedException e) {
                    // (Its time is up.)
                }
            };
            int timeout = 7_000 + i;
            proxy.reload(b -> b.withConnectTimeout(timeout));
            assertTrue(asked.get() > 0);
        }
        assertEquals(1, reloaded.get());
    }

    /** Settings are loaded again while nothing answers about one group: that ends, and another group's requests go on meanwhile. */
    @Test
    void aReloadDoesNotWaitForOneGroup() throws Exception {
        H2TestOrigin app = http2();
        dns.put("app.test", List.of(new InetSocketAddress("127.0.0.1", 1)));
        String server = "app.test:" + app.port() + " 127.0.0.0/8 shared";
        groups.now = apart(at(RED, "https", server), at(BLUE, "https", server));
        serve(groups, sharing(false));
        SSLSocket s = connect("red.test");
        SSLSocket t = connect("blue.test");
        assertEquals("0", ask(s, "red.test"));
        assertEquals("1", ask(t, "blue.test"));
        groups.asked = g -> {
            if (g.equals(RED)) hang();
        };
        Thread reload = Thread.ofVirtual().start(() -> proxy.reload(b -> b.withConnectTimeout(7_000)));
        long began = System.nanoTime();
        while (reload.isAlive() && System.nanoTime() - began < TimeUnit.SECONDS.toNanos(20)) {
            assertEquals("1", ask(t, "blue.test"));
        }
        assertFalse(reload.isAlive(), "it is still waiting");
        // (And one after it, which may be the operator's who seals another group.)
        began = System.nanoTime();
        proxy.reload(b -> b.withConnectTimeout(8_000));
        assertTrue(System.nanoTime() - began < TimeUnit.SECONDS.toNanos(20));
        assertEquals("1", ask(t, "blue.test"));
    }

    /**
     * Settings are loaded that seal a group, and others that do not before those have done all: the connections of then end all the
     * same, and who comes later is served.
     */
    @Test
    void anotherReloadDoesNotTakeASealBack() throws Exception {
        GroupRulesProbe.watch(Duration.ofDays(100), Duration.ofDays(200));
        Groups before = groups(group(RED, slow()), group(BLUE, blue.at()));
        serve(before, false);
        SSLSocket idle = connect("red.test");
        SSLSocket streaming = connect("red.test");
        TestSupport.write(streaming.getOutputStream(), "GET / HTTP/1.1\r\nHost: red.test\r\n\r\n");
        assertTrue(TestSupport.readUntil(streaming.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
        AtomicInteger back = new AtomicInteger();
        // (Once would do, but for a machine that is so busy that the question's time is up.)
        for (int i = 0; i < 5 && back.get() == 0; i++) {
            AtomicInteger asked = new AtomicInteger();
            Changing seals = new Changing(sealed());
            seals.asked = g -> {
                if (!g.equals(RED) || asked.incrementAndGet() > 1) return;
                try {
                    Thread.ofVirtual().start(() -> proxy.reload(b -> b.withGroups(before, GroupDirection.INBOUND))).join();
                    back.incrementAndGet();
                } catch (InterruptedException e) {
                    // (Its time is up.)
                }
            };
            proxy.reload(b -> b.withGroups(seals, GroupDirection.INBOUND));
        }
        assertEquals(1, back.get());
        ends(idle, 5_000);
        endsAfterAll(streaming);
        connect("red.test");
    }

    private static void endsAfterAll(SSLSocket s) throws IOException {
        s.setSoTimeout(5_000);
        try {
            while (s.getInputStream().read() >= 0) {
                // what was on its way
            }
        } catch (SocketTimeoutException e) {
            throw new AssertionError("it is still open", e);
        } catch (IOException reset) {
            // ended
        }
    }

    /** Once it has been silent for too long, the group's connections end before anything is logged of it, which may block. */
    @Test
    void aLogThatBlocksAsItHasBeenSilentForTooLong() throws Exception {
        GroupRulesProbe.watch(Duration.ofMillis(1_500), Duration.ofMillis(2_600));
        serve(groups, false);
        SSLSocket s = connect("red.test");
        AtomicInteger looks = new AtomicInteger();
        groups.asked = g -> {
            // (One look is answered, and the two after it are not. The last is when its time is up, and may log again by then.)
            if (looks.incrementAndGet() > 1) throw new IllegalStateException("not now");
        };
        AtomicInteger failures = new AtomicInteger();
        whileLogging("GroupConnections", record -> {
            if (record.getMessage().startsWith("no answer") && failures.incrementAndGet() > 1) hang();
        }, () -> ends(s, 10_000));
        assertTrue(looks.get() >= 3, looks + " looks");
    }

    /** What interrupts the watch, a log say, does not end it: a seal is found after that. */
    @Test
    void aWatchThatIsInterrupted() throws Exception {
        serve(groups, false);
        SSLSocket s = connect("red.test");
        AtomicInteger interrupted = new AtomicInteger();
        groups.asked = g -> {
            if (interrupted.get() == 0) throw new IllegalStateException("not now");
        };
        whileLogging("GroupConnections", record -> {
            interrupted.incrementAndGet();
            Thread.currentThread().interrupt();
        }, () -> {
            TestSupport.eventually("it is interrupted", () -> interrupted.get() > 0);
            groups.now = sealed();
            ends(s, 5_000);
        });
    }
}
