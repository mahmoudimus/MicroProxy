package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.microproxy.http.HttpRequest;
import org.microproxy.impl.ConnectionLimitsProbe;
import org.microproxy.impl.GroupRulesProbe;

/** Whose a connection is whose client logs in, what anybody else is told, and for how long. */
class GroupLoginTest extends GroupLoginSetup {

    /** The refusals that a connection may have, and then it ends. */
    private static final int MOST = 16;

    private void serveLogins() throws Exception {
        serveLogins(asked, b -> b);
    }

    private static Map<String, String[]> wrongFor(Group its) {
        Map<String, String[]> all = new java.util.LinkedHashMap<>(WRONG);
        if (its != null) all.put("another_login", new String[] {BOB});
        return all;
    }

    // ---------------------------------------------------------------------------------------
    // One answer
    // ---------------------------------------------------------------------------------------

    @ParameterizedTest
    @EnumSource
    void whateverIsWrongTheAnswerIsTheSame(Http http) throws Exception {
        serveLogins();
        Answer same = null;
        for (boolean bound : new boolean[] {false, true}) {
            for (Map.Entry<String, String[]> wrong : wrongFor(bound ? RED : null).entrySet()) {
                try (Client c = client(http)) {
                    if (bound) isServed("ann", c.ask(ANN));
                    Answer a = c.ask(wrong.getValue());
                    isRefused(a);
                    if (same == null) same = a;
                    assertEquals(same, a, wrong.getKey() + " " + bound);
                    if (http == Http.H1) c.ended();
                }
            }
        }
    }

    /** The log alone has the reason, and not who it was, nor of which group. */
    @ParameterizedTest
    @EnumSource
    void theLogSaysWhy(Http http) throws Exception {
        for (boolean bound : new boolean[] {false, true}) {
            for (Map.Entry<String, String[]> wrong : wrongFor(bound ? RED : null).entrySet()) {
                serveLogins(); // (each has lines enough for a second of its own)
                try (PolicyLines lines = new PolicyLines(false); Client c = client(http)) {
                    if (bound) isServed("ann", c.ask(ANN));
                    isRefused(c.ask(wrong.getValue()));
                    c.close(); // (over HTTP/1.1 the proxy waits for that for a while, and then logs)
                    // (Where there is a group already, whether another one is sealed is not asked.)
                    String reason = "reason=" + (bound && wrong.getKey().equals("sealed") ? "another_login" : wrong.getKey().split(":")[0]);
                    String what = http + " " + bound + " " + wrong.getKey();
                    try {
                        TestSupport.eventually(reason, () -> lines.with("decision=denied", "kind=auth", reason, "host=app.test", "port=80").size() == 1);
                    } catch (AssertionError e) {
                        throw new AssertionError(what + ": " + lines.all(), e);
                    }
                    assertEquals(1, lines.all().size(), () -> what + ": " + lines.all());
                    for (String word : List.of("bob", "blue", "gil", "gone", "far", "lost", "user=", "group=")) {
                        assertFalse(lines.all().getFirst().contains(word), lines.all().toString());
                    }
                }
            }
        }
    }

    /** All bytes, to the end of the connection, but those of the date. */
    @Test
    void overHttp1EachByteIsTheSame() throws Exception {
        serveLogins();
        String same = null;
        for (boolean bound : new boolean[] {false, true}) {
            for (Map.Entry<String, String[]> wrong : wrongFor(bound ? RED : null).entrySet()) {
                try (OverHttp1 c = (OverHttp1) client(Http.H1)) {
                    if (bound) isServed("ann", c.ask(ANN));
                    TestSupport.write(c.s.getOutputStream(), OverHttp1.head("/", wrong.getValue()));
                    String all = new String(c.s.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.ISO_8859_1).replaceAll("(?i)(?m)^date: .{29}", "D");
                    assertTrue(all.startsWith("HTTP/1.1 407 "), all);
                    if (same == null) same = all;
                    assertEquals(same, all, wrong.getKey() + " " + bound);
                }
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // One group
    // ---------------------------------------------------------------------------------------

    @ParameterizedTest
    @EnumSource
    void aConnectionStaysItsGroups(Http http) throws Exception {
        serveLogins();
        Client c = client(http);
        isServed("ann", c.ask(ANN));
        // (Another user of the group may share it, as through a browser that two use.)
        isServed("ada", c.ask(ADA));
        isServed("ann", c.ask(ANN));
        assertEquals(1, GroupRulesProbe.connections(proxy, RED));
        isRefused(c.ask(BOB));
        if (http == Http.H1) {
            c.ended();
        } else {
            isServed("ann", c.ask(ANN));
            isRefused(c.ask());
            isRefused(c.ask(BOB));
            isServed("ada", c.ask(ADA));
            assertEquals(1, GroupRulesProbe.connections(proxy, RED));
        }
        assertEquals(0, GroupRulesProbe.connections(proxy, BLUE));
        assertTrue(served.stream().noneMatch(s -> s.startsWith("bob")), served.toString());
        isServed("bob", client(http).ask(BOB));
        assertTrue(served.stream().allMatch(s -> s.endsWith(" null")), served.toString());
    }

    @Test
    void whatIsSentAheadIsJudgedByItself() throws Exception {
        serveLogins();
        OverHttp1 c = (OverHttp1) client(Http.H1);
        TestSupport.write(c.s.getOutputStream(), OverHttp1.head("/", ANN) + OverHttp1.head("/", ADA) + OverHttp1.head("/") + OverHttp1.head("/", ANN));
        isServed("ann", c.read());
        isServed("ada", c.read());
        isRefused(c.read());
        c.ended();
        assertEquals(2, served.size());
    }

    /** Two groups' logins on the streams of one connection that is nobody's yet, as fast as they come: one group is served, whichever. */
    @ParameterizedTest
    @EnumSource(names = {"H2", "H3"})
    void streamsThatRaceAreOneGroups(Http http) throws Exception {
        serveLogins();
        Set<String> first = new TreeSet<>();
        for (int i = 0; i < 20; i++) {
            served.clear();
            try (Client c = client(http)) {
                List<Waiting> sent = new ArrayList<>();
                List<String> users = new ArrayList<>();
                for (int s = 0; s < 30; s++) {
                    boolean red = (s + i) % 2 == 0;
                    users.add(red ? "ann" : "bob");
                    sent.add(c.send("/", red ? ANN : BOB));
                }
                Set<String> got = new TreeSet<>();
                for (int s = 0; s < 30; s++) {
                    Answer a = sent.get(s).get();
                    if (a.status() == 200) {
                        assertEquals(users.get(s), a.body());
                        got.add(a.body());
                    } else {
                        isRefused(a);
                    }
                }
                assertEquals(1, got.size(), got.toString());
                assertEquals(Set.of(got.iterator().next() + " null"), Set.copyOf(served));
                first.addAll(got);
            }
        }
        assertEquals(Set.of("ann", "bob"), first);
    }

    // ---------------------------------------------------------------------------------------
    // Guessing
    // ---------------------------------------------------------------------------------------

    /** Below the limit, at it and above it nothing tells one reason from another. */
    @ParameterizedTest
    @EnumSource(names = {"H2", "H3"})
    void aConnectionEndsAfterSoManyRefusals(Http http) throws Exception {
        serveLogins();
        for (boolean bound : new boolean[] {false, true}) {
            Answer same = null;
            for (Map.Entry<String, String[]> wrong : wrongFor(bound ? RED : null).entrySet()) {
                // (Those of before whose request goes on in its filter: a closed connection is its group's until that ends.)
                int others = GroupRulesProbe.connections(proxy, RED);
                try (Client c = client(http)) {
                    Waiting open = null;
                    if (bound) {
                        int before = waiting.get();
                        open = c.send("/wait", ANN);
                        TestSupport.eventually("the one that goes on", () -> waiting.get() > before);
                    }
                    for (int i = 1; i <= MOST; i++) {
                        // (One that is right, in between, gives none back.)
                        if (bound && i == MOST) isServed("ann", c.ask(ANN));
                        Answer a = c.ask(wrong.getValue());
                        isRefused(a);
                        if (same == null) same = a;
                        assertEquals(same, a, wrong.getKey() + " " + i);
                    }
                    c.ended();
                    for (String[] then : List.of(wrong.getValue(), new String[] {ANN}, new String[] {BOB})) assertEquals(Answer.NONE, c.ask(then), wrong.getKey());
                    if (bound) assertEquals(others + 1, GroupRulesProbe.connections(proxy, RED));
                }
            }
        }
        go.countDown();
    }

    /** What no hook is told of is still in the counters, each refusal once and the connection that ended by them too. */
    @ParameterizedTest
    @EnumSource(names = {"H2", "H3"})
    void refusalsAreCounted(Http http) throws Exception {
        serveLogins(asked, b -> b.withName("counted").withMetrics(true));
        Client c = client(http);
        isRefused(c.ask());
        for (int i = 1; i < MOST; i++) isRefused(c.ask(basic("ann", "no")));
        c.ended();
        Map<String, Integer> of = Map.of("auth.failures", MOST, "auth.failures.missing", 1, "auth.failures.rejected", MOST - 1,
                "http.counted.downstream_rq_4xx", MOST, "http.counted.downstream_cx_drain_close", 1);
        for (Map.Entry<String, Integer> e : of.entrySet()) {
            TestSupport.eventually(e.toString(), () -> ((org.microproxy.stats.Counter) proxy.getStats().get(e.getKey())).value() == e.getValue());
        }
    }

    /** What is still being looked at as the limit is reached is given back, right or wrong: who guesses with many at once learns no more. */
    @ParameterizedTest
    @EnumSource(names = {"H2", "H3"})
    void guessesSentTogetherAreNoMoreThanThose(Http http) throws Exception {
        for (String late : List.of(ADA, basic("ada", "no"))) {
            CountDownLatch over = new CountDownLatch(1);
            CountDownLatch looked = new CountDownLatch(1);
            asked = new Asked(Groups.of(ALL, logins("pw-a")));
            asked.user = u -> {
                if (!u.equals("ada")) return;
                looked.countDown();
                try {
                    over.await();
                } catch (InterruptedException e) {
                    throw new IllegalStateException(e);
                }
            };
            serveLogins(asked, b -> b);
            Client c = client(http);
            isServed("ann", c.ask(ANN));
            Waiting atOnce = c.send("/", late);
            assertTrue(looked.await(10, TimeUnit.SECONDS));
            int refused = 0;
            for (Answer a; refused < MOST && (a = c.ask(basic("ann", "no"))).status() != 0; refused++) isRefused(a);
            c.ended();
            over.countDown();
            // (A question has a second. On a host that is busy for so long it is one of the refused itself.)
            if (refused == MOST) assertEquals(Answer.NONE, atOnce.get());
            else isRefused(atOnce.get());
            assertTrue(refused >= MOST - 1, "" + refused);
            assertEquals(List.of("ann null"), served);
            served.clear();
        }
    }

    @Test
    void overHttp1ATryIsAConnection() throws Exception {
        serveLogins();
        Client c = client(Http.H1);
        isRefused(c.ask(basic("ann", "no")));
        c.ended();
        assertEquals(Answer.NONE, c.ask(ANN));
        assertEquals(List.of(), served);
    }

    // ---------------------------------------------------------------------------------------
    // Nobody's
    // ---------------------------------------------------------------------------------------

    /** Counts what it is told of requests. */
    private static final class Told extends ActivityTrackerAdapter implements FlowTracer {
        final List<String> of = new java.util.concurrent.CopyOnWriteArrayList<>();

        @Override
        public void requestReceivedFromClient(FlowContext flow, HttpRequest request) {
            of.add("request");
        }

        @Override
        public void flowEnded(FlowRecord record) {
            of.add("record");
        }

        @Override
        public FlowTrace startExchange(FlowContext flow, HttpRequest request) {
            of.add("trace");
            return FlowTrace.NONE;
        }
    }

    /** Nothing that a program adds to the proxy hears of a request before there is a login, whatever is wrong with that. */
    @ParameterizedTest
    @EnumSource
    void noHookHearsOfNobodysRequests(Http http) throws Exception {
        Told told = new Told();
        serveLogins(asked, b -> b.plusActivityTracker(told).withTracer(told).withMaxHeaderSize(4096));
        for (String[] wrong : WRONG.values()) {
            try (Client c = client(http)) {
                isRefused(c.ask(wrong));
            }
        }
        try (Client c = client(http)) {
            c.ask(basic("x".repeat(8192), "y"));
        }
        if (http == Http.H1) {
            try (OverHttp1 c = (OverHttp1) client(http)) {
                TestSupport.write(c.s.getOutputStream(), "GET / HTTP/1.1\r\nbad line\r\n\r\n");
                assertEquals(400, c.read().status());
            }
        }
        TestSupport.eventually("their end", () -> GroupRulesProbe.clients(proxy) == 0);
        assertEquals(List.of(), told.of);
        assertEquals(List.of(), served);
        Client c = client(http);
        isServed("ann", c.ask(ANN));
        TestSupport.eventually("the record", () -> told.of.contains("record"));
        assertEquals(new TreeSet<>(Set.of("request", "trace", "record")), new TreeSet<>(told.of));
    }

    /** Who does not log in has as long for it as for a handshake, whether nothing comes or one request after the other. */
    @ParameterizedTest
    @EnumSource
    void thereIsATimeToLogIn(Http http) throws Exception {
        serveLogins(asked, b -> b.withTlsHandshakeTimeout(Duration.ofSeconds(2)));
        Client logged = client(http);
        isServed("ann", logged.ask(ANN));
        Client silent = client(http);
        Client busy = client(http);
        if (http != Http.H1) isRefused(busy.ask());
        silent.ended();
        busy.ended();
        isServed("ann", logged.ask(ANN));
        TestSupport.eventually("no more than the one", () -> GroupRulesProbe.clients(proxy) == 1);
    }

    // ---------------------------------------------------------------------------------------
    // No answer, and slow ones
    // ---------------------------------------------------------------------------------------

    /** Only who has just logged in so is told that there is no answer: another login would else show that it is another's. */
    @ParameterizedTest
    @EnumSource
    void withoutAnAnswerOnlyTheLastLoginIsToldSo(Http http) throws Exception {
        serveLogins();
        for (String[] other : List.of(new String[0], new String[] {ADA}, new String[] {BOB}, new String[] {basic("ann", "no")}, new String[] {basic("nobody", "no")}, new String[] {ANN})) {
            asked.user = u -> { };
            Client c = client(http);
            isServed("ann", c.ask(ANN));
            asked.user = u -> {
                throw new IllegalStateException("gone");
            };
            Answer a = c.ask(other);
            if (other.length == 1 && other[0].equals(ANN)) assertEquals(503, a.status(), a.toString());
            else isRefused(a);
        }
    }

    /** However many strangers have logins looked at that take their time, whoever is logged in has an answer. */
    @ParameterizedTest
    @EnumSource
    void strangersTakeNoPlacesOfThoseLoggedIn(Http http) throws Exception {
        serveLogins();
        Client red = client(http);
        isServed("ann", red.ask(ANN));
        CountDownLatch over = new CountDownLatch(1);
        closing.add(over::countDown);
        AtomicInteger hashing = new AtomicInteger();
        AtomicInteger most = new AtomicInteger();
        asked.user = u -> {
            if (!u.equals("eve")) return;
            most.accumulateAndGet(hashing.incrementAndGet(), Math::max);
            try {
                // (As a hash, it heeds no interrupt.)
                while (over.getCount() > 0) {
                    Thread.interrupted();
                    java.util.concurrent.locks.LockSupport.parkNanos(1_000_000);
                }
            } finally {
                hashing.decrementAndGet();
            }
        };
        int places = Math.clamp(Runtime.getRuntime().availableProcessors() / 2, 1, 64);
        List<Client> strangers = new ArrayList<>();
        for (int i = 0; i < places + 4; i++) strangers.add(client(http));
        List<Waiting> sent = new ArrayList<>();
        for (Client c : strangers) sent.add(c.send("/", basic("eve", "pw")));
        TestSupport.eventually("all places taken", () -> hashing.get() == places);
        for (int i = 0; i < 20; i++) isServed("ann", red.ask(ANN));
        for (Waiting w : sent) isRefused(w.get());
        assertEquals(places, most.get());
        over.countDown();
    }

    /** A group whose logins hang keeps no other from its own. */
    @ParameterizedTest
    @EnumSource(names = {"H2", "H3"})
    void aGroupsLoginsHangAlone(Http http) throws Exception {
        serveLogins();
        List<Client> reds = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            reds.add(client(http));
            isServed("ann", reds.get(i).ask(ANN));
        }
        Client blue = client(http);
        isServed("bob", blue.ask(BOB));
        CountDownLatch over = new CountDownLatch(1);
        closing.add(over::countDown);
        AtomicInteger hang = new AtomicInteger();
        asked.user = u -> {
            if (!u.equals("ada")) return;
            hang.incrementAndGet();
            while (true) {
                try {
                    over.await();
                    return;
                } catch (InterruptedException again) {
                    // it heeds none
                }
            }
        };
        for (Client red : reds) for (int i = 0; i < 10; i++) red.send("/", ADA);
        TestSupport.eventually("its places taken", () -> hang.get() == 8);
        isServed("bob", blue.ask(BOB));
        isServed("bob", client(http).ask(BOB));
        over.countDown();
    }

    // ---------------------------------------------------------------------------------------
    // What changes meanwhile
    // ---------------------------------------------------------------------------------------

    enum By { RELOAD, PROGRAM }

    /** Only a password is another: what its user has open ends, and nobody else's; the group's settings are the very same objects. */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource({"H1, RELOAD", "H2, RELOAD", "H3, RELOAD", "H1, PROGRAM", "H2, PROGRAM", "H3, PROGRAM"})
    void aNewPasswordEndsWhatIsOpen(Http http, By by) throws Exception {
        GroupRulesProbe.watch(Duration.ofMillis(50), Duration.ofSeconds(10));
        serveLogins(by == By.RELOAD ? asked.now : asked, b -> b);
        Client ann = client(http);
        Client ada = client(http);
        Waiting anns = ann.send("/wait", ANN);
        Waiting adas = ada.send("/wait", ADA);
        TestSupport.eventually("both", () -> waiting.get() == 2);
        if (by == By.RELOAD) {
            proxy.reload(b -> b.withGroups(Groups.of(ALL, logins("new")), GroupDirection.OUTBOUND));
        } else {
            // (As its contract says: another object is a change.)
            asked.now = Groups.of(ALL.stream().map(g -> g.toBuilder().build()).toList(), logins("new"));
        }
        assertEquals(Answer.NONE, anns.get());
        go.countDown();
        isServed("ada", adas.get());
        isRefused(client(http).ask(ANN));
        isServed("ann", client(http).ask(basic("ann", "new")));
        isServed("ada", ada.ask(ADA));
    }

    @ParameterizedTest
    @EnumSource
    void aSealedGroupsConnectionsEnd(Http http) throws Exception {
        GroupRulesProbe.watch(Duration.ofMillis(50), Duration.ofSeconds(10));
        serveLogins();
        Client red = client(http);
        isServed("ann", red.ask(ANN));
        Client blue = client(http);
        isServed("bob", blue.ask(BOB));
        Client nobodys = client(http);
        List<GroupSettings> sealed = List.of(GroupSettings.builder(RED).state(GroupSettings.State.SEALED).build(), ALL.get(1), ALL.get(2));
        asked.now = Groups.of(sealed, logins("pw-a"));
        red.ended();
        assertEquals(Answer.NONE, red.ask(ANN));
        isServed("bob", blue.ask(BOB));
        isRefused(nobodys.ask(ANN));
        TestSupport.eventually("none of it", () -> GroupRulesProbe.connections(proxy, RED) == 0);
    }

    /** As it is sealed between the login and the look that binds the connection, the client is told no more than of a wrong login. */
    @ParameterizedTest
    @EnumSource
    void sealedAsItLogsIn(Http http) throws Exception {
        serveLogins();
        List<GroupSettings> sealed = List.of(GroupSettings.builder(RED).state(GroupSettings.State.SEALED).build(), ALL.get(1), ALL.get(2));
        asked.asked = g -> asked.now = Groups.of(sealed, logins("pw-a"));
        isRefused(client(http).ask(ANN));
        assertEquals(List.of(), served);
        assertEquals(0, GroupRulesProbe.connections(proxy, RED));
    }

    /** It is sealed by a reload in the last moment, when the login has been accepted and the connection is not yet bound. */
    @ParameterizedTest
    @EnumSource
    void sealedJustBeforeTheConnectionIsBound(Http http) throws Exception {
        List<GroupSettings> sealed = List.of(GroupSettings.builder(RED).state(GroupSettings.State.SEALED).build(), ALL.get(1), ALL.get(2));
        Asked second = new Asked(Groups.of(ALL, logins("pw-a")));
        AtomicInteger again = new AtomicInteger();
        second.user = u -> {
            if (again.getAndIncrement() == 0) proxy.reload(b -> b.withGroups(Groups.of(sealed, logins("pw-a")), GroupDirection.OUTBOUND));
        };
        AtomicInteger first = new AtomicInteger();
        asked.user = u -> {
            // (So the login is asked about once more, of what the proxy goes by now.)
            if (first.getAndIncrement() == 0) proxy.reload(b -> b.withGroups(second, GroupDirection.OUTBOUND));
        };
        serveLogins(asked, b -> b);
        Client c = client(http);
        assertEquals(Answer.NONE, c.ask(ANN));
        assertEquals(1, again.get());
        c.ended();
        assertEquals(List.of(), served);
        // (The socket is closed first.)
        TestSupport.eventually("none is left", () -> GroupRulesProbe.connections(proxy, RED) == 0);
    }

    /**
     * The password changes as its question is answered, or there is no answer about what the group has. The client is refused, and its
     * connection is nobody's as before: another group may still log in.
     */
    @ParameterizedTest
    @EnumSource(names = {"H2", "H3"})
    void refusedAtTheLastStepItIsNobodys(Http http) throws Exception {
        for (boolean silent : new boolean[] {false, true}) {
            asked = new Asked(Groups.of(ALL, logins("pw-a")));
            serveLogins(asked, b -> b);
            Client c = client(http);
            AtomicInteger logins = new AtomicInteger();
            if (silent) {
                asked.asked = g -> {
                    if (g.equals(RED)) throw new IllegalStateException("gone");
                };
            } else {
                // (What was asked answers by what it has, and the proxy goes by others already.)
                asked.user = u -> {
                    if (logins.getAndIncrement() == 0) proxy.reload(b -> b.withGroups(Groups.of(ALL, logins("new")), GroupDirection.OUTBOUND));
                };
            }
            isRefused(c.ask(ANN));
            assertEquals(0, GroupRulesProbe.connections(proxy, RED));
            isServed("bob", c.ask(BOB));
        }
    }

    /** As before, but the password has changed too: the login is a wrong one then, and the connection does not show that it was right. */
    @ParameterizedTest
    @EnumSource(names = {"H2", "H3"})
    void sealedJustBeforeItIsRefused(Http http) throws Exception {
        List<GroupSettings> sealed = List.of(GroupSettings.builder(RED).state(GroupSettings.State.SEALED).build(), ALL.get(1), ALL.get(2));
        Asked second = new Asked(Groups.of(ALL, logins("new")));
        AtomicInteger again = new AtomicInteger();
        second.user = u -> {
            if (again.getAndIncrement() == 0) proxy.reload(b -> b.withGroups(Groups.of(sealed, logins("new")), GroupDirection.OUTBOUND));
        };
        AtomicInteger first = new AtomicInteger();
        asked.user = u -> {
            if (first.getAndIncrement() == 0) proxy.reload(b -> b.withGroups(second, GroupDirection.OUTBOUND));
        };
        serveLogins(asked, b -> b);
        Client c = client(http);
        isRefused(c.ask(ANN));
        assertEquals(1, again.get());
        isServed("bob", c.ask(BOB));
    }

    /** The group is sealed as a login is accepted, which ends the connection: nothing of its long head stays with the client's share. */
    @ParameterizedTest
    @EnumSource
    void aLoginThatEndsItsConnectionKeepsNothing(Http http) throws Exception {
        List<GroupSettings> sealed = List.of(GroupSettings.builder(RED).state(GroupSettings.State.SEALED).build(), ALL.get(1), ALL.get(2));
        Asked second = new Asked(Groups.of(ALL, logins("pw-a")));
        second.user = u -> proxy.reload(b -> b.withGroups(Groups.of(sealed, logins("pw-a")), GroupDirection.OUTBOUND));
        AtomicInteger first = new AtomicInteger();
        asked.user = u -> {
            if (first.getAndIncrement() == 0) proxy.reload(b -> b.withGroups(second, GroupDirection.OUTBOUND));
        };
        serveLogins(asked, b -> b.withMaxInitialLineLength(60_000));
        assertEquals(Answer.NONE, client(http).send("/" + "x".repeat(50_000), ANN).get());
        TestSupport.eventually("nothing is held", () -> ConnectionLimitsProbe.current(proxy) == 0 && ConnectionLimitsProbe.bytes(proxy) == 0);
    }

    /** A login in the trailers is none, and no filter or server gets it from there. */
    @Test
    void aLoginInTheTrailersIsTakenOut() throws Exception {
        buffered = 1000;
        serveLogins();
        OverHttp1 c = (OverHttp1) client(Http.H1);
        TestSupport.write(c.s.getOutputStream(), "POST http://app.test/ HTTP/1.1\r\nHost: app.test\r\nProxy-Authorization: " + ANN
                + "\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\nX-Other: 1\r\nProxy-Authorization: " + BOB + "\r\n\r\n");
        isServed("ann", c.read());
        assertEquals(List.of("X-Other"), trailers);
    }

    /** Neither a login nor another group is in what is logged of a connection, at any level. */
    @ParameterizedTest
    @EnumSource
    void noLogHasTheLogin(Http http) throws Exception {
        serveLogins();
        List<String> lines = logged(() -> {
            try (Client c = client(http)) {
                isServed("ann", c.ask(ANN));
                isRefused(c.ask(BOB));
            }
            try (Client c = client(http)) {
                isRefused(c.ask(basic("gil", "pw-g")));
            }
            TestSupport.eventually("their end", () -> GroupRulesProbe.clients(proxy) == 0);
        });
        assertNotEquals(0, lines.size());
        for (String word : List.of("pw-", ANN, BOB, "bob", "gil", "blue")) {
            assertEquals(List.of(), lines.stream().filter(l -> l.contains(word)).toList(), word);
        }
    }

    // ---------------------------------------------------------------------------------------
    // The time it takes, and a limit on connections
    // ---------------------------------------------------------------------------------------

    /** Who has logged in is no stranger to the limits, by whose share and whose idle connections go; who was refused is one. */
    @ParameterizedTest
    @EnumSource
    void aLoginCountsForTheLimits(Http http) throws Exception {
        serveLogins(asked, b -> b.withMaxConnectionsPerClient(100));
        isRefused(client(http).ask(basic("ann", "no")));
        assertFalse(ConnectionLimitsProbe.knows(proxy, "127.0.0.1"));
        isServed("ann", client(http).ask(ANN));
        assertTrue(ConnectionLimitsProbe.knows(proxy, "127.0.0.1"));
    }
}
