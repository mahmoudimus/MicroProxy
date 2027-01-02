package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Predicate;
import org.junit.jupiter.api.Test;
import org.microproxy.CredentialBinding;
import org.microproxy.Group;
import org.microproxy.GroupSettings;
import org.microproxy.Groups;
import org.microproxy.TestSupport;
import org.microproxy.extras.BasicCredentials;

/** What somebody's own {@link Groups} answers is taken for what was asked, or not at all. */
class GroupAnswersTest {

    private static final Group RED = new Group("red");
    private static final GroupSettings HAS = GroupSettings.builder(RED).serverNames("red.test").build();
    private static final GroupSettings BLUE = GroupSettings.builder(new Group("blue")).serverNames("blue.test").build();

    /** Answers the same whatever it is asked. */
    private static Groups saying(Group byName, Groups.Login login, GroupSettings now) {
        return new Groups() {
            @Override
            public Optional<Group> byServerName(String serverName) {
                return Optional.ofNullable(byName);
            }

            @Override
            public Optional<Login> byLogin(String user, String password) {
                return Optional.ofNullable(login);
            }

            @Override
            public Optional<GroupSettings> current(Group group) {
                return Optional.ofNullable(now);
            }

            @Override
            public Optional<Group> ownerOf(String host, int port) {
                return Optional.empty();
            }

            @Override
            public java.util.Set<Owner> ownersOf(java.net.InetAddress address, int port) {
                return java.util.Set.of();
            }
        };
    }

    private static GroupAnswers of(Groups groups) {
        return new GroupAnswers(groups, Duration.ZERO);
    }

    private static void refused(String said, org.junit.jupiter.api.function.Executable ask) {
        assertEquals("the groups were asked for " + said + ": refused", assertThrows(IllegalStateException.class, ask).getMessage());
    }

    @Test
    void anAnswerIsForWhatWasAsked() {
        refused("a group and answered with another group", () -> of(saying(null, null, BLUE)).current(RED));
        refused("a login and answered with another user", () -> of(saying(null, Groups.Login.of(RED, "ann"), HAS)).byLogin(null, "tom", "pw"));
    }

    @Test
    void whatIsRightIsTaken() {
        CredentialBinding bound = CredentialBinding.builder().source("10.0.0.0/8").build();
        Groups groups = Groups.of(List.of(HAS), Map.of(RED, BasicCredentials.builder().add("ann", "pw", bound).build()));
        assertEquals(RED, of(groups).byServerName("RED.test.").orElseThrow());
        assertEquals(bound, of(groups).byLogin(null, "ann", "pw").orElseThrow().binding());
        assertEquals(Optional.empty(), of(groups).byLogin(null, "ann", "other"));
        // (What is no name is not asked for.)
        for (String no : new String[] {null, "", "10.0.0.1", "r\u00e9d.test"}) {
            assertEquals(Optional.empty(), of(saying(RED, null, HAS)).byServerName(no));
        }
        assertTrue(of(groups).current(new Group("blue")).isEmpty());
    }

    /** Hangs for as long as it is told to, about some groups or about names, and heeds an interrupt or does not. */
    private static class Hanging implements Groups {
        private final Groups right = Groups.of(List.of(HAS, BLUE), Map.of());
        private final CountDownLatch go = new CountDownLatch(1);
        private final AtomicInteger open = new AtomicInteger();
        private final AtomicInteger asked = new AtomicInteger();
        private final boolean heeds;
        private volatile Predicate<Object> hangs = about -> true;

        Hanging(boolean heeds) {
            this.heeds = heeds;
        }

        private void ask(Object about) {
            asked.incrementAndGet();
            if (!hangs.test(about)) return;
            open.incrementAndGet();
            try {
                while (true) {
                    try {
                        go.await();
                        return;
                    } catch (InterruptedException e) {
                        if (heeds) throw new IllegalStateException(e);
                    }
                }
            } finally {
                open.decrementAndGet();
            }
        }

        @Override
        public Optional<Group> byServerName(String serverName) {
            ask(serverName);
            return right.byServerName(serverName);
        }

        @Override
        public Optional<Login> byLogin(String user, String password) {
            ask(user);
            return Optional.empty();
        }

        @Override
        public Optional<GroupSettings> current(Group group) {
            ask(group);
            return right.current(group);
        }

        @Override
        public Optional<Group> ownerOf(String host, int port) {
            return right.ownerOf(host, port);
        }

        @Override
        public java.util.Set<Owner> ownersOf(InetAddress address, int port) {
            ask(address);
            return right.ownersOf(address, port);
        }
    }

    private static long millis(Runnable run) {
        long began = System.nanoTime();
        run.run();
        return TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - began);
    }

    private static void noAnswer(Runnable ask) {
        assertThrows(GroupAnswers.NoAnswer.class, ask::run);
    }

    /** All at once, {@code many} ask; none gets an answer. Returns how long it took. */
    private static long together(int many, Runnable ask) {
        List<Throwable> wrong = new CopyOnWriteArrayList<>();
        return millis(() -> {
            List<Thread> all = new ArrayList<>();
            for (int i = 0; i < many; i++) {
                all.add(Thread.ofVirtual().start(() -> {
                    try {
                        noAnswer(ask);
                    } catch (Throwable t) {
                        wrong.add(t);
                    }
                }));
            }
            try {
                for (Thread t : all) t.join();
            } catch (InterruptedException e) {
                throw new AssertionError(e);
            }
            assertEquals(List.of(), wrong);
        });
    }

    /** As many as may be open about one group hang: no more are asked, all who ask are refused in time, and others get answers. */
    @Test
    void questionsThatHang() {
        Hanging groups = new Hanging(false);
        groups.hangs = RED::equals;
        GroupAnswers answers = new GroupAnswers(groups, Duration.ofMillis(800)); // (200 ms for each)
        long took = together(100, () -> answers.current(RED));
        assertTrue(took >= 190 && took < 5_000, took + " ms");
        assertEquals(GroupAnswers.OF_ONE, groups.asked.get());
        assertEquals(GroupAnswers.OF_ONE, groups.open.get());
        assertEquals(GroupAnswers.OF_ONE, answers.open(), "each has its place until it is over");
        assertEquals(BLUE, answers.current(BLUE.group()).orElseThrow());
        assertEquals(RED, answers.byServerName("red.test").orElseThrow());
        // (The answers that come now are for nobody, and the next question has a place again.)
        groups.go.countDown();
        TestSupport.eventually("they are over", () -> answers.open() == 0);
        assertEquals(HAS, answers.current(RED).orElseThrow());
    }

    /** One that heeds an interrupt is over once nobody waits for it: it takes no place for long. */
    @Test
    void aQuestionThatIsGivenUpIsInterrupted() {
        Hanging groups = new Hanging(true);
        GroupAnswers answers = new GroupAnswers(groups, Duration.ofMillis(200));
        for (int i = 0; i < 2 * GroupAnswers.OF_ONE; i++) noAnswer(() -> answers.current(RED));
        TestSupport.eventually("they are over", () -> answers.open() == 0);
        assertEquals(2 * GroupAnswers.OF_ONE, groups.asked.get());
    }

    @Test
    void questionsAboutNamesAndInAll() {
        Hanging groups = new Hanging(false);
        GroupAnswers answers = new GroupAnswers(groups, Duration.ofMillis(800));
        together(GroupAnswers.NAMES + 10, () -> answers.byServerName("red.test"));
        assertEquals(GroupAnswers.NAMES, groups.open.get());
        // (Strangers' logins have places of their own, and those of a group's connections the group's.)
        together(GroupAnswers.LOGINS + 10, () -> answers.byLogin(null, "ann", "pw"));
        assertEquals(GroupAnswers.NAMES + GroupAnswers.LOGINS, groups.open.get());
        together(GroupAnswers.OF_ONE + 10, () -> answers.byLogin(new Group("blue"), "ann", "pw"));
        assertEquals(GroupAnswers.NAMES + GroupAnswers.LOGINS + GroupAnswers.OF_ONE, groups.open.get());
        AtomicInteger next = new AtomicInteger();
        together(GroupAnswers.ALL + 100, () -> answers.current(new Group("g" + next.getAndIncrement())));
        assertEquals(GroupAnswers.ALL, groups.open.get());
        groups.hangs = about -> false;
        noAnswer(() -> answers.current(RED));
        groups.go.countDown();
        TestSupport.eventually("they are over", () -> answers.open() == 0);
        assertEquals(HAS, answers.current(RED).orElseThrow());
    }

    /** More at a time than there are places for, and answers from memory: each gets one. */
    @Test
    void manyAtATime() throws Exception {
        Hanging groups = new Hanging(false);
        groups.hangs = about -> false;
        GroupAnswers answers = of(groups);
        AtomicInteger right = new AtomicInteger();
        List<Thread> all = new ArrayList<>();
        for (int i = 0; i < 400; i++) {
            all.add(Thread.ofVirtual().start(() -> {
                if (answers.current(RED).orElseThrow() == HAS) right.incrementAndGet();
            }));
        }
        for (Thread t : all) t.join();
        assertEquals(400, right.get());
        TestSupport.eventually("no place is taken", () -> answers.open() == 0);
    }

    /** Whatever is thrown is no answer, and gives its place back. */
    @Test
    void whatFails() {
        for (Throwable t : List.of(new IllegalStateException("s3cret"), new StackOverflowError(), new InternalError("s3cret"))) {
            Groups failing = new Hanging(false) {
                @Override
                public Optional<GroupSettings> current(Group group) {
                    return GroupAnswersTest.<RuntimeException, Optional<GroupSettings>>sneak(t);
                }
            };
            GroupAnswers answers = of(failing);
            for (int i = 0; i < 2 * GroupAnswers.OF_ONE; i++) {
                assertSame(t, assertThrows(GroupAnswers.NoAnswer.class, () -> answers.current(RED)).getCause());
            }
        }
        GroupAnswers nothing = of(new Hanging(false) {
            @Override
            public Optional<GroupSettings> current(Group group) {
                return null;
            }
        });
        noAnswer(() -> nothing.current(RED));
    }

    @SuppressWarnings("unchecked")
    private static <X extends Throwable, T> T sneak(Throwable t) throws X {
        throw (X) t;
    }

    /** Those who ask together share each answer, and the lack of one; nobody else does. */
    @Test
    void whoAsksTogetherAsksOnce() throws Exception {
        Hanging groups = new Hanging(true);
        groups.hangs = about -> false;
        GroupAnswers answers = of(groups);
        ScopedState.Within together = GroupAnswers.together();
        List<Thread> all = new java.util.ArrayList<>();
        AtomicInteger right = new AtomicInteger();
        for (int i = 0; i < 100; i++) {
            String user = "u" + i % 3;
            all.add(Thread.ofVirtual().start(() -> together.run(() -> {
                if (answers.current(RED).isPresent() && answers.byLogin(RED, user, "pw").isEmpty()
                        && answers.mayReach(RED, "a.test", InetAddress.getLoopbackAddress(), 1)) right.incrementAndGet();
            })));
        }
        for (Thread t : all) t.join();
        assertEquals(100, right.get());
        int asked = groups.asked.get();
        assertTrue(asked <= 6, "asked " + asked);
        // (Another password is another question, and so is the same one at another time.)
        together.run(() -> answers.byLogin(RED, "u0", "other"));
        assertEquals(asked + 1, groups.asked.get());
        answers.current(RED);
        GroupAnswers.together().run(() -> answers.current(RED));
        assertEquals(asked + 3, groups.asked.get());
        // (Nor do others answer for these, though they are asked the same and together.)
        GroupAnswers none = of(new Hanging(true) {
            @Override
            public Optional<GroupSettings> current(Group group) {
                return Optional.empty();
            }

            @Override
            public boolean equals(Object o) {
                return true;
            }

            @Override
            public int hashCode() {
                return groups.hashCode();
            }
        });
        GroupAnswers.together().run(() -> {
            assertTrue(answers.current(RED).isPresent());
            assertTrue(none.current(RED).isEmpty());
        });
        groups.hangs = about -> true;
        GroupAnswers.together().run(() -> {
            noAnswer(() -> answers.current(RED));
            noAnswer(() -> answers.current(RED));
        });
        assertEquals(asked + 5, groups.asked.get());
    }

    /** Groups that are in memory are asked on the thread that asks. */
    @Test
    void aTableIsAskedDirectly() {
        GroupAnswers answers = of(Groups.of(List.of(HAS), Map.of()));
        Thread.currentThread().interrupt();
        try {
            assertEquals(HAS, answers.current(RED).orElseThrow(), "who is interrupted waits for nothing here");
        } finally {
            Thread.interrupted();
        }
    }

    /** What it answers is its own too: it is read within the question's time, and only there. */
    @Test
    void anAnswerThatHangsAsItIsRead() {
        CountDownLatch over = new CountDownLatch(1);
        Hanging groups = new Hanging(false) {
            @Override
            public java.util.Set<Owner> ownersOf(InetAddress address, int port) {
                return new java.util.AbstractSet<>() {
                    @Override
                    public java.util.Iterator<Owner> iterator() {
                        while (true) {
                            try {
                                over.await();
                                return java.util.Collections.emptyIterator();
                            } catch (InterruptedException e) {
                                // on
                            }
                        }
                    }

                    @Override
                    public int size() {
                        return 1;
                    }
                };
            }
        };
        GroupAnswers answers = new GroupAnswers(groups, Duration.ofMillis(400));
        List<Throwable> got = new CopyOnWriteArrayList<>();
        Thread asks = Thread.ofVirtual().start(() -> {
            try {
                answers.mayReach(RED, null, InetAddress.getLoopbackAddress(), 1);
            } catch (Throwable t) {
                got.add(t);
            }
        });
        try {
            assertTrue(asks.join(Duration.ofSeconds(10)), "it hangs");
            assertEquals(GroupAnswers.NoAnswer.class, got.getFirst().getClass());
            assertEquals(1, answers.open());
        } catch (InterruptedException e) {
            throw new AssertionError(e);
        } finally {
            over.countDown();
        }
        TestSupport.eventually("it is over", () -> answers.open() == 0);
    }

    /** An answer is given just after its time: it is none, though who asked may find it there. */
    @Test
    void anAnswerThatComesLate() {
        long within = TimeUnit.MILLISECONDS.toNanos(1);
        Hanging groups = new Hanging(false) {
            @Override
            public Optional<GroupSettings> current(Group group) {
                long began = System.nanoTime();
                while (System.nanoTime() - began <= within) Thread.onSpinWait();
                return Optional.of(HAS);
            }
        };
        GroupAnswers answers = new GroupAnswers(groups, Duration.ofNanos(4 * within));
        for (int i = 0; i < 1_000; i++) noAnswer(() -> answers.current(RED));
    }

    /** Other groups are loaded while questions about those of before hang: these have their places still. */
    @Test
    void placesAreNotMoreAfterAReload() {
        Hanging before = new Hanging(false);
        GroupAnswers first = new GroupAnswers(before, Duration.ofMillis(200));
        together(GroupAnswers.OF_ONE, () -> first.current(RED));
        Hanging after = new Hanging(false);
        after.hangs = about -> false;
        GroupAnswers next = new GroupAnswers(after, Duration.ofMillis(200), first);
        noAnswer(() -> next.current(RED));
        assertEquals(0, after.asked.get());
        assertEquals(BLUE, next.current(BLUE.group()).orElseThrow());
        before.go.countDown();
        TestSupport.eventually("they are over", () -> next.open() == 0);
        assertEquals(HAS, next.current(RED).orElseThrow());
    }

    /** A handshake's questions have what is left of its time, together. */
    @Test
    void oneTimeForAllQuestions() {
        Hanging groups = new Hanging(true);
        GroupAnswers answers = of(groups).until(System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(300));
        long took = millis(() -> {
            noAnswer(() -> answers.byServerName("red.test"));
            noAnswer(() -> answers.current(RED));
        });
        assertTrue(took >= 290 && took < 900, took + " ms");
        assertEquals(1, groups.asked.get(), "what has no time left is not asked");
    }
}
