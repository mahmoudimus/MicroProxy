package org.microproxy.impl;

import java.net.InetAddress;
import java.time.Duration;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Supplier;
import org.microproxy.Group;
import org.microproxy.GroupSettings;
import org.microproxy.Groups;

/**
 * Asks {@link Groups}, which may be somebody's own: nothing else does. It takes only an answer to what was asked, and keeps
 * none: who serves a group asks here, each time anew.
 *
 * <p>Somebody's own may hang. So each question is asked on a thread of its own, and who asked waits for {@link #WITHIN} at
 * most; an answer given after that is none, whoever wakes first. What is read of an answer is read by the question too. One that
 * hangs is interrupted, and has its place until it is over: there are {@link #OF_ONE} places for each group, {@link #NAMES} for
 * whose a name is and {@link #LOGINS} for the logins of clients without a group, {@link #ALL} together ({@link Places}). Who finds none waits for one within the same time. Without an
 * answer, whatever the reason, there is a {@link NoAnswer}: a refusal. Who asks holds no lock of the proxy's. (A QUIC handshake
 * holds its own connection's.)
 *
 * <p>A {@link GroupTable} is asked directly: it is in memory.
 */
final class GroupAnswers {

    /** How many questions about one group may be open: enough for answers from memory, and few enough to lose. */
    static final int OF_ONE = 8;
    /** How many may be open about whose a server name is, which is asked before there is a group. */
    static final int NAMES = 64;
    /**
     * How many logins of clients without a group may be looked at together. That may be work, as a password's hash is meant to be, and
     * anybody can have it done: half the processors are left to those who have logged in.
     */
    static final int LOGINS = Math.clamp(Runtime.getRuntime().availableProcessors() / 2, 1, NAMES);
    /** How many may be open in all: more than a hundred groups have to hang before another one is refused for it. */
    static final int ALL = 1024;
    /** How long there is for an answer; a quarter of a handshake's time if that is less, as a handshake has up to three questions. */
    static final Duration WITHIN = Duration.ofSeconds(1);

    /** There was no answer, or none that is taken. */
    static final class NoAnswer extends IllegalStateException {
        private static final long serialVersionUID = 1;

        NoAnswer(String why, Throwable cause) {
            super("the groups " + why + ": refused", cause);
        }
    }

    /** The places for open questions. They are a proxy's: settings that are loaded again bring no more of them. */
    private static final class Places {
        final Semaphore all = new Semaphore(ALL);
        final Semaphore names = new Semaphore(NAMES);
        final Semaphore logins = new Semaphore(LOGINS);
        /** (As many as the operator has groups.) */
        final Map<Group, Semaphore> ofOne = new ConcurrentHashMap<>();
    }

    private final Groups groups;
    private final long withinNanos;
    private final Places places;
    /** When there is no time left for any answer, whenever it is asked; null for no such limit. */
    private final Long latest;

    /** @param handshake the time that a client has for its handshake; zero for no limit */
    GroupAnswers(Groups groups, Duration handshake) {
        this(groups, handshake, null);
    }

    /** @param before those in use until now, which may have questions open; null for none */
    GroupAnswers(Groups groups, Duration handshake, GroupAnswers before) {
        this(groups, handshake.isPositive() ? Math.min(WITHIN.toNanos(), handshake.toNanos() / 4) : WITHIN.toNanos(),
                before == null ? new Places() : before.places, null);
    }

    private GroupAnswers(Groups groups, long withinNanos, Places places, Long latest) {
        this.groups = groups;
        this.withinNanos = withinNanos;
        this.places = places;
        this.latest = latest;
    }

    /** The same, with no answer after {@code latest}, a {@link System#nanoTime}, however many questions there are. */
    GroupAnswers until(long latest) {
        return new GroupAnswers(groups, withinNanos, places, latest);
    }

    /** Whether these are the answers of {@code groups}. */
    boolean of(Groups groups) {
        return this.groups == groups;
    }

    /** Whose a TLS server name is; empty if it is nobody's. */
    Optional<Group> byServerName(String serverName) {
        String name = GroupNames.asked(serverName);
        return name == null ? Optional.empty() : ask(places.names, () -> groups.byServerName(name));
    }

    /**
     * The login of {@code user}; empty if there is none, or the password is another.
     *
     * @param asking the group whose connection it came on, which has places of its own; null if that is nobody's
     */
    Optional<Groups.Login> byLogin(Group asking, String user, String password) {
        return ask(asking == null ? places.logins : of(asking), () -> groups.byLogin(user, password)).map(login -> {
            if (!login.user().equals(user)) throw other("a login", "another user");
            return login;
        });
    }

    /** What a group has now, for one request; empty if there is no such group any more. */
    Optional<GroupSettings> current(Group group) {
        return ask(of(group), () -> groups.current(group)).map(g -> {
            if (!g.group().equals(group)) throw other("a group", "another group");
            return g;
        });
    }

    /** Whether {@code group} may reach {@code address}: what is written for another group too is reached only if both share it. */
    boolean mayReach(Group group, InetAddress address, int port) {
        // (The set is somebody's own: it is read within the question.)
        return ask(of(group), () -> mayReach(group, groups.ownersOf(address, port)));
    }

    private static boolean mayReach(Group group, Set<Groups.Owner> owners) {
        boolean own = false;
        boolean others = false;
        boolean shared = true;
        for (Groups.Owner o : owners) {
            if (o.group().equals(group)) own = true;
            else others = true;
            shared &= o.shared();
        }
        return !others || own && shared;
    }

    private static NoAnswer other(String asked, String got) {
        return new NoAnswer("were asked for " + asked + " and answered with " + got, null);
    }

    private Semaphore of(Group group) {
        return places.ofOne.computeIfAbsent(group, g -> new Semaphore(OF_ONE));
    }

    /** An answer, and when it was given. */
    private record Given<T>(T answer, long at) {}

    private <T> T ask(Semaphore its, Supplier<T> question) {
        if (groups instanceof GroupTable) return question.get();
        long now = System.nanoTime();
        long until = latest != null && latest - now < withinNanos ? latest : now + withinNanos;
        CompletableFuture<Given<T>> answer = new CompletableFuture<>();
        Thread asking = null;
        try {
            take(its, until);
            try {
                take(places.all, until);
            } catch (Throwable t) {
                its.release();
                throw t;
            }
            try {
                if (until - System.nanoTime() <= 0) throw new TimeoutException();
                asking = Thread.ofVirtual().name("microproxy-group-question").start(() -> answer(its, question, answer));
            } catch (Throwable t) {
                over(its);
                throw t;
            }
            Given<T> given = answer.get(until - System.nanoTime(), TimeUnit.NANOSECONDS);
            if (given.at() - until > 0) throw new TimeoutException();
            return given.answer();
        } catch (ExecutionException e) {
            throw new NoAnswer("gave no answer", e.getCause());
        } catch (TimeoutException e) {
            if (asking != null) asking.interrupt();
            throw new NoAnswer("gave no answer within " + TimeUnit.NANOSECONDS.toMillis(Math.max(0, until - now)) + " ms", null);
        } catch (InterruptedException e) {
            if (asking != null) asking.interrupt();
            Thread.currentThread().interrupt();
            throw new NoAnswer("were not waited for", null);
        }
    }

    private static void take(Semaphore places, long until) throws InterruptedException, TimeoutException {
        if (!places.tryAcquire(until - System.nanoTime(), TimeUnit.NANOSECONDS)) throw new TimeoutException();
    }

    private <T> void answer(Semaphore its, Supplier<T> question, CompletableFuture<Given<T>> answer) {
        try {
            T given = Objects.requireNonNull(question.get(), "null is no answer");
            answer.complete(new Given<>(given, System.nanoTime()));
        } catch (Throwable t) {
            answer.completeExceptionally(t);
        } finally {
            over(its);
        }
    }

    private void over(Semaphore its) {
        places.all.release();
        its.release();
    }

    /** How many questions are open (for tests). */
    int open() {
        return ALL - places.all.availablePermits();
    }
}
