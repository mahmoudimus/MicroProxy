package org.microproxy.impl;

import java.lang.System.Logger.Level;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;
import org.microproxy.Group;
import org.microproxy.GroupSettings;
import org.microproxy.ReverseRoutes;

/**
 * Whose the client connections of a proxy with groups are, and what their requests go by: settings that have what is that group's
 * and no other's. With {@code GroupDirection.INBOUND} the server name says it that each asked for in TLS, with {@code OUTBOUND} the
 * first login that is accepted.
 *
 * <p>A connection is bound once, before the proxy says anything to the client but that it has to log in ({@link #bind}), and is its group's from then on.
 * Nobody finds out the group of a request but through that {@link Binding}: no thread, header or text says it.
 *
 * <p>What a group has is asked for anew for each request and before each connection to a server ({@link Binding#live}). That
 * alone would leave open what asks for nothing, so {@link #watch} asks too, for each group that has connections. A connection is
 * among its group's before it is looked at for the last time: so either that look finds what changed, or the change finds it.
 */
final class GroupConnections {

    private static final System.Logger LOG = System.getLogger(GroupConnections.class.getName());

    /** How often a group with connections is asked for. Replaceable by tests. */
    static volatile long everyNanos = TimeUnit.SECONDS.toNanos(2);
    /** How long there may be no answer for a group before its connections end. Replaceable by tests. */
    static volatile long silenceNanos = TimeUnit.SECONDS.toNanos(10);
    /** How long what is kept for a group outlives its last connection: whose turn it is in its clusters. */
    private static final long KEPT_NANOS = TimeUnit.MINUTES.toNanos(5);
    /** How long a reload waits for what it ends. */
    private static final long ENDING_NANOS = TimeUnit.SECONDS.toNanos(5);

    /** Why there is nothing for a request or a connection. The log's only: a client is told the same in each case. */
    enum Refusal {
        /** The client asked for no name, or for what is none. */
        NO_SERVER_NAME,
        /** The name is nobody's, or not this group's any more. */
        UNKNOWN_SERVER_NAME,
        /** The group is sealed, or there is no such group any more. */
        SEALED,
        /** Whoever knows the groups gave no answer. */
        NO_ANSWER;

        String code() {
            return name().toLowerCase(java.util.Locale.ROOT);
        }
    }

    /** What is kept for a group while it has connections, and for a while after. */
    private static final class Kept {
        final Group group;
        final Set<Binding> connections = ConcurrentHashMap.newKeySet();
        /** When the last question of its {@link #watch} began that was answered. Those of requests do not count: they end nothing. */
        private volatile long answered = System.nanoTime();
        /** Its connections have ended or are to end, as there was no answer. Who comes now gets another. */
        private volatile boolean over;
        /** The last settings made of its own; those of before are made into the next, so that a cluster keeps its place. */
        private LiveSettings live;
        private LiveSettings madeOf;
        /** What the requests in progress were last judged by. Its question's, of which there is one at a time. */
        private volatile GroupSettings judged;

        Kept(Group group) {
            this.group = group;
        }

        synchronized LiveSettings live(LiveSettings all, GroupSettings own) {
            if (live == null || madeOf != all || live.group != own) {
                live = new LiveSettings(all, own, live);
                madeOf = all;
            }
            return live;
        }
    }

    /** That a connection is a group's. */
    final class Binding {
        private final Kept kept;
        private final Named by;
        private final ClientConnection connection;
        /** The settings that have been seen to have its server name. */
        private volatile GroupSettings named;
        private volatile Refusal ended;
        /** What the group had as this was made. */
        private LiveSettings first;

        private Binding(Kept kept, Named by, ClientConnection connection) {
            this.kept = kept;
            this.by = by;
            this.connection = connection;
        }

        Group group() {
            return kept.group;
        }

        /** The name that the client asked for, as it is compared; null if it logs in. */
        String serverName() {
            return by.serverName();
        }

        /** What a request goes by that comes now, or is looked at again now; with {@link LiveSettings#refused} if there is nothing. */
        LiveSettings live() {
            return live(all.get());
        }

        /** As {@link #live()}, by the settings {@code now} of the proxy. */
        LiveSettings live(LiveSettings now) {
            Refusal refusal = ended;
            if (refusal == null) {
                try {
                    GroupSettings own = now.groups.current(kept.group).orElse(null);
                    refusal = refusal(own);
                    if (refusal == null) return kept.live(now, own);
                } catch (RuntimeException e) {
                    failed(kept.group, e);
                    refusal = Refusal.NO_ANSWER;
                }
            }
            return new LiveSettings(now, refusal);
        }

        /** Why {@code own} are not for this connection; null if they are. */
        private Refusal refusal(GroupSettings own) {
            if (own != null && own == named && own.state() == GroupSettings.State.ACTIVE) return null;
            Refusal refusal = GroupConnections.refusal(own, by);
            if (refusal == null) named = own;
            return refusal;
        }

        /** What a request goes by that made the connection its group's. */
        LiveSettings first() {
            return first;
        }

        boolean ended() {
            return ended != null;
        }

        /** The connection is over. */
        void release() {
            kept.connections.remove(this);
        }

        private void end(Refusal why) {
            ended = why;
            connection.endOfGroup(this);
            say(Level.DEBUG, "ended client connection of group " + kept.group + ": " + why.code(), null);
        }
    }

    private final Supplier<LiveSettings> all;
    private final Map<Group, Kept> kept = new ConcurrentHashMap<>();
    /** The threads that {@link #watch}. */
    private final Set<Thread> watching = ConcurrentHashMap.newKeySet();
    private volatile boolean stopped;
    private final java.util.concurrent.atomic.AtomicLong lastFailure = new java.util.concurrent.atomic.AtomicLong(System.nanoTime() - TimeUnit.HOURS.toNanos(1));

    /** @param all the settings in use, whose groups these are */
    GroupConnections(Supplier<LiveSettings> all) {
        this.all = all;
    }

    /**
     * Whose the name is that a client asks for, or why nobody's: found once in its handshake, and its from then on.
     *
     * @param serverName the name as it is compared; null for none, and for a client that logged in
     */
    record Named(String serverName, boolean loggedIn, Group group, Refusal refusal) {}

    /** Whose {@code serverName} is, which is as the client sent it. What the group has now is not asked. */
    Named named(String serverName) {
        return named(serverName, all.get().groups);
    }

    private Named named(String serverName, GroupAnswers groups) {
        String name = GroupNames.asked(serverName);
        // (TLS has no name with a final dot: the JDK would take it for none, and choose the certificate as for none.)
        if (name == null || serverName.endsWith(".")) return new Named(null, false, null, Refusal.NO_SERVER_NAME);
        try {
            Group group = groups.byServerName(name).orElse(null);
            return new Named(name, false, group, group == null ? Refusal.UNKNOWN_SERVER_NAME : null);
        } catch (RuntimeException e) {
            failed(null, e);
            return new Named(name, false, null, Refusal.NO_ANSWER);
        }
    }

    /**
     * As {@link #named}, and whether the group may be served now, for who has to choose a certificate before the connection is
     * bound. Each client without a group is refused alike, so none learns whether a name is somebody's.
     *
     * @param until when the time of its handshake is up, a {@link System#nanoTime}
     */
    Named served(String serverName, long until) {
        GroupAnswers groups = all.get().groups.until(until);
        return looked(named(serverName, groups), groups);
    }

    /**
     * That somebody of {@code group} has logged in, and whether that may be served now. This comes before the connection is bound, as that is more
     * work: who is refused is not to see from the time it took that the password was right.
     */
    Named loggedIn(Group group, GroupAnswers groups) {
        return looked(new Named(null, true, group, null), groups);
    }

    private Named looked(Named named, GroupAnswers groups) {
        if (named.refusal() != null) return named;
        Refusal refusal;
        try {
            refusal = refusal(groups.current(named.group()).orElse(null), named);
        } catch (RuntimeException e) {
            failed(named.group(), e);
            refusal = Refusal.NO_ANSWER;
        }
        return refusal == null ? named : new Named(named.serverName(), named.loggedIn(), named.group(), refusal);
    }

    /** Why {@code own}, what a group has, is not for a client that came to it by {@code named}; null if it is. */
    private static Refusal refusal(GroupSettings own, Named named) {
        if (own == null || own.state() != GroupSettings.State.ACTIVE) return Refusal.SEALED;
        if (named.loggedIn()) return null;
        return named.serverName() != null && own.hasServerName(named.serverName()) ? null : Refusal.UNKNOWN_SERVER_NAME;
    }

    /**
     * Binds {@code connection} to the group that its handshake found, if that may be served and has the name still: if the name is
     * another's by now, it is refused.
     *
     * @param refused told why if it is refused
     * @return the binding; null if it is refused
     */
    Binding bind(ClientConnection connection, Named named, java.util.function.BiConsumer<Group, Refusal> refused) {
        Refusal refusal = named.refusal();
        if (refusal == null) {
            Binding[] made = new Binding[1];
            kept.compute(named.group(), (g, k) -> {
                Kept its = k != null ? k : watched(new Kept(g));
                made[0] = new Binding(its, named, connection);
                its.connections.add(made[0]);
                return its;
            });
            // (Now that whoever ends the group's connections finds this one.)
            made[0].first = made[0].live();
            refusal = made[0].first.refused;
            if (refusal == null) return made[0];
            made[0].release();
        }
        refused.accept(named.group(), refusal);
        return null;
    }

    /** Whether {@code serverName}, which a client sends within the handshake, is that of {@code binding}. */
    static boolean same(Binding binding, String serverName) {
        return binding.serverName().equals(GroupNames.asked(serverName));
    }

    /** The settings of {@code group} as they are now, for what is open to a server; null if it has none. */
    LiveSettings now(Group group) {
        Kept its = kept.get(group);
        if (its == null) return null;
        try {
            LiveSettings now = all.get();
            GroupSettings own = now.groups.current(group).orElse(null);
            return own == null || own.state() != GroupSettings.State.ACTIVE ? null : its.live(now, own);
        } catch (RuntimeException e) {
            failed(group, e);
            return null;
        }
    }

    // ---------------------------------------------------------------------------------------
    // Ending what a group no longer has
    // ---------------------------------------------------------------------------------------

    private Kept watched(Kept its) {
        Thread thread = Thread.ofVirtual().name("microproxy-group-watch").unstarted(() -> {
            try {
                watch(its);
            } finally {
                watching.remove(Thread.currentThread());
            }
        });
        watching.add(thread);
        thread.start();
        if (stopped) thread.interrupt();
        return its;
    }

    /**
     * Asks for the group every now and then while it has connections. A question that hangs is given up ({@link GroupAnswers}), and
     * the next one asked. Nothing ends this but that there is nothing left to watch, or the proxy stops: no interrupt by itself, and
     * nothing that is thrown. What there is to log comes after all else, as that may block.
     */
    private void watch(Kept its) {
        // (Those of a start, or of a reload, would else all ask at the same moment.)
        pause(ThreadLocalRandom.current().nextLong(everyNanos));
        long used = System.nanoTime();
        while (!stopped) {
            long next = everyNanos;
            try {
                if (its.connections.isEmpty()) {
                    its.answered = System.nanoTime();
                    if (its.over) return;
                    if (System.nanoTime() - used > KEPT_NANOS) {
                        kept.computeIfPresent(its.group, (g, k) -> k == its && k.connections.isEmpty() ? null : k);
                        if (kept.get(its.group) != its) return;
                    }
                } else {
                    used = System.nanoTime();
                    Runnable looked = () -> {};
                    try {
                        long began = System.nanoTime();
                        if (!its.over) {
                            Looked l = look(its, all.get(), its.connections);
                            if (l.answered()) its.answered = began;
                            looked = l.say();
                        }
                    } finally {
                        next = Math.clamp(endIfSilent(its), TimeUnit.MILLISECONDS.toNanos(1), everyNanos);
                    }
                    looked.run();
                }
            } catch (Throwable t) {
                say(Level.WARNING, "looking after the group " + its.group + " failed: it is tried again", t);
            }
            pause(next);
        }
    }

    private static void pause(long nanos) {
        try {
            TimeUnit.NANOSECONDS.sleep(nanos);
        } catch (InterruptedException e) {
            // (Whether that is the end, the proxy's stopping says.)
        }
    }

    /** Ends the group's connections if it has had no answer for too long; else returns how much of that time is left. */
    private long endIfSilent(Kept its) {
        long left = its.answered + silenceNanos - System.nanoTime();
        if (!its.over && left > 0) return left;
        boolean first = !its.over;
        its.over = true;
        kept.remove(its.group, its);
        end(its.connections, Refusal.NO_ANSWER);
        if (first) {
            say(Level.WARNING, "no answer about the group " + its.group + " for " + TimeUnit.NANOSECONDS.toSeconds(silenceNanos)
                    + " s: its connections end", null);
        }
        return everyNanos;
    }

    /** Where a request of a group's is: a server that it may reach, the address that this is at, and whether by a {@code CONNECT}. */
    record Place(String hostAndPort, java.net.InetSocketAddress at, boolean connect) {}

    /**
     * The addresses of one server that a request of a group's is at, or is about to be. The request adds each before it asks whether it
     * may be there, so whatever changes after that answer is found here. Until it has the answer, whoever else finds that it may not only
     * says so here, and the request is refused as by its own answer: it is ended only where it has been let in, and not where it was refused,
     * or has left, as it is being answered then.
     */
    static final class Places {
        private final String hostAndPort;
        private final boolean connect;
        /** Each address, and whether the request has been let in there. */
        private final Map<java.net.InetSocketAddress, Boolean> at = new java.util.HashMap<>();
        /** Why it may not be at each that another has found so, until it asks again. */
        private final Map<java.net.InetSocketAddress, org.microproxy.DestinationPolicy.Reason> refused = new java.util.HashMap<>();
        private boolean left;

        Places(String hostAndPort, boolean connect) {
            this.hostAndPort = hostAndPort;
            this.connect = connect;
        }

        synchronized void ask(java.net.InetSocketAddress address) {
            if (left) return;
            at.put(address, false);
            refused.remove(address);
        }

        /** The request may be at {@code address} by its own answer. Returns null, or why not if another has found so since it asked. */
        synchronized org.microproxy.DestinationPolicy.Reason let(java.net.InetSocketAddress address) {
            if (at.replace(address, true) != null) return null;
            return refused.getOrDefault(address, org.microproxy.DestinationPolicy.Reason.ANOTHER_GROUP);
        }

        synchronized boolean has(java.net.InetSocketAddress address) {
            return at.containsKey(address);
        }

        /** It is at {@code address} alone: another was tried in vain. */
        synchronized void only(java.net.InetSocketAddress address) {
            at.keySet().retainAll(Set.of(address));
        }

        /** It is at none any more, and comes to none through this. */
        synchronized void leave() {
            left = true;
            at.clear();
        }

        /** It may not be at {@code address} any more. Returns whether it is to be ended for that. */
        private synchronized boolean refuse(java.net.InetSocketAddress address, org.microproxy.DestinationPolicy.Reason why) {
            Boolean in = at.remove(address);
            if (in != null) refused.put(address, why);
            return Boolean.TRUE.equals(in);
        }

        /** Adds each address to {@code open}, with what has {@code end} run if the request is there still. */
        synchronized void open(Map<Place, List<java.util.function.Consumer<org.microproxy.DestinationPolicy.Reason>>> open, Runnable end) {
            for (java.net.InetSocketAddress one : at.keySet()) {
                open.computeIfAbsent(new Place(hostAndPort, one, connect), p -> new ArrayList<>()).add(why -> {
                    if (refuse(one, why)) end.run();
                });
            }
        }
    }

    /** @param answered whether there was an answer to all that was asked; @param say logs what came of it */
    private record Looked(boolean answered, Runnable say) {}

    /**
     * Asks for the group by the settings {@code all}, and ends those of its connections {@code those} that are not its any more, and
     * the requests on them that are not allowed any more.
     */
    private Looked look(Kept its, LiveSettings all, java.util.Collection<Binding> those) {
        GroupSettings own;
        try {
            own = all.groups.current(its.group).orElse(null);
        } catch (RuntimeException e) {
            return new Looked(false, () -> failed(its.group, e));
        }
        Map<Refusal, List<Binding>> over = new java.util.EnumMap<>(Refusal.class);
        for (Binding b : those) {
            Refusal refusal = b.refusal(own);
            if (refusal != null) over.computeIfAbsent(refusal, r -> new ArrayList<>()).add(b);
        }
        over.forEach((why, b) -> end(b, why));
        int[] moved = new int[1];
        boolean answered = true;
        if (own != null && own.state() == GroupSettings.State.ACTIVE) {
            LiveSettings now = its.live(all, own);
            if (own != its.judged) {
                ScopedState.Within together = GroupAnswers.together();
                for (Binding b : those) Thread.ofVirtual().name("microproxy-group-judge").start(() -> together.run(() -> b.connection.judgeAgain(now)));
                its.judged = own;
            }
            answered = look(now, those, moved);
        }
        boolean silent = !answered;
        return new Looked(answered, () -> {
            if (silent) failed(its.group, null);
            over.forEach((why, b) -> say(Level.INFO, "ending " + b.size() + " client connections of the group " + its.group + ": "
                    + (why == Refusal.SEALED ? "it is sealed" : "their server name is not the group's any more"), null));
            if (moved[0] > 0) {
                say(Level.INFO, "ending " + moved[0] + " requests of the group " + its.group + ": the address of their server is not the group's any more", null);
            }
        });
    }

    /**
     * Ends the requests in progress whose server's address is the group's no more, whatever else its settings are {@code now}. All
     * addresses are asked about at once, and each once, however many requests are there.
     *
     * @param moved has the number of those requests added
     * @return whether there was an answer about each; without one they go on for now
     */
    private boolean look(LiveSettings now, java.util.Collection<Binding> those, int[] moved) {
        Map<Place, List<java.util.function.Consumer<org.microproxy.DestinationPolicy.Reason>>> open = new java.util.HashMap<>();
        ClientConnection any = null;
        for (Binding b : those) {
            any = b.connection;
            any.open(open);
        }
        ClientConnection asks = any;
        Map<Place, org.microproxy.DestinationPolicy.Reason> not = new ConcurrentHashMap<>();
        List<Thread> asking = new ArrayList<>();
        for (Place p : open.keySet()) {
            asking.add(Thread.ofVirtual().name("microproxy-group-judge").start(() -> {
                org.microproxy.DestinationPolicy.Reason reason = org.microproxy.DestinationPolicy.Reason.NO_ANSWER;
                try {
                    reason = asks.notGroups(now, p.hostAndPort(), p.at(), p.connect());
                } finally {
                    if (reason != null) not.put(p, reason);
                }
            }));
        }
        for (Thread t : asking) {
            try {
                t.join();
            } catch (InterruptedException e) {
                return false;
            }
        }
        boolean answered = true;
        for (Map.Entry<Place, org.microproxy.DestinationPolicy.Reason> e : not.entrySet()) {
            if (e.getValue() == org.microproxy.DestinationPolicy.Reason.NO_ANSWER) {
                answered = false;
                continue;
            }
            for (java.util.function.Consumer<org.microproxy.DestinationPolicy.Reason> end : open.get(e.getKey())) Thread.ofVirtual().name("microproxy-group-end").start(() -> end.accept(e.getValue()));
            moved[0] += open.get(e.getKey()).size();
        }
        return answered;
    }

    /** Each on its own, as one may wait for a client that reads nothing. */
    private static void end(java.util.Collection<Binding> those, Refusal why) {
        for (Binding b : those) b.ended = why; // (first: none of them starts anything meanwhile)
        for (Binding b : those) Thread.ofVirtual().name("microproxy-group-end").start(() -> b.end(why));
    }

    /** Logs, whatever comes of it: what has to end does so without it. */
    private static void say(Level level, String text, Throwable t) {
        try {
            LOG.log(level, text, t);
        } catch (Throwable ignored) {
            // (Nobody is left to tell.)
        }
    }

    /**
     * What a reload to the settings {@code now} takes away from the connections that there are as this is called. That is done by what
     * this returns, which may take time and goes by nothing that changes meanwhile: another reload that gives it back does so for
     * those that come later. It waits for the looks at all groups, though not for long.
     */
    Runnable reloaded(LiveSettings now) {
        Map<Kept, List<Binding>> open = new java.util.IdentityHashMap<>();
        for (Kept k : kept.values()) {
            List<Binding> those = List.copyOf(k.connections);
            if (!those.isEmpty()) open.put(k, those);
        }
        return () -> {
            List<Thread> looks = new ArrayList<>();
            open.forEach((k, those) -> looks.add(Thread.ofVirtual().name("microproxy-group-look").start(() -> look(k, now, those).say().run())));
            long until = System.nanoTime() + ENDING_NANOS;
            try {
                for (Thread t : looks) {
                    if (t.join(java.time.Duration.ofNanos(Math.max(1, until - System.nanoTime())))) continue;
                    throw new IllegalStateException("the groups have not answered yet: what is open ends by itself then");
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        };
    }

    /** How many connections are {@code group}'s (for tests). */
    int connections(Group group) {
        Kept its = kept.get(group);
        return its == null ? 0 : its.connections.size();
    }

    void stop() {
        stopped = true;
        watching.forEach(Thread::interrupt);
    }

    /** Says why there is no answer, once in a while: it may be each request's. */
    void failed(Group group, RuntimeException e) {
        if (stopped) return;
        long now = System.nanoTime();
        long last = lastFailure.get();
        if (now - last < TimeUnit.SECONDS.toNanos(1) || !lastFailure.compareAndSet(last, now)) return;
        say(Level.WARNING, "no answer" + (group == null ? " about whose a name is" : " about the group " + group) + ": refused", e);
    }

    /** The routes of a group without any. */
    static final ReverseRoutes NOWHERE = ReverseRoutes.of(ReverseRoutes.route().directResponse(503, ""));

    // ---------------------------------------------------------------------------------------
    // What a request asks for
    // ---------------------------------------------------------------------------------------

    /** A host with its port, if it has one, as RFC 3986 has it: no user, nothing around it. */
    private static final java.util.regex.Pattern AUTHORITY = java.util.regex.Pattern.compile(
            "(\\[[0-9A-Fa-f:.]{2,64}\\]|[^\\s\\[\\]@/?#:\\\\]{1,255})(?::([0-9]{1,5}))?");

    /**
     * Whether a request is for the name that its connection is bound by, which is the one it has asked for in TLS. Both are
     * compared as an assigned name is ({@link GroupNames#asked}): case and one final dot make no difference, and a name that is
     * not ASCII is none. A port may be there and is not compared, as TLS has none; no port is none of 0 to 65535 alone.
     *
     * @return the status to refuse it with: {@code 421} if it is for another host, {@code 400} if it does not say for which, or
     *     says it twice; 0 if it is for that name
     */
    static int refusal(Binding binding, org.microproxy.http.HttpRequest request) {
        List<String> hosts = request.headers().getAll(org.microproxy.http.HttpHeaderNames.HOST);
        // (A reverse proxy has nothing to tunnel.)
        if (ProxyUtils.isCONNECT(request) || hosts.size() != 1 || ProxyUtils.clientTargetRefusal(request) != null) return 400;
        String host = host(hosts.getFirst());
        if (host == null) return 400;
        if (ProxyUtils.isAbsoluteUri(request.uri())) {
            String target = host(request.uri().split("://", 2)[1].split("[/?#]", 2)[0]);
            if (target == null || !target.equals(host)) return 400;
        }
        return binding.serverName().equals(GroupNames.asked(host)) ? 0 : 421;
    }

    /** The host of {@code authority}, comparable to another; null if it is not valid. */
    private static String host(String authority) {
        java.util.regex.Matcher m = authority == null ? null : AUTHORITY.matcher(authority);
        if (m == null || !m.matches() || m.group(2) != null && Integer.parseInt(m.group(2)) > 65535) return null;
        String name = GroupNames.asked(m.group(1));
        return name != null ? name : m.group(1).toLowerCase(java.util.Locale.ROOT);
    }
}
