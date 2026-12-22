package org.microproxy.impl;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongSupplier;
import org.microproxy.stats.Counter;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.stats.TagExtractor;

/**
 * The requests that agents of the inverting proxy's protocol take from a relay: which wait, which an
 * agent was told of, and which agent has which. An exchange goes through
 *
 * <pre>WAITING &lt;-&gt; LISTED -&gt; FETCHED (by an agent) -&gt; ANSWERING (by the same one) -&gt; DONE</pre>
 *
 * each step once, under its backend's lock. The fetch binds an exchange to an agent, not the
 * listing: one listed to an agent that then died is listed again, to whichever agent polls next, and
 * only one fetch ever succeeds. An exchange has the two pipes its bytes go through; nothing here reads
 * or writes them, nor a connection.
 *
 * <p>Thread-safe.
 */
final class InvertingProxyExchanges {

    /**
     * The limits and times.
     *
     * @param maxWaiting the requests of a backend that wait to be fetched, listed ones included
     * @param maxPolls the polls of a backend open at once
     * @param maxPollsPerAgent those of one agent
     * @param relistNanos how long after its listing an exchange nobody fetched is listed again
     * @param absentNanos how long after its last poll ended a backend still counts as having an agent
     */
    record Limits(int maxWaiting, int maxPolls, int maxPollsPerAgent, long relistNanos, long absentNanos) {
        static final long RELIST_NANOS = TimeUnit.SECONDS.toNanos(5);
        /** An agent's longest pause after a failed poll is about 3 s. */
        static final long ABSENT_NANOS = TimeUnit.SECONDS.toNanos(10);
        static final Limits DEFAULT = new Limits(100, 64, 4, RELIST_NANOS, ABSENT_NANOS);
    }

    enum State { WAITING, LISTED, FETCHED, ANSWERING, DONE }

    /** What becomes of an agent's answer. */
    enum Answer {
        /** It is the exchange's one answer. */
        TAKEN,
        /** The agent has no such exchange: it never had, it is over, or its user left. */
        UNKNOWN,
        /** The agent's first answer to it is still being read. */
        RUNNING
    }

    /** One user's request on its way through an agent. */
    final class Exchange {
        final String id;
        /** The user, or null. */
        final String user;
        final Instant started = Instant.now();
        /** The serialized request, from the user's exchange to the fetch's answer. */
        final BytePipe request = new BytePipe();
        /** The serialized response, from the agent's {@code POST} to the user's exchange. */
        final BytePipe response = new BytePipe();
        private final Backend backend;
        // Guarded by the backend's lock.
        private State state = State.WAITING;
        private long listedAt;
        /** What the poll that listed it last returned: that one can take the listing back ({@link #unlisted}). */
        private List<String> listing;
        private String agentId;
        private InetSocketAddress agentAddress;

        private final AtomicBoolean closed = new AtomicBoolean();
        private final ReentrantLock cutLock = new ReentrantLock();
        // Guarded by cutLock: what ends the agent's two calls while they run, and whether they are to end.
        private Runnable cutFetch;
        private Runnable cutAnswer;
        private boolean cut;

        private Exchange(String id, String user, Backend backend) {
            this.id = id;
            this.user = user;
            this.backend = backend;
        }

        State state() {
            backend.lock.lock();
            try {
                return state;
            } finally {
                backend.lock.unlock();
            }
        }

        /** {@return the agent that fetched it, or null} */
        String agentId() {
            backend.lock.lock();
            try {
                return agentId;
            } finally {
                backend.lock.unlock();
            }
        }

        /** {@return where that agent fetched it from, or null} */
        InetSocketAddress agentAddress() {
            backend.lock.lock();
            try {
                return agentAddress;
            } finally {
                backend.lock.unlock();
            }
        }

        /**
         * One of the agent's calls runs, until {@link #cutDone}: {@code cut} ends it from another
         * thread, and must not wait. If the exchange was cut off already, that is now.
         */
        void onCut(boolean fetch, Runnable cut) {
            cutLock.lock();
            try {
                if (this.cut) cut.run();
                else if (fetch) cutFetch = cut;
                else cutAnswer = cut;
            } finally {
                cutLock.unlock();
            }
        }

        /** That call needs the exchange no more: nothing ends it from here on. */
        void cutDone(boolean fetch) {
            cutLock.lock();
            try {
                if (fetch) cutFetch = null;
                else cutAnswer = null;
            } finally {
                cutLock.unlock();
            }
        }

        /**
         * The user's side is over. The agent's calls end with it, unless it {@code hasAll} of the
         * response: then an answer that goes on may end by itself, and so may a fetch with nothing
         * left to send but its end. The first call counts, not one that comes as what is closed closes
         * what it is made of.
         */
        void close(boolean hasAll) {
            if (!closed.compareAndSet(false, true)) return;
            done();
            boolean sent = request.over();
            request.fail(new IOException("the user's exchange is over"));
            response.close(hasAll);
            cutLock.lock();
            try {
                if (!hasAll) {
                    cut = true;
                    if (cutAnswer != null) cutAnswer.run();
                }
                if (cutFetch != null && !(hasAll && sent)) cutFetch.run();
                cutFetch = null;
                if (!hasAll) cutAnswer = null;
            } finally {
                cutLock.unlock();
            }
        }

        /**
         * The agent's fetch ended before it had the whole request. An answer it has begun may still be
         * whole (a backend may answer early); without one, none will come.
         */
        void fetchCut() {
            request.close(true);
            boolean unanswered;
            backend.lock.lock();
            try {
                unanswered = state == State.FETCHED;
                if (unanswered) done(); // (no answer can begin any more)
            } finally {
                backend.lock.unlock();
            }
            if (unanswered) {
                response.fail(new IOException("the agent closed its fetch before it had the whole request"));
            }
        }

        /**
         * Waits for an agent to fetch it; if none does in time, it is over ({@link #done}).
         *
         * @return whether an agent has it
         */
        boolean awaitFetch(long nanos) throws InterruptedException {
            backend.lock.lock();
            try {
                while (state == State.WAITING || state == State.LISTED) {
                    if (nanos <= 0) {
                        done();
                        return false;
                    }
                    nanos = backend.fetched.awaitNanos(nanos);
                }
                return state != State.DONE;
            } catch (InterruptedException e) {
                done();
                throw e;
            } finally {
                backend.lock.unlock();
            }
        }

        /** It is over, however it ended (its user left, too): nobody can fetch or answer it any more. */
        void done() {
            backend.lock.lock();
            try {
                if (state == State.DONE) return;
                state = State.DONE;
                backend.exchanges.remove(id);
                backend.fetched.signalAll();
            } finally {
                backend.lock.unlock();
            }
        }
    }

    /** An agent of a backend: guarded by the backend's lock. */
    private static final class Agent {
        final Instant since = Instant.now();
        InetSocketAddress address;
        int polls;
        long lastPollEnded;
        long requests;
    }

    /**
     * An agent as the admin lists it.
     *
     * @param remoteAddress where its last poll came from
     * @param since when it was first seen; one away for a while is a new one
     * @param running the requests it has now
     * @param requests the requests it fetched since
     */
    record Seen(String backend, String agentId, InetSocketAddress remoteAddress, Instant since, int running, long requests) {}

    private static final class Backend {
        final ReentrantLock lock = new ReentrantLock();
        /** A poll may have something to say, now or sooner than it knows: an exchange waits or was listed, or all is over. */
        final Condition listable = lock.newCondition();
        /** An exchange was fetched, or is over. */
        final Condition fetched = lock.newCondition();
        /** Those not over, oldest first. */
        final Map<String, Exchange> exchanges = new LinkedHashMap<>();
        /** The agents that poll, or did a short while ago. */
        final Map<String, Agent> agents = new LinkedHashMap<>();
        int openPolls;

        int waiting() {
            int n = 0;
            for (Exchange e : exchanges.values()) if (e.state == State.WAITING || e.state == State.LISTED) n++;
            return n;
        }
    }

    private static final SecureRandom RANDOM = new SecureRandom();

    private final Map<String, Backend> backends = new HashMap<>();
    private final Limits limits;
    private final LongSupplier clock;
    private volatile boolean closed;

    /**
     * @param backends the backends such agents serve
     * @param clock {@link System#nanoTime} (a test's own, in tests)
     */
    InvertingProxyExchanges(Collection<String> backends, Limits limits, LongSupplier clock) {
        for (String b : backends) this.backends.put(b, new Backend());
        this.limits = limits;
        this.clock = clock;
    }

    /** Whether {@code backend} is served by such agents. */
    boolean serves(String backend) {
        return backends.containsKey(backend);
    }

    /** The backend's agents now: those that last polled too long ago are forgotten. */
    private Map<String, Agent> present(Backend b) {
        long now = clock.getAsLong();
        b.agents.values().removeIf(a -> a.polls == 0 && now - a.lastPollEnded >= limits.absentNanos);
        return b.agents;
    }

    /** {@return the agents of every backend} */
    List<Seen> snapshot() {
        List<Seen> all = new ArrayList<>();
        backends.forEach((name, b) -> {
            b.lock.lock();
            try {
                present(b).forEach((id, a) -> all.add(new Seen(name, id, a.address, a.since,
                        (int) b.exchanges.values().stream().filter(e -> id.equals(e.agentId)).count(), a.requests)));
            } finally {
                b.lock.unlock();
            }
        });
        return all;
    }

    /** Whether {@code backend} has an agent: a poll is open, or one ended a short while ago. */
    boolean hasAgents(String backend) {
        Backend b = backends.get(backend);
        if (b == null) return false;
        b.lock.lock();
        try {
            return !present(b).isEmpty();
        } finally {
            b.lock.unlock();
        }
    }

    /**
     * A new exchange for {@code backend}, waiting to be fetched; {@link Exchange#done} must follow.
     *
     * @param user who it is for, or null
     * @return the exchange, or null if as many wait as may, or the port has closed
     */
    Exchange offer(String backend, String user) {
        Backend b = backends.get(backend);
        b.lock.lock();
        try {
            if (closed || b.waiting() >= limits.maxWaiting) return null;
            byte[] id = new byte[16];
            RANDOM.nextBytes(id);
            Exchange e = new Exchange(HexFormat.of().formatHex(id), user, b);
            b.exchanges.put(e.id, e);
            b.listable.signal();
            return e;
        } finally {
            b.lock.unlock();
        }
    }

    /**
     * An agent's poll: the exchanges to tell it of, oldest first, once there are any.
     *
     * @param from where the poll came from, or null
     * @param waitNanos how long to wait for one
     * @return their IDs, none if the wait ended; null if too many polls are open
     */
    List<String> poll(String backend, String agentId, InetSocketAddress from, long waitNanos) throws InterruptedException {
        Backend b = backends.get(backend);
        b.lock.lock();
        try {
            Agent agent = present(b).get(agentId);
            if (b.openPolls >= limits.maxPolls || agent != null && agent.polls >= limits.maxPollsPerAgent) return null;
            if (agent == null) b.agents.put(agentId, agent = new Agent());
            agent.address = from;
            agent.polls++;
            b.openPolls++;
            try {
                while (true) {
                    long now = clock.getAsLong();
                    long untilStale = Long.MAX_VALUE;
                    List<String> ids = new ArrayList<>();
                    for (Exchange e : b.exchanges.values()) {
                        if (e.state == State.LISTED) {
                            long left = limits.relistNanos - (now - e.listedAt);
                            if (left > 0) {
                                untilStale = Math.min(untilStale, left);
                                continue;
                            }
                        } else if (e.state != State.WAITING) {
                            continue;
                        }
                        e.state = State.LISTED;
                        e.listedAt = now;
                        e.listing = ids;
                        ids.add(e.id);
                    }
                    // (The other polls are to look again when these would be listed again, if this agent is lost.)
                    if (!ids.isEmpty()) b.listable.signalAll();
                    if (!ids.isEmpty() || waitNanos <= 0 || closed) return ids;
                    long pause = Math.min(waitNanos, untilStale);
                    waitNanos -= pause - b.listable.awaitNanos(pause);
                }
            } finally {
                b.openPolls--;
                agent.polls--;
                agent.lastPollEnded = clock.getAsLong();
            }
        } finally {
            b.lock.unlock();
        }
    }

    /**
     * The answer to a poll could not be written: what it listed waits again, for the next poll, but for
     * what another poll has listed since.
     *
     * @param ids what {@link #poll} returned, itself
     */
    void unlisted(String backend, List<String> ids) {
        Backend b = backends.get(backend);
        b.lock.lock();
        try {
            for (String id : ids) {
                Exchange e = b.exchanges.get(id);
                if (e != null && e.state == State.LISTED && e.listing == ids) e.state = State.WAITING;
            }
            b.listable.signal();
        } finally {
            b.lock.unlock();
        }
    }

    /**
     * An agent fetches an exchange, which is its own from now on.
     *
     * @param from where from, or null
     * @return the exchange, or null if the backend has none by that ID that was listed and not fetched
     */
    Exchange fetch(String backend, String agentId, String id, InetSocketAddress from) {
        Backend b = backends.get(backend);
        b.lock.lock();
        try {
            Exchange e = b.exchanges.get(id);
            // (WAITING too: a poll's answer that seemed unwritten may have reached the agent.)
            if (e == null || e.state != State.LISTED && e.state != State.WAITING) return null;
            e.state = State.FETCHED;
            e.agentId = agentId;
            e.agentAddress = from;
            Agent agent = b.agents.get(agentId);
            if (agent != null) agent.requests++;
            b.fetched.signalAll();
            return e;
        } finally {
            b.lock.unlock();
        }
    }

    /** The result of {@link #answer}; {@code exchange} is null unless it was taken. */
    record Answered(Answer answer, Exchange exchange) {}

    /** An agent begins to answer an exchange that it fetched. */
    Answered answer(String backend, String agentId, String id) {
        Backend b = backends.get(backend);
        b.lock.lock();
        try {
            Exchange e = b.exchanges.get(id);
            if (e == null || !agentId.equals(e.agentId)) return new Answered(Answer.UNKNOWN, null);
            if (e.state == State.ANSWERING) return new Answered(Answer.RUNNING, null);
            e.state = State.ANSWERING;
            return new Answered(Answer.TAKEN, e);
        } finally {
            b.lock.unlock();
        }
    }

    /** Whether {@link #close} was called: agents have nothing more to poll for. */
    boolean closed() {
        return closed;
    }

    /** The relay has stopped: every exchange is over, whatever its state, none begins, and every poll ends. */
    void close() {
        closed = true;
        for (Backend b : backends.values()) {
            List<Exchange> left;
            b.lock.lock();
            try {
                left = List.copyOf(b.exchanges.values());
                b.listable.signalAll();
            } finally {
                b.lock.unlock();
            }
            for (Exchange e : left) {
                e.response.fail(new IOException("the relay closed the exchange"));
                e.done();
            }
        }
    }

    /** What is counted of a backend, but for its cluster's stats. */
    record Counters(Counter fetched, Counter expired, Counter refusedAnswers) {}

    private final Map<String, Counters> counters = new HashMap<>();

    /** Counts in {@code registry}, under names of each backend. */
    void count(StatsRegistry registry) {
        for (String b : backends.keySet()) {
            String p = "reverse_tunnel." + TagExtractor.sanitize(b) + ".inverting_proxy_";
            registry.gauge(p + "polls_active", "Polls of the backend's inverting-proxy agents open", () -> polls(b));
            registry.gauge(p + "rq_waiting", "User requests waiting for an inverting-proxy agent",
                    () -> waiting(b));
            counters.put(b, new Counters(
                    registry.counter(p + "rq_total", "User requests an inverting-proxy agent took"),
                    registry.counter(p + "rq_expired", "User requests answered 503: no inverting-proxy agent took them"),
                    registry.counter(p + "answers_refused", "Answers of inverting-proxy agents refused: their request was"
                            + " not theirs, or over")));
        }
    }

    Counters counters(String backend) {
        return counters.get(backend);
    }

    /** {@return whether the pipe of the exchange {@code id}'s response is full (for tests)} */
    boolean held(String backend, String id) {
        Backend b = backends.get(backend);
        b.lock.lock();
        try {
            Exchange e = b.exchanges.get(id);
            return e != null && e.response.available() == BytePipe.SIZE;
        } finally {
            b.lock.unlock();
        }
    }

    /** {@return where the exchange {@code id} is, or null if it is over (for tests)} */
    State state(String backend, String id) {
        Backend b = backends.get(backend);
        b.lock.lock();
        try {
            Exchange e = b.exchanges.get(id);
            return e == null ? null : e.state;
        } finally {
            b.lock.unlock();
        }
    }

    /** {@return the exchanges of {@code backend} waiting to be fetched} */
    int waiting(String backend) {
        Backend b = backends.get(backend);
        b.lock.lock();
        try {
            return b.waiting();
        } finally {
            b.lock.unlock();
        }
    }

    /** {@return the polls of {@code backend} open now} */
    int polls(String backend) {
        Backend b = backends.get(backend);
        b.lock.lock();
        try {
            return b.openPolls;
        } finally {
            b.lock.unlock();
        }
    }
}
