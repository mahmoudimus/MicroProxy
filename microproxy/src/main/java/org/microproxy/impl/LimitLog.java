package org.microproxy.impl;

import java.lang.System.Logger.Level;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.LongSupplier;

/**
 * What a server says of its {@link DownstreamConnectionLimits}: the figures as it starts, and one line
 * in {@link #EVERY_NANOS} while they refuse clients, however many, with the option that raises them.
 */
final class LimitLog {

    private static final System.Logger LOG = System.getLogger(LimitLog.class.getName());
    static final long EVERY_NANOS = TimeUnit.SECONDS.toNanos(10);

    private final String name;
    private final boolean workedOut;
    /** The clock; for tests to change. */
    LongSupplier clock = System::nanoTime;
    private final LongAdder refused = new LongAdder();
    /** When the next line may come; 0 before the first. */
    private final AtomicLong next = new AtomicLong();

    LimitLog(String name, boolean workedOut) {
        this.name = name;
        this.workedOut = workedOut;
    }

    /** @param headBytes the largest request head a client may send */
    void started(DownstreamConnectionLimits.Limits limits, long headBytes) {
        long room = limits.clientBytes() > 0 ? limits.clientBytes() : limits.bytes();
        if (room > 0 && headBytes - DownstreamConnectionLimits.Limits.ORDINARY_HEAD > room / HeadRoom.COPIES) {
            LOG.log(Level.WARNING, "{0} has room for request heads of some {1} KB from one client, and is told to take larger"
                    + " ones (max_header_size, max_initial_line_length, max_request_headers_kb, or the header list limits of"
                    + " HTTP/2 and HTTP/3): those are refused (raise -Xmx)", name, String.valueOf(room / HeadRoom.COPIES >> 10));
        }
        if (limits.global() != 0 && workedOut) {
            LOG.log(Level.INFO, "{0} holds at most {1} client connections, {2} MB of memory for them (from the heap and file"
                    + " descriptors; --global-downstream-max-connections sets it)", name, String.valueOf(limits.global()),
                    String.valueOf(limits.bytes() >> 20));
            if (limits.shared()) {
                LOG.log(Level.INFO, "{0} lets one client address have a quarter of that at most: {1} connections, {2} MB{3}. Behind a"
                        + " load balancer all clients have one address: name it in --trusted-proxies or --shared-client-addresses", name,
                        String.valueOf(limits.perClient()), String.valueOf(limits.clientBytes() >> 20), limits.files() == 0 ? ""
                                : ", and " + limits.files() / 4 + " file descriptors with the connections to servers for it");
            }
        }
    }

    /**
     * Says what is missing for the memory of sockets to stay within the kernel's limit for this process ({@link
     * SocketMemory#advice}), if something is that is not among what was {@code told} of the server or of one it is a clone of.
     */
    void sockets(SocketMemory memory, String advice, Set<String> told) {
        if (advice == null || !told.add("socket_memory: " + advice)) return;
        try {
            LOG.log(Level.WARNING, "{0} may be ended by the kernel under load from slow clients: its memory limit, {1} MB, counts the"
                    + " buffers of sockets too, which the limits on connections and their memory do not. To keep them within it: {2}."
                    + " See https://mahmoudimus.github.io/MicroProxy/getting-started/docker/#how-much-memory", name,
                    String.valueOf(memory.limit() >> 20), advice);
        } catch (RuntimeException | StackOverflowError e) {
            // (A logger that fails: the proxy serves already.)
        }
    }

    void refused(DownstreamConnectionLimits.Refusal refusal, DownstreamConnectionLimits.Limits limits) {
        refused.increment();
        long now = clock.getAsLong();
        long due = next.get();
        if (due != 0 && now - due < 0) return;
        long after = now + EVERY_NANOS;
        if (!next.compareAndSet(due, after == 0 ? 1 : after)) return;
        LOG.log(Level.WARNING, "{0} refuses clients ({1} since the last such line): {2}", name,
                String.valueOf(refused.sumThenReset()), why(refusal, limits));
    }

    private String why(DownstreamConnectionLimits.Refusal refusal, DownstreamConnectionLimits.Limits limits) {
        return switch (refusal) {
            case GLOBAL -> "all " + limits.global() + " places for connections are taken (raise"
                    + " --global-downstream-max-connections" + (workedOut ? ", or -Xmx and the limit on file descriptors" : "") + ")";
            case PER_CLIENT -> (limits.shared() ? "one client holds its share of the " + limits.global() + " places"
                    : "one client holds " + limits.perClient() + " connections") + " (raise"
                    + " --max-connections-per-client; name an address that many clients share in --shared-client-addresses)";
            case MEMORY -> "the " + (limits.bytes() >> 20) + " MB for clients' connections are in use (raise -Xmx, or"
                    + " --global-downstream-max-connections)";
            case FILES -> "all " + limits.files() + " file descriptors for clients are in use, by their connections and those to"
                    + " servers for them: new clients are closed, and requests that need another connection to a server get 503 (raise"
                    + " the limit on open files, ulimit -n)";
            case PER_CLIENT_FILES -> "one client's connections and those to servers for it hold its share of the " + limits.files()
                    + " file descriptors, " + limits.files() / 4 + " at most: its requests that need another connection to a server get 503 (raise the limit on open files, ulimit -n; name an address that many clients share, a load"
                    + " balancer's say, in --shared-client-addresses)";
            case PER_CLIENT_MEMORY -> "one client's connections hold " + (limits.shared() ? "their share of the "
                    + (limits.bytes() >> 20) : String.valueOf(limits.clientBytes() >> 20)) + " MB for connections (raise -Xmx, or --max-connections-per-client)";
        };
    }
}
