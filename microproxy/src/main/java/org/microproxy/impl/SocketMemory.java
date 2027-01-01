package org.microproxy.impl;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * What a memory limit of the kernel's (a container's, or a service's: a cgroup's) means for a proxy: it counts
 * the buffers of the proxy's sockets, and the kernel ends the process that passes it. {@link
 * DownstreamConnectionLimits} counts the proxy's own memory, and that half the heap; the kernel sizes the
 * buffers itself, and lets them grow with the bytes that go through a connection.
 *
 * <p>Only cgroup v2 counts sockets. Where v1 has the memory still, there is no limit as far as this goes.
 *
 * @param limit the least memory limit the process is under, or 0 for none
 * @param receive how large the kernel makes a receive buffer at most ({@code net.ipv4.tcp_rmem})
 * @param send how large it makes a send buffer at most ({@code net.ipv4.tcp_wmem})
 * @param receiveCeiling the most that a program may ask for ({@code net.core.rmem_max}), however much it asks for
 * @param sendCeiling the same for sending ({@code net.core.wmem_max})
 */
record SocketMemory(long limit, long receive, long send, long receiveCeiling, long sendCeiling) {

    SocketMemory(long limit, long receive, long send) {
        this(limit, receive, send, Integer.MAX_VALUE, Integer.MAX_VALUE);
    }

    private static final long MB = 1 << 20;
    /** What Linux has for {@link #receive} and {@link #send} on a machine with some memory. */
    private static final long RECEIVE = 6 * MB;
    private static final long SEND = 4 * MB;
    /** What {@link #advice} says to set both to. */
    static final int ADVISED = 256 * 1024;
    /**
     * Beside the heap: the JVM's own memory, measured at 80 to 95 MB with a heap of up to 600 MB, and at 135 with TLS and
     * HTTP/3; and the image's health check, a JVM of 40 MB for a moment.
     */
    private static final long BESIDE = 180 * MB;
    /** With a larger heap than this the JVM takes another collector, which keeps books on it: 1/16 of it at most. */
    private static final long SMALL_HEAP = 768 * MB;
    /** With room for no more pairs than this it is memory that is missing, or smaller buffers. */
    private static final int FEWEST = 50;

    /** {@return what holds for this process} Nothing, where it cannot be read: only Linux has these files. */
    static SocketMemory ofProcess() {
        return read(Path.of("/"));
    }

    /** As {@link #ofProcess}, with the machine's files under {@code root}. */
    static SocketMemory read(Path root) {
        return new SocketMemory(limit(root), last(root.resolve("proc/sys/net/ipv4/tcp_rmem"), RECEIVE),
                last(root.resolve("proc/sys/net/ipv4/tcp_wmem"), SEND),
                // (A container may not see these: then what is asked for counts, and may be less in truth.)
                last(root.resolve("proc/sys/net/core/rmem_max"), Integer.MAX_VALUE), last(root.resolve("proc/sys/net/core/wmem_max"), Integer.MAX_VALUE));
    }

    /** The least {@code memory.max} from the process's cgroup up to the top of what it can see, or 0. */
    private static long limit(Path root) {
        long least = Long.MAX_VALUE;
        try {
            Path mount = null;
            String top = null;
            // (36 35 98:0 <what of the file system is there> <where it is> <options> ... - <type> <source> <options>)
            for (String line : Files.readAllLines(root.resolve("proc/self/mountinfo"))) {
                String[] f = line.split(" ");
                if (!line.contains(" - cgroup2 ") || f.length < 5) continue;
                top = f[3];
                mount = root.resolve(f[4].substring(1));
                break;
            }
            if (mount == null) return 0;
            for (String line : Files.readAllLines(root.resolve("proc/self/cgroup"))) {
                if (!line.startsWith("0::/")) continue;
                // (What is above the part that is mounted cannot be seen, and nor can the process's own if it is elsewhere.)
                Path of = Path.of(top);
                Path path = Path.of(line.substring(3));
                Path group = path.startsWith(of) ? mount.resolve(of.relativize(path)).normalize() : mount;
                if (!group.startsWith(mount)) group = mount;
                for (; group.startsWith(mount); group = group.getParent()) {
                    least = Math.min(least, max(group.resolve("memory.max")));
                }
            }
        } catch (IOException | RuntimeException e) {
            // not Linux, or not for us to read
        }
        return least == Long.MAX_VALUE ? 0 : least;
    }

    private static long max(Path file) {
        try {
            return Long.parseLong(Files.readString(file).strip());
        } catch (IOException | RuntimeException e) {
            return Long.MAX_VALUE; // "max", or there is none
        }
    }

    /** The last of the numbers in a file of the kernel's settings, or {@code otherwise} if there is none to read. */
    private static long last(Path file, long otherwise) {
        // (In one read: for a second one these files have nothing, and Files.readString begins with a single byte.)
        byte[] text = new byte[256];
        try (InputStream in = Files.newInputStream(file)) {
            String[] numbers = new String(text, 0, Math.max(0, in.read(text)), StandardCharsets.US_ASCII).strip().split("\\s+");
            return Long.parseLong(numbers[numbers.length - 1]);
        } catch (IOException | RuntimeException e) {
            return otherwise;
        }
    }

    /**
     * What {@link SocketMemory#fit} makes of a memory limit.
     *
     * @param buffers sizes for the sockets
     * @param pairs how many clients' connections may be open, with as many to servers
     * @param enough whether they fit: {@link #FEWEST_PLACES} there are in any case
     */
    record Fit(SocketBuffers buffers, long pairs, boolean enough) {

        /**
         * How many of the {@link #pairs} may be handed out: a request that had a connection, as for a retry, may have one of a
         * sixteenth more, 256 at most ({@link DownstreamConnectionLimits.Permit#server}). With {@code agents} there are places
         * of their own for them, an eighth of all sockets besides.
         */
        long places(boolean agents) {
            long all = agents ? pairs * 8 / 9 : pairs;
            return Math.max(all * 16 / 17, all - 128);
        }

        /** The limit on descriptors by which so many are worked out, or {@code process}, what the process has, if that is less. */
        long descriptors(long process, boolean agents) {
            long sockets = 2 * places(agents);
            // (What the limits keep of it for the proxy itself is a quarter, 1,024 at most.)
            long mine = sockets + Math.min(1024, sockets / 3);
            return process > 0 ? Math.min(process, mine) : mine;
        }
    }

    /** As few connections as any proxy takes, though they may not fit. */
    private static final int FEWEST_PLACES = 16;

    /**
     * {@return what keeps the sockets within the memory limit, or null without one} A size that was set by hand stands, 0 too,
     * which leaves it to the kernel; and so does the kernel's where that is no larger.
     *
     * @param heap the JVM's maximum heap, all of which may be in use
     * @param own sizes set by hand
     */
    Fit fit(long heap, SocketBuffers own) {
        if (limit <= 0) return null;
        // (The kernel doubles what it is asked for.)
        SocketBuffers all = own.orElse(receive > ADVISED ? ADVISED / 2 : 0, send > ADVISED ? ADVISED / 2 : 0);
        long pairs = room(heap) / pair(receive, send, all);
        return new Fit(all, Math.max(FEWEST_PLACES, pairs), pairs >= FEWEST_PLACES);
    }

    /** What is left for sockets beside {@code heap} and what the JVM takes besides. */
    private long room(long heap) {
        return Math.max(0, limit - heap - BESIDE - (heap > SMALL_HEAP ? heap / 16 : 0));
    }

    /**
     * {@return what to set, or null if nothing: without a memory limit, or if as many connections as may be open fit}
     * Whoever does what it says gets null the next time.
     *
     * @param heap the JVM's maximum heap, all of which may be in use
     * @param files the most descriptors that clients' connections and those to servers may take, 0 for no limit
     * @param pairs the most connections of clients, and to servers, by other limits; 0 for none
     * @param byHand the limit on clients' connections that was set, which allows twice so many descriptors; 0 for none at
     *     all, which nothing else bounds then; -1 if it was not set
     * @param buffers the sizes in use that are not the kernel's
     * @param chosen what the proxy works with, if it was told to see to it itself ({@link #fit}), or else null
     * @param mayFit whether it could be told to
     * @param agents whether agents connect to it
     */
    String advice(long heap, long files, long pairs, int byHand, SocketBuffers buffers, Fit chosen, boolean mayFit, boolean agents) {
        if (limit <= 0) return null;
        if (chosen != null) {
            // (What it works out itself fits.)
            String lower = connections(byHand, chosen.places(agents), chosen.places(agents), ", or give it more memory");
            return lower.isEmpty() ? null : lower;
        }
        long room = room(heap);
        long fit = room / pair(receive, send, buffers);
        long most = Math.min(files > 0 ? files / 2 : Long.MAX_VALUE, pairs > 0 ? pairs : Long.MAX_VALUE);
        if (most <= fit) return null;
        StringBuilder todo = new StringBuilder();
        if (fit < FEWEST) {
            fit = room / pair(Math.min(receive, ADVISED), Math.min(send, ADVISED), buffers);
            if (fit < FEWEST) return "it needs more memory than " + limit / MB + " MB, or less heap than " + heap / MB + " MB (-Xmx)";
            if (receive > ADVISED) todo.append("set the last number of the sysctl net.ipv4.tcp_rmem to ").append(ADVISED).append(", ");
            if (send > ADVISED) todo.append("set the last number of the sysctl net.ipv4.tcp_wmem to ").append(ADVISED).append(", ");
        }
        if (most > fit) {
            long descriptors = descriptors(fit);
            todo.append("allow at most ").append(descriptors).append(" open files (ulimit -n), ");
            todo.append(connections(byHand, fit, descriptors * 3 / 8, ", "));
        }
        todo.append("or give it more memory");
        if (!mayFit) return todo.toString();
        long places = fit(heap, buffers).places(agents);
        // (A relay that has agents works out how many of them there may be, too.)
        String limit = agents && byHand > 0 ? "leave out --global-downstream-max-connections" : connections(byHand, places, places, "");
        return "start it with --fit-memory-limit" + (limit.isEmpty() ? "" : " and " + limit) + ", or " + todo;
    }

    /** What to do about a limit on clients' connections that was set by hand, of which {@code fit} do; nothing if it is no larger. */
    private static String connections(int byHand, long fit, long to, String then) {
        if (byHand == 0) return "leave out --global-downstream-max-connections 0" + then;
        return byHand > fit ? "lower --global-downstream-max-connections to " + to + then : "";
    }

    /**
     * What two connections hold at most with all of their buffers full: a client's and one to a server, or two to servers, as
     * one client's requests may have several of those. Measured with bodies both ways that went fast at first and then not
     * at all. A little more, as the kernel keeps to a limit only roughly.
     */
    private long pair(long receive, long send, SocketBuffers own) {
        long client = size(own.clientReceive(), receiveCeiling, 2304, receive) + size(own.clientSend(), sendCeiling, 4608, send);
        long server = size(own.upstreamReceive(), receiveCeiling, 2304, receive) + size(own.upstreamSend(), sendCeiling, 4608, send);
        long two = Math.max(client, server) + server;
        return two + two / 16;
    }

    /** {@return the sizes in KB that the kernel gives sockets with {@code own}, in order} */
    java.util.SortedSet<Long> sizes(SocketBuffers own) {
        return new java.util.TreeSet<>(java.util.List.of(size(own.clientReceive(), receiveCeiling, 2304, receive) >> 10,
                size(own.clientSend(), sendCeiling, 4608, send) >> 10, size(own.upstreamReceive(), receiveCeiling, 2304, receive) >> 10,
                size(own.upstreamSend(), sendCeiling, 4608, send) >> 10).stream().distinct().toList());
    }

    /**
     * A buffer's size: what was asked for, or {@code ceiling} if that is less, doubled by the kernel for its bookkeeping, and
     * no less than {@code least}; or what the kernel makes it.
     */
    private static long size(int own, long ceiling, int least, long kernels) {
        return own > 0 ? Math.max(least, 2 * Math.min(own, ceiling)) : kernels;
    }

    /** The limit on descriptors that leaves {@code pairs} connections of clients and to servers beside what the proxy keeps. */
    private static long descriptors(long pairs) {
        long n = 2 * pairs + Math.min(1024, 2 * pairs / 3);
        long round = n < 1000 ? 10 : 100;
        return n / round * round;
    }
}
