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
 */
record SocketMemory(long limit, long receive, long send) {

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
        return new SocketMemory(limit(root), most(root.resolve("proc/sys/net/ipv4/tcp_rmem"), RECEIVE),
                most(root.resolve("proc/sys/net/ipv4/tcp_wmem"), SEND));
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

    /** The last of three numbers, or {@code otherwise}. */
    static long most(Path file, long otherwise) {
        // (In one read: for a second one these files have nothing, and Files.readString begins with a single byte.)
        byte[] text = new byte[256];
        try (InputStream in = Files.newInputStream(file)) {
            return Long.parseLong(new String(text, 0, Math.max(0, in.read(text)), StandardCharsets.US_ASCII).strip().split("\\s+")[2]);
        } catch (IOException | RuntimeException e) {
            return otherwise;
        }
    }

    /**
     * {@return what to set, or null if nothing: without a memory limit, or if as many connections as may be open fit}
     * Whoever does what it says gets null the next time.
     *
     * @param heap the JVM's maximum heap, all of which may be in use
     * @param files the most descriptors that clients' connections and those to servers may take, 0 for no limit
     * @param pairs the most connections of clients, and to servers, by other limits; 0 for none
     * @param byHand the limit on clients' connections that was set, which allows twice so many descriptors; 0 for none
     * @param buffers sizes set by hand
     */
    String advice(long heap, long files, long pairs, int byHand, SocketBuffers buffers) {
        if (limit <= 0) return null;
        long room = Math.max(0, limit - heap - BESIDE - (heap > SMALL_HEAP ? heap / 16 : 0));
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
            if (byHand > fit) todo.append("lower --global-downstream-max-connections to ").append(descriptors * 3 / 8).append(", ");
        }
        return todo.append("or give it more memory").toString();
    }

    /**
     * What a client's connection and one to a server hold at most, with all of their buffers full: measured with bodies both
     * ways that went fast at first and then not at all. A little more, as the kernel keeps to a limit only roughly.
     */
    private static long pair(long receive, long send, SocketBuffers own) {
        long sum = size(own.clientReceive(), receive) + size(own.clientSend(), send) + size(own.upstreamReceive(), receive)
                + size(own.upstreamSend(), send);
        return Math.max(1, sum + sum / 16);
    }

    /** A buffer's size: twice what was asked for, as the kernel doubles that for its bookkeeping, or what the kernel makes it. */
    private static long size(int own, long kernels) {
        return own > 0 ? 2L * own : kernels;
    }

    /** The limit on descriptors that leaves {@code pairs} connections of clients and to servers beside what the proxy keeps. */
    private static long descriptors(long pairs) {
        long n = 2 * pairs + Math.min(1024, 2 * pairs / 3);
        long round = n < 1000 ? 10 : 100;
        return n / round * round;
    }
}
