package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.CircuitBreakers;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.MicroProxy;

/** A memory limit of the kernel's counts sockets, which no limit of the proxy does: where one is, it says what to set. */
class SocketMemoryTest {

    private static final long MB = 1 << 20;
    private static final long KB = 1 << 10;
    private static final String SYSCTLS = "set the last number of the sysctl net.ipv4.tcp_rmem to 262144, set the last number of the"
            + " sysctl net.ipv4.tcp_wmem to 262144, ";

    @TempDir
    Path root;

    private void file(String path, String text) throws IOException {
        Path file = root.resolve(path);
        Files.createDirectories(file.getParent());
        Files.writeString(file, text + "\n");
    }

    private long limit() {
        return SocketMemory.read(root).limit();
    }

    @Test
    void theLeastLimitOnTheWayUpCounts() throws Exception {
        assertEquals(new SocketMemory(0, 6 * MB, 4 * MB), SocketMemory.read(root), "not Linux");
        file("proc/sys/net/ipv4/tcp_rmem", "4096\t131072\t262144");
        file("proc/sys/net/ipv4/tcp_wmem", "4096\t16384\t524288");
        file("proc/self/mountinfo", "38 29 0:36 / /sys/fs/cgroup rw,nosuid shared:9 - cgroup2 cgroup2 rw,nsdelegate");
        file("proc/self/cgroup", "0::/a.slice/b.service");
        assertEquals(new SocketMemory(0, 256 * KB, 512 * KB), SocketMemory.read(root), "no files of the cgroup's");
        file("sys/fs/cgroup/a.slice/b.service/memory.max", "max");
        assertEquals(0, limit());
        file("sys/fs/cgroup/a.slice/memory.max", "" + 512 * MB);
        assertEquals(512 * MB, limit());
        file("sys/fs/cgroup/a.slice/b.service/memory.max", "" + 1024 * MB);
        assertEquals(512 * MB, limit());
        file("sys/fs/cgroup/a.slice/b.service/memory.max", "" + 256 * MB);
        assertEquals(256 * MB, limit());
    }

    /** What a container sees: its own cgroup as the root, or a path that leaves the part it can see. */
    @Test
    void aContainersOwnLimitIsAtTheMount() throws Exception {
        file("sys/fs/cgroup/memory.max", "" + 512 * MB);
        file("proc/self/mountinfo", "1090 1089 0:36 / /sys/fs/cgroup ro,nosuid - cgroup2 cgroup rw,nsdelegate");
        for (String path : List.of("/", "/../../other", "/not/there")) {
            file("proc/self/cgroup", "0::" + path);
            assertEquals(512 * MB, limit(), path);
        }
        // (The host's names for cgroups, and only the container's own one mounted.)
        file("proc/self/mountinfo", "36 35 0:30 / /proc rw - proc proc rw\n1090 1089 0:36 /docker/abc /sys/fs/cgroup ro - cgroup2 cgroup rw");
        for (String path : List.of("/docker/abc", "/docker/other", "/docker/abc/../other")) {
            file("proc/self/cgroup", "0::" + path);
            assertEquals(512 * MB, limit(), path);
        }
        file("proc/self/cgroup", "0::/docker/abc/inner");
        file("sys/fs/cgroup/inner/memory.max", "" + 256 * MB);
        assertEquals(256 * MB, limit());
    }

    /** v2 beside v1, elsewhere: it counts if it has the memory. v1 does not count sockets. */
    @Test
    void theOlderCgroupsCountOnlyWhatV2Has() throws Exception {
        file("proc/self/mountinfo", "30 29 0:26 / /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory\n"
                + "31 29 0:27 / /sys/fs/cgroup/unified rw - cgroup2 cgroup2 rw");
        file("proc/self/cgroup", "12:memory:/docker/abc\n0::/docker/abc");
        file("sys/fs/cgroup/memory/docker/abc/memory.limit_in_bytes", "" + 512 * MB);
        assertEquals(0, limit());
        file("sys/fs/cgroup/unified/docker/abc/memory.max", "" + 512 * MB);
        assertEquals(512 * MB, limit());
        file("proc/self/cgroup", "12:memory:/docker/abc");
        assertEquals(0, limit());
    }

    /** The kernel's own files, which are no ordinary ones: they have all of it for the first read, and nothing for a second. */
    @Test
    @EnabledOnOs(OS.LINUX)
    void theKernelsFilesAreReadWhole() throws Exception {
        SocketMemory read = SocketMemory.read(Path.of("/"));
        assertEquals(cat("net/ipv4/tcp_rmem", 2, 6 * MB), read.receive());
        assertEquals(cat("net/ipv4/tcp_wmem", 2, 4 * MB), read.send());
        assertEquals(cat("net/core/rmem_max", 0, Integer.MAX_VALUE), read.receiveCeiling());
        assertEquals(cat("net/core/wmem_max", 0, Integer.MAX_VALUE), read.sendCeiling());
    }

    /** What cat reads of it; a container may not have it. */
    private static long cat(String name, int which, long otherwise) throws IOException {
        Path file = Path.of("/proc/sys", name);
        if (!Files.exists(file)) return otherwise;
        Process cat = new ProcessBuilder("cat", file.toString()).start();
        return Long.parseLong(new String(cat.getInputStream().readAllBytes()).strip().split("\\s+")[which]);
    }

    private static final SocketMemory PLAIN = new SocketMemory(512 * MB, 6 * MB, 4 * MB);
    private static final SocketMemory SET = new SocketMemory(512 * MB, 256 * KB, 256 * KB);

    private static String advice(SocketMemory memory, long heap, long files, long pairs) {
        return memory.advice(heap * MB, files, pairs, -1, SocketBuffers.UNSET, null, false, false);
    }

    @Test
    void withoutALimitNothingIsSaid() {
        assertNull(advice(new SocketMemory(0, 6 * MB, 4 * MB), 247, 0, 0));
        assertNull(advice(new SocketMemory(0, 6 * MB, 4 * MB), 8192, 523_264, 0));
    }

    /** The table in docs/getting-started/docker.md, with half of the memory for the heap. */
    @Test
    void theDocumentedSettingsAreTheAdviceAndLessIsNotEnough() {
        long[][] table = {{512, 180}, {1024, 830}, {2048, 1900}, {4096, 4200}};
        for (long[] row : table) {
            String files = "allow at most " + row[1] + " open files (ulimit -n), or give it more memory";
            assertEquals(files, advice(new SocketMemory(row[0] * MB, 256 * KB, 256 * KB), row[0] / 2, 0, 0), row[0] + " MB");
        }
        assertEquals(SYSCTLS + "allow at most 180 open files (ulimit -n), or give it more memory", advice(PLAIN, 256, 523_264, 0));
        assertEquals(SYSCTLS + "or give it more memory", advice(PLAIN, 256, 135, 0));
        assertEquals("set the last number of the sysctl net.ipv4.tcp_wmem to 262144, or give it more memory",
                advice(new SocketMemory(512 * MB, 256 * KB, 4 * MB), 256, 135, 0));
        // (180 descriptors, less the quarter that the proxy keeps; or 70 connections of clients and to the one server.)
        assertNull(advice(SET, 256, 135, 0));
        assertNull(advice(SET, 256, 523_264, 70));
        assertNotNull(advice(SET, 256, 523_264, 75));
    }

    /** Whatever was set before: the advice, followed, ends the warning, and asks for no more than it needs. */
    @Test
    void whoeverFollowsTheAdviceIsNotWarnedAgain() {
        for (long mb = 512; mb <= 65_536; mb += 64) {
            for (int byHand : new int[] {-1, 500, 5000}) {
                SocketMemory now = new SocketMemory(mb * MB, 6 * MB, 4 * MB);
                String advice = now.advice(mb / 2 * MB, 1_000_000_000, 0, byHand, SocketBuffers.UNSET, null, false, false);
                String at = mb + " MB, " + byHand + ": " + advice;
                if (advice.contains("tcp_rmem")) now = new SocketMemory(mb * MB, 256 * KB, 256 * KB);
                long files = Long.parseLong(advice.replaceAll(".*at most (\\d+) open files.*", "$1"));
                int limit = advice.contains("--global") ? Integer.parseInt(advice.replaceAll(".*max-connections to (\\d+).*", "$1"))
                        : byHand;
                long then = DownstreamConnectionLimits.Limits.of(limit, -1, mb / 2 * MB, files, 24 * 1024).files();
                assertNull(now.advice(mb / 2 * MB, then, 0, limit, SocketBuffers.UNSET, null, false, false), at);
                assertNotNull(now.advice(mb / 2 * MB, then * 9 / 8 + 20, 0, -1, SocketBuffers.UNSET, null, false, false), at);
            }
        }
    }

    @Test
    void whereTheHeapLeavesNoRoomMemoryIsWhatIsMissing() {
        assertEquals("it needs more memory than 256 MB, or less heap than 128 MB (-Xmx)",
                advice(new SocketMemory(256 * MB, 256 * KB, 256 * KB), 128, 135, 0));
        assertEquals("it needs more memory than 512 MB, or less heap than 2048 MB (-Xmx)", advice(PLAIN, 2048, 135, 0));
    }

    /** Twice what was asked for is what the kernel keeps. Those that were not set are the kernel's to size. */
    @Test
    void buffersOfAFixedSizeCountAsWhatTheyAre() {
        SocketBuffers fixed = new SocketBuffers(65_536, 65_536, 65_536, 65_536);
        assertEquals("allow at most 380 open files (ulimit -n), or give it more memory", PLAIN.advice(256 * MB, 10_000, 0, -1, fixed, null, false, false));
        assertNull(PLAIN.advice(256 * MB, 280, 0, -1, fixed, null, false, false));
        SocketBuffers three = fixed.withClientSend(0);
        // (3 of 128 KB and one of 4 MB: 15 pairs fit, and 114 with the sysctl.)
        assertEquals(SYSCTLS + "allow at most 300 open files (ulimit -n), or give it more memory", PLAIN.advice(256 * MB, 10_000, 0, -1, three, null, false, false));
        assertNull(SET.advice(256 * MB, 225, 0, -1, three, null, false, false));
        assertNotNull(SET.advice(256 * MB, 225, 0, -1, SocketBuffers.UNSET, null, false, false));
    }

    private static int pairs(Consumer<HttpProxyServerBootstrap> settings) {
        HttpProxyServerBootstrap b = MicroProxy.bootstrap().withPort(0).withGlobalDownstreamMaxConnections(200)
                .withCircuitBreakers(CircuitBreakers.of(CircuitBreakers.Thresholds.parse("max_connections=250")));
        settings.accept(b);
        HttpProxyServer server = b.start();
        try {
            return ((DefaultHttpProxyServer) server).pairs();
        } finally {
            server.abort();
        }
    }

    /** A breaker holds for each server: two of them have twice its connections. */
    @Test
    void aBreakerIsALimitOnlyForTheOneServerThatIsKnown() {
        assertEquals(250, pairs(b -> b.withReverseProxy("http://origin.test")));
        assertEquals(0, pairs(b -> { }), "clients choose the servers");
        assertEquals(0, pairs(b -> b.withReverseProxy("http://origin.test").withGlobalDownstreamMaxConnections(0)));
        assertEquals(0, pairs(b -> b.withReverseProxy("http://origin.test").withCircuitBreakers(CircuitBreakers.defaults()
                .forHost("origin.test:80", CircuitBreakers.Thresholds.unlimited()))));
        assertEquals(0, pairs(b -> b.withReverseProxy("http://origin.test").withCircuitBreakers(CircuitBreakers.unlimited())));
    }

    @Test
    void theWholeHeapCounts() {
        assertTrue(DefaultHttpProxyServer.maxHeap() >= Runtime.getRuntime().maxMemory());
    }

    private static List<LogRecord> logged(boolean fails, Consumer<LimitLog> log) {
        List<LogRecord> logged = new CopyOnWriteArrayList<>();
        Handler handler = new Handler() {
            @Override
            public void publish(LogRecord record) {
                logged.add(record);
                if (fails) throw new IllegalStateException("no log today");
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        Logger logger = Logger.getLogger(LimitLog.class.getName());
        logger.addHandler(handler);
        try {
            log.accept(new LimitLog("test", true));
        } finally {
            logger.removeHandler(handler);
        }
        return logged;
    }

    /** Once for what is the same: a clone with other limits may need something else. */
    @Test
    void theLineNamesTheLimitAndWhatToDoOnce() {
        Set<String> told = new HashSet<>();
        assertEquals(List.of(), logged(false, l -> l.sockets(PLAIN, null, told)));
        List<LogRecord> logged = logged(false, l -> {
            l.sockets(PLAIN, "do this", told);
            l.sockets(PLAIN, "do this", told);
        });
        assertEquals(1, logged.size());
        String line = new java.util.logging.SimpleFormatter().formatMessage(logged.get(0));
        assertEquals(java.util.logging.Level.WARNING, logged.get(0).getLevel());
        assertTrue(line.contains("512 MB") && line.contains(": do this."), line);
        assertFalse(line.contains("\n"), line);
        assertEquals(1, logged(false, l -> l.sockets(PLAIN, "do that", told)).size());
    }

    /** A breaker that lets more connections be, or a way to more servers: said as it comes, and once. */
    @Test
    void aReloadThatLetsMoreConnectionsBeIsSaid() {
        HttpProxyServer server = MicroProxy.bootstrap().withPort(0).withGlobalDownstreamMaxConnections(20)
                .withReverseProxy("http://origin.test").withCircuitBreakers(breaker(20)).start();
        try {
            long heap = DefaultHttpProxyServer.maxHeap();
            // (Room for about a hundred pairs with buffers of 20 MB.)
            ((DefaultHttpProxyServer) server).socketMemory = new SocketMemory(heap + heap / 16 + 180 * MB + 2200 * MB, 6 * MB, 4 * MB);
            assertEquals(List.of(), logged(false, l -> server.reload(b -> b.withCircuitBreakers(breaker(30)))));
            assertEquals(1, logged(false, l -> server.reload(b -> b.withCircuitBreakers(breaker(300)))).size());
            assertEquals(List.of(), logged(false, l -> server.reload(b -> b.withAllowTrace(true))));
            assertEquals(List.of(), logged(false, l -> {
                server.reload(b -> b.withCircuitBreakers(breaker(30)));
                server.reload(b -> b.withCircuitBreakers(breaker(300)));
            }));
        } finally {
            server.abort();
        }
    }

    private static CircuitBreakers breaker(int connections) {
        return CircuitBreakers.of(CircuitBreakers.Thresholds.parse("max_connections=" + connections));
    }

    @Test
    void aLoggerThatFailsKeepsNoProxyFromStarting() {
        assertEquals(1, logged(true, l -> l.sockets(PLAIN, "do this", new HashSet<>())).size());
    }
}
