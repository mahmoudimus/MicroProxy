package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/** A process that lost a thread it cannot do without to a lack of memory ends, instead of looking alive. */
class LauncherOutOfMemoryTest {

    private final ByteArrayOutputStream err = new ByteArrayOutputStream();
    private final List<Integer> halted = new ArrayList<>();

    private void uncaught(Thread t, Throwable e) {
        new Launcher.LastResort(new PrintStream(err, true), err, halted::add).uncaughtException(t, e);
    }

    @Test
    void aThreadTheProcessNeedsEndsItWithoutMemory() {
        uncaught(new Thread(new ThreadGroup("InnocuousThreadGroup"), () -> { }, "Read-Poller"), new OutOfMemoryError("Java heap space"));
        assertEquals(List.of(Launcher.EXIT_OUT_OF_MEMORY), halted);
        assertTrue(err.toString().contains("out of memory"), err.toString());
        assertEquals(1, err.toString().lines().count(), err.toString());
    }

    /**
     * The JDK's threads are where they are looked for: those that wake virtual threads. The
     * JDK starts each when it is first used, so virtual threads here wait in every way that needs one.
     */
    @Test
    void theJdksThreadsForVirtualOnesAreKnown() throws Exception {
        // The common pool's scheduler of JDK 25 is there too, whichever tests ran before. Nothing in the proxy needs it.
        java.util.function.Predicate<Thread> commonPools = t -> t.getName().equals("ForkJoinPool.commonPool-delayScheduler");
        new java.util.concurrent.CompletableFuture<Void>().completeOnTimeout(null, 1, java.util.concurrent.TimeUnit.MILLISECONDS).join();
        if (Runtime.version().feature() >= 25) {
            assertEquals(List.of(false), threads().stream().filter(commonPools).map(Launcher.LastResort::needed).toList());
        }
        Object lock = new Object();
        List<Thread> waiting = new ArrayList<>();
        try (java.net.ServerSocket server = new java.net.ServerSocket(0)) {
            waiting.add(Thread.ofVirtual().start(() -> {
                while (!Thread.currentThread().isInterrupted()) java.util.concurrent.locks.LockSupport.parkNanos(60_000_000_000L);
            }));
            waiting.add(Thread.ofVirtual().start(() -> {
                try {
                    server.accept();
                } catch (java.io.IOException e) {
                    // interrupted below
                }
            }));
            synchronized (lock) {
                waiting.add(Thread.ofVirtual().start(() -> {
                    synchronized (lock) {
                        lock.notifyAll();
                    }
                }));
                known("waits for sockets", t -> t.getName().contains("Poller"));
                // (JDK 25 has the pool's own scheduler instead of the unparker.)
                known("wakes them in time", t -> t.getName().startsWith("VirtualThread-unparker")
                        || t.getName().endsWith("-delayScheduler") && !commonPools.test(t));
                // (Before JDK 24 a virtual thread that waits for a monitor keeps its carrier.)
                if (Runtime.version().feature() >= 24) {
                    known("wakes them for a monitor", t -> t.getName().equals("VirtualThread-unblocker"));
                }
            }
        } finally {
            for (Thread t : waiting) t.interrupt();
            for (Thread t : waiting) t.join();
        }
    }

    /** Waits until the JVM has threads of a kind, told by class and name, and says that each is needed. */
    private static void known(String what, java.util.function.Predicate<Thread> kind) throws Exception {
        TestSupport.eventually("a thread that " + what, () -> threads().stream().anyMatch(kind));
        for (Thread t : threads()) {
            // (An idle one may end meanwhile, and has no group then.)
            if (kind.test(t)) assertTrue(Launcher.LastResort.needed(t) || !t.isAlive(), t + " in " + t.getThreadGroup());
        }
    }

    private static List<Thread> threads() {
        ThreadGroup root = Thread.currentThread().getThreadGroup();
        while (root.getParent() != null) root = root.getParent();
        Thread[] all = new Thread[root.activeCount() + 100];
        return java.util.Arrays.asList(java.util.Arrays.copyOf(all, root.enumerate(all, true)));
    }

    @Test
    void itEndsEvenWhenTheMessageCannotBeWritten() {
        for (Throwable fails : List.of(new OutOfMemoryError("Java heap space"), new java.io.IOException("Broken pipe"))) {
            halted.clear();
            java.io.OutputStream none = new java.io.OutputStream() {
                @Override
                public void write(int b) {}

                @Override
                public void write(byte[] line, int off, int len) throws java.io.IOException {
                    if (len == 0) return; // not at the end yet
                    if (fails instanceof java.io.IOException e) throw e;
                    throw (Error) fails;
                }
            };
            new Launcher.LastResort(new PrintStream(err), none, halted::add).uncaughtException(
                    Thread.ofPlatform().name("HTTP-Dispatcher").unstarted(() -> { }), new OutOfMemoryError("Java heap space"));
            assertEquals(List.of(Launcher.EXIT_OUT_OF_MEMORY), halted);
        }
    }

    /**
     * What runs for the first time when memory is gone must not need any. The first use of a constant makes its
     * String, so only a process that has none left, and has not been here before, shows it.
     */
    @Test
    void aProcessWithoutAnyMemoryLeftEnds() throws Exception {
        Process p = new ProcessBuilder(java.nio.file.Path.of(System.getProperty("java.home"), "bin", "java").toString(), "-Xmx32m",
                "-XX:+UseSerialGC", "-cp", System.getProperty("java.class.path"), OutOfMemoryMain.class.getName(), "HTTP-Dispatcher")
                .redirectErrorStream(true).start();
        String said = new String(p.getInputStream().readAllBytes());
        assertEquals(Launcher.EXIT_OUT_OF_MEMORY, p.waitFor(), said);
        assertTrue(said.contains("microproxy: out of memory"), said);
    }

    /** A client's connection runs on a virtual thread: it alone ends. */
    @Test
    void aConnectionWithoutMemoryAndAnyOtherExceptionDoNot() {
        uncaught(Thread.ofVirtual().name("conn-1").unstarted(() -> { }), new OutOfMemoryError("Java heap space"));
        uncaught(Thread.ofPlatform().name("proxy-admin-dump-0").unstarted(() -> { }), new OutOfMemoryError("Requested array size exceeds VM limit"));
        uncaught(Thread.ofPlatform().name("some-thread").unstarted(() -> { }), new IllegalStateException("a bug"));
        // (A bug in a thread that is needed is no lack of memory: the JDK's handler would not end the process either.)
        uncaught(Thread.ofPlatform().name("HTTP-Dispatcher").unstarted(() -> { }), new IllegalStateException("another bug"));
        assertEquals(List.of(), halted);
        assertTrue(err.toString().contains("Exception in thread \"some-thread\" java.lang.IllegalStateException: a bug"),
                err.toString());
    }
}
