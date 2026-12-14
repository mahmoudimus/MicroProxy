package org.microproxy.starlark;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.microproxy.FlowContext;
import org.microproxy.ScriptCallObserver;
import org.microproxy.starlark.stdlib.StdlibEval;
import org.microproxy.thirdparty.starlark.eval.EvalException;
import org.microproxy.thirdparty.starlark.eval.Mutability;
import org.microproxy.thirdparty.starlark.eval.StarlarkInt;
import org.microproxy.thirdparty.starlark.eval.StarlarkThread;

/**
 * Many Java threads evaluate scripts that use the same loaded library modules (each loaded once
 * per process and shared, frozen) and the same frozen script globals at once. Each evaluation must
 * see only its own work: its own StopIteration stack, struct and property callbacks counted in its
 * own steps, its own multidict versions, its own regex matches; and no evaluation stays current on
 * a pooled Java thread afterwards.
 */
class SharedModuleConcurrencyTest {

    private static final int THREADS = 8;
    private static final int ROUNDS = 40;

    /** One script shared by every thread; its frozen globals are shared as a library's are. */
    private static final String SHARED = """
            load("@stdlib//larky", "larky")
            load("@stdlib//re", "re")
            load("@vendor//multidict", "multidict")

            PATTERN = re.compile(r"(\\w+)-(\\d+)")

            def _spin(n):
                total = 0
                for i in range(n):
                    total += i
                return total

            def _work():
                return _spin(200)

            S = larky.mutablestruct(
                work = larky.property(_work),
                __eq__ = lambda other: True,
                __hash__ = lambda: 1,
                __repr__ = lambda: "S!",
                __bool__ = lambda: False,
                __len__ = lambda: 3,
            )
            S2 = larky.struct(__eq__ = lambda other: True, __hash__ = lambda: 1)
            S3 = larky.struct(__eq__ = lambda other: True, __hash__ = lambda: 1)

            def hook(tag, n):
                # struct and property callbacks on a frozen, shared struct
                work = S.work
                same = {S2: 1}[S3]
                text = repr([S])
                falsy = bool(S)
                # a shared library module: multidict's version counter and struct methods
                md = multidict.CIMultiDict()
                md.add("x-tag", tag)
                for i in range(n):
                    md.add("x-n", str(i))
                version = multidict.getversion(md)
                # a shared compiled pattern
                m = PATTERN.match("%s-%d" % (tag, n))
                return [work, same, text, falsy, len(md.getall("x-n", [])), md.getone("X-TAG"),
                        m.group(1), m.group(2), version]
            """;

    @Test
    void scriptsSharingLoadedModulesSeeOnlyTheirOwnWork() throws Exception {
        Map<String, Long> stepsByThread = new ConcurrentHashMap<>();
        StarlarkScript script = StarlarkScript.compile(SHARED, "shared.star", StarlarkScript.Limits.DEFAULT, Map.of())
                .withObserver(new ScriptCallObserver() {
                    @Override
                    public void onCallEnd(Object token, String hook, String scriptName, FlowContext flow, long steps,
                            long allocBytes, long nanos, String budgetExceeded, Throwable error) {
                        stepsByThread.put(Thread.currentThread().getName(), steps);
                    }
                });

        // The steps one call takes on its own: callbacks that ran on another thread would not count.
        long[] expectedSteps = new long[4];
        for (int n = 0; n < expectedSteps.length; n++) {
            try (Mutability mu = Mutability.create("baseline")) {
                script.call("hook", mu, "tag", StarlarkInt.of(n));
            }
            expectedSteps[n] = stepsByThread.get(Thread.currentThread().getName());
        }

        ExecutorService pool = Executors.newFixedThreadPool(THREADS);
        CountDownLatch start = new CountDownLatch(1);
        try {
            List<Future<?>> futures = new ArrayList<>();
            for (int t = 0; t < THREADS; t++) {
                int id = t;
                futures.add(pool.submit(() -> {
                    start.await();
                    for (int round = 0; round < ROUNDS; round++) {
                        int n = (id + round) % expectedSteps.length;
                        String tag = "t" + id + "r" + round;
                        Object result;
                        try (Mutability mu = Mutability.create("call")) {
                            result = script.call("hook", mu, tag, StarlarkInt.of(n));
                        }
                        List<?> r = (List<?>) result;
                        assertEquals(StarlarkInt.of(19_900), r.get(0), tag);
                        assertEquals(StarlarkInt.of(1), r.get(1), tag);
                        assertEquals("[S!]", r.get(2), tag);
                        assertEquals(Boolean.FALSE, r.get(3), tag);
                        assertEquals(StarlarkInt.of(n), r.get(4), tag);
                        assertEquals(tag, r.get(5), tag);
                        assertEquals(tag, r.get(6), tag);
                        assertEquals(String.valueOf(n), r.get(7), tag);
                        assertEquals(expectedSteps[n], stepsByThread.get(Thread.currentThread().getName()), tag);
                        assertNull(StarlarkThread.current(), tag);
                        // the truth of a shared struct, read by the host after the call
                        assertFalse(script.truth(script.global("S")), tag);
                        assertNull(StarlarkThread.current(), tag);
                    }
                    return null;
                }));
            }
            start.countDown();
            for (Future<?> f : futures) {
                f.get(2, TimeUnit.MINUTES);
            }
        } finally {
            pool.shutdownNow();
        }
    }

    /** multidict's version counter is shared by every script that loads the module. */
    @Test
    void multidictVersionsStayDistinctAcrossConcurrentScripts() throws Exception {
        StarlarkScript script = StarlarkScript.compile("""
                load("@vendor//multidict", "multidict")

                def versions(n):
                    out = []
                    for i in range(n):
                        md = multidict.MultiDict()
                        md.add("k", str(i))
                        out.append(multidict.getversion(md))
                    return out
                """, "versions.star", StarlarkScript.Limits.DEFAULT, Map.of());
        int perCall = 50;
        Map<Object, Boolean> seen = new ConcurrentHashMap<>();
        ExecutorService pool = Executors.newFixedThreadPool(THREADS);
        CountDownLatch start = new CountDownLatch(1);
        try {
            List<Future<?>> futures = new ArrayList<>();
            for (int t = 0; t < THREADS; t++) {
                futures.add(pool.submit(() -> {
                    start.await();
                    for (int round = 0; round < 10; round++) {
                        try (Mutability mu = Mutability.create("call")) {
                            for (Object v : (List<?>) script.call("versions", mu, StarlarkInt.of(perCall))) {
                                assertNull(seen.put(v, Boolean.TRUE), "version " + v + " handed out twice");
                            }
                        }
                    }
                    return null;
                }));
            }
            start.countDown();
            for (Future<?> f : futures) {
                f.get(2, TimeUnit.MINUTES);
            }
        } finally {
            pool.shutdownNow();
        }
        assertTrue(seen.size() >= THREADS * 10 * perCall, "versions: " + seen.size());
    }

    /**
     * Uncaught StopIterations raised at the same time in many evaluations each report their own
     * function and line (one shared exception would carry the first evaluation's stack).
     */
    @Test
    void concurrentStopIterationsReportTheirOwnStacks() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(THREADS);
        CountDownLatch start = new CountDownLatch(1);
        try {
            List<Future<?>> futures = new ArrayList<>();
            for (int t = 0; t < THREADS; t++) {
                int id = t;
                futures.add(pool.submit(() -> {
                    start.await();
                    for (int round = 0; round < ROUNDS; round++) {
                        String fn = "tenant_" + id + "_round_" + round;
                        String padding = "\n".repeat(id);
                        String source = padding + "def " + fn + "():\n    return next(iter([]))\n" + fn + "()\n";
                        EvalException e = stopIteration(source);
                        String stack = e.getMessageWithStack();
                        assertTrue(stack.contains(fn), stack);
                        assertTrue(stack.contains("line " + (id + 2) + ", column 16"), stack);
                        for (int other = 0; other < THREADS; other++) {
                            if (other != id) assertFalse(stack.contains("tenant_" + other + "_"), stack);
                        }
                        assertNull(StarlarkThread.current(), fn);
                    }
                    return null;
                }));
            }
            start.countDown();
            for (Future<?> f : futures) {
                f.get(2, TimeUnit.MINUTES);
            }
        } finally {
            pool.shutdownNow();
        }
    }

    private static EvalException stopIteration(String source) {
        try {
            StdlibEval.exec("main.star", source);
        } catch (Throwable t) {
            for (Throwable c = t; c != null; c = c.getCause()) {
                if (c instanceof EvalException e && "StopIteration".equals(e.getMessage())) return e;
            }
            throw new AssertionError("no StopIteration in the cause chain of " + t, t);
        }
        throw new AssertionError("expected a StopIteration");
    }
}
