package org.microproxy.starlark;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.management.ManagementFactory;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.Arrays;
import java.util.Map;
import java.util.function.LongSupplier;
import org.junit.jupiter.api.Test;
import org.microproxy.ClientDetails;
import org.microproxy.FlowContext;
import org.microproxy.ScriptCallObserver;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.thirdparty.starlark.eval.Dict;
import org.microproxy.thirdparty.starlark.eval.Mutability;

/**
 * What measuring a hook call costs: a representative hook called bare (no metrics, exchange, observer or
 * budgets: the interpreter's allocation counting alone, which cannot be turned off) and measured (metrics,
 * the exchange's totals, an observer and the default budgets). It prints the ratio; it fails only on a
 * gross regression.
 *
 * <p>The two are timed in rounds, one after the other in each, on the CPU time of the thread, and compared
 * round by round: a machine that other work slows for a while slows both alike. Timed each in one go, a few
 * seconds of load on a shared machine fell on one of them and more than doubled its time.
 */
class ScriptOverheadTest {

    static final String HOOK = """
            ALLOWED = {"GET": True, "POST": True, "PUT": False}

            def on_request(req, ctx):
                path = req["path"]
                parts = path.split("/")
                if not ALLOWED.get(req["method"]):
                    return "deny"
                key = "%s:%s" % (req["method"], parts[1])
                tags = [p.upper() for p in parts if p]
                ctx["tags"] = ",".join(tags)
                if path.startswith("/api/") and len(parts) > 2:
                    ctx["user"] = parts[2]
                ctx["n"] = len(req["headers"])
                return key
            """;

    private static final int CALLS = 100_000;

    private static final Dict<Object, Object> REQUEST = Dict.builder()
            .put("path", "/api/alice/items/42").put("method", "GET")
            .put("headers", Dict.builder().put("host", "example.com").put("accept", "*/*").buildImmutable())
            .buildImmutable();

    private static final int ROUNDS = 21;

    private static Object sink;

    /**
     * How much longer a call of {@code measured} takes than one of {@code bare}: the median of {@code rounds}
     * rounds of {@code calls} calls each, which time one and then the other.
     */
    static double ratio(Runnable bare, Runnable measured, LongSupplier clock, int rounds, int calls) {
        double[] ratios = new double[rounds];
        for (int r = 0; r < rounds; r++) {
            long bareTime = time(bare, clock, calls);
            long measuredTime = time(measured, clock, calls);
            ratios[r] = (double) measuredTime / Math.max(1, bareTime);
        }
        Arrays.sort(ratios);
        return ratios[rounds / 2];
    }

    private static long time(Runnable call, LongSupplier clock, int calls) {
        long start = clock.getAsLong();
        for (int i = 0; i < calls; i++) call.run();
        return clock.getAsLong() - start;
    }

    private static Runnable call(StarlarkScript script, FlowContext flow) {
        return () -> {
            try (Mutability mu = Mutability.create("bench")) {
                sink = script.call(flow, "on_request", mu, REQUEST, Dict.of(mu));
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        };
    }

    @Test
    void loadThatComesAndGoesIsNotOverhead() {
        // The machine becomes 2.5 times as slow halfway through, as the shared one was when the old way of
        // timing measured 7110 ns against 2762 ns bare: then that took the 10% for 175%.
        long[] now = {0};
        // (Between the two timings of a round.)
        long slowFrom = (ROUNDS / 2 * 2100L + 1000) * (CALLS / ROUNDS);
        Runnable bare = () -> now[0] += now[0] >= slowFrom ? 2500 : 1000;
        Runnable measured = () -> now[0] += now[0] >= slowFrom ? 2750 : 1100;
        assertEquals(1.1, ratio(bare, measured, () -> now[0], ROUNDS, CALLS / ROUNDS), 0.01);
        assertTrue(now[0] > 2 * slowFrom, "half the run was slow");
    }

    @Test
    void measuringACallCostsLittle() throws Exception {
        StarlarkScript bare = StarlarkScript.compile(HOOK, "bench.star",
                new StarlarkScript.Limits(10_000_000, Duration.ZERO, Long.MAX_VALUE));
        StarlarkScript measured = StarlarkScript.compile(HOOK, "bench.star", StarlarkScript.Limits.DEFAULT, Map.of(),
                StatsRegistry.create()).withObserver(new ScriptCallObserver() {});
        FlowContext flow = new FlowContext(1, () -> new InetSocketAddress("127.0.0.1", 1), () -> null,
                new ClientDetails());
        Runnable bareCall = call(bare, null);
        Runnable measuredCall = call(measured, flow);
        LongSupplier cpu = ManagementFactory.getThreadMXBean()::getCurrentThreadCpuTime;
        // Warmed up first.
        ratio(bareCall, measuredCall, cpu, ROUNDS, CALLS / ROUNDS);
        double ratio = ratio(bareCall, measuredCall, cpu, ROUNDS, CALLS / ROUNDS);
        long calls = flow.scriptStats().calls();
        System.out.printf("hook call: measured %+.1f%% of bare; %d steps and %d bytes a call%n", 100 * (ratio - 1),
                flow.scriptStats().steps() / calls, flow.scriptStats().allocBytes() / calls);
        assertEquals(2L * ROUNDS * (CALLS / ROUNDS), calls);
        assertTrue(ratio < 2, "measured " + ratio + " times as long as bare");
    }
}
