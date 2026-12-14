package org.microproxy.starlark;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.microproxy.FlowContext;
import org.microproxy.ScriptCallObserver;
import org.microproxy.thirdparty.starlark.eval.EvalException;
import org.microproxy.thirdparty.starlark.eval.Mutability;

/**
 * The native libraries of starlarky 1.4.1 (the multidict of {@code @vendor//multidict} and
 * {@code urllib.request.Request}) loop in Java, so they charge the calling evaluation's step budget
 * for the entries they visit (through {@code StarlarkThread.chargeSteps}) and its allocation budget
 * for the entries they keep; a call that runs out of either reports that budget, as one that runs
 * out in the interpreter does.
 */
class NativeLibraryBudgetTest {

    /** How a call ended. */
    private record End(long steps, String budget, Throwable error) {}

    private static End call(String source, StarlarkScript.Limits limits, String function) throws Exception {
        End[] end = new End[1];
        StarlarkScript script = StarlarkScript.compile(source, "native_budget.star", limits, Map.of())
                .withObserver(new ScriptCallObserver() {
                    @Override
                    public void onCallEnd(Object token, String hook, String scriptName, FlowContext flow, long steps,
                            long allocBytes, long nanos, String budgetExceeded, Throwable error) {
                        end[0] = new End(steps, budgetExceeded, error);
                    }
                });
        try (Mutability mu = Mutability.create("test")) {
            script.call(function, mu);
        } catch (EvalException e) {
            // the observer has it
        }
        assertNotNull(end[0]);
        return end[0];
    }

    private static long lookupSteps(int size, int lookups) throws Exception {
        String src = String.join("\n",
                "load('@vendor//multidict', 'CIMultiDict')",
                "D = CIMultiDict([('k%d' % i, 'v') for i in range(" + size + ")])",
                "def lookups():",
                "    for _ in range(" + lookups + "):",
                "        x = 'missing' in D",
                "");
        End end = call(src, StarlarkScript.Limits.DEFAULT, "lookups");
        assertEquals(null, end.error());
        return end.steps();
    }

    /** Ported from starlarky's LarkyMultiDictStepsTest. */
    @Test
    void lookupsChargeOneStepPerEntryVisited() throws Exception {
        long small = lookupSteps(10, 100);
        long large = lookupSteps(1010, 100);
        // 100 lookups that each visit 1,000 more entries
        long extra = large - small;
        assertTrue(extra >= 100 * 1000, "extra steps: " + extra);
    }

    @Test
    void aMultidictLoopPastTheStepLimitReportsSteps() throws Exception {
        // The pairs list is one step to make; the multidict charges a step per entry it adds.
        End end = call("""
                load("@vendor//multidict", "MultiDict")
                D = MultiDict([("k", "v")] * 100000)

                def f():
                    D.getall("missing", None)
                    D.getall("missing", None)
                """, new StarlarkScript.Limits(150_000, Duration.ofSeconds(30)), "f");
        assertNotNull(end.error());
        assertEquals("steps", end.budget(), String.valueOf(end.error()));
        assertTrue(end.error().getMessage().contains("too many steps"), end.error().getMessage());
        assertEquals(150_000, end.steps());
    }

    @Test
    void aRequestsHeaderLoopPastTheStepLimitReportsSteps() throws Exception {
        End end = call("""
                load("@stdlib//urllib/request", "Request")
                H = dict(zip(range(100000), range(100000)))

                def f():
                    Request("http://example.com/", headers=H)
                """, new StarlarkScript.Limits(50_000, Duration.ofSeconds(30)), "f");
        assertNotNull(end.error());
        assertEquals("steps", end.budget(), String.valueOf(end.error()));
        assertEquals(50_000, end.steps());
    }

    @Test
    void multidictEntriesCountAgainstTheMemoryBudget() throws Exception {
        // 1.6 MB of pairs list at the top level; the call's 200,000 native entries are well past 4 MB.
        End end = call("""
                load("@vendor//multidict", "MultiDict")
                PAIRS = [("k", "v")] * 200000

                def f():
                    md = MultiDict()
                    md.extend(PAIRS)
                """, new StarlarkScript.Limits(10_000_000, Duration.ofSeconds(30), 4 << 20), "f");
        assertNotNull(end.error());
        assertEquals("memory", end.budget(), String.valueOf(end.error()));
    }
    @Test
    void updatingFromAnotherMultidictCountsTheSlotsItTakes() throws Exception {
        // update() from a multidict shares that multidict's entries, so the slots are all it makes:
        // 100 updates of 10,000 slots are about 8 MB.
        End end = call("""
                load("@vendor//multidict", "MultiDict")
                BIG = MultiDict([("k", "v")] * 10000)

                def f():
                    for _ in range(100):
                        md = MultiDict()
                        md.update(BIG)
                """, new StarlarkScript.Limits(10_000_000, Duration.ofSeconds(30), 4 << 20), "f");
        assertNotNull(end.error());
        assertEquals("memory", end.budget(), String.valueOf(end.error()));
    }

    @Test
    void iteratingAMultidictCountsTheKeysItCopies() throws Exception {
        // for k in md iterates a copy of the keys, as iter(md.keys()) did: 100 loops over 10,000
        // keys copy about 8 MB.
        End end = call("""
                load("@vendor//multidict", "MultiDict")
                BIG = MultiDict([("k", "v")] * 10000)

                def f():
                    for _ in range(100):
                        for k in BIG:
                            pass
                """, new StarlarkScript.Limits(10_000_000, Duration.ofSeconds(30), 4 << 20), "f");
        assertNotNull(end.error());
        assertEquals("memory", end.budget(), String.valueOf(end.error()));
    }
}
