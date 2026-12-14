package org.microproxy.starlark;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.microproxy.FlowContext;
import org.microproxy.ScriptCallObserver;
import org.microproxy.thirdparty.starlark.eval.EvalException;
import org.microproxy.thirdparty.starlark.eval.Mutability;

/**
 * The multidict's native operations that drop several entries ({@code md[k] = v}, {@code
 * __delitem__}, {@code popall}, {@code update}) do it in one pass over the entries, so their work
 * stays within the steps they charge: removing entries one at a time shifted the rest of the list
 * each time, quadratic work that ran far past the hook's deadline inside a single native call,
 * where the deadline is not checked. {@code popitem} charges a step per entry it shifts.
 */
class MultiDictRemovalCostTest {

    private static final int N = 1_000_000;

    /** How a call ended. */
    private record End(long steps, String budget, Throwable error) {}

    private static End call(String body, StarlarkScript.Limits limits) throws Exception {
        String source = String.join("\n",
                "load('@vendor//multidict', 'MultiDict')",
                "SAME = [('k', 'v')] * " + N,
                "MIXED = [('k', 'v'), ('j', 'w')] * " + (N / 2),
                "def f():",
                body,
                "");
        End[] end = new End[1];
        StarlarkScript script = StarlarkScript.compile(source, "multidict_removal.star", limits, Map.of())
                .withObserver(new ScriptCallObserver() {
                    @Override
                    public void onCallEnd(Object token, String hook, String scriptName, FlowContext flow, long steps,
                            long allocBytes, long nanos, String budgetExceeded, Throwable error) {
                        end[0] = new End(steps, budgetExceeded, error);
                    }
                });
        try (Mutability mu = Mutability.create("test")) {
            script.call("f", mu);
        } catch (EvalException e) {
            // the observer has it
        }
        assertNotNull(end[0]);
        return end[0];
    }

    // Far more than the linear work needs, far less than the quadratic work took.
    private static final StarlarkScript.Limits LIMITS = new StarlarkScript.Limits(10_000_000, Duration.ofSeconds(3));

    private static void assertCompletes(String body) throws Exception {
        End end = call(body, LIMITS);
        assertNull(end.error(), () -> end.budget() + ": " + end.error());
    }

    @Test
    void setitemDropsTheOtherEntriesOfTheKeyInOnePass() throws Exception {
        assertCompletes("""
                    md = MultiDict(SAME)
                    md['k'] = 'x'
                    if len(md) != 1 or md['k'] != 'x':
                        fail(md)
                """);
    }

    @Test
    void delitemDropsEveryEntryOfTheKeyInOnePass() throws Exception {
        assertCompletes("""
                    md = MultiDict(MIXED)
                    md.__delitem__('k')
                    if len(md) != %d or 'k' in md:
                        fail(len(md))
                """.formatted(N / 2));
    }

    @Test
    void popallDropsEveryEntryOfTheKeyInOnePass() throws Exception {
        assertCompletes("""
                    md = MultiDict(MIXED)
                    values = md.popall('k')
                    if len(values) != %d or len(md) != %d or 'k' in md:
                        fail(len(values), len(md))
                """.formatted(N / 2, N / 2));
    }

    @Test
    void updateDropsTheTailsInOnePass() throws Exception {
        assertCompletes("""
                    md = MultiDict(MIXED)
                    md.update(k='x')
                    if len(md) != %d + 1 or md.getall('k') != ['x']:
                        fail(len(md))
                """.formatted(N / 2));
    }

    @Test
    void removalsKeepTheOrderAndVersioning() throws Exception {
        assertCompletes("""
                    md = MultiDict([('a', 1), ('b', 2), ('a', 3), ('c', 4), ('a', 5), ('b', 6)])
                    md['a'] = 9
                    if list(md.items()) != [('a', 9), ('b', 2), ('c', 4), ('b', 6)]:
                        fail(list(md.items()))
                    md.add('a', 10)
                    if md.popall('b') != [2, 6] or list(md.items()) != [('a', 9), ('c', 4), ('a', 10)]:
                        fail(list(md.items()))
                    md.__delitem__('a')
                    if list(md.items()) != [('c', 4)]:
                        fail(list(md.items()))
                    md2 = MultiDict([('a', 1), ('b', 2), ('a', 3), ('a', 4), ('b', 5)])
                    md2.update([('a', 7), ('b', 8)])
                    if list(md2.items()) != [('a', 7), ('b', 8)]:
                        fail(list(md2.items()))
                """);
    }

    @Test
    void popitemChargesTheEntriesItShifts() throws Exception {
        // Each popitem takes the first entry and shifts the rest: N pops are N * N / 2 moves for N
        // calls. They are charged, so the step limit stops them.
        End end = call("""
                    md = MultiDict(SAME)
                    for _ in range(%d):
                        md.popitem()
                """.formatted(N), LIMITS);
        assertNotNull(end.error());
        assertEquals("steps", end.budget(), String.valueOf(end.error()));
        assertTrue(end.error().getMessage().contains("too many steps"), end.error().getMessage());
    }
}
