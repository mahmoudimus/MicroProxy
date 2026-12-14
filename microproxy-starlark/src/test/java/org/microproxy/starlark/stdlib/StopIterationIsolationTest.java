package org.microproxy.starlark.stdlib;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import org.junit.jupiter.api.Test;
import org.microproxy.thirdparty.larky.modules.types.results.LarkyStopIteration;
import org.microproxy.thirdparty.starlark.eval.EvalException;

/**
 * An uncaught StopIteration must report its own evaluation's location and stack, not another's
 * (starlarky #847: one shared exception kept the first evaluation's stack for every later one).
 */
class StopIterationIsolationTest {

    static EvalException raise(String script, String message) {
        try {
            StdlibEval.exec("main.star", script);
        } catch (Throwable t) {
            for (Throwable c = t; c != null; c = c.getCause()) {
                if (c instanceof EvalException e && message.equals(e.getMessage())) {
                    return e;
                }
            }
            throw new AssertionError("no " + message + " in the cause chain of " + t, t);
        }
        return fail("expected " + message);
    }

    @Test
    void secondEvaluationReportsItsOwnLocationAndStack() {
        EvalException a = raise(
                "def tenant_a_secret_function():\n"
                        + "    return next(iter([]))\n"
                        + "result = tenant_a_secret_function()\n",
                "StopIteration");
        EvalException b = raise(
                "x = 1\n"
                        + "y = 2\n"
                        + "z = 3\n"
                        + "\n"
                        + "def tenant_b_function():\n"
                        + "    w = 1\n"
                        + "    return        next(iter([]))\n"
                        + "result = tenant_b_function()\n",
                "StopIteration");

        assertTrue(a.getMessageWithStack().contains("tenant_a_secret_function"), a.getMessageWithStack());
        assertTrue(a.getMessageWithStack().contains("line 2, column 16"), a.getMessageWithStack());
        assertTrue(b.getMessageWithStack().contains("tenant_b_function"), b.getMessageWithStack());
        assertFalse(b.getMessageWithStack().contains("tenant_a_secret_function"), b.getMessageWithStack());
        assertTrue(b.getMessageWithStack().contains("line 7, column 23"), b.getMessageWithStack());
        assertEquals("StopIteration", b.getMessage());
        assertNotSame(a, b);
    }

    /** The shared StopIteration value is not an exception, so {@code throw} on it cannot compile. */
    @Test
    void theSharedStopIterationCannotBeThrown() {
        assertFalse(Throwable.class.isAssignableFrom(LarkyStopIteration.Sentinel.class));
    }

    /** A thrown StopIteration and the {@code StopIteration()} value are equal, as before. */
    @Test
    void thrownAndSharedStopIterationAreEqual() {
        LarkyStopIteration thrown = LarkyStopIteration.newInstance();
        assertEquals(LarkyStopIteration.sentinel(), (Object) thrown);
        assertEquals(thrown, (Object) LarkyStopIteration.sentinel());
        assertEquals(LarkyStopIteration.sentinel().hashCode(), thrown.hashCode());
        assertNotSame(LarkyStopIteration.sentinel().getError(), LarkyStopIteration.sentinel().getError());
    }
}
