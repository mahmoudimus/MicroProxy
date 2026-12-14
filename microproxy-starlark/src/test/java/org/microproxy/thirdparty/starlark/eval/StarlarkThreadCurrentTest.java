package org.microproxy.thirdparty.starlark.eval;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.microproxy.starlark.stdlib.StdlibEval;

/**
 * MicroProxy: {@link StarlarkThread#current()} is null again once an evaluation ends, even one that
 * failed while binding a call's arguments. Such a failure pushes the callee's frame so that the
 * error's stack names the callee; if that frame were left pushed, the failed evaluation's thread
 * would stay current on the Java thread, and {@code StarlarkUtil.requireCaller} or {@code
 * allocateCurrent} called later on it (a pooled worker serving another script) would use it
 * instead of failing closed.
 */
class StarlarkThreadCurrentTest {

    /** Runs {@code script}, expecting it to fail; returns its error and what was current after. */
    private static Object[] failOnFreshThread(String script) throws Exception {
        AtomicReference<Object[]> out = new AtomicReference<>();
        AtomicReference<Throwable> failure = new AtomicReference<>();
        Thread t = new Thread(() -> {
            try {
                EvalException e = assertThrows(EvalException.class, () -> StdlibEval.exec("main.star", script));
                out.set(new Object[] {e, StarlarkThread.current()});
            } catch (Throwable x) {
                failure.set(x);
            }
        });
        t.start();
        t.join();
        if (failure.get() != null) {
            throw new AssertionError(failure.get());
        }
        return out.get();
    }

    private static String lastFrame(EvalException e) {
        List<StarlarkThread.CallStackEntry> stack = e.getCallStack();
        return stack.get(stack.size() - 1).name;
    }

    @Test
    void aStarlarkFunctionsArgumentErrorLeavesNoThreadCurrent() throws Exception {
        Object[] r = failOnFreshThread("def f(a):\n    return a\n\ndef g():\n    return f(1, a = 2)\n\ng()\n");
        EvalException e = (EvalException) r[0];
        assertNull(r[1], "a failed evaluation's thread stayed current");
        // The error's stack still names the function whose arguments were wrong, called from g.
        assertEquals("f", lastFrame(e), e.getMessageWithStack());
        List<StarlarkThread.CallStackEntry> stack = e.getCallStack();
        assertEquals("g", stack.get(stack.size() - 2).name, e.getMessageWithStack());
    }

    @Test
    void aBuiltinsArgumentErrorLeavesNoThreadCurrent() throws Exception {
        Object[] r = failOnFreshThread("def g():\n    return \"a,b\".split(bogus = 1)\n\ng()\n");
        EvalException e = (EvalException) r[0];
        assertNull(r[1], "a failed evaluation's thread stayed current");
        assertEquals("split", lastFrame(e), e.getMessageWithStack());
    }

    @Test
    void aBuiltinsArgumentTypeErrorLeavesNoThreadCurrent() throws Exception {
        Object[] r = failOnFreshThread("def g():\n    return \"a,b\".split(sep = 1)\n\ng()\n");
        assertNull(r[1], "a failed evaluation's thread stayed current");
        assertEquals("split", lastFrame((EvalException) r[0]));
    }
}
