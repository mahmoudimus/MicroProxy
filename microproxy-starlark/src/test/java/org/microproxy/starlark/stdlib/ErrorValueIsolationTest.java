package org.microproxy.starlark.stdlib;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.microproxy.thirdparty.larky.modules.types.results.LarkyAttributeError;
import org.microproxy.thirdparty.larky.modules.types.results.LarkyIndexError;
import org.microproxy.thirdparty.starlark.eval.EvalException;

/**
 * {@code IndexError()} and {@code AttributeError()} return one shared value. Raising it ({@code
 * unwrap()}) must raise a new exception that reports its own evaluation's location and stack
 * (starlarky #847).
 */
class ErrorValueIsolationTest {

    private static void assertSecondEvaluationReportsItsOwnStack(String error) {
        EvalException a = StopIterationIsolationTest.raise(
                "def tenant_a_secret_function():\n"
                        + "    return " + error + "().unwrap()\n"
                        + "tenant_a_secret_function()\n",
                error);
        EvalException b = StopIterationIsolationTest.raise(
                "x = 1\n"
                        + "\n"
                        + "def tenant_b_function():\n"
                        + "    return        " + error + "().unwrap()\n"
                        + "tenant_b_function()\n",
                error);

        assertTrue(a.getMessageWithStack().contains("tenant_a_secret_function"), a.getMessageWithStack());
        assertTrue(b.getMessageWithStack().contains("tenant_b_function"), b.getMessageWithStack());
        assertFalse(b.getMessageWithStack().contains("tenant_a_secret_function"), b.getMessageWithStack());
        assertTrue(b.getMessageWithStack().contains("line 4, column"), b.getMessageWithStack());
        assertNotSame(a, b);
    }

    @Test
    void indexErrorReportsItsOwnEvaluationsStack() {
        assertSecondEvaluationReportsItsOwnStack("IndexError");
    }

    @Test
    void attributeErrorReportsItsOwnEvaluationsStack() {
        assertSecondEvaluationReportsItsOwnStack("AttributeError");
    }

    /** The shared values are not exceptions, so {@code throw} on them cannot compile. */
    @Test
    void theSharedValuesCannotBeThrown() {
        assertFalse(Throwable.class.isAssignableFrom(LarkyIndexError.class));
        assertFalse(Throwable.class.isAssignableFrom(LarkyAttributeError.class));
    }

    /** What scripts see of these values is unchanged. */
    @Test
    void scriptsSeeTheSameValues() throws Exception {
        StdlibEval.exec("main.star", String.join("\n",
                "def check(got, want):",
                "    if got != want:",
                "        fail('got %r, want %r' % (got, want))",
                "",
                "def getattr_hook(name):",
                "    return AttributeError()",
                "",
                "def getitem_hook(self, i):",
                "    return i if i < 3 else IndexError()",
                "",
                "def main():",
                "    for e, name in [(IndexError(), 'IndexError'), (AttributeError(), 'AttributeError')]:",
                "        check(type(e), name)",
                "        check(str(e), name)",
                "        check(repr(e), 'Error{' + name + '}')",
                "        check(e.unwrap_err(), e)",
                "        check(e.unwrap_or_else(lambda v: v), e)",
                "        check(e.is_err, True)",
                "        check(bool(e), False)",
                "        check(e.unwrap_or(1), 1)",
                "    check(IndexError() == IndexError(), True)",
                "    check(AttributeError() == AttributeError(), True)",
                "    check(IndexError() == AttributeError(), False)",
                "    # hasattr is False when __getattr__ returns AttributeError().",
                "    obj = type('WithGetattr', (), {})()",
                "    obj.__getattr__ = getattr_hook",
                "    check(hasattr(obj, 'anything'), False)",
                "    # Iterating with __getitem__ stops when it returns IndexError().",
                "    seq = type('WithGetitem', (), {'__getitem__': getitem_hook})()",
                "    check([x for x in iter(seq)], [0, 1, 2])",
                "",
                "main()",
                ""));
    }
}
