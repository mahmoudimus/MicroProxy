package org.microproxy.starlark.stdlib;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.google.common.collect.ImmutableMap;
import java.time.Duration;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.microproxy.starlark.StarlarkScript;
import org.microproxy.thirdparty.starlark.annot.StarlarkBuiltin;
import org.microproxy.thirdparty.starlark.eval.Dict;
import org.microproxy.thirdparty.starlark.eval.EvalException;
import org.microproxy.thirdparty.starlark.eval.StarlarkInt;
import org.microproxy.thirdparty.starlark.eval.StarlarkSemantics;
import org.microproxy.thirdparty.starlark.eval.StarlarkValue;
import org.microproxy.thirdparty.starlark.eval.Tuple;
import org.microproxy.thirdparty.starlark.lib.StarlarkEncodable;

/**
 * {@code @stdlib//json} encodes only JSON types, a Java value by its {@link StarlarkEncodable}, and
 * its work is bounded by its output (starlarky #774; the last cases are MicroProxy's: its encoder
 * used to walk every iterable before encoding).
 */
class JsonModuleEncodableTest {

    @StarlarkBuiltin(name = "Token")
    static final class Token implements StarlarkValue, StarlarkEncodable {
        @Override
        public Object objectForEncoding(StarlarkSemantics semantics) {
            return Dict.immutableCopyOf(ImmutableMap.of("b", Tuple.of(StarlarkInt.of(1)), "a", "x"));
        }
    }

    @StarlarkBuiltin(name = "Opaque")
    static final class Opaque implements StarlarkValue {}

    private static Object eval(String script, Object value, long budget) throws Exception {
        return StdlibEval.exec("main.star", "load(\"@stdlib//json\", \"json\")\n" + script,
                Map.of("value", value), budget).getGlobal("OUT");
    }

    private static Object eval(String script, Object value) throws Exception {
        return eval(script, value, StarlarkScript.Limits.DEFAULT_MAX_ALLOC_BYTES);
    }

    @Test
    void aStarlarkEncodableIsEncodedAsItsObjectForEncoding() throws Exception {
        assertEquals("[{\"a\":\"x\",\"b\":[1]}]", eval("OUT = json.dumps([value])\n", new Token()));
    }

    @Test
    void anyOtherJavaValueIsNotSerializable() {
        EvalException e = assertThrows(EvalException.class, () -> eval("OUT = json.dumps(value)\n", new Opaque()));
        assertTrue(e.getMessage().contains("Object of type Opaque is not JSON serializable"), e.getMessage());
    }

    /** The largest range there is (2**31 - 1 elements) is not walked: it is not a JSON type. */
    @Test
    void aHugeRangeFailsWithoutBeingWalked() {
        EvalException e = assertTimeoutPreemptively(Duration.ofSeconds(10), () -> assertThrows(EvalException.class,
                () -> eval("OUT = json.dumps([range((1 << 31) - 1)])\n", Starlark_NONE)));
        assertEquals("at list index 0: Object of type range is not JSON serializable", e.getMessage());
    }

    /** A shared DAG of 2**60 paths is encoded only as far as the allocation budget allows. */
    @Test
    void aSharedDagStopsAtTheAllocationBudget() {
        EvalException e = assertTimeoutPreemptively(Duration.ofSeconds(10), () -> assertThrows(EvalException.class,
                () -> eval("def dag():\n"
                        + "    a = []\n"
                        + "    for _ in range(60):\n"
                        + "        a = [a, a]\n"
                        + "    return a\n"
                        + "OUT = json.dumps(dag())\n", Starlark_NONE, 1 << 20)));
        assertTrue(e.getMessage().contains("memory budget exceeded"), e.getMessage());
    }

    @Test
    void dumpsWithIndentRejectsNonJsonValues() {
        EvalException e = assertThrows(EvalException.class,
                () -> eval("OUT = json.dumps({'a': range(3)}, indent=2)\n", Starlark_NONE));
        assertEquals("in dict key \"a\": Object of type range is not JSON serializable", e.getMessage());
    }

    @Test
    void dumpsWithIndentAndDefault() throws Exception {
        assertEquals("{\n  \"a\": [\n    0,\n    1\n  ]\n}",
                eval("OUT = json.dumps({'a': range(2)}, indent=2, default=list)\n", Starlark_NONE));
    }

    private static final Object Starlark_NONE = org.microproxy.thirdparty.starlark.eval.Starlark.NONE;
}
