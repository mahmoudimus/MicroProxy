package org.microproxy.thirdparty.larky.modules;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.microproxy.starlark.StarlarkScript;
import org.microproxy.starlark.stdlib.StdlibEval;
import org.microproxy.thirdparty.starlark.eval.EvalException;
import org.microproxy.thirdparty.starlark.eval.StarlarkInt;

/**
 * zlib's output limit, and errors from a bounded loop inside a Result (starlarky #784). Scripts run
 * within a hook call's default allocation budget, so the limit and the budget both apply.
 */
@ResourceLock(ZLibModule.MAX_OUTPUT_BYTES_PROPERTY)
class ZLibOutputLimitTest {

    @AfterEach
    void clearProperty() {
        System.clearProperty(ZLibModule.MAX_OUTPUT_BYTES_PROPERTY);
    }

    private static Object eval(String body) throws Exception {
        String script = "load('@stdlib//zlib', 'zlib')\n"
                + "load('@stdlib//larky', 'larky')\n"
                + "load('@vendor//option/result', 'Result')\n"
                + "def run():\n"
                + "    " + body + "\n"
                + "out = run()\n";
        return StdlibEval.exec("main.star", script, Map.of(), StarlarkScript.Limits.DEFAULT_MAX_ALLOC_BYTES)
                .getGlobal("out");
    }

    private static String decompressLength(int mib) {
        return "return len(zlib.decompress(zlib.compress(b'\\x00' * (" + mib + " << 20))))";
    }

    @Test
    void decompressesMoreThanTheOldLoopBound() throws Exception {
        // 32 MiB: with 1 KiB chunks this ran past larky.while_true()'s 16,384 iterations.
        assertEquals(StarlarkInt.of(32 << 20), eval(decompressLength(32)));
    }

    @Test
    void defaultLimitIs64MiB() {
        assertEquals(64 << 20, ZLibModule.maxOutputBytes());
    }

    @Test
    void outputOverTheLimitFailsClearly() {
        System.setProperty(ZLibModule.MAX_OUTPUT_BYTES_PROPERTY, String.valueOf(1 << 20));
        EvalException e = assertThrows(EvalException.class, () -> eval(decompressLength(2)));
        assertTrue(e.getMessage().contains("decompressed data is larger than 1048576 bytes"), e.getMessage());
        assertFalse(e.getMessage().contains("NullPointerException"), e.getMessage());
    }

    @Test
    void outputAtTheLimitIsAllowed() throws Exception {
        System.setProperty(ZLibModule.MAX_OUTPUT_BYTES_PROPERTY, String.valueOf(1 << 20));
        assertEquals(StarlarkInt.of(1 << 20), eval(decompressLength(1)));
    }

    @Test
    void negativeOrMalformedLimitsMeanTheDefault() {
        for (String value : new String[] {"-1", "lots", ""}) {
            System.setProperty(ZLibModule.MAX_OUTPUT_BYTES_PROPERTY, value);
            assertEquals(64 << 20, ZLibModule.maxOutputBytes());
        }
    }

    @Test
    void aBoundedLoopsLimitKeepsItsMessageInsideAResult() {
        // Error.withThread used to throw a NullPointerException here: the loop's exception has no cause.
        EvalException e = assertThrows(EvalException.class, () -> eval(
                "def loop():\n"
                        + "        for _ in larky.while_true(bound=2):\n"
                        + "            pass\n"
                        + "    return Result.try_(loop).finally_(lambda rval: rval).build().unwrap()"));
        assertTrue(e.getMessage().contains("Iteration limit exceeded"), e.getMessage());
        assertFalse(e.getMessage().contains("NullPointerException"), e.getMessage());
    }
}
