package org.microproxy.thirdparty.starlark.eval;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Map;
import org.microproxy.thirdparty.starlark.eval.StarlarkBytes.StarlarkByteArray;
import org.junit.jupiter.api.Test;
import org.microproxy.starlark.StarlarkScript;
import org.microproxy.starlark.stdlib.StdlibEval;

/** repr of a bytearray names its type, as CPython's does (starlarky #805). */
class StarlarkByteArrayTest {

    private static String repr(Object x) {
        return Starlark.repr(x, StarlarkSemantics.DEFAULT);
    }

    @Test
    void reprNamesTheType() throws Exception {
        // as CPython's repr(bytearray(...)), with the same quoting as repr(bytes)
        StarlarkByteArray b = StarlarkByteArray.of(
                Mutability.create("m"), (byte) 'a', (byte) '"', (byte) 0xc3, (byte) 0xa9, (byte) 0xff);
        assertEquals("bytearray(b\"a\\\"é\\xff\")", repr(b));
        assertEquals("bytearray(b\"\")", repr(StarlarkByteArray.of(Mutability.create("m"))));
        Module module = StdlibEval.exec("main.star",
                "r = repr([B])\np = '%r' % (B,)\ns = repr(bytes(B))\n",
                Map.of("B", b), StarlarkScript.Limits.DEFAULT_MAX_ALLOC_BYTES);
        assertEquals("[bytearray(b\"a\\\"é\\xff\")]", module.getGlobal("r"));
        assertEquals("bytearray(b\"a\\\"é\\xff\")", module.getGlobal("p"));
        assertEquals("b\"a\\\"é\\xff\"", module.getGlobal("s"));
    }
}
