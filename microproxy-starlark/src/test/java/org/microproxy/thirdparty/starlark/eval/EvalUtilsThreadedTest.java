package org.microproxy.thirdparty.starlark.eval;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import org.junit.jupiter.api.Test;
import org.microproxy.starlark.StarlarkScript;
import org.microproxy.starlark.stdlib.StdlibEval;
import org.microproxy.thirdparty.starlark.eval.StarlarkBytes.StarlarkByteArray;
import org.microproxy.thirdparty.starlark.syntax.TokenKind;

/**
 * Binary operators receive the executing thread ({@link HasBinary.Threaded}, starlarky #901), so a
 * bytearray made by {@code +} or {@code *} belongs to the evaluation that ran the operator, not to
 * the evaluation that made the left operand.
 */
class EvalUtilsThreadedTest {

    @Test
    void threadedBinaryOperatorReceivesTheExecutingThread() throws Exception {
        try (Mutability mu = Mutability.create("test")) {
            StarlarkThread thread = StarlarkThread.createTransient(mu, StarlarkSemantics.DEFAULT);
            HasBinary right = (op, other, thisLeft) -> {
                throw new AssertionError("left operand handled the operation");
            };
            HasBinary.Threaded left = (actualThread, op, other, thisLeft) -> {
                assertSame(thread, actualThread);
                assertEquals(TokenKind.PLUS, op);
                assertSame(right, other);
                assertTrue(thisLeft);
                return "left";
            };
            assertEquals("left", EvalUtils.binaryOp(TokenKind.PLUS, left, right, thread));
        }
    }

    @Test
    void threadedBinaryOperatorDeclineAdvancesToTheRightOperand() throws Exception {
        class DecliningOperand implements HasBinary, HasBinary.Threaded {
            @Override
            public Object binaryOp(TokenKind op, Object other, boolean thisLeft) {
                throw new AssertionError("threaded operand was already tried");
            }

            @Override
            public Object binaryOp(StarlarkThread thread, TokenKind op, Object other, boolean thisLeft) {
                return null;
            }
        }
        DecliningOperand left = new DecliningOperand();
        HasBinary right = (op, other, thisLeft) -> {
            assertEquals(TokenKind.PLUS, op);
            assertSame(left, other);
            assertFalse(thisLeft);
            return "right";
        };
        try (Mutability mu = Mutability.create("test")) {
            StarlarkThread thread = StarlarkThread.createTransient(mu, StarlarkSemantics.DEFAULT);
            assertEquals("right", EvalUtils.binaryOp(TokenKind.PLUS, left, right, thread));
        }
    }

    /**
     * MicroProxy: a bytearray in a frozen module global (as a loaded library's is) used with {@code
     * +} and {@code *} by a script gives that script a bytearray it can change.
     */
    @Test
    void aFrozenBytearraysSumAndProductBelongToTheCallingEvaluation() throws Exception {
        Mutability shared = Mutability.create("shared module");
        StarlarkByteArray frozen = StarlarkByteArray.of(shared, (byte) 'a');
        shared.close();
        assertTrue(frozen.mutability().isFrozen());
        Module module = StdlibEval.exec("main.star", String.join("\n",
                "s = B + bytearray(b'b')",
                "s.append(99)",
                "t = bytearray(b'z') + B",
                "t.append(100)",
                "p = B * 2",
                "p.append(101)",
                ""), Map.of("B", frozen), StarlarkScript.Limits.DEFAULT_MAX_ALLOC_BYTES);
        assertEquals("bytearray(b\"abc\")", Starlark.repr(module.getGlobal("s"), StarlarkSemantics.DEFAULT));
        assertEquals("bytearray(b\"zad\")", Starlark.repr(module.getGlobal("t"), StarlarkSemantics.DEFAULT));
        assertEquals("bytearray(b\"aae\")", Starlark.repr(module.getGlobal("p"), StarlarkSemantics.DEFAULT));
    }
}
