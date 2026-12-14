package org.microproxy.starlark.stdlib;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.microproxy.thirdparty.starlark.eval.EvalException;
import org.microproxy.thirdparty.starlark.eval.IntLimits;
import org.microproxy.thirdparty.starlark.eval.Module;
import org.microproxy.thirdparty.starlark.eval.StarlarkInt;

/** The per-call limits of {@code @stdlib//jrandom} (starlarky #773, adapted to MicroProxy's limits). */
class RandomModuleLimitTest {

    private static final int MAX_BYTES = 16 << 20;

    @Test
    void bytesUpToTheLimit() throws EvalException {
        assertEquals(MAX_BYTES, RandomModule.INSTANCE.urandom(StarlarkInt.of(MAX_BYTES)).size());
        assertEquals(0, RandomModule.INSTANCE.randbytes(StarlarkInt.of(0)).size());
    }

    @Test
    void bytesOverTheLimitFail() {
        EvalException e = assertThrows(EvalException.class,
                () -> RandomModule.INSTANCE.urandom(StarlarkInt.of(MAX_BYTES + 1)));
        assertEquals("ValueError: urandom() is limited to 16777216 bytes per call; got 16777217", e.getMessage());
        e = assertThrows(EvalException.class,
                () -> RandomModule.INSTANCE.randbytes(StarlarkInt.of(BigInteger.ONE.shiftLeft(70))));
        assertEquals("ValueError: randbytes() is limited to 16777216 bytes per call; got 1180591620717411303424",
                e.getMessage());
    }

    /** getrandbits is limited by the int limit: StarlarkInt.of(BigInteger) does not check it. */
    @Test
    void getrandbitsStopsAtTheIntLimit() throws EvalException {
        StarlarkInt v = RandomModule.INSTANCE.getrandbits(StarlarkInt.of(IntLimits.MAX_BITS));
        assertTrue(v.toBigInteger().bitLength() <= IntLimits.MAX_BITS);
        EvalException e = assertThrows(EvalException.class,
                () -> RandomModule.INSTANCE.getrandbits(StarlarkInt.of(IntLimits.MAX_BITS + 1)));
        assertTrue(e.getMessage().startsWith("int too large: getrandbits(k) would make an int of about "
                + (IntLimits.MAX_BITS + 1) + " bits"), e.getMessage());
        // The old limit was 8 * 16 MiB = 134,217,728 bits.
        e = assertThrows(EvalException.class,
                () -> RandomModule.INSTANCE.getrandbits(StarlarkInt.of(8L * MAX_BYTES)));
        assertTrue(e.getMessage().startsWith("int too large"), e.getMessage());
    }

    /** sample() does not copy the population, so a huge range samples within a small budget. */
    @Test
    void sampleDoesNotCopyThePopulation() throws Exception {
        Module m = StdlibEval.exec("main.star",
                "load('@stdlib//random', 'random')\n"
                        + "s = random.sample(range(1 << 30), 3)\n"
                        + "ok = len(s) == 3 and len({x: 1 for x in s}) == 3 and all([0 <= x and x < (1 << 30) for x in s])\n",
                Map.of(), 1 << 20);
        assertEquals(Boolean.TRUE, m.getGlobal("ok"));
    }

    /**
     * MicroProxy: a sample as big as a huge range fails within the allocation budget before its
     * k entries are allocated (2**30 of them would need gigabytes of heap).
     */
    @Test
    void aHugeSampleFailsWithinTheBudget() {
        EvalException e = assertThrows(EvalException.class, () -> StdlibEval.exec("main.star",
                "load('@stdlib//random', 'random')\n"
                        + "s = random.sample(range(1 << 30), 1 << 30)\n",
                Map.of(), 1 << 20));
        assertTrue(e.getMessage().contains("memory budget exceeded"), e.getMessage());
    }
}
