package org.microproxy.starlark.stdlib;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.microproxy.thirdparty.starlark.annot.Param;
import org.microproxy.thirdparty.starlark.annot.ParamType;
import org.microproxy.thirdparty.starlark.annot.StarlarkBuiltin;
import org.microproxy.thirdparty.starlark.annot.StarlarkMethod;
import org.microproxy.thirdparty.starlark.eval.Allocations;
import org.microproxy.thirdparty.starlark.eval.EvalException;
import org.microproxy.thirdparty.starlark.eval.IntLimits;
import org.microproxy.thirdparty.starlark.eval.NoneType;
import org.microproxy.thirdparty.starlark.eval.Sequence;
import org.microproxy.thirdparty.starlark.eval.Starlark;
import org.microproxy.thirdparty.starlark.eval.StarlarkBytes;
import org.microproxy.thirdparty.starlark.eval.StarlarkFloat;
import org.microproxy.thirdparty.starlark.eval.StarlarkInt;
import org.microproxy.thirdparty.starlark.eval.StarlarkList;
import org.microproxy.thirdparty.starlark.eval.StarlarkThread;
import org.microproxy.thirdparty.starlark.eval.StarlarkValue;

/**
 * {@code @stdlib//jrandom}: randomness from {@link SecureRandom}, for {@code random.star} and
 * {@code uuid.star} (starlarky's came from BouncyCastle's registrar). There is no seeding: every
 * value is unpredictable, like Python's {@code random.SystemRandom}.
 */
@StarlarkBuiltin(name = "jrandom", doc = "Random numbers from SecureRandom (used by @stdlib//random).")
public final class RandomModule implements StarlarkValue {

    static final RandomModule INSTANCE = new RandomModule();

    /** Largest number of bytes one call produces. */
    private static final int MAX_BYTES = 16 << 20;

    private static final SecureRandom RANDOM = new SecureRandom();

    private RandomModule() {}

    /**
     * {@code n} as an int, failing if it is over the per-call limit. The caller has already
     * rejected a negative {@code n}.
     */
    private static int checkSize(StarlarkInt n, String function) throws EvalException {
        if (n.compareTo(StarlarkInt.of(MAX_BYTES)) > 0) {
            throw Starlark.errorf(
                    "ValueError: %s() is limited to %d bytes per call; got %s", function, MAX_BYTES, n);
        }
        return n.toIntUnchecked();
    }

    /**
     * Produces cryptographically strong random bytes.
     *
     * @param n the number of bytes, from zero through 16 MiB
     * @return immutable random bytes
     * @throws EvalException if the byte count is negative or exceeds the limit
     */
    @StarlarkMethod(name = "urandom", doc = "n random bytes.",
            parameters = {@Param(name = "n", allowedTypes = {@ParamType(type = StarlarkInt.class)})})
    public StarlarkBytes urandom(StarlarkInt n) throws EvalException {
        if (n.signum() < 0) {
            throw Starlark.errorf("ValueError: negative argument not allowed");
        }
        byte[] out = new byte[checkSize(n, "urandom")];
        RANDOM.nextBytes(out);
        return StarlarkBytes.immutableOf(out);
    }

    /**
     * Produces random bytes using the same generator as {@link #urandom}.
     *
     * @param n the number of bytes, from zero through 16 MiB
     * @return immutable random bytes
     * @throws EvalException if the byte count is negative or exceeds the limit
     */
    @StarlarkMethod(name = "randbytes", doc = "n random bytes.",
            parameters = {@Param(name = "n", allowedTypes = {@ParamType(type = StarlarkInt.class)})})
    public StarlarkBytes randbytes(StarlarkInt n) throws EvalException {
        if (n.signum() < 0) {
            // CPython's randbytes(n) is getrandbits(n * 8).to_bytes(n, 'little').
            throw Starlark.errorf("ValueError: number of bits must be non-negative");
        }
        byte[] out = new byte[checkSize(n, "randbytes")];
        RANDOM.nextBytes(out);
        return StarlarkBytes.immutableOf(out);
    }

    /**
     * Produces a non-negative integer with at most the requested number of bits.
     *
     * @param k the number of random bits, from zero through {@link IntLimits#MAX_BITS}
     * @return an integer sampled uniformly from {@code [0, 2**k)}
     * @throws EvalException if the bit count is negative or exceeds the int limit
     */
    @StarlarkMethod(name = "getrandbits", doc = "An int with k random bits.",
            parameters = {@Param(name = "k", allowedTypes = {@ParamType(type = StarlarkInt.class)})})
    public StarlarkInt getrandbits(StarlarkInt k) throws EvalException {
        if (k.signum() < 0) {
            throw Starlark.errorf("ValueError: number of bits must be non-negative");
        }
        // The result has up to k bits, so k may not exceed the int limit: StarlarkInt.of(BigInteger)
        // does not check it, and every later operation on the result would pay for its size.
        if (k.compareTo(StarlarkInt.of(IntLimits.MAX_BITS)) > 0) {
            IntLimits.checkBits(
                    k.toBigInteger().min(BigInteger.valueOf(Long.MAX_VALUE)).longValue(), "getrandbits(k)");
        }
        return StarlarkInt.of(new BigInteger(k.toIntUnchecked(), RANDOM));
    }

    /** A uniform random integer in [0, n), n > 0. */
    private static BigInteger below(BigInteger n) {
        if (n.equals(BigInteger.ONE)) {
            return BigInteger.ZERO; // the only value; no need to draw
        }
        BigInteger r;
        do {
            r = new BigInteger(n.bitLength(), RANDOM);
        } while (r.compareTo(n) >= 0);
        return r;
    }

    /**
     * Chooses an integer uniformly from a stepped, stop-exclusive range.
     *
     * @param start the first value, or the stop value when {@code stop} is {@code None}
     * @param stop the exclusive endpoint, or {@code None} for a range starting at zero
     * @param step the nonzero difference between successive values
     * @return a randomly selected range member
     * @throws EvalException if the step is zero or the range is empty
     */
    @StarlarkMethod(name = "randrange", doc = "randrange(stop) or randrange(start, stop[, step]).",
            parameters = {
                @Param(name = "start", named = true, allowedTypes = {@ParamType(type = StarlarkInt.class)}),
                @Param(name = "stop", named = true, defaultValue = "None",
                        allowedTypes = {@ParamType(type = StarlarkInt.class), @ParamType(type = NoneType.class)}),
                @Param(name = "step", named = true, defaultValue = "1",
                        allowedTypes = {@ParamType(type = StarlarkInt.class)}),
            })
    public StarlarkInt randrange(StarlarkInt start, Object stop, StarlarkInt step) throws EvalException {
        // Follows CPython 3.12's Random.randrange, including its error messages.
        BigInteger istart = start.toBigInteger();
        BigInteger istep = step.toBigInteger();
        if (Starlark.isNullOrNone(stop)) {
            if (!istep.equals(BigInteger.ONE)) {
                throw Starlark.errorf("TypeError: Missing a non-None stop argument");
            }
            if (istart.signum() > 0) {
                return StarlarkInt.of(below(istart));
            }
            throw Starlark.errorf("ValueError: empty range for randrange()");
        }
        BigInteger istop = ((StarlarkInt) stop).toBigInteger();
        BigInteger width = istop.subtract(istart);
        if (istep.equals(BigInteger.ONE)) {
            if (width.signum() > 0) {
                return StarlarkInt.of(istart.add(below(width)));
            }
            throw Starlark.errorf("ValueError: empty range in randrange(%s, %s)", start, stop);
        }
        if (istep.signum() == 0) {
            throw Starlark.errorf("ValueError: zero step for randrange()");
        }
        // n = number of elements of range(start, stop, step). When width and step have the same
        // sign, truncating division equals CPython's floor division.
        BigInteger n = BigInteger.ZERO;
        if (width.signum() == istep.signum()) {
            BigInteger adjust = istep.signum() > 0 ? BigInteger.ONE.negate() : BigInteger.ONE;
            n = width.add(istep).add(adjust).divide(istep);
        }
        if (n.signum() <= 0) {
            throw Starlark.errorf("ValueError: empty range in randrange(%s, %s, %s)", start, stop, step);
        }
        return StarlarkInt.of(istart.add(istep.multiply(below(n))));
    }

    /**
     * Chooses an integer uniformly between inclusive endpoints, as {@code randrange(min, max + 1)}.
     *
     * @param min the inclusive lower endpoint
     * @param max the inclusive upper endpoint
     * @return a randomly selected integer from {@code min} through {@code max}
     * @throws EvalException if {@code max} is less than {@code min}
     */
    @StarlarkMethod(name = "randint", doc = "A random int N with min <= N <= max.",
            parameters = {
                @Param(name = "min", allowedTypes = {@ParamType(type = StarlarkInt.class)}),
                @Param(name = "max", allowedTypes = {@ParamType(type = StarlarkInt.class)}),
            })
    public StarlarkInt randint(StarlarkInt min, StarlarkInt max) throws EvalException {
        return randrange(min, StarlarkInt.of(max.toBigInteger().add(BigInteger.ONE)), StarlarkInt.of(1));
    }

    /**
     * Produces a uniformly distributed random fraction.
     *
     * @return a random float in {@code [0.0, 1.0)}
     */
    @StarlarkMethod(name = "random", doc = "A random float in [0.0, 1.0).")
    public StarlarkFloat random() {
        return StarlarkFloat.of(RANDOM.nextDouble());
    }

    /**
     * Interpolates between two numeric endpoints using a random fraction.
     *
     * @param a the first integer or float endpoint
     * @param b the second integer or float endpoint
     * @return a randomly interpolated float
     * @throws EvalException if an endpoint is not a supported number
     */
    @StarlarkMethod(name = "uniform", doc = "A random float between a and b.",
            parameters = {@Param(name = "a"), @Param(name = "b")})
    public StarlarkFloat uniform(Object a, Object b) throws EvalException {
        double x = toDouble(a);
        double y = toDouble(b);
        return StarlarkFloat.of(x + (y - x) * RANDOM.nextDouble());
    }

    private static double toDouble(Object x) throws EvalException {
        if (x instanceof StarlarkInt i) return i.toDouble();
        if (x instanceof StarlarkFloat f) return f.toDouble();
        throw Starlark.errorf("TypeError: must be real number, not %s", Starlark.type(x));
    }

    /**
     * Selects an element uniformly from a non-empty sequence.
     *
     * @param seq the sequence to choose from
     * @return one of the sequence elements
     * @throws EvalException if the sequence is empty
     */
    @StarlarkMethod(name = "choice", doc = "A random element of a non-empty sequence.",
            parameters = {@Param(name = "seq")})
    public Object choice(Sequence<?> seq) throws EvalException {
        if (seq.isEmpty()) {
            throw Starlark.errorf("IndexError: Cannot choose from an empty sequence");
        }
        return seq.get(RANDOM.nextInt(seq.size()));
    }

    /**
     * Randomly permutes a mutable list in place (Fisher-Yates), as CPython's does.
     *
     * @param x the list to reorder
     * @throws EvalException if {@code x} is not a list or cannot be mutated
     */
    @StarlarkMethod(name = "shuffle", doc = "Shuffles a list in place and returns None.",
            parameters = {@Param(name = "x")})
    public NoneType shuffle(Object x) throws EvalException {
        if (!(x instanceof StarlarkList)) {
            throw Starlark.errorf(
                    "TypeError: '%s' object does not support item assignment", Starlark.type(x));
        }
        @SuppressWarnings("unchecked")
        StarlarkList<Object> list = (StarlarkList<Object>) x;
        Starlark.checkMutable(list); // a frozen list fails before anything moves
        for (int i = list.size() - 1; i > 0; i--) {
            int j = RANDOM.nextInt(i + 1);
            Object tmp = list.get(i);
            list.setElementAt(i, list.get(j));
            list.setElementAt(j, tmp);
        }
        return Starlark.NONE;
    }

    /**
     * Samples sequence positions without replacement.
     *
     * <p>A partial Fisher-Yates over the positions, recording only the positions it moved, so it
     * uses memory for {@code k} entries rather than copying the whole population (which can be a
     * huge {@code range}).
     *
     * @param population the source sequence; repeated values remain distinct positions
     * @param k the number of positions to choose
     * @param thread the calling thread that owns the result list
     * @return a list of the selected elements in sampling order
     * @throws EvalException if {@code k} is negative or larger than the population, or the result
     *     would take the thread past its allocation budget
     */
    @StarlarkMethod(name = "sample", doc = "A list of k unique elements chosen from population.",
            parameters = {
                @Param(name = "population"),
                @Param(name = "k", allowedTypes = {@ParamType(type = StarlarkInt.class)}),
            },
            useStarlarkThread = true)
    public StarlarkList<?> sample(Sequence<?> population, StarlarkInt k, StarlarkThread thread) throws EvalException {
        int size = population.size();
        if (k.signum() < 0 || k.compareTo(StarlarkInt.of(size)) > 0) {
            throw Starlark.errorf("ValueError: Sample larger than population or is negative");
        }
        int n = k.toIntUnchecked();
        // k entries of the result list, its temporary array and the map of moved positions: fail
        // within the budget before allocating them (k can be up to 2**31 - 1 for a huge range).
        thread.checkAllocation(Allocations.sequence(n) + Allocations.array(n) + Allocations.dict(n));
        Map<Integer, Integer> moved = new HashMap<>();
        List<Object> out = new ArrayList<>(n);
        for (int i = 0; i < n; i++) {
            int j = i + RANDOM.nextInt(size - i);
            int atI = moved.getOrDefault(i, i);
            int atJ = moved.getOrDefault(j, j);
            moved.put(j, atI);
            out.add(population.get(atJ));
        }
        return StarlarkList.copyOf(thread.mutability(), out);
    }
}
