package org.microproxy.starlark;

import java.time.Duration;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import org.microproxy.RetryPolicy;
import org.microproxy.thirdparty.starlark.eval.Dict;
import org.microproxy.thirdparty.starlark.eval.EvalException;
import org.microproxy.thirdparty.starlark.eval.Starlark;
import org.microproxy.thirdparty.starlark.eval.StarlarkInt;
import org.microproxy.thirdparty.starlark.eval.StarlarkList;
import org.microproxy.thirdparty.starlark.eval.Tuple;

/**
 * What a script's {@code upstream_policy(req, ctx)} chose for one exchange, read from the dict it
 * returned: a {@link RetryPolicy} (when the dict names any of its keys), {@code
 * max_stream_duration} and {@code stream_idle_timeout}; null for each it left out.
 *
 * @param retryPolicy the exchange's retry policy, or null for the proxy's
 * @param maxStreamDuration the exchange's duration limit (zero for none), or null for the policy's
 * @param streamIdleTimeout the stream's idle timeout (zero for none), or null for the policy's
 */
record ScriptUpstreamPolicy(RetryPolicy retryPolicy, Duration maxStreamDuration, Duration streamIdleTimeout) {

    /** No choice: the proxy's settings stand. */
    static final ScriptUpstreamPolicy NONE = new ScriptUpstreamPolicy(null, null, null);

    /** The keys the dict may hold, in the order the error message lists them. */
    static final List<String> KEYS = List.of("retry_on", "num_retries", "per_try_timeout_ms", "retriable_status_codes",
            "max_stream_duration_ms", "stream_idle_timeout_ms");

    /**
     * Reads what {@code upstream_policy} returned: {@code None} for no choice, or a dict of the
     * {@link #KEYS}, each optional (a {@code None} value is as if left out). Any retry key makes a
     * retry policy of its own, from Envoy's defaults (as Envoy's per-route {@code retry_policy}
     * replaces the virtual host's): {@code retry_on} a string of Envoy's names separated by commas,
     * or a list of them; {@code num_retries} and the {@code _ms} keys non-negative ints, zero
     * turning a limit off; {@code retriable_status_codes} a list of ints, or a string separated by
     * commas.
     *
     * @throws EvalException for anything else: another type, an unknown key or name, a value out
     *     of range
     */
    static ScriptUpstreamPolicy parse(Object result) throws EvalException {
        if (result == Starlark.NONE) return NONE;
        if (!(result instanceof Dict<?, ?> dict)) {
            throw Starlark.errorf("upstream_policy must return None or a dict, not %s", Starlark.type(result));
        }
        RetryPolicy.Builder retry = null;
        Duration maxStreamDuration = null;
        Duration streamIdleTimeout = null;
        for (Map.Entry<?, ?> e : dict.entrySet()) {
            if (!(e.getKey() instanceof String key)) {
                throw Starlark.errorf("upstream_policy keys are strings, not %s", Starlark.type(e.getKey()));
            }
            if (!KEYS.contains(key)) {
                throw Starlark.errorf("upstream_policy: unknown key \"%s\" (%s)", key, String.join(", ", KEYS));
            }
            Object value = e.getValue();
            if (value == Starlark.NONE) continue;
            try {
                switch (key) {
                    case "max_stream_duration_ms" -> maxStreamDuration = Duration.ofMillis(millis(key, value));
                    case "stream_idle_timeout_ms" -> streamIdleTimeout = Duration.ofMillis(millis(key, value));
                    default -> {
                        if (retry == null) retry = RetryPolicy.builder();
                        switch (key) {
                            case "retry_on" -> retry.retryOn(retryOn(value));
                            case "num_retries" -> retry.numRetries(Math.toIntExact(millis(key, value)));
                            case "per_try_timeout_ms" -> retry.perTryTimeout(Duration.ofMillis(millis(key, value)));
                            case "retriable_status_codes" -> retry.retriableStatusCodes(statusCodes(value));
                            default -> throw new AssertionError(key);
                        }
                    }
                }
            } catch (IllegalArgumentException | ArithmeticException x) {
                throw Starlark.errorf("upstream_policy: %s: %s", key, x.getMessage());
            }
        }
        return new ScriptUpstreamPolicy(retry == null ? null : retry.build(), maxStreamDuration, streamIdleTimeout);
    }

    /** A non-negative int: milliseconds, or a count. */
    private static long millis(String key, Object value) throws EvalException {
        if (!(value instanceof StarlarkInt i)) {
            throw Starlark.errorf("upstream_policy: %s must be an int, not %s", key, Starlark.type(value));
        }
        long n = i.toLong(key);
        if (n < 0) throw Starlark.errorf("upstream_policy: %s must not be negative: %d", key, n);
        return n;
    }

    private static Set<RetryPolicy.RetryOn> retryOn(Object value) throws EvalException {
        if (value instanceof String list) return RetryPolicy.parseRetryOn(list);
        EnumSet<RetryPolicy.RetryOn> on = EnumSet.noneOf(RetryPolicy.RetryOn.class);
        for (Object item : sequence("retry_on", value, "a string or a list of strings")) {
            if (!(item instanceof String name)) {
                throw Starlark.errorf("upstream_policy: retry_on lists hold strings, not %s", Starlark.type(item));
            }
            on.add(RetryPolicy.RetryOn.ofEnvoyName(name));
        }
        return on;
    }

    private static Set<Integer> statusCodes(Object value) throws EvalException {
        if (value instanceof String list) return RetryPolicy.parseStatusCodes(list);
        Set<Integer> codes = new TreeSet<>();
        for (Object item : sequence("retriable_status_codes", value, "a list of ints or a string")) {
            if (!(item instanceof StarlarkInt i)) {
                throw Starlark.errorf("upstream_policy: retriable_status_codes lists hold ints, not %s",
                        Starlark.type(item));
            }
            codes.add(i.toInt("a status code"));
        }
        return codes;
    }

    private static Iterable<?> sequence(String key, Object value, String expected) throws EvalException {
        if (value instanceof StarlarkList<?> || value instanceof Tuple) return (Iterable<?>) value;
        throw Starlark.errorf("upstream_policy: %s must be %s, not %s", key, expected, Starlark.type(value));
    }
}
