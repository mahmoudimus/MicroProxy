package org.microproxy;

import java.time.Duration;
import java.util.Collections;
import java.util.EnumSet;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.StringJoiner;
import java.util.TreeSet;

/**
 * Envoy's retry policy for requests to origin servers: which failures and responses send a request
 * again ({@link RetryOn}), how many times ({@link #numRetries()}), how long each attempt may wait
 * for the response head ({@link #perTryTimeout()}), and how long to wait between attempts ({@link
 * #backoff()}). Set it for the whole proxy with {@link HttpProxyServerBootstrap#withRetryPolicy},
 * {@code --retry-on} and the flags beside it, or the {@code retry_on} property, and for one request
 * with {@link HttpFilters#retryPolicy()}; without one (the
 * default) the proxy retries only what it always has: a request on a kept-alive connection the
 * server had closed, a stream an HTTP/2 or HTTP/3 server did not process, and the next route of a
 * {@link ChainedProxyManager}.
 *
 * <p>A request is retried only when it is safe to send again:
 *
 * <ul>
 *   <li>its method is idempotent ({@code GET}, {@code HEAD}, {@code OPTIONS}, {@code TRACE},
 *       {@code PUT}, {@code DELETE}), unless {@link Builder#retryNonIdempotent(boolean)} opts in
 *       to the others ({@code POST}, {@code PATCH}, ...); {@code CONNECT}, WebSocket and other
 *       upgrades never are;
 *   <li>its body, if any, is replayable: the proxy reads a body of at most {@link
 *       #maxReplayBytes()} in full before the first attempt, and streams a larger one, which is
 *       then never retried;
 *   <li>no part of the response has reached the client: a retry is decided before filters see
 *       the response head, and an interim ({@code 1xx}) response relayed to the client ends the
 *       chance of one.
 * </ul>
 *
 * <p>The defaults are Envoy's: one retry, no per-try timeout, and a backoff of 25 ms doubling up
 * to 250 ms, each wait a random time up to that ceiling. Envoy's policy has no default retry
 * conditions, and neither has this one: {@link Builder#retryOn} names them.
 *
 * <p>A {@link #budget() retry budget} limits the retries in progress to each upstream to a share
 * of its requests in progress, as Envoy's {@code retry_budget}; there is none by default.
 *
 * <p>Instances are immutable and thread-safe, and equal when they retry the same way.
 */
public final class RetryPolicy {

    /** Envoy's default number of retries. */
    public static final int DEFAULT_NUM_RETRIES = 1;

    /** The largest request body read in full, so that the request can be sent again, by default: 64 KiB. */
    public static final int DEFAULT_MAX_REPLAY_BYTES = 64 * 1024;

    /** Envoy's backoff: 25 ms, doubling up to 250 ms, with full jitter, and no budget beyond {@link #numRetries()}. */
    private static final RetryBackoff DEFAULT_BACKOFF =
            RetryBackoff.exponentialWithJitter(Duration.ofMillis(25), Duration.ofMillis(250)).unbudgeted();

    /**
     * What makes the proxy send a request again, by Envoy's {@code retry_on} names. As in Envoy,
     * the broad conditions include the narrow ones: {@link #FIVE_XX} and {@link #GATEWAY_ERROR}
     * also retry what {@link #RESET} does, and {@link #RESET} what {@link #CONNECT_FAILURE} and
     * {@link #REFUSED_STREAM} do.
     */
    public enum RetryOn {
        /**
         * {@code connect-failure}: no connection could be made to the server (refused, timed out,
         * its TLS handshake failed). A name that does not resolve, and a circuit breaker that is
         * open, are not retried.
         */
        CONNECT_FAILURE("connect-failure"),
        /**
         * {@code reset}: the server did not answer: it closed or reset the connection or stream
         * before its response head was complete, sent a malformed one, or did not send it within
         * the {@link RetryPolicy#perTryTimeout() per-try timeout}. Includes {@link
         * #CONNECT_FAILURE} and {@link #REFUSED_STREAM}.
         */
        RESET("reset"),
        /**
         * {@code refused-stream}: an HTTP/2 server reset the stream with {@code REFUSED_STREAM}
         * (or an HTTP/3 server with {@code H3_REQUEST_REJECTED}), after the few such streams the
         * proxy sends again on its own.
         */
        REFUSED_STREAM("refused-stream"),
        /** {@code 5xx}: any {@code 5xx} response, and whatever {@link #RESET} retries. */
        FIVE_XX("5xx"),
        /** {@code gateway-error}: a {@code 502}, {@code 503} or {@code 504} response, and whatever {@link #RESET} retries. */
        GATEWAY_ERROR("gateway-error"),
        /** {@code retriable-status-codes}: a response whose status is one of {@link RetryPolicy#retriableStatusCodes()}. */
        RETRIABLE_STATUS_CODES("retriable-status-codes"),
        /** {@code retriable-4xx}: a {@code 409 Conflict} response, the only one in Envoy's category. */
        RETRIABLE_4XX("retriable-4xx");

        private final String envoyName;

        RetryOn(String envoyName) {
            this.envoyName = envoyName;
        }

        /**
         * Envoy's name for the condition, as {@code --retry-on} and the {@code retry_on} property take it.
         *
         * @return the name, such as {@code connect-failure}
         */
        public String envoyName() {
            return envoyName;
        }

        /**
         * The condition Envoy calls {@code name} (case-insensitive).
         *
         * @param name a name such as {@code 5xx} or {@code gateway-error}
         * @return the condition
         * @throws IllegalArgumentException if no condition has that name
         */
        public static RetryOn ofEnvoyName(String name) {
            Objects.requireNonNull(name, "name");
            String n = name.strip().toLowerCase(Locale.ROOT);
            for (RetryOn on : values()) {
                if (on.envoyName.equals(n)) return on;
            }
            StringJoiner known = new StringJoiner(", ");
            for (RetryOn on : values()) known.add(on.envoyName);
            throw new IllegalArgumentException("unknown or unsupported retry_on condition: " + name.strip()
                    + " (" + known + ")");
        }
    }

    private final Set<RetryOn> retryOn;
    private final int numRetries;
    private final Duration perTryTimeout;
    private final RetryBackoff backoff;
    private final Set<Integer> retriableStatusCodes;
    private final boolean retryNonIdempotent;
    private final int maxReplayBytes;
    private final Budget budget;

    /**
     * Envoy's {@code retry_budget}: the retries in progress to one upstream may be at most {@code
     * percent} of the requests in progress to it (those retrying among them), and never fewer than
     * {@code minRetryConcurrency} ({@link #maxRetries(long)}). A retry the budget has no room for
     * is not sent: the attempt's failure or response stands, with the {@code UO} response flag,
     * and counts as {@code upstream_rq_retry_overflow}, as a retry the upstream's {@code
     * max_retries} circuit breaker refuses does. As in Envoy, a budget overrides {@code
     * max_retries}: a retry under a policy with one needs room in the budget only (its retries
     * still count against {@code max_retries}, for retries under policies without a budget).
     *
     * <p>Envoy's defaults, which a budget set without them takes ({@link #defaults()}), are 20%
     * and 3. Envoy keeps the budget with the cluster's circuit breakers, so a route's own retry
     * policy cannot leave it; here a request's own policy ({@link HttpFilters#retryPolicy()})
     * without a budget keeps the proxy's.
     *
     * @param percent the share of the requests in progress that may be retries, from 0 to 100
     * @param minRetryConcurrency the retries in progress always allowed, whatever the share, at least 0
     */
    public record Budget(double percent, int minRetryConcurrency) {

        /** Envoy's default {@code budget_percent}. */
        public static final double DEFAULT_PERCENT = 20.0;

        /** Envoy's default {@code min_retry_concurrency}. */
        public static final int DEFAULT_MIN_RETRY_CONCURRENCY = 3;

        /**
         * Checks the values.
         *
         * @throws IllegalArgumentException if {@code percent} is not a number from 0 to 100, or
         *     {@code minRetryConcurrency} is negative
         */
        public Budget {
            if (!(percent >= 0 && percent <= 100)) {
                throw new IllegalArgumentException("retry budget percent must be from 0 to 100: " + percent);
            }
            if (minRetryConcurrency < 0) {
                throw new IllegalArgumentException("min_retry_concurrency must be at least 0: " + minRetryConcurrency);
            }
        }

        /**
         * Envoy's defaults: 20% of the requests in progress, at least 3 retries.
         *
         * @return the default budget
         */
        public static Budget defaults() {
            return new Budget(DEFAULT_PERCENT, DEFAULT_MIN_RETRY_CONCURRENCY);
        }

        /**
         * How many retries may be in progress to an upstream with {@code activeRequests} requests
         * in progress: {@code percent} of them, rounded down, but at least {@code
         * minRetryConcurrency}, as Envoy computes it.
         *
         * @param activeRequests the requests in progress to the upstream, at least 0
         * @return the most retries in progress allowed
         */
        public long maxRetries(long activeRequests) {
            long share = (long) (percent / 100.0 * Math.max(0, activeRequests));
            return Math.max(share, minRetryConcurrency);
        }

        /**
         * Parses {@code <percent>[,<min_retry_concurrency>]}, such as {@code 20,3}: a percent
         * alone keeps Envoy's minimum of 3, and {@code default} is Envoy's {@code 20,3}.
         *
         * @param spec the text to parse
         * @return the budget
         * @throws IllegalArgumentException if a number is malformed or out of range
         */
        public static Budget parse(String spec) {
            Objects.requireNonNull(spec, "spec");
            String text = spec.strip();
            if (text.equalsIgnoreCase("default")) return defaults();
            String[] parts = text.split(",", -1);
            if (parts.length > 2) {
                throw new IllegalArgumentException("retry budget needs <percent>[,<min_retry_concurrency>]: " + spec);
            }
            try {
                double percent = Double.parseDouble(parts[0].strip());
                int min = parts.length == 2 ? Integer.parseInt(parts[1].strip()) : DEFAULT_MIN_RETRY_CONCURRENCY;
                return new Budget(percent, min);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("retry budget needs <percent>[,<min_retry_concurrency>]: " + spec, e);
            }
        }

        /**
         * {@return the budget in the form {@link #parse} reads, such as {@code 20,3}}
         */
        public String spec() {
            String p = percent == Math.rint(percent) ? Long.toString((long) percent) : Double.toString(percent);
            return p + "," + minRetryConcurrency;
        }
    }

    private RetryPolicy(Builder b) {
        this.retryOn = Collections.unmodifiableSet(EnumSet.copyOf(b.retryOn));
        this.numRetries = b.numRetries;
        this.perTryTimeout = b.perTryTimeout;
        this.backoff = b.backoff;
        this.retriableStatusCodes = Collections.unmodifiableSet(new TreeSet<>(b.retriableStatusCodes));
        this.retryNonIdempotent = b.retryNonIdempotent;
        this.maxReplayBytes = b.maxReplayBytes;
        this.budget = b.budget;
    }

    /**
     * A builder with the defaults: no conditions, one retry, no per-try timeout, Envoy's backoff,
     * idempotent methods only, bodies up to {@link #DEFAULT_MAX_REPLAY_BYTES}.
     *
     * @return a new builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * A builder that starts from this policy's settings.
     *
     * @return a new builder
     */
    public Builder toBuilder() {
        Builder b = new Builder();
        b.retryOn = retryOn.isEmpty() ? EnumSet.noneOf(RetryOn.class) : EnumSet.copyOf(retryOn);
        b.numRetries = numRetries;
        b.perTryTimeout = perTryTimeout;
        b.backoff = backoff;
        b.retriableStatusCodes = new TreeSet<>(retriableStatusCodes);
        b.retryNonIdempotent = retryNonIdempotent;
        b.maxReplayBytes = maxReplayBytes;
        b.budget = budget;
        return b;
    }

    /**
     * Envoy's default backoff: 25 ms before the first retry, doubling up to 250 ms, each wait a
     * random time up to that ceiling ({@link RetryBackoff#exponentialWithJitter}), without a
     * budget: {@link #numRetries()} bounds the waits.
     *
     * @return the default backoff
     */
    public static RetryBackoff defaultBackoff() {
        return DEFAULT_BACKOFF;
    }

    /**
     * The conditions that send a request again; empty retries nothing.
     *
     * @return the conditions, unmodifiable
     */
    public Set<RetryOn> retryOn() {
        return retryOn;
    }

    /**
     * How many times a request may be sent again, after its first attempt: a request is sent at
     * most {@code numRetries() + 1} times by the policy.
     *
     * @return the number of retries, at least 0
     */
    public int numRetries() {
        return numRetries;
    }

    /**
     * How long each attempt waits for the server's response head, from when the request has been
     * sent; empty for no limit of its own (the idle timeout still applies). An attempt that runs
     * out is retried as {@link RetryOn#RESET} says; the last one is answered {@code 504} with the
     * {@code UT} response flag.
     *
     * @return the per-try timeout, or empty
     */
    public Optional<Duration> perTryTimeout() {
        return Optional.ofNullable(perTryTimeout);
    }

    /**
     * The wait before each retry ({@link RetryBackoff#delay(int) delay(n)} before retry {@code n}).
     * A backoff with the default budget ({@link RetryBackoff#withDefaultBudget()}) has the connect
     * timeout, at most 30 seconds, for all of one request's waits.
     *
     * @return the backoff, {@link #defaultBackoff()} unless set
     */
    public RetryBackoff backoff() {
        return backoff;
    }

    /**
     * The statuses {@link RetryOn#RETRIABLE_STATUS_CODES} retries; ignored without that condition,
     * as in Envoy.
     *
     * @return the status codes, sorted and unmodifiable
     */
    public Set<Integer> retriableStatusCodes() {
        return retriableStatusCodes;
    }

    /**
     * Whether requests whose method is not idempotent ({@code POST}, {@code PATCH}, ...) are
     * retried too; Envoy retries them, but a server may have acted on one that failed.
     *
     * @return whether every method may be retried
     */
    public boolean retryNonIdempotent() {
        return retryNonIdempotent;
    }

    /**
     * The largest request body the proxy reads in full before sending the request, so that it
     * can send it again; a request with a larger body is streamed and never retried. 0 retries
     * only requests without a body.
     *
     * @return the limit in bytes
     */
    public int maxReplayBytes() {
        return maxReplayBytes;
    }

    /**
     * The retry budget: how many retries may be in progress to an upstream, as a share of its
     * requests in progress; empty for none (the default), when only the upstream's {@code
     * max_retries} circuit breaker limits them. A budget overrides {@code max_retries}.
     *
     * @return the budget, or empty
     */
    public Optional<Budget> budget() {
        return Optional.ofNullable(budget);
    }

    /**
     * Parses a list of {@code retry_on} conditions by Envoy's names, separated by commas: {@code
     * connect-failure,reset,5xx}.
     *
     * @param list the names; empty for none
     * @return the conditions
     * @throws IllegalArgumentException if a name is unknown
     */
    public static EnumSet<RetryOn> parseRetryOn(String list) {
        Objects.requireNonNull(list, "list");
        EnumSet<RetryOn> conditions = EnumSet.noneOf(RetryOn.class);
        for (String name : list.split(",")) {
            if (!name.isBlank()) conditions.add(RetryOn.ofEnvoyName(name));
        }
        return conditions;
    }

    /**
     * Parses a list of status codes separated by commas, such as {@code 503,429}.
     *
     * @param list the codes; empty for none
     * @return the codes
     * @throws IllegalArgumentException if one is not a number from 100 to 599
     */
    public static Set<Integer> parseStatusCodes(String list) {
        Objects.requireNonNull(list, "list");
        Set<Integer> codes = new TreeSet<>();
        for (String code : list.split(",")) {
            if (code.isBlank()) continue;
            int value;
            try {
                value = Integer.parseInt(code.strip());
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("not a status code: " + code.strip(), e);
            }
            codes.add(checkStatus(value));
        }
        return codes;
    }

    /**
     * Parses a backoff as {@code <base>,<max>} in milliseconds, such as {@code 25,250}: the
     * ceiling of the first wait and of every wait, each wait a random time up to its ceiling
     * (Envoy's jittered backoff), without a budget. {@code <base>} alone sets the maximum to ten
     * times it, as Envoy does; {@code 0} retries at once ({@link RetryBackoff#none()}).
     *
     * @param spec the text to parse
     * @return the backoff
     * @throws IllegalArgumentException if a number is malformed or negative, or the maximum below
     *     the base
     */
    public static RetryBackoff parseBackoff(String spec) {
        Objects.requireNonNull(spec, "spec");
        String[] parts = spec.strip().split(",", -1);
        if (parts.length > 2) throw new IllegalArgumentException("retry backoff needs <base>[,<max>] millis: " + spec);
        long base = millis(parts[0], spec);
        long max = parts.length == 2 ? millis(parts[1], spec) : base > Long.MAX_VALUE / 10 ? Long.MAX_VALUE : base * 10;
        if (base == 0 && max == 0) return RetryBackoff.none();
        return RetryBackoff.exponentialWithJitter(Duration.ofMillis(base), Duration.ofMillis(max)).unbudgeted();
    }

    private static long millis(String value, String spec) {
        try {
            return Long.parseLong(value.strip());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("retry backoff needs <base>[,<max>] millis: " + spec, e);
        }
    }

    private static int checkStatus(int code) {
        if (code < 100 || code > 599) throw new IllegalArgumentException("not a status code: " + code);
        return code;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof RetryPolicy p && retryOn.equals(p.retryOn) && numRetries == p.numRetries
                && Objects.equals(perTryTimeout, p.perTryTimeout) && backoff.equals(p.backoff)
                && retriableStatusCodes.equals(p.retriableStatusCodes) && retryNonIdempotent == p.retryNonIdempotent
                && maxReplayBytes == p.maxReplayBytes && Objects.equals(budget, p.budget);
    }

    @Override
    public int hashCode() {
        return Objects.hash(retryOn, numRetries, perTryTimeout, backoff, retriableStatusCodes, retryNonIdempotent,
                maxReplayBytes, budget);
    }

    /**
     * {@return the policy's settings, such as {@code RetryPolicy[retry_on=connect-failure,5xx,
     * num_retries=1, ...]}}
     */
    @Override
    public String toString() {
        StringJoiner on = new StringJoiner(",");
        for (RetryOn r : retryOn) on.add(r.envoyName);
        return "RetryPolicy[retry_on=" + on + ", num_retries=" + numRetries + ", per_try_timeout="
                + (perTryTimeout == null ? "none" : perTryTimeout) + ", backoff=" + backoff
                + ", retriable_status_codes=" + retriableStatusCodes + ", retry_non_idempotent=" + retryNonIdempotent
                + ", max_replay_bytes=" + maxReplayBytes + (budget == null ? "" : ", retry_budget=" + budget.spec()) + "]";
    }

    /** Builds a {@link RetryPolicy}; not thread-safe. */
    public static final class Builder {
        private EnumSet<RetryOn> retryOn = EnumSet.noneOf(RetryOn.class);
        private int numRetries = DEFAULT_NUM_RETRIES;
        private Duration perTryTimeout;
        private RetryBackoff backoff = DEFAULT_BACKOFF;
        private Set<Integer> retriableStatusCodes = new TreeSet<>();
        private boolean retryNonIdempotent;
        private int maxReplayBytes = DEFAULT_MAX_REPLAY_BYTES;
        private Budget budget;

        private Builder() {}

        /**
         * The conditions that send a request again ({@link RetryPolicy#retryOn()}), replacing any
         * set before.
         *
         * @param conditions the conditions; empty retries nothing
         * @return this builder
         */
        public Builder retryOn(Set<RetryOn> conditions) {
            Objects.requireNonNull(conditions, "conditions");
            EnumSet<RetryOn> copy = EnumSet.noneOf(RetryOn.class);
            for (RetryOn on : conditions) copy.add(Objects.requireNonNull(on, "condition"));
            this.retryOn = copy;
            return this;
        }

        /**
         * The conditions that send a request again, replacing any set before.
         *
         * @param conditions the conditions
         * @return this builder
         */
        public Builder retryOn(RetryOn... conditions) {
            return retryOn(new java.util.HashSet<>(java.util.Arrays.asList(conditions)));
        }

        /**
         * How many times a request may be sent again ({@link RetryPolicy#numRetries()}).
         *
         * @param numRetries at least 0
         * @return this builder
         * @throws IllegalArgumentException if negative
         */
        public Builder numRetries(int numRetries) {
            if (numRetries < 0) throw new IllegalArgumentException("num_retries must be at least 0: " + numRetries);
            this.numRetries = numRetries;
            return this;
        }

        /**
         * How long each attempt waits for the response head ({@link RetryPolicy#perTryTimeout()}).
         *
         * @param timeout a positive time, or null (or zero) for none
         * @return this builder
         * @throws IllegalArgumentException if negative
         */
        public Builder perTryTimeout(Duration timeout) {
            if (timeout != null && timeout.isNegative()) {
                throw new IllegalArgumentException("per_try_timeout must not be negative: " + timeout);
            }
            this.perTryTimeout = timeout == null || timeout.isZero() ? null : timeout;
            return this;
        }

        /**
         * The wait before each retry ({@link RetryPolicy#backoff()}).
         *
         * @param backoff the backoff; {@link RetryBackoff#none()} retries at once
         * @return this builder
         */
        public Builder backoff(RetryBackoff backoff) {
            this.backoff = Objects.requireNonNull(backoff, "backoff");
            return this;
        }

        /**
         * The statuses {@link RetryOn#RETRIABLE_STATUS_CODES} retries, replacing any set before.
         *
         * @param codes status codes from 100 to 599
         * @return this builder
         * @throws IllegalArgumentException if a code is out of range
         */
        public Builder retriableStatusCodes(Set<Integer> codes) {
            Objects.requireNonNull(codes, "codes");
            Set<Integer> copy = new TreeSet<>();
            for (Integer code : codes) copy.add(checkStatus(Objects.requireNonNull(code, "code")));
            this.retriableStatusCodes = copy;
            return this;
        }

        /**
         * The statuses {@link RetryOn#RETRIABLE_STATUS_CODES} retries, replacing any set before.
         *
         * @param codes status codes from 100 to 599
         * @return this builder
         * @throws IllegalArgumentException if a code is out of range
         */
        public Builder retriableStatusCodes(int... codes) {
            Set<Integer> set = new TreeSet<>();
            for (int code : codes) set.add(code);
            return retriableStatusCodes(set);
        }

        /**
         * Whether requests whose method is not idempotent are retried too ({@link
         * RetryPolicy#retryNonIdempotent()}); false by default.
         *
         * @param retry whether to retry every method
         * @return this builder
         */
        public Builder retryNonIdempotent(boolean retry) {
            this.retryNonIdempotent = retry;
            return this;
        }

        /**
         * The largest request body read in full so the request can be sent again ({@link
         * RetryPolicy#maxReplayBytes()}).
         *
         * @param bytes at least 0
         * @return this builder
         * @throws IllegalArgumentException if negative
         */
        public Builder maxReplayBytes(int bytes) {
            if (bytes < 0) throw new IllegalArgumentException("max replay bytes must be at least 0: " + bytes);
            this.maxReplayBytes = bytes;
            return this;
        }

        /**
         * The retry budget ({@link RetryPolicy#budget()}): at most {@code percent} of the requests
         * in progress to an upstream may be retries, and always {@code minRetryConcurrency}.
         *
         * @param percent from 0 to 100; Envoy's default is {@value Budget#DEFAULT_PERCENT}
         * @param minRetryConcurrency at least 0; Envoy's default is {@value Budget#DEFAULT_MIN_RETRY_CONCURRENCY}
         * @return this builder
         * @throws IllegalArgumentException if a value is out of range
         */
        public Builder budget(double percent, int minRetryConcurrency) {
            return budget(new Budget(percent, minRetryConcurrency));
        }

        /**
         * The retry budget ({@link RetryPolicy#budget()}), replacing any set before.
         *
         * @param budget the budget, or null for none
         * @return this builder
         */
        public Builder budget(Budget budget) {
            this.budget = budget;
            return this;
        }

        /**
         * The policy as configured.
         *
         * @return the policy
         */
        public RetryPolicy build() {
            return new RetryPolicy(this);
        }
    }
}
