package org.microproxy;

import java.time.Duration;
import java.util.Locale;
import java.util.Objects;

/**
 * Envoy's outlier detection for the proxy's upstreams, by consecutive failures: an upstream that
 * fails {@link #consecutive5xx()} times in a row is ejected, taken out of the routes for a while,
 * and returns once its ejection time is over; and by success rate and failure percentage, comparing
 * the upstreams of a group over each {@link #interval()}.
 *
 * <p>An upstream is what the {@linkplain CircuitBreakers circuit breakers} count against: a
 * chained proxy (by its address) for what goes through one, and a destination {@code host:port}
 * for what goes straight to the server. What counts as a failure, as in Envoy when local and
 * external errors are not told apart:
 *
 * <ul>
 *   <li>a {@code 5xx} response (the chained proxy's, for an upstream that is one), and for {@link
 *       #consecutiveGatewayFailure()} a {@code 502}, {@code 503} or {@code 504} only;
 *   <li>a connection that could not be made (refused, timed out, its TLS handshake failed, a
 *       chained proxy that did not answer its {@code CONNECT} or SOCKS request), counted as a
 *       {@code 503}; a chained proxy's refusal with a status counts as that status;
 *   <li>a server that reset or closed the connection (or stream) before its response head
 *       ({@code 503}), or did not send it in time ({@code 504}).
 * </ul>
 *
 * <p>Any other response resets the upstream's counts, and so does a {@code CONNECT} tunnel made
 * through it (Envoy's TCP proxy reports a connection as a final success). A name that does not
 * resolve and an open circuit breaker are no failure of the upstream. A request that ends before
 * its response because its client left, or the proxy ended it for the client's side ({@code
 * request_timeout}, {@code max_stream_duration}, {@code drain_timeout}), counts as neither.
 *
 * <p>An ejected chained proxy is passed over by the routes of a {@link ChainedProxyManager}, as
 * one whose connection failed would be; a request whose every route is ejected, such as one that
 * goes straight to an ejected server, is answered {@code 503} at once with the {@code UH} response
 * flag ({@link ProxyFailure.NoHealthyUpstream}).
 *
 * <p>An upstream is ejected for {@link #baseEjectionTime()} times the number of times it has been
 * ejected, at most {@link #maxEjectionTime()}; that number goes down by one for every {@link
 * #interval()} the upstream stays in service. {@link #maxEjectionPercent()} limits how many of a
 * request's routes may be ejected at once: the chained proxies (and the direct connection) a
 * {@link ChainedProxyManager} offers for it, or the one server it goes straight to.
 *
 * <p><b>Success rate and failure percentage.</b> These judge an upstream next to the others of
 * its group, Envoy's cluster: the endpoints of a reverse proxy's {@linkplain UpstreamCluster
 * cluster}, or the routes a {@link ChainedProxyManager} offers. A request that goes straight to
 * the one server it names has no group, and only the consecutive counts apply to it. Over each
 * {@link #interval()}, an upstream of a group counts its requests and their failures (as above:
 * a {@code 5xx}, a failed connection, a reset or a timeout). At the interval's end, the upstreams
 * with {@link #successRateRequestVolume()} requests or more are compared when there are at least
 * {@link #successRateMinimumHosts()} of them: one whose success rate is below the mean less
 * {@link #successRateStdevFactor()} thousandths of the standard deviation is an outlier.
 * Likewise one with {@link #failurePercentageRequestVolume()} requests or more whose failures
 * are {@link #failurePercentageThreshold()} percent of them or more, when there are at least
 * {@link #failurePercentageMinimumHosts()} such upstreams. An upstream listed by two groups is
 * counted in each apart. Unlike Envoy, which looks on a timer, an interval is judged when the
 * group's first result after it comes in, and dropped if that comes an interval or more later.
 *
 * <p>The defaults are Envoy's: {@code consecutive_5xx} 5, enforced 100%; {@code
 * consecutive_gateway_failure} 5, enforced 0% (detected and counted, never ejecting); success
 * rate on groups of 5 upstreams with 100 requests in an interval, 1.9 standard deviations below
 * the mean, enforced 100%; failure percentage of 85% on groups of 5 upstreams with 50 requests,
 * enforced 0%; a base
 * ejection time of 30 s, at most 300 s; at most 10% of the routes ejected, so that a route of fewer
 * than ten upstreams ejects none unless {@link #maxEjectionPercent()} is raised or {@link
 * #alwaysEjectOneHost()} is set. Outlier detection is off unless set with {@link
 * HttpProxyServerBootstrap#withOutlierDetection}, {@code --outlier-detection} or the {@code
 * outlier_detection} property.
 *
 * <p>Instances are immutable and thread-safe, and equal when they detect the same way.
 */
public final class OutlierDetection {

    /** Envoy's default for {@code consecutive_5xx} and {@code consecutive_gateway_failure}. */
    public static final int DEFAULT_CONSECUTIVE_FAILURES = 5;

    /** Envoy's default {@code base_ejection_time}: 30 s. */
    public static final Duration DEFAULT_BASE_EJECTION_TIME = Duration.ofSeconds(30);

    /** Envoy's default {@code max_ejection_time}, when it is no shorter than the base: 300 s. */
    public static final Duration DEFAULT_MAX_EJECTION_TIME = Duration.ofSeconds(300);

    /** Envoy's default {@code interval}: 10 s. */
    public static final Duration DEFAULT_INTERVAL = Duration.ofSeconds(10);

    /** Envoy's default {@code max_ejection_percent}: 10. */
    public static final int DEFAULT_MAX_EJECTION_PERCENT = 10;

    private static final OutlierDetection DEFAULTS = new Builder().build();

    private final int consecutive5xx;
    private final int consecutiveGatewayFailure;
    private final int enforcingConsecutive5xx;
    private final int enforcingConsecutiveGatewayFailure;
    private final Duration baseEjectionTime;
    private final Duration maxEjectionTime;
    /** The {@code max_ejection_time} set, or null for the default (which follows the base time). */
    private final Duration maxEjectionTimeSet;
    private final Duration interval;
    private final int maxEjectionPercent;
    private final boolean alwaysEjectOneHost;
    private final int successRateMinimumHosts;
    private final int successRateRequestVolume;
    private final int successRateStdevFactor;
    private final int enforcingSuccessRate;
    private final int failurePercentageThreshold;
    private final int failurePercentageMinimumHosts;
    private final int failurePercentageRequestVolume;
    private final int enforcingFailurePercentage;

    private OutlierDetection(Builder b) {
        this.consecutive5xx = b.consecutive5xx;
        this.consecutiveGatewayFailure = b.consecutiveGatewayFailure;
        this.enforcingConsecutive5xx = b.enforcingConsecutive5xx;
        this.enforcingConsecutiveGatewayFailure = b.enforcingConsecutiveGatewayFailure;
        this.baseEjectionTime = b.baseEjectionTime;
        this.maxEjectionTimeSet = b.maxEjectionTime;
        if (b.maxEjectionTime == null) {
            // As in Envoy: the default, or the base when that is longer.
            this.maxEjectionTime = DEFAULT_MAX_EJECTION_TIME.compareTo(b.baseEjectionTime) >= 0
                    ? DEFAULT_MAX_EJECTION_TIME : b.baseEjectionTime;
        } else if (b.maxEjectionTime.compareTo(b.baseEjectionTime) < 0) {
            throw new IllegalArgumentException("max_ejection_time (" + b.maxEjectionTime.toMillis()
                    + " ms) cannot be shorter than base_ejection_time (" + b.baseEjectionTime.toMillis() + " ms)");
        } else {
            this.maxEjectionTime = b.maxEjectionTime;
        }
        this.interval = b.interval;
        this.maxEjectionPercent = b.maxEjectionPercent;
        this.alwaysEjectOneHost = b.alwaysEjectOneHost;
        this.successRateMinimumHosts = b.successRateMinimumHosts;
        this.successRateRequestVolume = b.successRateRequestVolume;
        this.successRateStdevFactor = b.successRateStdevFactor;
        this.enforcingSuccessRate = b.enforcingSuccessRate;
        this.failurePercentageThreshold = b.failurePercentageThreshold;
        this.failurePercentageMinimumHosts = b.failurePercentageMinimumHosts;
        this.failurePercentageRequestVolume = b.failurePercentageRequestVolume;
        this.enforcingFailurePercentage = b.enforcingFailurePercentage;
    }

    /**
     * Envoy's defaults, as the class describes them.
     *
     * @return the default settings
     */
    public static OutlierDetection defaults() {
        return DEFAULTS;
    }

    /**
     * A builder with Envoy's defaults.
     *
     * @return a new builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * A builder that starts from these settings.
     *
     * @return a new builder
     */
    public Builder toBuilder() {
        Builder b = new Builder();
        b.consecutive5xx = consecutive5xx;
        b.consecutiveGatewayFailure = consecutiveGatewayFailure;
        b.enforcingConsecutive5xx = enforcingConsecutive5xx;
        b.enforcingConsecutiveGatewayFailure = enforcingConsecutiveGatewayFailure;
        b.baseEjectionTime = baseEjectionTime;
        b.maxEjectionTime = maxEjectionTimeSet;
        b.interval = interval;
        b.maxEjectionPercent = maxEjectionPercent;
        b.alwaysEjectOneHost = alwaysEjectOneHost;
        b.successRateMinimumHosts = successRateMinimumHosts;
        b.successRateRequestVolume = successRateRequestVolume;
        b.successRateStdevFactor = successRateStdevFactor;
        b.enforcingSuccessRate = enforcingSuccessRate;
        b.failurePercentageThreshold = failurePercentageThreshold;
        b.failurePercentageMinimumHosts = failurePercentageMinimumHosts;
        b.failurePercentageRequestVolume = failurePercentageRequestVolume;
        b.enforcingFailurePercentage = enforcingFailurePercentage;
        return b;
    }

    /**
     * {@code consecutive_5xx}: how many failures in a row (any {@code 5xx}, and the failures the
     * class lists) eject an upstream; 0 turns this detection off.
     *
     * @return the count, 5 by default
     */
    public int consecutive5xx() {
        return consecutive5xx;
    }

    /**
     * {@code consecutive_gateway_failure}: how many {@code 502}, {@code 503} or {@code 504}
     * responses (or connection failures) in a row eject an upstream; 0 turns this detection off.
     *
     * @return the count, 5 by default
     */
    public int consecutiveGatewayFailure() {
        return consecutiveGatewayFailure;
    }

    /**
     * {@code enforcing_consecutive_5xx}: the chance, in percent, that a {@link #consecutive5xx()}
     * detection ejects the upstream.
     *
     * @return 0 to 100, 100 by default
     */
    public int enforcingConsecutive5xx() {
        return enforcingConsecutive5xx;
    }

    /**
     * {@code enforcing_consecutive_gateway_failure}: the chance, in percent, that a {@link
     * #consecutiveGatewayFailure()} detection ejects the upstream.
     *
     * @return 0 to 100, 0 by default (detected and counted, never ejecting)
     */
    public int enforcingConsecutiveGatewayFailure() {
        return enforcingConsecutiveGatewayFailure;
    }

    /**
     * {@code base_ejection_time}: how long an upstream ejected for the first time stays out; each
     * further ejection multiplies it by the number of ejections.
     *
     * @return the time, 30 s by default
     */
    public Duration baseEjectionTime() {
        return baseEjectionTime;
    }

    /**
     * {@code max_ejection_time}: the longest an ejection lasts.
     *
     * @return the time, 300 s (or {@link #baseEjectionTime()} if longer) by default
     */
    public Duration maxEjectionTime() {
        return maxEjectionTime;
    }

    /**
     * {@code interval}: each one an upstream spends in service takes one from the number of
     * times it has been ejected, which multiplies its next ejection time.
     *
     * @return the interval, 10 s by default
     */
    public Duration interval() {
        return interval;
    }

    /**
     * {@code max_ejection_percent}: the largest share, in percent, of a request's routes that may
     * be ejected at once. An ejection that would go over it is not made, and {@code
     * outlier_detection.ejections_overflow} counts it.
     *
     * @return 0 to 100, 10 by default
     */
    public int maxEjectionPercent() {
        return maxEjectionPercent;
    }

    /**
     * {@code always_eject_one_host}: whether an upstream may be ejected whatever {@link
     * #maxEjectionPercent()} says, as long as no other of its routes is.
     *
     * @return false by default
     */
    public boolean alwaysEjectOneHost() {
        return alwaysEjectOneHost;
    }

    /**
     * {@code success_rate_minimum_hosts}: how many upstreams of a group must each have {@link
     * #successRateRequestVolume()} requests in an {@link #interval()} for success-rate detection to
     * look at the group.
     *
     * @return 5 by default
     */
    public int successRateMinimumHosts() {
        return successRateMinimumHosts;
    }

    /**
     * {@code success_rate_request_volume}: how many requests an upstream must have in an {@link
     * #interval()} for its success rate to count.
     *
     * @return 100 by default
     */
    public int successRateRequestVolume() {
        return successRateRequestVolume;
    }

    /**
     * {@code success_rate_stdev_factor}: how far below the group's mean success rate, in
     * thousandths of its standard deviation, an upstream's must be to be an outlier: 1900 for 1.9
     * standard deviations.
     *
     * @return 1900 by default
     */
    public int successRateStdevFactor() {
        return successRateStdevFactor;
    }

    /**
     * {@code enforcing_success_rate}: the chance, in percent, that a success-rate detection ejects
     * the upstream.
     *
     * @return 100 by default
     */
    public int enforcingSuccessRate() {
        return enforcingSuccessRate;
    }

    /**
     * {@code failure_percentage_threshold}: the share of failed requests, in percent, at or above
     * which an upstream is an outlier by failure percentage.
     *
     * @return 85 by default
     */
    public int failurePercentageThreshold() {
        return failurePercentageThreshold;
    }

    /**
     * {@code failure_percentage_minimum_hosts}: how many upstreams of a group must each have {@link
     * #failurePercentageRequestVolume()} requests in an {@link #interval()} for failure-percentage
     * detection to look at the group.
     *
     * @return 5 by default
     */
    public int failurePercentageMinimumHosts() {
        return failurePercentageMinimumHosts;
    }

    /**
     * {@code failure_percentage_request_volume}: how many requests an upstream must have in an
     * {@link #interval()} for its failure percentage to count.
     *
     * @return 50 by default
     */
    public int failurePercentageRequestVolume() {
        return failurePercentageRequestVolume;
    }

    /**
     * {@code enforcing_failure_percentage}: the chance, in percent, that a failure-percentage
     * detection ejects the upstream; 0 (the default) counts detections without ejecting.
     *
     * @return 0 by default
     */
    public int enforcingFailurePercentage() {
        return enforcingFailurePercentage;
    }

    /**
     * Reads settings as {@code --outlier-detection} and the {@code outlier_detection} property
     * take them: {@code default} (or nothing) for {@link #defaults()}, or {@code name=value} pairs
     * separated by commas, each changing a default: {@code consecutive_5xx}, {@code
     * consecutive_gateway_failure}, {@code enforcing_consecutive_5xx}, {@code
     * enforcing_consecutive_gateway_failure}, {@code max_ejection_percent} (numbers), {@code
     * base_ejection_time}, {@code max_ejection_time}, {@code interval} (milliseconds), {@code
     * always_eject_one_host} ({@code true} or {@code false}), and the success-rate and
     * failure-percentage settings, numbers: {@code success_rate_minimum_hosts}, {@code
     * success_rate_request_volume}, {@code success_rate_stdev_factor}, {@code
     * enforcing_success_rate}, {@code failure_percentage_threshold}, {@code
     * failure_percentage_minimum_hosts}, {@code failure_percentage_request_volume} and {@code
     * enforcing_failure_percentage}.
     *
     * @param spec the settings
     * @return the settings read
     * @throws IllegalArgumentException if a name is unknown or a value is invalid
     */
    public static OutlierDetection parse(String spec) {
        Objects.requireNonNull(spec, "spec");
        String text = spec.strip();
        Builder b = builder();
        if (text.isEmpty() || text.equalsIgnoreCase("default")) return b.build();
        for (String pair : text.split(",")) {
            String field = pair.strip();
            if (field.isEmpty()) continue;
            int eq = field.indexOf('=');
            if (eq < 0) throw new IllegalArgumentException("outlier detection setting needs name=value: " + field);
            String name = field.substring(0, eq).strip().toLowerCase(Locale.ROOT);
            String value = field.substring(eq + 1).strip();
            switch (name) {
                case "consecutive_5xx" -> b.consecutive5xx(number(name, value));
                case "consecutive_gateway_failure" -> b.consecutiveGatewayFailure(number(name, value));
                case "enforcing_consecutive_5xx" -> b.enforcingConsecutive5xx(number(name, value));
                case "enforcing_consecutive_gateway_failure" -> b.enforcingConsecutiveGatewayFailure(number(name, value));
                case "max_ejection_percent" -> b.maxEjectionPercent(number(name, value));
                case "base_ejection_time" -> b.baseEjectionTime(Duration.ofMillis(number(name, value)));
                case "max_ejection_time" -> b.maxEjectionTime(Duration.ofMillis(number(name, value)));
                case "interval" -> b.interval(Duration.ofMillis(number(name, value)));
                case "always_eject_one_host" -> {
                    if (!value.equalsIgnoreCase("true") && !value.equalsIgnoreCase("false")) {
                        throw new IllegalArgumentException("always_eject_one_host must be true or false: " + value);
                    }
                    b.alwaysEjectOneHost(Boolean.parseBoolean(value));
                }
                case "success_rate_minimum_hosts" -> b.successRateMinimumHosts(number(name, value));
                case "success_rate_request_volume" -> b.successRateRequestVolume(number(name, value));
                case "success_rate_stdev_factor" -> b.successRateStdevFactor(number(name, value));
                case "enforcing_success_rate" -> b.enforcingSuccessRate(number(name, value));
                case "failure_percentage_threshold" -> b.failurePercentageThreshold(number(name, value));
                case "failure_percentage_minimum_hosts" -> b.failurePercentageMinimumHosts(number(name, value));
                case "failure_percentage_request_volume" -> b.failurePercentageRequestVolume(number(name, value));
                case "enforcing_failure_percentage" -> b.enforcingFailurePercentage(number(name, value));
                default -> throw new IllegalArgumentException("unknown outlier detection setting: " + name
                        + " (consecutive_5xx, consecutive_gateway_failure, enforcing_consecutive_5xx,"
                        + " enforcing_consecutive_gateway_failure, base_ejection_time, max_ejection_time, interval,"
                        + " max_ejection_percent, always_eject_one_host, success_rate_minimum_hosts,"
                        + " success_rate_request_volume, success_rate_stdev_factor, enforcing_success_rate,"
                        + " failure_percentage_threshold, failure_percentage_minimum_hosts,"
                        + " failure_percentage_request_volume, enforcing_failure_percentage)");
            }
        }
        return b.build();
    }

    private static int number(String name, String text) {
        try {
            long v = Long.parseLong(text);
            if (v < 0) throw new IllegalArgumentException(name + " must be at least 0: " + text);
            if (v > Integer.MAX_VALUE) throw new IllegalArgumentException(name + " is too large: " + text);
            return (int) v;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("invalid " + name + ": " + text);
        }
    }

    /**
     * The settings in the form {@link #parse} reads, times in milliseconds.
     *
     * @return {@code consecutive_5xx=5,consecutive_gateway_failure=5,...}
     */
    public String spec() {
        return "consecutive_5xx=" + consecutive5xx + ",consecutive_gateway_failure=" + consecutiveGatewayFailure
                + ",enforcing_consecutive_5xx=" + enforcingConsecutive5xx + ",enforcing_consecutive_gateway_failure="
                + enforcingConsecutiveGatewayFailure + ",base_ejection_time=" + baseEjectionTime.toMillis()
                + ",max_ejection_time=" + maxEjectionTime.toMillis() + ",interval=" + interval.toMillis()
                + ",max_ejection_percent=" + maxEjectionPercent + ",always_eject_one_host=" + alwaysEjectOneHost
                + ",success_rate_minimum_hosts=" + successRateMinimumHosts
                + ",success_rate_request_volume=" + successRateRequestVolume
                + ",success_rate_stdev_factor=" + successRateStdevFactor
                + ",enforcing_success_rate=" + enforcingSuccessRate
                + ",failure_percentage_threshold=" + failurePercentageThreshold
                + ",failure_percentage_minimum_hosts=" + failurePercentageMinimumHosts
                + ",failure_percentage_request_volume=" + failurePercentageRequestVolume
                + ",enforcing_failure_percentage=" + enforcingFailurePercentage;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof OutlierDetection d && consecutive5xx == d.consecutive5xx
                && consecutiveGatewayFailure == d.consecutiveGatewayFailure
                && enforcingConsecutive5xx == d.enforcingConsecutive5xx
                && enforcingConsecutiveGatewayFailure == d.enforcingConsecutiveGatewayFailure
                && baseEjectionTime.equals(d.baseEjectionTime) && maxEjectionTime.equals(d.maxEjectionTime)
                && interval.equals(d.interval) && maxEjectionPercent == d.maxEjectionPercent
                && alwaysEjectOneHost == d.alwaysEjectOneHost
                && successRateMinimumHosts == d.successRateMinimumHosts
                && successRateRequestVolume == d.successRateRequestVolume
                && successRateStdevFactor == d.successRateStdevFactor
                && enforcingSuccessRate == d.enforcingSuccessRate
                && failurePercentageThreshold == d.failurePercentageThreshold
                && failurePercentageMinimumHosts == d.failurePercentageMinimumHosts
                && failurePercentageRequestVolume == d.failurePercentageRequestVolume
                && enforcingFailurePercentage == d.enforcingFailurePercentage;
    }

    @Override
    public int hashCode() {
        return Objects.hash(consecutive5xx, consecutiveGatewayFailure, enforcingConsecutive5xx,
                enforcingConsecutiveGatewayFailure, baseEjectionTime, maxEjectionTime, interval, maxEjectionPercent,
                alwaysEjectOneHost, successRateMinimumHosts, successRateRequestVolume, successRateStdevFactor,
                enforcingSuccessRate, failurePercentageThreshold, failurePercentageMinimumHosts,
                failurePercentageRequestVolume, enforcingFailurePercentage);
    }

    /** {@return the settings, such as {@code OutlierDetection[consecutive_5xx=5, ...]}} */
    @Override
    public String toString() {
        return "OutlierDetection[" + spec().replace(",", ", ") + "]";
    }

    /** Builds an {@link OutlierDetection}; not thread-safe. */
    public static final class Builder {
        private int consecutive5xx = DEFAULT_CONSECUTIVE_FAILURES;
        private int consecutiveGatewayFailure = DEFAULT_CONSECUTIVE_FAILURES;
        private int enforcingConsecutive5xx = 100;
        private int enforcingConsecutiveGatewayFailure = 0;
        private Duration baseEjectionTime = DEFAULT_BASE_EJECTION_TIME;
        /** Null for Envoy's default: 300 s, or the base time if longer. */
        private Duration maxEjectionTime;
        private Duration interval = DEFAULT_INTERVAL;
        private int maxEjectionPercent = DEFAULT_MAX_EJECTION_PERCENT;
        private boolean alwaysEjectOneHost;
        private int successRateMinimumHosts = 5;
        private int successRateRequestVolume = 100;
        private int successRateStdevFactor = 1900;
        private int enforcingSuccessRate = 100;
        private int failurePercentageThreshold = 85;
        private int failurePercentageMinimumHosts = 5;
        private int failurePercentageRequestVolume = 50;
        private int enforcingFailurePercentage = 0;

        private Builder() {}

        /**
         * {@link OutlierDetection#consecutive5xx()}.
         *
         * @param count at least 0; 0 turns this detection off
         * @return this builder
         * @throws IllegalArgumentException if negative
         */
        public Builder consecutive5xx(int count) {
            this.consecutive5xx = atLeastZero("consecutive_5xx", count);
            return this;
        }

        /**
         * {@link OutlierDetection#consecutiveGatewayFailure()}.
         *
         * @param count at least 0; 0 turns this detection off
         * @return this builder
         * @throws IllegalArgumentException if negative
         */
        public Builder consecutiveGatewayFailure(int count) {
            this.consecutiveGatewayFailure = atLeastZero("consecutive_gateway_failure", count);
            return this;
        }

        /**
         * {@link OutlierDetection#enforcingConsecutive5xx()}.
         *
         * @param percent 0 to 100
         * @return this builder
         * @throws IllegalArgumentException if out of range
         */
        public Builder enforcingConsecutive5xx(int percent) {
            this.enforcingConsecutive5xx = percent("enforcing_consecutive_5xx", percent);
            return this;
        }

        /**
         * {@link OutlierDetection#enforcingConsecutiveGatewayFailure()}.
         *
         * @param percent 0 to 100
         * @return this builder
         * @throws IllegalArgumentException if out of range
         */
        public Builder enforcingConsecutiveGatewayFailure(int percent) {
            this.enforcingConsecutiveGatewayFailure = percent("enforcing_consecutive_gateway_failure", percent);
            return this;
        }

        /**
         * {@link OutlierDetection#baseEjectionTime()}.
         *
         * @param time a positive time
         * @return this builder
         * @throws IllegalArgumentException if not positive
         */
        public Builder baseEjectionTime(Duration time) {
            this.baseEjectionTime = positive("base_ejection_time", time);
            return this;
        }

        /**
         * {@link OutlierDetection#maxEjectionTime()}; no shorter than the base time when built.
         *
         * @param time a positive time, or null for Envoy's default
         * @return this builder
         * @throws IllegalArgumentException if not positive
         */
        public Builder maxEjectionTime(Duration time) {
            this.maxEjectionTime = time == null ? null : positive("max_ejection_time", time);
            return this;
        }

        /**
         * {@link OutlierDetection#interval()}.
         *
         * @param time a positive time, at most {@code Long.MAX_VALUE} nanoseconds
         * @return this builder
         * @throws IllegalArgumentException if not positive, or longer
         */
        public Builder interval(Duration time) {
            this.interval = positive("interval", time);
            return this;
        }

        /**
         * {@link OutlierDetection#maxEjectionPercent()}.
         *
         * @param percent 0 to 100
         * @return this builder
         * @throws IllegalArgumentException if out of range
         */
        public Builder maxEjectionPercent(int percent) {
            this.maxEjectionPercent = percent("max_ejection_percent", percent);
            return this;
        }

        /**
         * {@link OutlierDetection#alwaysEjectOneHost()}.
         *
         * @param always whether one upstream of a route may always be ejected
         * @return this builder
         */
        public Builder alwaysEjectOneHost(boolean always) {
            this.alwaysEjectOneHost = always;
            return this;
        }

        /**
         * {@link OutlierDetection#successRateMinimumHosts()}.
         *
         * @param value at least 0
         * @return this builder
         * @throws IllegalArgumentException if negative
         */
        public Builder successRateMinimumHosts(int value) {
            this.successRateMinimumHosts = atLeastZero("success_rate_minimum_hosts", value);
            return this;
        }

        /**
         * {@link OutlierDetection#successRateRequestVolume()}.
         *
         * @param value at least 0
         * @return this builder
         * @throws IllegalArgumentException if negative
         */
        public Builder successRateRequestVolume(int value) {
            this.successRateRequestVolume = atLeastZero("success_rate_request_volume", value);
            return this;
        }

        /**
         * {@link OutlierDetection#successRateStdevFactor()}.
         *
         * @param value at least 0
         * @return this builder
         * @throws IllegalArgumentException if negative
         */
        public Builder successRateStdevFactor(int value) {
            this.successRateStdevFactor = atLeastZero("success_rate_stdev_factor", value);
            return this;
        }

        /**
         * {@link OutlierDetection#enforcingSuccessRate()}.
         *
         * @param percent 0 to 100
         * @return this builder
         * @throws IllegalArgumentException if out of range
         */
        public Builder enforcingSuccessRate(int percent) {
            this.enforcingSuccessRate = percent("enforcing_success_rate", percent);
            return this;
        }

        /**
         * {@link OutlierDetection#failurePercentageThreshold()}.
         *
         * @param percent 0 to 100
         * @return this builder
         * @throws IllegalArgumentException if out of range
         */
        public Builder failurePercentageThreshold(int percent) {
            this.failurePercentageThreshold = percent("failure_percentage_threshold", percent);
            return this;
        }

        /**
         * {@link OutlierDetection#failurePercentageMinimumHosts()}.
         *
         * @param value at least 0
         * @return this builder
         * @throws IllegalArgumentException if negative
         */
        public Builder failurePercentageMinimumHosts(int value) {
            this.failurePercentageMinimumHosts = atLeastZero("failure_percentage_minimum_hosts", value);
            return this;
        }

        /**
         * {@link OutlierDetection#failurePercentageRequestVolume()}.
         *
         * @param value at least 0
         * @return this builder
         * @throws IllegalArgumentException if negative
         */
        public Builder failurePercentageRequestVolume(int value) {
            this.failurePercentageRequestVolume = atLeastZero("failure_percentage_request_volume", value);
            return this;
        }

        /**
         * {@link OutlierDetection#enforcingFailurePercentage()}.
         *
         * @param percent 0 to 100
         * @return this builder
         * @throws IllegalArgumentException if out of range
         */
        public Builder enforcingFailurePercentage(int percent) {
            this.enforcingFailurePercentage = percent("enforcing_failure_percentage", percent);
            return this;
        }

        /**
         * The settings as configured.
         *
         * @return the settings
         * @throws IllegalArgumentException if {@code max_ejection_time} is shorter than {@code base_ejection_time}
         */
        public OutlierDetection build() {
            return new OutlierDetection(this);
        }

        private static int atLeastZero(String name, int value) {
            if (value < 0) throw new IllegalArgumentException(name + " must be at least 0: " + value);
            return value;
        }

        private static int percent(String name, int value) {
            if (value < 0 || value > 100) throw new IllegalArgumentException(name + " must be from 0 to 100: " + value);
            return value;
        }

        /**
         * The longest time, about 73 years: a quarter of the longest time in nanoseconds, so that
         * the detector may add three of them (an ejection's cap and its base, an interval to
         * another) without going past it.
         */
        static final Duration LONGEST = Duration.ofNanos(Long.MAX_VALUE / 4);

        private static Duration positive(String name, Duration time) {
            Objects.requireNonNull(time, name);
            if (time.isNegative() || time.isZero()) {
                throw new IllegalArgumentException(name + " must be positive: " + time);
            }
            if (time.compareTo(LONGEST) > 0) {
                throw new IllegalArgumentException(name + " is at most " + LONGEST.toMillis() + " ms: " + time);
            }
            return time;
        }
    }
}
