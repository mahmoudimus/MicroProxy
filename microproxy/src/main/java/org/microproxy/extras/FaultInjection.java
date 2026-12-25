package org.microproxy.extras;

import java.lang.System.Logger.Level;
import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.BiPredicate;
import java.util.random.RandomGenerator;
import org.microproxy.FlowContext;
import org.microproxy.HttpFilters;
import org.microproxy.HttpFiltersBuilder.Body;
import org.microproxy.HttpFiltersSource;
import org.microproxy.ResponseFlag;
import org.microproxy.ResponseSource;
import org.microproxy.SelectiveFilters;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.FullHttpResponse;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.stats.StatsSource;

/**
 * Injects faults, as Envoy's fault filter does: delays a share of requests by a fixed time before
 * they go on (the {@code DI} response flag), and answers a share of them with a status of its own
 * instead of forwarding them (the {@code FI} flag, response code details {@code
 * fault_filter_abort}). Use it to test how clients and services cope with a slow or failing
 * dependency.
 *
 * <pre>{@code
 * FaultInjection faults = FaultInjection.builder()
 *         .delay(10, Duration.ofMillis(500))     // 10% of requests wait 500 ms
 *         .abort(5, 503)                          // 5% are answered 503
 *         .when((request, flow) -> HttpUtil.normalizedPath(request)
 *                 .map(p -> p.startsWith("/api/")).orElse(false))
 *         .build();
 * MicroProxy.bootstrap().plusFiltersSource(faults).start();
 * }</pre>
 *
 * <p>How a request is handled, in {@link HttpFilters#clientToProxyRequest} for its head (after
 * proxy authentication, so refused clients are never delayed):
 *
 * <ol>
 *   <li>Requests for which {@link Builder#when when} is false are left alone.
 *   <li>A filter or script may give an exchange a {@link PerRoute} config ({@link
 *       FlowContext#setFilterConfig}), as Envoy's per-route fault config: its delay and abort
 *       replace the filter's, whatever {@code when} says; {@link PerRoute#DISABLED} injects none.
 *       Header control and the limit on active faults stay the filter's.
 *   <li>The delay is drawn first, then the abort, each with its own percentage. A request can be
 *       both delayed and aborted: it is answered once the delay has passed, with both flags.
 *   <li>A {@code CONNECT} is never aborted with a 2xx status, which would tell the client its
 *       tunnel is open (RFC 9110 section 9.3.6); it can still be delayed, or aborted with another
 *       status.
 *   <li>A request that drew a fault while {@link Builder#maxActiveFaults maxActiveFaults} faults
 *       are already active gets none, and counts in {@code faults_overflow}.
 *   <li>A delay sleeps the exchange's virtual thread: only that exchange (that HTTP/2 or HTTP/3
 *       stream, or that HTTP/1 connection) waits.
 * </ol>
 *
 * <p>With {@link Builder#headerControl(boolean) headerControl(true)} the client can add faults
 * with Envoy's request headers: {@value #DELAY_REQUEST} (milliseconds above 0) and {@value
 * #ABORT_REQUEST} (a status from 200 to 599) ask for a fault for the request, and {@value
 * #DELAY_REQUEST_PERCENTAGE} and {@value #ABORT_REQUEST_PERCENTAGE} (an integer from 0 to 100,
 * 100 without one) its percentage. The headers only add faults: the configured faults are drawn
 * first, exactly as without header control, and no header removes or changes them. A request
 * that draws both delays waits the longer one; one that draws both aborts gets the configured
 * status. Header control is off by default: with it, any client can make the proxy hold its
 * requests, so turn it on only for trusted clients (with {@code when}, for instance) and bound it
 * with {@code maxActiveFaults}. The headers are forwarded as they came.
 *
 * <p>The filter reads request heads only ({@link SelectiveFilters}), so bodies keep the proxy's
 * fast path. A proxy with metrics registers its stats under {@code fault} ({@link StatsSource}).
 */
public final class FaultInjection implements HttpFiltersSource, StatsSource {

    private static final System.Logger LOG = System.getLogger(FaultInjection.class.getName());

    /** The request header that delays a request by its value, in milliseconds (header control). */
    public static final String DELAY_REQUEST = "x-envoy-fault-delay-request";
    /** The request header with the percentage of requests to delay (header control). */
    public static final String DELAY_REQUEST_PERCENTAGE = "x-envoy-fault-delay-request-percentage";
    /** The request header that aborts a request with its value, a status (header control). */
    public static final String ABORT_REQUEST = "x-envoy-fault-abort-request";
    /** The request header with the percentage of requests to abort (header control). */
    public static final String ABORT_REQUEST_PERCENTAGE = "x-envoy-fault-abort-request-percentage";
    /** The response code details of an aborted request, as Envoy's. */
    public static final String ABORT_DETAILS = "fault_filter_abort";
    /** The body of an abort's answer, as Envoy's. */
    private static final String ABORT_BODY = "fault filter abort";

    private final double delayPercent;
    private final Duration delay;
    private final double abortPercent;
    private final int abortStatus;
    private final boolean headerControl;
    private final int maxActiveFaults;
    private final BiPredicate<HttpRequest, FlowContext> when;
    private final RandomGenerator random;

    private final AtomicInteger active = new AtomicInteger();
    private final LongAdder delaysInjected = new LongAdder();
    private final LongAdder abortsInjected = new LongAdder();
    private final LongAdder overflow = new LongAdder();

    private FaultInjection(Builder b) {
        delayPercent = b.delayPercent;
        delay = b.delay;
        abortPercent = b.abortPercent;
        abortStatus = b.abortStatus;
        headerControl = b.headerControl;
        maxActiveFaults = b.maxActiveFaults;
        when = b.when;
        random = b.random;
    }

    /**
     * Starts a builder with no faults configured.
     *
     * @return a new builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * A builder with this filter's settings, to change some of them.
     *
     * @return a new builder with this filter's settings
     */
    public Builder toBuilder() {
        Builder b = new Builder();
        b.delayPercent = delayPercent;
        b.delay = delay;
        b.abortPercent = abortPercent;
        b.abortStatus = abortStatus;
        b.headerControl = headerControl;
        b.maxActiveFaults = maxActiveFaults;
        b.when = when;
        b.random = random;
        return b;
    }

    /** {@return the percentage of requests delayed, from 0 to 100; 0 without a configured delay} */
    public double delayPercent() {
        return delayPercent;
    }

    /** {@return how long a delayed request waits; {@link Duration#ZERO} without a configured delay} */
    public Duration delay() {
        return delay;
    }

    /** {@return the percentage of requests aborted, from 0 to 100; 0 without a configured abort} */
    public double abortPercent() {
        return abortPercent;
    }

    /** {@return the status aborted requests are answered with; 0 without a configured abort} */
    public int abortStatus() {
        return abortStatus;
    }

    /** {@return whether the {@code x-envoy-fault-*} request headers can add faults} */
    public boolean headerControl() {
        return headerControl;
    }

    /** {@return the most faults active at once; {@link Integer#MAX_VALUE} for no limit} */
    public int maxActiveFaults() {
        return maxActiveFaults;
    }

    /** {@return the requests delayed since the filter was built} */
    public long delaysInjected() {
        return delaysInjected.sum();
    }

    /** {@return the requests aborted since the filter was built} */
    public long abortsInjected() {
        return abortsInjected.sum();
    }

    /** {@return the faults active now: exchanges given a fault whose response has not been sent} */
    public int activeFaults() {
        return active.get();
    }

    /** {@return the faults not injected because {@code maxActiveFaults} were already active} */
    public long faultsOverflow() {
        return overflow.sum();
    }

    @Override
    public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext flowContext) {
        // (Even with nothing configured: a per-route config, set while the filters are made, may add faults.)
        return new Exchange(flowContext);
    }

    /** Whether a delay is configured: a percentage above 0 and a delay above 0. */
    private boolean delayConfigured() {
        return delayPercent > 0 && !delay.isZero();
    }

    /** Whether an abort is configured: a percentage above 0. */
    private boolean abortConfigured() {
        return abortPercent > 0 && abortStatus != 0;
    }

    /**
     * Registers the filter's stats with {@code registry}, under Envoy's names: {@code
     * <prefix>.delays_injected}, {@code <prefix>.aborts_injected} and {@code
     * <prefix>.faults_overflow} (counters), and {@code <prefix>.active_faults} (a gauge). A proxy
     * with metrics registers the fault filters among its filters itself, as {@code fault} ({@link
     * StatsSource}).
     *
     * @param registry the registry to add the stats to
     * @param prefix the names' prefix, such as {@code fault}
     */
    @Override
    public void registerStats(StatsRegistry registry, String prefix) {
        registry.counter(prefix + ".delays_injected", "Requests delayed by the fault filter", delaysInjected::sum);
        registry.counter(prefix + ".aborts_injected", "Requests aborted by the fault filter", abortsInjected::sum);
        registry.counter(prefix + ".faults_overflow", "Faults not injected because max_active_faults were active",
                overflow::sum);
        registry.gauge(prefix + ".active_faults", "Faults active now", active::get);
    }

    /** {@return {@code fault}, the prefix a proxy registers the filter's stats under} */
    @Override
    public String statsPrefix() {
        return "fault";
    }

    /** Whether a draw falls within {@code percent} (0 never, 100 always). */
    private boolean draw(double percent) {
        if (percent <= 0) return false;
        if (percent >= 100) return true;
        double x;
        if (random == null) {
            x = ThreadLocalRandom.current().nextDouble();
        } else {
            synchronized (random) {
                x = random.nextDouble();
            }
        }
        return x * 100 < percent;
    }

    /** Takes a slot for an active fault; false (and counted) when {@code maxActiveFaults} are taken. */
    private boolean acquire() {
        while (true) {
            int n = active.get();
            if (n >= maxActiveFaults) {
                overflow.increment();
                return false;
            }
            if (active.compareAndSet(n, n + 1)) return true;
        }
    }

    /** A non-negative whole number from a header, or -1 when it is absent or not one. */
    private static long headerNumber(HttpRequest request, String name) {
        String value = request.headers().get(name);
        if (value == null) return -1;
        try {
            long n = Long.parseLong(value.strip());
            return n >= 0 ? n : -1;
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    /** A header's percentage from 0 to 100; 100 when it is absent or not a whole number. */
    private static double headerPercent(HttpRequest request, String name) {
        long percent = headerNumber(request, name);
        return percent >= 0 ? Math.min(percent, 100) : 100;
    }

    /**
     * Whether a request can be aborted with {@code status}: not a {@code CONNECT} with a 2xx, which
     * would tell the client its tunnel is open (RFC 9110 section 9.3.6).
     */
    private static boolean abortable(int status, boolean connect) {
        return !(connect && status >= 200 && status <= 299);
    }

    private static FullHttpResponse abortResponse(int status) {
        // RFC 9110: no content in a 204, 205 or 304. A 205 is not bodiless in HTTP/1's framing, so
        // it says Content-Length: 0 (section 15.3.6).
        boolean bodiless = status == 204 || status == 205 || status == 304;
        FullHttpResponse response = bodiless
                ? new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.valueOf(status))
                : new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.valueOf(status), ABORT_BODY);
        if (!bodiless) {
            response.headers().set(HttpHeaderNames.CONTENT_TYPE, "text/plain");
            response.headers().set(HttpHeaderNames.CONTENT_LENGTH, response.content().length);
        } else if (status == 205) {
            response.headers().set(HttpHeaderNames.CONTENT_LENGTH, 0);
        }
        return response;
    }

    /** The filter for one exchange. */
    private final class Exchange implements SelectiveFilters {
        private final FlowContext flow;
        private boolean seen;
        private final AtomicBoolean holding = new AtomicBoolean();

        Exchange(FlowContext flow) {
            this.flow = flow;
        }

        @Override
        public boolean sees(Body stream) {
            return false;
        }

        @Override
        public HttpResponse clientToProxyRequest(HttpObject httpObject) {
            if (!(httpObject instanceof HttpRequest request) || seen) return null;
            seen = true;
            PerRoute route = flow == null ? null : flow.filterConfig(PerRoute.class).orElse(null);
            if (route == PerRoute.DISABLED) return null;
            if (route == null && !headerControl && !delayConfigured() && !abortConfigured()) return null;
            if (route == null && when != null) {
                try {
                    if (!when.test(request, flow)) return null;
                } catch (RuntimeException e) {
                    LOG.log(Level.WARNING, "fault filter predicate failed; no fault for this request", e);
                    return null;
                }
            }
            // The configured faults are drawn first, as without header control; the headers'
            // faults are drawn after them and can only add to them.
            boolean connect = HttpMethod.CONNECT.equals(request.method());
            double delayShare = route != null ? route.delayPercent : delayPercent;
            Duration delayBy = route != null ? route.delay : delay;
            double abortShare = route != null ? route.abortPercent : abortPercent;
            int abortWith = route != null ? route.abortStatus : abortStatus;
            Duration wait = delayShare > 0 && !delayBy.isZero() && draw(delayShare) ? delayBy : Duration.ZERO;
            int status = abortShare > 0 && abortWith != 0 && abortable(abortWith, connect) && draw(abortShare)
                    ? abortWith : 0;
            if (headerControl) {
                long millis = headerNumber(request, DELAY_REQUEST);
                if (millis > 0 && draw(headerPercent(request, DELAY_REQUEST_PERCENTAGE))) {
                    Duration asked = Duration.ofMillis(millis);
                    if (asked.compareTo(wait) > 0) wait = asked;
                }
                long code = headerNumber(request, ABORT_REQUEST);
                if (status == 0 && code >= 200 && code <= 599 && abortable((int) code, connect)
                        && draw(headerPercent(request, ABORT_REQUEST_PERCENTAGE))) {
                    status = (int) code;
                }
            }
            boolean delayed = !wait.isZero();
            boolean aborted = status != 0;
            if (!delayed && !aborted) return null;
            if (!acquire()) {
                if (LOG.isLoggable(Level.DEBUG)) {
                    LOG.log(Level.DEBUG, "[conn " + flow.getConnectionId() + "] " + maxActiveFaults
                            + " faults active; none for " + Specs.logged(request));
                }
                return null;
            }
            holding.set(true);
            if (delayed) {
                flow.addResponseFlag(ResponseFlag.DELAY_INJECTED);
                delaysInjected.increment();
                try {
                    Thread.sleep(wait);
                } catch (InterruptedException e) {
                    // The proxy is stopping or the exchange was abandoned: go on at once.
                    Thread.currentThread().interrupt();
                }
            }
            if (aborted) {
                flow.addResponseFlag(ResponseFlag.FAULT_INJECTED);
                flow.setResponseCodeDetails(ABORT_DETAILS);
                abortsInjected.increment();
                return abortResponse(status);
            }
            return null;
        }

        @Override
        public void proxyToClientResponseSent(HttpResponse response, ResponseSource source) {
            release();
        }

        @Override
        public void exchangeEnded(boolean completed) {
            release();
        }

        private void release() {
            if (holding.compareAndSet(true, false)) active.decrementAndGet();
        }
    }

    /**
     * A per-route fault config for an exchange ({@link FlowContext#setFilterConfig}), as Envoy's
     * per-route {@code HTTPFault}: its delay and abort replace the filter's, and a fault it leaves
     * out is not injected; the filter's {@link Builder#when} does not apply to it. {@link
     * #DISABLED} injects no fault, not even by header control.
     */
    public static final class PerRoute {
        /** No fault for the exchange. */
        public static final PerRoute DISABLED = new PerRoute(0, Duration.ZERO, 0, 0);

        final double delayPercent;
        final Duration delay;
        final double abortPercent;
        final int abortStatus;

        private PerRoute(double delayPercent, Duration delay, double abortPercent, int abortStatus) {
            this.delayPercent = delayPercent;
            this.delay = delay;
            this.abortPercent = abortPercent;
            this.abortStatus = abortStatus;
        }

        /**
         * A per-route config of {@code delay} and {@code abort}, in the forms of {@code --fault-delay}
         * ({@code <percent>:<millis>}) and {@code --fault-abort} ({@code <percent>:<status>}).
         *
         * @param delay the delay, or null for none
         * @param abort the abort, or null for none
         * @return the config
         * @throws IllegalArgumentException if a spec is malformed or out of range
         */
        public static PerRoute of(String delay, String abort) {
            Builder b = builder();
            if (delay != null) b.delay(delay);
            if (abort != null) b.abort(abort);
            return new PerRoute(b.delayPercent, b.delay, b.abortPercent, b.abortStatus);
        }

        /** {@return whether this is {@link #DISABLED}} */
        public boolean disabled() {
            return this == DISABLED;
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof PerRoute p && p.delayPercent == delayPercent && p.delay.equals(delay)
                    && p.abortPercent == abortPercent && p.abortStatus == abortStatus
                    && (p == DISABLED) == (this == DISABLED);
        }

        @Override
        public int hashCode() {
            return Objects.hash(delayPercent, delay, abortPercent, abortStatus);
        }

        /** {@return {@code delay=<percent>:<millis>,abort=<percent>:<status>}, the faults it has, or {@code disabled}} */
        @Override
        public String toString() {
            if (this == DISABLED) return "disabled";
            StringBuilder sb = new StringBuilder();
            if (delayPercent > 0 && !delay.isZero()) {
                sb.append("delay=").append(delayPercent).append(':').append(delay.toMillis());
            }
            if (abortPercent > 0 && abortStatus != 0) {
                if (!sb.isEmpty()) sb.append(',');
                sb.append("abort=").append(abortPercent).append(':').append(abortStatus);
            }
            return sb.isEmpty() ? "none" : sb.toString();
        }
    }

    /** Configures a {@link FaultInjection}. */
    public static final class Builder {
        private double delayPercent;
        private Duration delay = Duration.ZERO;
        private double abortPercent;
        private int abortStatus;
        private boolean headerControl;
        private int maxActiveFaults = Integer.MAX_VALUE;
        private BiPredicate<HttpRequest, FlowContext> when;
        private RandomGenerator random;

        private Builder() {}

        /**
         * Delays {@code percent} of the requests by {@code delay} (Envoy's {@code
         * fixed_delay}); a percentage of 0 or a zero delay turns delays off.
         *
         * @param percent the percentage of requests to delay, from 0 to 100
         * @param delay how long each waits
         * @return this builder
         * @throws IllegalArgumentException if the percentage is outside 0 to 100 or the delay is
         *     negative
         */
        public Builder delay(double percent, Duration delay) {
            checkPercent(percent);
            if (delay.isNegative()) throw new IllegalArgumentException("negative fault delay: " + delay);
            this.delayPercent = percent;
            this.delay = delay;
            return this;
        }

        /**
         * {@link #delay(double, Duration)} from {@code <percent>:<millis>}, the form of {@code
         * --fault-delay} and the {@code fault_delay} property ({@code 10:500}).
         *
         * @param spec the percentage and the delay in milliseconds, separated by a colon
         * @return this builder
         * @throws IllegalArgumentException if the spec is malformed or out of range
         */
        public Builder delay(String spec) {
            String[] parts = split(spec, "fault delay", "<percent>:<millis>");
            long millis = number(parts[1], spec, "fault delay");
            if (millis < 0) throw new IllegalArgumentException("negative fault delay: " + spec);
            return delay(percent(parts[0], spec, "fault delay"), Duration.ofMillis(millis));
        }

        /**
         * Answers {@code percent} of the requests with {@code status} instead of forwarding them
         * (Envoy's {@code abort.http_status}); a percentage of 0 turns aborts off. A {@code
         * CONNECT} is never aborted with a 2xx status, which would open its tunnel; 204, 205 and
         * 304 have no body.
         *
         * @param percent the percentage of requests to abort, from 0 to 100
         * @param status the status to answer with, from 200 to 599
         * @return this builder
         * @throws IllegalArgumentException if the percentage is outside 0 to 100 or the status
         *     outside 200 to 599
         */
        public Builder abort(double percent, int status) {
            checkPercent(percent);
            if (status < 200 || status > 599) {
                throw new IllegalArgumentException("fault abort status must be from 200 to 599: " + status);
            }
            this.abortPercent = percent;
            this.abortStatus = status;
            return this;
        }

        /**
         * {@link #abort(double, int)} from {@code <percent>:<status>}, the form of {@code
         * --fault-abort} and the {@code fault_abort} property ({@code 5:503}).
         *
         * @param spec the percentage and the status, separated by a colon
         * @return this builder
         * @throws IllegalArgumentException if the spec is malformed or out of range
         */
        public Builder abort(String spec) {
            String[] parts = split(spec, "fault abort", "<percent>:<status>");
            long status = number(parts[1], spec, "fault abort");
            if (status < 200 || status > 599) {
                throw new IllegalArgumentException("fault abort status must be from 200 to 599: " + spec);
            }
            return abort(percent(parts[0], spec, "fault abort"), (int) status);
        }

        /**
         * Lets the {@code x-envoy-fault-*} request headers add faults to the configured ones (see
         * the class documentation); they never remove or change the configured faults. Off by
         * default.
         *
         * @param headerControl whether the request headers can add faults
         * @return this builder
         */
        public Builder headerControl(boolean headerControl) {
            this.headerControl = headerControl;
            return this;
        }

        /**
         * The most faults active at once (Envoy's {@code max_active_faults}); a request that
         * draws a fault beyond them gets none. Unlimited by default; 0 injects none.
         *
         * @param max the most faults active at once
         * @return this builder
         * @throws IllegalArgumentException if {@code max} is negative
         */
        public Builder maxActiveFaults(int max) {
            if (max < 0) throw new IllegalArgumentException("negative max active faults: " + max);
            this.maxActiveFaults = max;
            return this;
        }

        /**
         * Only requests for which {@code when} is true can get a fault (default: every request,
         * {@code CONNECT}s and the requests inside intercepted sessions included). A predicate
         * that throws means no fault for that request.
         *
         * @param when the predicate over the request head and its flow
         * @return this builder
         */
        public Builder when(BiPredicate<HttpRequest, FlowContext> when) {
            this.when = Objects.requireNonNull(when);
            return this;
        }

        /**
         * The random numbers the percentages are drawn from, such as a seeded {@link
         * java.util.Random} for repeatable tests; calls are serialized on it. By default each
         * thread's {@link ThreadLocalRandom}.
         *
         * @param random the generator
         * @return this builder
         */
        public Builder random(RandomGenerator random) {
            this.random = Objects.requireNonNull(random);
            return this;
        }

        /**
         * Creates the configured fault filter.
         *
         * @return the configured fault filter
         */
        public FaultInjection build() {
            return new FaultInjection(this);
        }

        private static void checkPercent(double percent) {
            if (!(percent >= 0 && percent <= 100)) {
                throw new IllegalArgumentException("fault percentage must be from 0 to 100: " + percent);
            }
        }

        private static String[] split(String spec, String what, String form) {
            Objects.requireNonNull(spec, what);
            String[] parts = spec.strip().split(":", -1);
            if (parts.length != 2 || parts[0].isBlank() || parts[1].isBlank()) {
                throw new IllegalArgumentException(what + " must be " + form + ": " + spec);
            }
            return parts;
        }

        private static double percent(String text, String spec, String what) {
            double percent;
            try {
                percent = Double.parseDouble(text.strip());
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException(what + " percentage is not a number: " + spec, e);
            }
            checkPercent(percent);
            return percent;
        }

        private static long number(String text, String spec, String what) {
            try {
                return Long.parseLong(text.strip());
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException(what + " needs a whole number after the colon: " + spec, e);
            }
        }
    }
}
