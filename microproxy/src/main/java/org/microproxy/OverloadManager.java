package org.microproxy;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.function.DoubleSupplier;

/**
 * Envoy's overload manager: resource monitors that measure how close the proxy is to running out
 * of something, as a pressure from 0 to 1, and {@linkplain OverloadAction actions} that shed load in
 * steps as the pressure rises, instead of letting the JVM run out of memory.
 *
 * <p>The monitors:
 *
 * <ul>
 *   <li>{@link #HEAP} ({@link Builder#heapMonitor()}): the heap in use against a maximum, the JVM's
 *       ({@code -Xmx}) or a fixed one. It is sampled after each garbage collection (the JVM's GC
 *       notifications), so that garbage not yet collected does not count as pressure.
 *   <li>{@link #CONNECTIONS} ({@link Builder#connectionsMonitor()}): the client connections open
 *       against {@link HttpProxyServerBootstrap#withGlobalDownstreamMaxConnections}.
 *   <li>{@link #ACTIVE_REQUESTS} ({@link Builder#activeRequestsMonitor(long)}): the requests in
 *       progress against a maximum.
 *   <li>Monitors of the embedder's own ({@link Builder#monitor(String, DoubleSupplier)}).
 * </ul>
 *
 * <p>Each action has one or more {@linkplain Trigger triggers}, each watching one monitor or every
 * monitor; the action's scale is the highest its triggers give. The pressures are measured, and the
 * actions' scales worked out, every {@linkplain Builder#refreshInterval refresh interval} (1 second
 * by default, as Envoy's) and after each garbage collection.
 *
 * <p>With metrics on, each monitor's pressure is the gauge {@code overload.<monitor>.pressure} (a
 * percentage) and each configured action has {@code overload.<action>.active} (1 while its scale
 * is 1) and {@code overload.<action>.scale_percent}, under Envoy's names ({@code
 * overload.envoy.overload_actions.stop_accepting_requests.active}). The admin listener's {@code
 * /overload} shows them as JSON.
 *
 * <pre>{@code
 * MicroProxy.bootstrap()
 *         .withOverloadManager(OverloadManager.builder()
 *                 .heapMonitor()
 *                 .action(OverloadAction.REDUCE_TIMEOUTS, OverloadManager.Trigger.scaled(0.8, 0.95))
 *                 .action(OverloadAction.STOP_ACCEPTING_REQUESTS, OverloadManager.Trigger.threshold(0.95))
 *                 .failReadinessOnStopAcceptingRequests(true)
 *                 .build())
 *         .start();
 * }</pre>
 *
 * <p>Instances are immutable; a server and its clones each run their own monitors on the same
 * configuration.
 */
public final class OverloadManager {

    /** The heap monitor's name, Envoy's fixed heap monitor's. */
    public static final String HEAP = "envoy.resource_monitors.fixed_heap";
    /** The client connections monitor's name, Envoy's downstream connections monitor's. */
    public static final String CONNECTIONS = "envoy.resource_monitors.global_downstream_max_connections";
    /** The active requests monitor's name; Envoy has no such monitor. */
    public static final String ACTIVE_REQUESTS = "microproxy.resource_monitors.active_requests";
    /** How often the pressures are measured unless told otherwise: 1 second, as Envoy's {@code refresh_interval}. */
    public static final Duration DEFAULT_REFRESH_INTERVAL = Duration.ofSeconds(1);
    /**
     * The minimum {@link OverloadAction#REDUCE_TIMEOUTS} shortens a {@linkplain Timer timer} to, at
     * full scale, when none is given for it: 2 seconds. Envoy has no default: a timer it is not
     * given a minimum for is not scaled.
     */
    public static final Duration DEFAULT_TIMER_MINIMUM = Duration.ofSeconds(2);

    /** The short names flags and properties may use for the built-in monitors. */
    private static final Map<String, String> ALIASES = Map.of("heap", HEAP, "connections", CONNECTIONS,
            "active_requests", ACTIVE_REQUESTS);

    private final boolean heap;
    private final long heapMaxBytes;
    private final double heapMaxFraction;
    private final boolean connections;
    private final long maxActiveRequests;
    private final Map<String, DoubleSupplier> customMonitors;
    private final Map<OverloadAction, List<Trigger>> actions;
    private final boolean failReadiness;
    private final Duration refreshInterval;
    private final Map<Timer, TimerMinimum> timerMinimums;

    private OverloadManager(Builder b) {
        this.heap = b.heap;
        this.heapMaxBytes = b.heapMaxBytes;
        this.heapMaxFraction = b.heapMaxFraction;
        this.connections = b.connections;
        this.maxActiveRequests = b.maxActiveRequests;
        this.customMonitors = Collections.unmodifiableMap(new LinkedHashMap<>(b.customMonitors));
        Map<OverloadAction, List<Trigger>> a = new EnumMap<>(OverloadAction.class);
        b.actions.forEach((action, triggers) -> a.put(action, List.copyOf(triggers)));
        this.actions = Collections.unmodifiableMap(a);
        this.failReadiness = b.failReadiness;
        this.refreshInterval = b.refreshInterval;
        Map<Timer, TimerMinimum> minimums = new EnumMap<>(Timer.class);
        for (Timer t : Timer.values()) minimums.put(t, b.timerMinimums.getOrDefault(t, TimerMinimum.DEFAULT));
        this.timerMinimums = Collections.unmodifiableMap(minimums);
    }

    /** {@return a builder with no monitors and no actions} */
    public static Builder builder() {
        return new Builder();
    }

    /** {@return a builder with this manager's settings, to change some of them} */
    public Builder toBuilder() {
        Builder b = new Builder();
        b.heap = heap;
        b.heapMaxBytes = heapMaxBytes;
        b.heapMaxFraction = heapMaxFraction;
        b.connections = connections;
        b.maxActiveRequests = maxActiveRequests;
        b.customMonitors.putAll(customMonitors);
        actions.forEach((action, triggers) -> b.actions.put(action, new ArrayList<>(triggers)));
        b.failReadiness = failReadiness;
        b.refreshInterval = refreshInterval;
        timerMinimums.forEach((t, m) -> {
            if (m != TimerMinimum.DEFAULT) b.timerMinimums.put(t, m);
        });
        return b;
    }

    /** {@return whether the heap is monitored} */
    public boolean monitorsHeap() {
        return heap;
    }

    /**
     * {@return the heap monitor's maximum in bytes, or 0 when it is {@link #heapMaxFraction()} of the
     * JVM's maximum heap}
     */
    public long heapMaxBytes() {
        return heapMaxBytes;
    }

    /** {@return the share of the JVM's maximum heap the heap monitor takes for its maximum, when {@link #heapMaxBytes()} is 0} */
    public double heapMaxFraction() {
        return heapMaxFraction;
    }

    /** {@return whether the client connections are monitored} */
    public boolean monitorsConnections() {
        return connections;
    }

    /** {@return the active requests monitor's maximum, or 0 for no such monitor} */
    public long maxActiveRequests() {
        return maxActiveRequests;
    }

    /** {@return the embedder's monitors, by name, in the order they were added} */
    public Map<String, DoubleSupplier> customMonitors() {
        return customMonitors;
    }

    /** {@return the names of every monitor: the heap's, the connections', the active requests', then the embedder's} */
    public List<String> monitorNames() {
        List<String> names = new ArrayList<>();
        if (heap) names.add(HEAP);
        if (connections) names.add(CONNECTIONS);
        if (maxActiveRequests > 0) names.add(ACTIVE_REQUESTS);
        names.addAll(customMonitors.keySet());
        return List.copyOf(names);
    }

    /** {@return the configured actions and their triggers, in the order of {@link OverloadAction}} */
    public Map<OverloadAction, List<Trigger>> actions() {
        return actions;
    }

    /** {@return whether the admin's {@code /ready} fails while {@link OverloadAction#STOP_ACCEPTING_REQUESTS} is at full scale} */
    public boolean failsReadinessOnStopAcceptingRequests() {
        return failReadiness;
    }

    /** {@return how often the pressures are measured} */
    public Duration refreshInterval() {
        return refreshInterval;
    }

    /**
     * {@return the minimum {@link OverloadAction#REDUCE_TIMEOUTS} shortens {@code timer} to at full
     * scale: the one given, or {@link #DEFAULT_TIMER_MINIMUM}}
     */
    public TimerMinimum timerMinimum(Timer timer) {
        return timerMinimums.get(Objects.requireNonNull(timer, "timer"));
    }

    /** {@return every timer's minimum ({@link #timerMinimum}), in the order of {@link Timer}} */
    public Map<Timer, TimerMinimum> timerMinimums() {
        return timerMinimums;
    }

    @Override
    public String toString() {
        return "OverloadManager[monitors=" + monitorNames() + ", actions=" + actions + ", refresh=" + refreshInterval
                + (failReadiness ? ", fail readiness" : "")
                + (actions.containsKey(OverloadAction.REDUCE_TIMEOUTS) ? ", timer minimums=" + timerMinimums : "") + "]";
    }

    /**
     * The client timeouts {@link OverloadAction#REDUCE_TIMEOUTS} shortens, after Envoy's {@code
     * ScaleTimersOverloadActionConfig} timers. At the action's scale {@code s}, a timeout configured
     * as {@code t} whose {@linkplain TimerMinimum minimum} is {@code m} is {@code t - s * (t - m)}:
     * {@code t} at scale 0 and {@code m} at full scale. A timeout at or below its minimum already,
     * and one turned off (zero), stays as it is.
     *
     * <p>Each is read when a wait starts, so a scale that rises shortens the waits that start after
     * it, not one in progress. An HTTP/3 connection's idle timer, which is QUIC's, follows the scale
     * at once, both ways.
     */
    public enum Timer {
        /**
         * The idle connection timeout of client connections ({@code withIdleConnectionTimeout}): an
         * HTTP/1 connection's wait for its next request (and its reads), an HTTP/2 connection's time
         * with no stream open, an HTTP/3 connection's time without a packet and with no request
         * stream open. Envoy's {@code HTTP_DOWNSTREAM_CONNECTION_IDLE}. QUIC negotiates its idle
         * timeout in the handshake, so an HTTP/3 client learns of the shorter one only when its
         * connection is closed, with {@code H3_NO_ERROR}; the least is three probe timeouts.
         */
        IDLE_CONNECTION("idle_connection", "HTTP_DOWNSTREAM_CONNECTION_IDLE"),
        /** {@code request_head_timeout}, HTTP/1's deadline for a whole request head. Envoy has no such timer. */
        REQUEST_HEAD("request_head", null),
        /**
         * {@code stream_idle_timeout}: how long an HTTP/2 or HTTP/3 stream's client may send nothing
         * while its request body is read (the idle connection timeout, when it is unset). Envoy's
         * {@code HTTP_DOWNSTREAM_STREAM_IDLE}.
         */
        STREAM_IDLE("stream_idle", "HTTP_DOWNSTREAM_STREAM_IDLE");

        private final String shortName;
        private final String envoyName;

        Timer(String shortName, String envoyName) {
            this.shortName = shortName;
            this.envoyName = envoyName;
        }

        /** {@return the timer's short name, such as {@code idle_connection}, as flags and properties take it} */
        public String shortName() {
            return shortName;
        }

        /** {@return Envoy's name of the timer, such as {@code HTTP_DOWNSTREAM_CONNECTION_IDLE}, or null if Envoy has none} */
        public String envoyName() {
            return envoyName;
        }

        /**
         * The timer named {@code name}: its short name or Envoy's, in any case, with {@code -} for
         * {@code _} allowed.
         *
         * @param name such as {@code idle_connection}, {@code request-head} or {@code
         *     HTTP_DOWNSTREAM_STREAM_IDLE}
         * @return the timer
         * @throws IllegalArgumentException if no timer has that name
         */
        public static Timer parse(String name) {
            String n = Objects.requireNonNull(name, "name").strip().toLowerCase(Locale.ROOT).replace('-', '_');
            for (Timer t : values()) {
                if (t.shortName.equals(n) || (t.envoyName != null && t.envoyName.toLowerCase(Locale.ROOT).equals(n))) {
                    return t;
                }
            }
            StringBuilder known = new StringBuilder();
            for (Timer t : values()) known.append(known.isEmpty() ? "" : ", ").append(t.shortName);
            throw new IllegalArgumentException("not an overload timer: '" + name + "'; expected one of " + known);
        }
    }

    /**
     * How short {@link OverloadAction#REDUCE_TIMEOUTS} makes a {@link Timer} at full scale: a fixed
     * time ({@link #of(Duration)}, Envoy's {@code min_timeout}) or a share of the timeout as it is
     * configured ({@link #ofShare(double)}, Envoy's {@code min_scale}).
     *
     * @param timeout the fixed minimum, or null for a share
     * @param share the share, above 0 and at most 1, when {@code timeout} is null; else 0
     */
    public record TimerMinimum(Duration timeout, double share) {

        /** {@link #DEFAULT_TIMER_MINIMUM}. */
        static final TimerMinimum DEFAULT = new TimerMinimum(DEFAULT_TIMER_MINIMUM, 0);

        /**
         * @throws IllegalArgumentException if {@code timeout} is not positive, or with no timeout, if
         *     {@code share} is not above 0 and at most 1
         */
        public TimerMinimum {
            if (timeout != null) {
                if (timeout.isZero() || timeout.isNegative()) {
                    throw new IllegalArgumentException("a timer's minimum must be positive: " + timeout);
                }
                share = 0;
            } else if (!(share > 0 && share <= 1)) {
                throw new IllegalArgumentException("a timer's minimum share must be above 0 and at most 1: " + share);
            }
        }

        /**
         * A fixed minimum, as Envoy's {@code min_timeout}.
         *
         * @param timeout the minimum, positive
         * @return the minimum
         */
        public static TimerMinimum of(Duration timeout) {
            return new TimerMinimum(Objects.requireNonNull(timeout, "timeout"), 0);
        }

        /**
         * A minimum that is a share of the timeout as it is configured, as Envoy's {@code min_scale}:
         * with 0.1, a 30 second timeout goes down to 3 seconds.
         *
         * @param share the share, above 0 and at most 1
         * @return the minimum
         */
        public static TimerMinimum ofShare(double share) {
            return new TimerMinimum(null, share);
        }

        /**
         * Parses a minimum: milliseconds ({@code 2000}, or {@code 2000ms}), or a percentage of the
         * configured timeout ({@code 10%}).
         *
         * @param spec the minimum
         * @return the minimum
         * @throws IllegalArgumentException if {@code spec} is neither
         */
        public static TimerMinimum parse(String spec) {
            String s = Objects.requireNonNull(spec, "spec").strip().toLowerCase(Locale.ROOT);
            try {
                if (s.endsWith("%")) {
                    double percent = Double.parseDouble(s.substring(0, s.length() - 1).strip());
                    if (percent > 0 && percent <= 100) return ofShare(percent / 100);
                } else {
                    if (s.endsWith("ms")) s = s.substring(0, s.length() - 2).strip();
                    long millis = Long.parseLong(s);
                    if (millis > 0) return of(Duration.ofMillis(millis));
                }
            } catch (NumberFormatException e) {
                // below
            }
            throw new IllegalArgumentException("not a timer minimum: '" + spec + "'; expected milliseconds above 0"
                    + " (such as 2000) or a percentage of the configured timeout above 0 and at most 100 (such as 10%)");
        }

        /**
         * {@return the minimum, in nanoseconds, of a timeout configured as {@code configuredNanos}}
         * At least 1.
         *
         * @param configuredNanos the timeout as configured, positive
         */
        public long minimumNanos(long configuredNanos) {
            if (timeout != null) {
                try {
                    return Math.max(1, timeout.toNanos());
                } catch (ArithmeticException tooLong) {
                    return Long.MAX_VALUE;
                }
            }
            return Math.max(1, (long) (configuredNanos * share));
        }

        /** {@return the minimum as {@link #parse} takes it: {@code 2000ms} or {@code 10%}} */
        @Override
        public String toString() {
            if (timeout != null) {
                long millis = timeout.toMillis() + (timeout.toNanosPart() % 1_000_000 == 0 ? 0 : 1);
                return millis + "ms";
            }
            // The fewest significant digits that parse back to this share: share * 100 itself prints
            // 29% as 28.999999999999996%, the double nearest 0.29 times 100.
            double percent = share * 100;
            for (int digits = 1; digits <= 17; digits++) {
                java.math.BigDecimal p = new java.math.BigDecimal(percent).round(new java.math.MathContext(digits));
                if (Double.parseDouble(p.toPlainString()) / 100 == share) return p.stripTrailingZeros().toPlainString() + "%";
            }
            // A share no percentage parses to (ofShare): its own decimal digits.
            return java.math.BigDecimal.valueOf(share).movePointRight(2).stripTrailingZeros().toPlainString() + "%";
        }
    }

    /**
     * The full name of the monitor {@code name} names: a built-in monitor's short name ({@code heap},
     * {@code connections}, {@code active_requests}) is its full name; any other name is itself.
     *
     * @param name a monitor's name or short name
     * @return its full name
     */
    public static String monitorName(String name) {
        String n = Objects.requireNonNull(name, "name").strip();
        return ALIASES.getOrDefault(n.toLowerCase(Locale.ROOT).replace('-', '_'), n);
    }

    /**
     * When an action acts, and how much, for the pressure of a monitor: Envoy's threshold and scaled
     * triggers.
     *
     * <ul>
     *   <li>{@link #threshold(double)}: at full scale (1) once the pressure is at the threshold or
     *       above it, and off (0) below it.
     *   <li>{@link #scaled(double, double)}: off at or below the scaling threshold, at full scale at
     *       the saturation threshold or above it, and in between, a share that grows in a straight
     *       line from 0 to 1 with the pressure.
     * </ul>
     *
     * <p>A trigger watches every monitor ({@link #monitor()} is null; it acts on the highest
     * pressure) unless {@link #on(String)} names one.
     */
    public static final class Trigger {
        private final double scaling;
        private final double saturation;
        private final boolean scaled;
        private final String monitor;

        private Trigger(double scaling, double saturation, boolean scaled, String monitor) {
            this.scaling = scaling;
            this.saturation = saturation;
            this.scaled = scaled;
            this.monitor = monitor;
        }

        /**
         * A trigger that turns its action on, at full scale, once the pressure is {@code value} or
         * more.
         *
         * @param value the threshold, from 0 to 1
         * @return the trigger
         * @throws IllegalArgumentException if the threshold is not between 0 and 1
         */
        public static Trigger threshold(double value) {
            checkUnit(value, "threshold");
            return new Trigger(value, value, false, null);
        }

        /**
         * A trigger whose action's scale grows from 0, above {@code scalingThreshold}, to 1, at {@code
         * saturationThreshold}.
         *
         * @param scalingThreshold the pressure above which the action starts, from 0 to 1
         * @param saturationThreshold the pressure from which it is at full scale, from 0 to 1 and
         *     above {@code scalingThreshold}
         * @return the trigger
         * @throws IllegalArgumentException if a threshold is not between 0 and 1, or the saturation
         *     threshold is not above the scaling threshold
         */
        public static Trigger scaled(double scalingThreshold, double saturationThreshold) {
            checkUnit(scalingThreshold, "scaling threshold");
            checkUnit(saturationThreshold, "saturation threshold");
            if (!(saturationThreshold > scalingThreshold)) {
                throw new IllegalArgumentException("the saturation threshold (" + saturationThreshold
                        + ") must be above the scaling threshold (" + scalingThreshold + ")");
            }
            return new Trigger(scalingThreshold, saturationThreshold, true, null);
        }

        /**
         * Parses a trigger: {@code <threshold>}, or {@code <scaling>:<saturation>} for a scaled one,
         * each followed by {@code @<monitor>} to watch one monitor ({@code heap}, {@code
         * connections}, {@code active_requests} or a full monitor name).
         *
         * @param spec such as {@code 0.95}, {@code 0.8:0.95} or {@code 0.9@heap}
         * @return the trigger
         * @throws IllegalArgumentException if {@code spec} is not a trigger
         */
        public static Trigger parse(String spec) {
            String s = Objects.requireNonNull(spec, "spec").strip();
            String monitor = null;
            int at = s.indexOf('@');
            if (at >= 0) {
                monitor = s.substring(at + 1).strip();
                s = s.substring(0, at).strip();
                if (monitor.isEmpty()) throw new IllegalArgumentException("no monitor after @ in trigger '" + spec + "'");
            }
            Trigger t;
            try {
                int colon = s.indexOf(':');
                t = colon < 0 ? threshold(Double.parseDouble(s))
                        : scaled(Double.parseDouble(s.substring(0, colon).strip()),
                                Double.parseDouble(s.substring(colon + 1).strip()));
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("not a trigger: '" + spec + "'; expected <threshold> or"
                        + " <scaling>:<saturation>, each 0 to 1, optionally @<monitor>");
            }
            return monitor == null ? t : t.on(monitor);
        }

        private static void checkUnit(double v, String what) {
            if (!(v >= 0 && v <= 1)) throw new IllegalArgumentException("the " + what + " must be from 0 to 1: " + v);
        }

        /**
         * This trigger, watching only the monitor {@code monitor}.
         *
         * @param monitor a monitor's name, or a built-in monitor's short name ({@code heap}, {@code
         *     connections}, {@code active_requests})
         * @return a trigger like this one, on that monitor
         */
        public Trigger on(String monitor) {
            String name = monitorName(monitor);
            if (name.isEmpty()) throw new IllegalArgumentException("no monitor named");
            return new Trigger(scaling, saturation, scaled, name);
        }

        /** {@return whether the trigger is scaled, rather than a threshold} */
        public boolean isScaled() {
            return scaled;
        }

        /** {@return the pressure above which a scaled trigger starts, or a threshold trigger's threshold} */
        public double scalingThreshold() {
            return scaling;
        }

        /** {@return the pressure from which the action is at full scale (a threshold trigger's threshold)} */
        public double saturationThreshold() {
            return saturation;
        }

        /** {@return the full name of the monitor the trigger watches, or null for every monitor} */
        public String monitor() {
            return monitor;
        }

        /**
         * The action's scale at {@code pressure}, from 0 to 1. A threshold trigger gives 1 from its
         * threshold up, so the edge counts as over; a scaled one gives 0 up to its scaling threshold
         * and 1 from its saturation threshold up.
         *
         * @param pressure the monitor's pressure; not a number counts as 0
         * @return the scale
         */
        public double scale(double pressure) {
            if (!(pressure >= saturation)) {
                if (!scaled || !(pressure > scaling)) return 0;
                return (pressure - scaling) / (saturation - scaling);
            }
            return 1;
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof Trigger t && t.scaling == scaling && t.saturation == saturation && t.scaled == scaled
                    && Objects.equals(t.monitor, monitor);
        }

        @Override
        public int hashCode() {
            return Objects.hash(scaling, saturation, scaled, monitor);
        }

        /** {@return the trigger as {@link #parse} takes it} */
        @Override
        public String toString() {
            return (scaled ? scaling + ":" + saturation : String.valueOf(saturation)) + (monitor == null ? "" : "@" + monitor);
        }
    }

    /** Settings for an {@link OverloadManager}. */
    public static final class Builder {
        private boolean heap;
        private long heapMaxBytes;
        private double heapMaxFraction = 1;
        private boolean connections;
        private long maxActiveRequests;
        private final Map<String, DoubleSupplier> customMonitors = new LinkedHashMap<>();
        private final Map<OverloadAction, List<Trigger>> actions = new EnumMap<>(OverloadAction.class);
        private boolean failReadiness;
        private Duration refreshInterval = DEFAULT_REFRESH_INTERVAL;
        private final Map<Timer, TimerMinimum> timerMinimums = new EnumMap<>(Timer.class);

        private Builder() {}

        /**
         * Monitors the heap against the JVM's maximum heap ({@code -Xmx}, or what the JVM chose).
         * The proxy refuses to start if the JVM reports no maximum.
         *
         * @return this builder
         */
        public Builder heapMonitor() {
            return heapMonitorFraction(1);
        }

        /**
         * Monitors the heap against {@code maxBytes}, as Envoy's fixed heap monitor does: the pressure
         * is the heap in use over it, and may pass 1 if the JVM's maximum is larger.
         *
         * @param maxBytes the heap that counts as full
         * @return this builder
         * @throws IllegalArgumentException if {@code maxBytes} is not positive
         */
        public Builder heapMonitor(long maxBytes) {
            if (maxBytes <= 0) throw new IllegalArgumentException("the heap maximum must be positive: " + maxBytes);
            this.heap = true;
            this.heapMaxBytes = maxBytes;
            this.heapMaxFraction = 1;
            return this;
        }

        /**
         * Monitors the heap against a share of the JVM's maximum heap: with 0.9, the heap is full
         * (pressure 1) at 90% of {@code -Xmx}.
         *
         * @param fraction the share, above 0 and at most 1
         * @return this builder
         * @throws IllegalArgumentException if {@code fraction} is not above 0 and at most 1
         */
        public Builder heapMonitorFraction(double fraction) {
            if (!(fraction > 0 && fraction <= 1)) {
                throw new IllegalArgumentException("the share of the maximum heap must be above 0 and at most 1: " + fraction);
            }
            this.heap = true;
            this.heapMaxBytes = 0;
            this.heapMaxFraction = fraction;
            return this;
        }

        /**
         * Monitors the heap against the maximum {@code spec} gives: bytes, with an optional {@code
         * k}, {@code m} or {@code g} ({@code 1073741824}, {@code 1024m}, {@code 1g}), or a percentage
         * of the JVM's maximum heap ({@code 90%}). As {@code --overload-heap-max} and the property
         * {@code overload.heap_max} take it.
         *
         * @param spec the maximum
         * @return this builder
         * @throws IllegalArgumentException if {@code spec} is neither
         */
        public Builder heapMonitor(String spec) {
            String s = Objects.requireNonNull(spec, "spec").strip().toLowerCase(Locale.ROOT);
            try {
                if (s.endsWith("%")) {
                    double percent = Double.parseDouble(s.substring(0, s.length() - 1).strip());
                    if (percent > 0 && percent <= 100) return heapMonitorFraction(percent / 100);
                } else {
                    if (s.endsWith("b")) s = s.substring(0, s.length() - 1);
                    int shift = s.endsWith("k") ? 10 : s.endsWith("m") ? 20 : s.endsWith("g") ? 30 : 0;
                    if (shift > 0) s = s.substring(0, s.length() - 1).strip();
                    long n = Long.parseLong(s);
                    if (n > 0 && n <= Long.MAX_VALUE >> shift) return heapMonitor(n << shift);
                }
            } catch (NumberFormatException e) {
                // below
            }
            throw new IllegalArgumentException("not a heap size: '" + spec + "'; expected bytes (such as 1073741824,"
                    + " 1024m or 1g) or a percentage of the JVM's maximum heap (such as 90%)");
        }

        /**
         * Monitors the client connections open against the limit set with {@link
         * HttpProxyServerBootstrap#withGlobalDownstreamMaxConnections}, which the proxy then needs:
         * it refuses to start without one.
         *
         * @return this builder
         */
        public Builder connectionsMonitor() {
            this.connections = true;
            return this;
        }

        /**
         * Monitors the requests in progress (on every protocol, tunnels included) against {@code max}.
         *
         * @param max the requests in progress that count as full
         * @return this builder
         * @throws IllegalArgumentException if {@code max} is not positive
         */
        public Builder activeRequestsMonitor(long max) {
            if (max <= 0) throw new IllegalArgumentException("the most active requests must be positive: " + max);
            this.maxActiveRequests = max;
            return this;
        }

        /**
         * A monitor of the embedder's own, such as file descriptors or a queue's length. It is asked
         * at every refresh, and after each garbage collection, on the overload manager's thread or
         * the JVM's notification thread, so it must be quick and must not block; a monitor that
         * throws keeps its last pressure.
         *
         * @param name its name, for triggers and the stat {@code overload.<name>.pressure}: letters,
         *     digits, {@code _}, {@code -} and dots between them, and not a built-in monitor's
         * @param pressure the pressure, 0 for none and 1 for full (it may pass 1)
         * @return this builder
         * @throws IllegalArgumentException if the name is not valid or is taken
         */
        public Builder monitor(String name, DoubleSupplier pressure) {
            Objects.requireNonNull(pressure, "pressure");
            String n = Objects.requireNonNull(name, "name").strip();
            if (!n.matches("[A-Za-z0-9_-]+(\\.[A-Za-z0-9_-]+)*")) {
                throw new IllegalArgumentException("not a monitor name: '" + name + "'");
            }
            if (!monitorName(n).equals(n) || ALIASES.containsValue(n) || customMonitors.containsKey(n)) {
                throw new IllegalArgumentException("the monitor name '" + name + "' is taken");
            }
            customMonitors.put(n, pressure);
            return this;
        }

        /**
         * Adds a trigger to {@code action}. An action may have several, one per monitor (or one for
         * every monitor): its scale is the highest they give.
         *
         * @param action the action
         * @param trigger when it acts, and how much
         * @return this builder
         * @throws IllegalArgumentException if the action has a trigger on that monitor already
         */
        public Builder action(OverloadAction action, Trigger trigger) {
            Objects.requireNonNull(action, "action");
            Objects.requireNonNull(trigger, "trigger");
            List<Trigger> triggers = actions.computeIfAbsent(action, a -> new ArrayList<>());
            for (Trigger t : triggers) {
                if (Objects.equals(t.monitor, trigger.monitor)) {
                    throw new IllegalArgumentException(action.shortName() + " has a trigger on "
                            + (trigger.monitor == null ? "every monitor" : trigger.monitor) + " already: " + t);
                }
            }
            triggers.add(trigger);
            return this;
        }

        /**
         * Adds a trigger to an action, as {@code --overload-action} and the properties {@code
         * overload.action.<action>} take them: {@code <action>=<trigger>}, the trigger as {@link
         * Trigger#parse} takes it.
         *
         * @param spec such as {@code stop_accepting_requests=0.95} or {@code reduce_timeouts=0.8:0.95@heap}
         * @return this builder
         * @throws IllegalArgumentException if {@code spec} is not an action and a trigger
         */
        public Builder action(String spec) {
            return action(spec, null);
        }

        /**
         * As {@link #action(String)}, except that a trigger {@code base} has, on the same action and
         * monitor, is replaced rather than refused: how a command line flag overrides a properties
         * file's trigger. A trigger added since, by an earlier call, is still refused.
         *
         * @param spec as {@link #action(String)} takes it
         * @param base the overload manager this builder started from, whose triggers may be replaced,
         *     or null
         * @return this builder
         * @throws IllegalArgumentException as {@link #action(String)}
         */
        Builder action(String spec, OverloadManager base) {
            int eq = Objects.requireNonNull(spec, "spec").indexOf('=');
            if (eq < 0) {
                throw new IllegalArgumentException("not an overload action: '" + spec
                        + "'; expected <action>=<threshold>[:<saturation>][@<monitor>]");
            }
            OverloadAction action = OverloadAction.parse(spec.substring(0, eq));
            Trigger trigger = Trigger.parse(spec.substring(eq + 1));
            List<Trigger> triggers = actions.get(action);
            List<Trigger> replaceable = base == null ? List.of() : base.actions.getOrDefault(action, List.of());
            if (triggers != null) {
                for (int i = 0; i < triggers.size(); i++) {
                    Trigger t = triggers.get(i);
                    // The same instance: the base's trigger itself, not one added since that equals it.
                    if (Objects.equals(t.monitor, trigger.monitor) && replaceable.stream().anyMatch(r -> r == t)) {
                        triggers.set(i, trigger);
                        return this;
                    }
                }
            }
            return action(action, trigger);
        }

        /**
         * How short {@link OverloadAction#REDUCE_TIMEOUTS} makes {@code timer} at full scale
         * (default {@link #DEFAULT_TIMER_MINIMUM}). It has no effect without a trigger for that
         * action.
         *
         * @param timer the timer
         * @param minimum its minimum
         * @return this builder
         */
        public Builder timerMinimum(Timer timer, TimerMinimum minimum) {
            timerMinimums.put(Objects.requireNonNull(timer, "timer"), Objects.requireNonNull(minimum, "minimum"));
            return this;
        }

        /**
         * {@link #timerMinimum(Timer, TimerMinimum)} with a fixed minimum, as Envoy's {@code min_timeout}.
         *
         * @param timer the timer
         * @param minimum its minimum, positive
         * @return this builder
         * @throws IllegalArgumentException if {@code minimum} is not positive
         */
        public Builder timerMinimum(Timer timer, Duration minimum) {
            return timerMinimum(timer, TimerMinimum.of(minimum));
        }

        /**
         * Sets a timer's minimum as {@code --overload-timer-minimum} and the properties {@code
         * overload.timer_minimum.<timer>} take it: {@code <timer>=<millis>} or {@code
         * <timer>=<percent>%}, the timer as {@link Timer#parse} takes it.
         *
         * @param spec such as {@code request_head=2000} or {@code stream_idle=10%}
         * @return this builder
         * @throws IllegalArgumentException if {@code spec} is not a timer and a minimum
         */
        public Builder timerMinimum(String spec) {
            int eq = Objects.requireNonNull(spec, "spec").indexOf('=');
            if (eq < 0) {
                throw new IllegalArgumentException("not an overload timer minimum: '" + spec
                        + "'; expected <timer>=<millis> or <timer>=<percent>%");
            }
            return timerMinimum(Timer.parse(spec.substring(0, eq)), TimerMinimum.parse(spec.substring(eq + 1)));
        }

        /**
         * Whether the admin's {@code /ready} answers {@code 503 OVERLOADED} while {@link
         * OverloadAction#STOP_ACCEPTING_REQUESTS} is at full scale (default false), so that a load
         * balancer sends its traffic elsewhere. {@link #build()} then needs a trigger for that action.
         *
         * @param fail whether readiness fails then
         * @return this builder
         */
        public Builder failReadinessOnStopAcceptingRequests(boolean fail) {
            this.failReadiness = fail;
            return this;
        }

        /**
         * How often the pressures are measured and the actions' scales worked out (default 1 second,
         * as Envoy's); garbage collections bring a refresh forward too.
         *
         * @param interval the interval
         * @return this builder
         * @throws IllegalArgumentException if it is not positive
         */
        public Builder refreshInterval(Duration interval) {
            Objects.requireNonNull(interval, "interval");
            if (interval.isNegative() || interval.isZero()) {
                throw new IllegalArgumentException("the refresh interval must be positive: " + interval);
            }
            this.refreshInterval = interval;
            return this;
        }

        /**
         * {@return the overload manager}
         *
         * @throws IllegalStateException if an action has no monitor to watch: none is configured, or
         *     its trigger names one that is not; or if readiness is to fail on {@link
         *     OverloadAction#STOP_ACCEPTING_REQUESTS} and that action has no trigger, so it never would
         */
        public OverloadManager build() {
            OverloadManager m = new OverloadManager(this);
            if (m.failReadiness && !m.actions.containsKey(OverloadAction.STOP_ACCEPTING_REQUESTS)) {
                throw new IllegalStateException("failing readiness on stop_accepting_requests"
                        + " (failReadinessOnStopAcceptingRequests, --overload-fail-readiness,"
                        + " overload.fail_readiness) needs a trigger for stop_accepting_requests"
                        + " (--overload-action stop_accepting_requests=<threshold>,"
                        + " overload.action.stop_accepting_requests); without one /ready never fails");
            }
            List<String> monitors = m.monitorNames();
            m.actions.forEach((action, triggers) -> {
                for (Trigger t : triggers) {
                    if (monitors.isEmpty()) {
                        throw new IllegalStateException("the overload action " + action.shortName()
                                + " has no resource monitor to watch: add the heap, connections or active requests"
                                + " monitor");
                    }
                    if (t.monitor != null && !monitors.contains(t.monitor)) {
                        throw new IllegalStateException("the overload action " + action.shortName() + " watches "
                                + t.monitor + ", which is not configured; the monitors are " + monitors);
                    }
                }
            });
            return m;
        }
    }
}
