package org.microproxy;

import java.net.URI;
import java.net.URISyntaxException;
import java.time.Duration;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.microproxy.impl.ProxyUtils;

/**
 * An active health check of chained proxies ({@link HttpProxyServerBootstrap#withChainedProxyHealthCheck}):
 * every {@linkplain #interval() interval} a tunnel is opened through each proxy to a {@linkplain
 * #targets() target} of the operator's, on a connection of its own, and closed again. So a proxy is
 * found out that still answers, but whose own way out is dead. The check passes if one of the targets
 * is reached.
 *
 * <p>A proxy that fails {@linkplain #unhealthyThreshold() enough} checks in a row is unhealthy until it
 * passes {@linkplain #healthyThreshold() enough}. A request then tries it after the healthy proxies of
 * its route, and none is healthy, in their usual order: a check never takes the last proxy away, nor
 * does it send a request straight to the server, unless {@link #toDirect()} says so.
 *
 * <pre>{@code
 * ChainedProxyHealthCheck.to("probe.corp.example:443").withInterval(Duration.ofSeconds(5))
 * }</pre>
 *
 * <p>A text form too ({@link #parse}), which {@link #toString} writes. Immutable and thread-safe.
 */
public final class ChainedProxyHealthCheck {

    /** How often a proxy is checked unless told: every 10 seconds. */
    public static final Duration DEFAULT_INTERVAL = Duration.ofSeconds(10);

    /** The shortest interval. */
    public static final Duration MIN_INTERVAL = Duration.ofMillis(100);

    /** The longest interval. */
    public static final Duration MAX_INTERVAL = Duration.ofHours(1);

    /** How long a check may take unless told: 5 seconds. */
    public static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(5);

    /** Failed checks in a row that make a proxy unhealthy unless told: 3. */
    public static final int DEFAULT_UNHEALTHY_THRESHOLD = 3;

    /** Passed checks in a row that make an unhealthy proxy healthy again unless told: 2. */
    public static final int DEFAULT_HEALTHY_THRESHOLD = 2;

    /** The largest threshold. */
    public static final int MAX_THRESHOLD = 1000;

    /** The most targets. */
    public static final int MAX_TARGETS = 4;

    private static final Set<String> SETTINGS = Set.of("target", "interval_ms", "timeout_ms", "unhealthy_threshold",
            "healthy_threshold", "uneject", "to_direct");

    private final List<String> targets;
    private final Duration interval;
    private final Duration timeout;
    private final int unhealthyThreshold;
    private final int healthyThreshold;
    private final boolean uneject;
    private final boolean toDirect;

    private ChainedProxyHealthCheck(List<String> targets, Duration interval, Duration timeout, int unhealthyThreshold,
            int healthyThreshold, boolean uneject, boolean toDirect) {
        this.targets = targets;
        this.interval = interval;
        this.timeout = timeout;
        this.unhealthyThreshold = unhealthyThreshold;
        this.healthyThreshold = healthyThreshold;
        this.uneject = uneject;
        this.toDirect = toDirect;
    }

    /**
     * A check with the defaults.
     *
     * @param targets where the tunnels go, each {@code host:port}: up to {@link #MAX_TARGETS}
     * @return the check
     * @throws IllegalArgumentException if one is no such target, or is given twice, or there are none or too many
     */
    public static ChainedProxyHealthCheck to(String... targets) {
        if (targets.length == 0) throw new IllegalArgumentException("a chained proxy health check has a target, host:port");
        if (targets.length > MAX_TARGETS) {
            throw new IllegalArgumentException("a chained proxy health check has at most " + MAX_TARGETS + " targets");
        }
        Set<String> seen = new HashSet<>();
        for (String target : targets) {
            URI uri;
            try {
                uri = new URI("http://" + target);
            } catch (URISyntaxException e) {
                throw notATarget(target);
            }
            if (uri.getHost() == null || uri.getPort() < 1 || uri.getPort() > 65_535 || !target.equals(uri.getHost() + ":" + uri.getPort())) {
                throw notATarget(target);
            }
            if (!seen.add(target)) throw new IllegalArgumentException("a chained proxy health check's target is given twice: " + target);
        }
        return new ChainedProxyHealthCheck(List.of(targets), DEFAULT_INTERVAL, DEFAULT_TIMEOUT, DEFAULT_UNHEALTHY_THRESHOLD,
                DEFAULT_HEALTHY_THRESHOLD, true, false);
    }

    private static IllegalArgumentException notATarget(String target) {
        return new IllegalArgumentException("a chained proxy health check's target is host:port: " + ProxyUtils.withoutSecrets(target));
    }

    /** {@return where the tunnels go, each {@code host:port}} */
    public List<String> targets() {
        return targets;
    }

    /** {@return how often a proxy is checked} */
    public Duration interval() {
        return interval;
    }

    /** {@return how long a check may take, all its targets together} */
    public Duration timeout() {
        return timeout;
    }

    /** {@return how many failed checks in a row make a proxy unhealthy} */
    public int unhealthyThreshold() {
        return unhealthyThreshold;
    }

    /** {@return how many passed checks in a row make it healthy again} */
    public int healthyThreshold() {
        return healthyThreshold;
    }

    /** {@return whether a check that passes ends the proxy's {@linkplain OutlierDetection ejection}} */
    public boolean uneject() {
        return uneject;
    }

    /** {@return whether a request goes straight to the server, if its route allows that, rather than through an unhealthy proxy} */
    public boolean toDirect() {
        return toDirect;
    }

    /**
     * @param interval how often a proxy is checked, from {@link #MIN_INTERVAL} to {@link #MAX_INTERVAL}; a
     *     longer {@link #timeout()} becomes this long
     * @return a check with it
     */
    public ChainedProxyHealthCheck withInterval(Duration interval) {
        if (interval.compareTo(MIN_INTERVAL) < 0 || interval.compareTo(MAX_INTERVAL) > 0) {
            throw new IllegalArgumentException("the interval_ms of a chained proxy health check is " + MIN_INTERVAL.toMillis()
                    + " to " + MAX_INTERVAL.toMillis());
        }
        return new ChainedProxyHealthCheck(targets, interval, timeout.compareTo(interval) > 0 ? interval : timeout,
                unhealthyThreshold, healthyThreshold, uneject, toDirect);
    }

    /**
     * @param timeout how long a check may take, at most the {@link #interval()}
     * @return a check with it
     */
    public ChainedProxyHealthCheck withTimeout(Duration timeout) {
        if (timeout.toMillis() < 1 || timeout.compareTo(interval) > 0) {
            throw new IllegalArgumentException("the timeout_ms of a chained proxy health check is 1 to its interval_ms ("
                    + interval.toMillis() + ")");
        }
        return new ChainedProxyHealthCheck(targets, interval, timeout, unhealthyThreshold, healthyThreshold, uneject, toDirect);
    }

    /**
     * @param failures how many failed checks in a row make a proxy unhealthy, up to {@link #MAX_THRESHOLD}
     * @return a check with it
     */
    public ChainedProxyHealthCheck withUnhealthyThreshold(int failures) {
        return new ChainedProxyHealthCheck(targets, interval, timeout, threshold("unhealthy_threshold", failures), healthyThreshold,
                uneject, toDirect);
    }

    /**
     * @param passes how many passed checks in a row make it healthy again, up to {@link #MAX_THRESHOLD}
     * @return a check with it
     */
    public ChainedProxyHealthCheck withHealthyThreshold(int passes) {
        return new ChainedProxyHealthCheck(targets, interval, timeout, unhealthyThreshold, threshold("healthy_threshold", passes),
                uneject, toDirect);
    }

    private static int threshold(String setting, int n) {
        if (n < 1 || n > MAX_THRESHOLD) {
            throw new IllegalArgumentException("the " + setting + " of a chained proxy health check is 1 to " + MAX_THRESHOLD);
        }
        return n;
    }

    /**
     * @param uneject whether a check that passes ends the proxy's {@linkplain OutlierDetection ejection}
     * @return a check with it
     */
    public ChainedProxyHealthCheck withUneject(boolean uneject) {
        return new ChainedProxyHealthCheck(targets, interval, timeout, unhealthyThreshold, healthyThreshold, uneject, toDirect);
    }

    /**
     * Lets a check send requests past the proxies: with this, a direct connection that a route allows as
     * its last resort comes before an unhealthy proxy. Whoever can take the targets down then opens the
     * direct way for everybody.
     *
     * @param toDirect whether it does
     * @return a check with it
     */
    public ChainedProxyHealthCheck withToDirect(boolean toDirect) {
        return new ChainedProxyHealthCheck(targets, interval, timeout, unhealthyThreshold, healthyThreshold, uneject, toDirect);
    }

    /**
     * A check from its text: {@code key=value} pairs separated by commas, all but {@code target} optional.
     *
     * <pre>{@code
     * target=<host>:<port>[;<host>:<port>...][,interval_ms=<ms>][,timeout_ms=<ms>]
     *     [,unhealthy_threshold=<n>][,healthy_threshold=<n>][,uneject=true|false][,to_direct=true|false]
     * }</pre>
     *
     * @param text the check's text
     * @return the check
     * @throws IllegalArgumentException if the text is not a check's
     */
    public static ChainedProxyHealthCheck parse(String text) {
        Map<String, String> given = new LinkedHashMap<>();
        for (String pair : text.split(",", -1)) {
            int eq = pair.indexOf('=');
            String key = eq < 0 ? "" : pair.substring(0, eq).strip();
            if (!SETTINGS.contains(key)) {
                throw new IllegalArgumentException("a chained proxy health check's settings are key=value, with target,"
                        + " interval_ms, timeout_ms, unhealthy_threshold, healthy_threshold, uneject or to_direct");
            }
            if (given.put(key, pair.substring(eq + 1).strip()) != null) {
                throw new IllegalArgumentException("a chained proxy health check's " + key + " is given twice");
            }
        }
        String targets = given.get("target");
        ChainedProxyHealthCheck check = targets == null ? to() : to(targets.split("\\s*;\\s*", -1));
        // (The interval first: it bounds the timeout.)
        if (given.containsKey("interval_ms")) check = check.withInterval(Duration.ofMillis(number(given, "interval_ms")));
        if (given.containsKey("timeout_ms")) check = check.withTimeout(Duration.ofMillis(number(given, "timeout_ms")));
        if (given.containsKey("unhealthy_threshold")) check = check.withUnhealthyThreshold(number(given, "unhealthy_threshold"));
        if (given.containsKey("healthy_threshold")) check = check.withHealthyThreshold(number(given, "healthy_threshold"));
        if (given.containsKey("uneject")) check = check.withUneject(bool(given, "uneject"));
        if (given.containsKey("to_direct")) check = check.withToDirect(bool(given, "to_direct"));
        return check;
    }

    private static int number(Map<String, String> given, String key) {
        try {
            return Integer.parseInt(given.get(key));
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("a chained proxy health check's " + key + " is not a number");
        }
    }

    private static boolean bool(Map<String, String> given, String key) {
        String v = given.get(key);
        if (!v.equals("true") && !v.equals("false")) {
            throw new IllegalArgumentException("a chained proxy health check's " + key + " is true or false");
        }
        return v.equals("true");
    }

    /** {@return the check's text, which {@link #parse} reads back} */
    @Override
    public String toString() {
        return "target=" + String.join(";", targets) + ",interval_ms=" + interval.toMillis() + ",timeout_ms=" + timeout.toMillis()
                + ",unhealthy_threshold=" + unhealthyThreshold + ",healthy_threshold=" + healthyThreshold + ",uneject=" + uneject
                + ",to_direct=" + toDirect;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof ChainedProxyHealthCheck c && toString().equals(c.toString());
    }

    @Override
    public int hashCode() {
        return Objects.hash(toString());
    }
}
