package org.microproxy;

import java.util.Locale;

/**
 * What the {@linkplain OverloadManager overload manager} does to shed load when a resource is under
 * pressure: Envoy's overload actions. Each one is configured with a {@link OverloadManager.Trigger}
 * that turns the pressure (0 to 1) into the action's scale, also 0 to 1: 0 does nothing, 1 is the
 * action at full strength ("saturated"), and a value between them, which only a scaled trigger
 * gives, is a share of it.
 */
public enum OverloadAction {
    /**
     * Shortens the idle connection timeout, the request head timeout and {@code stream_idle_timeout}
     * towards their minimums as the scale rises ({@link OverloadManager.Timer}, {@link
     * OverloadManager.Builder#timerMinimum(OverloadManager.Timer, OverloadManager.TimerMinimum)}):
     * at full scale, a client that sends its request slowly is dropped in seconds rather than half a
     * minute. Each timeout is read when a wait starts, so the waits that start after the scale
     * rises are the shorter ones.
     */
    REDUCE_TIMEOUTS("reduce_timeouts"),
    /**
     * Closes client connections after a request that arrives while it acts (every one while
     * saturated and, as in Envoy, a share equal to the scale while a scaled trigger is between its
     * thresholds): its HTTP/1 response carries {@code Connection: close}; an HTTP/2 or HTTP/3
     * connection is sent GOAWAY, which names that stream the last, and closes once its streams have
     * finished. Counted once per connection in {@code downstream_cx_overload_disable_keepalive}.
     */
    DISABLE_HTTP_KEEPALIVE("disable_http_keepalive"),
    /**
     * Answers new requests {@code 503} with the {@code OM} response flag and the details {@code
     * overload}, before authentication and the filters: all of them while saturated and, as in
     * Envoy, a share of them equal to the scale while a scaled trigger is between its thresholds.
     * Counted in {@code downstream_rq_overload_close}.
     */
    STOP_ACCEPTING_REQUESTS("stop_accepting_requests"),
    /**
     * While saturated, stops accepting new client connections, TCP and HTTP/3: they wait in the
     * listener's backlog (the QUIC listener's queue of handshaken connections) until it clears.
     */
    STOP_ACCEPTING_CONNECTIONS("stop_accepting_connections"),
    /**
     * While saturated, accepts new client connections, TCP and HTTP/3, and closes them at once,
     * before reading from them. Counted in {@code downstream_cx_overload_reject}.
     */
    REJECT_INCOMING_CONNECTIONS("reject_incoming_connections");

    /** The prefix of Envoy's action names, {@code envoy.overload_actions.}. */
    public static final String ENVOY_PREFIX = "envoy.overload_actions.";

    private final String shortName;

    OverloadAction(String shortName) {
        this.shortName = shortName;
    }

    /** {@return the action's short name, such as {@code stop_accepting_requests}, as flags and properties take it} */
    public String shortName() {
        return shortName;
    }

    /**
     * {@return Envoy's name of the action, such as {@code envoy.overload_actions.stop_accepting_requests}},
     * which its stats ({@code overload.<name>.active}, {@code overload.<name>.scale_percent}) carry
     */
    public String envoyName() {
        return ENVOY_PREFIX + shortName;
    }

    /**
     * The action named {@code name}: its short name or Envoy's, in any case, with {@code -} for
     * {@code _} allowed.
     *
     * @param name such as {@code reduce_timeouts}, {@code REDUCE-TIMEOUTS} or {@code
     *     envoy.overload_actions.reduce_timeouts}
     * @return the action
     * @throws IllegalArgumentException if no action has that name
     */
    public static OverloadAction parse(String name) {
        String n = name.strip().toLowerCase(Locale.ROOT).replace('-', '_');
        if (n.startsWith(ENVOY_PREFIX)) n = n.substring(ENVOY_PREFIX.length());
        for (OverloadAction a : values()) {
            if (a.shortName.equals(n)) return a;
        }
        StringBuilder known = new StringBuilder();
        for (OverloadAction a : values()) known.append(known.isEmpty() ? "" : ", ").append(a.shortName);
        throw new IllegalArgumentException("not an overload action: '" + name + "'; expected one of " + known);
    }
}
