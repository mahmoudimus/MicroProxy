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
     * towards their minimums as the scale rises: at full scale, a client that sends its request
     * slowly is dropped in seconds rather than half a minute.
     */
    REDUCE_TIMEOUTS("reduce_timeouts"),
    /**
     * Closes client connections after their response: an HTTP/1 response carries {@code
     * Connection: close}, an HTTP/2 or HTTP/3 connection is sent GOAWAY.
     */
    DISABLE_HTTP_KEEPALIVE("disable_http_keepalive"),
    /** Answers new requests {@code 503} with the {@code OM} response flag. */
    STOP_ACCEPTING_REQUESTS("stop_accepting_requests"),
    /** Stops accepting new client connections; they wait in the listener's backlog. */
    STOP_ACCEPTING_CONNECTIONS("stop_accepting_connections"),
    /** Accepts new client connections and closes them at once, before reading from them. */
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
