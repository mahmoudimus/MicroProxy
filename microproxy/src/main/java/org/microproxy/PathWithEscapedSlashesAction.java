package org.microproxy;

import java.util.Locale;

/**
 * What the proxy does with a request whose path holds an escaped slash ({@code %2F} or {@code
 * %5C}, in either case), as Envoy's {@code path_with_escaped_slashes_action}. Origins disagree on
 * whether {@code /a%2Fb} is one segment or two, so a path-based rule in front of them may see a
 * different path than the origin does. Only the path is looked at, never the query.
 *
 * @see HttpProxyServerBootstrap#withPathWithEscapedSlashesAction
 */
public enum PathWithEscapedSlashesAction {
    /** Leaves the path as the client sent it (the default, as Envoy's). */
    KEEP_UNCHANGED,
    /** Answers {@code 400} without forwarding the request. */
    REJECT_REQUEST,
    /**
     * Unescapes {@code %2F} to {@code /} and {@code %5C} to {@code \}, then answers {@code 307}
     * with the resulting path (normalized as configured) in {@code Location}, so the client asks
     * again for the path everything after the proxy will see.
     */
    UNESCAPE_AND_REDIRECT,
    /**
     * Unescapes {@code %2F} to {@code /} and {@code %5C} to {@code \} and forwards the request.
     * Envoy warns against this one when something after the proxy controls access by path, since
     * the proxy and that hop then see different paths.
     */
    UNESCAPE_AND_FORWARD;

    /**
     * The action named {@code name}, in any case: {@code keep}, {@code reject}, {@code redirect}
     * or {@code unescape}, or Envoy's names ({@code keep_unchanged}, {@code reject_request},
     * {@code unescape_and_redirect}, {@code unescape_and_forward}).
     *
     * @param name the action's name
     * @return the action
     * @throws IllegalArgumentException for another name
     */
    public static PathWithEscapedSlashesAction parse(String name) {
        return switch (name.strip().toLowerCase(Locale.ROOT)) {
            case "keep", "keep_unchanged" -> KEEP_UNCHANGED;
            case "reject", "reject_request" -> REJECT_REQUEST;
            case "redirect", "unescape_and_redirect" -> UNESCAPE_AND_REDIRECT;
            case "unescape", "unescape_and_forward" -> UNESCAPE_AND_FORWARD;
            default -> throw new IllegalArgumentException("unknown path_with_escaped_slashes_action: " + name
                    + "; expected keep, reject, redirect or unescape");
        };
    }

    /** {@return the short name {@link #parse} reads: {@code keep}, {@code reject}, {@code redirect} or {@code unescape}} */
    public String shortName() {
        return switch (this) {
            case KEEP_UNCHANGED -> "keep";
            case REJECT_REQUEST -> "reject";
            case UNESCAPE_AND_REDIRECT -> "redirect";
            case UNESCAPE_AND_FORWARD -> "unescape";
        };
    }
}
