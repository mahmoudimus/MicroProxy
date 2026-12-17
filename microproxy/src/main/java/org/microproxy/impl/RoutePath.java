package org.microproxy.impl;

import org.microproxy.extras.FlowFilter;

/**
 * A request's path as routes see it: normalized as URL rules normalize it ({@link
 * FlowFilter#normalizedPath}), so {@code /nb/../admin} is {@code /admin}, and, when it hides a
 * separator ({@code %2F}, {@code %5C}, a raw backslash), as a server that takes those for slashes
 * would read it. Routes that decide differently for the two refuse the request. Shared by {@link
 * TunnelRouter} and {@link RouteTable}.
 *
 * @param path the normalized path, without the query
 * @param lenient the path with hidden separators as slashes, normalized again; null when it is the same
 * @param query the query with its {@code ?}; empty for none
 */
record RoutePath(String path, String lenient, String query) {

    /** The path of the origin-form {@code uri}; null when it is in another form (a {@code CONNECT}'s, {@code *}). */
    static RoutePath of(String uri) {
        if (!uri.startsWith("/")) return null;
        int queryAt = uri.indexOf('?');
        String path = FlowFilter.normalizedPath(queryAt < 0 ? uri : uri.substring(0, queryAt));
        String lenient = null;
        if (hasHiddenSeparator(path)) {
            String revealed = FlowFilter.normalizedPath(revealSeparators(path));
            if (!revealed.equals(path)) lenient = revealed;
        }
        return new RoutePath(path, lenient, queryAt < 0 ? "" : uri.substring(queryAt));
    }

    /** Whether {@code path} is {@code prefix} or below it, by whole segments. */
    static boolean under(String path, String prefix) {
        return path.startsWith(prefix) && (path.length() == prefix.length() || path.charAt(prefix.length()) == '/');
    }

    /** Whether a normalized path has an escaped slash or backslash, or a raw backslash. */
    private static boolean hasHiddenSeparator(String path) {
        return path.indexOf('\\') >= 0 || path.contains("%2F") || path.contains("%5C");
    }

    /** {@code path} with its escaped slashes and backslashes, and raw backslashes, as slashes. */
    private static String revealSeparators(String path) {
        return path.replace("%2F", "/").replace("%5C", "/").replace('\\', '/');
    }
}
