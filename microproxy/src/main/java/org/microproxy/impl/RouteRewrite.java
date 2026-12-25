package org.microproxy.impl;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.microproxy.ReverseRoutes.PathRewrite;
import org.microproxy.ReverseRoutes.Redirect;
import org.microproxy.ReverseRoutes.Route;
import org.microproxy.extras.FlowFilter;

/**
 * What a route makes of a request's path ({@link PathRewrite}) and where it redirects to ({@link
 * Redirect}). A rewrite is refused where its result is a path that would not have come through as
 * the client's own: groups of an expression can put together what the client could not send.
 */
final class RouteRewrite {

    /** A {@code Host} that can be written into a URL: a name, or an address, IPv6 in brackets, and a port. */
    private static final Pattern HOST = Pattern.compile("([A-Za-z0-9._-]+|\\[[0-9A-Fa-f:.]+])(?::([0-9]{1,5}))?");

    /** Whether a {@code Host} is a plain name or address with or without a port, which every server reads alike. */
    static boolean isPlainHost(String host) {
        return HOST.matcher(host.strip()).matches();
    }

    /** The longest path a substitution makes, in characters: a short one can match everywhere. */
    static final int MAX_LENGTH = 64 * 1024;

    private RouteRewrite() {}

    /**
     * The path {@code route}'s requests go on with.
     *
     * @param path the request's path as the routes saw it
     * @param normalizer the configured normalization, which the result must need none of; null for none
     * @param budget how many characters an expression may still look at ({@link RouteTable.Metered})
     * @return the path, or null when the request is refused
     */
    static String path(PathRewrite rewrite, Route route, RoutePath path, PathNormalizer normalizer, int[] budget) {
        String to = apply(rewrite, route, path.path(), budget);
        if (!to.equals(path.path()) && !couldBeSent(to, normalizer)) return null;
        String revealed = RoutePath.of(to).lenient();
        if (path.lenient() == null) return revealed == null ? to : null;
        // Escaped slashes: a server that reads them as slashes gets the path a rewrite of those would give.
        String lenient = apply(rewrite, route, path.lenient(), budget);
        if (!lenient.startsWith("/")) return null;
        RoutePath of = RoutePath.of(FlowFilter.normalizedPath(lenient));
        return (revealed == null ? to : revealed).equals(of.lenient() == null ? of.path() : of.lenient()) ? to : null;
    }

    /** Whether a client's own request could have brought {@code path} this far: none that needs normalizing, or has no meaning. */
    private static boolean couldBeSent(String path, PathNormalizer normalizer) {
        // (Two slashes at the start may be read as a host's.)
        if (!path.startsWith("/") || path.startsWith("//") || PathNormalizer.hasNul(path)) return false;
        for (int i = path.indexOf('%'); i >= 0; i = path.indexOf('%', i + 1)) {
            if (i + 2 >= path.length() || Character.digit(path.charAt(i + 1), 16) < 0
                    || Character.digit(path.charAt(i + 2), 16) < 0) {
                return false;
            }
        }
        if (!FlowFilter.normalizedPath(path).equals(path) || !PathNormalizer.removeDotSegments(path).equals(path)) return false;
        if (normalizer == null) return true;
        PathNormalizer.Result normalized = normalizer.normalize(path);
        return normalized.verdict() == PathNormalizer.Verdict.FORWARD && normalized.uri().equals(path);
    }

    private static String apply(PathRewrite rewrite, Route route, String path, int[] budget) {
        if (rewrite.regex() != null) return substitute(rewrite, path, budget);
        String to = rewrite.prefix();
        String prefix = route.pathPrefix().orElse("/");
        boolean whole = route.path().isPresent() || route.pathPrefix().isEmpty() && route.pathRegex().isPresent();
        if (whole) return to;
        String rest = prefix.equals("/") ? path : path.substring(prefix.length());
        StringBuilder out = new StringBuilder();
        append(out, to, 0, to.length());
        append(out, rest, to.endsWith("/") && rest.startsWith("/") ? 1 : 0, rest.length());
        return out.toString();
    }

    /** Appends {@code from[start, end)}, unless the path would be longer than any is made. */
    private static void append(StringBuilder path, String from, int start, int end) {
        if (path.length() + end - start > MAX_LENGTH) throw new RouteTable.TooCostly();
        path.append(from, start, end);
    }

    /** {@code path} with each match replaced. */
    private static String substitute(PathRewrite rewrite, String path, int[] budget) {
        Matcher m = rewrite.regex().matcher(new RouteTable.Metered(path, budget));
        String substitution = rewrite.substitution();
        StringBuilder out = new StringBuilder();
        int done = 0;
        boolean first = true;
        while (m.find()) {
            // (Nothing, right after a match, is no match of its own: ".*" matches a path once.)
            if (!first && m.start() == m.end() && m.start() == done) continue;
            first = false;
            append(out, path, done, m.start());
            for (int i = 0; i < substitution.length(); i++) {
                if (substitution.charAt(i) != '\\') {
                    append(out, substitution, i, i + 1);
                    continue;
                }
                int group = substitution.charAt(++i) - '0';
                if (m.start(group) >= 0) append(out, path, m.start(group), m.end(group));
                // (Matches times groups: no more than an expression may look at.)
                if ((budget[0] -= 16) < 0) throw new RouteTable.TooCostly();
            }
            done = m.end();
        }
        append(out, path, done, path.length());
        return out.toString();
    }

    /**
     * The URL {@code redirect} sends a client to.
     *
     * @param scheme the scheme the client used
     * @param host the request's {@code Host}
     * @param path the path the redirect gives the request; its own unless it rewrites it
     * @param query the request's query, with its {@code ?}; empty for none
     * @return the URL; null when it needs the {@code Host} and that is none that can be in a URL
     */
    static String location(Redirect redirect, String scheme, String host, String path, String query) {
        String toScheme = redirect.scheme() == null ? scheme : redirect.scheme();
        String name = redirect.host();
        int port = redirect.port();
        if (name == null) {
            Matcher m = HOST.matcher(host == null ? "" : host.strip());
            if (!m.matches()) return null;
            name = m.group(1);
            // (Nothing says that the port of one scheme serves another.)
            if (port == 0 && m.group(2) != null && toScheme.equals(scheme)) port = Integer.parseInt(m.group(2));
        }
        String target = redirect.path() == null ? path : redirect.path();
        if (!redirect.stripQuery() && target.indexOf('?') < 0) target += query;
        return url(toScheme, name, port, target);
    }

    /** A URL without the port its scheme has anyway, and with nothing in it that is no URL's. */
    static String url(String scheme, String host, int port, String target) {
        StringBuilder url = new StringBuilder(scheme).append("://").append(host.toLowerCase(Locale.ROOT));
        if (port != 0 && port != (scheme.equals("https") ? 443 : 80)) url.append(':').append(port);
        for (int i = 0; i < target.length(); i++) {
            char c = target.charAt(i);
            if (c > ' ' && c < 127 && "\"<>\\^`{|}".indexOf(c) < 0) url.append(c);
            else for (byte b : bytes(c)) url.append(String.format("%%%02X", b & 0xff));
        }
        return url.toString();
    }

    /** What {@code c} of a request's target was on the wire: a byte, unless a filter wrote it. */
    private static byte[] bytes(char c) {
        return c <= 0xff ? new byte[] {(byte) c} : String.valueOf(c).getBytes(java.nio.charset.StandardCharsets.UTF_8);
    }
}
