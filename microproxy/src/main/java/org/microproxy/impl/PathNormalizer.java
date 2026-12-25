package org.microproxy.impl;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import org.microproxy.PathWithEscapedSlashesAction;

/**
 * Normalizes the path of a request before anything routes on it, as Envoy's HTTP connection
 * manager does with {@code normalize_path}, {@code merge_slashes} and {@code
 * path_with_escaped_slashes_action}, so that a rule on {@code /admin} cannot be passed by asking
 * for {@code /a/../admin}: the health check, reverse-mode routing, authentication, filters and
 * scripts all see the normalized path, and it is the one forwarded.
 *
 * <p>Only the path changes, never the scheme, authority or query. The steps run in Envoy's order:
 *
 * <ol>
 *   <li>a target holding {@code #} is refused, as Envoy refuses a {@code :path} with a fragment:
 *       what follows it would never be normalized;
 *   <li>with {@code normalize_path}, escapes of characters that need none ({@code %61} for {@code
 *       a}) are decoded, and others written in upper case, as RFC 3986 section 6.2.2 has it: they
 *       are the same path. An escape that decoding makes counts too;
 *   <li>escaped slashes ({@code %2F}, {@code %5C}, in either case) are kept, refused, or unescaped
 *       to {@code /} and {@code \};
 *   <li>with {@code normalize_path}, a path holding {@code %00} (or a NUL) is refused, as Envoy's
 *       canonicalizer refuses it; each {@code \} becomes {@code /}, as that canonicalizer writes
 *       it; and dot segments are removed as RFC 3986 section 5.2.4 does ({@code ..} above the root
 *       stays at the root), a segment of {@code %2E} or {@code %2E%2E} (in either case, or mixed
 *       with plain dots) counting as {@code .} or {@code ..} too, as browsers and Envoy count it,
 *       and so does a dot segment with path parameters ({@code ..;jsessionid=1}), which Tomcat,
 *       Jetty and Spring resolve as {@code ..} and Envoy strips;
 *   <li>with {@code merge_slashes}, runs of slashes become one.
 * </ol>
 *
 * <p>Origin-form ({@code /path}) and absolute-form ({@code http://host/path}) targets are
 * normalized, and {@code *} is left alone. With {@code normalize_path}, any other target (such as
 * {@code a/../b}, which has no path a rule could match) is refused. A {@code CONNECT}'s target is
 * an authority, not a path: callers do not pass it.
 */
final class PathNormalizer {

    /** What becomes of a request whose path was looked at. */
    enum Verdict {
        /** Forwarded, with the {@linkplain Result#uri() normalized target}. */
        FORWARD,
        /**
         * Answered {@code 400}: a fragment, an escaped slash with {@code reject}, or with {@code
         * normalize_path} a target with no path or a path holding {@code %00}.
         */
        REJECT,
        /** Answered {@code 307} to {@link Result#location()}: escaped slashes unescaped with {@code redirect}. */
        REDIRECT
    }

    /**
     * The outcome for one request target.
     *
     * @param verdict what becomes of the request
     * @param uri the normalized request target (the original one when refused)
     * @param location for {@link Verdict#REDIRECT}, the {@code Location}: the normalized path and query
     */
    record Result(Verdict verdict, String uri, String location) {}

    private final boolean normalizePath;
    private final boolean mergeSlashes;
    private final PathWithEscapedSlashesAction escapedSlashes;

    private PathNormalizer(boolean normalizePath, boolean mergeSlashes, PathWithEscapedSlashesAction escapedSlashes) {
        this.normalizePath = normalizePath;
        this.mergeSlashes = mergeSlashes;
        this.escapedSlashes = escapedSlashes;
    }

    /**
     * A normalizer, or null when it would change nothing (all off and escaped slashes kept, the default).
     *
     * @param normalizePath remove dot segments
     * @param mergeSlashes merge runs of slashes
     * @param escapedSlashes what to do with escaped slashes
     * @return the normalizer, or null
     */
    static PathNormalizer of(boolean normalizePath, boolean mergeSlashes, PathWithEscapedSlashesAction escapedSlashes) {
        Objects.requireNonNull(escapedSlashes, "escapedSlashes");
        if (!normalizePath && !mergeSlashes && escapedSlashes == PathWithEscapedSlashesAction.KEEP_UNCHANGED) return null;
        return new PathNormalizer(normalizePath, mergeSlashes, escapedSlashes);
    }

    /**
     * Normalizes the path of a request target.
     *
     * @param uri the request target, not a {@code CONNECT}'s
     * @return what becomes of the request, and its target
     */
    Result normalize(String uri) {
        Result reject = new Result(Verdict.REJECT, uri, null);
        // Envoy refuses a fragment first (http_reject_path_with_fragment): what follows it would
        // never be normalized, and a server may take it as part of the path.
        if (uri.indexOf('#') >= 0) return reject;
        int start;
        if (uri.startsWith("/")) {
            start = 0;
        } else if (ProxyUtils.isAbsoluteUri(uri)) {
            start = indexOfAny(uri, uri.indexOf("://") + 3, "/?");
        } else if (uri.equals("*") || !normalizePath) {
            return new Result(Verdict.FORWARD, uri, null);
        } else {
            return reject;
        }
        int end = indexOfAny(uri, start, "?");
        String original = uri.substring(start, end);
        String path = normalizePath ? decodeUnreserved(original) : original;
        Verdict verdict = Verdict.FORWARD;
        if (escapedSlashes != PathWithEscapedSlashesAction.KEEP_UNCHANGED && hasEscapedSlash(path)) {
            if (escapedSlashes == PathWithEscapedSlashesAction.REJECT_REQUEST) return reject;
            path = unescapeSlashes(path);
            if (escapedSlashes == PathWithEscapedSlashesAction.UNESCAPE_AND_REDIRECT) verdict = Verdict.REDIRECT;
        }
        if (normalizePath) {
            if (hasNul(path)) return reject;
            path = removeDotSegments(removeBareParameters(path.replace('\\', '/')));
        }
        if (mergeSlashes) path = mergeSlashes(path);
        String normalized = path.equals(original) ? uri : uri.substring(0, start) + path + uri.substring(end);
        String location = null;
        if (verdict == Verdict.REDIRECT) {
            String rest = normalized.substring(start);
            // (With one slash first, of either kind: //host or /\\host sends a browser to that host.)
            int from = 0;
            while (from < rest.length() && "/\\".indexOf(rest.charAt(from)) >= 0) from++;
            location = "/" + rest.substring(from);
        }
        return new Result(verdict, normalized, location);
    }

    /** The index of the first of {@code chars} in {@code s} from {@code from}, or the length of {@code s}. */
    private static int indexOfAny(String s, int from, String chars) {
        for (int i = from; i < s.length(); i++) {
            if (chars.indexOf(s.charAt(i)) >= 0) return i;
        }
        return s.length();
    }

    /**
     * {@code path} without the segments that are nothing but parameters, but for the last: {@code
     * /;x/admin} is {@code /admin}, as it is to servers that drop parameters. The last one may be a
     * session's, as in {@code /app/;jsessionid=1}, and hides no name.
     */
    static String removeBareParameters(String path) {
        if (!path.contains("/;")) return path;
        StringBuilder out = new StringBuilder(path.length());
        for (int from = 0; from < path.length(); ) {
            int next = path.indexOf('/', from + 1);
            int to = next < 0 ? path.length() : next;
            if (next < 0 || !path.startsWith("/;", from)) out.append(path, from, to);
            from = to;
        }
        return out.toString();
    }

    /**
     * {@code path} with the escapes of unreserved characters (RFC 3986 section 2.3) decoded and the
     * others in upper case, until none is left: {@code %%36%31} becomes {@code %61}, which is
     * {@code a}. In one pass, since only the end of what is written can become an escape.
     */
    static String decodeUnreserved(String path) {
        if (path.indexOf('%') < 0) return path;
        StringBuilder out = new StringBuilder(path.length());
        for (int i = 0; i < path.length(); i++) {
            out.append(path.charAt(i));
            for (int at = out.length() - 3; at >= 0 && out.charAt(at) == '%'; at = out.length() - 3) {
                int hi = Character.digit(out.charAt(at + 1), 16);
                int lo = Character.digit(out.charAt(at + 2), 16);
                if (hi < 0 || lo < 0) break;
                char c = (char) (hi << 4 | lo);
                if (!unreserved(c)) {
                    out.setCharAt(at + 1, Character.toUpperCase(out.charAt(at + 1)));
                    out.setCharAt(at + 2, Character.toUpperCase(out.charAt(at + 2)));
                    break;
                }
                out.setLength(at);
                out.append(c);
            }
        }
        return out.toString();
    }

    private static boolean unreserved(char c) {
        return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~';
    }

    /**
     * Whether {@code path} holds {@code %00} or a NUL, which Envoy's canonicalizer (Chromium's)
     * refuses. A {@code %} is never the second or third character of an escape, so each {@code
     * %00} in the string is one.
     */
    static boolean hasNul(String path) {
        return path.indexOf('\0') >= 0 || path.contains("%00");
    }

    /** Whether {@code path} holds {@code %2F} or {@code %5C}, in either case. */
    static boolean hasEscapedSlash(String path) {
        for (int i = path.indexOf('%'); i >= 0 && i + 2 < path.length(); i = path.indexOf('%', i + 1)) {
            if (escapedSlash(path, i) != 0) return true;
        }
        return false;
    }

    /** {@code /} or {@code \} for the escaped slash at {@code i} in {@code path}, else 0. */
    private static char escapedSlash(String path, int i) {
        if (i + 2 >= path.length()) return 0;
        char hi = path.charAt(i + 1);
        char lo = Character.toLowerCase(path.charAt(i + 2));
        return hi == '2' && lo == 'f' ? '/' : hi == '5' && lo == 'c' ? '\\' : 0;
    }

    /** {@code path} with {@code %2F} unescaped to {@code /} and {@code %5C} to {@code \}, in either case. */
    static String unescapeSlashes(String path) {
        StringBuilder out = new StringBuilder(path.length());
        for (int i = 0; i < path.length(); i++) {
            char c = path.charAt(i);
            char slash = c == '%' ? escapedSlash(path, i) : 0;
            if (slash != 0) {
                out.append(slash);
                i += 2;
            } else {
                out.append(c);
            }
        }
        return out.toString();
    }

    /**
     * {@code path} without its dot segments, as RFC 3986 section 5.2.4's {@code
     * remove_dot_segments}: a {@code .} segment goes, a {@code ..} one takes the segment before it
     * along (none above the root), and a path that ended in either ends in {@code /}. Segments of
     * {@code %2E} count as dots, and so does a dot segment with path parameters ({@code ..;x}),
     * which goes with its parameters. An empty path stays empty.
     *
     * @param path an absolute path (starting with {@code /}), or empty
     * @return the path without dot segments
     */
    static String removeDotSegments(String path) {
        if (path.isEmpty() || (path.indexOf('.') < 0 && path.indexOf('%') < 0)) return path;
        String[] segments = path.substring(1).split("/", -1);
        List<String> out = new ArrayList<>(segments.length);
        boolean changed = false;
        for (int i = 0; i < segments.length; i++) {
            String segment = segments[i];
            boolean last = i == segments.length - 1;
            int dots = dots(segment);
            if (dots == 0) {
                out.add(segment);
                continue;
            }
            changed = true;
            if (dots == 2 && !out.isEmpty()) out.remove(out.size() - 1);
            if (last) out.add("");
        }
        return changed ? "/" + String.join("/", out) : path;
    }

    /**
     * 1 for a {@code .} segment, 2 for a {@code ..} one ({@code %2E} counting as a dot), else 0.
     * Path parameters ({@code ;} and after) are not looked at: {@code ..;x} is a {@code ..}
     * segment, as Envoy's {@code strip_dotdot_segments_with_parameters} and the servers that drop
     * parameters before resolving dot segments make it.
     */
    private static int dots(String segment) {
        int length = segment.indexOf(';');
        if (length < 0) length = segment.length();
        int dots = 0;
        for (int i = 0; i < length; dots++) {
            if (segment.charAt(i) == '.') {
                i++;
            } else if (i + 3 <= length && segment.regionMatches(true, i, "%2e", 0, 3)) {
                i += 3;
            } else {
                return 0;
            }
        }
        return dots <= 2 ? dots : 0;
    }

    /** {@code path} with each run of slashes made one. */
    static String mergeSlashes(String path) {
        if (!path.contains("//")) return path;
        StringBuilder out = new StringBuilder(path.length());
        for (int i = 0; i < path.length(); i++) {
            char c = path.charAt(i);
            if (c != '/' || out.isEmpty() || out.charAt(out.length() - 1) != '/') out.append(c);
        }
        return out.toString();
    }
}
