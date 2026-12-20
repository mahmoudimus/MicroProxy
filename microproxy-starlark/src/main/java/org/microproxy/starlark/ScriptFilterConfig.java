package org.microproxy.starlark;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.microproxy.FlowContext;
import org.microproxy.extras.ExternalAuthorization;
import org.microproxy.extras.FaultInjection;
import org.microproxy.extras.LocalRateLimiter;
import org.microproxy.extras.RequestMirror;
import org.microproxy.extras.ResponseCompressor;
import org.microproxy.thirdparty.starlark.eval.Dict;
import org.microproxy.thirdparty.starlark.eval.EvalException;
import org.microproxy.thirdparty.starlark.eval.Starlark;
import org.microproxy.thirdparty.starlark.eval.StarlarkFloat;
import org.microproxy.thirdparty.starlark.eval.StarlarkInt;
import org.microproxy.thirdparty.starlark.eval.StarlarkList;
import org.microproxy.thirdparty.starlark.eval.Tuple;

/**
 * What a script's {@code filter_config(req, ctx)} chose for one exchange: a per-route config for
 * each extras filter it named, read whole from the dict it returned before any is given to the
 * exchange ({@link FlowContext#setFilterConfig}), so that an invalid dict gives none of them.
 */
final class ScriptFilterConfig {

    /** The filters, by the names the dict uses (Envoy's), in the order error messages list them. */
    static final List<String> FILTERS = List.of("local_rate_limit", "fault", "compression", "mirror", "ext_authz");

    /** The keys each filter's dict may hold. */
    static final Map<String, List<String>> KEYS = Map.of(
            "local_rate_limit", List.of("name", "rate", "burst", "key", "shadow", "headers", "status"),
            "fault", List.of("delay", "abort"),
            "compression", List.of("min_content_length", "content_types"),
            "mirror", List.of("target", "percent"),
            "ext_authz", List.of());

    /** Settings of each filter that stay its own, named as its builder's properties are. */
    static final Map<String, List<String>> REFUSED = Map.of(
            "local_rate_limit", List.of("max_keys", "when"),
            "fault", List.of("max_active_faults", "header_control", "when"),
            "compression", List.of("codings", "compression_level", "brotli_quality", "brotli_window_bits",
                    "zstd_window_bits"),
            "mirror", List.of("buffer_bytes", "max_in_flight", "timeout_ms", "host_suffix", "when"),
            "ext_authz", List.of("service", "timeout", "failure_mode_allow", "allowed_headers",
                    "allowed_upstream_headers", "cache_key_headers", "cache_ttl", "cache_max_entries", "when"));

    /** No choice: every filter's own config applies. */
    static final ScriptFilterConfig NONE = new ScriptFilterConfig(Map.of());

    /** The configs, by the type each filter reads. */
    private final Map<Class<?>, Object> configs;

    private ScriptFilterConfig(Map<Class<?>, Object> configs) {
        this.configs = configs;
    }

    /** Gives the exchange on {@code flow} the configs chosen. */
    void applyTo(FlowContext flow) {
        for (Map.Entry<Class<?>, Object> e : configs.entrySet()) set(flow, e.getKey(), e.getValue());
    }

    @SuppressWarnings("unchecked")
    private static <T> void set(FlowContext flow, Class<T> type, Object config) {
        flow.setFilterConfig(type, (T) config);
    }

    /** {@return the configs chosen, by the type each filter reads; for tests} */
    Map<Class<?>, Object> configs() {
        return configs;
    }

    /**
     * The request target {@code uri} as {@code filter_config} sees it: its path normalized as
     * routes normalize it ({@link org.microproxy.extras.FlowFilter#normalizedPath}), so {@code
     * /health/../admin} is {@code /admin}. That is the path a server gets only when a path route
     * rewrites the request to it; otherwise the server gets the path as the client sent it.
     */
    static String normalizedTarget(String uri) {
        int[] path = pathPart(uri);
        if (path == null) return uri;
        String normalized = org.microproxy.extras.FlowFilter.normalizedPath(uri.substring(path[0], path[1]));
        return uri.substring(0, path[0]) + normalized + uri.substring(path[1]);
    }

    /**
     * Whether a server may read the path of the request target {@code uri} as another path than
     * its normalized one ({@link #normalizedTarget}): the path as sent, or as normalized, has an
     * escaped slash or backslash ({@code %2F}, {@code %5C}), a backslash, an empty segment ({@code
     * //}) or a {@code ;}, which servers read as a slash, merge or strip in ways normalizing cannot
     * follow; or it has a {@code %} not followed by two hex digits, which servers decode in ways of
     * their own ({@code %2%46} is {@code %2F} once its {@code %46} is decoded); or it has a dot
     * segment ({@code .} or {@code ..}, plain or as {@code %2E}), which the hook would see removed
     * while the server gets it as sent. (With the proxy's {@code normalize_path}, the path is
     * normalized before the filters see it, and the server gets it so: it has none left.)
     */
    static boolean ambiguous(String uri) {
        int[] at = pathPart(uri);
        if (at == null) return false;
        String path = uri.substring(at[0], at[1]);
        return malformedEscape(path) || dotSegment(path) || ambiguousPath(path)
                || ambiguousPath(org.microproxy.extras.FlowFilter.normalizedPath(path));
    }

    /** Whether a segment of {@code path} is {@code .} or {@code ..}, with dots plain or escaped ({@code %2E}). */
    private static boolean dotSegment(String path) {
        for (String segment : path.split("/", -1)) {
            String dots = segment.replace("%2E", ".").replace("%2e", ".");
            if (dots.equals(".") || dots.equals("..")) return true;
        }
        return false;
    }

    private static boolean ambiguousPath(String path) {
        if (path.indexOf('\\') >= 0 || path.indexOf(';') >= 0 || path.contains("//")) return true;
        String upper = path.toUpperCase(java.util.Locale.ROOT);
        return upper.contains("%2F") || upper.contains("%5C");
    }

    /** Whether {@code path} has a {@code %} that two hex digits do not follow. */
    private static boolean malformedEscape(String path) {
        for (int i = path.indexOf('%'); i >= 0; i = path.indexOf('%', i + 1)) {
            if (i + 2 >= path.length() || Character.digit(path.charAt(i + 1), 16) < 0
                    || Character.digit(path.charAt(i + 2), 16) < 0) {
                return true;
            }
        }
        return false;
    }

    /** Where the path of the request target {@code uri} starts and ends; null for a target without one. */
    private static int[] pathPart(String uri) {
        int start = 0;
        if (!uri.startsWith("/")) {
            int sep = uri.indexOf("://");
            if (sep <= 0) return null;
            start = sep + 3;
            while (start < uri.length() && "/?#".indexOf(uri.charAt(start)) < 0) start++;
            if (start == uri.length() || uri.charAt(start) != '/') return null;
        }
        int end = start;
        while (end < uri.length() && uri.charAt(end) != '?' && uri.charAt(end) != '#') end++;
        return new int[] {start, end};
    }

    /**
     * Reads what {@code filter_config} returned: {@code None}, or a dict from the names of {@link
     * #FILTERS} to {@code None} (the filter's own config), {@code False} (the filter is off for the
     * exchange), a dict of the filter's {@link #KEYS}, or, for {@code mirror}, {@code True} or a
     * target, as {@code req.mirror} takes them.
     *
     * @throws EvalException for anything else, naming the filter and the key
     */
    static ScriptFilterConfig parse(Object result) throws EvalException {
        if (result == Starlark.NONE) return NONE;
        if (!(result instanceof Dict<?, ?> dict)) {
            throw Starlark.errorf("filter_config must return None or a dict, not %s", Starlark.type(result));
        }
        Map<Class<?>, Object> configs = new LinkedHashMap<>();
        for (Map.Entry<?, ?> e : dict.entrySet()) {
            if (!(e.getKey() instanceof String filter)) {
                throw Starlark.errorf("filter_config keys are strings, not %s", Starlark.type(e.getKey()));
            }
            if (!FILTERS.contains(filter)) {
                throw Starlark.errorf("filter_config: unknown filter \"%s\" (%s)", filter, String.join(", ", FILTERS));
            }
            Object value = e.getValue();
            if (value == Starlark.NONE) continue;
            try {
                switch (filter) {
                    case "local_rate_limit" -> configs.put(LocalRateLimiter.PerRoute.class, rateLimit(value));
                    case "fault" -> configs.put(FaultInjection.PerRoute.class, fault(value));
                    case "compression" -> configs.put(ResponseCompressor.PerRoute.class, compression(value));
                    case "mirror" -> configs.put(RequestMirror.Choice.class, mirror(value));
                    case "ext_authz" -> configs.put(ExternalAuthorization.PerRoute.class, authz(value));
                    default -> throw new AssertionError(filter);
                }
            } catch (IllegalArgumentException | ArithmeticException x) {
                throw Starlark.errorf("filter_config: %s: %s", filter, x.getMessage());
            }
        }
        return configs.isEmpty() ? NONE : new ScriptFilterConfig(Map.copyOf(configs));
    }

    /** The dict of {@code filter}, its keys checked; null for {@code False}. */
    private static Map<String, Object> settings(String filter, Object value) throws EvalException {
        if (value == Boolean.FALSE) return null;
        if (!(value instanceof Dict<?, ?> dict)) {
            throw Starlark.errorf("filter_config: %s must be None, False or a dict, not %s", filter, Starlark.type(value));
        }
        Map<String, Object> settings = new LinkedHashMap<>();
        for (Map.Entry<?, ?> e : dict.entrySet()) {
            if (!(e.getKey() instanceof String key)) {
                throw Starlark.errorf("filter_config: %s keys are strings, not %s", filter, Starlark.type(e.getKey()));
            }
            if (REFUSED.get(filter).contains(key)) {
                throw Starlark.errorf("filter_config: %s: %s is not set per route; it stays the filter's own", filter, key);
            }
            if (!KEYS.get(filter).contains(key)) {
                throw Starlark.errorf("filter_config: %s: unknown key \"%s\" (%s)%s", filter, key,
                        String.join(", ", KEYS.get(filter)), key.equals("disabled") ? "; False turns the filter off" : "");
            }
            if (e.getValue() != Starlark.NONE) settings.put(key, e.getValue());
        }
        return settings;
    }

    private static LocalRateLimiter.PerRoute rateLimit(Object value) throws EvalException {
        Map<String, Object> s = settings("local_rate_limit", value);
        if (s == null) return LocalRateLimiter.PerRoute.DISABLED;
        String name = string("local_rate_limit", "name", s.get("name"), true);
        String rate = string("local_rate_limit", "rate", s.get("rate"), true);
        LocalRateLimiter.PerRouteBuilder b = LocalRateLimiter.PerRoute.builder(name, rate);
        if (s.containsKey("burst")) b.burst(integer("local_rate_limit", "burst", s.get("burst")));
        if (s.containsKey("key")) b.key(string("local_rate_limit", "key", s.get("key"), true));
        if (s.containsKey("shadow")) b.shadow(bool("local_rate_limit", "shadow", s.get("shadow")));
        if (s.containsKey("headers")) b.responseHeaders(bool("local_rate_limit", "headers", s.get("headers")));
        if (s.containsKey("status")) b.status(Math.toIntExact(integer("local_rate_limit", "status", s.get("status"))));
        return b.build();
    }

    private static FaultInjection.PerRoute fault(Object value) throws EvalException {
        Map<String, Object> s = settings("fault", value);
        if (s == null) return FaultInjection.PerRoute.DISABLED;
        return FaultInjection.PerRoute.of(string("fault", "delay", s.get("delay"), false),
                string("fault", "abort", s.get("abort"), false));
    }

    private static ResponseCompressor.PerRoute compression(Object value) throws EvalException {
        Map<String, Object> s = settings("compression", value);
        if (s == null) return ResponseCompressor.PerRoute.DISABLED;
        Integer min = s.containsKey("min_content_length")
                ? Math.toIntExact(integer("compression", "min_content_length", s.get("min_content_length"))) : null;
        List<String> types = null;
        Object t = s.get("content_types");
        if (t instanceof String list) {
            types = new ArrayList<>();
            for (String type : list.split(",")) if (!type.isBlank()) types.add(type.strip());
        } else if (t instanceof StarlarkList<?> || t instanceof Tuple) {
            types = new ArrayList<>();
            for (Object item : (Iterable<?>) t) {
                if (!(item instanceof String type)) {
                    throw Starlark.errorf("filter_config: compression: content_types lists hold strings, not %s",
                            Starlark.type(item));
                }
                types.add(type);
            }
        } else if (t != null) {
            throw Starlark.errorf("filter_config: compression: content_types must be a list of strings or a string,"
                    + " not %s", Starlark.type(t));
        }
        return ResponseCompressor.PerRoute.of(min, types);
    }

    private static RequestMirror.Choice mirror(Object value) throws EvalException {
        if (value == Boolean.TRUE) return RequestMirror.Choice.COPY;
        if (value instanceof String target) return RequestMirror.Choice.copyTo(target);
        if (value != Boolean.FALSE && !(value instanceof Dict<?, ?>)) {
            throw Starlark.errorf("filter_config: mirror must be None, True, False, a target or a dict, not %s",
                    Starlark.type(value));
        }
        Map<String, Object> s = settings("mirror", value);
        if (s == null) return RequestMirror.Choice.SKIP;
        String target = string("mirror", "target", s.get("target"), false);
        double percent = 100;
        Object p = s.get("percent");
        if (p instanceof StarlarkInt i) {
            percent = i.toLong("percent");
        } else if (p instanceof StarlarkFloat f) {
            percent = f.toDouble();
        } else if (p != null) {
            throw Starlark.errorf("filter_config: mirror: percent must be a number, not %s", Starlark.type(p));
        }
        return target == null ? RequestMirror.Choice.share(percent) : RequestMirror.Choice.copyTo(target, percent);
    }

    private static ExternalAuthorization.PerRoute authz(Object value) throws EvalException {
        if (value == Boolean.FALSE) return ExternalAuthorization.PerRoute.DISABLED;
        throw Starlark.errorf("filter_config: ext_authz takes only None or False per route, not %s"
                + " (nothing else about the check is set per route)", Starlark.type(value));
    }

    private static String string(String filter, String key, Object value, boolean required) throws EvalException {
        if (value == null) {
            if (required) throw Starlark.errorf("filter_config: %s needs %s", filter, key);
            return null;
        }
        if (!(value instanceof String s)) {
            throw Starlark.errorf("filter_config: %s: %s must be a string, not %s", filter, key, Starlark.type(value));
        }
        return s;
    }

    private static long integer(String filter, String key, Object value) throws EvalException {
        if (!(value instanceof StarlarkInt i)) {
            throw Starlark.errorf("filter_config: %s: %s must be an int, not %s", filter, key, Starlark.type(value));
        }
        return i.toLong(key);
    }

    private static boolean bool(String filter, String key, Object value) throws EvalException {
        if (!(value instanceof Boolean b)) {
            throw Starlark.errorf("filter_config: %s: %s must be a bool, not %s", filter, key, Starlark.type(value));
        }
        return b;
    }
}
