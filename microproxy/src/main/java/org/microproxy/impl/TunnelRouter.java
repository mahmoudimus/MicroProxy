package org.microproxy.impl;

import static java.nio.charset.StandardCharsets.UTF_8;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;
import org.microproxy.AuthResult;
import org.microproxy.FlowContext;
import org.microproxy.ProxyAuthenticator;
import org.microproxy.RelayOptions;
import org.microproxy.RelayOptions.Route;
import org.microproxy.TunnelPrincipal;
import org.microproxy.extras.FlowFilter;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpRequest;

/**
 * Picks the backend of a relay's user request ({@link RelayOptions#routes()}): the first route
 * that matches, else the {@linkplain RelayOptions#defaultBackend() default backend}. It runs
 * after the request's {@code clientToProxyRequest} filters and scripts, so a header one of them
 * sets ({@link Route.Header}), or the backend one of them asks for ({@link Route.Flow}, {@link
 * FlowContext#requestTunnelBackend}), is the relay's routing hook.
 *
 * <p>Path prefixes are matched against the path as URL rules see it ({@link
 * FlowFilter#normalizedPath}), and a request one decides goes on with that path, so a backend
 * gets the path that routing saw: {@code /nb/../admin} is {@code /admin} for both. A path whose
 * route would change if its escaped slashes or backslashes ({@code %2F}, {@code %5C}) or raw
 * backslashes were slashes is refused, since its backend may read them so.
 *
 * <p>A {@code CONNECT} ({@code CONNECT host:port}, TCP through the tunnel) is routed by the host
 * it names, whatever its {@code Host} field says; no path prefix matches it.
 *
 * <p>Whatever the decision, the headers routes read, and {@code MicroProxy-Backend}, are removed
 * from the request, so an agent never sees how its requests were routed.
 *
 * <p>Immutable and thread-safe.
 */
final class TunnelRouter {

    /** What {@link #route} decided. */
    sealed interface Decision {}

    /**
     * The request goes down a tunnel of {@code backend}.
     *
     * @param backend the backend
     */
    record Backend(String backend) implements Decision {}

    /**
     * A route named a backend the relay does not know and that has no agent: {@code 404}.
     *
     * @param backend the name the route gave, as the request had it
     */
    record Unknown(String backend) implements Decision {}

    /** No route matched and there is no default backend: {@code 502}. */
    record NoRoute() implements Decision {}

    /**
     * The request is refused ({@code 400}).
     *
     * @param reason why, without anything of the request in it
     */
    record Refused(String reason) implements Decision {}

    /** A route's match: which route, and the backend it names. */
    private record Match(int index, String backend) {}

    private final List<Route> routes;
    private final String defaultBackend;
    private final Set<String> known;
    private final Map<String, RelayOptions.Access> backendAccess;
    private final RelayOptions.Access defaultAccess;
    private final ProxyAuthenticator userAuthenticator;
    private final boolean originBasicUserAuth;
    /** The headers removed from every request: those routes read, and {@code MicroProxy-Backend}. */
    private final List<String> routingHeaders;
    private final boolean pathRoutes;

    TunnelRouter(RelayOptions options) {
        this.routes = options.routes();
        this.defaultBackend = options.defaultBackend();
        this.known = options.knownBackends();
        this.backendAccess = options.backendAccess();
        this.userAuthenticator = options.userAuthenticator();
        this.originBasicUserAuth = userAuthenticator != null && usesDefaultRequestAuth(userAuthenticator);
        this.defaultAccess = userAuthenticator != null
                ? RelayOptions.Access.AUTHENTICATED : RelayOptions.Access.PUBLIC;
        Set<String> headers = new LinkedHashSet<>();
        headers.add(Route.BACKEND_HEADER.toLowerCase(Locale.ROOT));
        boolean paths = false;
        for (Route route : routes) {
            if (route instanceof Route.Header h) headers.add(h.name().toLowerCase(Locale.ROOT));
            if (route instanceof Route.PathPrefix) paths = true;
        }
        this.routingHeaders = List.copyOf(headers);
        this.pathRoutes = paths;
    }

    /** The effective access rule for {@code backend}: its own, else the relay's default. */
    RelayOptions.Access access(String backend) {
        return backendAccess.getOrDefault(backend, defaultAccess);
    }

    /**
     * Authenticates {@code request} with the relay's {@link RelayOptions#userAuthenticator()}. A
     * 2-arg {@link ProxyAuthenticator} that inherits the interface's default {@link
     * ProxyAuthenticator#authenticate(HttpRequest, FlowContext)} (which reads {@code
     * Proxy-Authorization}) is instead read as origin-style HTTP Basic from {@code Authorization}
     * (RFC 7617), matching the relay's {@code 401 WWW-Authenticate: Basic} challenge; an
     * authenticator that overrides {@code authenticate(HttpRequest, FlowContext)} runs as written.
     */
    AuthResult authenticateUser(HttpRequest request, FlowContext flow) {
        if (userAuthenticator == null) {
            return AuthResult.reject();
        }
        if (!originBasicUserAuth) {
            return userAuthenticator.authenticate(request, flow);
        }
        return authenticateOriginBasic(request, userAuthenticator);
    }

    private static boolean usesDefaultRequestAuth(ProxyAuthenticator authenticator) {
        try {
            return authenticator.getClass()
                    .getMethod("authenticate", HttpRequest.class, FlowContext.class)
                    .getDeclaringClass() == ProxyAuthenticator.class;
        } catch (NoSuchMethodException e) {
            return false;
        }
    }

    private static AuthResult authenticateOriginBasic(HttpRequest request, ProxyAuthenticator authenticator) {
        List<String> values = request.headers().getAll(HttpHeaderNames.AUTHORIZATION);
        if (values.size() != 1) {
            return AuthResult.reject();
        }
        String value = values.getFirst().strip();
        if (!value.regionMatches(true, 0, "Basic ", 0, 6)) {
            return AuthResult.reject();
        }
        byte[] bytes;
        try {
            bytes = Base64.getDecoder().decode(value.substring(6).strip());
        } catch (IllegalArgumentException e) {
            return AuthResult.reject();
        }
        String decoded;
        try {
            decoded = UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException e) {
            return AuthResult.reject();
        }
        int colon = decoded.indexOf(':');
        if (colon < 0) {
            return AuthResult.reject();
        }
        String user = decoded.substring(0, colon);
        String password = decoded.substring(colon + 1);
        if (hasControlChar(user) || hasControlChar(password)) {
            return AuthResult.reject();
        }
        return authenticator.authenticate(user, password) ? AuthResult.accept(user) : AuthResult.reject();
    }

    private static boolean hasControlChar(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 || c == 0x7f) return true;
        }
        return false;
    }

    /**
     * Routes {@code request}: picks its backend, removes the routing headers, and, when a path
     * prefix decided, sets its URI to the normalized path (without the prefix when the route
     * strips it) and its query.
     *
     * @param request the user's request, in origin-form, after its {@code clientToProxyRequest}
     *     filters
     * @param connected whether a backend has an agent connected now, which makes a backend the
     *     options do not list a known one
     * @return the decision
     */
    Decision route(HttpRequest request, Predicate<String> connected) {
        return route(request, null, connected);
    }

    /**
     * Routes {@code request} as {@link #route(HttpRequest, Predicate)} does, with the backend a
     * filter or script asked for ({@link FlowContext#requestedTunnelBackend}) for a {@link
     * Route.Flow}.
     *
     * @param request the user's request, in origin-form, after its {@code clientToProxyRequest}
     *     filters
     * @param requested the backend a filter or script asked for, or null
     * @param connected whether a backend has an agent connected now
     * @return the decision
     */
    Decision route(HttpRequest request, String requested, Predicate<String> connected) {
        // (A CONNECT names its target in its request-target, which is no path.)
        String host = host(ProxyUtils.isCONNECT(request) ? request.uri() : request.headers().get(HttpHeaderNames.HOST));
        String uri = request.uri();
        if (!ProxyUtils.isCONNECT(request)) {
            String refusal = ProxyUtils.pathRefusal(request);
            if (refusal != null) return new Refused(refusal);
            if (ambiguousHost(request)) return new Refused("the request names more than one host");
        }
        RoutePath routed = pathRoutes ? RoutePath.of(uri) : null;
        String path = routed == null ? null : routed.path();
        List<List<String>> headerValues = new ArrayList<>(routes.size());
        for (Route route : routes) {
            headerValues.add(route instanceof Route.Header h ? List.copyOf(request.headers().getAll(h.name())) : null);
        }
        for (String name : routingHeaders) request.headers().remove(name);

        Match match;
        try {
            match = match(host, path, headerValues, requested);
            if (routed != null && routed.lenient() != null) {
                Match other = match(host, routed.lenient(), headerValues, requested);
                if (!java.util.Objects.equals(match, other)) {
                    return new Refused("an escaped slash or backslash in the path makes its route ambiguous");
                }
            }
        } catch (IllegalArgumentException e) {
            return new Refused(e.getMessage());
        }
        if (match == null) return defaultBackend != null ? new Backend(defaultBackend) : new NoRoute();
        Route route = routes.get(match.index());
        if (route instanceof Route.PathPrefix prefix) {
            String rest = prefix.strip() ? path.substring(prefix.prefix().length()) : path;
            if (rest.isEmpty()) rest = "/";
            String target = rest + routed.query();
            if (!target.equals(uri)) request.setUri(target);
        }
        String backend = match.backend();
        if (route instanceof Route.HostSuffix || route instanceof Route.Header || route instanceof Route.Flow) {
            if (!TunnelPrincipal.isValidBackend(backend) || !known.contains(backend) && !connected.test(backend)) {
                return new Unknown(backend);
            }
        }
        return new Backend(backend);
    }

    /**
     * The first route that matches, or null.
     *
     * @throws IllegalArgumentException if a routing header has more than one value
     */
    private Match match(String host, String path, List<List<String>> headerValues, String requested) {
        for (int i = 0; i < routes.size(); i++) {
            String backend = switch (routes.get(i)) {
                case Route.HostSuffix r -> label(host, r.suffix());
                case Route.Host r -> r.host().equals(host) ? r.backend() : null;
                case Route.PathPrefix r -> path != null && RoutePath.under(path, r.prefix()) ? r.backend() : null;
                case Route.Header r -> headerBackend(r.name(), headerValues.get(i));
                case Route.Flow r -> requested;
            };
            if (backend != null) return new Match(i, backend);
        }
        return null;
    }

    /** The backend a routing header names, in lower case; null when it has no value. */
    private static String headerBackend(String name, List<String> values) {
        List<String> present = values.stream().map(String::strip).filter(v -> !v.isEmpty()).toList();
        if (present.isEmpty()) return null;
        if (present.size() > 1 || present.getFirst().indexOf(',') >= 0) {
            throw new IllegalArgumentException("the request names more than one backend in " + name);
        }
        return present.getFirst().toLowerCase(Locale.ROOT);
    }

    /** {@code host}'s one label before {@code suffix}, when it is a backend name; else null. */
    private static String label(String host, String suffix) {
        if (host == null || host.length() <= suffix.length() || !host.endsWith(suffix)) return null;
        String label = host.substring(0, host.length() - suffix.length());
        return TunnelPrincipal.isValidBackend(label) ? label : null;
    }

    /** Whether {@code request} names two hosts: a route would judge one, and the server may read the other. */
    static boolean ambiguousHost(HttpRequest request) {
        return request.headers().getAll(HttpHeaderNames.HOST).stream().map(TunnelRouter::host)
                .distinct().count() > 1;
    }

    /**
     * A {@code Host} value as routes compare it: without its port or a final dot, and in lower
     * case; null for none.
     */
    static String host(String value) {
        if (value == null) return null;
        String h = value.strip();
        if (h.isEmpty()) return null;
        if (h.startsWith("[")) {
            int close = h.indexOf(']');
            h = close < 0 ? h : h.substring(0, close + 1);
        } else {
            int colon = h.indexOf(':');
            if (colon >= 0) h = h.substring(0, colon);
        }
        if (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        return h.toLowerCase(Locale.ROOT);
    }
}
