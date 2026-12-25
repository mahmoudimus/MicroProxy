package org.microproxy.impl;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;
import org.microproxy.ReverseRoutes;
import org.microproxy.ReverseRoutes.HeaderMatch;
import org.microproxy.ReverseRoutes.HeaderValue;
import org.microproxy.ReverseRoutes.PathRewrite;
import org.microproxy.ReverseRoutes.Redirect;
import org.microproxy.ReverseRoutes.Route;
import org.microproxy.ReverseRoutes.WeightedCluster;
import org.microproxy.UpstreamCluster;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;

/**
 * A reverse proxy's {@link ReverseRoutes} at work: the cluster of a request, by the first route
 * that matches it, after its {@code clientToProxyRequest} filters and scripts. When any route
 * looks at the path, every request it routes goes on with the normalized path the routes saw
 * ({@link RoutePath}), whichever decided.
 *
 * <p>Thread-safe: immutable but for the clusters' balancing state ({@link ClusterBalancer}).
 */
final class RouteTable {

    /** What {@link #route} decided. */
    sealed interface Decision {}

    /**
     * The request goes to {@code cluster}.
     *
     * @param cluster the cluster drawn from the route's
     * @param route the route that matched, for its own settings
     * @param rewritten the target the route gave the request, when it rewrites paths; null when not
     */
    record Matched(ClusterBalancer cluster, Route route, String rewritten) implements Decision {}

    /**
     * The route answers the request itself.
     *
     * @param route the route that matched
     * @param location where its redirect leads; null for a fixed response
     */
    record Answered(Route route, String location) implements Decision {}

    /** The route's redirect leads back to the very URL the client asked for: {@code 508}. */
    record Loop() implements Decision {}

    /** No route matched: {@code 502}. */
    record NoRoute() implements Decision {}

    /**
     * What {@link #early} found.
     *
     * @param route the route the request takes as it is, null for none (or none looked for)
     * @param refused whether {@link #route} would refuse it as it is ({@code 400})
     */
    record Early(Route route, boolean refused) {
        static final Early NONE = new Early(null, false);
        static final Early REFUSED = new Early(null, true);
    }

    /**
     * The request is refused ({@code 400}).
     *
     * @param reason why, without anything of the request in it
     */
    record Refused(String reason) implements Decision {}

    /** How many characters of a path a route's regular expression may look at before the request is refused. */
    static final int REGEX_BUDGET = 1_000_000;

    /** Where the server finds the path a route rewrote, as Envoy names it. */
    static final String ORIGINAL_PATH = "x-envoy-original-path";

    /** A path expression gave up: too much backtracking. */
    static final class TooCostly extends RuntimeException {
        TooCostly() {
            super(null, null, false, false);
        }
    }

    private final List<Route> routes;
    /** Each route's clusters, in its order. */
    private final List<List<ClusterBalancer>> clusters = new ArrayList<>();
    private final boolean pathRoutes;
    /** The routes' clusters, each once. */
    private final List<ClusterBalancer> balancers;
    private final ClusterBalancer.Random random;
    /** Whether a route has settings of its own: a retry policy or a duration limit. */
    private final boolean ownSettings;
    /** Whether a route only sends its requests to https ({@link #redirectToHttps}). */
    private final boolean toHttps;
    /** The configured path normalization, for the paths routes make; null for none. */
    private final PathNormalizer normalizer;

    RouteTable(ReverseRoutes options, ClusterBalancer.Random random, PathNormalizer normalizer) {
        this.routes = options.routes();
        this.normalizer = normalizer;
        this.toHttps = routes.stream().anyMatch(RouteTable::isToHttps);
        this.random = random;
        this.ownSettings = routes.stream().anyMatch(r -> r.retryPolicy().isPresent() || r.maxStreamDuration().isPresent());
        Map<UpstreamCluster, ClusterBalancer> balancers = new HashMap<>();
        boolean paths = false;
        for (Route route : routes) {
            List<ClusterBalancer> to = new ArrayList<>();
            for (WeightedCluster c : route.clusters()) {
                to.add(balancers.computeIfAbsent(c.cluster(), k -> new ClusterBalancer(k, random)));
            }
            clusters.add(List.copyOf(to));
            paths |= route.path().isPresent() || route.pathPrefix().isPresent() || route.pathRegex().isPresent()
                    || route.pathRewrite().isPresent() || route.redirect().isPresent();
        }
        this.pathRoutes = paths;
        this.balancers = clusters.stream().flatMap(List::stream).distinct().toList();
    }

    /** {@return the routes' clusters, each once} */
    /**
     * Registers the stats of each cluster that balances by hash: {@code
     * cluster.<name>.ring_hash_lb.size}, {@code min_hashes_per_host} and {@code
     * max_hashes_per_host} for a ring, {@code cluster.<name>.maglev_lb.min_entries_per_host} and
     * {@code max_entries_per_host} for Maglev (Envoy's), and the counters {@code lb_hash_random}
     * (requests without a hash) and {@code lb_hash_walked} (requests whose member could not be had).
     */
    void register(org.microproxy.stats.StatsRegistry registry) {
        for (ClusterBalancer b : balancers) {
            UpstreamCluster.LoadBalancing lb = b.cluster().loadBalancing();
            if (!lb.hashes()) continue;
            String p = "cluster." + org.microproxy.stats.TagExtractor.sanitize(b.name()) + ".";
            if (lb == UpstreamCluster.LoadBalancing.RING_HASH) {
                registry.gauge(p + "ring_hash_lb.size", "Points on the cluster's ring", () -> size(b));
                registry.gauge(p + "ring_hash_lb.min_hashes_per_host", "The fewest points a member has",
                        () -> b.table() == null ? 0 : b.table().min());
                registry.gauge(p + "ring_hash_lb.max_hashes_per_host", "The most points a member has",
                        () -> b.table() == null ? 0 : b.table().max());
            } else {
                registry.gauge(p + "maglev_lb.min_entries_per_host", "The fewest table entries a member has",
                        () -> b.table() == null ? 0 : b.table().min());
                registry.gauge(p + "maglev_lb.max_entries_per_host", "The most table entries a member has",
                        () -> b.table() == null ? 0 : b.table().max());
            }
            registry.counter(p + "lb_hash_random", "Requests with no hash, sent to a member drawn at random",
                    b::hashRandom);
            registry.counter(p + "lb_hash_walked",
                    "Requests whose member by hash could not be had, sent to another by the same hash", b::hashWalked);
        }
    }

    private static long size(ClusterBalancer b) {
        HashTable t = b.table();
        return t == null ? 0 : t.size();
    }

    List<ClusterBalancer> balancers() {
        return balancers;
    }

    /**
     * The route {@code request} takes as it is now, without routing it: its target stays and no
     * cluster is drawn; for its settings ({@link Route#retryPolicy()}, {@link
     * Route#maxStreamDuration()}), and whether {@link #route} would refuse it, by the same
     * decision. Nothing is looked for when no route has settings and {@code retries} is false, or
     * for a {@code CONNECT}. Its body is read for replay or by the filters ahead of the {@code
     * clientToProxyRequest} filters, which see it in full, and so ahead of {@link #route}, which
     * sees the request as they leave it.
     *
     * @param scheme the scheme the client used
     * @param retries whether a retry policy other than the routes' may apply to it
     */
    Early early(HttpRequest request, String scheme, boolean retries) {
        if (!(ownSettings || retries) || ProxyUtils.isCONNECT(request)) return Early.NONE;
        int match = decide(request, scheme, request.uri());
        if (match == REFUSED) return Early.REFUSED;
        return match < 0 ? Early.NONE : new Early(routes.get(match), false);
    }

    /**
     * The route {@code request} takes as it is now, as {@link #early} looks for it but whatever the
     * routes' settings: none for no route, a {@code CONNECT}, or one the routes refuse, which is
     * marked refused.
     */
    Arrival arriving(HttpRequest request, String scheme) {
        if (ProxyUtils.isCONNECT(request)) return Arrival.NONE;
        int match = decide(request, scheme, request.uri());
        if (match == REFUSED) return Arrival.REFUSED;
        return match < 0 ? Arrival.NONE : new Arrival(routes.get(match), false);
    }

    /**
     * What {@link #arriving} finds.
     *
     * @param route the route; null for none
     * @param refused whether the routes refuse the request
     */
    record Arrival(Route route, boolean refused) {
        static final Arrival NONE = new Arrival(null, false);
        static final Arrival REFUSED = new Arrival(null, true);
    }

    /** What {@link #decide} gives for a request {@link #route} refuses. */
    private static final int REFUSED = -2;

    /**
     * The index of the route {@code request} with the target {@code uri} takes, -1 for none, or
     * {@link #REFUSED}: as {@link #route} decides, without changing the request.
     */
    private int decide(HttpRequest request, String scheme, String uri) {
        if (ProxyUtils.pathRefusal(request) != null || TunnelRouter.ambiguousHost(request)) return REFUSED;
        String host = TunnelRouter.host(request.headers().get(HttpHeaderNames.HOST));
        RoutePath path = pathRoutes ? RoutePath.of(uri) : null;
        try {
            int match = match(request, scheme, host, path == null ? null : path.path());
            if (path != null && path.lenient() != null && match != match(request, scheme, host, path.lenient())) {
                return REFUSED;
            }
            return match;
        } catch (TooCostly | StackOverflowError e) {
            return REFUSED;
        }
    }

    /** The cluster named {@code name}; null for none. */
    ClusterBalancer cluster(String name) {
        return clusters.stream().flatMap(List::stream).filter(c -> c.name().equals(name)).findFirst().orElse(null);
    }

    /**
     * Routes {@code request}, in origin-form, and sets its URI to the normalized path (and its
     * query) when a route looks at the path. A target with another scheme, or that is not a path, or
     * that has a {@code #}, is refused, whatever the routes look at, but for {@code OPTIONS *}: it
     * would pass by the routes that look at paths, and may name another host than the one they see,
     * while a server may read a path or a host out of it ({@code ftp://host/admin}, {@code admin},
     * {@code /admin#x}).
     *
     * <p>What the route changes in the request it sends on is changed here, but for its {@code
     * Host}: its path, with the one before in {@value #ORIGINAL_PATH}, which never comes from the
     * client, and its header fields.
     *
     * @param scheme the scheme the client used
     */
    Decision route(HttpRequest request, String scheme) {
        String uri = request.uri();
        String refusal = ProxyUtils.pathRefusal(request);
        if (refusal != null) return new Refused(refusal);
        if (TunnelRouter.ambiguousHost(request)) return new Refused("the request names more than one host");
        String host = TunnelRouter.host(request.headers().get(HttpHeaderNames.HOST));
        RoutePath path = pathRoutes ? RoutePath.of(uri) : null;
        int match;
        try {
            match = match(request, scheme, host, path == null ? null : path.path());
            if (path != null && path.lenient() != null && match != match(request, scheme, host, path.lenient())) {
                return new Refused("an escaped slash or backslash in the path makes its route ambiguous");
            }
        } catch (TooCostly | StackOverflowError e) {
            return new Refused("the path is too costly to match");
        }
        if (match < 0) return new NoRoute();
        if (path != null) {
            String target = path.path() + path.query();
            if (!target.equals(uri)) request.setUri(target);
        }
        Route route = routes.get(match);
        if (route.directResponse().isPresent()) return new Answered(route, null);
        String to = null;
        PathRewrite rewrite = route.redirect().map(Redirect::pathRewrite).or(route::pathRewrite).orElse(null);
        if (path != null && rewrite != null) {
            try {
                to = RouteRewrite.path(rewrite, route, path, normalizer, new int[] {REGEX_BUDGET});
            } catch (TooCostly | StackOverflowError e) {
                return new Refused("the path is too costly to rewrite");
            }
            if (to == null) return new Refused("the route's rewrite makes no valid path of the path");
        }
        if (route.redirect().isPresent()) return redirect(route, request, scheme, path, to);
        HttpHeaders headers = request.headers();
        headers.remove(ORIGINAL_PATH);
        if (to != null) {
            headers.set(ORIGINAL_PATH, request.uri());
            request.setUri(to + path.query());
        }
        change(headers, route.requestHeadersToRemove(), route.requestHeadersToAdd());
        return new Matched(draw(route.clusters(), clusters.get(match)), route, to == null ? null : request.uri());
    }

    /**
     * The redirect of a request that came over http and whose route does nothing but send it to the
     * same URL over https, perhaps at another port: nothing need be known of the client for that. Null for any other request.
     */
    Answered redirectToHttps(HttpRequest request, String scheme) {
        if (!toHttps || !scheme.equals("http") || ProxyUtils.isCONNECT(request)) return null;
        int match = decide(request, scheme, request.uri());
        if (match < 0 || !isToHttps(routes.get(match))) return null;
        return route(request, scheme) instanceof Answered a ? a : null;
    }

    private static boolean isToHttps(Route route) {
        Redirect r = route.redirect().orElse(null);
        return r != null && "https".equals(r.scheme()) && r.host() == null && r.path() == null && r.pathRewrite() == null
                && !r.stripQuery();
    }

    /** The answer of a route that redirects; {@code to} is the rewritten path, null for none. */
    private static Decision redirect(Route route, HttpRequest request, String scheme, RoutePath path, String to) {
        if (path == null) return new Refused("the request has no path to redirect");
        Redirect redirect = route.redirect().get();
        String host = request.headers().get(HttpHeaderNames.HOST);
        String location = RouteRewrite.location(redirect, scheme, host, to == null ? path.path() : to, path.query());
        if (location == null) return new Refused("the redirect needs a valid Host");
        // (What the client asked for, written the same way.)
        String own = RouteRewrite.location(ReverseRoutes.redirect(), scheme, host, path.path(), path.query());
        return location.equals(own) ? new Loop() : new Answered(route, location);
    }

    /** Takes the fields named {@code remove} from {@code headers}, and those {@code add} replaces, then adds {@code add}. */
    static void change(HttpHeaders headers, List<String> remove, List<HeaderValue> add) {
        for (String name : remove) headers.remove(name);
        for (HeaderValue h : add) {
            if (!h.append()) headers.remove(h.name());
        }
        for (HeaderValue h : add) headers.add(h.name(), h.value());
    }

    /** The index of the first route that matches, or -1. */
    private int match(HttpRequest request, String scheme, String host, String path) {
        for (int i = 0; i < routes.size(); i++) {
            if (matches(routes.get(i), request, scheme, host, path)) return i;
        }
        return -1;
    }

    private static boolean matches(Route route, HttpRequest request, String scheme, String host, String path) {
        if (route.scheme().isPresent() && !route.scheme().get().equals(scheme)) return false;
        if (route.host().isPresent() && !route.host().get().equals(host)) return false;
        if (route.path().isPresent() && !route.path().get().equals(path)) return false;
        if (route.pathPrefix().isPresent()) {
            String prefix = route.pathPrefix().get();
            if (path == null || !prefix.equals("/") && !RoutePath.under(path, prefix)) return false;
        }
        for (HeaderMatch header : route.headers()) {
            List<String> values = request.headers().getAll(header.name());
            if (values.isEmpty()) return false;
            if (header.value() != null && (values.size() != 1 || !header.value().equals(values.getFirst().strip()))) {
                return false;
            }
        }
        // (Last: the costly one.)
        return route.pathRegex().isEmpty() || path != null && matches(route.pathRegex().get(), path);
    }

    private static boolean matches(Pattern regex, String path) {
        return regex.matcher(new Metered(path, new int[] {REGEX_BUDGET})).matches();
    }

    private ClusterBalancer draw(List<WeightedCluster> weighted, List<ClusterBalancer> to) {
        if (to.size() == 1) return to.getFirst();
        long total = 0;
        for (WeightedCluster c : weighted) total += c.weight();
        long at = random.next(total);
        for (int i = 0; i < to.size(); i++) {
            at -= weighted.get(i).weight();
            if (at < 0) return to.get(i);
        }
        throw new IllegalStateException("weights changed");
    }

    /** A path that counts the characters a match looks at, and gives up past the budget it shares with its parts. */
    record Metered(String text, int[] left) implements CharSequence {
        Metered {
            Objects.requireNonNull(text);
        }

        @Override
        public int length() {
            return text.length();
        }

        @Override
        public char charAt(int index) {
            if (--left[0] < 0) throw new TooCostly();
            return text.charAt(index);
        }

        @Override
        public CharSequence subSequence(int start, int end) {
            return new Metered(text.substring(start, end), left);
        }

        @Override
        public String toString() {
            return text;
        }
    }
}
