package org.microproxy.impl;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Consumer;
import org.microproxy.CircuitBreakers;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.ReverseRoutes;
import org.microproxy.UpstreamCluster;

/**
 * A reverse proxy's clusters and routes, from the command line ({@code --reverse-cluster}, {@code
 * --reverse-route}) and from a properties file ({@code reverse_cluster.<name>}, {@code
 * reverse_route.<n>}), turned into the bootstrap's {@link ReverseRoutes}. Both write them alike
 * ({@link UpstreamCluster#parse}, {@link ReverseRoutes.Route#parse}); a cluster's property has its
 * name in the key.
 *
 * <p>A cluster of the command line replaces the file's of the same name, and the others stay. Any
 * route of the command line replaces all of the file's, since their order is their meaning. A
 * {@code --mode} or {@code --reverse} drops the file's routes and clusters, as it does the file's
 * mode. A cluster of the file is read only when it is used: one dropped or replaced is not, and a
 * mistake in it stops nothing.
 *
 * <p>The file's circuit breakers for a cluster ({@code circuit_breakers_cluster.<name>}) go with
 * its routes: a {@code --mode} or {@code --reverse} drops them all, and a {@code --reverse-route}
 * those for a cluster that no route sends to then. A {@code --circuit-breakers-for-cluster} for
 * the same cluster, whatever the case of its name, replaces the file's.
 *
 * <p>Keys are checked as the file is read, whatever replaces its routes: a key that is meant as a
 * route's or a cluster's ({@code reverse_route} or {@code reverse_cluster}, with {@code -} for
 * {@code _}, followed by {@code .}, {@code s} or nothing) and is not {@code reverse_route.<n>} or
 * {@code reverse_cluster.<name>} is an error. Other keys, such as {@code reverse_route_table}, are
 * not these settings' and are left alone.
 *
 * <p>Public for {@link org.microproxy.Launcher}; not an API.
 */
public final class RouteSettings {

    /** The settings' names, for errors that concern no single one. */
    static final String ROUTE_NAMES = "--reverse-route, reverse_route.<n>";
    static final String CLUSTER_NAMES = "--reverse-cluster, reverse_cluster.<name>";

    private static final String CLUSTER_KEY = "reverse_cluster.";
    private static final String PROVIDER_KEY = "jwt_provider.";
    private static final String ROUTE_KEY = "reverse_route.";

    /** A cluster, and the setting that gave it, for errors. */
    private record Cluster(String setting, UpstreamCluster cluster) {}

    /** A route's text, and the setting that gave it. */
    private record Route(String setting, String text) {}

    /** The file's clusters, by key, as they are written: read in {@link #apply}, if they are used. */
    private final List<Route> fileClusters = new ArrayList<>();
    private final List<Route> fileRoutes = new ArrayList<>();
    /** The providers of tokens, by name in lower case, as clusters are given: the file's as written, the flags' over them. */
    private final Map<String, Route> fileProviders = new LinkedHashMap<>();
    private final Map<String, Route> flagProviders = new LinkedHashMap<>();
    private final Map<String, Cluster> flagClusters = new LinkedHashMap<>();
    private final List<Route> flagRoutes = new ArrayList<>();
    private boolean modeGiven;
    /** The file's circuit breakers for a cluster, by its name in lower case. */
    private final Map<String, Breakers> fileBreakers = new LinkedHashMap<>();

    /** A cluster's circuit breakers ({@code circuit_breakers_cluster.<name>}). */
    private record Breakers(String name, CircuitBreakers.Thresholds thresholds) {}

    /**
     * The properties of a file, which refuses a second value for one cluster or route: {@link
     * Properties} would keep the last, and so lose a route without a word.
     */
    public static final class FileProperties extends Properties {
        @Override
        public synchronized Object put(Object key, Object value) {
            if (containsKey(key) && (key.toString().startsWith(CLUSTER_KEY) || key.toString().startsWith(ROUTE_KEY)
                    || key.toString().startsWith(PROVIDER_KEY))) {
                throw new IllegalArgumentException(key + " is given twice");
            }
            return super.put(key, value);
        }
    }

    /**
     * Reads a properties file's clusters and routes: their keys now, the clusters themselves in
     * {@link #apply}, if they are used.
     *
     * @throws IllegalArgumentException if a key is invalid
     */
    RouteSettings read(Properties p) {
        Map<Integer, Route> routes = new TreeMap<>();
        for (String key : new TreeSet<>(p.stringPropertyNames())) {
            if (key.startsWith(CLUSTER_KEY)) {
                try {
                    // (The name is the key's, and checked with it; the cluster itself is read if used.)
                    UpstreamCluster.builder(key.substring(CLUSTER_KEY.length()), "http");
                } catch (IllegalArgumentException e) {
                    throw new IllegalArgumentException(key + ": " + e.getMessage(), e);
                }
                fileClusters.add(new Route(key, key.substring(CLUSTER_KEY.length()) + "=" + p.getProperty(key)));
            } else if (key.startsWith(PROVIDER_KEY)) {
                String name = key.substring(PROVIDER_KEY.length());
                provider(fileProviders, key, name + "=" + p.getProperty(key));
            } else if (isMisspeltProvider(key)) {
                throw new IllegalArgumentException(key + " is not a property: a provider of tokens is " + PROVIDER_KEY
                        + "<name>");
            } else if (key.startsWith(ROUTE_KEY)) {
                String number = key.substring(ROUTE_KEY.length());
                if (!number.matches("[0-9]{1,9}")) {
                    throw new IllegalArgumentException(key + ": a route's key ends in its number, such as "
                            + ROUTE_KEY + "1");
                }
                Route other = routes.put(Integer.parseInt(number), new Route(key, p.getProperty(key)));
                if (other != null) {
                    throw new IllegalArgumentException(key + " has the same number as " + other.setting());
                }
            } else if (meant(key) != null) {
                String meant = meant(key);
                throw new IllegalArgumentException(key + " is not a property: a cluster is " + CLUSTER_KEY
                        + "<name>, a route " + ROUTE_KEY + "<n>, where the routes are tried in the order of <n>"
                        + (meant.startsWith(CLUSTER_KEY) || meant.startsWith(ROUTE_KEY)
                                ? " (" + meant + "?)" : ""));
            }
        }
        fileRoutes.addAll(routes.values());
        return this;
    }

    /**
     * The key {@code key} is meant as, if it is meant as a route's or a cluster's: {@code
     * reverse_route} or {@code reverse_cluster}, in any case, perhaps with {@code -} for {@code _} or a plural,
     * then {@code .} or nothing; its name or number as it is. Null for a key of something else.
     */
    static String meant(String key) {
        for (String stem : new String[] {"reverse_route", "reverse_cluster"}) {
            if (key.length() < stem.length()
                    || !key.substring(0, stem.length()).replace('-', '_').toLowerCase(Locale.ROOT).equals(stem)) {
                continue;
            }
            String rest = key.substring(stem.length());
            if (rest.startsWith("s") || rest.startsWith("S")) rest = rest.substring(1);
            else if (!rest.isEmpty() && !rest.startsWith(".")) continue;
            return stem + rest;
        }
        return null;
    }

    /** The file's {@code circuit_breakers_cluster.<name>}, applied with its routes in {@link #apply}. */
    void fileClusterBreakers(String name, CircuitBreakers.Thresholds thresholds) {
        fileBreakers.put(name.toLowerCase(Locale.ROOT), new Breakers(name, thresholds));
    }

    /** A {@code --mode} or {@code --reverse}, which takes the place of the file's routes. */
    public void mode() {
        modeGiven = true;
    }

    /**
     * A {@code --reverse-cluster}.
     *
     * @param text the cluster, as {@link UpstreamCluster#parse} reads it
     * @throws IllegalArgumentException if it is invalid, or the command line has one of its name
     */
    public void cluster(String text) {
        add(flagClusters, "--reverse-cluster", text);
    }

    /**
     * A {@code --jwt-provider}, in place of the file's of its name.
     *
     * @param text the provider, as {@link org.microproxy.JwtProvider#parse} reads it
     * @throws IllegalArgumentException if the command line has one of its name
     */
    public void provider(String text) {
        provider(flagProviders, "--jwt-provider", text);
    }

    private static void provider(Map<String, Route> providers, String setting, String text) {
        int equals = text.indexOf('=');
        String name = (equals < 0 ? text : text.substring(0, equals)).strip();
        if (providers.putIfAbsent(name.toLowerCase(Locale.ROOT), new Route(setting, text)) != null) {
            throw new IllegalArgumentException(setting + ": the JWT provider " + name + " is given twice");
        }
    }

    /** A key meant as a provider's: left alone, it would leave routes open that were to be closed. */
    private static boolean isMisspeltProvider(String key) {
        return key.toLowerCase(Locale.ROOT).replace('-', '_').matches("jwt_providers?(\\..*)?");
    }

    /** Gives {@code bootstrap} the providers, the file's unless a mode took the place of its routes. */
    private void applyProviders(HttpProxyServerBootstrap bootstrap, List<ReverseRoutes.Route> routes,
            Consumer<String> warnings) {
        Map<String, Route> providers = new LinkedHashMap<>();
        if (!modeGiven) providers.putAll(fileProviders);
        providers.putAll(flagProviders);
        if (providers.isEmpty()) return;
        List<org.microproxy.JwtProvider> parsed = new ArrayList<>();
        for (Route p : providers.values()) {
            org.microproxy.JwtProvider provider;
            try {
                provider = org.microproxy.JwtProvider.parse(p.text());
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException(p.setting() + ": " + e.getMessage(), e);
            }
            parsed.add(provider);
            if (routes.stream().noneMatch(r -> r.jwt().isPresent() && r.jwt().get().providers().contains(provider.name()))) {
                warnings.accept("Warning: " + p.setting() + ": no route takes the tokens of the JWT provider "
                        + provider.name());
            }
        }
        bootstrap.withJwtProviders(parsed.toArray(org.microproxy.JwtProvider[]::new));
    }

    /**
     * A {@code --reverse-route}, tried after those before it.
     *
     * @param text the route, as {@link ReverseRoutes.Route#parse} reads it
     */
    public void route(String text) {
        flagRoutes.add(new Route("--reverse-route", text));
    }

    private static void add(Map<String, Cluster> clusters, String setting, String text) {
        UpstreamCluster cluster;
        try {
            cluster = UpstreamCluster.parse(text);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(setting + ": " + e.getMessage(), e);
        }
        Cluster other = clusters.putIfAbsent(key(cluster), new Cluster(setting, cluster));
        if (other != null) {
            throw new IllegalArgumentException(setting + ": the cluster " + cluster.name() + " is given twice");
        }
    }

    /** Clusters have one name whatever its case, as {@link ReverseRoutes} has it. */
    private static String key(UpstreamCluster cluster) {
        return cluster.name().toLowerCase(Locale.ROOT);
    }

    /**
     * Gives {@code bootstrap} the routes, if there are any.
     *
     * @param bootstrap the bootstrap
     * @param warnings where warnings go: of a cluster no route names
     * @throws IllegalArgumentException if a route is invalid or names an unknown cluster, or there
     *     are clusters and no route
     */
    public void apply(HttpProxyServerBootstrap bootstrap, Consumer<String> warnings) {
        Map<String, Cluster> clusters = new LinkedHashMap<>();
        if (!modeGiven) {
            for (Route cluster : fileClusters) {
                String name = cluster.setting().substring(CLUSTER_KEY.length()).toLowerCase(Locale.ROOT);
                // (One the command line replaces is not read: a mistake in it stops nothing.)
                if (!flagClusters.containsKey(name)) add(clusters, cluster.setting(), cluster.text());
            }
        }
        clusters.putAll(flagClusters);
        List<Route> routes = !flagRoutes.isEmpty() ? flagRoutes : modeGiven ? List.of() : fileRoutes;
        if (routes.isEmpty()) {
            applyBreakers(bootstrap, Set.of());
            applyProviders(bootstrap, List.of(), warnings);
            if (clusters.isEmpty()) return;
            Cluster first = clusters.values().iterator().next();
            throw new IllegalArgumentException(first.setting() + ": the cluster " + first.cluster().name()
                    + " needs a route to it (" + ROUTE_NAMES + ")");
        }
        List<UpstreamCluster> known = clusters.values().stream().map(Cluster::cluster).toList();
        List<ReverseRoutes.Route> parsed = new ArrayList<>();
        Set<String> used = new LinkedHashSet<>();
        for (Route route : routes) {
            try {
                ReverseRoutes.Route r = ReverseRoutes.Route.parse(route.text(), known);
                r.clusters().forEach(c -> used.add(key(c.cluster())));
                parsed.add(r);
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException(route.setting() + ": " + e.getMessage(), e);
            }
        }
        clusters.forEach((name, c) -> {
            if (!used.contains(name)) {
                warnings.accept("Warning: " + c.setting() + ": no route names the cluster " + c.cluster().name()
                        + ", so it gets no requests");
            }
        });
        applyBreakers(bootstrap, used);
        applyProviders(bootstrap, parsed, warnings);
        bootstrap.withReverseRoutes(ReverseRoutes.of(parsed));
    }

    /**
     * Gives {@code bootstrap} the file's circuit breakers for clusters, those its routes keep.
     *
     * @param routed the clusters the routes in force send to, by name in lower case
     */
    private void applyBreakers(HttpProxyServerBootstrap bootstrap, Set<String> routed) {
        boolean fileRoutes = !modeGiven && flagRoutes.isEmpty();
        CircuitBreakers given = bootstrap.getCircuitBreakers();
        CircuitBreakers breakers = given;
        for (Map.Entry<String, Breakers> e : fileBreakers.entrySet()) {
            if (given.clusters().keySet().stream().anyMatch(name -> name.equalsIgnoreCase(e.getKey()))) continue;
            if (!fileRoutes && (modeGiven || !routed.contains(e.getKey()))) continue;
            breakers = breakers.forCluster(e.getValue().name(), e.getValue().thresholds());
        }
        if (breakers != given) bootstrap.withCircuitBreakers(breakers);
    }
}
