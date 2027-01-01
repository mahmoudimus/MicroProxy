package org.microproxy.impl;

import java.util.List;
import java.util.function.Function;
import java.util.function.IntFunction;
import java.util.stream.Collectors;
import org.microproxy.GroupSettings;
import org.microproxy.HostNames;
import org.microproxy.ReverseRoutes;
import org.microproxy.TlsServerIdentity;
import org.microproxy.UpstreamCluster;

/**
 * The names and servers of groups in the one spelling they are compared in, and the routes a group may have. Errors say
 * which entry is wrong by its place, not by its text: that may be a URL with a password.
 *
 * <p>Public for {@link GroupSettings}; not an API.
 */
public final class GroupNames {

    private GroupNames() {}

    /**
     * A server name as the operator assigns it: a name, or {@code *.} and one.
     *
     * @param text the text
     * @param what what to call it in an error
     * @return the name to compare
     * @throws IllegalArgumentException if it is none
     */
    public static String serverName(String text, String what) {
        String t = text.strip();
        boolean under = t.startsWith("*.");
        String name = under ? t.substring(2) : t;
        if (ambiguous(name)) {
            throw new IllegalArgumentException(what + " has a character that is not one name for everybody: write its A-label"
                    + " (xn--...)");
        }
        String canonical = name(name);
        if (canonical == null) {
            throw new IllegalArgumentException(what + " is not a host name (api.example.com, or *.example.com for all names"
                    + " under one; no address, port or scheme)");
        }
        return under ? "*." + canonical : canonical;
    }

    /**
     * Whether {@code text} has a character of which {@link java.net.IDN} makes another registered name than browsers do
     * (ss of the first), or that is not in the Unicode 3.2 it knows, so that it cannot tell its lower case. What has one is
     * no name and no server here, wherever it comes from.
     */
    private static boolean ambiguous(String text) {
        if (text.chars().allMatch(c -> c < 128)) return false;
        if (text.chars().anyMatch(c -> "\u00df\u1e9e\u03c2\u200c\u200d".indexOf(c) >= 0)) return true;
        try {
            java.net.IDN.toASCII(text, java.net.IDN.ALLOW_UNASSIGNED);
        } catch (IllegalArgumentException e) {
            return false; // (no name at all)
        }
        try {
            java.net.IDN.toASCII(text);
            return false;
        } catch (IllegalArgumentException e) {
            return true;
        }
    }

    /** {@code text} as a name to compare, which is one that TLS can have; null if it is none, or an address. */
    private static String name(String text) {
        // (Nothing is percent-encoded in a name that somebody writes, or that TLS has.)
        if (text.indexOf('%') >= 0 || text.startsWith("[") || ambiguous(text)) return null;
        try {
            DestinationHost.Target t = DestinationHost.canonicalize(text);
            return t.literal() ? null : TlsServerIdentity.of(t.host()).serverName();
        } catch (DestinationDeniedException | IllegalArgumentException e) {
            return null;
        }
    }

    /**
     * A name that a client asks for. TLS has A-labels ({@code xn--...}) only: what is not ASCII is no name.
     *
     * @param name the name; it may be null
     * @return it, as {@link #serverName} has it; null if it is no name
     */
    public static String asked(String name) {
        return name == null || !name.chars().allMatch(c -> c < 128) ? null : name(name);
    }

    /**
     * Whether an assigned name is, or has under it, one that is asked for.
     *
     * @param assigned as {@link #serverName} has it
     * @param asked as {@link #asked} has it
     * @return whether it does
     */
    public static boolean covers(String assigned, String asked) {
        if (!assigned.startsWith("*.")) return assigned.equals(asked);
        return asked.length() > assigned.length() - 1 && asked.endsWith(assigned.substring(1));
    }

    /**
     * A server as the operator assigns it.
     *
     * @param text {@code host:port}
     * @param what what to call it in an error
     * @return it as it is compared
     * @throws IllegalArgumentException if it is none
     */
    public static String server(String text, String what) {
        String server = null;
        try {
            // (As a cluster has it, or no cluster could name it: one, without a weight or an option after it.)
            String t = text.strip();
            if (t.chars().noneMatch(c -> c == ',' || c == '*' || Character.isWhitespace(c))) {
                UpstreamCluster.Endpoint e = UpstreamCluster.parse("a=http://" + t).endpoints().get(0);
                server = serverOrNull(e.host(), e.port());
            }
        } catch (IllegalArgumentException e) {
            // (Its text has the entry.)
        }
        if (server == null) {
            throw new IllegalArgumentException(what + " is not <host>:<port> (db.example.com:443, 10.0.0.5:8080 or"
                    + " [fd00::5]:8080; no scheme, user or path)");
        }
        return server;
    }

    /**
     * A server as it is compared.
     *
     * @param host the host, an IPv6 address without brackets
     * @param port the port
     * @return {@code host:port}; null if the host is not valid, or is an address that not everybody reads alike
     */
    public static String serverOrNull(String host, int port) {
        if (host == null || host.indexOf('%') >= 0 || ambiguous(host)) return null;
        try {
            DestinationHost.Target t = DestinationHost.canonicalize(host);
            return t.ambiguous() ? null : HostNames.authority(t.host(), port);
        } catch (DestinationDeniedException e) {
            return null;
        }
    }

    /**
     * {@link #checkRoutes(GroupSettings, ReverseRoutes, Function, IntFunction)}, for routes whose places have no other name.
     *
     * @param group the group's settings
     * @param routes its routes
     * @throws IllegalArgumentException if one is refused; the message says which by its place
     */
    public static void checkRoutes(GroupSettings group, ReverseRoutes routes) {
        checkRoutes(group, routes, name -> "the cluster " + name, i -> "route " + (i + 1));
    }

    /**
     * Refuses routes that lead out of the group, or have what is not known to be safe with groups. It is known of what
     * is listed here only: a route or a cluster is made again of that, and anything else it has makes the two differ.
     *
     * @param group the group's settings
     * @param routes its routes
     * @param cluster what to call a cluster of that name
     * @param route what to call the route at that place, from 0
     * @throws IllegalArgumentException if one is refused, called that
     */
    static void checkRoutes(GroupSettings group, ReverseRoutes routes, Function<String, String> cluster, IntFunction<String> route) {
        for (UpstreamCluster c : routes.clusters()) {
            for (UpstreamCluster.Endpoint e : c.endpoints()) {
                if (!group.hasServer(e.host(), e.port())) {
                    throw new IllegalArgumentException(cluster.apply(c.name()) + " has a server that is not assigned to the group "
                            + group.group());
                }
            }
            if (!c.equals(safe(c))) {
                throw new IllegalArgumentException(cluster.apply(c.name()) + " has a setting that groups do not have: they have"
                        + " http and https servers, their weights, and balance round_robin, least_request and random");
            }
        }
        for (int i = 0; i < routes.routes().size(); i++) {
            ReverseRoutes.Route r = routes.routes().get(i);
            // (One that only refuses, as narrowed makes it, is for nobody: no request for that host is the group's.)
            boolean refuses = r.directResponse().filter(d -> d.status() == 503 && d.body().isEmpty()).isPresent();
            if (r.host().isPresent() && !refuses && !group.hasServerName(r.host().get())) {
                throw new IllegalArgumentException(route.apply(i) + " is for a host that is not assigned to the group "
                        + group.group());
            }
            if (java.util.stream.Stream.of(r.pathRegex(), r.pathRewrite().map(ReverseRoutes.PathRewrite::regex))
                    .anyMatch(p -> p.isPresent() && p.get().pattern().length() > MAX_REGEX)) {
                throw new IllegalArgumentException(route.apply(i) + " has a regular expression of more than " + MAX_REGEX + " characters");
            }
            if (!ReverseRoutes.of(List.of(r)).equals(ReverseRoutes.of(List.of(safe(r))))) {
                throw new IllegalArgumentException(route.apply(i) + " has an option that groups do not have, such as"
                        + " a retry, a time limit, a hash policy or a token check");
            }
        }
    }

    /** As many characters a regular expression of a group has at most: to compile one takes time that grows as its square. */
    static final int MAX_REGEX = 1_000;

    /**
     * {@code routes} for a group that no longer has all that they need: one to a server or for a name that it does not have
     * refuses the requests it is for, and no others. (Without it the requests would go on to the next, which is for others.)
     */
    static ReverseRoutes narrowed(GroupSettings group, ReverseRoutes routes) {
        return ReverseRoutes.of(routes.routes().stream().map(r -> {
            if (r.host().map(group::hasServerName).orElse(true) && r.clusters().stream().flatMap(c -> c.cluster().endpoints().stream())
                    .allMatch(e -> group.hasServer(e.host(), e.port()))) {
                return r;
            }
            return conditions(r).directResponse(503, "").build();
        }).toList());
    }

    private static UpstreamCluster safe(UpstreamCluster c) {
        UpstreamCluster.Builder b = UpstreamCluster.builder(c.name(), c.scheme().equals("https") ? "https" : "http");
        for (UpstreamCluster.Endpoint e : c.endpoints()) b.endpoint(e.host(), e.port(), e.weight());
        switch (c.loadBalancing()) {
            case ROUND_ROBIN, LEAST_REQUEST, RANDOM -> b.loadBalancing(c.loadBalancing());
            default -> { } // (Others make tables, as large as the group says.)
        }
        return b.build();
    }

    /** A route for the requests that {@code r} is for. */
    private static ReverseRoutes.RouteBuilder conditions(ReverseRoutes.Route r) {
        ReverseRoutes.RouteBuilder b = ReverseRoutes.route();
        r.scheme().ifPresent(b::scheme);
        r.host().ifPresent(b::host);
        r.path().ifPresent(b::path);
        r.pathPrefix().ifPresent(b::pathPrefix);
        r.pathRegex().ifPresent(b::pathRegex);
        for (ReverseRoutes.HeaderMatch h : r.headers()) {
            if (h.value() == null) b.header(h.name());
            else b.header(h.name(), h.value());
        }
        return b;
    }

    private static ReverseRoutes.Route safe(ReverseRoutes.Route r) {
        ReverseRoutes.RouteBuilder b = conditions(r);
        for (ReverseRoutes.WeightedCluster c : r.clusters()) b.to(c.cluster(), c.weight());
        r.pathRewrite().ifPresent(b::pathRewrite);
        r.hostRewriteLiteral().ifPresent(b::hostRewriteLiteral);
        r.autoHostRewrite().ifPresent(b::autoHostRewrite);
        r.redirect().ifPresent(b::redirect);
        r.directResponse().ifPresent(d -> b.directResponse(d.status(), d.body()));
        r.requestHeadersToRemove().forEach(b::requestHeadersToRemove);
        r.responseHeadersToRemove().forEach(b::responseHeadersToRemove);
        for (ReverseRoutes.HeaderValue h : r.requestHeadersToAdd()) {
            if (h.append()) b.requestHeadersToAppend(h.name(), h.value());
            else b.requestHeadersToAdd(h.name(), h.value());
        }
        for (ReverseRoutes.HeaderValue h : r.responseHeadersToAdd()) {
            if (h.append()) b.responseHeadersToAppend(h.name(), h.value());
            else b.responseHeadersToAdd(h.name(), h.value());
        }
        return b.build();
    }

    /** How many keys, and how much of one, an error about a group's file has: that file's writer has no say in the log. */
    private static final int KEYS_SHOWN = 5;
    private static final int KEY_SHOWN = 24;
    private static final java.util.regex.Pattern KEY = java.util.regex.Pattern.compile("[A-Za-z0-9_.*-]{1,100}");

    /** Some of the keys of a group's file that nobody knows, and how many more there are. */
    static String few(java.util.Collection<String> keys) {
        String some = keys.stream().limit(KEYS_SHOWN).map(k -> k.length() > KEY_SHOWN && KEY.matcher(k.substring(0, KEY_SHOWN)).matches()
                ? k.substring(0, KEY_SHOWN) + "..." : shown(k)).distinct().collect(Collectors.joining(", "));
        return keys.size() > KEYS_SHOWN ? some + " and " + (keys.size() - KEYS_SHOWN) + " more" : some;
    }

    /** {@code key} of a file, for an error; what does not look like a key is not said, as it may be a line of something else. */
    static String shown(String key) {
        return KEY.matcher(key).matches() ? key : "(one with characters that no key has)";
    }

    static String shown(Iterable<String> keys) {
        return java.util.stream.StreamSupport.stream(keys.spliterator(), false).map(GroupNames::shown).distinct().sorted()
                .collect(Collectors.joining(", "));
    }
}
