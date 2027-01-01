package org.microproxy;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * A reverse proxy's routes ({@link HttpProxyServerBootstrap#withReverseRoutes}): which {@link
 * UpstreamCluster} each request goes to. The first route that matches decides; a request none
 * matches is answered {@code 502} ({@link ProxyFailure.NoRoute}), so a last route without
 * conditions catches the rest.
 *
 * <pre>{@code
 * ReverseRoutes routes = ReverseRoutes.of(
 *         ReverseRoutes.route().host("api.example.com").pathPrefix("/v2").to(apiV2),
 *         ReverseRoutes.route().host("api.example.com").to(api, 95).to(apiCanary, 5),
 *         ReverseRoutes.route().to(site));
 * }</pre>
 *
 * <p>Routes are matched after the request's {@code clientToProxyRequest} filters and scripts, which
 * can so steer it, by a header they set. The client's {@code Host} is left for them and the routes
 * to see, then set to the endpoint's unless {@link HttpProxyServerBootstrap#withKeepHostHeader}
 * keeps it.
 *
 * <p>Paths are matched without their query and normalized as URL rules do ({@link
 * org.microproxy.extras.FlowFilter#normalizedPath}): escapes of unreserved characters decoded, dot
 * segments removed. When any route looks at the path, requests go on with that normalized path, so
 * a server gets the path the routes saw; one that would take another route if its escaped slashes or
 * backslashes ({@code %2F}, {@code %5C}) or raw backslashes were slashes is refused with {@code 400}.
 *
 * <p>A route may also change what it sends on, as Envoy's routes do: the path ({@link
 * RouteBuilder#pathRewrite}), the {@code Host} and header fields. Or it answers itself, with a
 * {@link Redirect} or a {@link DirectResponse}, and names no cluster. Filters before the routes, the
 * cache and access logs see the client's path; the {@code proxyToServerRequest} hooks, mirrors and
 * the server see the rewritten one.
 *
 * <p>So is, whatever the routes look at, a target with another scheme, or that is not a path, or
 * that has a {@code #} ({@code ftp://host/admin}, {@code admin}, {@code /admin#x}). The proxy makes
 * an {@code http://}, {@code https://}, {@code ws://} or {@code wss://} URI a path first ({@code /}
 * when it has none). {@code OPTIONS *}, also written as {@code OPTIONS http://host}, is taken by the
 * routes that look at no path.
 *
 * <p>The target and the headers are judged as they are then: what {@code proxyToServerRequest} and
 * later hooks change is not routed again.
 *
 * <p>Immutable and thread-safe.
 */
public final class ReverseRoutes {

    /**
     * A cluster a route sends requests to, and its share of them.
     *
     * @param cluster the cluster
     * @param weight its share next to the route's other clusters', 0 to {@link
     *     UpstreamCluster#MAX_WEIGHT}; 0 for none
     */
    public record WeightedCluster(UpstreamCluster cluster, int weight) {
        /**
         * Checks the weight.
         *
         * @param cluster the cluster
         * @param weight the weight
         * @throws IllegalArgumentException if the weight is invalid
         */
        public WeightedCluster {
            Objects.requireNonNull(cluster, "cluster");
            if (weight < 0 || weight > UpstreamCluster.MAX_WEIGHT) {
                throw new IllegalArgumentException("a cluster's weight in a route is 0 to "
                        + UpstreamCluster.MAX_WEIGHT + ": " + weight);
            }
        }
    }

    /**
     * A condition on one header of a request.
     *
     * @param name the header's name
     * @param value the value it must have, or {@code null} for any
     */
    public record HeaderMatch(String name, String value) {
        private static final Pattern TOKEN = Pattern.compile("[!#$%&'*+\\-.^_`|~0-9A-Za-z]+");

        /**
         * Checks the name and the value.
         *
         * @param name the header's name
         * @param value the value, or {@code null} for any
         * @throws IllegalArgumentException if the name is not a header name, or is {@code Host}
         */
        public HeaderMatch {
            Objects.requireNonNull(name, "name");
            if (!TOKEN.matcher(name).matches()) {
                throw new IllegalArgumentException("not a header name: \"" + name + "\"");
            }
            if (name.equalsIgnoreCase("host")) {
                throw new IllegalArgumentException("match the Host header with host(...)");
            }
            if (value != null && !value.equals(value.strip())) {
                throw new IllegalArgumentException("a header's value has no white space around it: \"" + value + "\"");
            }
        }

        @Override
        public String toString() {
            return value == null ? name : name + "=" + value;
        }
    }

    /** The host of a {@code Host} field, with its port, if any: names, IPv4 addresses and IPv6 ones in brackets. */
    private static final Pattern AUTHORITY = Pattern.compile("(?:[A-Za-z0-9._-]+|\\[[0-9A-Fa-f:.]+])(?::([0-9]{1,5}))?");

    private static String checkPath(String path, String what) {
        Objects.requireNonNull(path, what);
        String bare = path.endsWith("/") ? path.substring(0, path.length() - 1) : path;
        if (!path.equals("/")) RelayOptions.checkTunnelPath(bare, what);
        return path;
    }

    /**
     * What becomes of a request's path, without its query, which stays: Envoy's {@code
     * prefix_rewrite} or {@code regex_rewrite}. A path that a rewrite leaves with dot segments, two
     * slashes at its start, or an escaped slash it had not is refused with {@code 400}, and so is
     * one that would become another if its escaped slashes were slashes.
     *
     * @param prefix what takes the place of the route's path prefix, by whole segments ({@code /api}
     *     rewritten to {@code /} makes {@code /api/users} into {@code /users}), or of the whole path
     *     when the route matches one ({@link RouteBuilder#path}, or {@link RouteBuilder#pathRegex}
     *     without a prefix); or null
     * @param regex the expression whose every match is replaced; or null
     * @param substitution what takes the place of each match, with {@code \1} to {@code \9} for the
     *     expression's groups and {@code \0} for the match; null with a prefix
     */
    public record PathRewrite(String prefix, Pattern regex, String substitution) {
        /**
         * Checks the rewrite.
         *
         * @param prefix the new prefix, or null
         * @param regex the expression, or null
         * @param substitution the substitution, or null
         * @throws IllegalArgumentException if it is not one of the two, or a part is invalid
         */
        public PathRewrite {
            if ((prefix == null) == (regex == null) || (regex == null) != (substitution == null)) {
                throw new IllegalArgumentException("a path rewrite is a prefix_rewrite, or a regex_rewrite with its"
                        + " substitution");
            }
            if (prefix != null) checkPath(prefix, "prefix_rewrite");
            else checkSubstitution(regex, substitution);
        }

        /**
         * A new prefix.
         *
         * @param prefix a normalized absolute path, such as {@code /v2} or {@code /}
         * @return the rewrite
         * @throws IllegalArgumentException if it is none
         */
        public static PathRewrite prefix(String prefix) {
            return new PathRewrite(Objects.requireNonNull(prefix, "prefix"), null, null);
        }

        /**
         * A substitution of each match of an expression in the path. The match is bounded as {@link
         * RouteBuilder#pathRegex}'s is.
         *
         * @param regex a {@linkplain Pattern Java regular expression}, such as {@code
         *     ^/service/([^/]+)(/.*)$}
         * @param substitution what takes the place of a match, such as {@code \2/instance/\1}
         * @return the rewrite
         * @throws IllegalArgumentException if either is invalid
         */
        public static PathRewrite regex(String regex, String substitution) {
            try {
                return new PathRewrite(null, Pattern.compile(Objects.requireNonNull(regex, "regex")),
                        Objects.requireNonNull(substitution, "substitution"));
            } catch (PatternSyntaxException e) {
                throw new IllegalArgumentException("regex_rewrite is not a regular expression: " + e.getMessage(), e);
            }
        }

        private static void checkSubstitution(Pattern regex, String substitution) {
            int groups = regex.matcher("").groupCount();
            StringBuilder path = new StringBuilder("/x");
            for (int i = 0; i < substitution.length(); i++) {
                char c = substitution.charAt(i);
                if (c != '\\') {
                    path.append(c);
                    continue;
                }
                char group = ++i < substitution.length() ? substitution.charAt(i) : 0;
                if (group < '0' || group > '9') {
                    throw new IllegalArgumentException("a substitution's backslash is followed by a group's number, \\0"
                            + " to \\9: \"" + substitution + "\"");
                }
                if (group - '0' > groups) {
                    throw new IllegalArgumentException("regex_rewrite has no group " + group + ": \"" + regex + "\"");
                }
                path.append('x');
            }
            // (Of what a path's segments may be, with any slashes: what comes together is judged for each request.)
            RelayOptions.checkTunnelPath("/x" + path.toString().replaceAll("/+", "/x"), "a substitution");
        }

        @Override
        public String toString() {
            return prefix != null ? "prefix_rewrite:" + prefix
                    : "regex_rewrite:" + RouteText.quoted(regex.pattern()) + " substitution:"
                            + RouteText.quoted(substitution);
        }
    }

    /**
     * An answer that sends the client elsewhere, as Envoy's {@code RedirectAction}: to the URL it
     * asked for, but for the parts given. Its {@code Location} is always an absolute URL. The host
     * is the client's {@code Host} unless one is given. The client's port stays unless the
     * redirect has a port, a host or another scheme than the request.
     *
     * <pre>{@code
     * ReverseRoutes.route().scheme("http").redirect(ReverseRoutes.redirect().withScheme("https"))
     * }</pre>
     *
     * @param scheme {@code http} or {@code https}; null for the request's
     * @param host the host, without a port; null for the request's
     * @param port the port; 0 for none given
     * @param path the path, with a query, which then takes the place of the request's, or without; null for the request's
     * @param pathRewrite how the request's path is rewritten; null for not at all
     * @param responseCode 301, 302, 303, 307 or 308
     * @param stripQuery whether the request's query is left out
     */
    public record Redirect(String scheme, String host, int port, String path, PathRewrite pathRewrite,
            int responseCode, boolean stripQuery) {
        private static final Pattern QUERY = Pattern.compile("(?:[A-Za-z0-9\\-._~!$&'()*+,;=:@/?]|%[0-9A-Fa-f]{2})*+");

        /**
         * Checks the parts.
         *
         * @param scheme the scheme, or null
         * @param host the host, or null
         * @param port the port, or 0
         * @param path the path, or null
         * @param pathRewrite the path's rewrite, or null
         * @param responseCode the status
         * @param stripQuery whether the query is left out
         * @throws IllegalArgumentException if a part is invalid, or both a path and a rewrite are given
         */
        public Redirect {
            if (scheme != null && !scheme.equals("http") && !scheme.equals("https")) {
                throw new IllegalArgumentException("scheme_redirect is http or https: \"" + scheme + "\"");
            }
            if (host != null) host = RelayOptions.checkHost(host, "host_redirect");
            if (port < 0 || port > 65535) throw new IllegalArgumentException("port_redirect is 1 to 65535: " + port);
            if (path != null) {
                int query = path.indexOf('?');
                checkPath(query < 0 ? path : path.substring(0, query), "path_redirect");
                if (query >= 0 && !QUERY.matcher(path.substring(query + 1)).matches()) {
                    throw new IllegalArgumentException("path_redirect has an invalid query: \"" + path + "\"");
                }
                if (pathRewrite != null) {
                    throw new IllegalArgumentException("a redirect has one of path_redirect, prefix_rewrite and"
                            + " regex_rewrite");
                }
            }
            if (!Set.of(301, 302, 303, 307, 308).contains(responseCode)) {
                throw new IllegalArgumentException("a redirect's response_code is 301, 302, 303, 307 or 308: "
                        + responseCode);
            }
        }

        /**
         * This redirect with a scheme.
         *
         * @param scheme {@code http} or {@code https}
         * @return the redirect
         */
        public Redirect withScheme(String scheme) {
            return new Redirect(scheme, host, port, path, pathRewrite, responseCode, stripQuery);
        }

        /**
         * This redirect with a host.
         *
         * @param host the host name or IPv4 address, without a port
         * @return the redirect
         */
        public Redirect withHost(String host) {
            return new Redirect(scheme, host, port, path, pathRewrite, responseCode, stripQuery);
        }

        /**
         * This redirect with a port.
         *
         * @param port the port
         * @return the redirect
         */
        public Redirect withPort(int port) {
            return new Redirect(scheme, host, port, path, pathRewrite, responseCode, stripQuery);
        }

        /**
         * This redirect with a path.
         *
         * @param path the path, with or without a query
         * @return the redirect
         */
        public Redirect withPath(String path) {
            return new Redirect(scheme, host, port, path, pathRewrite, responseCode, stripQuery);
        }

        /**
         * This redirect with the request's path rewritten.
         *
         * @param rewrite how
         * @return the redirect
         */
        public Redirect withPathRewrite(PathRewrite rewrite) {
            return new Redirect(scheme, host, port, path, rewrite, responseCode, stripQuery);
        }

        /**
         * This redirect with another status than 301.
         *
         * @param code 302, 303, 307 or 308
         * @return the redirect
         */
        public Redirect withResponseCode(int code) {
            return new Redirect(scheme, host, port, path, pathRewrite, code, stripQuery);
        }

        /**
         * This redirect without the request's query. A query in {@link #withPath} stays.
         *
         * @return the redirect
         */
        public Redirect withoutQuery() {
            return new Redirect(scheme, host, port, path, pathRewrite, responseCode, true);
        }

        private boolean changesNothing() {
            return scheme == null && host == null && port == 0 && path == null && pathRewrite == null && !stripQuery;
        }

        @Override
        public String toString() {
            List<String> parts = new ArrayList<>();
            if (scheme != null) parts.add("scheme_redirect:" + scheme);
            if (host != null) parts.add("host_redirect:" + host);
            if (port != 0) parts.add("port_redirect:" + port);
            if (path != null) parts.add("path_redirect:" + path);
            if (pathRewrite != null) parts.add(pathRewrite.toString());
            parts.add("response_code:" + responseCode);
            if (stripQuery) parts.add("strip_query:true");
            return String.join(" ", parts);
        }
    }

    /**
     * An answer the route gives itself, as Envoy's {@code DirectResponseAction}: a status and a
     * short plain text.
     *
     * @param status 200 to 299, or 400 to 599
     * @param body the text, at most {@value #MAX_BODY} bytes in UTF-8; empty for none
     */
    public record DirectResponse(int status, String body) {
        /** The longest body, in bytes, as Envoy's {@code max_direct_response_body_size_bytes}. */
        public static final int MAX_BODY = 4096;

        /**
         * Checks both.
         *
         * @param status the status
         * @param body the text
         * @throws IllegalArgumentException if the status is out of range or has no body but one is
         *     given, or the body is too long
         */
        public DirectResponse {
            Objects.requireNonNull(body, "body");
            if (status < 200 || status > 299 && status < 400 || status > 599) {
                throw new IllegalArgumentException("direct_response is a status from 200 to 299 or 400 to 599: " + status);
            }
            if (!body.isEmpty() && (status == 204 || status == 205)) {
                throw new IllegalArgumentException("a direct_response of " + status + " has no body");
            }
            if (body.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > MAX_BODY) {
                throw new IllegalArgumentException("a direct_response's body is at most " + MAX_BODY + " bytes");
            }
        }

        @Override
        public String toString() {
            return "direct_response:" + status + (body.isEmpty() ? "" : " body:" + RouteText.quoted(body));
        }
    }

    /**
     * A header field a route adds. Its value is sent as it is, and may be a secret of the
     * server's: {@link #toString()} leaves it out.
     *
     * @param name the field's name
     * @param value its value
     * @param append whether it stands after the fields of its name that the message has, and not in their place
     */
    public record HeaderValue(String name, String value, boolean append) {
        /** What says where a message goes, how it is framed or how the connection is used: the proxy's to write. */
        private static final Set<String> NOT_A_ROUTES = Set.of("host", "content-length", "transfer-encoding",
                "connection", "keep-alive", "proxy-connection", "te", "trailer", "upgrade", "expect", "http2-settings",
                "proxy-authorization", "proxy-authenticate", "proxy-authentication-info", "x-envoy-original-path");

        /**
         * Checks both.
         *
         * @param name the name
         * @param value the value
         * @param append whether it is appended
         * @throws IllegalArgumentException if the name is not a header name or one a route cannot
         *     change, or the value has white space around it or a control character in it; the
         *     message has no value in it
         */
        public HeaderValue {
            checkName(name);
            Objects.requireNonNull(value, "value");
            if (!value.equals(value.strip()) || value.chars().anyMatch(c -> c < ' ' && c != '\t' || c == 127 || c > 255)) {
                throw new IllegalArgumentException("the value of the header " + name + " has white space around it, or a"
                        + " character no header value has");
            }
        }

        static String checkName(String name) {
            if (!HeaderMatch.TOKEN.matcher(Objects.requireNonNull(name, "name")).matches()) {
                throw new IllegalArgumentException("not a header name in a route's header changes");
            }
            String lower = name.toLowerCase(Locale.ROOT);
            if (NOT_A_ROUTES.contains(lower) || lower.startsWith("sec-websocket-")) {
                throw new IllegalArgumentException("a route cannot add or remove the header " + name);
            }
            return name;
        }

        @Override
        public String toString() {
            return name + "=[redacted]";
        }
    }

    /**
     * Which tokens a route's requests need, by the {@link JwtProvider}s that vouch for them.
     *
     * @param providers the names of the providers, a token of any of which will do; empty for no
     *     token needed, nor looked at
     * @param allowMissing whether a request without a token goes on too; one with a token that does
     *     not count never does
     */
    public record JwtRule(List<String> providers, boolean allowMissing) {
        /** No token is needed: {@code jwt:none}. */
        public static final JwtRule NONE = new JwtRule(List.of(), false);

        /**
         * Checks the names.
         *
         * @param providers the providers' names
         * @param allowMissing whether a token may be missing
         * @throws IllegalArgumentException if a name is given twice or is none, or a token may be
         *     missing but no provider is named
         */
        public JwtRule {
            providers = List.copyOf(providers);
            for (String p : providers) JwtProvider.builder(p);
            if (Set.copyOf(providers).size() != providers.size()) {
                throw new IllegalArgumentException("jwt names a provider twice: " + String.join(",", providers));
            }
            if (allowMissing && providers.isEmpty()) {
                throw new IllegalArgumentException("jwt has allow_missing but names no provider");
            }
        }

        /**
         * A rule from its text, as a route's {@code jwt:} has it: {@code none}, or names after
         * commas, with {@code allow_missing} at the end if a token may be missing.
         *
         * @param text the text
         * @return the rule
         * @throws IllegalArgumentException if it is none
         */
        public static JwtRule parse(String text) {
            if (text.equals("none")) return NONE;
            List<String> names = new ArrayList<>(List.of(text.split(",", -1)));
            boolean allowMissing = names.getLast().equals("allow_missing");
            if (allowMissing) names.removeLast();
            return new JwtRule(names, allowMissing);
        }

        @Override
        public String toString() {
            return providers.isEmpty() ? "none" : String.join(",", providers) + (allowMissing ? ",allow_missing" : "");
        }
    }

    /** One route: its conditions, all of which a request must meet, and its clusters or its own answer. */
    public static final class Route {
        private final String scheme;
        private final String host;
        private final String path;
        private final String pathPrefix;
        private final Pattern pathRegex;
        private final List<HeaderMatch> headers;
        private final List<WeightedCluster> clusters;
        private final RetryPolicy retryPolicy;
        private final Duration maxStreamDuration;
        private final List<HashPolicy> hashPolicies;
        private final JwtRule jwt;
        private final boolean jwtClientChooses;
        private final PathRewrite pathRewrite;
        private final String hostRewriteLiteral;
        private final Boolean autoHostRewrite;
        private final Redirect redirect;
        private final DirectResponse directResponse;
        private final List<String> requestHeadersToRemove;
        private final List<HeaderValue> requestHeadersToAdd;
        private final List<String> responseHeadersToRemove;
        private final List<HeaderValue> responseHeadersToAdd;

        /** All there is to the route, equal for equal routes: an expression counts by its text. */
        private List<Object> parts() {
            return java.util.Arrays.asList(scheme, host, path, pathPrefix, text(pathRegex), headers, clusters, retryPolicy,
                    maxStreamDuration, hashPolicies, jwt, jwtClientChooses, parts(pathRewrite), hostRewriteLiteral,
                    autoHostRewrite, redirect == null ? null : java.util.Arrays.asList(redirect.scheme(), redirect.host(),
                            redirect.port(), redirect.path(), parts(redirect.pathRewrite()), redirect.responseCode(), redirect.stripQuery()),
                    directResponse, requestHeadersToRemove, requestHeadersToAdd, responseHeadersToRemove, responseHeadersToAdd);
        }

        private static List<Object> parts(PathRewrite rewrite) {
            return rewrite == null ? null
                    : java.util.Arrays.asList(rewrite.prefix(), text(rewrite.regex()), rewrite.substitution());
        }

        private static String text(Pattern regex) {
            return regex == null ? null : regex.flags() + " " + regex.pattern();
        }

        private Route(RouteBuilder b) {
            this.scheme = b.scheme;
            this.host = b.host;
            this.path = b.path;
            this.pathPrefix = b.pathPrefix;
            this.pathRegex = b.pathRegex;
            this.headers = List.copyOf(b.headers);
            this.clusters = List.copyOf(b.clusters);
            this.retryPolicy = b.retryPolicy;
            this.maxStreamDuration = b.maxStreamDuration;
            this.hashPolicies = List.copyOf(b.hashPolicies);
            this.jwt = b.jwt;
            this.jwtClientChooses = b.jwtClientChooses;
            this.pathRewrite = b.pathRewrite;
            this.hostRewriteLiteral = b.hostRewriteLiteral;
            this.autoHostRewrite = b.autoHostRewrite;
            this.redirect = b.redirect;
            this.directResponse = b.directResponse;
            this.requestHeadersToRemove = List.copyOf(b.requestHeadersToRemove);
            this.requestHeadersToAdd = List.copyOf(b.requestHeadersToAdd);
            this.responseHeadersToRemove = List.copyOf(b.responseHeadersToRemove);
            this.responseHeadersToAdd = List.copyOf(b.responseHeadersToAdd);
            if (redirect != null || directResponse != null) {
                checkAnswer();
                return;
            }
            if (clusters.isEmpty()) throw new IllegalArgumentException("a route has no cluster: " + this);
            if (hostRewriteLiteral != null && autoHostRewrite != null) {
                throw new IllegalArgumentException("a route has one of host_rewrite_literal and auto_host_rewrite, not"
                        + " both: " + this);
            }
            if (hashPolicies.stream().filter(p -> p.cookieTtl().isPresent()).count() > 1) {
                throw new IllegalArgumentException("a route has more than one hash policy that gives a cookie (ttl_ms):"
                        + " a response sets one: " + this);
            }
            if (!hashPolicies.isEmpty() && clusters.stream().noneMatch(c -> c.cluster().loadBalancing().hashes())) {
                throw new IllegalArgumentException("a route hashes its requests, but none of its clusters balances by"
                        + " hash (ring_hash or maglev): " + this);
            }
            if (clusters.stream().allMatch(c -> c.weight() == 0)) {
                throw new IllegalArgumentException("every cluster of a route has the weight 0: " + this);
            }
            if (clusters.stream().map(c -> c.cluster().name()).distinct().count() != clusters.size()) {
                throw new IllegalArgumentException("a route names a cluster twice: " + this);
            }
        }

        /** Refuses a route that answers itself and also says where, or how, to send its requests. */
        private void checkAnswer() {
            if (!clusters.isEmpty()) {
                throw new IllegalArgumentException("a route has both a cluster and a redirect or direct_response: " + this);
            }
            if (redirect != null && directResponse != null) {
                throw new IllegalArgumentException("a route has both a redirect and a direct_response: " + this);
            }
            if (redirect != null && redirect.changesNothing()) {
                throw new IllegalArgumentException("a route's redirect changes nothing, so it would lead back to the"
                        + " route: " + this);
            }
            if (retryPolicy != null || maxStreamDuration != null || !hashPolicies.isEmpty() || pathRewrite != null
                    || hostRewriteLiteral != null || autoHostRewrite != null || !requestHeadersToRemove.isEmpty()
                    || !requestHeadersToAdd.isEmpty()) {
                throw new IllegalArgumentException("a route that answers itself (a redirect or direct_response) sends no"
                        + " request: of the settings for one it takes only response headers and jwt: " + this);
            }
        }

        /**
         * A route from its text, as {@code --reverse-route} and the {@code reverse_route.<n>}
         * properties give it: its conditions, an arrow and its clusters, with white space between
         * the conditions and around the arrow.
         *
         * <pre>{@code
         * host:api.example.com prefix:/v2 header:X-Env=canary -> api*95, api-canary*5
         * prefix:/slow -> api retry_on:5xx,reset num_retries:2 per_try_timeout_ms:500 max_stream_duration_ms:30000
         * }</pre>
         *
         * <ul>
         *   <li>{@code scheme:http} and {@code scheme:https} for {@link RouteBuilder#scheme};
         *   <li>{@code host:<host>} for {@link RouteBuilder#host};
         *   <li>{@code path:<path>} for {@link RouteBuilder#path};
         *   <li>{@code prefix:<prefix>} for {@link RouteBuilder#pathPrefix};
         *   <li>{@code regex:<regex>} for {@link RouteBuilder#pathRegex};
         *   <li>{@code header:<name>} and {@code header:<name>=<value>}, as many as needed, for
         *       {@link RouteBuilder#header(String)} and {@link RouteBuilder#header(String, String)};
         *   <li>{@code any}, alone, for a route without conditions.
         * </ul>
         *
         * <p>After the clusters, options of the route, each {@code <name>:<value>}, as Envoy's
         * per-route settings (and a script's {@code upstream_policy}):
         *
         * <ul>
         *   <li>{@code retry_on:<conditions>}, Envoy's names separated by commas, {@code
         *       num_retries:<n>}, {@code per_try_timeout_ms:<ms>} and {@code
         *       retriable_status_codes:<codes>}, separated by commas: any of them gives the route a
         *       {@linkplain RouteBuilder#retryPolicy retry policy} of its own, from Envoy's defaults
         *       for those left out;
         *   <li>{@code max_stream_duration_ms:<ms>} for {@link RouteBuilder#maxStreamDuration}, 0
         *       turning the limit off;
         *   <li>{@code hash_policy:<policy>}, as many as needed and in order, for {@link
         *       RouteBuilder#hashPolicy} ({@link HashPolicy#parse}): {@code any -> api
         *       hash_policy:header=x-user hash_policy:source_ip};
         *   <li>{@code jwt:<provider>}, several after commas, {@code allow_missing} the last if need
         *       be, or {@code jwt:none}, for {@link RouteBuilder#jwt}, and {@code
         *       jwt_client_chooses:true} for {@link RouteBuilder#jwtClientChooses};
         *   <li>{@code prefix_rewrite:<path>}, or {@code regex_rewrite:<regex>} with {@code
         *       substitution:<text>}, for {@link RouteBuilder#pathRewrite};
         *   <li>{@code host_rewrite_literal:<host>[:<port>]} and {@code auto_host_rewrite:true} or
         *       {@code false};
         *   <li>{@code request_headers_to_add:<name>=<value>}, in place of the client's, {@code
         *       request_headers_to_append:<name>=<value>}, after the client's, and {@code
         *       request_headers_to_remove:<name>}, and the same with {@code response_}, as many as needed.
         * </ul>
         *
         * <p>A route that answers itself has options in place of clusters:
         *
         * <pre>{@code
         * scheme:http -> https_redirect:true
         * host:old.example.com -> host_redirect:new.example.com response_code:308
         * path:/robots.txt -> direct_response:200 body:"User-agent: *"
         * }</pre>
         *
         * <ul>
         *   <li>{@code https_redirect:true} or {@code scheme_redirect:<scheme>}, {@code
         *       host_redirect:<host>}, {@code port_redirect:<port>}, {@code path_redirect:<path>},
         *       {@code response_code:<status>} and {@code strip_query:true} for a {@link Redirect},
         *       with {@code prefix_rewrite} or {@code regex_rewrite} if one of these is there;
         *   <li>{@code direct_response:<status>} and {@code body:<text>} for a {@link
         *       DirectResponse}.
         * </ul>
         *
         * <p>A value ends at white space. One that has white space in it, or starts with a double
         * quote, is written in double quotes, with each double quote in it doubled: {@code
         * regex:"/a b/.*"}. Nothing else is special in a value, quoted or not; a backslash is a
         * backslash. A cluster's weight is 1 unless given.
         *
         * @param text the route's text
         * @param clusters the clusters it may name, in any case
         * @return the route
         * @throws IllegalArgumentException if the text is not a route's, or names another cluster
         */
        public static Route parse(String text, Collection<UpstreamCluster> clusters) {
            Objects.requireNonNull(clusters, "clusters");
            String t = text.strip();
            try {
                return new RouteText(t).parse(clusters);
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("the route \"" + RouteText.shown(t) + "\": " + e.getMessage(), e);
            }
        }

        /** {@return the scheme it matches, {@code http} or {@code https}; empty for any} */
        public Optional<String> scheme() {
            return Optional.ofNullable(scheme);
        }

        /** {@return the host it matches, in lower case and without a port; empty for any} */
        public Optional<String> host() {
            return Optional.ofNullable(host);
        }

        /** {@return the whole path it matches; empty for any} */
        public Optional<String> path() {
            return Optional.ofNullable(path);
        }

        /** {@return the path prefix it matches, without a trailing slash unless it is {@code /}; empty for any} */
        public Optional<String> pathPrefix() {
            return Optional.ofNullable(pathPrefix);
        }

        /** {@return the expression the whole path must match; empty for any} */
        public Optional<Pattern> pathRegex() {
            return Optional.ofNullable(pathRegex);
        }

        /** {@return the header conditions, unmodifiable} */
        public List<HeaderMatch> headers() {
            return headers;
        }

        /** {@return the clusters and their weights, unmodifiable} */
        public List<WeightedCluster> clusters() {
            return clusters;
        }

        /** {@return the route's retry policy ({@link RouteBuilder#retryPolicy}); empty for the proxy's} */
        public Optional<RetryPolicy> retryPolicy() {
            return Optional.ofNullable(retryPolicy);
        }

        /** {@return the route's duration limit ({@link RouteBuilder#maxStreamDuration}); empty for the protocol policy's} */
        public Optional<Duration> maxStreamDuration() {
            return Optional.ofNullable(maxStreamDuration);
        }

        /** {@return what its requests are hashed on, in order, unmodifiable; empty for nothing} */
        public List<HashPolicy> hashPolicies() {
            return hashPolicies;
        }

        /** {@return the tokens its requests need; empty for nothing said, which is as {@code jwt:none}} */
        public Optional<JwtRule> jwt() {
            return Optional.ofNullable(jwt);
        }

        /** {@return whether a client may choose between this route's tokens and another's ({@link RouteBuilder#jwtClientChooses})} */
        public boolean jwtClientChooses() {
            return jwtClientChooses;
        }

        /** {@return how the path of its requests is rewritten; empty for not at all} */
        public Optional<PathRewrite> pathRewrite() {
            return Optional.ofNullable(pathRewrite);
        }

        /** {@return the {@code Host} its requests are sent with; empty for what {@link #autoHostRewrite} says} */
        public Optional<String> hostRewriteLiteral() {
            return Optional.ofNullable(hostRewriteLiteral);
        }

        /**
         * {@return whether its requests get their server's own name as {@code Host}, or keep the
         * client's; empty for what the proxy does ({@link HttpProxyServerBootstrap#withKeepHostHeader})}
         */
        public Optional<Boolean> autoHostRewrite() {
            return Optional.ofNullable(autoHostRewrite);
        }

        /** {@return the redirect it answers with; empty for none} */
        public Optional<Redirect> redirect() {
            return Optional.ofNullable(redirect);
        }

        /** {@return the fixed response it answers with; empty for none} */
        public Optional<DirectResponse> directResponse() {
            return Optional.ofNullable(directResponse);
        }

        /** {@return the names of the fields taken from its requests, before any are added, unmodifiable} */
        public List<String> requestHeadersToRemove() {
            return requestHeadersToRemove;
        }

        /** {@return the fields added to its requests, unmodifiable} */
        public List<HeaderValue> requestHeadersToAdd() {
            return requestHeadersToAdd;
        }

        /** {@return the names of the fields taken from its responses, before any are added, unmodifiable} */
        public List<String> responseHeadersToRemove() {
            return responseHeadersToRemove;
        }

        /** {@return the fields added to its responses, unmodifiable} */
        public List<HeaderValue> responseHeadersToAdd() {
            return responseHeadersToAdd;
        }

        /**
         * {@return the route's text, which {@link #parse} reads back, but for the values of the
         * header fields it adds, which may be secrets: {@code [redacted]} stands for each}
         */
        @Override
        public String toString() {
            List<String> parts = new ArrayList<>();
            if (scheme != null) parts.add("scheme:" + scheme);
            if (host != null) parts.add("host:" + host);
            if (path != null) parts.add("path:" + path);
            if (pathPrefix != null) parts.add("prefix:" + pathPrefix);
            if (pathRegex != null) parts.add("regex:" + RouteText.quoted(pathRegex.pattern()));
            for (HeaderMatch h : headers) {
                parts.add("header:" + h.name() + (h.value() == null ? "" : "=" + RouteText.quoted(h.value())));
            }
            List<String> to = new ArrayList<>();
            for (WeightedCluster c : clusters) {
                to.add(c.cluster().name() + (clusters.size() == 1 && c.weight() == 1 ? "" : "*" + c.weight()));
            }
            StringBuilder options = new StringBuilder();
            if (retryPolicy != null) {
                List<String> on = retryPolicy.retryOn().stream().map(RetryPolicy.RetryOn::envoyName).toList();
                if (!on.isEmpty()) options.append(" retry_on:").append(String.join(",", on));
                options.append(" num_retries:").append(retryPolicy.numRetries());
                retryPolicy.perTryTimeout().ifPresent(t -> options.append(" per_try_timeout_ms:").append(t.toMillis()));
                if (!retryPolicy.retriableStatusCodes().isEmpty()) {
                    options.append(" retriable_status_codes:").append(String.join(",",
                            retryPolicy.retriableStatusCodes().stream().map(String::valueOf).toList()));
                }
            }
            if (maxStreamDuration != null) options.append(" max_stream_duration_ms:").append(maxStreamDuration.toMillis());
            for (HashPolicy p : hashPolicies) options.append(" hash_policy:").append(p);
            if (jwt != null) options.append(" jwt:").append(jwt);
            if (jwtClientChooses) options.append(" jwt_client_chooses:true");
            if (pathRewrite != null) options.append(' ').append(pathRewrite);
            if (hostRewriteLiteral != null) options.append(" host_rewrite_literal:").append(hostRewriteLiteral);
            if (autoHostRewrite != null) options.append(" auto_host_rewrite:").append(autoHostRewrite);
            if (redirect != null) options.append(' ').append(redirect);
            if (directResponse != null) options.append(' ').append(directResponse);
            for (String h : requestHeadersToRemove) options.append(" request_headers_to_remove:").append(h);
            for (HeaderValue h : requestHeadersToAdd) {
                options.append(h.append() ? " request_headers_to_append:" : " request_headers_to_add:").append(h);
            }
            for (String h : responseHeadersToRemove) options.append(" response_headers_to_remove:").append(h);
            for (HeaderValue h : responseHeadersToAdd) {
                options.append(h.append() ? " response_headers_to_append:" : " response_headers_to_add:").append(h);
            }
            return (parts.isEmpty() ? "any" : String.join(" ", parts)) + " ->" + (to.isEmpty() ? "" : " ")
                    + String.join(", ", to) + options;
        }
    }

    /** Reads a route's text ({@link Route#parse}). */
    static final class RouteText {
        /** A route's options, in the order its text has them. */
        private static final List<String> OPTIONS = List.of("retry_on", "num_retries", "per_try_timeout_ms",
                "retriable_status_codes", "max_stream_duration_ms", "hash_policy", "prefix_rewrite", "regex_rewrite",
                "substitution", "host_rewrite_literal", "auto_host_rewrite", "https_redirect", "scheme_redirect",
                "host_redirect", "port_redirect", "path_redirect", "response_code", "strip_query", "direct_response",
                "body", "request_headers_to_add", "request_headers_to_append", "request_headers_to_remove",
                "response_headers_to_add", "response_headers_to_append", "response_headers_to_remove",
                "jwt", "jwt_client_chooses");
        /** The options that make a route without a cluster a redirect. */
        private static final Set<String> REDIRECT = Set.of("https_redirect", "scheme_redirect", "host_redirect",
                "port_redirect", "path_redirect", "response_code", "strip_query");
        /** An option about headers, however it is misspelt, up to its value. */
        private static final Pattern HEADERS = Pattern.compile("(?:\\w*header\\w+|\\w+header):\"?[^\\s=\"]*");

        /** An option as the text has it. */
        record Word(String raw, String name, String value) {}

        private final String text;
        private int at;

        RouteText(String text) {
            this.text = text;
        }

        private static boolean white(char c) {
            return c <= ' ' || Character.isWhitespace(c);
        }

        /** A value as a route's text has it: in quotes where it would not be read back without them. */
        static String quoted(String value) {
            boolean bare = !value.isEmpty() && value.charAt(0) != '"' && value.chars().noneMatch(c -> white((char) c));
            return bare ? value : '"' + value.replace("\"", "\"\"") + '"';
        }

        /** How much of a route an error has: {@link #HEADERS} takes the square of it. */
        private static final int SHOWN = 500;

        /** A route's text for an error: up to the first value of a header it adds, which may be a secret. */
        static String shown(String text) {
            String start = text.length() > SHOWN ? text.substring(0, SHOWN) : text;
            java.util.regex.Matcher m = HEADERS.matcher(start);
            return m.find() ? start.substring(0, m.end()) + " [...]" : start.equals(text) ? text : start + " [...]";
        }

        Route parse(Collection<UpstreamCluster> clusters) {
            RouteBuilder route = route();
            Set<String> given = new HashSet<>();
            while (!arrow()) {
                String kind = until(':');
                boolean value = at < text.length() && text.charAt(at) == ':';
                if (value) at++;
                if (value ? !Set.of("scheme", "host", "path", "prefix", "regex", "header").contains(kind) : !kind.equals("any")) {
                    throw new IllegalArgumentException("\"" + kind + (value ? ":" : "") + "\" is not a condition"
                            + " (expected host:<host>, path:<path>, prefix:<prefix>, regex:<regex>, scheme:<scheme>,"
                            + " header:<name>[=<value>] or any)");
                }
                if (!given.add(kind) && !kind.equals("header")) {
                    throw new IllegalArgumentException(kind + " is given twice");
                }
                switch (kind) {
                    case "scheme" -> route.scheme(value(kind));
                    case "host" -> route.host(value(kind));
                    case "path" -> route.path(value(kind));
                    case "prefix" -> route.pathPrefix(value(kind));
                    case "regex" -> route.pathRegex(value(kind));
                    case "header" -> header(route);
                    default -> { }
                }
            }
            if (given.isEmpty()) {
                throw new IllegalArgumentException("no condition before the arrow; a route for every request is"
                        + " \"any -> <cluster>\"");
            }
            if (given.contains("any") && given.size() > 1) {
                throw new IllegalArgumentException("any stands alone, without other conditions");
            }
            // (The options start at the first word with a colon: a cluster's name has none.)
            List<Word> words = words();
            int first = 0;
            while (first < words.size() && words.get(first).value() == null) first++;
            String to = String.join(" ", words.subList(0, first).stream().map(Word::raw).toList());
            List<Word> options = words.subList(first, words.size());
            Set<String> names = new HashSet<>(options.stream().map(Word::name).toList());
            boolean answers = names.contains("direct_response") || names.stream().anyMatch(REDIRECT::contains);
            if (to.isEmpty() && !answers && (names.contains("prefix_rewrite") || names.contains("regex_rewrite"))) {
                throw new IllegalArgumentException("the route names no cluster; for a redirect to the rewritten path, add"
                        + " response_code:301");
            }
            if (!to.isEmpty() || !answers) {
                for (String c : to.split(",", -1)) cluster(route, c.strip(), clusters);
            }
            options(route, options);
            return route.build();
        }

        /** The words after the arrow. An option's value is quoted as a condition's is. */
        List<Word> words() {
            List<Word> words = new ArrayList<>();
            while (true) {
                while (at < text.length() && white(text.charAt(at))) at++;
                if (at == text.length()) return words;
                int start = at;
                String name = until(':');
                String value = null;
                if (at < text.length() && text.charAt(at) == ':') {
                    at++;
                    value = at == text.length() || white(text.charAt(at)) ? "" : value(name);
                }
                words.add(new Word(text.substring(start, at), name, value));
            }
        }

        /** The route's options ({@link Route#parse}), each {@code <name>:<value>}. */
        private static void options(RouteBuilder route, List<Word> words) {
            Map<String, String> given = new LinkedHashMap<>();
            RetryPolicy.Builder retry = null;
            String header = null;
            for (Word word : words) {
                String name = word.name();
                String value = word.value();
                if (value == null || !OPTIONS.contains(name)) {
                    // (What comes after a header may be the rest of its value, which may be a secret.)
                    String raw = word.raw();
                    int equals = raw.indexOf('=');
                    throw new IllegalArgumentException((header != null ? "what follows " + header
                            : "\"" + (equals < 0 ? raw : raw.substring(0, equals)) + "\"") + " is not an option (expected "
                            + String.join(", ", OPTIONS.stream().map(o -> o + ":<value>").toList())
                            + "; commas separate clusters, and a value with white space goes in double quotes)");
                }
                if (value.isEmpty() && !name.equals("substitution")) {
                    throw new IllegalArgumentException(name + " has no value");
                }
                // (As many as needed, in order.)
                switch (name) {
                    case "hash_policy" -> route.hashPolicy(HashPolicy.parse(value));
                    case "request_headers_to_add", "request_headers_to_append", "response_headers_to_add",
                            "response_headers_to_append" -> {
                        header = name;
                        int equals = value.indexOf('=');
                        if (equals < 0) throw new IllegalArgumentException(name + " is <name>=<value>");
                        String field = value.substring(0, equals);
                        HeaderValue h = new HeaderValue(field, value.substring(equals + 1), name.endsWith("append"));
                        (name.startsWith("request") ? route.requestHeadersToAdd : route.responseHeadersToAdd).add(h);
                    }
                    case "request_headers_to_remove" -> route.requestHeadersToRemove(value);
                    case "response_headers_to_remove" -> route.responseHeadersToRemove(value);
                    default -> {
                        if (given.putIfAbsent(name, value) != null) {
                            throw new IllegalArgumentException(name + " is given twice");
                        }
                    }
                }
            }
            for (Map.Entry<String, String> option : given.entrySet()) {
                String name = option.getKey();
                String value = option.getValue();
                switch (name) {
                    case "max_stream_duration_ms" -> route.maxStreamDuration(Duration.ofMillis(millis(name, value)));
                    case "host_rewrite_literal" -> route.hostRewriteLiteral(value);
                    case "jwt" -> route.jwt(JwtRule.parse(value));
                    case "jwt_client_chooses" -> route.jwtClientChooses(flag(name, value));
                    case "auto_host_rewrite" -> route.autoHostRewrite(flag(name, value));
                    case "retry_on", "num_retries", "per_try_timeout_ms", "retriable_status_codes" -> {
                        if (retry == null) retry = RetryPolicy.builder();
                        switch (name) {
                            case "retry_on" -> retry.retryOn(RetryPolicy.parseRetryOn(value));
                            case "num_retries" -> retry.numRetries(count(name, value));
                            case "per_try_timeout_ms" -> retry.perTryTimeout(Duration.ofMillis(millis(name, value)));
                            default -> retry.retriableStatusCodes(RetryPolicy.parseStatusCodes(value));
                        }
                    }
                    default -> { }
                }
            }
            if (retry != null) route.retryPolicy(retry.build());
            PathRewrite rewrite = rewrite(given);
            if (given.containsKey("direct_response")) {
                route.directResponse(count("direct_response", given.get("direct_response")), given.getOrDefault("body", ""));
            } else if (given.containsKey("body")) {
                throw new IllegalArgumentException("body goes with direct_response");
            }
            if (given.keySet().stream().anyMatch(REDIRECT::contains)) {
                route.redirect(redirect(given, rewrite));
            } else if (rewrite != null) {
                route.pathRewrite(rewrite);
            }
        }

        private static PathRewrite rewrite(Map<String, String> given) {
            String prefix = given.get("prefix_rewrite");
            String regex = given.get("regex_rewrite");
            String substitution = given.get("substitution");
            if (prefix != null && regex != null) {
                throw new IllegalArgumentException("a route has one of prefix_rewrite and regex_rewrite");
            }
            if ((regex == null) != (substitution == null)) {
                throw new IllegalArgumentException("regex_rewrite and substitution go together");
            }
            return prefix != null ? PathRewrite.prefix(prefix) : regex != null ? PathRewrite.regex(regex, substitution) : null;
        }

        private static Redirect redirect(Map<String, String> given, PathRewrite rewrite) {
            String scheme = given.get("scheme_redirect");
            String https = given.get("https_redirect");
            if (https != null && scheme != null) {
                throw new IllegalArgumentException("a redirect has one of https_redirect and scheme_redirect, not"
                        + " both");
            }
            if (https != null && flag("https_redirect", https)) scheme = "https";
            String port = given.get("port_redirect");
            if (port != null && !port.matches("0*[1-9][0-9]{0,4}")) {
                throw new IllegalArgumentException("port_redirect is 1 to 65535: \"" + port + "\"");
            }
            String query = given.get("strip_query");
            return new Redirect(scheme, given.get("host_redirect"), port == null ? 0 : Integer.parseInt(port),
                    given.get("path_redirect"), rewrite,
                    given.containsKey("response_code") ? count("response_code", given.get("response_code")) : 301,
                    query != null && flag("strip_query", query));
        }

        private static boolean flag(String name, String value) {
            if (!value.equals("true") && !value.equals("false")) {
                throw new IllegalArgumentException(name + " is true or false: \"" + value + "\"");
            }
            return value.equals("true");
        }

        /** A count, from 0 to {@link Integer#MAX_VALUE}. */
        private static int count(String name, String value) {
            long n = millis(name, value);
            if (n > Integer.MAX_VALUE) {
                throw new IllegalArgumentException(name + " is at most " + Integer.MAX_VALUE + ": " + value);
            }
            return (int) n;
        }

        /**
         * A non-negative whole number: milliseconds, or a count; up to 13 digits, as {@link
         * RouteBuilder#MAX_DURATION_MILLIS} has. Each setting checks its own range.
         */
        private static long millis(String name, String value) {
            if (!value.matches("[0-9]{1,13}")) {
                throw new IllegalArgumentException(name + " is a whole number, at least 0: \"" + value + "\"");
            }
            return Long.parseLong(value);
        }

        /** Whether the arrow is next, which is then passed; else the next condition is. */
        private boolean arrow() {
            while (at < text.length() && white(text.charAt(at))) at++;
            if (at == text.length()) {
                throw new IllegalArgumentException("no \"->\" with white space around it, between the conditions and"
                        + " the clusters");
            }
            if (!text.startsWith("->", at) || at + 2 < text.length() && !white(text.charAt(at + 2))) return false;
            at += 2;
            return true;
        }

        /** The text up to {@code end}, white space or the end, which is next. */
        private String until(char end) {
            int start = at;
            while (at < text.length() && text.charAt(at) != end && !white(text.charAt(at))) at++;
            return text.substring(start, at);
        }

        private void header(RouteBuilder route) {
            String name = until('=');
            if (at == text.length() || text.charAt(at) != '=') {
                route.header(name);
                return;
            }
            at++;
            // (A header may be there and empty.)
            route.header(name, at == text.length() || white(text.charAt(at)) ? "" : value("header:" + name));
        }

        private String value(String of) {
            if (at == text.length() || text.charAt(at) != '"') {
                int start = at;
                while (at < text.length() && !white(text.charAt(at))) at++;
                if (at == start) throw new IllegalArgumentException(of + " has no value");
                return text.substring(start, at);
            }
            StringBuilder value = new StringBuilder();
            for (at++; at < text.length(); at++) {
                char c = text.charAt(at);
                if (c == '"') {
                    at++;
                    if (at == text.length() || white(text.charAt(at))) return value.toString();
                    if (text.charAt(at) != '"') {
                        throw new IllegalArgumentException("the quoted value of " + of + " goes on after its closing"
                                + " quote; a quote in it is doubled");
                    }
                }
                value.append(c);
            }
            throw new IllegalArgumentException("the quoted value of " + of + " has no closing quote");
        }

        private static void cluster(RouteBuilder route, String text, Collection<UpstreamCluster> clusters) {
            int star = text.indexOf('*');
            String name = (star < 0 ? text : text.substring(0, star)).strip();
            if (name.isEmpty()) throw new IllegalArgumentException("a cluster's name is missing after the arrow");
            List<UpstreamCluster> named = clusters.stream().filter(c -> c.name().equalsIgnoreCase(name)).distinct()
                    .toList();
            if (named.size() > 1) {
                // (Names are one whatever their case: which is meant is not for the first to say.)
                throw new IllegalArgumentException("the name \"" + name + "\" is several clusters': "
                        + String.join(", ", named.stream().map(UpstreamCluster::name).toList()));
            }
            UpstreamCluster cluster = named.stream().findFirst()
                    .orElseThrow(() -> new IllegalArgumentException("no cluster is named \"" + name + "\" ("
                            + (clusters.isEmpty() ? "there are none" : "there are: "
                                    + String.join(", ", clusters.stream().map(UpstreamCluster::name).toList())) + ")"));
            route.to(cluster, star < 0 ? 1 : UpstreamCluster.number(text.substring(star + 1).strip(), "weight"));
        }
    }

    /** Builds a {@link Route}; every condition given must hold. */
    public static final class RouteBuilder {
        private String host;
        private String path;
        private String pathPrefix;
        private Pattern pathRegex;
        private final List<HeaderMatch> headers = new ArrayList<>();
        private final List<WeightedCluster> clusters = new ArrayList<>();
        private RetryPolicy retryPolicy;
        private Duration maxStreamDuration;
        private final List<HashPolicy> hashPolicies = new ArrayList<>();
        private String scheme;
        private JwtRule jwt;
        private boolean jwtClientChooses;
        private PathRewrite pathRewrite;
        private String hostRewriteLiteral;
        private Boolean autoHostRewrite;
        private Redirect redirect;
        private DirectResponse directResponse;
        private final List<String> requestHeadersToRemove = new ArrayList<>();
        private final List<HeaderValue> requestHeadersToAdd = new ArrayList<>();
        private final List<String> responseHeadersToRemove = new ArrayList<>();
        private final List<HeaderValue> responseHeadersToAdd = new ArrayList<>();

        private RouteBuilder() {}

        /**
         * Matches the scheme the client used: whether its connection to the proxy is TLS (HTTP/3
         * always is). Behind one of the {@linkplain HttpProxyServerBootstrap#withTrustedProxies
         * trusted proxies}, it is what that one says in {@code X-Forwarded-Proto}, or in {@code
         * Forwarded} if {@linkplain HttpProxyServerBootstrap#withTrustedProxyHeader that is its
         * header}: the last value there. Without that field the
         * connection counts, and a value that cannot be read is {@code http}. Such a field from anyone else says nothing, nor does the scheme in a
         * request's target. The proxy in front must write the field itself: one it passes on is
         * the client's.
         *
         * @param scheme {@code http} or {@code https}
         * @return this builder
         * @throws IllegalArgumentException if it is neither
         */
        public RouteBuilder scheme(String scheme) {
            if (!Objects.requireNonNull(scheme, "scheme").equals("http") && !scheme.equals("https")) {
                throw new IllegalArgumentException("a route's scheme is http or https: \"" + scheme + "\"");
            }
            this.scheme = scheme;
            return this;
        }

        /**
         * Lets only requests through that carry a token of one of these providers ({@link
         * HttpProxyServerBootstrap#withJwtProviders}).
         *
         * @param providers the providers' names
         * @return this builder
         * @throws IllegalArgumentException if there are none, or one is given twice
         */
        public RouteBuilder jwt(String... providers) {
            if (providers.length == 0) throw new IllegalArgumentException("jwt names no provider");
            return jwt(new JwtRule(List.of(providers), false));
        }

        /**
         * Says which tokens the requests need. A proxy with providers does not start with a route
         * to a cluster that says nothing: {@link JwtRule#NONE} says that none is needed.
         *
         * @param rule the rule
         * @return this builder
         */
        public RouteBuilder jwt(JwtRule rule) {
            this.jwt = Objects.requireNonNull(rule, "rule");
            return this;
        }

        /**
         * Allows this route another {@linkplain #jwt(JwtRule) rule} than one below it that a client
         * gets to by leaving out, or adding, a header, or with another scheme or {@code Host}. The
         * proxy does not start with such routes otherwise: a client would go where less is asked. So
         * it is with a route whose path rewrite leads into another's paths: without this, each such
         * request is refused.
         * It is safe if a filter sets the header, and removes the client's own.
         *
         * @param allowed whether it is allowed
         * @return this builder
         */
        public RouteBuilder jwtClientChooses(boolean allowed) {
            this.jwtClientChooses = allowed;
            return this;
        }

        /**
         * Rewrites the path of the requests this route sends on. The server gets the path before,
         * with its query, in {@code x-envoy-original-path}; a client's own field of that name never
         * goes on. The rewritten path is not routed again.
         *
         * @param rewrite how
         * @return this builder
         */
        public RouteBuilder pathRewrite(PathRewrite rewrite) {
            this.pathRewrite = Objects.requireNonNull(rewrite, "rewrite");
            return this;
        }

        /**
         * Sends the requests with this {@code Host}, whichever server they go to. TLS still names
         * and checks the server's own name.
         *
         * @param host the host, with a port if it needs one
         * @return this builder
         * @throws IllegalArgumentException if it is not a host with or without a port
         */
        public RouteBuilder hostRewriteLiteral(String host) {
            java.util.regex.Matcher m = AUTHORITY.matcher(Objects.requireNonNull(host, "host"));
            if (!m.matches() || m.group(1) != null && (Integer.parseInt(m.group(1)) < 1 || Integer.parseInt(m.group(1)) > 65535)) {
                throw new IllegalArgumentException("host_rewrite_literal is <host>[:<port>]: \"" + host + "\"");
            }
            this.hostRewriteLiteral = host;
            return this;
        }

        /**
         * Whether the requests get the name of the server they go to as their {@code Host}, or
         * keep the client's, whatever {@link HttpProxyServerBootstrap#withKeepHostHeader} says.
         *
         * @param rewrite true for the server's
         * @return this builder
         */
        public RouteBuilder autoHostRewrite(boolean rewrite) {
            this.autoHostRewrite = rewrite;
            return this;
        }

        /**
         * Answers the requests that match with a redirect, in place of a cluster.
         *
         * @param redirect the redirect ({@link ReverseRoutes#redirect()})
         * @return this builder
         */
        public RouteBuilder redirect(Redirect redirect) {
            this.redirect = Objects.requireNonNull(redirect, "redirect");
            return this;
        }

        /**
         * Answers the requests that match with a fixed response, in place of a cluster.
         *
         * @param status 200 to 299, or 400 to 599
         * @param body the plain text to send; empty for none
         * @return this builder
         * @throws IllegalArgumentException if either is invalid ({@link DirectResponse})
         */
        public RouteBuilder directResponse(int status, String body) {
            this.directResponse = new DirectResponse(status, body);
            return this;
        }

        /**
         * Adds a header field to the requests, in place of any there are of its name: many servers
         * read the first, which would be the client's. Several of one name all go on.
         *
         * @param name the name
         * @param value the value, sent as it is
         * @return this builder
         * @throws IllegalArgumentException if either is invalid, or the field is the proxy's to write ({@link HeaderValue})
         */
        public RouteBuilder requestHeadersToAdd(String name, String value) {
            requestHeadersToAdd.add(new HeaderValue(name, value, false));
            return this;
        }

        /**
         * Adds a header field to the requests, after those of its name that the client sent.
         *
         * @param name the name
         * @param value the value, sent as it is
         * @return this builder
         * @throws IllegalArgumentException if either is invalid, or the field is the proxy's to write ({@link HeaderValue})
         */
        public RouteBuilder requestHeadersToAppend(String name, String value) {
            requestHeadersToAdd.add(new HeaderValue(name, value, true));
            return this;
        }

        /**
         * Removes a header field from the requests.
         *
         * @param name the name
         * @return this builder
         * @throws IllegalArgumentException if it is not a header name, or the field is the proxy's to write
         */
        public RouteBuilder requestHeadersToRemove(String name) {
            requestHeadersToRemove.add(HeaderValue.checkName(name));
            return this;
        }

        /**
         * Adds a header field to the responses, the route's own answer included, before the filters see
         * them, in place of any there are of its name.
         *
         * @param name the name
         * @param value the value, sent as it is
         * @return this builder
         * @throws IllegalArgumentException if either is invalid, or the field is the proxy's to write ({@link HeaderValue})
         */
        public RouteBuilder responseHeadersToAdd(String name, String value) {
            responseHeadersToAdd.add(new HeaderValue(name, value, false));
            return this;
        }

        /**
         * Adds a header field to the responses, after those of its name that the server sent.
         *
         * @param name the name
         * @param value the value, sent as it is
         * @return this builder
         * @throws IllegalArgumentException if either is invalid, or the field is the proxy's to write ({@link HeaderValue})
         */
        public RouteBuilder responseHeadersToAppend(String name, String value) {
            responseHeadersToAdd.add(new HeaderValue(name, value, true));
            return this;
        }

        /**
         * Removes a header field from the responses.
         *
         * @param name the name
         * @return this builder
         * @throws IllegalArgumentException if it is not a header name, or the field is the proxy's to write
         */
        public RouteBuilder responseHeadersToRemove(String name) {
            responseHeadersToRemove.add(HeaderValue.checkName(name));
            return this;
        }

        /**
         * Gives the requests this route takes a retry policy of their own, instead of the proxy's
         * ({@link HttpProxyServerBootstrap#withRetryPolicy}), as Envoy's per-route {@code
         * retry_policy}: it replaces the proxy's whole, except that a policy without a {@link
         * RetryPolicy#budget() budget} keeps the proxy policy's. A filter's or script's choice
         * for the request ({@link HttpFilters#retryPolicy()}) comes first. Retries stay in the
         * cluster the request drew. The route's text ({@link Route#toString()}) has its {@code
         * retry_on}, {@code num_retries}, {@code per_try_timeout} and {@code
         * retriable_status_codes} only: its backoff, budget, {@code retry_non_idempotent} and
         * {@code max_replay_bytes} are not written, and a route read from text has the defaults.
         *
         * @param policy the policy
         * @return this builder
         * @throws IllegalArgumentException if it retries on nothing ({@link RetryPolicy#retryOn()}
         *     empty), or its per-try timeout is not whole milliseconds, as the route's text has it,
         *     or is over {@value #MAX_DURATION_MILLIS} ms
         */
        public RouteBuilder retryPolicy(RetryPolicy policy) {
            Objects.requireNonNull(policy, "policy");
            if (policy.retryOn().isEmpty()) {
                throw new IllegalArgumentException("a route's retry policy has no retry_on: it would replace the"
                        + " proxy's with one that retries nothing; to retry nothing on the route, give retry_on"
                        + " with num_retries 0");
            }
            if (policy.perTryTimeout().isPresent() && policy.perTryTimeout().get().getNano() % 1_000_000 != 0) {
                throw new IllegalArgumentException("a route's per_try_timeout is in whole milliseconds: "
                        + policy.perTryTimeout().get());
            }
            if (policy.perTryTimeout().isPresent()
                    && policy.perTryTimeout().get().compareTo(Duration.ofMillis(MAX_DURATION_MILLIS)) > 0) {
                throw new IllegalArgumentException("a route's per_try_timeout is at most " + MAX_DURATION_MILLIS + " ms: "
                        + policy.perTryTimeout().get());
            }
            this.retryPolicy = policy;
            return this;
        }

        /** The longest {@link #maxStreamDuration}: as long as a time in nanoseconds can be. */
        public static final long MAX_DURATION_MILLIS = Long.MAX_VALUE / 1_000_000;

        /**
         * Limits how long the exchanges this route takes may last, from the request's first byte
         * to the response's last, instead of what the {@link ProtocolPolicy} of the client's
         * protocol says ({@link ProtocolPolicy#maxStreamDuration()}), as Envoy's per-route {@code
         * max_stream_duration}. A filter's or script's limit for the exchange ({@link
         * HttpFilters#maxStreamDuration()}) comes first. The limit counts from the request's
         * start, though it is known only once the request is routed.
         *
         * @param limit the limit, in whole milliseconds; {@link Duration#ZERO} turns it off for
         *     these exchanges
         * @return this builder
         * @throws IllegalArgumentException if it is negative, not whole milliseconds, or over {@value
         *     #MAX_DURATION_MILLIS} ms
         */
        public RouteBuilder maxStreamDuration(Duration limit) {
            Objects.requireNonNull(limit, "limit");
            if (limit.isNegative()) throw new IllegalArgumentException("max_stream_duration is negative: " + limit);
            if (limit.getNano() % 1_000_000 != 0) {
                throw new IllegalArgumentException("max_stream_duration is in whole milliseconds: " + limit);
            }
            if (limit.compareTo(Duration.ofMillis(MAX_DURATION_MILLIS)) > 0) {
                throw new IllegalArgumentException("max_stream_duration is at most " + MAX_DURATION_MILLIS + " ms: " + limit);
            }
            this.maxStreamDuration = limit;
            return this;
        }

        /**
         * Matches one host: the request's {@code Host} (HTTP/2 and HTTP/3 {@code :authority}),
         * compared without its port or a final dot and in lower case.
         *
         * @param host the host name or IPv4 address, such as {@code api.example.com}
         * @return this builder
         * @throws IllegalArgumentException if it is neither
         */
        public RouteBuilder host(String host) {
            this.host = RelayOptions.checkHost(Objects.requireNonNull(host, "host"), "a route's host");
            return this;
        }

        /**
         * Matches one whole path.
         *
         * @param path the path, normalized, such as {@code /status}; {@code /} and a trailing
         *     slash count
         * @return this builder
         * @throws IllegalArgumentException if it is not a normalized absolute path
         */
        public RouteBuilder path(String path) {
            this.path = checkPath(path, "a route's path");
            return this;
        }

        /**
         * Matches a path and all below it, by whole segments: {@code /api} (or {@code /api/})
         * matches {@code /api}, {@code /api/} and {@code /api/users}, but not {@code /apis}.
         *
         * @param prefix the prefix, normalized, such as {@code /api}; {@code /} for every path
         * @return this builder
         * @throws IllegalArgumentException if it is not a normalized absolute path
         */
        public RouteBuilder pathPrefix(String prefix) {
            Objects.requireNonNull(prefix, "prefix");
            this.pathPrefix = prefix.equals("/") ? prefix : RelayOptions.checkTunnelPath(
                    prefix.endsWith("/") ? prefix.substring(0, prefix.length() - 1) : prefix, "a route's path prefix");
            return this;
        }

        /**
         * Matches paths by a {@linkplain Pattern Java regular expression}, which the whole
         * normalized path must match.
         *
         * <p>Clients choose the paths it runs on, and Java's engine backtracks: an expression with
         * nested repetition, such as {@code (/a+)+}, can take exponential time on a path made for
         * it. The proxy gives up on a match that looks at the path more than a million characters'
         * worth, or runs out of stack, and answers {@code 400}; prefer {@link #pathPrefix}, and
         * possessive quantifiers ({@code [^/]++}) over nested ones.
         *
         * @param regex the expression, such as {@code /users/[0-9]++/avatar}
         * @return this builder
         * @throws IllegalArgumentException if it is not a regular expression
         */
        public RouteBuilder pathRegex(String regex) {
            try {
                this.pathRegex = Pattern.compile(Objects.requireNonNull(regex, "regex"));
            } catch (PatternSyntaxException e) {
                throw new IllegalArgumentException("a route's path expression is invalid: " + e.getMessage(), e);
            }
            return this;
        }

        /**
         * Matches paths by an expression that is compiled already, as {@link #pathRegex(String)} does.
         *
         * @param regex the expression; write flags into it ({@code (?i)}), as the route's text has the expression only
         * @return this builder
         */
        public RouteBuilder pathRegex(Pattern regex) {
            this.pathRegex = Objects.requireNonNull(regex, "regex");
            return this;
        }

        /**
         * Matches requests that have a header, whatever its value.
         *
         * @param name the header's name, other than {@code Host}
         * @return this builder
         * @throws IllegalArgumentException if it is not a header name
         */
        public RouteBuilder header(String name) {
            headers.add(new HeaderMatch(name, null));
            return this;
        }

        /**
         * Matches requests whose header has exactly one value, {@code value} (case counts). A
         * request that repeats the header does not match: its server may read another of them.
         *
         * <p>A client can send any header. Where a filter alone should decide, it must also remove
         * or overwrite the client's.
         *
         * <p>A request whose body the proxy read whole first (for a retry policy, or for the
         * filters) is sent with a {@code Content-Length} and no {@code Expect} or {@code
         * Transfer-Encoding}; the routes still match those fields as the client sent them, unless
         * a filter set one of them otherwise.
         *
         * @param name the header's name, other than {@code Host}
         * @param value the value, without white space around it
         * @return this builder
         * @throws IllegalArgumentException if the name is not a header name, or the value has white
         *     space around it
         */
        public RouteBuilder header(String name, String value) {
            headers.add(new HeaderMatch(name, Objects.requireNonNull(value, "value")));
            return this;
        }

        /**
         * Sends the requests that match to {@code cluster}, with the weight 1.
         *
         * @param cluster the cluster
         * @return this builder
         */
        public RouteBuilder to(UpstreamCluster cluster) {
            return to(cluster, 1);
        }

        /**
         * Sends a share of the requests that match to {@code cluster}: each request draws one of
         * the route's clusters at random, by weight, and stays with it when it is retried.
         *
         * @param cluster the cluster
         * @param weight its share next to the others', 0 to {@link UpstreamCluster#MAX_WEIGHT}; 0
         *     for none
         * @return this builder
         * @throws IllegalArgumentException if the weight is invalid
         */
        public RouteBuilder to(UpstreamCluster cluster, int weight) {
            clusters.add(new WeightedCluster(cluster, weight));
            return this;
        }

        /**
         * Hashes the requests that match on {@code policies}, after those given before, for those of
         * the route's clusters that balance by hash ({@link UpstreamCluster.LoadBalancing#hashes()});
         * the others pick as they do anyway.
         *
         * @param policies the policies, in order
         * @return this builder
         */
        public RouteBuilder hashPolicy(HashPolicy... policies) {
            for (HashPolicy p : policies) hashPolicies.add(Objects.requireNonNull(p, "policy"));
            return this;
        }

        /**
         * Builds the route.
         *
         * @return the route
         * @throws IllegalArgumentException if it has neither a cluster nor an answer of its own, or
         *     both, only clusters of weight 0, or one twice, or hash policies but no cluster that
         *     balances by hash
         */
        public Route build() {
            return new Route(this);
        }
    }

    private final List<Route> routes;
    private final Map<String, UpstreamCluster> clusters;

    private ReverseRoutes(List<Route> routes) {
        this.routes = List.copyOf(routes);
        if (this.routes.isEmpty()) throw new IllegalArgumentException("no routes");
        Map<String, UpstreamCluster> byName = new LinkedHashMap<>();
        // By the name of their stats, cluster.<name>.*, where a dot is '_'.
        Map<String, UpstreamCluster> byStats = new HashMap<>();
        for (Route route : this.routes) {
            for (WeightedCluster c : route.clusters()) {
                String name = c.cluster().name();
                UpstreamCluster other = byName.putIfAbsent(name.toLowerCase(Locale.ROOT), c.cluster());
                if (other != null && !other.equals(c.cluster())) {
                    throw new IllegalArgumentException("two different clusters are named " + other.name());
                }
                other = byStats.putIfAbsent(name.replace('.', '_').toLowerCase(Locale.ROOT), c.cluster());
                if (other != null && !other.name().equalsIgnoreCase(name)) {
                    throw new IllegalArgumentException("the clusters " + other.name() + " and " + name + " would share"
                            + " their stats, cluster." + name.replace('.', '_') + ".*: a dot in a name is '_' there");
                }
            }
        }
        this.clusters = byName;
    }

    /**
     * Starts a route. It matches every request until given a condition.
     *
     * @return a builder
     */
    public static RouteBuilder route() {
        return new RouteBuilder();
    }

    /**
     * Starts a redirect to the URL the client asked for, with status 301, to be given what changes in it.
     *
     * @return the redirect
     */
    public static Redirect redirect() {
        return new Redirect(null, null, 0, null, null, 301, false);
    }

    /**
     * Routes, in the order they are tried.
     *
     * @param routes the routes
     * @return the routes
     * @throws IllegalArgumentException if there are none, one is incomplete, or two of their
     *     clusters have one name but differ
     */
    public static ReverseRoutes of(RouteBuilder... routes) {
        List<Route> built = new ArrayList<>(routes.length);
        for (RouteBuilder route : routes) built.add(route.build());
        return new ReverseRoutes(built);
    }

    /**
     * Routes, in the order they are tried.
     *
     * @param routes the routes
     * @return the routes
     * @throws IllegalArgumentException if there are none, or two of their clusters have one name
     *     but differ
     */
    public static ReverseRoutes of(List<Route> routes) {
        return new ReverseRoutes(routes);
    }

    /** {@return the routes, unmodifiable, in the order they are tried} */
    public List<Route> routes() {
        return routes;
    }

    /** {@return the clusters the routes name, each once, unmodifiable} */
    public List<UpstreamCluster> clusters() {
        return List.copyOf(clusters.values());
    }

    @Override
    public String toString() {
        return "ReverseRoutes" + routes;
    }

    /**
     * Whether {@code o} has the same routes to the same clusters, in the same order. A {@linkplain HttpProxyServer#reload reload}
     * with equal ones changes nothing about them.
     */
    @Override
    public boolean equals(Object o) {
        return o instanceof ReverseRoutes r && clusters().equals(r.clusters()) && routes().stream().map(Route::parts).toList()
                .equals(r.routes().stream().map(Route::parts).toList());
    }

    @Override
    public int hashCode() {
        return java.util.Objects.hash(routes().size(), clusters());
    }
}
