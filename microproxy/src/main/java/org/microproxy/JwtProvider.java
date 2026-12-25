package org.microproxy;

import java.net.URI;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import org.microproxy.impl.IdentityText;
import org.microproxy.impl.ProxyUtils;

/**
 * An issuer whose JSON Web Tokens (RFC 7519) a reverse proxy accepts, as Envoy's {@code
 * jwt_authn} providers: where its keys are, which tokens of it count, where requests carry them and
 * what goes on to the server. A route names the providers whose tokens it takes ({@link
 * ReverseRoutes.RouteBuilder#jwt}); a token of one is worth nothing on another's routes.
 *
 * <pre>{@code
 * JwtProvider corp = JwtProvider.builder("corp")
 *         .issuer("https://id.example.com").audiences("api")
 *         .remoteJwks(URI.create("https://id.example.com/jwks.json"))
 *         .claimToHeader("X-User", "sub")
 *         .build();
 * MicroProxy.bootstrap().withJwtProviders(corp)
 *         .withReverseRoutes(ReverseRoutes.of(ReverseRoutes.route().to(api).jwt("corp")))
 *         .start();
 * }</pre>
 *
 * <p>Immutable and thread-safe.
 */
public final class JwtProvider {

    /** The algorithms there are, all with a public key: nothing the client could sign itself. */
    public static final List<String> ALGORITHMS = List.of("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256",
            "ES384", "ES512", "EdDSA");

    /** Any audience, in {@link Builder#audiences}, also none. */
    public static final String ANY_AUDIENCE = "*";

    /**
     * Where a request carries a token.
     *
     * @param kind a header field, a query parameter or a cookie
     * @param name its name
     * @param prefix what stands before the token in a header field, such as {@code Bearer} and a
     *     space, in any case; empty for nothing
     */
    public record Location(Kind kind, String name, String prefix) {
        /** What carries a token. */
        public enum Kind {
            /** A header field. */
            HEADER,
            /** A query parameter. */
            PARAMETER,
            /** A cookie. */
            COOKIE
        }

        /**
         * Checks the parts.
         *
         * @param kind the kind
         * @param name the name
         * @param prefix the prefix
         * @throws IllegalArgumentException if the name or the prefix is invalid
         */
        public Location {
            Objects.requireNonNull(kind, "kind");
            if (!name.matches("[A-Za-z0-9!#$%&'*+.^_`|~-]+") || kind == Kind.PARAMETER && name.matches(".*[&%+#].*")) {
                throw new IllegalArgumentException("a token's " + kind.name().toLowerCase(Locale.ROOT) + " has no valid name");
            }
            if (kind == Kind.HEADER && Set.of("host", "cookie", "connection", "content-length", "transfer-encoding")
                    .contains(name.toLowerCase(Locale.ROOT))) {
                throw new IllegalArgumentException("a token cannot come in the header " + name);
            }
            if (!prefix.matches("[!-~ ]*")) throw new IllegalArgumentException("a token's prefix is printable ASCII");
        }

        @Override
        public String toString() {
            return switch (kind) {
                case HEADER -> "from_headers:" + ReverseRoutes.RouteText.quoted(name + (prefix.isEmpty() ? "" : "=" + prefix));
                case PARAMETER -> "from_params:" + name;
                case COOKIE -> "from_cookies:" + name;
            };
        }
    }

    private static final Location BEARER = new Location(Location.Kind.HEADER, "Authorization", "Bearer ");

    private final String name;
    private final String issuer;
    private final Set<String> audiences;
    private final List<String> algorithms;
    private final Path localJwks;
    private final URI remoteJwks;
    private final Path remoteJwksCaFile;
    private final Duration cacheDuration;
    private final Duration maxStale;
    private final List<Location> locations;
    private final boolean forward;
    private final String forwardPayloadHeader;
    private final Map<String, String> claimToHeaders;
    private final Duration clockSkew;
    private final boolean requireExpiration;

    private JwtProvider(Builder b) {
        name = b.name;
        issuer = b.issuer;
        audiences = java.util.Collections.unmodifiableSet(new java.util.LinkedHashSet<>(b.audiences));
        algorithms = List.copyOf(b.algorithms);
        localJwks = b.localJwks;
        remoteJwks = b.remoteJwks;
        remoteJwksCaFile = b.remoteJwksCaFile;
        cacheDuration = b.cacheDuration;
        maxStale = b.maxStale;
        locations = b.locations.isEmpty() ? List.of(BEARER) : List.copyOf(b.locations);
        forward = b.forward;
        forwardPayloadHeader = b.forwardPayloadHeader;
        claimToHeaders = java.util.Collections.unmodifiableMap(new LinkedHashMap<>(b.claimToHeaders));
        clockSkew = b.clockSkew;
        requireExpiration = b.requireExpiration;
        if (issuer == null) throw new IllegalArgumentException("the JWT provider " + name + " has no issuer");
        if (audiences.isEmpty()) {
            throw new IllegalArgumentException("the JWT provider " + name + " has no audiences: name those whose tokens"
                    + " count, or * for any");
        }
        if (audiences.contains(ANY_AUDIENCE) && audiences.size() > 1) {
            throw new IllegalArgumentException("the JWT provider " + name + " has the audience * and others");
        }
        if ((localJwks == null) == (remoteJwks == null)) {
            throw new IllegalArgumentException("the JWT provider " + name + " needs its keys from one place: local_jwks or"
                    + " remote_jwks");
        }
        if (remoteJwksCaFile != null && remoteJwks == null) {
            throw new IllegalArgumentException("the JWT provider " + name + " has a remote_jwks_ca_file and no remote_jwks");
        }
        if (forward && locations.stream().anyMatch(l -> l.kind() == Location.Kind.PARAMETER)) {
            throw new IllegalArgumentException("the JWT provider " + name + " cannot forward tokens from the query"
                    + " (forward, from_params): they are taken out of the URL before anything sees it");
        }
    }

    /**
     * Starts a provider.
     *
     * @param name its name in routes, logs, limits and stats: letters, digits, {@code -} and {@code _}
     * @return a builder
     * @throws IllegalArgumentException if the name is not one, or is {@code none} or {@code allow_missing}
     */
    public static Builder builder(String name) {
        return new Builder(name);
    }

    /**
     * A provider from its text, as {@code --jwt-provider} gives it: {@code <name>=} and its options
     * with white space between them, each {@code <option>:<value>}, a value with white space in
     * double quotes.
     *
     * <pre>{@code
     * corp=issuer:https://id.example.com audiences:api remote_jwks:https://id.example.com/jwks.json claim_to_headers:X-User=sub
     * }</pre>
     *
     * <p>The options have the names of the {@link Builder}'s methods as Envoy writes them: {@code
     * issuer}, {@code audiences} (after commas), {@code local_jwks} or {@code remote_jwks}, {@code
     * remote_jwks_ca_file}, {@code cache_duration_ms}, {@code max_stale_ms}, {@code algorithms} (after commas), {@code from_headers:<name>[=<prefix>]},
     * {@code from_params}, {@code from_cookies}, {@code forward}, {@code forward_payload_header},
     * {@code claim_to_headers:<header>=<claim>}, {@code clock_skew_seconds} and {@code
     * require_expiration}. The {@code from_} ones and {@code claim_to_headers} may be repeated.
     *
     * @param text the text
     * @return the provider
     * @throws IllegalArgumentException if it is not a provider's
     */
    public static JwtProvider parse(String text) {
        int equals = text.indexOf('=');
        if (equals < 0) throw new IllegalArgumentException("a JWT provider is <name>=<option>:<value> ...");
        Builder b = builder(text.substring(0, equals).strip());
        Set<String> given = new java.util.HashSet<>();
        try {
            for (ReverseRoutes.RouteText.Word w : new ReverseRoutes.RouteText(text.substring(equals + 1).strip()).words()) {
                String v = w.value();
                if (v == null) throw new IllegalArgumentException("\"" + w.raw() + "\" is not <option>:<value>");
                if (v.isEmpty()) throw new IllegalArgumentException(w.name() + " has no value");
                boolean repeats = w.name().startsWith("from_") || w.name().equals("claim_to_headers");
                if (!repeats && !given.add(w.name())) throw new IllegalArgumentException(w.name() + " is given twice");
                int is = v.indexOf('=');
                switch (w.name()) {
                    case "issuer" -> b.issuer(v);
                    case "audiences" -> b.audiences(v.split(",", -1));
                    case "algorithms" -> b.algorithms(v.split(",", -1));
                    case "local_jwks" -> b.localJwks(Path.of(v));
                    case "remote_jwks" -> b.remoteJwks(ProxyUtils.configuredUri("remote_jwks", v));
                    case "remote_jwks_ca_file" -> b.remoteJwksCaFile(Path.of(v));
                    case "max_stale_ms" -> b.maxStale(Duration.ofMillis(number(w.name(), v)));
                    case "cache_duration_ms" -> b.cacheDuration(Duration.ofMillis(number(w.name(), v)));
                    case "clock_skew_seconds" -> b.clockSkew(Duration.ofSeconds(number(w.name(), v)));
                    case "from_headers" -> b.fromHeader(is < 0 ? v : v.substring(0, is), is < 0 ? "" : v.substring(is + 1));
                    case "from_params" -> b.fromParameter(v);
                    case "from_cookies" -> b.fromCookie(v);
                    case "forward" -> b.forward(flag(w.name(), v));
                    case "require_expiration" -> b.requireExpiration(flag(w.name(), v));
                    case "forward_payload_header" -> b.forwardPayloadHeader(v);
                    case "claim_to_headers" -> {
                        if (is < 0) throw new IllegalArgumentException("claim_to_headers is <header>=<claim>");
                        b.claimToHeader(v.substring(0, is), v.substring(is + 1));
                    }
                    default -> throw new IllegalArgumentException("\"" + w.name() + "\" is not an option of a JWT provider");
                }
            }
            return b.build();
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("the JWT provider " + b.name + ": " + e.getMessage(), e);
        }
    }

    private static long number(String name, String value) {
        if (!value.matches("[0-9]{1,12}")) throw new IllegalArgumentException(name + " is a whole number: \"" + value + "\"");
        return Long.parseLong(value);
    }

    private static boolean flag(String name, String value) {
        if (!value.equals("true") && !value.equals("false")) {
            throw new IllegalArgumentException(name + " is true or false: \"" + value + "\"");
        }
        return value.equals("true");
    }

    /** {@return its name} */
    public String name() {
        return name;
    }

    /** {@return the {@code iss} its tokens have} */
    public String issuer() {
        return issuer;
    }

    /** {@return the audiences whose tokens count, or {@value #ANY_AUDIENCE} alone, unmodifiable} */
    public Set<String> audiences() {
        return audiences;
    }

    /** {@return the algorithms its tokens may be signed with} */
    public List<String> algorithms() {
        return algorithms;
    }

    /** {@return the file its keys are in; empty when they come from a URL} */
    public Optional<Path> localJwks() {
        return Optional.ofNullable(localJwks);
    }

    /** {@return the URL its keys are at; empty when they are in a file} */
    public Optional<URI> remoteJwks() {
        return Optional.ofNullable(remoteJwks);
    }

    /** {@return how long fetched keys are used before they are fetched again} */
    public Duration cacheDuration() {
        return cacheDuration;
    }

    /** {@return the certificate authorities the URL's server is trusted by; empty for the JDK's} */
    public Optional<Path> remoteJwksCaFile() {
        return Optional.ofNullable(remoteJwksCaFile);
    }

    /** {@return how much longer fetched keys are used when they cannot be fetched again} */
    public Duration maxStale() {
        return maxStale;
    }

    /** {@return where requests carry its tokens} */
    public List<Location> locations() {
        return locations;
    }

    /** {@return whether the server gets the token too} */
    public boolean forward() {
        return forward;
    }

    /** {@return the header field the server gets the token's claims in, as base64url; empty for none} */
    public Optional<String> forwardPayloadHeader() {
        return Optional.ofNullable(forwardPayloadHeader);
    }

    /** {@return the header fields the server gets claims in, and the claims' names} */
    public Map<String, String> claimToHeaders() {
        return claimToHeaders;
    }

    /** {@return how far the issuer's clock may be from the proxy's} */
    public Duration clockSkew() {
        return clockSkew;
    }

    /** {@return whether a token without {@code exp} is refused} */
    public boolean requireExpiration() {
        return requireExpiration;
    }

    /** Whether {@code o} is a provider with the same settings. */
    @Override
    public boolean equals(Object o) {
        return o instanceof JwtProvider other && parts().equals(other.parts());
    }

    @Override
    public int hashCode() {
        return parts().hashCode();
    }

    /** All there is to it. (Its text has lists that an entry with a comma reads the same in.) */
    private List<Object> parts() {
        return java.util.Arrays.asList(name, issuer, audiences, algorithms, localJwks, remoteJwks, remoteJwksCaFile, cacheDuration,
                maxStale, locations, forward, forwardPayloadHeader, claimToHeaders, clockSkew, requireExpiration);
    }

    /** {@return the provider's text, which {@link #parse} reads back} */
    @Override
    public String toString() {
        StringBuilder s = new StringBuilder(name).append("=issuer:").append(ReverseRoutes.RouteText.quoted(issuer));
        s.append(" audiences:").append(ReverseRoutes.RouteText.quoted(String.join(",", audiences)));
        if (localJwks != null) s.append(" local_jwks:").append(ReverseRoutes.RouteText.quoted(localJwks.toString()));
        else s.append(" remote_jwks:").append(remoteJwks);
        if (remoteJwksCaFile != null) s.append(" remote_jwks_ca_file:").append(ReverseRoutes.RouteText.quoted(remoteJwksCaFile.toString()));
        if (remoteJwks != null) {
            s.append(" cache_duration_ms:").append(cacheDuration.toMillis()).append(" max_stale_ms:").append(maxStale.toMillis());
        }
        s.append(" algorithms:").append(String.join(",", algorithms));
        for (Location l : locations) s.append(' ').append(l);
        s.append(" forward:").append(forward);
        if (forwardPayloadHeader != null) s.append(" forward_payload_header:").append(forwardPayloadHeader);
        claimToHeaders.forEach((h, c) -> s.append(" claim_to_headers:").append(ReverseRoutes.RouteText.quoted(h + "=" + c)));
        return s.append(" clock_skew_seconds:").append(clockSkew.toSeconds()).append(" require_expiration:")
                .append(requireExpiration).toString();
    }

    /** Builds a {@link JwtProvider}. */
    public static final class Builder {
        private final String name;
        private String issuer;
        private final Set<String> audiences = new java.util.LinkedHashSet<>();
        private List<String> algorithms = ALGORITHMS;
        private Path localJwks;
        private URI remoteJwks;
        private Path remoteJwksCaFile;
        private Duration cacheDuration = Duration.ofMinutes(10);
        private Duration maxStale = Duration.ofHours(24);
        private final List<Location> locations = new ArrayList<>();
        private boolean forward;
        private String forwardPayloadHeader;
        private final Map<String, String> claimToHeaders = new LinkedHashMap<>();
        private final Set<String> headers = new TreeSet<>();
        private Duration clockSkew = Duration.ofSeconds(60);
        private boolean requireExpiration = true;

        private Builder(String name) {
            if (!IdentityText.PROVIDER.matcher(Objects.requireNonNull(name, "name")).matches()
                    || Set.of("none", "allow_missing").contains(name.toLowerCase(Locale.ROOT))) {
                throw new IllegalArgumentException("a JWT provider's name is up to 64 letters, digits, - and _, and not"
                        + " none or allow_missing");
            }
            this.name = name;
        }

        /**
         * The issuer. Required.
         *
         * @param issuer what tokens have as {@code iss}, exactly
         * @return this builder
         */
        public Builder issuer(String issuer) {
            if (issuer.isBlank()) throw new IllegalArgumentException("a JWT provider's issuer is empty");
            this.issuer = issuer;
            return this;
        }

        /**
         * The audiences: a token counts if its {@code aud} has one of them, exactly. Required.
         *
         * @param audiences the audiences, or {@value JwtProvider#ANY_AUDIENCE} alone for any and none
         * @return this builder
         */
        public Builder audiences(String... audiences) {
            for (String a : audiences) {
                if (a.isBlank()) throw new IllegalArgumentException("a JWT provider's audience is empty");
                this.audiences.add(a);
            }
            return this;
        }

        /**
         * The algorithms tokens may be signed with. Default: all of {@link JwtProvider#ALGORITHMS}.
         *
         * @param algorithms some of them
         * @return this builder
         * @throws IllegalArgumentException for another, such as {@code none} or {@code HS256}
         */
        public Builder algorithms(String... algorithms) {
            for (String a : algorithms) {
                if (!ALGORITHMS.contains(a)) {
                    throw new IllegalArgumentException("not an algorithm for JWT (expected some of "
                            + String.join(", ", ALGORITHMS) + "): \"" + a + "\"");
                }
            }
            if (algorithms.length == 0) throw new IllegalArgumentException("no algorithms");
            this.algorithms = List.of(algorithms).stream().distinct().toList();
            return this;
        }

        /**
         * The keys, from a file with a JSON Web Key Set (RFC 7517), read when the proxy starts.
         *
         * @param file the file
         * @return this builder
         */
        public Builder localJwks(Path file) {
            this.localJwks = Objects.requireNonNull(file, "file");
            return this;
        }

        /**
         * The keys, from a URL with a JSON Web Key Set, fetched when the proxy starts and then
         * every {@link #cacheDuration}. Its server is the operator's choice, as a cluster's are:
         * it may be internal. Its certificate is checked by the JDK's trust store, or by {@link
         * #remoteJwksCaFile}, whatever the proxy trusts servers by.
         *
         * @param url an {@code https} URL
         * @return this builder
         * @throws IllegalArgumentException if it is none, or has user information or a fragment
         */
        public Builder remoteJwks(URI url) {
            if (!"https".equalsIgnoreCase(url.getScheme()) || url.getHost() == null || url.getRawUserInfo() != null
                    || url.getRawFragment() != null) {
                throw new IllegalArgumentException("remote_jwks is an https URL without user information or a fragment: "
                        + ProxyUtils.withoutSecrets(url.toString()));
            }
            this.remoteJwks = url;
            return this;
        }

        /**
         * The certificate authorities the server of {@link #remoteJwks} is trusted by, in place of
         * the JDK's: for one with a private CA. Read when the proxy starts.
         *
         * @param file a file with certificates, PEM or DER
         * @return this builder
         */
        public Builder remoteJwksCaFile(Path file) {
            this.remoteJwksCaFile = Objects.requireNonNull(file, "file");
            return this;
        }

        /**
         * How much longer than {@link #cacheDuration} fetched keys are used when they cannot be
         * fetched again. Default: 24 hours. After that there are none, and the provider's tokens are
         * refused until a fetch succeeds: the issuer may have withdrawn a key meanwhile.
         *
         * @param duration 0 to 30 days
         * @return this builder
         */
        public Builder maxStale(Duration duration) {
            if (duration.isNegative() || duration.compareTo(Duration.ofDays(30)) > 0) {
                throw new IllegalArgumentException("max_stale_ms is 0 to 2592000000: " + duration.toMillis());
            }
            this.maxStale = duration;
            return this;
        }

        /**
         * How long fetched keys are used before they are fetched again. Default: 10 minutes. Keys
         * stay in use while that fails, for {@link #maxStale}.
         *
         * @param duration 1 second to 30 days
         * @return this builder
         */
        public Builder cacheDuration(Duration duration) {
            if (duration.compareTo(Duration.ofSeconds(1)) < 0 || duration.compareTo(Duration.ofDays(30)) > 0) {
                throw new IllegalArgumentException("cache_duration_ms is 1000 to 2592000000: " + duration.toMillis());
            }
            this.cacheDuration = duration;
            return this;
        }

        /**
         * A header field that carries tokens. Without any place given, it is {@code Authorization}
         * after {@code Bearer} and a space.
         *
         * @param name the field's name
         * @param prefix what stands before the token, in any case; empty for nothing
         * @return this builder
         */
        public Builder fromHeader(String name, String prefix) {
            return from(new Location(Location.Kind.HEADER, name, prefix));
        }

        /**
         * A query parameter that carries tokens. It is taken out of every request's URL as the
         * request arrives, whichever route it takes, so that no log, trace, filter or server gets
         * it. Prefer a header field: browsers and clients keep URLs.
         *
         * @param name the parameter's name, as it stands in the URL
         * @return this builder
         */
        public Builder fromParameter(String name) {
            return from(new Location(Location.Kind.PARAMETER, name, ""));
        }

        /**
         * A cookie that carries tokens.
         *
         * @param name the cookie's name
         * @return this builder
         */
        public Builder fromCookie(String name) {
            return from(new Location(Location.Kind.COOKIE, name, ""));
        }

        private Builder from(Location l) {
            if (locations.stream().anyMatch(o -> o.kind() == l.kind() && (l.kind() == Location.Kind.HEADER
                    ? o.name().equalsIgnoreCase(l.name()) : o.name().equals(l.name())))) {
                throw new IllegalArgumentException("a JWT provider's " + l + " is given twice");
            }
            locations.add(l);
            return this;
        }

        /**
         * Whether the server gets the token too, where the client sent it. Default: no; it is taken
         * out before any filter sees the request. Only the token that let the request in goes on: one
         * of another provider of the route's rule, or one with a CORS preflight, is not checked and
         * is taken out.
         *
         * @param forward whether it does
         * @return this builder
         */
        public Builder forward(boolean forward) {
            this.forward = forward;
            return this;
        }

        /**
         * A header field in which the server gets the token's claims: the payload, as base64url
         * without padding, as the token has it. A client's own field of the name never goes on.
         *
         * @param header the field's name
         * @return this builder
         */
        public Builder forwardPayloadHeader(String header) {
            this.forwardPayloadHeader = written(header);
            return this;
        }

        /**
         * A header field in which the server gets a claim. A string goes as it is, in UTF-8, a
         * number or boolean as JSON has it, and a list or object as base64 of its JSON. A token
         * whose claim cannot be such a field's value whole is refused. A client's own field of the
         * name never goes on.
         *
         * @param header the field's name
         * @param claim the claim's name, as {@link VerifiedIdentity#claim} takes it
         * @return this builder
         */
        public Builder claimToHeader(String header, String claim) {
            new VerifiedIdentity("x", null, Map.of()).claim(claim);
            claimToHeaders.put(written(header), claim);
            return this;
        }

        private String written(String header) {
            ReverseRoutes.HeaderValue.checkName(header);
            // (Servers that make variables of fields take one for the other.)
            if (!headers.add(header.toLowerCase(Locale.ROOT).replace('_', '-'))) {
                throw new IllegalArgumentException("a JWT provider writes the header " + header + " twice");
            }
            // (Those that say who the client is, or where it asked, are others' to write.)
            if (Set.of("authorization", "cookie", "forwarded", "x-forwarded-for", "x-forwarded-proto", "x-forwarded-host",
                    "x-forwarded-port", "x-forwarded-client-cert", "x-real-ip", "x-envoy-original-path", "via")
                    .contains(header.toLowerCase(Locale.ROOT).replace('_', '-'))) {
                throw new IllegalArgumentException("a JWT provider cannot write the header " + header);
            }
            return header;
        }

        /**
         * How far the issuer's clock may be from the proxy's, for {@code exp} and {@code
         * nbf}. Default: 60 seconds.
         *
         * @param skew 0 to 1 hour, in whole seconds
         * @return this builder
         */
        public Builder clockSkew(Duration skew) {
            if (skew.isNegative() || skew.compareTo(Duration.ofHours(1)) > 0 || skew.getNano() != 0) {
                throw new IllegalArgumentException("clock_skew_seconds is 0 to 3600");
            }
            this.clockSkew = skew;
            return this;
        }

        /**
         * Whether a token must have {@code exp}. Default: yes, as one without it never ends.
         *
         * @param require whether it must
         * @return this builder
         */
        public Builder requireExpiration(boolean require) {
            this.requireExpiration = require;
            return this;
        }

        /**
         * Builds the provider.
         *
         * @return the provider
         * @throws IllegalArgumentException if the issuer, the audiences or the keys are missing, or
         *     options do not go together
         */
        public JwtProvider build() {
            return new JwtProvider(this);
        }
    }
}
