package org.microproxy.impl;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import org.microproxy.HashPolicy;
import org.microproxy.http.HttpRequest;

/**
 * A request's hash by its route's {@link HashPolicy policies}, as Envoy computes it ({@code
 * HashPolicyImpl::generateHash} in its {@code source/common/http/hash_policy.cc}): each policy that
 * finds its value hashes it ({@link Xxh64}, seed 0), and the hash so far is rotated left by one and
 * XORed with it; once there is a hash, a terminal policy ends the list, whether or not it found a
 * value itself. An empty value is none, as there.
 *
 * @param hash the hash, when {@code present}
 * @param present whether any policy found a value
 * @param setCookie the {@code Set-Cookie} value the response gives, for a cookie a policy made;
 *     null for none
 */
record RequestHash(long hash, boolean present, String setCookie) {

    static final RequestHash NONE = new RequestHash(0, false, null);

    private static final SecureRandom RANDOM = new SecureRandom();

    /**
     * Hashes {@code request} by {@code policies}.
     *
     * @param client the client's address as the proxy takes it (its trusted proxies, the PROXY
     *     protocol), or null if not known
     * @param tls whether the client uses https, to the proxy or to a trusted hop before it: a cookie made then is {@code Secure}
     */
    static RequestHash of(List<HashPolicy> policies, HttpRequest request, InetSocketAddress client, boolean tls) {
        if (policies.isEmpty()) return NONE;
        long hash = 0;
        boolean present = false;
        String setCookie = null;
        for (HashPolicy p : policies) {
            String value = switch (p.kind()) {
                case HEADER -> header(request, p.name().orElseThrow());
                case COOKIE -> cookie(request, p.name().orElseThrow());
                case SOURCE_IP -> client == null || client.getAddress() == null ? null
                        : client.getAddress().getHostAddress();
                case QUERY_PARAMETER -> queryParameter(request.uri(), p.name().orElseThrow());
            };
            if (value == null && p.kind() == HashPolicy.Kind.COOKIE && p.cookieTtl().isPresent() && setCookie == null) {
                // (128 random bits: the same member for as long as the client keeps it.)
                byte[] bits = new byte[16];
                RANDOM.nextBytes(bits);
                value = Base64.getUrlEncoder().withoutPadding().encodeToString(bits);
                setCookie = p.name().orElseThrow() + "=" + value + "; Max-Age=" + p.cookieTtl().get().toSeconds()
                        + "; Path=" + p.cookiePath().orElse("/") + "; HttpOnly" + (tls ? "; Secure" : "");
            }
            if (value != null) {
                long h = Xxh64.hash(value.getBytes(StandardCharsets.UTF_8), 0);
                hash = present ? Long.rotateLeft(hash, 1) ^ h : h;
                present = true;
            }
            // (Envoy's: "if the policy is a terminal policy and a hash has been generated, ignore the
            // rest", the hash this policy's value made or one before it did.)
            if (p.terminal() && present) break;
        }
        return present || setCookie != null ? new RequestHash(hash, present, setCookie) : NONE;
    }

    /** All the header's values, sorted and joined, as Envoy hashes them; null without the header. */
    private static String header(HttpRequest request, String name) {
        List<String> values = new ArrayList<>(request.headers().getAll(name));
        if (values.isEmpty()) return null;
        if (values.size() == 1) return values.getFirst();
        Collections.sort(values);
        return String.join("", values);
    }

    /**
     * Whether a response's {@code Set-Cookie} values set the cookie {@code name}: then a cookie a
     * policy made is not set too, the server's own being the one the client keeps.
     */
    static boolean sets(List<String> setCookies, String name) {
        for (String value : setCookies) {
            int eq = value.indexOf('=');
            if (eq > 0 && value.substring(0, eq).strip().equals(name)) return true;
        }
        return false;
    }

    /** The name of the cookie {@code setCookie} (a {@code Set-Cookie} value a policy made) sets. */
    static String name(String setCookie) {
        return setCookie.substring(0, setCookie.indexOf('='));
    }

    /**
     * The cookie's value in the request's {@code Cookie} headers (the first that is not empty, if
     * several); null without one. (An empty cookie is none, as in Envoy: a request with only that is
     * given another.)
     */
    static String cookie(HttpRequest request, String name) {
        for (String header : request.headers().getAll("Cookie")) {
            for (String pair : header.split(";")) {
                int eq = pair.indexOf('=');
                if (eq < 0) continue;
                if (pair.substring(0, eq).strip().equals(name)) {
                    String value = pair.substring(eq + 1).strip();
                    if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) {
                        value = value.substring(1, value.length() - 1);
                    }
                    if (!value.isEmpty()) return value;
                }
            }
        }
        return null;
    }

    /** The parameter's first value in {@code uri}'s query, as it is there (not decoded); null without it. */
    static String queryParameter(String uri, String name) {
        int q = uri.indexOf('?');
        if (q < 0) return null;
        int end = uri.indexOf('#', q);
        String query = uri.substring(q + 1, end < 0 ? uri.length() : end);
        for (String pair : query.split("&")) {
            int eq = pair.indexOf('=');
            String key = eq < 0 ? pair : pair.substring(0, eq);
            if (key.equals(name)) return eq < 0 ? "" : pair.substring(eq + 1);
        }
        return null;
    }
}
