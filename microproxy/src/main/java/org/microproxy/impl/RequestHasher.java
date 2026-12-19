package org.microproxy.impl;

import java.net.InetSocketAddress;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.ThreadLocalRandom;
import java.util.function.LongSupplier;
import java.util.function.Supplier;
import org.microproxy.ReverseRoutes.HashPolicy;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpRequest;

/**
 * Evaluates a route's ordered {@link HashPolicy} list against a request to produce the 64-bit hash
 * for a {@code RING_HASH} or {@code MAGLEV} cluster and any {@code Set-Cookie} headers generated
 * for sticky-session cookies.
 *
 * <p>Generated sticky-session cookies carry a random 128-bit value (32 lowercase hex characters)
 * from {@link SecureRandom} rather than anything derived from an upstream address.
 *
 * <p>Stateless and thread-safe.
 */
final class RequestHasher {

    /** Small fixed pool of CSPRNG instances to avoid lock contention or virtual-thread leaks. */
    private static final SecureRandom[] RNGS = new SecureRandom[8];
    private static final HexFormat HEX = HexFormat.of();

    static {
        for (int i = 0; i < RNGS.length; i++) RNGS[i] = new SecureRandom();
    }

    /** Result of evaluating hash policies for one request. */
    record Result(long hash, List<String> setCookies) {}

    private RequestHasher() {}

    /** Evaluates {@code policies} for {@code request} using the default CSPRNG and random fallback. */
    static Result evaluate(List<HashPolicy> policies, HttpRequest request, InetSocketAddress clientAddress,
            LongSupplier fallbackHash) {
        return evaluate(policies, request, clientAddress, fallbackHash, RequestHasher::randomCookieValue);
    }

    /** Evaluates {@code policies} with injectable fallback hash and cookie value generator (for tests). */
    static Result evaluate(List<HashPolicy> policies, HttpRequest request, InetSocketAddress clientAddress,
            LongSupplier fallbackHash, Supplier<String> cookieGenerator) {
        if (policies.isEmpty()) {
            return new Result(fallbackHash.getAsLong(), List.of());
        }
        boolean hasHash = false;
        long hash = 0L;
        List<String> setCookies = null;
        for (HashPolicy policy : policies) {
            Long contributed = null;
            switch (policy) {
                case HashPolicy.Header h -> {
                    String value = extractHeader(request, h.name());
                    if (value != null) contributed = XxHash64.hash(value);
                }
                case HashPolicy.Cookie c -> {
                    String value = extractCookie(request, c.name());
                    if (value == null && c.ttl() != null) {
                        value = cookieGenerator.get();
                        if (setCookies == null) setCookies = new ArrayList<>(1);
                        setCookies.add(formatSetCookie(c, value));
                    }
                    if (value != null) contributed = XxHash64.hash(value);
                }
                case HashPolicy.SourceIp s -> {
                    String ip = extractClientIp(clientAddress);
                    if (ip != null) contributed = XxHash64.hash(ip);
                }
                case HashPolicy.QueryParameter q -> {
                    String value = extractQueryParameter(request.uri(), q.name());
                    if (value != null) contributed = XxHash64.hash(value);
                }
            }
            if (contributed != null) {
                hash = hasHash ? (Long.rotateLeft(hash, 1) ^ contributed) : contributed;
                hasHash = true;
            }
            if (policy.terminal() && hasHash) {
                break;
            }
        }
        return new Result(hasHash ? hash : fallbackHash.getAsLong(),
                setCookies == null ? List.of() : List.copyOf(setCookies));
    }

    /** {@return a random 128-bit value formatted as 32 lowercase hex characters} */
    static String randomCookieValue() {
        byte[] bytes = new byte[16];
        RNGS[ThreadLocalRandom.current().nextInt(RNGS.length)].nextBytes(bytes);
        return HEX.formatHex(bytes);
    }

    /** Formats a {@code Set-Cookie} header value for a generated sticky-session cookie. */
    static String formatSetCookie(HashPolicy.Cookie policy, String value) {
        StringBuilder sb = new StringBuilder(policy.name()).append('=').append(value);
        long seconds = policy.ttl().toSeconds();
        if (seconds > 0) sb.append("; Max-Age=").append(seconds);
        if (policy.path() != null) sb.append("; Path=").append(policy.path());
        sb.append("; HttpOnly");
        return sb.toString();
    }

    private static String extractHeader(HttpRequest request, String name) {
        List<String> values = request.headers().getAll(name);
        if (values.isEmpty()) return null;
        return values.size() == 1 ? values.getFirst() : String.join(",", values);
    }

    /**
     * Extracts the first non-empty cookie value with exact name {@code name} across all {@code
     * Cookie} headers (HTTP/2 and HTTP/3 may split cookies across multiple header fields).
     */
    static String extractCookie(HttpRequest request, String name) {
        for (String header : request.headers().getAll(HttpHeaderNames.COOKIE)) {
            int len = header.length();
            int start = 0;
            while (start < len) {
                int semi = header.indexOf(';', start);
                int end = semi < 0 ? len : semi;
                int eq = header.indexOf('=', start);
                if (eq >= 0 && eq < end) {
                    int nStart = skipOws(header, start, eq);
                    int nEnd = trimOws(header, nStart, eq);
                    if (nEnd - nStart == name.length() && header.regionMatches(nStart, name, 0, name.length())) {
                        int vStart = skipOws(header, eq + 1, end);
                        int vEnd = trimOws(header, vStart, end);
                        if (vEnd - vStart >= 2 && header.charAt(vStart) == '"' && header.charAt(vEnd - 1) == '"') {
                            vStart++;
                            vEnd--;
                        }
                        if (vEnd > vStart) return header.substring(vStart, vEnd);
                    }
                }
                start = semi < 0 ? len : semi + 1;
            }
        }
        return null;
    }

    private static int skipOws(String s, int from, int to) {
        while (from < to && (s.charAt(from) == ' ' || s.charAt(from) == '\t')) from++;
        return from;
    }

    private static int trimOws(String s, int from, int to) {
        while (to > from && (s.charAt(to - 1) == ' ' || s.charAt(to - 1) == '\t')) to--;
        return to;
    }

    /** Extracts the client IP without port or IPv6 scope ID. */
    static String extractClientIp(InetSocketAddress address) {
        if (address == null) return null;
        if (address.getAddress() != null) {
            String host = address.getAddress().getHostAddress();
            int pct = host.indexOf('%');
            return pct < 0 ? host : host.substring(0, pct);
        }
        return address.getHostString();
    }

    /** Extracts the first value of query parameter {@code name} from {@code uri}, or null if absent. */
    static String extractQueryParameter(String uri, String name) {
        if (uri == null) return null;
        int q = uri.indexOf('?');
        if (q < 0) return null;
        int hash = uri.indexOf('#', q + 1);
        int limit = hash < 0 ? uri.length() : hash;
        int start = q + 1;
        while (start < limit) {
            int amp = uri.indexOf('&', start);
            int end = (amp < 0 || amp > limit) ? limit : amp;
            if (end > start) {
                int eq = uri.indexOf('=', start);
                int nameEnd = (eq < 0 || eq >= end) ? end : eq;
                if (nameEnd - start == name.length() && uri.regionMatches(start, name, 0, name.length())) {
                    return nameEnd == end ? "" : uri.substring(nameEnd + 1, end);
                }
            }
            start = (amp < 0 || amp >= limit) ? limit : amp + 1;
        }
        return null;
    }
}
