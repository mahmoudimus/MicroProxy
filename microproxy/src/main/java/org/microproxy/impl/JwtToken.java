package org.microproxy.impl;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Map;

/**
 * A JSON Web Token in the compact form of a signed one (RFC 7515 section 7.1), read but not yet
 * believed: {@link JwtVerifier} says whether it is genuine.
 *
 * @param alg the header's {@code alg}
 * @param kid the header's {@code kid}; null for none
 * @param claims the payload
 * @param payload the payload as the token has it
 * @param signed what the signature is of
 * @param signature the signature
 */
record JwtToken(String alg, String kid, Map<String, Object> claims, String payload, byte[] signed, byte[] signature) {

    /** The longest token, in characters. */
    static final int MAX_LENGTH = 16 * 1024;

    /** Why a token does not let a request through; the texts are Envoy's where it has the reason. */
    enum Status {
        OK("OK", 200),
        MISSING("Jwt is missing", 401),
        SEVERAL("More than one Jwt in the request", 400),
        BAD_FORMAT("Jwt is not in the form of Header.Payload.Signature with two dots and 3 sections", 401),
        BAD_HEADER("Jwt header is an invalid JSON", 401),
        BAD_ALG("Jwt header [alg] is not supported", 401),
        CRITICAL("Jwt header [crit] is not supported", 401),
        BAD_PAYLOAD("Jwt payload is an invalid JSON", 401),
        BAD_CLAIM("Jwt has an invalid claim", 401),
        UNKNOWN_ISSUER("Jwt issuer is not configured", 401),
        NO_EXPIRATION("Jwt has no expiration", 401),
        EXPIRED("Jwt is expired", 401),
        NOT_YET_VALID("Jwt not yet valid", 401),
        AUDIENCE("Audiences in Jwt are not allowed", 403),
        NO_KEY("Jwks doesn't have key to match kid or alg from Jwt", 401),
        NO_KEYS("Jwks remote fetch is failed", 401),
        NOT_GENUINE("Jwt verification fails", 401),
        TOO_MANY("Too many invalid Jwts", 429);

        final String text;
        final int code;

        Status(String text, int code) {
            this.text = text;
            this.code = code;
        }
    }

    /** A token that is refused, and why. */
    static final class Refused extends Exception {
        private static final long serialVersionUID = 1L;
        final transient Status status;

        Refused(Status status) {
            super(status.text, null, false, false);
            this.status = status;
        }
    }

    /** Reads {@code token}, of at most {@link #MAX_LENGTH} characters. */
    static JwtToken parse(String token) throws Refused {
        int first = token.indexOf('.');
        int second = token.indexOf('.', first + 1);
        if (first <= 0 || second < 0 || token.indexOf('.', second + 1) >= 0) {
            throw new Refused(Status.BAD_FORMAT);
        }
        String payload = token.substring(first + 1, second);
        byte[] head;
        byte[] body;
        byte[] signature;
        try {
            head = decode(token.substring(0, first));
            body = decode(payload);
            signature = decode(token.substring(second + 1));
        } catch (IllegalArgumentException e) {
            throw new Refused(Status.BAD_FORMAT);
        }
        Map<String, Object> header = object(head, Status.BAD_HEADER);
        // (What a critical field asks for would have to be understood: none is.)
        if (header.containsKey("crit")) throw new Refused(Status.CRITICAL);
        if (!(header.get("alg") instanceof String alg)) throw new Refused(Status.BAD_ALG);
        Object kid = header.get("kid");
        if (kid != null && !(kid instanceof String)) throw new Refused(Status.BAD_HEADER);
        Map<String, Object> claims = object(body, Status.BAD_PAYLOAD);
        return new JwtToken(alg, (String) kid, claims, payload,
                token.substring(0, second).getBytes(StandardCharsets.US_ASCII), signature);
    }

    private static Map<String, Object> object(byte[] json, Status otherwise) throws Refused {
        try {
            return StrictJson.object(json);
        } catch (IllegalArgumentException e) {
            throw new Refused(otherwise);
        }
    }

    /**
     * The bytes {@code base64url} stands for (RFC 7515 section 2): without padding, and the one
     * spelling of them.
     *
     * @throws IllegalArgumentException if it is none
     */
    static byte[] decode(String base64url) {
        byte[] bytes = Base64.getUrlDecoder().decode(base64url);
        // (The JDK's takes padding, and bits left over that no byte has.)
        if (!Base64.getUrlEncoder().withoutPadding().encodeToString(bytes).equals(base64url)) {
            throw new IllegalArgumentException("not base64url");
        }
        return bytes;
    }

    String issuer() {
        return claims.get("iss") instanceof String iss ? iss : null;
    }

    /** The {@code sub}; null for none. */
    String subject() throws Refused {
        Object sub = claims.get("sub");
        if (sub == null) return null;
        // (Nor one that could end a line where it is written.)
        if (!(sub instanceof String s) || s.chars().anyMatch(JwtToken::breaks)) throw new Refused(Status.BAD_CLAIM);
        return s;
    }

    private static boolean breaks(int c) {
        return Character.isISOControl(c) || c == 0x2028 || c == 0x2029;
    }

    /** Checks {@code exp} and {@code nbf} at {@code now}, in seconds since 1970. ({@code iat} forbids nothing.) */
    void checkTimes(double now, Duration skew, boolean requireExpiration) throws Refused {
        double exp = time("exp");
        double nbf = time("nbf");
        if (Double.isNaN(exp) && requireExpiration) throw new Refused(Status.NO_EXPIRATION);
        // (A comparison with NaN, for none, is false.)
        if (now >= exp + skew.toSeconds()) throw new Refused(Status.EXPIRED);
        if (now + skew.toSeconds() < nbf) throw new Refused(Status.NOT_YET_VALID);
    }

    private double time(String claim) throws Refused {
        Object value = claims.get(claim);
        if (value == null) return Double.NaN;
        double seconds = value instanceof BigInteger i ? i.doubleValue() : value instanceof BigDecimal d ? d.doubleValue() : -1;
        if (seconds < 0 || Double.isInfinite(seconds)) throw new Refused(Status.BAD_CLAIM);
        return seconds;
    }

    /** Whether the token is for one of {@code audiences}. */
    boolean isFor(java.util.Set<String> audiences) throws Refused {
        Object aud = claims.get("aud");
        List<?> named = aud == null ? List.of() : aud instanceof List<?> l ? l : List.of(aud);
        if (!named.stream().allMatch(String.class::isInstance)) throw new Refused(Status.BAD_CLAIM);
        return audiences.contains(org.microproxy.JwtProvider.ANY_AUDIENCE) || named.stream().anyMatch(audiences::contains);
    }

    /** (Neither a token nor a claim is shown.) */
    @Override
    public String toString() {
        return "JwtToken";
    }
}
