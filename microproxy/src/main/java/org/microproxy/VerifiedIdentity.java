package org.microproxy;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import org.microproxy.impl.IdentityText;

/**
 * Who sent a request, as a token says that the proxy verified ({@link JwtProvider}): what
 * filters, scripts, limits and access logs read ({@link FlowContext#verifiedIdentity()}). Only the
 * proxy gives a request one, and it is that request's: another one on the same connection has its
 * own, or none.
 *
 * <p>Two providers may use one subject for different people. {@link #id()} tells them apart, {@link
 * #subject()} alone does not.
 *
 * <p>Immutable and thread-safe. {@link #toString()} shows no claim.
 */
public final class VerifiedIdentity {
    private final String provider;
    private final String subject;
    private final Map<String, Object> claims;

    /**
     * An identity. One made outside the proxy is no request's: this is for tests of filters.
     *
     * @param provider the provider's name ({@link JwtProvider#name()})
     * @param subject who it is there; null for none
     * @param claims all that is said of them: strings, {@link Boolean}s, {@link BigInteger}s, {@link
     *     BigDecimal}s, lists and maps of them
     */
    public VerifiedIdentity(String provider, String subject, Map<String, ?> claims) {
        this.provider = Objects.requireNonNull(provider, "provider");
        this.subject = subject;
        this.claims = frozen(claims);
    }

    private static Map<String, Object> frozen(Map<?, ?> map) {
        Map<String, Object> copy = new LinkedHashMap<>();
        map.forEach((k, v) -> copy.put((String) k, frozen(v)));
        return Collections.unmodifiableMap(copy);
    }

    private static Object frozen(Object value) {
        if (value instanceof Map<?, ?> m) return frozen(m);
        if (!(value instanceof List<?> l)) return value;
        List<Object> copy = new ArrayList<>(l.size());
        for (Object e : l) copy.add(frozen(e));
        return Collections.unmodifiableList(copy);
    }

    /** {@return the name of the provider that vouches for it} */
    public String provider() {
        return provider;
    }

    /** {@return who it is at that provider, a token's {@code sub}; empty for none} */
    public Optional<String> subject() {
        return Optional.ofNullable(subject);
    }

    /**
     * {@return who it is among all providers' identities: {@code <provider>/<subject>}; empty for a
     * token without a subject. A provider's name has no {@code /} in it.}
     */
    public Optional<String> id() {
        return subject().map(s -> provider + "/" + s);
    }

    /** {@return all the token's claims, unmodifiable, with whole numbers as {@link BigInteger}s and others as {@link BigDecimal}s} */
    public Map<String, Object> claims() {
        return claims;
    }

    /**
     * One claim. A name such as {@code sub} is a member of the token, and {@code realm.role} the
     * member {@code role} of the member {@code realm}. A name that starts with a slash is a JSON
     * Pointer (RFC 6901), for members with dots or slashes in their names: {@code
     * /https:~1~1example.com~1roles} is {@code https://example.com/roles}.
     *
     * @param name the claim's name
     * @return its value, as in {@link #claims()}; empty when the token has none, or a null
     */
    public Optional<Object> claim(String name) {
        return Optional.ofNullable(IdentityText.find(claims, name));
    }

    /**
     * One claim as text: a string as it is, a number or boolean as JSON has it, a list or an
     * object as JSON without white space.
     *
     * @param name the claim's name, as {@link #claim} takes it
     * @return the text; empty when the token has no such claim
     */
    public Optional<String> claimText(String name) {
        return claim(name).map(IdentityText::of);
    }

    @Override
    public String toString() {
        return "VerifiedIdentity[provider=" + provider + "]";
    }
}
