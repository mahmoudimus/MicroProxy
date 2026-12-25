package org.microproxy.impl;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import org.microproxy.FlowContext;
import org.microproxy.VerifiedIdentity;

/**
 * The names of a verified identity's claims, and their text, for logs, limits and header fields.
 *
 * <p>Public for {@link VerifiedIdentity} and the filters; not an API.
 */
public final class IdentityText {

    /** What names a provider: nothing that divides it from a claim, a subject or another provider. */
    public static final Pattern PROVIDER = Pattern.compile("[A-Za-z0-9_-]{1,64}");

    private IdentityText() {}

    /** The members that lead to the claim {@code name} ({@link VerifiedIdentity#claim}). */
    static List<String> members(String name) {
        List<String> members = new ArrayList<>();
        if (!name.startsWith("/")) {
            for (String m : name.split("\\.", -1)) members.add(m);
        } else {
            for (String m : name.substring(1).split("/", -1)) {
                if (m.replace("~0", "").replace("~1", "").indexOf('~') >= 0) {
                    throw new IllegalArgumentException("a ~ in a claim's pointer is ~0, and a / is ~1: " + name);
                }
                members.add(m.replace("~1", "/").replace("~0", "~"));
            }
        }
        if (members.contains("")) throw new IllegalArgumentException("a claim's name has an empty part: \"" + name + "\"");
        return List.copyOf(members);
    }

    /** The claim {@code name} of {@code claims}; null for none. */
    public static Object find(Map<String, Object> claims, String name) {
        return find(claims, members(name));
    }

    static Object find(Map<String, Object> claims, List<String> members) {
        Object at = claims;
        for (String m : members) {
            if (!(at instanceof Map<?, ?> map)) return null;
            at = map.get(m);
        }
        return at;
    }

    /** The text of a claim's value ({@link VerifiedIdentity#claimText}). */
    public static String of(Object value) {
        return value instanceof String s ? s : StrictJson.write(value);
    }

    /**
     * What {@code <provider>.<claim>} reads, as access logs and limits have it.
     *
     * @param provider the provider's name: another one's identity has no such claim
     * @param claim the claim's name
     */
    public record Reference(String provider, String claim) {

        /** Reads {@code text}, {@code corp.sub} or {@code corp./https:~1~1example.com~1id}. */
        public static Reference parse(String text) {
            int dot = text.indexOf('.');
            if (dot < 0 || !PROVIDER.matcher(text.substring(0, dot)).matches()) {
                throw new IllegalArgumentException("a verified claim is <provider>.<claim>: \"" + text + "\"");
            }
            String claim = text.substring(dot + 1);
            members(claim);
            return new Reference(text.substring(0, dot), claim);
        }

        private Object value(FlowContext flow) {
            return flow.verifiedIdentity().filter(i -> i.provider().equals(provider)).flatMap(i -> i.claim(claim))
                    .orElse(null);
        }

        /** The claim's text; null when the request has none from this provider. */
        public String text(FlowContext flow) {
            Object value = value(flow);
            return value == null ? null : of(value);
        }

        /**
         * The key of a limit by this claim: no two values have the same, nor has one a key of
         * another kind (a client's address, say). Null when the request has none.
         */
        public String key(FlowContext flow) {
            Object value = value(flow);
            if (value == null) return null;
            return "jwt:" + this + (value instanceof String ? "=" : ":") + of(value);
        }

        @Override
        public String toString() {
            return provider + "." + claim;
        }
    }
}
