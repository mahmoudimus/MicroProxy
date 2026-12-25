package org.microproxy.impl;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.List;

/**
 * Derives the address of the original client from {@code X-Forwarded-For} or {@code Forwarded}
 * (RFC 7239), trusting only the hops the operator names ({@code --trusted-proxies}).
 *
 * <p>The address that connected is the last hop. If it is not trusted, no header is read: whatever
 * it sent is the client's own claim. If it is trusted, its header lists the addresses the hops
 * before it saw, and the walk goes from the right: each address a trusted hop vouches for becomes
 * the candidate, and the first one that is not itself trusted is the client (the right-most
 * untrusted address). The walk never takes an address from further left than that, so a client
 * cannot put a forged one in front. When every address is trusted, the left-most is the client.
 * An entry that cannot be read (malformed, {@code unknown}, an obfuscated identifier, empty) ends
 * the walk at the hop that vouched for it: that hop is the answer, as the nearest address that can
 * be vouched for.
 *
 * <p>Values are parsed strictly and never looked up: dotted-decimal IPv4 without leading zeros, IPv6
 * in the standard text forms, an optional port; nothing else becomes an address.
 */
final class ClientAddresses {

    /** The header the trusted hops write ({@code --trusted-proxy-header}). */
    enum Header {
        /** {@code X-Forwarded-For}. */
        X_FORWARDED_FOR,
        /** {@code Forwarded} (RFC 7239). */
        FORWARDED;

        /** Reads the setting's value, {@code x-forwarded-for} or {@code forwarded}. */
        static Header parse(String value) {
            return switch (value.strip().toLowerCase(java.util.Locale.ROOT)) {
                case "x-forwarded-for" -> X_FORWARDED_FOR;
                case "forwarded" -> FORWARDED;
                default -> throw new IllegalArgumentException(
                        "the trusted proxy header is x-forwarded-for or forwarded: " + value.strip());
            };
        }

        /** {@return the value of the setting} */
        String text() {
            return this == FORWARDED ? "forwarded" : "x-forwarded-for";
        }
    }

    /** How many entries are read from the right of a chain; a longer one is cut there, and the walk stops at the cut. */
    static final int MAX_HOPS = 64;

    private ClientAddresses() {}

    /**
     * The client address for a request that arrived from {@code peer}.
     *
     * @param peer the address that connected (after a PROXY header, the address it names)
     * @param trusted the trusted hops; none (or {@link ProxyProtocol.TrustedSources#all()}) trusts nobody here
     * @param header the one header the trusted hops write; the other is never read, however it came
     * @param forwardedFor the values of every {@code X-Forwarded-For} header, in order
     * @param forwarded the values of every {@code Forwarded} header, in order
     * @return the derived address, or {@code peer} itself when nothing is derived
     */
    static InetSocketAddress derive(InetSocketAddress peer, ProxyProtocol.TrustedSources trusted, Header header,
            List<String> forwardedFor, List<String> forwarded) {
        if (peer == null || trusted == null || trusted.all() || !trusted.trusts(peer)) return peer;
        // Only the header the trusted hops own: a client can write the other one, and would be believed.
        List<InetSocketAddress> chain = header == Header.FORWARDED ? chainOfForwarded(forwarded) : chainOfForwardedFor(forwardedFor);
        if (chain.isEmpty()) return peer;
        InetSocketAddress current = peer;
        for (int i = chain.size() - 1; i >= 0; i--) {
            InetSocketAddress claimed = chain.get(i);
            if (claimed == null) return current;
            current = claimed;
            if (!trusted.trusts(current)) return current;
        }
        return current;
    }

    /**
     * The scheme a trusted hop says its client used: the last value of {@code X-Forwarded-Proto},
     * or, where the hops write {@code Forwarded}, the {@code proto=} of its last element. The ones
     * before may be the client's own. {@code wss} is {@code https}, and {@code ws} is {@code http}.
     * What cannot be read is {@code http}: nobody is taken to have used TLS on a guess.
     *
     * @return {@code http} or {@code https}, or null when the hop does not say: no such field, or no {@code proto=}
     */
    static String scheme(Header header, List<String> forwardedProto, List<String> forwarded) {
        List<String> values = header == Header.FORWARDED ? forwarded : forwardedProto;
        if (values.isEmpty()) return null;
        String last = splitOutsideQuotes(values.getLast(), ',').getLast().strip();
        if (header == Header.FORWARDED) {
            String found = null;
            for (String pair : splitOutsideQuotes(last, ';')) {
                int eq = pair.indexOf('=');
                if (!(eq < 0 ? pair : pair.substring(0, eq)).strip().equalsIgnoreCase("proto")) continue;
                if (found != null) return "http";
                String value = eq < 0 ? null : unquote(pair.substring(eq + 1).strip());
                found = value == null ? "" : value;
            }
            if (found == null) return null;
            last = found;
        }
        return last.equalsIgnoreCase("https") || last.equalsIgnoreCase("wss") ? "https" : "http";
    }

    // ---------------------------------------------------------------------------------------
    // X-Forwarded-For
    // ---------------------------------------------------------------------------------------

    /** The entries of every value, in order; an unreadable entry is null. */
    static List<InetSocketAddress> chainOfForwardedFor(List<String> values) {
        List<InetSocketAddress> chain = new ArrayList<>();
        for (String value : values) {
            int from = 0;
            int n = value.length();
            while (from <= n) {
                int comma = value.indexOf(',', from);
                int to = comma < 0 ? n : comma;
                chain.add(node(value.substring(from, to).strip(), false));
                if (comma < 0) break;
                from = comma + 1;
            }
        }
        return cut(chain);
    }

    // ---------------------------------------------------------------------------------------
    // Forwarded (RFC 7239)
    // ---------------------------------------------------------------------------------------

    /** The {@code for=} of every element of every value, in order; an element without a readable one is null. */
    static List<InetSocketAddress> chainOfForwarded(List<String> values) {
        List<InetSocketAddress> chain = new ArrayList<>();
        for (String value : values) {
            for (String element : splitOutsideQuotes(value, ',')) {
                String found = null;
                boolean twice = false;
                for (String pair : splitOutsideQuotes(element, ';')) {
                    int eq = pair.indexOf('=');
                    if (eq <= 0 || !pair.substring(0, eq).strip().equalsIgnoreCase("for")) continue;
                    if (found != null) twice = true;
                    found = pair.substring(eq + 1).strip();
                }
                chain.add(found == null || twice ? null : node(unquote(found), true));
            }
        }
        return cut(chain);
    }

    private static List<InetSocketAddress> cut(List<InetSocketAddress> chain) {
        if (chain.size() <= MAX_HOPS) return chain;
        List<InetSocketAddress> kept = new ArrayList<>(MAX_HOPS + 1);
        kept.add(null);
        kept.addAll(chain.subList(chain.size() - MAX_HOPS, chain.size()));
        return kept;
    }

    /** Splits at {@code sep} outside double quotes (a backslash escapes inside them). */
    private static List<String> splitOutsideQuotes(String s, char sep) {
        List<String> parts = new ArrayList<>(2);
        int start = 0;
        boolean quoted = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (quoted) {
                if (c == '\\') i++;
                else if (c == '"') quoted = false;
            } else if (c == '"') {
                quoted = true;
            } else if (c == sep) {
                parts.add(s.substring(start, i));
                start = i + 1;
            }
        }
        parts.add(s.substring(start));
        return parts;
    }

    /** The content of a quoted string, or the token as it is; null when a quote is not closed. */
    private static String unquote(String v) {
        if (v.isEmpty() || v.charAt(0) != '"') return v;
        if (v.length() < 2 || v.charAt(v.length() - 1) != '"') return null;
        StringBuilder b = new StringBuilder(v.length());
        for (int i = 1; i < v.length() - 1; i++) {
            char c = v.charAt(i);
            if (c == '\\' && i + 1 < v.length() - 1) c = v.charAt(++i);
            b.append(c);
        }
        return b.toString();
    }

    // ---------------------------------------------------------------------------------------
    // One node: an address and an optional port
    // ---------------------------------------------------------------------------------------

    /**
     * Reads {@code 192.0.2.1}, {@code 192.0.2.1:4711}, {@code 2001:db8::1}, {@code [2001:db8::1]} or
     * {@code [2001:db8::1]:4711}; null for anything else ({@code unknown}, {@code _hidden}, a host name,
     * an empty or oversized value, a number in another form). With {@code bracketed} an IPv6 address
     * must be in brackets, as RFC 7239 has it.
     */
    static InetSocketAddress node(String text, boolean bracketed) {
        if (text == null || text.isEmpty() || text.length() > 64) return null;
        String host;
        String port = null;
        if (text.charAt(0) == '[') {
            int close = text.indexOf(']');
            if (close < 0) return null;
            host = text.substring(1, close);
            String rest = text.substring(close + 1);
            if (!rest.isEmpty()) {
                if (rest.charAt(0) != ':') return null;
                port = rest.substring(1);
            }
            if (host.indexOf(':') < 0) return null;
        } else {
            int colons = 0;
            for (int i = 0; i < text.length(); i++) {
                if (text.charAt(i) == ':') colons++;
            }
            if (colons == 1) {
                int colon = text.indexOf(':');
                host = text.substring(0, colon);
                port = text.substring(colon + 1);
            } else if (colons > 1 && !bracketed) {
                host = text;
            } else if (colons == 0) {
                host = text;
            } else {
                return null;
            }
        }
        int portNumber = 0;
        if (port != null) {
            // (A client's port is never 0.)
            portNumber = port(port, false);
            if (portNumber < 0) return null;
        }
        InetAddress address = literal(host);
        return address == null ? null : new InetSocketAddress(address, portNumber);
    }

    /** An IP literal in standard form (no leading zeros, no short or number forms, IPv6 groups in hexadecimal, an embedded IPv4 part strict), or null. Never a lookup. */
    static InetAddress literal(String host) {
        return host == null || host.length() > 45 ? null : org.microproxy.DestinationPolicy.parseLiteral(host);
    }

    /**
     * A port in canonical decimal (digits only, no sign, no leading zero, at most 65535), or -1.
     *
     * @param zero whether {@code 0} is a port (a PROXY header's may be; a forwarding header's never is)
     */
    static int port(String text, boolean zero) {
        int n = text.length();
        if (n == 0 || n > 5 || (n > 1 && text.charAt(0) == '0')) return -1;
        int v = 0;
        for (int i = 0; i < n; i++) {
            char c = text.charAt(i);
            if (c < '0' || c > '9') return -1;
            v = v * 10 + (c - '0');
        }
        return v > 65535 || (v == 0 && !zero) ? -1 : v;
    }
}
