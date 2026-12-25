package org.microproxy.impl;

import java.net.InetAddress;
import java.net.InetSocketAddress;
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
 * <p>A hop appends its entry to what the client sent, mostly unread and on the same line. So a line is
 * read from its end, too, and nothing in the client's part changes how the hop's is read.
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
     * @param trusted the trusted hops; {@link ProxyProtocol.TrustedSources#NONE} trusts nobody
     * @param header the one header the trusted hops write; the other is never read, however it came
     * @param forwardedFor the values of every {@code X-Forwarded-For} header, in order
     * @param forwarded the values of every {@code Forwarded} header, in order
     * @return the derived address, or {@code peer} itself when nothing is derived
     */
    static InetSocketAddress derive(InetSocketAddress peer, ProxyProtocol.TrustedSources trusted, Header header,
            List<String> forwardedFor, List<String> forwarded) {
        if (peer == null || trusted == null || trusted.none() || !trusted.trusts(peer)) return peer;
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
     * The entries of a trusted peer's field that name a hop or the client, in order and as the hops wrote
     * them: from the one {@link #derive} takes for the client on. What stands left of it is a claim.
     */
    static List<String> vouched(ProxyProtocol.TrustedSources trusted, Header header, List<String> values) {
        java.util.LinkedList<String> entries = new java.util.LinkedList<>();
        for (String value : values.reversed()) {
            int end = value.length();
            while (end >= 0 && entries.size() < MAX_HOPS) {
                Element element = header == Header.FORWARDED ? lastElement(value, end) : null;
                if (header == Header.FORWARDED && element == null) return entries;
                int start = element != null ? element.start() : value.lastIndexOf(',', end - 1) + 1;
                String text = value.substring(start, end).strip();
                InetSocketAddress node = element != null ? node(element.node(), true) : node(text, false);
                if (node == null) return entries;
                entries.addFirst(text);
                if (!trusted.trusts(node)) return entries;
                end = start - 1;
            }
        }
        return entries;
    }

    /** The elements of {@code value}, a {@code Forwarded}, in order; null if one cannot be read, or they are more than {@link #MAX_HOPS}. */
    static List<String> elements(String value) {
        java.util.LinkedList<String> elements = new java.util.LinkedList<>();
        for (int end = value.length(); end >= 0; ) {
            Element element = elements.size() > MAX_HOPS ? null : lastElement(value, end);
            if (element == null) return null;
            elements.addFirst(value.substring(element.start(), end).strip());
            end = element.start() - 1;
        }
        return elements;
    }

    /**
     * What {@code element}, one of {@link #vouched}'s from {@code Forwarded}, says but for the address: its
     * scheme goes to {@code schemes} if it is {@code http} or {@code https}, all else is returned.
     */
    static String withoutNode(String element, StringBuilder schemes) {
        StringBuilder rest = new StringBuilder();
        Element all = element(element, 0, element.length(), rest);
        if (all == null) return element;
        if (all.proto() != null) {
            String proto = all.proto().toLowerCase(java.util.Locale.ROOT);
            if (proto.equals("http") || proto.equals("https")) schemes.append(proto).append(' ');
            else rest.append(";proto=\"").append(proto).append('"');
        }
        return rest.toString();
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
        String line = values.getLast();
        String last;
        if (header == Header.FORWARDED) {
            Element element = lastElement(line, line.length());
            if (element == null) return "http";
            if (element.proto() == null) return null;
            last = element.proto();
        } else {
            last = line.substring(line.lastIndexOf(',') + 1).strip();
        }
        return last.equalsIgnoreCase("https") || last.equalsIgnoreCase("wss") ? "https" : "http";
    }

    // ---------------------------------------------------------------------------------------
    // X-Forwarded-For
    // ---------------------------------------------------------------------------------------

    /**
     * The entries of every value, in order, from the first that matters: an unreadable entry is null, and so
     * is the one that {@link #MAX_HOPS} leaves out, and nothing is read left of either.
     */
    static List<InetSocketAddress> chainOfForwardedFor(List<String> values) {
        java.util.LinkedList<InetSocketAddress> chain = new java.util.LinkedList<>();
        for (String value : values.reversed()) {
            int end = value.length();
            while (end >= 0) {
                int comma = value.lastIndexOf(',', end - 1);
                InetSocketAddress node = chain.size() == MAX_HOPS ? null : node(value.substring(comma + 1, end).strip(), false);
                chain.addFirst(node);
                if (node == null) return chain;
                end = comma;
            }
        }
        return chain;
    }

    // ---------------------------------------------------------------------------------------
    // Forwarded (RFC 7239)
    // ---------------------------------------------------------------------------------------

    /**
     * The {@code for=} of the elements of every value, in order, from the first that matters: an element that
     * cannot be read, or without a readable {@code for=}, is null, and so is the one that {@link #MAX_HOPS}
     * leaves out, and nothing is read left of either.
     */
    static List<InetSocketAddress> chainOfForwarded(List<? extends CharSequence> values) {
        java.util.LinkedList<InetSocketAddress> chain = new java.util.LinkedList<>();
        for (CharSequence value : values.reversed()) {
            int end = value.length();
            while (end >= 0) {
                Element element = chain.size() == MAX_HOPS ? null : lastElement(value, end);
                InetSocketAddress node = element == null ? null : node(element.node(), true);
                chain.addFirst(node);
                if (node == null) return chain;
                end = element.start() - 1;
            }
        }
        return chain;
    }

    /**
     * An element of {@code Forwarded} that can be read.
     *
     * @param start where it begins in its value
     * @param node its {@code for=}, without quotes; null for none
     * @param proto its {@code proto=}, without quotes; null for none
     */
    private record Element(int start, String node, String proto) {}

    /**
     * The last element of {@code value} before {@code end}: the shortest text after a comma that is a whole
     * element. A comma in a quoted string is none: what follows it there ends in the string's last quote,
     * which then opens nothing that is closed. So a client that leaves a quote open, or writes a stray one,
     * does not reach into the element a hop appended.
     *
     * <p>It looks at each character a few times at most, however many commas there are: one that is in a string
     * when read from one comma is outside when read from the comma before it, and there the reading ends.
     *
     * @return null when there is none: what stands there cannot be read
     */
    private static Element lastElement(CharSequence value, int end) {
        // (A comma with no quote behind it is in no string: what follows it is no part of a longer element.)
        int quote = before(value, '"', end);
        for (int comma = end; comma >= 0; ) {
            comma = before(value, ',', comma);
            Element element = element(value, comma + 1, end, null);
            if (element != null) return element;
            if (quote <= comma) return null;
        }
        return null;
    }

    /** Where {@code c} last stands in {@code value} before {@code end}, or -1. */
    private static int before(CharSequence value, char c, int end) {
        int i = end - 1;
        while (i >= 0 && value.charAt(i) != c) i--;
        return i;
    }

    /**
     * Reads {@code value} from {@code start} to {@code end} as one element: {@code name=value} pairs with
     * {@code ;} between them, each value a quoted string or without quotes, backslashes, commas and spaces (hops
     * write {@code host=a.test:80} and {@code for=192.0.2.1:80} without the quotes RFC 7239 asks for). There may
     * be nothing between two {@code ;}. A {@code for} or {@code proto} may not come twice; other names are not
     * looked at, and may be repeated or without a value, as a hop writes {@code host=} for a request without one.
     *
     * @param rest takes the pairs but for {@code for} and {@code proto}, their values as they stand; null for nobody who wants them
     * @return null if it is not that
     */
    private static Element element(CharSequence value, int start, int end, StringBuilder rest) {
        String node = null;
        String proto = null;
        boolean any = false;
        int i = start;
        while (true) {
            i = spaces(value, i, end);
            if (i == end) return any ? new Element(start, node, proto) : null;
            if (value.charAt(i) == ';') {
                i++;
                continue;
            }
            int nameStart = i;
            while (i < end && isToken(value.charAt(i))) i++;
            String name = value.subSequence(nameStart, i).toString();
            i = spaces(value, i, end);
            if (name.isEmpty() || i == end || value.charAt(i) != '=') return null;
            i = spaces(value, i + 1, end);
            int valueStart = i;
            StringBuilder text = new StringBuilder();
            if (i < end && value.charAt(i) == '"') {
                i++;
                while (i < end && value.charAt(i) != '"') {
                    if (value.charAt(i) == '\\') i++;
                    if (i < end) text.append(value.charAt(i++));
                }
                if (i >= end) return null;
                i++;
            } else {
                while (i < end && " \t;,\"\\".indexOf(value.charAt(i)) < 0) text.append(value.charAt(i++));
            }
            int valueEnd = i;
            i = spaces(value, i, end);
            if (i < end && value.charAt(i++) != ';') return null;
            any = true;
            if (name.equalsIgnoreCase("for")) {
                if (node != null) return null;
                node = text.toString();
            } else if (name.equalsIgnoreCase("proto")) {
                if (proto != null) return null;
                proto = text.toString();
            } else if (rest != null) {
                rest.append(rest.isEmpty() ? "" : ";").append(name.toLowerCase(java.util.Locale.ROOT)).append('=').append(value, valueStart, valueEnd);
            }
        }
    }

    private static int spaces(CharSequence s, int from, int end) {
        while (from < end && (s.charAt(from) == ' ' || s.charAt(from) == '\t')) from++;
        return from;
    }

    /** Whether {@code c} may be in a token (RFC 9110 section 5.6.2). */
    private static boolean isToken(char c) {
        return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || "!#$%&'*+-.^_`|~".indexOf(c) >= 0;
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
