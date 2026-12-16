package org.microproxy.impl;

import java.net.IDN;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import org.microproxy.DestinationPolicy;
import org.microproxy.DestinationPolicy.Reason;

/**
 * Reads the host of a destination into one canonical form before the {@link DestinationPolicy}
 * judges it, so that every spelling of an address is judged as the address the connection would
 * go to.
 *
 * <ul>
 *   <li>User information ({@code user@host}) is refused, wherever it comes from.
 *   <li>Percent-encoding is decoded once, and what is still encoded is refused. (In an IPv6
 *       literal a {@code %} starts a zone (an interface name, or a number), which is dropped: the zone
 *       does not change the address.)
 *   <li>Text that is not ASCII goes through IDNA ({@link IDN#toASCII}), which turns full-width
 *       digits and dots into the ASCII ones a resolver would see.
 *   <li>One trailing dot is removed; more, and empty labels, are refused.
 *   <li>A host whose last label is a number ({@code 123}, {@code 0x7f}) is an IPv4 literal, or it
 *       is refused. Its parts may be decimal, octal ({@code 0177}) or hexadecimal ({@code 0x7f}),
 *       and it may have one to four of them ({@code 2130706433}, {@code 127.1}). The C library
 *       reads these forms as {@code inet_aton} does, and the JDK reads the same text as decimal
 *       with leading zeros ignored ({@code 0177.0.0.1} is {@code 177.0.0.1} to it): both readings
 *       are kept, and every one is judged. Only plain dotted decimal is a literal without
 *       ambiguity.
 *   <li>IPv6 literals are read strictly (RFC 4291), with a dotted tail in plain decimal only.
 *   <li>Any other host must be a name of letters, digits, hyphens and underscores, in labels of
 *       at most 63 characters, and is lower-cased.
 * </ul>
 */
final class DestinationHost {

    private DestinationHost() {}

    /**
     * A canonical destination host.
     *
     * @param host the canonical text: the name in lower case without a trailing dot, or the
     *     address (dotted decimal for IPv4, the JDK's text for IPv6)
     * @param addresses the addresses the text reads as when it is an IP literal, else empty; more
     *     than one when resolvers read the text differently
     * @param ambiguous whether the text is an IPv4 literal in a form other than plain dotted
     *     decimal: no connection is made to one
     */
    record Target(String host, List<InetAddress> addresses, boolean ambiguous) {

        /** {@return whether the host is an IP address literal} */
        boolean literal() {
            return !addresses.isEmpty();
        }
    }

    /**
     * Canonicalizes {@code raw}, a host as it came in an authority, without the port, and without
     * the brackets of an IPv6 literal (which are accepted).
     *
     * @throws DestinationDeniedException if the host is refused
     */
    static Target canonicalize(String raw) throws DestinationDeniedException {
        if (raw == null || raw.isEmpty()) throw malformed("empty host");
        String text = raw;
        if (text.length() > 2 && text.charAt(0) == '[' && text.charAt(text.length() - 1) == ']') {
            text = text.substring(1, text.length() - 1);
        }
        refuseForbidden(text);
        if (text.indexOf(':') < 0 && text.indexOf('%') >= 0) text = decodeOnce(text);
        if (!ascii(text)) text = toAscii(text);
        refuseForbidden(text);
        if (text.indexOf(':') >= 0) return ipv6(text);
        return nameOrIpv4(text);
    }

    private static DestinationDeniedException malformed(String detail) {
        return new DestinationDeniedException(DestinationPolicy.Verdict.denied(Reason.MALFORMED_HOST), detail);
    }

    private static boolean ascii(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) > 127) return false;
        }
        return true;
    }

    /** Refuses user information first, then characters that cannot be in a host. */
    private static void refuseForbidden(String s) throws DestinationDeniedException {
        if (s.indexOf('@') >= 0) {
            throw new DestinationDeniedException(DestinationPolicy.Verdict.denied(Reason.USERINFO),
                    "user information in the authority");
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c <= ' ' || c == 0x7f || c == '/' || c == '\\' || c == '?' || c == '#') {
                throw malformed("a character a host cannot have");
            }
        }
    }

    private static String decodeOnce(String s) throws DestinationDeniedException {
        java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream(s.length());
        for (int i = 0; i < s.length(); ) {
            char c = s.charAt(i);
            if (c == '%') {
                int hi = i + 2 < s.length() ? hexDigit(s.charAt(i + 1)) : -1;
                int lo = i + 2 < s.length() ? hexDigit(s.charAt(i + 2)) : -1;
                if (hi < 0 || lo < 0) throw malformed("a percent sign that does not start an escape");
                bytes.write(hi << 4 | lo);
                i += 3;
            } else {
                int cp = s.codePointAt(i);
                byte[] encoded = new String(Character.toChars(cp)).getBytes(StandardCharsets.UTF_8);
                bytes.write(encoded, 0, encoded.length);
                i += Character.charCount(cp);
            }
        }
        String decoded;
        try {
            decoded = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes.toByteArray())).toString();
        } catch (CharacterCodingException e) {
            throw malformed("an escape that is not UTF-8");
        }
        if (decoded.indexOf('%') >= 0) throw malformed("still percent-encoded after decoding once");
        return decoded;
    }

    private static int hexDigit(char c) {
        return c < 128 ? Character.digit(c, 16) : -1;
    }

    private static String toAscii(String s) throws DestinationDeniedException {
        try {
            return IDN.toASCII(s, IDN.ALLOW_UNASSIGNED);
        } catch (IllegalArgumentException e) {
            throw malformed("not a valid internationalized name");
        }
    }

    // ---------------------------------------------------------------------------------------
    // IPv6
    // ---------------------------------------------------------------------------------------

    private static Target ipv6(String text) throws DestinationDeniedException {
        String address = text;
        int percent = text.indexOf('%');
        if (percent >= 0) {
            address = text.substring(0, percent);
            String zone = text.substring(percent + 1);
            if (zone.isEmpty() || zone.length() > 64) throw malformed("a zone of the wrong length");
            // RFC 6874 writes the % that starts a zone as %25; no other escape is part of an IP literal.
            // A zone that starts with a digit is a numeric scope id, and nothing else, so that text such as
            // "%3a" (a colon, to a reader that decodes first) is not taken for a zone.
            // (Two hex digits are an escape to a reader that decodes first: "%36" is a 6 there, so "::1%36" would be ::16.)
            if (!zone.startsWith("25") && zone.length() >= 2 && Character.digit(zone.charAt(0), 16) >= 0
                    && Character.digit(zone.charAt(1), 16) >= 0 && zone.charAt(0) < 128 && zone.charAt(1) < 128) {
                throw malformed("a zone that looks like an escape");
            }
            String name = zone.startsWith("25") && zone.length() > 2 ? zone.substring(2) : zone;
            boolean numeric = name.chars().allMatch(c -> c >= '0' && c <= '9');
            if (!numeric && !(name.charAt(0) >= 'a' && name.charAt(0) <= 'z' || name.charAt(0) >= 'A' && name.charAt(0) <= 'Z'
                    || name.charAt(0) == '_')) {
                throw malformed("a zone that is not an interface name or number");
            }
            for (int i = 0; i < zone.length(); i++) {
                char c = zone.charAt(i);
                if (!(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_'
                        || c == '~' || c == '-')) {
                    throw malformed("a zone with a character it cannot have");
                }
            }
        }
        InetAddress parsed = DestinationPolicy.parseLiteral(address);
        if (parsed == null || address.indexOf(':') < 0) throw malformed("not an IPv6 address");
        return new Target(parsed.getHostAddress(), List.of(parsed), false);
    }

    // ---------------------------------------------------------------------------------------
    // Names and IPv4
    // ---------------------------------------------------------------------------------------

    private static Target nameOrIpv4(String text) throws DestinationDeniedException {
        String t = text.toLowerCase(Locale.ROOT);
        if (t.endsWith(".")) t = t.substring(0, t.length() - 1);
        if (t.isEmpty() || t.length() > 253) throw malformed("a host of the wrong length");
        String[] labels = t.split("\\.", -1);
        for (String label : labels) {
            if (label.isEmpty() || label.length() > 63) throw malformed("an empty or overlong label");
        }
        if (numeric(labels[labels.length - 1])) {
            if (labels.length > 4) throw malformed("not an IPv4 address");
            for (String label : labels) {
                if (!numeric(label)) throw malformed("a name that ends in a number");
            }
            return ipv4(labels);
        }
        for (int i = 0; i < t.length(); i++) {
            char c = t.charAt(i);
            if (!(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.')) {
                throw malformed("a character a host name cannot have");
            }
        }
        return new Target(t, List.of(), false);
    }

    /** A decimal, octal or hexadecimal number: what an IPv4 literal's parts are. */
    private static boolean numeric(String label) {
        if (label.isEmpty()) return false;
        if (label.length() >= 2 && label.charAt(0) == '0' && label.charAt(1) == 'x') {
            for (int i = 2; i < label.length(); i++) {
                if (Character.digit(label.charAt(i), 16) < 0) return false;
            }
            return true;
        }
        for (int i = 0; i < label.length(); i++) {
            if (label.charAt(i) < '0' || label.charAt(i) > '9') return false;
        }
        return true;
    }

    private static Target ipv4(String[] labels) throws DestinationDeniedException {
        InetAddress plain = DestinationPolicy.parseLiteral(String.join(".", labels));
        if (plain != null) return new Target(plain.getHostAddress(), List.of(plain), false);
        Set<InetAddress> readings = new LinkedHashSet<>();
        add(readings, combine(labels, true));
        add(readings, combine(labels, false));
        if (readings.isEmpty()) throw malformed("not an IPv4 address");
        return new Target(readings.iterator().next().getHostAddress(), List.copyOf(readings), true);
    }

    private static void add(Set<InetAddress> out, byte[] bytes) {
        if (bytes == null) return;
        try {
            out.add(InetAddress.getByAddress(bytes));
        } catch (UnknownHostException e) {
            throw new AssertionError(e); // four bytes are an address
        }
    }

    /**
     * One to four parts as an IPv4 address, the last part filling the bytes left: {@code a},
     * {@code a.b}, {@code a.b.c} and {@code a.b.c.d} (what {@code inet_aton} and the JDK both
     * accept). With {@code cStyle}, each part is decimal, octal with a leading {@code 0} or
     * hexadecimal with {@code 0x}, as the C library reads it; without, decimal only, leading
     * zeros ignored, as the JDK reads it. Null if the parts are not an address.
     */
    static byte[] combine(String[] parts, boolean cStyle) {
        long[] values = new long[parts.length];
        for (int i = 0; i < parts.length; i++) {
            values[i] = partValue(parts[i], cStyle);
            if (values[i] < 0) return null;
        }
        long address = 0;
        int n = values.length;
        for (int i = 0; i < n - 1; i++) {
            if (values[i] > 255) return null;
            address |= values[i] << (24 - 8 * i);
        }
        long last = values[n - 1];
        long limit = (1L << (8 * (5 - n))) - 1;
        if (last > limit) return null;
        address |= last;
        return new byte[] {(byte) (address >>> 24), (byte) (address >>> 16), (byte) (address >>> 8), (byte) address};
    }

    /** The value of one part, or -1 if it is not a number the style reads, or is over 32 bits. */
    private static long partValue(String part, boolean cStyle) {
        int radix = 10;
        int start = 0;
        if (cStyle && part.length() >= 2 && part.charAt(0) == '0') {
            if (part.charAt(1) == 'x') {
                radix = 16;
                start = 2;
                if (part.length() == 2) return -1;
            } else {
                radix = 8;
                start = 1;
            }
        }
        long value = 0;
        for (int i = start; i < part.length(); i++) {
            int digit = Character.digit(part.charAt(i), radix);
            if (digit < 0 || part.charAt(i) > 'f') return -1;
            value = value * radix + digit;
            if (value > 0xFFFFFFFFL) return -1;
        }
        return value;
    }
}
