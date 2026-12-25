package org.microproxy.impl;

import java.io.IOException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ProtocolException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.regex.Pattern;
import org.microproxy.http.HttpResponseStatus;

/** Reads PROXY protocol v1/v2 headers and writes v1 headers (HAProxy PROXY protocol spec). */
final class ProxyProtocol {

    private static final byte[] V2_SIGNATURE = {
        0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A
    };
    /** How a v1 header starts. */
    private static final byte[] V1_SIGNATURE = "PROXY ".getBytes(StandardCharsets.US_ASCII);
    /** The longest a v1 header may be, CRLF included (the spec's 107 bytes). */
    static final int V1_MAX_LENGTH = 107;
    /** A v2 header's fixed part: the signature, version and command, family, and length. */
    static final int V2_FIXED_LENGTH = 16;

    /** What a connection's first bytes are, as far as PROXY protocol goes. */
    enum Start {
        /** A v1 header's signature, {@code "PROXY "}. */
        V1,
        /** A v2 header's 12-byte signature. */
        V2,
        /** Something else: not a PROXY header. */
        OTHER,
        /** Bytes so far match a signature, but are fewer than it. */
        PARTIAL
    }

    /**
     * What {@code first} (the bytes received so far, at least one) start with: a whole signature,
     * a prefix of one, or something that is neither. Leading bytes that match no signature decide
     * at once, so an HTTP request or a TLS ClientHello is told apart by its first byte or few.
     */
    static Start start(byte[] first) {
        if (startsWith(first, V1_SIGNATURE)) return Start.V1;
        if (startsWith(first, V2_SIGNATURE)) return Start.V2;
        if (isPrefix(first, V1_SIGNATURE) || isPrefix(first, V2_SIGNATURE)) return Start.PARTIAL;
        return Start.OTHER;
    }

    private static boolean startsWith(byte[] bytes, byte[] prefix) {
        return bytes.length >= prefix.length && Arrays.equals(bytes, 0, prefix.length, prefix, 0, prefix.length);
    }

    /** Whether all of {@code bytes} (fewer than {@code signature}'s) match its start. */
    private static boolean isPrefix(byte[] bytes, byte[] signature) {
        return bytes.length < signature.length && Arrays.equals(bytes, 0, bytes.length, signature, 0, bytes.length);
    }

    /**
     * How many bytes the header that {@code buffered} starts with ({@code start} {@link Start#V1}
     * or {@link Start#V2}) takes, or -1 while that is not known: a v1 header ends at its LF (and
     * is malformed if it has none within {@link #V1_MAX_LENGTH} bytes), a v2 header's length
     * field follows its fixed part.
     */
    static int headerLength(Start start, byte[] buffered) throws ProtocolException {
        if (start == Start.V1) {
            for (int i = 0; i < Math.min(buffered.length, V1_MAX_LENGTH); i++) {
                if (buffered[i] == '\n') return i + 1;
            }
            if (buffered.length >= V1_MAX_LENGTH) throw new ProtocolException("PROXY v1 header too long");
            return -1;
        }
        if (buffered.length < V2_FIXED_LENGTH) return -1;
        return V2_FIXED_LENGTH + (((buffered[14] & 0xff) << 8) | (buffered[15] & 0xff));
    }

    /** The addresses carried by a PROXY header; addresses are null for LOCAL/UNKNOWN. */
    // @value-candidate: becomes a value class in the valhalla build profile
    record Header(InetSocketAddress source, InetSocketAddress destination) {}

    private ProxyProtocol() {}

    static Header read(ByteReader in) throws IOException {
        int first = in.read();
        if (first == 'P') {
            String line = in.readLine(106, HttpResponseStatus.BAD_REQUEST);
            if (line == null || !line.startsWith("ROXY ")) throw new ProtocolException("bad PROXY v1 header");
            return parseV1(line.substring(5));
        }
        if (first == 0x0D) {
            byte[] rest = new byte[15];
            in.readFully(rest, 0, 15);
            for (int i = 1; i < 12; i++) {
                if (rest[i - 1] != V2_SIGNATURE[i]) throw new ProtocolException("bad PROXY v2 signature");
            }
            int verCmd = rest[11] & 0xff;
            int family = rest[12] & 0xff;
            int len = ((rest[13] & 0xff) << 8) | (rest[14] & 0xff);
            byte[] body = new byte[len];
            in.readFully(body, 0, len);
            if ((verCmd >> 4) != 2) throw new ProtocolException("bad PROXY v2 version");
            if ((verCmd & 0x0f) == 0) return new Header(null, null); // LOCAL
            return switch (family >> 4) {
                case 1 -> addresses(body, 4);
                case 2 -> addresses(body, 16);
                default -> new Header(null, null);
            };
        }
        throw new ProtocolException("missing PROXY protocol header");
    }

    private static Header parseV1(String rest) throws IOException {
        // Single spaces, and no empty field: "a  b" and a trailing space are not the header the spec describes.
        String[] parts = rest.split(" ", -1);
        if (parts.length >= 1 && parts[0].equals("UNKNOWN")) return new Header(null, null);
        if (parts.length != 5 || !(parts[0].equals("TCP4") || parts[0].equals("TCP6"))) {
            throw new ProtocolException("bad PROXY v1 header");
        }
        for (String part : parts) {
            if (part.isEmpty()) throw new ProtocolException("bad PROXY v1 header");
        }
        try {
            boolean v6 = parts[0].equals("TCP6");
            InetAddress src = literal(parts[1], v6);
            InetAddress dst = literal(parts[2], v6);
            return new Header(
                    new InetSocketAddress(src, port(parts[3])), new InetSocketAddress(dst, port(parts[4])));
        } catch (IllegalArgumentException e) {
            throw new ProtocolException("bad PROXY v1 header");
        }
    }

    private static Header addresses(byte[] body, int addrLen) throws IOException {
        if (body.length < addrLen * 2 + 4) throw new ProtocolException("short PROXY v2 address block");
        byte[] src = Arrays.copyOfRange(body, 0, addrLen);
        byte[] dst = Arrays.copyOfRange(body, addrLen, addrLen * 2);
        int sport = ((body[addrLen * 2] & 0xff) << 8) | (body[addrLen * 2 + 1] & 0xff);
        int dport = ((body[addrLen * 2 + 2] & 0xff) << 8) | (body[addrLen * 2 + 3] & 0xff);
        return new Header(
                new InetSocketAddress(InetAddress.getByAddress(src), sport),
                new InetSocketAddress(InetAddress.getByAddress(dst), dport));
    }

    private static InetAddress literal(String text, boolean v6) {
        // Only strict literals, read by our own parser, and of the family the header names: the JDK's getByName
        // reads 1.2.3, 127.1, 2130706433 and 010.1.1.1 as addresses, and looks other digit-and-dot strings
        // (256.1.1.1, 999999999999) up in DNS, on the word of an untrusted header.
        InetAddress address = ClientAddresses.literal(text);
        if (address == null || (text.indexOf(':') >= 0) != v6) throw new IllegalArgumentException(text);
        return address;
    }

    private static int port(String text) {
        int p = ClientAddresses.port(text, true);
        if (p < 0) throw new IllegalArgumentException(text);
        return p;
    }

    /**
     * The peers whose PROXY headers are honored ({@code withProxyProtocolTrustedSources}): IP
     * addresses and CIDR ranges, parsed strictly (no host names, so no DNS lookups). {@link #NONE}
     * trusts no peer, {@link #ANY} every one.
     */
    static final class TrustedSources {

        static final TrustedSources NONE = new TrustedSources(List.of(), List.of());
        /** The entry {@code any}, on its own. */
        static final TrustedSources ANY = new TrustedSources(List.of(), List.of("any"));

        private static final Pattern IPV4 = Pattern.compile("\\d{1,3}(\\.\\d{1,3}){3}");
        /** Hex digits and colons (dots for an embedded IPv4 address): parsed as a literal, never looked up. */
        private static final Pattern IPV6 = Pattern.compile("[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*");

        // @value-candidate: becomes a value class in the valhalla build profile
        private record Range(byte[] network, int prefixLength) {}

        private final List<Range> ranges;
        private final List<String> entries;

        private TrustedSources(List<Range> ranges, List<String> entries) {
            this.ranges = List.copyOf(ranges);
            this.entries = List.copyOf(entries);
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof TrustedSources t && entries.equals(t.entries);
        }

        @Override
        public int hashCode() {
            return entries.hashCode();
        }

        /**
         * Parses {@code sources}: each an IP address or a CIDR range, or {@code any} alone.
         *
         * @throws IllegalArgumentException for an entry that is neither
         */
        static TrustedSources parse(List<String> sources) {
            List<String> given = sources.stream().map(String::strip).filter(s -> !s.isEmpty()).toList();
            if (given.stream().noneMatch(s -> s.equalsIgnoreCase("any"))) return parse(given, "PROXY protocol trusted source");
            if (given.size() == 1) return ANY;
            throw new IllegalArgumentException("a PROXY protocol trusted source of any is every peer: name it alone, or the"
                    + " load balancers");
        }

        /** As {@link #parse(List)}, for a list that is called {@code label} in errors. */
        static TrustedSources parse(List<String> sources, String label) {
            List<Range> ranges = new ArrayList<>();
            List<String> entries = new ArrayList<>();
            for (String raw : sources) {
                String entry = raw.strip();
                if (entry.isEmpty()) continue;
                int slash = entry.indexOf('/');
                String text = slash < 0 ? entry : entry.substring(0, slash);
                byte[] network = address(text, raw, label);
                // An IPv4-mapped IPv6 range (::ffff:10.0.0.0/104) is matched as the IPv4 range it maps.
                int bits = IPV4.matcher(text).matches() || network.length == 16 ? network.length * 8 : 128;
                int prefix = bits;
                if (slash >= 0) {
                    String length = entry.substring(slash + 1);
                    if (length.isEmpty() || length.length() > 3 || !length.chars().allMatch(c -> c >= '0' && c <= '9')) {
                        throw new IllegalArgumentException("bad CIDR prefix length in " + label + ": " + raw);
                    }
                    prefix = Integer.parseInt(length);
                    if (prefix > bits || (bits == 128 && network.length == 4 && prefix < 96)) {
                        throw new IllegalArgumentException("bad CIDR prefix length in " + label + ": " + raw);
                    }
                }
                ranges.add(new Range(network, bits == 128 && network.length == 4 ? prefix - 96 : prefix));
                entries.add(entry);
            }
            return new TrustedSources(ranges, entries);
        }

        private static byte[] address(String text, String raw, String label) {
            String bad = label + " is not an IP address or CIDR range: " + raw;
            if (IPV4.matcher(text).matches()) {
                String[] octets = text.split("\\.");
                byte[] bytes = new byte[4];
                for (int i = 0; i < 4; i++) {
                    int octet = Integer.parseInt(octets[i]);
                    if (octet > 255) throw new IllegalArgumentException(bad);
                    bytes[i] = (byte) octet;
                }
                return bytes;
            }
            if (!IPV6.matcher(text).matches()) throw new IllegalArgumentException(bad);
            try {
                // A string with ':' is parsed as an IPv6 literal, never looked up.
                return normalize(InetAddress.getByName(text));
            } catch (IOException e) {
                throw new IllegalArgumentException(bad);
            }
        }

        /** The address's bytes, an IPv4-mapped IPv6 address as IPv4. */
        private static byte[] normalize(InetAddress address) {
            byte[] bytes = address.getAddress();
            if (bytes.length == 16) {
                boolean mapped = bytes[10] == (byte) 0xff && bytes[11] == (byte) 0xff;
                for (int i = 0; i < 10 && mapped; i++) mapped = bytes[i] == 0;
                if (mapped) return Arrays.copyOfRange(bytes, 12, 16);
                // IPv4-compatible (::a.b.c.d), which the destination policy reads as the IPv4 address too (not :: and ::1).
                boolean compatible = true;
                for (int i = 0; i < 12 && compatible; i++) compatible = bytes[i] == 0;
                boolean special = bytes[12] == 0 && bytes[13] == 0 && bytes[14] == 0 && (bytes[15] == 0 || bytes[15] == 1);
                if (compatible && !special) return Arrays.copyOfRange(bytes, 12, 16);
            }
            return bytes;
        }

        /** Whether no source was given. */
        boolean none() {
            return entries.isEmpty();
        }

        /** Whether every peer is trusted. */
        boolean any() {
            return this == ANY;
        }

        /** The entries as given (stripped), for configuration dumps. */
        List<String> entries() {
            return entries;
        }

        /** Whether headers from {@code peer} are honored. */
        boolean trusts(InetSocketAddress peer) {
            if (any()) return true;
            if (peer == null || peer.getAddress() == null) return false;
            byte[] address = normalize(peer.getAddress());
            for (Range range : ranges) {
                if (range.network().length == address.length && samePrefix(address, range.network(), range.prefixLength())) {
                    return true;
                }
            }
            return false;
        }

        /**
         * Whether at least half of the IPv4 addresses, or of the IPv6 ones for the Internet ({@code
         * 2000::/3}), are trusted: blocks count together, and those within others not twice.
         */
        boolean halfOfTheInternet() {
            return any() || half(4, new byte[4], 0) || half(16, new byte[] {0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 3);
        }

        /** Whether the ranges with addresses of {@code length} bytes have half of the block {@code network/prefix}. */
        private boolean half(int length, byte[] network, int prefix) {
            int bits = length * 8;
            java.math.BigInteger first = new java.math.BigInteger(1, network);
            java.math.BigInteger end = first.add(java.math.BigInteger.ONE.shiftLeft(bits - prefix));
            List<java.math.BigInteger[]> blocks = new ArrayList<>();
            for (Range r : ranges) {
                if (r.network().length != length) continue;
                // (An address with bits beyond the prefix names its block all the same.)
                java.math.BigInteger from = new java.math.BigInteger(1, r.network()).shiftRight(bits - r.prefixLength())
                        .shiftLeft(bits - r.prefixLength());
                java.math.BigInteger to = from.add(java.math.BigInteger.ONE.shiftLeft(bits - r.prefixLength()));
                blocks.add(new java.math.BigInteger[] {from.max(first), to.min(end)});
            }
            blocks.sort(java.util.Comparator.comparing(b -> b[0]));
            java.math.BigInteger covered = java.math.BigInteger.ZERO;
            java.math.BigInteger at = first;
            for (java.math.BigInteger[] b : blocks) {
                java.math.BigInteger from = b[0].max(at);
                if (b[1].compareTo(from) <= 0) continue;
                covered = covered.add(b[1].subtract(from));
                at = b[1];
            }
            return covered.shiftLeft(1).compareTo(end.subtract(first)) >= 0;
        }

        private static boolean samePrefix(byte[] a, byte[] b, int bits) {
            int whole = bits / 8;
            for (int i = 0; i < whole; i++) {
                if (a[i] != b[i]) return false;
            }
            int rest = bits % 8;
            if (rest == 0) return true;
            int mask = (0xff << (8 - rest)) & 0xff;
            return (a[whole] & mask) == (b[whole] & mask);
        }
    }

    /** Encodes a v1 header for a TCP connection from {@code source} to {@code destination}. */
    static byte[] encodeV1(InetSocketAddress source, InetSocketAddress destination) {
        if (source == null || destination == null
                || source.getAddress() == null || destination.getAddress() == null) {
            return "PROXY UNKNOWN\r\n".getBytes(StandardCharsets.US_ASCII);
        }
        InetAddress src = source.getAddress();
        InetAddress dst = destination.getAddress();
        boolean v6 = src instanceof Inet6Address || dst instanceof Inet6Address;
        String line = "PROXY " + (v6 ? "TCP6 " : "TCP4 ")
                + text(src, v6) + " " + text(dst, v6) + " "
                + source.getPort() + " " + destination.getPort() + "\r\n";
        return line.getBytes(StandardCharsets.US_ASCII);
    }

    private static String text(InetAddress address, boolean v6) {
        if (v6 && !(address instanceof Inet6Address)) {
            return "::ffff:" + address.getHostAddress();
        }
        String s = address.getHostAddress();
        int scope = s.indexOf('%');
        return scope >= 0 ? s.substring(0, scope) : s;
    }
}
