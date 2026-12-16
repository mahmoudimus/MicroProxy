package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * PROXY protocol v1 and v2 headers as the listener reads them: the addresses they carry, and what
 * is refused. (The listener's modes, trusted sources and framing are tested in {@code
 * ProxyProtocolOptionalTest}; here is the parser alone.)
 */
class ProxyProtocolParsingTest {

    private static ProxyProtocol.Header read(byte[] bytes) throws IOException {
        return ProxyProtocol.read(new ByteReader(new ByteArrayInputStream(bytes), 1024));
    }

    private static ProxyProtocol.Header v1(String line) throws IOException {
        return read((line + "\r\nGET / HTTP/1.1\r\n").getBytes(StandardCharsets.US_ASCII));
    }

    private static InetSocketAddress at(String ip, int port) throws Exception {
        return new InetSocketAddress(InetAddress.getByName(ip), port);
    }

    private static final byte[] SIGNATURE = {0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A};

    private static byte[] v2(int versionAndCommand, int family, byte[] body) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(SIGNATURE);
        out.write(versionAndCommand);
        out.write(family);
        out.write(body.length >> 8);
        out.write(body.length & 0xff);
        out.writeBytes(body);
        out.writeBytes("GET / HTTP/1.1\r\n".getBytes(StandardCharsets.US_ASCII));
        return out.toByteArray();
    }

    private static byte[] addresses(String src, String dst, int sport, int dport) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(InetAddress.getByName(src).getAddress());
        out.writeBytes(InetAddress.getByName(dst).getAddress());
        out.write(sport >> 8);
        out.write(sport & 0xff);
        out.write(dport >> 8);
        out.write(dport & 0xff);
        return out.toByteArray();
    }

    // --- v1 ----------------------------------------------------------------------------------

    @Test
    void v1Tcp4AndTcp6CarryTheirAddresses() throws Exception {
        ProxyProtocol.Header h = v1("PROXY TCP4 203.0.113.7 198.51.100.1 51234 443");
        assertEquals(at("203.0.113.7", 51234), h.source());
        assertEquals(at("198.51.100.1", 443), h.destination());
        ProxyProtocol.Header h6 = v1("PROXY TCP6 2001:db8::1 2001:db8::2 65535 0");
        assertEquals(at("2001:db8::1", 65535), h6.source());
        assertEquals(at("2001:db8::2", 0), h6.destination());
    }

    @Test
    void v1PortZeroAndMappedAddressesAreFine() throws Exception {
        assertEquals(at("1.2.3.4", 0), v1("PROXY TCP4 1.2.3.4 5.6.7.8 0 65535").source());
        assertEquals(at("1.2.3.4", 1), v1("PROXY TCP6 ::ffff:1.2.3.4 ::2 1 2").source());
    }

    @Test
    void v1UnknownCarriesNoAddress() throws Exception {
        ProxyProtocol.Header h = v1("PROXY UNKNOWN");
        assertNull(h.source());
        assertNull(h.destination());
        // (the spec lets a sender add anything after UNKNOWN)
        assertNull(v1("PROXY UNKNOWN ffff:f...f:ffff ffff:f...f:ffff 65535 65535").source());
    }

    @Test
    void v1ThatIsMalformedIsRefused() throws Exception {
        for (String bad : new String[] {
                "PROXY", "PROXY ", "PROXY TCP4", "PROXY TCP4 1.2.3.4 5.6.7.8 1", "PROXY TCP4 1.2.3.4 5.6.7.8 1 2 3",
                "PROXY TCP5 1.2.3.4 5.6.7.8 1 2", "PROXY tcp4 1.2.3.4 5.6.7.8 1 2",
                // not addresses: a header may not make the proxy look anything up
                "PROXY TCP4 example.com 5.6.7.8 1 2", "PROXY TCP4 localhost 5.6.7.8 1 2", "PROXY TCP6 zz:1 ::2 1 2",
                // ports
                "PROXY TCP4 1.2.3.4 5.6.7.8 65536 2", "PROXY TCP4 1.2.3.4 5.6.7.8 -1 2", "PROXY TCP4 1.2.3.4 5.6.7.8 x 2",
                // single spaces only: no empty field, none dropped
                "PROXY  TCP4 1.2.3.4 5.6.7.8 1 2", "PROXY TCP4 1.2.3.4 5.6.7.8 1 2 ", "PROXY TCP4 1.2.3.4  5.6.7.8 1 2",
                // the family the header names is the family of its addresses
                "PROXY TCP4 ::1 ::2 1 2", "PROXY TCP4 1.2.3.4 ::2 1 2", "PROXY TCP6 1.2.3.4 5.6.7.8 1 2", "PROXY TCP6 ::1 5.6.7.8 1 2",
                // an address written in a form another reader takes differently
                "PROXY TCP6 ::ffff:010.1.1.1 ::2 1 2", "PROXY TCP6 ::ffff:1.2.3.04 ::2 1 2", "PROXY TCP6 ::ffff:1.2.3 ::2 1 2",
                // ports in canonical decimal
                "PROXY TCP4 1.2.3.4 5.6.7.8 01 2", "PROXY TCP4 1.2.3.4 5.6.7.8 +1 2", "PROXY TCP4 1.2.3.4 5.6.7.8 1 0002",
                "PROXY TCP4 1.2.3.4 5.6.7.8 1_0 2", "PROXY TCP4 1.2.3.4 5.6.7.8 1 123456"}) {
            assertThrows(IOException.class, () -> v1(bad), bad);
        }
        // no CRLF within 107 bytes
        assertThrows(IOException.class, () -> read(("PROXY TCP4 1.2.3.4 5.6.7.8 1 2 " + "x".repeat(200)).getBytes(StandardCharsets.US_ASCII)));
        // not a PROXY header at all
        assertThrows(IOException.class, () -> read("GET / HTTP/1.1\r\n\r\n".getBytes(StandardCharsets.US_ASCII)));
        assertThrows(IOException.class, () -> read(new byte[0]));
    }

    @Test
    void v1AddressesAreStrictLiteralsAndNeverLookedUp() throws Exception {
        // Not literals, or not in the one form that cannot be read two ways: refused, and nothing is looked up for them.
        // (The JDK's getByName reads 1.2.3, 127.1, 2130706433 and 010.1.1.1 as addresses, 0177.0.0.1 as 177.0.0.1,
        // and asks DNS for 256.1.1.1, 999999999999 and 1.2.3.4.5.)
        List<String> looked = RecordingResolverProvider.record();
        try {
            for (String bad : new String[] {"256.1.1.1", "1.2.3", "0x7f.1", "a.example", "999999999999", "2130706433", "0177.0.0.1",
                    "127.1", "010.1.1.1", "1.2.3.4.5", "1.2.3.", ".1.2.3", "1..2.3", "1.2.3.-4", "localhost", "fe80::1%eth0",
                    "::ffff:256.1.1.1", "1:2:3:4:5:6:7:8:9", "[::1]", "12345678901234567890123456789012345678901234567890"}) {
                assertThrows(IOException.class, () -> v1("PROXY TCP4 " + bad + " 5.6.7.8 1 2"), "source " + bad);
                assertThrows(IOException.class, () -> v1("PROXY TCP4 1.2.3.4 " + bad + " 1 2"), "destination " + bad);
                assertThrows(IOException.class, () -> v1("PROXY TCP6 " + bad + " ::2 1 2"), "source6 " + bad);
            }
            assertEquals(List.of(), looked, "no lookup for an address in a PROXY header");
            // and the plain forms are still read
            assertEquals(at("1.2.3.4", 1), v1("PROXY TCP4 1.2.3.4 5.6.7.8 1 2").source());
            assertEquals(at("0.0.0.0", 1), v1("PROXY TCP4 0.0.0.0 255.255.255.255 1 2").source());
            assertEquals(at("2001:db8::1", 1), v1("PROXY TCP6 2001:db8::1 ::2 1 2").source());
            assertEquals(List.of(), looked);
        } finally {
            RecordingResolverProvider.stop();
        }
    }

    // --- v2 ----------------------------------------------------------------------------------

    @Test
    void v2ProxyCommandCarriesIPv4AndIPv6() throws Exception {
        ProxyProtocol.Header h = read(v2(0x21, 0x11, addresses("203.0.113.7", "198.51.100.1", 51234, 443)));
        assertEquals(at("203.0.113.7", 51234), h.source());
        assertEquals(at("198.51.100.1", 443), h.destination());
        ProxyProtocol.Header h6 = read(v2(0x21, 0x21, addresses("2001:db8::1", "2001:db8::2", 1, 65535)));
        assertEquals(at("2001:db8::1", 1), h6.source());
        assertEquals(at("2001:db8::2", 65535), h6.destination());
        // UDP over IPv4 (0x12) names a client as well; the extra TLVs after the addresses are skipped
        byte[] withTlv = new byte[addresses("1.2.3.4", "5.6.7.8", 1, 2).length + 7];
        System.arraycopy(addresses("1.2.3.4", "5.6.7.8", 1, 2), 0, withTlv, 0, 12);
        withTlv[12] = 0x04;
        withTlv[13] = 0;
        withTlv[14] = 4;
        assertEquals(at("1.2.3.4", 1), read(v2(0x21, 0x12, withTlv)).source());
    }

    @Test
    void v2LocalAndUnspecifiedFamiliesCarryNoAddress() throws Exception {
        assertNull(read(v2(0x20, 0x00, new byte[0])).source());
        // LOCAL ignores whatever addresses follow
        assertNull(read(v2(0x20, 0x11, addresses("1.2.3.4", "5.6.7.8", 1, 2))).source());
        // AF_UNSPEC and AF_UNIX: not an IP client
        assertNull(read(v2(0x21, 0x00, new byte[0])).source());
        assertNull(read(v2(0x21, 0x31, new byte[216])).source());
    }

    @Test
    void v2ThatIsMalformedIsRefused() throws Exception {
        // a block shorter than its addresses
        assertThrows(IOException.class, () -> read(v2(0x21, 0x11, new byte[11])));
        assertThrows(IOException.class, () -> read(v2(0x21, 0x21, new byte[35])));
        // a version other than 2
        assertThrows(IOException.class, () -> read(v2(0x11, 0x11, addresses("1.2.3.4", "5.6.7.8", 1, 2))));
        assertThrows(IOException.class, () -> read(v2(0x31, 0x11, addresses("1.2.3.4", "5.6.7.8", 1, 2))));
        // a broken signature
        byte[] broken = v2(0x21, 0x11, addresses("1.2.3.4", "5.6.7.8", 1, 2));
        broken[5] = 0x7f;
        assertThrows(IOException.class, () -> read(broken));
        // truncated in the fixed part, or in the block
        byte[] whole = v2(0x21, 0x11, addresses("1.2.3.4", "5.6.7.8", 1, 2));
        assertThrows(IOException.class, () -> read(java.util.Arrays.copyOf(whole, 10)));
        assertThrows(IOException.class, () -> read(java.util.Arrays.copyOf(whole, 20)));
    }

    @Test
    void theBytesAfterTheHeaderAreLeftForTheRequest() throws Exception {
        ByteReader in = new ByteReader(new ByteArrayInputStream(
                ("PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\nGET /").getBytes(StandardCharsets.US_ASCII)), 1024);
        ProxyProtocol.read(in);
        assertEquals('G', in.read());
        assertEquals('E', in.read());
    }
}
