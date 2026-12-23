package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** One spelling of a host for the ones a client may write. */
class HostNamesTest {

    @ParameterizedTest
    @CsvSource({
            "ads.example.com, ads.example.com", "ADS.Example.com., ads.example.com", "x.test.., x.test.", "., .", "'', ''",
            "127.0.0.1., 127.0.0.1",
            // Not read as addresses, as no lookup is made of them either.
            "127.1, 127.1", "%78.test, %78.test",
            "0:0:0:0:0:0:0:1, ::1", "::1, ::1", "2001:DB8:0:0:1:0:0:1, 2001:db8::1:0:0:1", "::, ::",
            "::ffff:192.0.2.1, 192.0.2.1", "::FFFF:C000:201, 192.0.2.1",
            // A zone is the name of an interface, or its number, and has a case.
            "FE80:0::A%Eth0, fe80::a%Eth0", "fe80::A%25Eth0, fe80::a%Eth0", "fe80::1%2, fe80::1%2",
            "fe80::1%25, fe80::1%25", "fe80::1%251, fe80::1%1",
            "FE80::X, fe80::x"})
    void ofAHost(String host, String expected) {
        assertEquals(expected, HostNames.of(host));
    }

    @ParameterizedTest
    @CsvSource({"X.Test.:443, x.test:443", "X.Test., x.test", "[FE80::A], [fe80::a]", "[FE80::A]:443, [fe80::a]:443",
            "[0:0::1%Eth0]:80, [::1%Eth0]:80", "[::ffff:192.0.2.1]:80, 192.0.2.1:80", "127.0.0.1:80, 127.0.0.1:80", "'', ''",
            ":80, :80"})
    void ofAnAuthority(String authority, String expected) {
        assertEquals(expected, HostNames.ofAuthority(authority));
    }

    @ParameterizedTest
    @CsvSource({"X.Test., x.test:80", "FE80::0:A, [fe80::a]:80", "::ffff:192.0.2.1, 192.0.2.1:80"})
    void anAuthorityOf(String host, String expected) {
        assertEquals(expected, HostNames.authority(host, 80));
    }
}
