package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;
import org.microproxy.stats.StatsRegistry;

/** {@link HostConsistency}: which authorities name a session's server, and the counting and rate limit of mismatches. */
class HostConsistencyUnitTest {

    private static final HostAndPort TARGET = new HostAndPort("example.com", 443);

    @Test
    void anAuthorityNamesTheServerByNameAndPort() {
        assertTrue(HostConsistency.agrees("example.com", TARGET, false, null));
        assertTrue(HostConsistency.agrees("EXAMPLE.com:443", TARGET, false, null));
        assertTrue(HostConsistency.agrees("example.com.", TARGET, false, null));
        assertTrue(HostConsistency.agrees(" example.com ", TARGET, false, null));
        assertFalse(HostConsistency.agrees("example.com:8443", TARGET, false, null), "another port is another origin");
        assertTrue(HostConsistency.agrees("example.com", new HostAndPort("example.com", 8443), false, null),
                "a port left out is the target's");
        assertTrue(HostConsistency.agrees("example.com:8443", TARGET, true, null), "unless the port is not the client's");
        assertFalse(HostConsistency.agrees("example.org", TARGET, true, null));
        assertFalse(HostConsistency.agrees("www.example.com", TARGET, false, null));
        assertFalse(HostConsistency.agrees("example.com@evil.example", TARGET, false, null));
        assertFalse(HostConsistency.agrees("example.com:80:81", TARGET, false, null));
        assertFalse(HostConsistency.agrees("example.com/x", TARGET, false, null));
        assertFalse(HostConsistency.agrees("", TARGET, false, null));
        assertFalse(HostConsistency.agrees("..", TARGET, false, null));
    }

    @Test
    void theCommonCaseAndTheCarefulOneAgree() {
        // A name that is not ASCII is never matched by case folding: a dotless i is not an i.
        HostAndPort host = new HostAndPort("example.com", 443);
        assertFalse(HostConsistency.agrees("example.com\u0131", host, false, null));
        assertFalse(HostConsistency.agrees("exampl\u0131.com", new HostAndPort("exampli.com", 443), false, null));
        assertFalse(HostConsistency.agrees("exampl\u0130.com", new HostAndPort("exampli.com", 443), false, null));
        assertTrue(HostConsistency.agrees("example.com:", host, false, null), "an empty port is none (RFC 3986)");
        assertFalse(HostConsistency.agrees("example.com:44x", host, false, null));
        assertFalse(HostConsistency.agrees("example.com:99999", host, true, null), "not a port, whatever is compared");
        assertTrue(HostConsistency.agrees("example.com:443", host, false, null));
        assertTrue(HostConsistency.agrees("ExAmPlE.CoM:443", host, false, null));
        assertFalse(HostConsistency.agrees("example.comm", host, false, null));
        assertFalse(HostConsistency.agrees("example.co", host, false, null));
        assertFalse(HostConsistency.agrees("xexample.com", host, false, null));
    }

    @Test
    void anInternationalNameIsComparedAsItsAsciiForm() {
        HostAndPort idn = new HostAndPort("xn--bcher-kva.example", 443);
        assertTrue(HostConsistency.agrees("b\u00fccher.example", idn, false, null));
        assertTrue(HostConsistency.agrees("B\u00dcCHER.example.", idn, false, null));
        assertFalse(HostConsistency.agrees("bucher.example", idn, false, null));
    }

    @Test
    void aSessionToAnAddressAlsoServesTheNameOfItsSni() {
        HostAndPort ip = new HostAndPort("192.0.2.7", 443);
        assertTrue(HostConsistency.agrees("192.0.2.7", ip, false, "service.example"));
        assertTrue(HostConsistency.agrees("service.example", ip, false, "service.example"));
        assertFalse(HostConsistency.agrees("other.example", ip, false, "service.example"));
        assertFalse(HostConsistency.agrees("service.example", ip, false, null));
        HostAndPort v6 = new HostAndPort("2001:db8::1", 443);
        assertTrue(HostConsistency.agrees("[2001:DB8::1]:443", v6, false, null));
        assertFalse(HostConsistency.agrees("[2001:db8::2]", v6, false, null));
    }

    @Test
    void mismatchesAreCountedAndLoggedAtMostTenASecond() {
        StatsRegistry registry = StatsRegistry.create();
        AtomicLong now = new AtomicLong();
        HostConsistency hosts = new HostConsistency(new ProtocolStats.HostStats(registry), now::get, 10);
        for (int i = 0; i < 25; i++) hosts.mismatch(HostConsistency.Where.MITM, "other" + i + ".example", "example.com:443", "421");
        assertArrayEquals(new long[] {10, 15}, hosts.logLines());
        assertEquals(25, registry.counter("host.mismatch", "").value());
        assertEquals(25, registry.counter("host.mismatch.mitm", "").value());
        assertEquals(0, registry.counter("host.mismatch.transparent_tls", "").value());
        // The next second logs again, and says what the last one left out.
        now.addAndGet(1_000_000_000L);
        hosts.mismatch(HostConsistency.Where.TRANSPARENT_TLS, "x.example", "example.com:443", "421");
        assertArrayEquals(new long[] {11, 15}, hosts.logLines());
        assertEquals(26, registry.counter("host.mismatch", "").value());
        assertEquals(1, registry.counter("host.mismatch.transparent_tls", "").value());
    }
}
