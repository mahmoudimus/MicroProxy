package org.microproxy.tls;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import org.junit.jupiter.api.Test;

class NamedGroupsTest {

    @Test
    void movesP256ToTheEndAndKeepsTheRest() {
        assertArrayEquals(new String[] {"x25519", "secp384r1", "ffdhe2048", "secp256r1"},
                NamedGroups.p256Last(new String[] {"x25519", "secp256r1", "secp384r1", "ffdhe2048"}));
        assertArrayEquals(new String[] {"X25519MLKEM768", "x25519", "secp384r1", "secp256r1"},
                NamedGroups.p256Last(new String[] {"X25519MLKEM768", "x25519", "secp256r1", "secp384r1"}));
    }

    @Test
    void doesNotInventOrDropGroups() {
        assertArrayEquals(new String[] {"x25519", "secp384r1"}, NamedGroups.p256Last(new String[] {"x25519", "secp384r1"}));
        assertArrayEquals(new String[] {"secp256r1"}, NamedGroups.p256Last(new String[] {"secp256r1"}));
        assertArrayEquals(new String[0], NamedGroups.p256Last(new String[0]));
    }

    @Test
    void nullPassesThrough() {
        assertNull(NamedGroups.p256Last((String[]) null));
        SSLParameters params = new SSLParameters();
        NamedGroups.applyP256Last(params, new SSLParameters());
        assertNull(params.getNamedGroups());
    }

    @Test
    void jdkDefaultsKeepEveryGroupWithP256Last() throws Exception {
        String[] jdk = SSLContext.getDefault().getDefaultSSLParameters().getNamedGroups();
        SSLParameters params = new SSLParameters();
        NamedGroups.applyP256Last(params, SSLContext.getDefault().getDefaultSSLParameters());
        String[] ours = params.getNamedGroups();
        assertEquals(jdk.length, ours.length);
        assertEquals("secp256r1", ours[ours.length - 1]);
        assertEquals(java.util.Set.copyOf(java.util.List.of(jdk)), java.util.Set.copyOf(java.util.List.of(ours)));
        assertTrue(java.util.List.of(jdk).contains("secp256r1"));
    }
}
