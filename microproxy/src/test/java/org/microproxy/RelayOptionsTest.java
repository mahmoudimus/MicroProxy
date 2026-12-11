package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.microproxy.tls.SelfSignedSslContextSource;

/** A relay's options: their defaults, the values refused, and that built options do not change. */
class RelayOptionsTest {

    private static final TunnelAuthenticator NOBODY = hello -> null;

    @Test
    void defaults() {
        RelayOptions o = RelayOptions.builder().authenticator(NOBODY).build();
        assertEquals(-1, o.tunnelPort());
        assertEquals("/.well-known/microproxy-tunnel", o.tunnelPath());
        assertEquals(RelayOptions.DEFAULT_TUNNEL_PATH, o.tunnelPath());
        assertNull(o.tls());
        assertSame(NOBODY, o.authenticator());
        assertFalse(o.allowPlaintextForTests());
        assertEquals(Duration.ofSeconds(20), o.keepaliveInterval());
        assertEquals(Duration.ofSeconds(10), o.pingAckTimeout());
        assertEquals(10, o.maxUpgradeAttemptsPerAddress());
        assertNull(o.defaultBackend());
    }

    @Test
    void everySetting() {
        SslContextSource tls = new SelfSignedSslContextSource();
        RelayOptions o = RelayOptions.builder()
                .tunnelPort(0)
                .tunnelPath("/agents/tunnel")
                .tls(tls)
                .authenticator(NOBODY)
                .allowPlaintextForTests(true)
                .keepaliveInterval(Duration.ofSeconds(5))
                .pingAckTimeout(Duration.ofSeconds(2))
                .maxUpgradeAttemptsPerAddress(3)
                .defaultBackend("notebooks")
                .build();
        assertEquals(0, o.tunnelPort());
        assertEquals("/agents/tunnel", o.tunnelPath());
        assertSame(tls, o.tls());
        assertTrue(o.allowPlaintextForTests());
        assertEquals(Duration.ofSeconds(5), o.keepaliveInterval());
        assertEquals(Duration.ofSeconds(2), o.pingAckTimeout());
        assertEquals(3, o.maxUpgradeAttemptsPerAddress());
        assertEquals("notebooks", o.defaultBackend());
        assertEquals(8443, RelayOptions.builder().authenticator(NOBODY).tunnelPort(8443).build().tunnelPort());
    }

    @Test
    void aRelayNeedsAnAuthenticator() {
        String e = assertThrows(IllegalStateException.class, () -> RelayOptions.builder().build()).getMessage();
        assertTrue(e.contains("TunnelAuthenticator"), e);
        assertThrows(NullPointerException.class, () -> RelayOptions.builder().authenticator(null));
    }

    @Test
    void badValuesAreRefused() {
        RelayOptions.Builder b = RelayOptions.builder();
        assertThrows(IllegalArgumentException.class, () -> b.tunnelPort(-2));
        assertThrows(IllegalArgumentException.class, () -> b.tunnelPort(65536));
        assertThrows(IllegalArgumentException.class, () -> b.keepaliveInterval(Duration.ZERO));
        assertThrows(IllegalArgumentException.class, () -> b.keepaliveInterval(Duration.ofSeconds(-1)));
        assertThrows(NullPointerException.class, () -> b.keepaliveInterval(null));
        assertThrows(IllegalArgumentException.class, () -> b.pingAckTimeout(Duration.ZERO));
        assertThrows(IllegalArgumentException.class, () -> b.maxUpgradeAttemptsPerAddress(0));
        assertThrows(IllegalArgumentException.class, () -> b.defaultBackend(""));
        assertThrows(IllegalArgumentException.class, () -> b.defaultBackend("  "));
        assertThrows(IllegalArgumentException.class, () -> b.defaultBackend("Notebooks"));
        assertThrows(IllegalArgumentException.class, () -> b.defaultBackend("note.books"));
        assertThrows(IllegalArgumentException.class, () -> b.defaultBackend("-notebooks"));
        assertThrows(IllegalArgumentException.class, () -> b.defaultBackend("a".repeat(64)));
        // Accepted: the longest name, and none.
        b.defaultBackend("a".repeat(63));
        b.defaultBackend(null);
        // Nothing refused changed the builder.
        RelayOptions o = b.authenticator(NOBODY).build();
        assertEquals(-1, o.tunnelPort());
        assertEquals(Duration.ofSeconds(20), o.keepaliveInterval());
        assertNull(o.defaultBackend());
    }

    @Test
    void theTunnelPathIsAPlainAbsolutePath() {
        RelayOptions.Builder b = RelayOptions.builder();
        for (String bad : new String[] {"", "/", "tunnel", "/tunnel?x=1", "/tunnel#x", "/a//b", "/a/../b", "/./a",
                "/a/", "/a b", "//host/path"}) {
            assertThrows(IllegalArgumentException.class, () -> b.tunnelPath(bad), bad);
        }
        assertThrows(NullPointerException.class, () -> b.tunnelPath(null));
        assertEquals("/a/b.c/%7Ed", b.tunnelPath("/a/b.c/%7Ed").authenticator(NOBODY).build().tunnelPath());
    }

    @Test
    void builtOptionsDoNotChangeWithTheirBuilder() {
        RelayOptions.Builder b = RelayOptions.builder().authenticator(NOBODY).defaultBackend("a");
        RelayOptions first = b.build();
        b.defaultBackend("b").tunnelPort(9000).keepaliveInterval(Duration.ofSeconds(1));
        assertEquals("a", first.defaultBackend());
        assertEquals(-1, first.tunnelPort());
        assertEquals(Duration.ofSeconds(20), first.keepaliveInterval());
        assertEquals("b", b.build().defaultBackend());
    }

    @Test
    void toBuilderStartsFromTheOptions() {
        RelayOptions o = RelayOptions.builder().authenticator(NOBODY).tunnelPort(0).tunnelPath("/t")
                .allowPlaintextForTests(true).keepaliveInterval(Duration.ofSeconds(3))
                .pingAckTimeout(Duration.ofSeconds(1)).maxUpgradeAttemptsPerAddress(7).defaultBackend("x").build();
        RelayOptions copy = o.toBuilder().build();
        assertEquals(o.toString(), copy.toString());
        RelayOptions changed = o.toBuilder().defaultBackend("y").build();
        assertEquals("x", o.defaultBackend());
        assertEquals("y", changed.defaultBackend());
        assertEquals(7, changed.maxUpgradeAttemptsPerAddress());
    }

    @Test
    void toStringNamesNoSecrets() {
        TunnelTokens tokens = TunnelTokens.parse("notebooks=s3cr3t-t0ken", "tokens");
        String s = RelayOptions.builder().authenticator(tokens).build().toString();
        assertFalse(s.contains("s3cr3t"), s);
        assertTrue(s.contains("TunnelTokens[tokens: 1 token for 1 backend]"), s);
    }
}
