package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;
import javax.net.ssl.SSLContext;
import org.junit.jupiter.api.Test;

/** An agent's options: their defaults, the values refused, and that built options do not change. */
class AgentOptionsTest {

    private static final URI RELAY = URI.create("https://relay.example.com");

    private static AgentOptions.Builder minimal() {
        return AgentOptions.builder().relay(RELAY).backend("notebooks");
    }

    @Test
    void defaults() {
        AgentOptions o = minimal().build();
        assertEquals(List.of(RELAY), o.relays());
        assertEquals("notebooks", o.backend());
        assertNull(o.target());
        assertEquals(2, o.connections());
        assertNull(o.token());
        assertNull(o.trust());
        assertEquals(RetryBackoff.exponentialWithJitter(Duration.ofSeconds(1), Duration.ofSeconds(30)), o.backoff());
        assertFalse(o.allowPlaintextForTests());
    }

    @Test
    void everySetting() throws Exception {
        Supplier<String> token = () -> "t0ken";
        SSLContext trust = SSLContext.getDefault();
        ReverseProxyMode target = ReverseProxyMode.parse("http://localhost:8080");
        RetryBackoff backoff = RetryBackoff.fixed(Duration.ofMillis(250));
        URI second = URI.create("https://relay2.example.com:8443/agents/tunnel");
        AgentOptions o = AgentOptions.builder()
                .relays(List.of(RELAY, second))
                .backend("notebooks")
                .target(target)
                .connections(4)
                .token(token)
                .trust(trust)
                .backoff(backoff)
                .build();
        assertEquals(List.of(RELAY, second), o.relays());
        assertSame(target, o.target());
        assertEquals(4, o.connections());
        assertSame(token, o.token());
        assertSame(trust, o.trust());
        assertSame(backoff, o.backoff());
    }

    @Test
    void anAgentNeedsARelayAndABackend() {
        assertTrue(assertThrows(IllegalStateException.class, () -> AgentOptions.builder().backend("a").build())
                .getMessage().contains("relay"));
        assertTrue(assertThrows(IllegalStateException.class, () -> AgentOptions.builder().relay(RELAY).build())
                .getMessage().contains("backend"));
    }

    @Test
    void badValuesAreRefused() {
        AgentOptions.Builder b = minimal();
        assertThrows(IllegalArgumentException.class, () -> b.backend(""));
        assertThrows(IllegalArgumentException.class, () -> b.backend(" "));
        assertThrows(IllegalArgumentException.class, () -> b.backend("Notebooks"));
        assertThrows(NullPointerException.class, () -> b.backend(null));
        assertThrows(IllegalArgumentException.class, () -> b.connections(0));
        assertThrows(IllegalArgumentException.class, () -> b.connections(-1));
        assertThrows(IllegalArgumentException.class, () -> b.connections(65));
        assertThrows(IllegalArgumentException.class, () -> b.backoff(RetryBackoff.none()));
        assertThrows(NullPointerException.class, () -> b.backoff(null));
        String tcp = assertThrows(IllegalArgumentException.class,
                () -> b.target(ReverseProxyMode.parse("tcp://localhost:5432"))).getMessage();
        assertEquals("an agent's target is an http://, https:// or h2c:// backend, not reverse:tcp://localhost:5432",
                tcp);
        assertThrows(IllegalArgumentException.class, () -> b.relays(List.of()));
        for (String bad : new String[] {"relay.example.com", "ftp://relay.example.com", "https:///path",
                "https://relay.example.com/?x=1", "https://relay.example.com/#x"}) {
            assertThrows(IllegalArgumentException.class, () -> b.relay(URI.create(bad)), bad);
        }
        // Nothing refused changed the builder.
        AgentOptions o = b.build();
        assertEquals("notebooks", o.backend());
        assertEquals(2, o.connections());
        assertEquals(List.of(RELAY), o.relays());
        assertNull(o.target());
        b.connections(1).connections(64);
    }

    @Test
    void aRelaysPathIsATunnelPathTheRelayWouldAccept() {
        AgentOptions.Builder b = minimal();
        for (String bad : new String[] {"https://r.example/a/../b", "https://r.example//", "https://r.example/tun/",
                "https://r.example/a//b", "https://r.example/./a", "https://r.example/a/%2e%2e", "https://r.example/a%2Fb",
                "https://r.example/%7Ea", "https://r.example/a%2fb"}) {
            String e = assertThrows(IllegalArgumentException.class, () -> b.relay(URI.create(bad)), bad).getMessage();
            assertTrue(e.startsWith("the path of the relay " + bad), e);
        }
        assertEquals(List.of(RELAY), b.build().relays(), "nothing changed");
        for (String good : new String[] {"https://r.example", "https://r.example/", "https://r.example:8443/agents/tunnel",
                "https://r.example/.well-known/microproxy-tunnel"}) {
            assertEquals(List.of(URI.create(good)), minimal().relay(URI.create(good)).build().relays(), good);
        }
    }

    @Test
    void relayCredentialsAreRefusedWithoutBeingEchoed() {
        String e = assertThrows(IllegalArgumentException.class,
                () -> minimal().relay(URI.create("https://agent:hunter2@relay.example.com"))).getMessage();
        assertFalse(e.contains("hunter2"), e);
    }

    @Test
    void plaintextRelaysOnlyForTests() {
        URI plain = URI.create("http://127.0.0.1:8080");
        String e = assertThrows(IllegalStateException.class, () -> minimal().relay(plain).build()).getMessage();
        assertTrue(e.contains("in the clear"), e);
        assertEquals(List.of(plain), minimal().relay(plain).allowPlaintextForTests(true).build().relays());
    }

    @Test
    void builtOptionsDoNotChangeWithTheirBuilderOrTheirRelayList() {
        List<URI> relays = new ArrayList<>(List.of(RELAY));
        AgentOptions.Builder b = AgentOptions.builder().relays(relays).backend("a");
        AgentOptions first = b.build();
        relays.add(URI.create("https://other.example.com"));
        b.backend("b").connections(5);
        assertEquals(List.of(RELAY), first.relays());
        assertEquals("a", first.backend());
        assertEquals(2, first.connections());
        assertThrows(UnsupportedOperationException.class, () -> first.relays().add(RELAY));
    }

    @Test
    void toBuilderStartsFromTheOptions() {
        AgentOptions o = minimal().connections(3).target(ReverseProxyMode.parse("https://backend:8443")).build();
        AgentOptions changed = o.toBuilder().backend("other").build();
        assertEquals("notebooks", o.backend());
        assertEquals("other", changed.backend());
        assertEquals(3, changed.connections());
        assertEquals(o.target(), changed.target());
    }

    @Test
    void toStringShowsNoToken() {
        String s = minimal().token(() -> "s3cr3t").build().toString();
        assertFalse(s.contains("s3cr3t"), s);
        assertTrue(s.contains("token=set"), s);
    }
}
