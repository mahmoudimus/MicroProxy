package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.microproxy.AgentOptions;
import org.microproxy.ReverseProxyMode;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpVersion;

/** What an agent's tunnel lets a relay's {@code CONNECT} reach ({@link TunnelTcp}): one host, the listed ports. */
class TunnelTcpTest {

    private static final TunnelTcp LOCALHOST = new TunnelTcp("notebooks", "localhost", Set.of(22, 5432));
    private static final TunnelTcp V6 = new TunnelTcp("notebooks", "::1", Set.of(5432));

    private static HttpRequest connect(String authority) {
        HttpRequest r = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.CONNECT, authority);
        r.headers().set("Host", authority);
        return r;
    }

    @Test
    void onlyTheHostAndItsListedPorts() {
        assertTrue(LOCALHOST.allows("localhost:5432"));
        assertTrue(LOCALHOST.allows("localhost:22"));
        assertTrue(LOCALHOST.allows("LocalHost:22"), "names compare ignoring case");
        assertFalse(LOCALHOST.allows("localhost:23"), "an unlisted port");
        assertFalse(LOCALHOST.allows("localhost:80"));
    }

    @Test
    void anotherHostIsRefusedHoweverItIsSpelled() {
        for (String other : List.of("127.0.0.1:5432", "[::1]:5432", "localhost.:5432", "localhost..:5432",
                "notlocalhost:5432", "localhost.evil.test:5432", "evil.test:5432", "127.1:5432", "2130706433:5432",
                "0.0.0.0:5432", "localhost%00:5432")) {
            assertFalse(LOCALHOST.allows(other), other);
        }
        assertTrue(V6.allows("[::1]:5432"));
        assertFalse(V6.allows("[0:0:0:0:0:0:0:1]:5432"), "IPv6 literals compare as written");
        assertFalse(V6.allows("::1:5432"), "an IPv6 literal without brackets has no port");
        assertFalse(V6.allows("[::1]:22"));
        assertFalse(V6.allows("localhost:5432"));
    }

    @Test
    void aPortMustBeGivenAndValid() {
        for (String bad : List.of("localhost", "localhost:", "[::1]", "localhost:0", "localhost:65536",
                "localhost:x", "localhost:5432/x", ":5432", "", "local host:5432")) {
            assertFalse(LOCALHOST.allows(bad), bad);
        }
        assertFalse(V6.allows("[::1]"));
    }

    @Test
    void theBackendsNameIsTheHost() {
        HttpRequest named = connect("notebooks:5432");
        LOCALHOST.resolve(named);
        assertEquals("localhost:5432", named.uri());
        assertEquals("localhost:5432", named.headers().get("Host"));
        assertTrue(LOCALHOST.allows(named.uri()));

        HttpRequest upper = connect("NoteBooks:22");
        LOCALHOST.resolve(upper);
        assertEquals("localhost:22", upper.uri());

        HttpRequest v6 = connect("notebooks:5432");
        V6.resolve(v6);
        assertEquals("[::1]:5432", v6.uri(), "an IPv6 host goes in brackets");
        assertTrue(V6.allows(v6.uri()));

        // Anything else is left for allows() to judge.
        for (String other : List.of("127.0.0.1:5432", "notebooks.:5432", "notebooks", "other:5432", "notebooks:x")) {
            HttpRequest r = connect(other);
            LOCALHOST.resolve(r);
            assertEquals(other, r.uri(), other);
        }
        // The backend's port that is not listed still maps, and is then refused.
        HttpRequest unlisted = connect("notebooks:23");
        LOCALHOST.resolve(unlisted);
        assertFalse(LOCALHOST.allows(unlisted.uri()));
    }

    @Test
    void theHostIsTheTargetsUnlessGiven() {
        AgentOptions.Builder b = AgentOptions.builder().relay(URI.create("https://relay.example.com")).backend("db")
                .tcpPorts(Set.of(5432));
        ReverseProxyMode target = ReverseProxyMode.parse("http://backend.internal:8080");
        TunnelTcp byTarget = TunnelTcp.of(b.build(), target);
        assertEquals("backend.internal", byTarget.host());
        assertTrue(byTarget.allows("backend.internal:5432"));
        assertFalse(byTarget.allows("backend.internal:8080"), "the target's own port is not a TCP port");

        TunnelTcp given = TunnelTcp.of(b.tcpHost("[fd00::5]").build(), target);
        assertEquals("fd00::5", given.host());
        assertTrue(given.allows("[fd00::5]:5432"));
        assertFalse(given.allows("backend.internal:5432"));

        TunnelTcp none = TunnelTcp.of(b.tcpHost(null).tcpPorts(Set.of()).build(), target);
        assertFalse(none.allows("backend.internal:5432"), "no ports: nothing");
    }
}
