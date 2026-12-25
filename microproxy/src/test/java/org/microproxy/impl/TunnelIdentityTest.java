package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.URI;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.microproxy.AgentOptions;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpVersion;

/** {@link TunnelIdentity}: which fields go, and where, on a relay and on an agent. */
class TunnelIdentityTest {

    private static final AgentOptions AGENT = AgentOptions.builder().relay(URI.create("https://r.example"))
            .backend("nb").build();

    private static HttpRequest request(String... fields) {
        HttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/");
        for (int i = 0; i < fields.length; i += 2) request.headers().add(fields[i], fields[i + 1]);
        return request;
    }

    /** A body that has ended, with {@code trailers}. */
    private static MessageBody ended(HttpHeaders trailers) {
        return new MessageBody() {
            @Override
            public boolean hasBody() {
                return true;
            }

            @Override
            public long declaredLength() {
                return -1;
            }

            @Override
            public boolean isDone() {
                return true;
            }

            @Override
            public org.microproxy.http.HttpContent next() {
                return new org.microproxy.http.DefaultLastHttpContent(new byte[0], trailers);
            }

            @Override
            public int read(byte[] dst, int off, int len) {
                return -1;
            }

            @Override
            public void awaitInput() {}

            @Override
            public HttpHeaders trailers() {
                return trailers;
            }

            @Override
            public boolean hasBufferedInput() {
                return false;
            }
        };
    }

    @Test
    void everySpellingABackendMayReadAsTheFieldIsTheField() {
        for (String name : List.of("MicroProxy-User", "microproxy-user", "MICROPROXY-USER", "MicroProxy_User",
                "microproxy_user")) {
            assertTrue(TunnelIdentity.sameField(name, AgentOptions.USER_HEADER), name);
        }
        for (String name : List.of("MicroProxy-Users", "X-MicroProxy-User", "MicroProxyUser", "")) {
            assertFalse(TunnelIdentity.sameField(name, AgentOptions.USER_HEADER), name);
        }
    }

    @Test
    void aRelayRemovesTheUsersFieldsAndSetsItsOwn() {
        HttpRequest r = request("MicroProxy-User", "a", "microproxy-user", "b", "MicroProxy_User", "c", "X-Other", "1");
        MessageBody body = TunnelIdentity.arrived(r, null, null, false);
        assertNull(body);
        assertEquals(List.of("X-Other"), List.copyOf(r.headers().names()));
        r.headers().set("MicroProxy-User", "set-by-a-filter");
        TunnelIdentity.toTunnel(r, "alice");
        assertEquals(List.of("alice"), r.headers().getAll(AgentOptions.USER_HEADER));
        TunnelIdentity.toTunnel(r, null);
        assertFalse(r.headers().contains(AgentOptions.USER_HEADER), "no user, no field");
        for (String bad : List.of("", "al\r\nX-Injected: 1", "bob\u0000", " padded", "tab\t")) {
            TunnelIdentity.toTunnel(r, bad);
            assertFalse(r.headers().contains(AgentOptions.USER_HEADER), "not sent: " + bad);
        }
        TunnelIdentity.toTunnel(r, "Ann O'Neil");
        assertEquals("Ann O'Neil", r.headers().get(AgentOptions.USER_HEADER));
    }

    @Test
    void aNameOutsideAsciiGoesAsItsUtf8BytesOneCharPerByte() {
        assertEquals("ann", TunnelIdentity.fieldValue("ann"));
        assertEquals("Jos\u00c3\u00a9", TunnelIdentity.fieldValue("Jos\u00e9"), "Latin-1 too: UTF-8, not ISO-8859-1");
        assertEquals("\u00c5\u0081ukasz", TunnelIdentity.fieldValue("\u0141ukasz"));
        HttpRequest r = request();
        TunnelIdentity.toTunnel(r, "\u5c71\u7530");
        String value = r.headers().get(AgentOptions.USER_HEADER);
        assertTrue(value.chars().allMatch(c -> c <= 0xff), value);
        assertEquals("\u5c71\u7530", new String(value.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1),
                java.nio.charset.StandardCharsets.UTF_8));
    }

    @Test
    void anAgentKeepsTheFieldOnlyFromATunnelWithForwardUser() {
        AgentOptions forward = AGENT.toBuilder().forwardUser(true).build();
        HttpRequest fromRelay = request("MicroProxy-User", "alice");
        TunnelIdentity.arrived(fromRelay, null, forward, true);
        assertEquals("alice", fromRelay.headers().get(AgentOptions.USER_HEADER));
        HttpRequest local = request("MicroProxy-User", "alice");
        TunnelIdentity.arrived(local, null, forward, false);
        assertFalse(local.headers().contains(AgentOptions.USER_HEADER), "a client of the agent's own listener");
        HttpRequest quiet = request("MicroProxy-User", "alice", "Authorization", "Bearer x");
        TunnelIdentity.arrived(quiet, null, AGENT, true);
        assertFalse(quiet.headers().contains(AgentOptions.USER_HEADER), "forwardUser is off by default");
        assertEquals("Bearer x", quiet.headers().get("Authorization"), "stripAuthorization is off by default");
        HttpRequest stripped = request("Authorization", "Bearer x", "authorization", "Basic y", "X-Other", "1");
        TunnelIdentity.arrived(stripped, null, AGENT.toBuilder().stripAuthorization(true).build(), true);
        assertEquals(List.of("X-Other"), List.copyOf(stripped.headers().names()));
    }

    @Test
    void trailersLoseTheFieldsWhicheverWayTheBodyIsRead() throws IOException {
        AgentOptions strip = AGENT.toBuilder().forwardUser(true).stripAuthorization(true).build();
        HttpHeaders trailers = new HttpHeaders().add("microproxy_user", "a").add("Authorization", "b").add("X-T", "t");
        MessageBody read = TunnelIdentity.arrived(request(), ended(trailers), strip, true);
        assertEquals(-1, read.read(new byte[8], 0, 8));
        assertEquals(List.of("X-T"), List.copyOf(read.trailers().names()));
        assertEquals(3, trailers.size(), "the body's own trailers are left as they were (a replay reads them again)");
        org.microproxy.http.LastHttpContent last = (org.microproxy.http.LastHttpContent) read.next();
        assertEquals(List.of("X-T"), List.copyOf(last.trailingHeaders().names()));

        HttpHeaders clean = new HttpHeaders().add("X-T", "t");
        assertSame(clean, TunnelIdentity.arrived(request(), ended(clean), null, false).trailers(), "nothing to remove");
        HttpHeaders relayTrailers = new HttpHeaders().add("MicroProxy-User", "a").add("Authorization", "b");
        assertEquals(List.of("Authorization"), List.copyOf(TunnelIdentity.arrived(request(), ended(relayTrailers), null,
                false).trailers().names()), "a relay keeps Authorization");
    }
}
