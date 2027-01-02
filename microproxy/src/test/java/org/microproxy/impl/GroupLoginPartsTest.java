package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.microproxy.Group;
import org.microproxy.GroupDirection;
import org.microproxy.GroupSettings;
import org.microproxy.Groups;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpVersion;

class GroupLoginPartsTest {

    private static final GroupSettings RED = GroupSettings.builder(new Group("red")).build();

    /** Whatever path a request takes to be served: by settings that are no group's it is not. */
    @Test
    void noRequestIsServedByNobodysSettings() {
        DefaultHttpProxyServerBootstrap b = new DefaultHttpProxyServerBootstrap();
        LiveSettings without = new LiveSettings(b, null, null);
        assertDoesNotThrow(without::someones);
        for (GroupDirection direction : GroupDirection.values()) {
            b.groups = Groups.of(List.of(RED), Map.of());
            b.groupDirection = direction;
            LiveSettings all = new LiveSettings(b, null, null);
            assertThrows(IllegalStateException.class, all::someones);
            assertThrows(IllegalStateException.class, new LiveSettings(all, GroupConnections.Refusal.SEALED)::someones);
            LiveSettings reds = new LiveSettings(all, RED, null);
            assertDoesNotThrow(reds::someones);
            // (Who names the server of each request goes by no routes.)
            assertEquals(direction == GroupDirection.INBOUND, reds.routes != null);
        }
    }

    private static HttpRequest request(String... logins) {
        HttpRequest r = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/");
        for (String l : logins) r.headers().add("proxy-AUTHORIZATION", l);
        return r;
    }

    @Test
    void aLoginIsTakenOutAndNotShown() {
        for (String[] none : new String[][] {{}, {"Basic"}, {"Basic !"}, {"Digest YTpi"}, {"Basic YTpi", "Basic YTpi"}}) {
            HttpRequest r = request(none);
            assertNull(GroupLogin.taken(r), Arrays.toString(none));
            assertFalse(r.headers().contains(HttpHeaderNames.PROXY_AUTHORIZATION));
        }
        HttpRequest r = request("basic YTpiOmM="); // a:b:c
        GroupLogin.Said said = GroupLogin.taken(r);
        assertFalse(r.headers().contains(HttpHeaderNames.PROXY_AUTHORIZATION));
        assertEquals(List.of("a", "b:c"), List.of(said.user(), said.password()));
        assertEquals("a login", said.toString());
        assertEquals("a login of the group red", new GroupLogin(new LiveSettings(live(), RED, null), "a", "b:c").toString());
    }

    private static LiveSettings live() {
        DefaultHttpProxyServerBootstrap b = new DefaultHttpProxyServerBootstrap();
        b.groups = Groups.of(List.of(RED), Map.of());
        b.groupDirection = GroupDirection.OUTBOUND;
        return new LiveSettings(b, null, null);
    }

    /** Where the name ends counts: no other login has the same digest for it. */
    @Test
    void aDigestIsOfOneLogin() {
        assertArrayEquals(new GroupLogin.Said("ab", "c").digest(), new GroupLogin.Said("ab", "c").digest());
        assertFalse(Arrays.equals(new GroupLogin.Said("ab", "c").digest(), new GroupLogin.Said("a", "bc").digest()));
        assertTrue(GroupAnswers.LOGINS < Math.max(2, Runtime.getRuntime().availableProcessors()));
    }
}
