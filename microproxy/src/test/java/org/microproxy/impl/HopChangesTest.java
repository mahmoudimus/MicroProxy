package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;
import org.microproxy.http.DefaultFullHttpRequest;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.FullHttpRequest;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpVersion;

/** What {@link HopChanges} takes back, and what it leaves. */
class HopChangesTest {

    private static FullHttpRequest request() {
        FullHttpRequest request = new DefaultFullHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.POST, "/x",
                new HttpHeaders().add("x-a", "1").add("X-B", "2").add("X-A", "3"), "body".getBytes());
        request.trailingHeaders().add("T-1", "1").add("t-2", "2");
        return request;
    }

    private static String show(FullHttpRequest r) {
        return r.method() + " " + r.uri() + " " + r.protocolVersion().text() + " " + r.headers().entries() + " "
                + new String(r.content(), StandardCharsets.UTF_8) + " " + r.trailingHeaders().entries();
    }

    private static final Consumer<FullHttpRequest> ALL = r -> {
        r.setMethod(HttpMethod.PUT).setUri("/hop").setProtocolVersion(HttpVersion.HTTP_1_0);
        r.headers().remove("x-a");
        r.headers().add("X-New", "hop").add("X-a", "hop");
        r.setContent("hop".getBytes());
        r.trailingHeaders().remove("t-1");
        r.trailingHeaders().add("t-1", "hop");
    };

    private static HopChanges made(FullHttpRequest r, Consumer<FullHttpRequest> change) {
        HopChanges changes = new HopChanges();
        changes.make(r, () -> change.accept(r));
        return changes;
    }

    @Test
    void everythingGoesBackToItsPlace() {
        FullHttpRequest r = request();
        HopChanges changes = made(r, ALL);
        changes.make(r, () -> r.headers().add("Content-Length", 3).set("X-B", "last"));
        changes.undo(r);
        assertEquals(show(request()), show(r));
    }

    @Test
    void aNewSpellingOrOrderAloneGoesBackToo() {
        FullHttpRequest r = request();
        made(r, c -> {
            c.headers().remove("X-B");
            c.headers().add("x-b", "2");
        }).undo(r);
        assertEquals(show(request()), show(r));
    }

    @Test
    void aLaterChangeOfTheSameThingStays() {
        FullHttpRequest r = request();
        HopChanges changes = made(r, ALL);
        r.setMethod(HttpMethod.PATCH).setUri("/later").setProtocolVersion(HttpVersion.valueOf("HTTP/1.2"));
        r.headers().set("X-New", "later");
        r.setContent("later".getBytes());
        r.trailingHeaders().set("t-1", "later");
        changes.undo(r);
        // (X-A, the hop's still, goes back; the fields' places cannot.)
        assertEquals("PATCH /later HTTP/1.2 [X-B=2, X-New=later, x-a=1, X-A=3] later [t-2=2, t-1=later]", show(r));
    }

    /** {@code was}, then {@code hop} and {@code later} as the values of X-L: what it holds once undone. */
    private static String undone(List<String> was, List<String> hop, List<String> later) {
        FullHttpRequest r = new DefaultFullHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/");
        r.headers().set("X-L", was);
        HopChanges changes = made(r, c -> c.headers().set("X-L", hop));
        // (Something else changed too, so that it goes name by name.)
        r.headers().set("X-L", later).set("X-Later", "1");
        changes.undo(r);
        return String.join(" ", r.headers().getAll("X-L"));
    }

    @Test
    void whatTheHopPutInAFieldIsTakenOutOfWhatFollowed() {
        List<String> client = List.of("c", "d");
        // Added to what the hop left: what was there before it, and what was added, in their places.
        assertEquals("c d f", undone(client, List.of("c", "d", "h"), List.of("c", "d", "h", "f")));
        assertEquals("f c d", undone(client, List.of("c", "d", "h"), List.of("f", "c", "d", "h")));
        assertEquals("c d f", undone(client, List.of("h"), List.of("h", "f")));
        assertEquals("c d f", undone(client, List.of("c"), List.of("c", "f")));
        assertEquals("c d f", undone(client, List.of("c", "d", "h"), List.of("c", "d", "h", "f", "h")));
        // Something of it removed: only what the hop put in goes.
        assertEquals("d f", undone(client, List.of("c", "d", "h"), List.of("d", "h", "f")));
        assertEquals("c d", undone(client, List.of("c", "d", "h"), List.of("h")));
        assertEquals("f c d g", undone(client, List.of("h", "i"), List.of("f", "i", "g")));
        assertEquals("c, h, f", undone(client, List.of("c", "d", "h"), List.of("c, h, f")));
        assertEquals("c f", undone(client, List.of("c", "d", "h"), List.of("c", "f")));
        // Not touched since: as it was.
        assertEquals("c d", undone(client, List.of(), List.of()));
        // Set afresh, or put back after the hop removed it: as it was set.
        assertEquals("f", undone(client, List.of("h"), List.of("f")));
        assertEquals("f", undone(client, List.of(), List.of("f")));
    }

    /** The names are one, however each spells it. */
    @Test
    void anotherSpellingIsTheSameField() {
        FullHttpRequest r = new DefaultFullHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/");
        r.headers().set("X", "a");
        HopChanges changes = made(r, c -> c.headers().set("X", "h"));
        r.headers().remove("X");
        r.headers().add("x", "h").add("x", "f");
        changes.undo(r);
        assertEquals("[X=a, x=f]", r.headers().entries().toString());

        r.headers().clear();
        r.headers().add("X", "a").add("X", "b");
        changes = made(r, c -> c.headers().set("X", "a"));
        r.headers().remove("X");
        r.headers().add("x", "a");
        changes.undo(r);
        assertEquals("[X=a, X=b]", r.headers().entries().toString());
    }

    /** Fields of one name that differ in its spelling alone are given back once. */
    @Test
    void twoSpellingsAreTakenBackOnce() {
        FullHttpRequest r = new DefaultFullHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/");
        r.headers().add("Cookie", "a=1").add("cookie", "b=2").add("Host", "origin");
        HopChanges changes = made(r, c -> {
            c.headers().remove("Cookie");
            c.headers().add("cookie", "b=2").set("Host", "hop");
        });
        r.headers().remove("Host");
        r.headers().add("host", "hop").add("X-Later", "1");
        changes.undo(r);
        assertEquals("[X-Later=1, Cookie=a=1, cookie=b=2, Host=origin]", r.headers().entries().toString());
    }

    @Test
    void theHopsCredentialsNeverStay() {
        FullHttpRequest r = request();
        HopChanges changes = made(r, c -> c.headers().set("Proxy-Authorization", "hop"));
        r.headers().set("proxy-authorization", List.of("hop", "other", "hop"));
        changes.undo(r);
        assertEquals(List.of("other"), r.headers().getAll("Proxy-Authorization"));
    }

    /** A body's bytes changed where they are, after the hop set them, are the later change's. */
    @Test
    void theHopsContentChangedInPlaceStays() {
        FullHttpRequest r = request();
        HopChanges changes = made(r, c -> c.setContent("hop".getBytes()));
        r.content()[0] = 'H';
        changes.undo(r);
        assertEquals("Hop", new String(r.content(), StandardCharsets.UTF_8));
    }

    @Test
    void whatTheHopDidNotTouchIsLeftAlone() {
        FullHttpRequest r = request();
        HopChanges changes = made(r, c -> c.headers().set("X-Hop", "hop"));
        r.setMethod(HttpMethod.PATCH).setUri("/later");
        r.setContent("later".getBytes());
        r.headers().set("X-B", "later");
        r.trailingHeaders().clear();
        changes.undo(r);
        assertEquals("PATCH /later HTTP/1.1 [x-a=1, X-B=later, X-A=3] later []", show(r));
    }

    @Test
    void aCopyCanBeTakenBackInstead() {
        FullHttpRequest r = request();
        HopChanges changes = made(r, ALL);
        String sent = show(r);
        FullHttpRequest copy = new DefaultFullHttpRequest(r.protocolVersion(), r.method(), r.uri(), r.headers().copy(),
                r.content().clone());
        copy.trailingHeaders().set(r.trailingHeaders());
        changes.undo(copy);
        assertEquals(show(request()), show(copy));
        assertEquals(sent, show(r));
    }

    @Test
    void aHeadWithoutItsBodyHasNoContentToTakeBack() {
        HttpRequest r = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/x");
        HopChanges changes = new HopChanges();
        changes.make(r, () -> r.setUri("/hop").headers().add("X-Hop", "1"));
        changes.undo(r);
        assertEquals("/x", r.uri());
        assertEquals(List.of(), r.headers().entries());
    }

    @Test
    void aRequestIsFramedOnce() {
        FullHttpRequest r = request();
        HttpCodec.frame(r, false);
        assertEquals(0, r.headers().count("Content-Length"));
        r.headers().set("Content-Length", 9);
        HttpCodec.frame(r, false);
        assertEquals("4", r.headers().get("Content-Length"));
        r.headers().remove("Content-Length");
        HttpCodec.frame(r, true);
        assertEquals("4", r.headers().get("Content-Length"));
        r.headers().set("Transfer-Encoding", "chunked");
        HttpCodec.frame(r, true);
        assertEquals(0, r.headers().count("Content-Length"));
        // No body, no length, unless it had one; and a body that is not here yet keeps the head's.
        FullHttpRequest none = request();
        none.setContent(new byte[0]);
        HttpCodec.frame(none, true);
        assertEquals(0, none.headers().count("Content-Length"));
        none.headers().set("Content-Length", 4);
        HttpCodec.frame(none, true);
        assertEquals("0", none.headers().get("Content-Length"));
        HttpRequest head = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.POST, "/x");
        head.headers().set("Content-Length", 9);
        HttpCodec.frame(head, true);
        assertEquals("9", head.headers().get("Content-Length"));
        assertArrayEquals(new byte[0], none.content());
    }
}
