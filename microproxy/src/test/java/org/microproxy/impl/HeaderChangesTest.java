package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;
import org.microproxy.http.HttpHeaders;

/** {@link HeaderChanges}: what was taken out, whether it was there or not. */
class HeaderChangesTest {

    private static final List<String> NAMES = List.of("a", "B", "c", "x");

    /** Which of {@link #NAMES} are removed after {@code change} of the fields A, b and C; X is none of them. */
    private static List<String> removed(Consumer<HttpHeaders> change) {
        HttpHeaders headers = new HttpHeaders().add("A", 1).add("b", 1).add("C", 1);
        change.accept(headers);
        assertEquals(List.of(), of(headers), "nobody asked");
        headers = new HttpHeaders().add("A", 1).add("b", 1).add("C", 1);
        HeaderChanges.track(headers, "always"::equals);
        change.accept(headers);
        HttpHeaders copy = headers.copy();
        assertEquals(List.of(), of(copy));
        return of(headers);
    }

    private static List<String> of(HttpHeaders headers) {
        return NAMES.stream().filter(name -> HeaderChanges.isChanged(headers, name)).toList();
    }

    @Test
    void everyWayToTakeAFieldOutCounts() {
        assertEquals(List.of("a", "x"), removed(h -> h.add("A", 2).add("X", 1).add("X", List.of(1, 2))));
        assertEquals(List.of("c", "x"), removed(h -> h.add(new HttpHeaders().add("x", 1).add("c", 1))));
        assertEquals(List.of("a", "x"), removed(h -> {
            h.remove("a");
            h.remove("X");
        }));
        assertEquals(List.of("B", "x"), removed(h -> h.set("B", 1).set("X", List.of(1, 2))));
        assertEquals(List.of("c", "x"), removed(h -> h.removeIf(name -> name.compareToIgnoreCase("b") > 0)));
        assertEquals(NAMES, removed(HttpHeaders::clear));
        // (Added again after: still nothing that came in another way.)
        assertEquals(List.of("a"), removed(h -> {
            h.remove("A");
            h.add("A", 1);
        }));
    }

    @Test
    void ofAllFieldsAnewOnlyThoseThatChangedCount() {
        assertEquals(List.of(), removed(h -> h.set(new HttpHeaders().add("c", 1).add("B", 1).add("A", 1))));
        assertEquals(List.of("a", "B", "x"), removed(h -> h.set(new HttpHeaders().add("c", 1).add("a", 2).add("X", 1))));
        assertEquals(List.of(), removed(h -> h.set(h)));
    }

    /** A caller's predicate may answer otherwise later, or throw: what it removed stays removed. */
    @Test
    void aPredicateThatChangesDoesNotForgetWhatItRemoved() {
        List<String> unwanted = new java.util.ArrayList<>();
        assertEquals(List.of("a"), removed(h -> {
            unwanted.addAll(List.of("A", "x"));
            h.removeIf(unwanted::contains);
            unwanted.clear();
        }));
        HttpHeaders headers = new HttpHeaders().add("A", 1);
        HeaderChanges.track(headers, name -> false);
        boolean[] over = {false};
        headers.removeIf(name -> {
            if (over[0]) throw new IllegalStateException("the exchange is over");
            return false;
        });
        assertEquals(List.of(), of(headers));
        over[0] = true;
        assertEquals(NAMES, of(headers));
    }

    @Test
    void predicatesAreKeptOnceAndNotWithoutEnd() {
        HttpHeaders headers = new HttpHeaders().add("A", 1);
        HeaderChanges.track(headers, name -> false);
        java.util.function.Predicate<String> same = name -> name.equals("B");
        for (int i = 0; i < 1000; i++) headers.removeIf(same);
        assertEquals(List.of("B"), of(headers));
        for (int i = 0; i < 63; i++) {
            int n = i;
            headers.removeIf(name -> name.equals("n" + n));
        }
        assertEquals(List.of("B"), of(headers));
        headers.removeIf(name -> name.equals("one more"));
        assertEquals(NAMES, of(headers));
    }

    @Test
    void theProxysOwnRuleCountsForNamesThatWereNotThere() {
        HttpHeaders headers = new HttpHeaders().add("A", 1);
        HeaderChanges.track(headers, name -> name.equalsIgnoreCase("X"));
        assertEquals(List.of("x"), of(headers));
        HttpHeaders trailers = new HttpHeaders().add("X", 1).add("a", 1);
        HeaderChanges.apply(headers, trailers);
        assertEquals("[a=1]", trailers.entries().toString());
    }

    /** What a filter does a thousand times takes the room of one. */
    @Test
    void aNameIsKeptOnce() throws Exception {
        HttpHeaders headers = new HttpHeaders();
        HeaderChanges.track(headers, name -> false);
        for (int i = 0; i < 1000; i++) headers.set(i % 2 == 0 ? "X-Count" : "x-count", i).add("B", i);
        java.lang.reflect.Field changes = HttpHeaders.class.getDeclaredField("changes");
        changes.setAccessible(true);
        java.lang.reflect.Field names = changes.get(headers).getClass().getDeclaredField("names");
        names.setAccessible(true);
        assertEquals(List.of("X-Count", "B"), names.get(changes.get(headers)));
    }

    @Test
    void whatNamesNothingIsNotNoted() {
        assertEquals(List.of("a"), removed(h -> {
            h.remove(null);
            h.remove("a");
        }));
    }

    @Test
    void addedToThemselvesHeadersAreThereTwice() {
        HttpHeaders headers = new HttpHeaders().add("A", 1).add("b", 2);
        assertEquals("[A=1, b=2, A=1, b=2]", headers.add(headers).entries().toString());
    }

    @Test
    void trackingAgainForgetsNothing() {
        assertEquals(List.of("a"), removed(h -> {
            h.remove("a");
            if (HeaderChanges.isChanged(h, "a")) HeaderChanges.track(h, name -> true);
        }));
    }

    /** Only a request that may have trailers notes anything: any other pays nothing. */
    @Test
    void aRequestWithoutABodyNotesNothing() throws Exception {
        List<HttpHeaders> heads = new java.util.concurrent.CopyOnWriteArrayList<>();
        com.sun.net.httpserver.HttpServer origin = org.microproxy.TestSupport.origin(org.microproxy.TestSupport.echo());
        org.microproxy.HttpProxyServer proxy = org.microproxy.TestBootstrap.bootstrap().withPort(0)
                .withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort())
                .plusFiltersSource((request, flow) -> org.microproxy.HttpFilters.builder().onRequest(r -> {
                    r.headers().remove("X-Any");
                    heads.add(r.headers());
                    return null;
                }).build()).start();
        try {
            for (String request : List.of("GET /a HTTP/1.1\r\n\r\n", "POST /a HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
                    "POST /a HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n\r\n")) {
                String answer = org.microproxy.TestSupport.rawExchange(proxy.getListenAddress(),
                        request.replaceFirst("\r\n", "\r\nHost: h\r\nConnection: close\r\n"));
                assertEquals("HTTP/1.1 200", answer.substring(0, 12), answer);
            }
        } finally {
            proxy.abort();
            origin.stop(0);
        }
        assertEquals(List.of(false, false, true), heads.stream().map(h -> HeaderChanges.isChanged(h, "x-any")).toList());
    }
}
