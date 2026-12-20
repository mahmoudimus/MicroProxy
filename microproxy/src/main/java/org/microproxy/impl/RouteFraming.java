package org.microproxy.impl;

import java.util.ArrayList;
import java.util.List;
import org.microproxy.http.HttpHeaders;

/**
 * A request's framing fields ({@code Transfer-Encoding}, {@code Content-Length}, {@code Expect})
 * as its client sent them and as reading its body ahead (for replay, or for the filters' buffer)
 * left them: that read drops {@code Transfer-Encoding} and {@code Expect} and sets a {@code
 * Content-Length}. The routes match on the fields as the client sent them, where the filters left
 * them as the read ahead made them, and on the filters' own where they set other values, so that a
 * request is routed as it came unless a filter changed it.
 */
final class RouteFraming {

    private static final String[] NAMES = {"Transfer-Encoding", "Content-Length", "Expect"};

    private final List<List<String>> sent;
    private final List<List<String>> read;

    private RouteFraming(List<List<String>> sent, List<List<String>> read) {
        this.sent = sent;
        this.read = read;
    }

    /** {@return the framing fields of {@code headers}, each name's values in order} */
    static List<List<String>> of(HttpHeaders headers) {
        List<List<String>> values = new ArrayList<>(NAMES.length);
        for (String name : NAMES) values.add(List.copyOf(headers.getAll(name)));
        return values;
    }

    /** {@return the fields {@code sent} and those of {@code headers} after the read ahead; null if it changed none} */
    static RouteFraming after(List<List<String>> sent, HttpHeaders headers) {
        List<List<String>> read = of(headers);
        return read.equals(sent) ? null : new RouteFraming(sent, read);
    }

    /**
     * Puts in {@code headers} the fields as the client sent them, for each the read ahead changed
     * and the filters left as it was.
     *
     * @return the names put back, for {@link #restore}
     */
    List<String> asSent(HttpHeaders headers) {
        List<String> put = new ArrayList<>();
        List<List<String>> now = of(headers);
        for (int i = 0; i < NAMES.length; i++) {
            if (now.get(i).equals(read.get(i)) && !read.get(i).equals(sent.get(i))) {
                headers.set(NAMES[i], sent.get(i));
                put.add(NAMES[i]);
            }
        }
        return put;
    }

    /** Gives {@code headers} back the fields of {@code names} as the read ahead made them. */
    void restore(HttpHeaders headers, List<String> names) {
        for (int i = 0; i < NAMES.length; i++) {
            if (names.contains(NAMES[i])) headers.set(NAMES[i], read.get(i));
        }
    }
}
