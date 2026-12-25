package org.microproxy.impl;

import java.util.List;
import java.util.function.Function;
import org.microproxy.http.HttpHeaders;

/**
 * The interim responses ({@code 1xx}) of one exchange with a server: {@link #MOST} at most, and all their
 * header fields together no more than one head may have.
 */
final class InterimResponses {

    /** Servers send a few. */
    static final int MOST = 100;

    private int count;
    private long bytes;
    private boolean over;

    /** Counts one with {@code headers}, on a connection whose heads may have {@code mostBytes}; false if it is one too many. */
    boolean add(HttpHeaders headers, long mostBytes) {
        long size = 0;
        for (int i = 0; i < headers.size(); i++) size += size(headers.nameAt(i), headers.valueAt(i));
        return add(size, mostBytes);
    }

    /** {@link #add(HttpHeaders, long)}, for one over HTTP/2 or HTTP/3, whose fields are of a type of their own each. */
    <F> boolean add(List<F> fields, Function<F, String> name, Function<F, String> value, long mostBytes) {
        long size = 0;
        for (F f : fields) if (!name.apply(f).startsWith(":")) size += size(name.apply(f), value.apply(f));
        return add(size, mostBytes);
    }

    private boolean add(long size, long mostBytes) {
        count++;
        bytes += size;
        over |= count > MOST || bytes > mostBytes;
        return !over;
    }

    /** Whether one too many has come. */
    boolean over() {
        return over;
    }

    /** What a field takes in an HTTP/1 head, which over HTTP/2 and HTTP/3 it counts for at least. */
    private static int size(String name, String value) {
        return name.length() + value.length() + 4;
    }
}
