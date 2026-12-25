package org.microproxy;

import io.github.mahmoudimus.http2.HeaderField;
import java.util.List;

/** Requests over HTTP/2 to a forward proxy. */
final class H2StreamClientRequests {

    private H2StreamClientRequests() {}

    static List<HeaderField> to(String authority) {
        return List.of(new HeaderField(":method", "GET"), new HeaderField(":scheme", "http"), new HeaderField(":authority", authority),
                new HeaderField(":path", "/"));
    }
}
