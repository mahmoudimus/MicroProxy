package io.github.mahmoudimus.http2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * What an HTTP/2 request may carry so that it cannot break out of the HTTP/1.1 request line and
 * field lines it becomes when a proxy sends it to an HTTP/1.1 server: a method, scheme and path
 * that are what their grammar says, and field names that are tokens.
 */
class Http2RequestInjectionTest {

    private static List<HeaderField> request(String method, String scheme, String path, String... more) {
        List<HeaderField> f = new ArrayList<>(List.of(new HeaderField(":method", method), new HeaderField(":scheme", scheme),
                new HeaderField(":authority", "example.com"), new HeaderField(":path", path)));
        for (int i = 0; i < more.length; i += 2) f.add(new HeaderField(more[i], more[i + 1]));
        return f;
    }

    private static void assertMalformed(List<HeaderField> fields) {
        Http2Exception e = assertThrows(Http2Exception.class, () -> Http2Headers.toRequest(5, fields), fields.toString());
        assertEquals(ErrorCode.PROTOCOL_ERROR, e.errorCode());
        assertFalse(e.isConnectionError(), "a stream error, not the connection's");
    }

    @Test
    void aPathWithASpaceOrControlCharacterIsMalformed() throws Exception {
        for (String path : List.of("/a b", "/a HTTP/1.1", "/a\tb", "/a\u007fb", "/a\u0001b", " /a", "/a ")) {
            assertMalformed(request("GET", "https", path));
        }
        assertEquals("/a%20b?q=1", Http2Headers.toRequest(5, request("GET", "https", "/a%20b?q=1")).path());
    }

    @Test
    void aMethodThatIsNotATokenIsMalformed() throws Exception {
        for (String method : List.of("GET /evil", "GE T", "GET\t", "G(T", "G@T", "G\"T")) {
            assertMalformed(request(method, "https", "/"));
        }
        assertEquals("PURGE", Http2Headers.toRequest(5, request("PURGE", "https", "/")).method());
    }

    @Test
    void aSchemeThatIsNotASchemeIsMalformed() throws Exception {
        for (String scheme : List.of("http://evil", "ht tp", "1http", "h@ttp", "ht\ttp")) {
            assertMalformed(request("GET", scheme, "/"));
        }
        assertEquals("https", Http2Headers.toRequest(5, request("GET", "https", "/")).scheme());
    }

    @Test
    void aFieldNameThatIsNotATokenIsMalformed() throws Exception {
        for (String name : List.of("x(a)", "x a", "x:a", "x@a", "x,a", "x\"a", "x/a", "x[a]", "x{a}", "x\u007fa", "xéa")) {
            assertMalformed(request("GET", "https", "/", name, "v"));
        }
        assertEquals("a", Http2Headers.toRequest(5, request("GET", "https", "/", "x-a_b.c!d~", "a")).get("x-a_b.c!d~"));
    }

    @Test
    void aContentLengthIsTrimmedOfSpacesAndTabsOnly() throws Exception {
        assertEquals(5, Http2Headers.toRequest(5, request("POST", "https", "/", "content-length", "5, 5")).contentLength());
        assertEquals(5, Http2Headers.toRequest(5, request("POST", "https", "/", "content-length", "5,\t5")).contentLength());
        assertMalformed(request("POST", "https", "/", "content-length", "5,\u000b5"));
        assertMalformed(request("POST", "https", "/", "content-length", "5, 6"));
    }
}
