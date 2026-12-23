package org.microproxy.extras;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpVersion;

/** What log lines say of a request. */
class SpecsLoggedTest {

    @ParameterizedTest
    @CsvSource({
        "GET, http://alice:s3cret@a.example:81/x?token=s3cret, b.example, GET a.example:81",
        "GET, /x?token=s3cret, alice:s3cret@b.example, GET b.example",
        "GET, /x, , GET -",
        "CONNECT, alice:s3cret@a.example:443, b.example, CONNECT a.example:443"})
    void methodAndAuthorityOnly(String method, String uri, String host, String logged) {
        HttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.valueOf(method), uri);
        if (host != null) request.headers().set(HttpHeaderNames.HOST, host);
        assertEquals(logged, Specs.logged(request));
    }

    @Test
    void noControlCharacters() {
        HttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/");
        request.headers().set(HttpHeaderNames.HOST, "a\u001b[31m.example\t");
        assertEquals("GET a?[31m.example?", Specs.logged(request));
    }
}
