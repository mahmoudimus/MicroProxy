package org.microproxy.extras;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.microproxy.SecretUrls;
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
        "GET, http://alice:s3/cret@a.example/, b.example, GET ***",
        "GET, http://a.example:81/x?email=a@b&token=s3cret, b.example, GET ***",
        "GET, http://a.example/x?email=a@b&token=s3cret, b.example, GET a.example",
        "GET, /x/y@z?email=a@b&token=s3cret, b.example, GET b.example",
        "CONNECT, alice:s3/cret@a.example:443, b.example, CONNECT ***",
        "CONNECT, a.example:443?email=a@b&token=s3cret, b.example, CONNECT ***",
        "CONNECT, a.example:443?token=s3cret, b.example, CONNECT a.example:443",
        "CONNECT, alice:s3cret@a.example:443, b.example, CONNECT a.example:443"})
    void methodAndAuthorityOnly(String method, String uri, String host, String logged) {
        HttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.valueOf(method), uri);
        if (host != null) request.headers().set(HttpHeaderNames.HOST, host);
        assertEquals(logged, Specs.logged(request));
    }

    @ParameterizedTest
    @CsvSource({
        "https://alice:s3cret@a.example:81/x/y?token=s3cret, https://a.example:81/x/y",
        "http://alice:p@ss@a.example?token=s3cret, http://a.example",
        "http://a.example/@me?to=http://b.example/, http://a.example/@me",
        "http://a.example#s3cret, http://a.example",
        "/x@y?to=http://alice:s3cret@b.example/, /x@y",
        "//alice:s3cret@a.example/x, //a.example/x",
        "alice:s3cret@a.example:443, a.example:443",
        // With a "/", "?" or "#" that may stand in a password, the host is unknown, and nothing behind the "@" is shown:
        // that may be a query.
        "http://alice:s3?cret@a.example/x, http://***",
        "http://alice:s3/cret@a.example/x?y, http://***",
        "http://alice:s3#cret@a.example, http://***",
        "http://alice:s3/@a.example/x, http://***",
        "http://alice:81/s3@a.example/x, http://***",
        "http://alice:81/@a.example/x, http://***",
        "http://s3/cret@a.example/x, http://***",
        "http://a@lice:s3/cret@a.example/x, http://***",
        "http://a:b@s3/@a.example/x, http://***",
        "http://a@s3/@a.example/x, http://***",
        "//alice:s3/cret@a.example/x, //***",
        "alice:s3/cret@a.example/x, ***",
        "http://a.example/x@b.example/y, http://***",
        "http://a.example:81?email=a@b&token=s3cret, http://***",
        "http://a.example:81#a@b&token=s3cret, http://***",
        "http://a.example:81/x?email=a@b&to=c@d&token=s3cret, http://***",
        "http://a.example:81/x?email=a#@b&token=s3cret, http://***",
        "http://a:b@a.example/x?email=a@b&token=s3cret, http://***",
        "http://a.example/x@y?email=a@b&token=s3cret, http://***",
        "http://a.example/@x@y?email=a@b&token=s3cret, http://***",
        // No user information.
        "/users/@me, /users/@me",
        "/users/a@b.example, /users/a@b.example",
        "/x?email=a@b&token=s3cret, /x",
        "/x@y#a@b&token=s3cret, /x@y",
        "http://a.example/users/@me?x=a@b, http://a.example/users/@me",
        "http://a.example?email=a@b&token=s3cret, http://a.example",
        "http://a.example/x?email=a@b&to=c@d&token=s3cret, http://a.example/x",
        "http://a.example/x#a@b&token=s3cret, http://a.example/x",
        "http://a.example:81/x?mail=a&token=s3cret, http://a.example:81/x",
        "?token=s3cret, ''",
        "'', ''",
        "*, *"})
    void aUrlWithoutItsSecrets(String url, String logged) {
        assertEquals(logged, HttpLogger.loggedUrl(url));
    }

    /** Whatever stands in user information, a query or a fragment, and wherever a delimiter is in it. */
    @Test
    void noPartOfASecretIsShown() {
        for (String url : SecretUrls.some()) {
            String logged = HttpLogger.loggedUrl(url);
            assertFalse(logged.contains(SecretUrls.SECRET), url + " was logged as " + logged);
            for (HttpMethod method : List.of(HttpMethod.GET, HttpMethod.CONNECT)) {
                String request = Specs.logged(new DefaultHttpRequest(HttpVersion.HTTP_1_1, method, url));
                assertFalse(request.contains(SecretUrls.SECRET), method + " " + url + " was logged as " + request);
            }
        }
    }

    @Test
    void noControlCharacters() {
        HttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/");
        request.headers().set(HttpHeaderNames.HOST, "a\u001b[31m.example\t");
        assertEquals("GET a?[31m.example?", Specs.logged(request));
        assertEquals("http://a?[31m.example/x?", HttpLogger.loggedUrl("http://a\u001b[31m.example/x\n?y"));
        assertEquals("/a?b?c?d?", HttpLogger.loggedUrl("/a\u0085b\u2028c\u2029d\u007f"));
    }
}
