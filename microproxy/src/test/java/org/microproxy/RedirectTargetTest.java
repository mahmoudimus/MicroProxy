package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The negative control of the redirect tests: a client that does follow redirects reaches the
 * second server of a {@link RedirectTarget}, so a test that finds {@link RedirectTarget#landings()}
 * at zero has shown that its client did not follow.
 */
class RedirectTargetTest {

    @ParameterizedTest
    @ValueSource(ints = {301, 302, 303, 307, 308})
    void aFollowingClientLandsAndANonFollowingOneDoesNot(int status) throws Exception {
        try (RedirectTarget target = new RedirectTarget(status)) {
            HttpRequest request = HttpRequest.newBuilder(URI.create(target.url("/x")))
                    .POST(HttpRequest.BodyPublishers.ofString("q")).build();
            HttpClient never = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
            assertEquals(status, never.send(request, HttpResponse.BodyHandlers.ofString()).statusCode());
            assertEquals(0, target.landings());
            HttpClient always = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.ALWAYS).build();
            assertEquals(200, always.send(request, HttpResponse.BodyHandlers.ofString()).statusCode());
            assertEquals(1, target.landings());
            assertEquals(2, target.redirects());
        }
    }
}
