package org.microproxy.dns;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.URI;
import java.time.Duration;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.RedirectTarget;

/**
 * The DNS-over-HTTPS client never follows a redirect: a resolver that answers with one is a failed
 * resolver (the next in a failover list is tried), and the server it points to is never connected
 * to, whatever it is (a name that resolves to an internal address, a plain {@code http} URL).
 */
class DohRedirectTest {

    @ParameterizedTest
    @ValueSource(ints = {301, 302, 303, 307, 308})
    void aRedirectingResolverFailsAndNothingIsFollowed(int status) throws Exception {
        try (RedirectTarget target = new RedirectTarget(status)) {
            DnsTransport doh = DnsTransport.https(URI.create(target.url("/dns-query")), Duration.ofSeconds(5));
            IOException e = assertThrows(IOException.class, () -> doh.exchange(new byte[] {1, 2, 3}));
            assertTrue(e.getMessage().contains("HTTP " + status), e.getMessage());
            assertEquals(1, target.redirects());
            assertEquals(0, target.landings(), "the redirect was not followed");
        }
    }
}
