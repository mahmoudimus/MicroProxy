package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class HashPolicyTest {

    @ParameterizedTest
    @ValueSource(strings = {"header=x-user", "cookie=session", "cookie=s;ttl_ms=60000", "cookie=s;ttl_ms=1000;path=/app",
        "source_ip", "query_parameter=user", "header=x-user;terminal", "cookie=s;ttl_ms=2000;path=/;terminal",
        "source_ip;terminal"})
    void itsTextIsReadBack(String text) {
        HashPolicy policy = HashPolicy.parse(text);
        assertEquals(text, policy.toString());
        assertEquals(policy, HashPolicy.parse(policy.toString()));
    }

    @Test
    void theBuilderAndTheTextAgree() {
        assertEquals(HashPolicy.header("x-user").asTerminal(), HashPolicy.parse("header=x-user;terminal"));
        assertEquals(HashPolicy.cookie("s", Duration.ofMinutes(1), "/a"), HashPolicy.parse("cookie=s;ttl_ms=60000;path=/a"));
        assertEquals(HashPolicy.Kind.QUERY_PARAMETER, HashPolicy.parse("query_parameter=u").kind());
        assertTrue(HashPolicy.sourceIp().name().isEmpty());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "header", "header=", "header=a b", "cookie=s;path=/", "cookie=s;ttl_ms=1500",
        "cookie=s;ttl_ms=0", "cookie=s;ttl_ms=x", "cookie=s;ttl_ms=99999999999999", "cookie=s;ttl_ms=1000;ttl_ms=1000",
        "source_ip=x", "header=a;path=/", "header=a;terminal;terminal", "terminal", "uri", "cookie=s;ttl_ms=1000;path=",
        "cookie=s;ttl_ms=" + (Integer.MAX_VALUE + 1L) * 1000})
    void mistakesAreRefused(String text) {
        assertThrows(IllegalArgumentException.class, () -> HashPolicy.parse(text));
    }

    @Test
    void aCookiesTimeIsWholeSecondsAndItsPathPlain() {
        assertThrows(IllegalArgumentException.class, () -> HashPolicy.cookie("s", Duration.ofNanos(1_000_000_001L), null));
        assertThrows(IllegalArgumentException.class, () -> HashPolicy.cookie("s", Duration.ofSeconds(1), "/a b"));
        assertThrows(IllegalArgumentException.class, () -> HashPolicy.cookie("s", Duration.ofSeconds(1), "/a;b"));
        assertEquals(HashPolicy.MAX_COOKIE_TTL, HashPolicy.cookie("s", HashPolicy.MAX_COOKIE_TTL, null).cookieTtl().orElseThrow());
    }
}
