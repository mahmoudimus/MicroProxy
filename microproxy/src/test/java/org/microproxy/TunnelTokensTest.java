package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Bearer tokens per backend: the file and environment formats, rotation, and how tokens are compared. */
class TunnelTokensTest {

    private static final InetSocketAddress AGENT = new InetSocketAddress("127.0.0.1", 40000);

    private static TunnelHello hello(String backend, String authorization) {
        return new TunnelHello(backend, authorization, AGENT, null);
    }

    private static TunnelPrincipal bearer(TunnelTokens tokens, String backend, String token) {
        return tokens.authenticate(hello(backend, "Bearer " + token));
    }

    @Test
    void aFileWithCommentsBlankLinesAndNoFinalLineBreak(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("tunnel-tokens");
        Files.writeString(file, """
                # backend=token

                notebooks=abc123   # the current token
                  grafana = Zm9vYmFy==\r
                notebooks=def456""", StandardCharsets.UTF_8);
        TunnelTokens tokens = TunnelTokens.fromFile(file);
        assertEquals(new TunnelPrincipal("notebooks", "tunnel-tokens#1"), bearer(tokens, "notebooks", "abc123"));
        assertEquals(new TunnelPrincipal("grafana", "tunnel-tokens#2"), bearer(tokens, "grafana", "Zm9vYmFy=="));
        assertEquals(new TunnelPrincipal("notebooks", "tunnel-tokens#3"), bearer(tokens, "notebooks", "def456"));
        assertEquals(List.of("notebooks", "grafana"), List.copyOf(tokens.backends()));
        assertEquals("TunnelTokens[tunnel-tokens: 3 tokens for 2 backends]", tokens.toString());
    }

    @Test
    void anEnvironmentVariableWithCommas() {
        Map<String, String> env = Map.of("TOKENS", "notebooks=abc123, grafana=xyz789,notebooks=def456,");
        TunnelTokens tokens = TunnelTokens.fromEnv("TOKENS", env::get);
        assertEquals(new TunnelPrincipal("notebooks", "$TOKENS#1"), bearer(tokens, "notebooks", "abc123"));
        assertEquals(new TunnelPrincipal("grafana", "$TOKENS#2"), bearer(tokens, "grafana", "xyz789"));
        assertEquals(new TunnelPrincipal("notebooks", "$TOKENS#3"), bearer(tokens, "notebooks", "def456"));
        // And with line breaks, as a file has them.
        TunnelTokens lines = TunnelTokens.fromEnv("TOKENS", Map.of("TOKENS", "notebooks=abc123\ngrafana=xyz789\n")::get);
        assertEquals("grafana", bearer(lines, "grafana", "xyz789").backend());
    }

    @Test
    void anUnsetVariableIsAnError() {
        String e = assertThrows(IllegalArgumentException.class, () -> TunnelTokens.fromEnv("NOPE", name -> null))
                .getMessage();
        assertTrue(e.contains("NOPE is not set"), e);
        assertThrows(IllegalArgumentException.class,
                () -> TunnelTokens.fromEnv("MICROPROXY_TUNNEL_TOKENS_SURELY_UNSET_" + System.nanoTime()));
    }

    @Test
    void twoTokensForOneBackendAreBothAccepted() {
        TunnelTokens tokens = TunnelTokens.parse("notebooks=old-token\nnotebooks=new-token", "t");
        assertEquals("t#1", bearer(tokens, "notebooks", "old-token").agentId());
        assertEquals("t#2", bearer(tokens, "notebooks", "new-token").agentId());
    }

    @Test
    void aTokenIsOnlyGoodForItsOwnBackend() {
        TunnelTokens tokens = TunnelTokens.parse("a=token-for-a\nb=token-for-b", "t");
        assertNull(bearer(tokens, "b", "token-for-a"));
        assertNull(bearer(tokens, "a", "token-for-b"));
        assertNull(bearer(tokens, "c", "token-for-a"), "a backend without tokens");
        assertEquals("a", bearer(tokens, "a", "token-for-a").backend());
    }

    @Test
    void wrongOrMissingCredentialsAreRefused() {
        TunnelTokens tokens = TunnelTokens.parse("a=secret", "t");
        assertNull(bearer(tokens, "a", "Secret"));
        assertNull(bearer(tokens, "a", "secret2"));
        assertNull(bearer(tokens, "a", "secre"));
        assertNull(tokens.authenticate(hello("a", null)));
        assertNull(tokens.authenticate(hello("a", "Basic c2VjcmV0")));
        assertNull(tokens.authenticate(hello("a", "Bearer ")));
        assertNull(tokens.authenticate(hello("a", "Bearersecret")));
        assertNull(tokens.authenticate(hello(null, "Bearer secret")));
        // The scheme is matched without regard to case, and spaces around the token are not part of it.
        assertEquals("a", tokens.authenticate(hello("a", "bearer secret")).backend());
        assertEquals("a", tokens.authenticate(hello("a", "  BEARER   secret  ")).backend());
    }

    @Test
    void invalidEntriesAreErrorsThatNeverShowTheToken() {
        assertError("t line 2: expected backend=token", "a=x1\nno-equals-sign\n");
        assertError("t line 1: the backend name is not valid", "Bad=secret-1");
        assertError("t line 1: the backend name is not valid", "=secret-1");
        assertError("t line 1: the token is empty", "a=");
        assertError("t line 3: the token is not a bearer token", "\n\na=sec ret-1");
        assertError("t line 1: the token is not a bearer token", "a=sec\"ret-1");
        assertError("t line 3: the token is also the token of another backend, on line 1",
                "a=shared-1\nc=x2\nb=shared-1");
        assertError("t has no backend=token entries", "# nothing\n\n");
        assertError("t has no backend=token entries", "");
        assertThrows(IllegalArgumentException.class, () -> TunnelTokens.parse("a=x", " "));
        assertThrows(IllegalArgumentException.class, () -> TunnelTokens.parse("a=x", "line\nbreak"));
    }

    @Test
    void aHelloShowsTheSchemeOfItsAuthorizationButNeverTheCredentials() {
        assertEquals("TunnelHello[backend=notebooks, authorization=Bearer <hidden>, remoteAddress=" + AGENT
                + ", sslSession=null]", hello("notebooks", "Bearer s3cr3t-t0ken").toString());
        for (String authorization : new String[] {"Bearer s3cr3t-t0ken", "  bearer   s3cr3t-t0ken ", "s3cr3t-t0ken",
                "Basic czNjcjN0LXQwa2Vu", "s3cr3t-t0ken more", "Bearer"}) {
            String s = hello("notebooks", authorization).toString();
            assertFalse(s.contains("s3cr3t") || s.contains("czNjcjN0"), s);
        }
        assertTrue(hello("notebooks", "Basic czNjcjN0LXQwa2Vu").toString().contains("authorization=Basic <hidden>"));
        assertTrue(hello("notebooks", null).toString().contains("authorization=null"));
    }

    @Test
    void anEntryThatIsATokenIsNotQuotedInTheError() {
        // A bare base64 token: it splits at its = padding, and the "backend" is the token's body.
        String bare = "q3J5Vt0x9bKZr1mWl4p8sQ2nH7cYfD6eAuGiO0jXkLw=";
        String body = bare.substring(0, bare.length() - 1);
        for (String text : new String[] {bare + "\n", "a=x1\n" + bare, bare.toLowerCase(Locale.ROOT)}) {
            String e = assertThrows(IllegalArgumentException.class,
                    () -> TunnelTokens.parse(text, "$MICROPROXY_TUNNEL_TOKENS")).getMessage();
            assertTrue(e.startsWith("$MICROPROXY_TUNNEL_TOKENS line "), e);
            assertFalse(e.toLowerCase(Locale.ROOT).contains(body.substring(0, 8).toLowerCase(Locale.ROOT)), e);
        }
        // A lowercase hex token with padding: a valid backend name, then an empty token.
        String e = assertThrows(IllegalArgumentException.class, () -> TunnelTokens.parse("3f9a2bc4d5e6f7=", "t"))
                .getMessage();
        assertTrue(e.startsWith("t line 1: the token is empty"), e);
        assertFalse(e.contains("3f9a2bc4"), e);
        // The same token for two backends names neither of them, only the lines.
        e = assertThrows(IllegalArgumentException.class,
                () -> TunnelTokens.parse("3f9a2bc4d5e6f7=shared-1\nb=shared-1", "t")).getMessage();
        assertFalse(e.contains("3f9a2bc4"), e);
    }

    private static void assertError(String expected, String text) {
        String e = assertThrows(IllegalArgumentException.class, () -> TunnelTokens.parse(text, "t")).getMessage();
        assertTrue(e.startsWith(expected), e);
        for (String secret : new String[] {"secret-1", "sec ret-1", "shared-1", "sec\"ret-1"}) {
            assertFalse(e.contains(secret), e);
        }
    }

    @Test
    void aTokenListedTwiceForItsBackendCountsOnce() {
        TunnelTokens tokens = TunnelTokens.parse("a=same\na=same", "t");
        assertEquals("TunnelTokens[t: 1 token for 1 backend]", tokens.toString());
        assertEquals("t#1", bearer(tokens, "a", "same").agentId());
    }

    @Test
    void tokensAreComparedInConstantTimeEachWithEveryTokenOfTheBackend() {
        TunnelTokens tokens = TunnelTokens.parse("a=first\na=second\na=third\nb=other", "t");
        // The comparison is MessageDigest.isEqual, which takes as long whatever the bytes are.
        assertSame(TunnelTokens.CONSTANT_TIME, tokens.equality);
        byte[] x = {1, 2, 3};
        assertTrue(TunnelTokens.CONSTANT_TIME.test(x, new byte[] {1, 2, 3}));
        assertFalse(TunnelTokens.CONSTANT_TIME.test(x, new byte[] {1, 2, 4}));

        List<byte[][]> compared = new ArrayList<>();
        TunnelTokens watched = tokens.withEquality((presented, known) -> {
            compared.add(new byte[][] {presented, known});
            return MessageDigest.isEqual(presented, known);
        });
        // A match on the first token still compares the others: the time does not tell which matched.
        assertEquals("t#1", bearer(watched, "a", "first").agentId());
        assertEquals(3, compared.size());
        compared.clear();
        assertEquals("t#3", bearer(watched, "a", "third").agentId());
        assertEquals(3, compared.size());
        compared.clear();
        assertNull(bearer(watched, "a", "wrong"));
        assertEquals(3, compared.size());
        // Digests are compared, of one length whatever the token's: its length does not show either.
        for (byte[][] pair : compared) {
            assertEquals(32, pair[0].length);
            assertEquals(32, pair[1].length);
        }
        compared.clear();
        assertNull(bearer(watched, "b", "a-much-longer-token-than-the-others-by-far"));
        assertEquals(1, compared.size());
        assertEquals(32, compared.get(0)[0].length);
    }

    @Test
    void principalsCheckTheirNames() {
        assertThrows(IllegalArgumentException.class, () -> new TunnelPrincipal("A", "id"));
        assertThrows(IllegalArgumentException.class, () -> new TunnelPrincipal("", "id"));
        assertThrows(NullPointerException.class, () -> new TunnelPrincipal(null, "id"));
        assertThrows(IllegalArgumentException.class, () -> new TunnelPrincipal("a", " "));
        assertThrows(IllegalArgumentException.class, () -> new TunnelPrincipal("a", "x\ny"));
        assertThrows(NullPointerException.class, () -> new TunnelPrincipal("a", null));
        assertTrue(TunnelPrincipal.isValidBackend("my-backend_2"));
        assertFalse(TunnelPrincipal.isValidBackend("_x"));
        assertFalse(TunnelPrincipal.isValidBackend(null));
    }
}
