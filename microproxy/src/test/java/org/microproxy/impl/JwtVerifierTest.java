package org.microproxy.impl;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.JwtTestSupport.base64url;
import static org.microproxy.JwtTestSupport.jwks;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.JwtProvider;
import org.microproxy.JwtTestSupport.Signer;
import org.microproxy.ReverseRoutes.JwtRule;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpVersion;
import org.microproxy.impl.JwtToken.Refused;
import org.microproxy.impl.JwtToken.Status;
import org.microproxy.stats.StatsRegistry;

/** Tokens and keys ({@link JwtVerifier}, {@link JwtKeys}, {@link JwksSource}): what is genuine, and what only looks so. */
class JwtVerifierTest {

    private static final long NOW = 1_800_000_000L;
    private static final Signer RSA = new Signer("r", "RS256");
    private static final Signer EC = new Signer("e", "ES256");
    private static final Signer ATTACKER = new Signer("r", "RS256");
    /** Every signature may be checked. */
    private static final JwtVerifier.Gate OPEN = new JwtVerifier.Gate() {
        @Override
        public boolean enter() {
            return true;
        }

        @Override
        public void leave(boolean genuine) {}
    };
    private static final String GOOD = claims("");

    private final AtomicLong seconds = new AtomicLong(NOW);
    private final AtomicLong nanos = new AtomicLong();
    private long fraction;
    private final StatsRegistry stats = StatsRegistry.create();

    private long millis() {
        return seconds.get() * 1000 + fraction;
    }
    private final AtomicInteger hits = new AtomicInteger();
    private final ScheduledThreadPoolExecutor timer = new ScheduledThreadPoolExecutor(1);

    @AfterEach
    void tearDown() {
        timer.shutdownNow();
    }

    /** Claims that hold at {@link #NOW}, and {@code more}, starting with a comma. */
    private static String claims(String more) {
        return "{\"iss\":\"https://id.test\",\"sub\":\"ann\",\"aud\":\"api\",\"exp\":" + (NOW + 100) + more + "}";
    }

    private static JwtProvider provider(String more) {
        return JwtProvider.parse("corp=issuer:https://id.test audiences:api local_jwks:unused " + more);
    }

    private JwtVerifier verifier(String more, String jwks) {
        return new JwtVerifier(provider(more), new JwksSource("corp", JwtKeys.parse(jwks.getBytes(UTF_8))), this::millis,
                hits::incrementAndGet, () -> { });
    }

    private JwtVerifier verifier() {
        return verifier("", jwks(RSA.jwk(""), EC.jwk("")));
    }

    private Status status(JwtVerifier v, String token) {
        try {
            assertEquals("ann", v.verify(token, OPEN).identity().subject().orElse(null));
            return Status.OK;
        } catch (Refused e) {
            return e.status;
        }
    }

    // ---- genuine ones -------------------------------------------------------------------------------------

    record Vector(String name, String jwk, String token) {
        @Override
        public String toString() {
            return name;
        }
    }

    /** From RFC 7515 appendix A, RFC 7520 section 4 and RFC 8037 appendix A, and tokens made and checked by another implementation. */
    static Stream<Vector> vectors() throws IOException {
        try (var in = JwtVerifierTest.class.getResourceAsStream("/jwt-vectors.txt")) {
            return new String(in.readAllBytes(), UTF_8).lines().map(l -> l.split("\t")).map(f -> new Vector(f[0], f[1], f[2]));
        }
    }

    private static boolean genuine(Vector v, String token) {
        String[] parts = token.split("\\.", -1);
        Map<String, Object> header = StrictJson.object(JwtToken.decode(parts[0]));
        List<JwtKeys.Key> keys = JwtKeys.parse(jwks(v.jwk).getBytes(UTF_8)).fitting((String) header.get("kid"),
                (String) header.get("alg"));
        return keys.stream().anyMatch(k -> k.verifies((String) header.get("alg"), (parts[0] + "." + parts[1]).getBytes(UTF_8),
                JwtToken.decode(parts[2])));
    }

    @ParameterizedTest
    @MethodSource("vectors")
    void theStandardsTokensVerifyAndAChangedOneDoesNot(Vector v) {
        assertTrue(genuine(v, v.token));
        String[] parts = v.token.split("\\.", -1);
        for (int part = 1; part <= 2; part++) {
            byte[] bytes = JwtToken.decode(parts[part]);
            for (int i : new int[] {0, bytes.length / 2, bytes.length - 1}) {
                byte[] changed = bytes.clone();
                changed[i] ^= 1;
                String[] p = parts.clone();
                p[part] = base64url(changed);
                assertFalse(genuine(v, String.join(".", p)), v + " part " + part + " byte " + i);
            }
        }
        byte[] signature = JwtToken.decode(parts[2]);
        for (byte[] wrong : new byte[][] {new byte[0], new byte[signature.length], Arrays.copyOf(signature, signature.length + 1),
            Arrays.copyOf(signature, signature.length - 1)}) {
            assertFalse(genuine(v, parts[0] + "." + parts[1] + "." + base64url(wrong)), v + " of " + wrong.length);
        }
    }

    @ParameterizedTest
    @MethodSource("vectors")
    void anotherImplementationsTokensAreRead(Vector v) throws Refused {
        if (!v.name.startsWith("Other-")) return;
        var identity = verifier("", jwks(v.jwk)).verify(v.token, OPEN).identity();
        assertEquals("corp/jos\u00e9", identity.id().orElseThrow());
        assertEquals("[\"a\",\"b\"]", identity.claimText("realm.roles").orElseThrow());
        assertFalse(identity.toString().contains("jos"));
    }

    @Test
    void theStandardsExampleKeySetHasItsSigningKey() {
        // RFC 7517 appendix A.1: an EC key for encryption, and an RSA key.
        String rsa = RSA.jwk(",\"alg\":\"RS256\"");
        assertEquals(1, JwtKeys.parse(jwks(EC.jwk(",\"use\":\"enc\""), rsa).getBytes(UTF_8)).size());
    }

    // ---- forged ones --------------------------------------------------------------------------------------

    @Test
    void anAlgorithmIsNotTheClientsToChoose() throws Exception {
        JwtVerifier v = verifier();
        assertEquals(Status.OK, status(v, RSA.token(GOOD)));
        assertEquals(Status.OK, status(v, EC.token(GOOD)));
        for (String none : new String[] {"none", "None", "NONE", "nOnE", ""}) {
            assertEquals(Status.BAD_ALG, status(v, base64url("{\"alg\":\"" + none + "\"}") + "." + base64url(GOOD) + "."), none);
        }
        // The public key, which anyone has, as the secret of an HMAC.
        String signed = base64url("{\"alg\":\"HS256\",\"kid\":\"r\"}") + "." + base64url(GOOD);
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
        mac.init(new javax.crypto.spec.SecretKeySpec(RSA.publicKey(), "HmacSHA256"));
        assertEquals(Status.BAD_ALG, status(v, signed + "." + base64url(mac.doFinal(signed.getBytes(UTF_8)))));
        // One key's kind under another's algorithm.
        assertEquals(Status.NO_KEY, status(v, RSA.token("{\"alg\":\"ES256\",\"kid\":\"r\"}", GOOD)));
        assertEquals(Status.NO_KEY, status(v, EC.token("{\"alg\":\"ES384\",\"kid\":\"e\"}", GOOD)));
        assertEquals(Status.NO_KEY, status(v, EC.token("{\"alg\":\"EdDSA\",\"kid\":\"e\"}", GOOD)));
        assertEquals(Status.NOT_GENUINE, status(v, RSA.token("{\"alg\":\"PS256\",\"kid\":\"r\"}", GOOD)));
        assertEquals(Status.NOT_GENUINE, status(v, RSA.token("{\"alg\":\"RS512\",\"kid\":\"r\"}", GOOD)));
        // Only what the provider lists.
        assertEquals(Status.BAD_ALG, status(verifier("algorithms:ES256", jwks(RSA.jwk(""))), RSA.token(GOOD)));
    }

    @Test
    void aKeyServesOnlyWhatItIsFor() {
        for (String more : new String[] {",\"use\":\"enc\"", ",\"key_ops\":[\"sign\"]", ",\"key_ops\":\"verify\"", ",\"d\":\"AQAB\"",
            ",\"use\":1", ",\"alg\":null"}) {
            assertThrows(IllegalArgumentException.class, () -> verifier("", jwks(RSA.jwk(more))), more);
        }
        assertEquals(Status.NO_KEY, status(verifier("", jwks(RSA.jwk(",\"alg\":\"RS512\""))), RSA.token(GOOD)));
        assertEquals(Status.OK, status(verifier("", jwks(RSA.jwk(",\"alg\":\"RS256\",\"use\":\"sig\",\"key_ops\":[\"verify\"]"))),
                RSA.token(GOOD)));
        // A secret in a public set is none.
        assertThrows(IllegalArgumentException.class, () -> verifier("", jwks("{\"kty\":\"oct\",\"kid\":\"r\",\"k\":\"c2VjcmV0\"}")));
    }

    @Test
    void theTokensOwnKeysAreNotBelieved() {
        JwtVerifier v = verifier();
        assertEquals(Status.NOT_GENUINE, status(v, ATTACKER.token(GOOD)), "another's key under the kid");
        for (String more : List.of("\"jwk\":" + ATTACKER.jwk(""), "\"jku\":\"https://evil.test/jwks\"", "\"x5u\":\"https://evil.test/c\"",
                "\"x5c\":[\"AAAA\"]")) {
            assertEquals(Status.NOT_GENUINE, status(v, ATTACKER.token("{\"alg\":\"RS256\"," + more + "}", GOOD)), more);
        }
        // A kid is compared, never used as a path, a query or an expression.
        for (String kid : List.of("../../dev/null", "r' OR '1'='1", ".*", "", "r\\u0000", "R")) {
            assertEquals(Status.NO_KEY, status(v, ATTACKER.token("{\"alg\":\"RS256\",\"kid\":\"" + kid + "\"}", GOOD)), kid);
        }
        assertEquals(Status.BAD_HEADER, status(v, RSA.token("{\"alg\":\"RS256\",\"kid\":7}", GOOD)));
        assertEquals(Status.OK, status(v, RSA.token("{\"alg\":\"RS256\"}", GOOD)), "without a kid, any key that fits");
    }

    @Test
    void anEcdsaSignatureIsTwoNumbersOfFullLengthInRange() {
        JwtVerifier v = verifier();
        String signed = base64url("{\"alg\":\"ES256\",\"kid\":\"e\"}") + "." + base64url(GOOD);
        byte[] good = EC.sign(signed, "SHA256withECDSAinP1363Format");
        assertEquals(Status.OK, status(v, signed + "." + base64url(good)));
        byte[] zeroR = good.clone();
        Arrays.fill(zeroR, 0, 32, (byte) 0);
        byte[] zeroS = good.clone();
        Arrays.fill(zeroS, 32, 64, (byte) 0);
        byte[] over = new byte[64];
        Arrays.fill(over, (byte) 0xff);
        for (byte[] wrong : List.of(new byte[64], zeroR, zeroS, over, EC.sign(signed, "SHA256withECDSA"), Arrays.copyOf(good, 63),
                Arrays.copyOf(good, 128))) {
            // (Other claims: this token is known by now.)
            assertEquals(Status.NOT_GENUINE, status(v, signed + "." + base64url(wrong)));
        }
    }

    @Test
    void aTokenHasOneSpelling() {
        JwtVerifier v = verifier();
        String token = RSA.token(GOOD);
        String[] p = token.split("\\.");
        for (String wrong : List.of("", ".", "..", "...", p[0] + "." + p[1], token + ".", token + ".a.b", "." + token, token + "=",
                token + "==", p[0] + "=." + p[1] + "." + p[2], token + "\n", " " + token, token.replace('-', '+').replace('_', '/') + "+",
                p[0] + "." + p[1] + ".*", token + "a".repeat(JwtToken.MAX_LENGTH))) {
            assertEquals(Status.BAD_FORMAT, status(v, wrong), wrong.length() < 100 ? wrong : "of " + wrong.length());
        }
        // A genuine one that is too long, and one that is not.
        String filled = RSA.token(claims(",\"x\":\"" + "a".repeat(11_000) + "\""));
        String tooLong = RSA.token(claims(",\"x\":\"" + "a".repeat(13_000) + "\""));
        assertTrue(filled.length() < JwtToken.MAX_LENGTH && tooLong.length() > JwtToken.MAX_LENGTH);
        assertEquals(Status.OK, status(v, filled));
        assertEquals(Status.BAD_FORMAT, status(v, tooLong));
        // Bits no byte has: a second spelling of the last one. (256 bytes are 342 characters, the last with four spare bits.)
        char last = token.charAt(token.length() - 1);
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        assertEquals(Status.BAD_FORMAT, status(v, token.substring(0, token.length() - 1) + alphabet.charAt(alphabet.indexOf(last) + 1)));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "{\"alg\":\"RS256\",\"alg\":\"RS256\"}", "{\"alg\":\"none\",\"\\u0061lg\":\"RS256\"}", "{\"alg\":\"RS256\"}x", "{\"alg\":\"RS256\",}",
        "{\"alg\":'RS256'}", "{alg:\"RS256\"}", "[\"RS256\"]", "\"RS256\"", "{\"alg\":\"RS256\"", "{\"alg\":\"RS256\",\"x\":\"\\ud800\"}", "{\"alg\":\"RS256\",\"x\":\"\\udc00\"}", "{\"alg\":\"RS256\",\"x\":\"\\udc00\\udc00\"}",
        "{\"alg\":\"RS256\",\"x\":\"\\ud800x\"}",
        "{\"alg\":\"RS256\",\"x\":\"\t\"}", "{\"alg\":\"RS256\",\"x\":01}", "{\"alg\":\"RS256\",\"x\":NaN}", "{\"alg\":\"RS256\",\"x\":1e9999}",
        "{\"alg\":\"RS256\",\"x\":\"\\x41\"}", "{\"alg\":\"RS256\"}\u00a0"})
    void aHeaderIsOneJsonObjectThatReadsOneWay(String header) {
        assertEquals(Status.BAD_HEADER, status(verifier(), RSA.token(header, GOOD)));
    }

    @Test
    void criticalFieldsAndDoubledClaimsAreRefused() {
        JwtVerifier v = verifier();
        assertEquals(Status.CRITICAL, status(v, RSA.token("{\"alg\":\"RS256\",\"crit\":[\"exp\"],\"exp\":1}", GOOD)));
        assertEquals(Status.CRITICAL, status(v, RSA.token("{\"alg\":\"RS256\",\"crit\":null}", GOOD)));
        assertEquals(Status.BAD_PAYLOAD, status(v, RSA.token(claims(",\"sub\":\"bob\""))));
        assertEquals(Status.BAD_PAYLOAD, status(v, RSA.token(claims(",\"a\":{\"b\":1,\"b\":2}"))));
        assertEquals(Status.BAD_PAYLOAD, status(v, RSA.token(claims(",\"a\":" + "[".repeat(5000) + "]".repeat(5000)))));
        assertEquals(Status.BAD_CLAIM, status(v, RSA.token(claims("").replace("\"ann\"", "7"))), "a subject is a string");
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "exp:59 past           | \"exp\":1799999941 | OK",
        "exp:60 past           | \"exp\":1799999940 | EXPIRED",
        "exp:a fraction        | \"exp\":1799999940.5 | OK",
        "exp:none              | \"x\":1            | NO_EXPIRATION",
        "exp:text              | \"exp\":\"1900000000\" | BAD_CLAIM",
        "exp:negative          | \"exp\":-1         | BAD_CLAIM",
        "exp:beyond a double   | \"exp\":1e999      | BAD_CLAIM",
        "exp:null              | \"exp\":null       | NO_EXPIRATION",
        "nbf:60 ahead          | \"exp\":1900000000,\"nbf\":1800000060 | OK",
        "nbf:61 ahead          | \"exp\":1900000000,\"nbf\":1800000061 | NOT_YET_VALID",
        "iat:an hour ahead     | \"exp\":1900000000,\"iat\":1800003600 | OK",
    })
    void timesHoldWithinTheClocksDifference(String what, String times, Status expected) {
        String token = RSA.token("{\"iss\":\"https://id.test\",\"sub\":\"ann\",\"aud\":\"api\"," + times + "}");
        assertEquals(expected, status(verifier(), token), what);
        if (expected == Status.NO_EXPIRATION) {
            assertEquals(Status.OK, status(verifier("require_expiration:false", RSA.jwks()), token));
        }
    }

    /** The clock and the token's times to one precision: neither is cut to whole seconds. */
    @Test
    void timesHaveFractions() {
        fraction = 750;
        for (String[] each : new String[][] {{"1799999941", "1800000060.5", "OK"}, {"1799999941", "1800000060.8", "NOT_YET_VALID"},
            {"1799999940.5", "0", "EXPIRED"}, {"1799999940.8", "0", "OK"}}) {
            String token = RSA.token("{\"iss\":\"https://id.test\",\"sub\":\"ann\",\"aud\":\"api\",\"exp\":" + each[0] + ",\"nbf\":" + each[1] + "}");
            assertEquals(Status.valueOf(each[2]), status(verifier(), token), String.join(" ", each));
        }
    }

    /** A subject is a name: with a line break in it, it could pass for two of them, or for a line of a log. */
    @Test
    void aSubjectHasNoControlCharacters() {
        for (String c : List.of("\\n", "\\r", "\\u0000", "\\t", "\\u001b", "\\u007f", "\\u0085", "\\u2028", "\\u2029")) {
            assertEquals(Status.BAD_CLAIM, status(verifier(), RSA.token(claims("").replace("ann", "ann" + c + "root"))), c);
        }
    }

    /** A token that names no key costs as many checks as it has keys to try: few, or none. */
    @Test
    void aTokenIsTriedAgainstAFewKeysOnly() {
        for (int n : new int[] {JwtVerifier.MAX_TRIED, JwtVerifier.MAX_TRIED + 1}) {
            String[] others = Stream.generate(() -> RSA.jwk("")).limit(n).toArray(String[]::new);
            for (int i = 0; i < n; i++) others[i] = others[i].replace("\"kid\":\"r\"", "\"kid\":\"r" + i + "\"");
            Status expected = n > JwtVerifier.MAX_TRIED ? Status.NO_KEY : Status.OK;
            assertEquals(expected, status(verifier("", jwks(others)), RSA.token("{\"alg\":\"RS256\"}", GOOD)), n + " keys");
            assertEquals(Status.OK, status(verifier("", jwks(others)), RSA.token("{\"alg\":\"RS256\",\"kid\":\"r1\"}", GOOD)));
        }
    }

    /** Keys that could not be fetched again for too long may have been withdrawn: they let no one in, known tokens neither. */
    @Test
    void oldKeysAreNotUsedForEver() {
        String[] answer = {RSA.jwks()};
        JwksSource keys = new JwksSource("corp", () -> {
            if (answer[0] == null) throw new IOException("down");
            return answer[0].getBytes(UTF_8);
        }, Duration.ofMinutes(10), Duration.ofHours(24), timer, nanos::get, () -> { }, () -> { });
        JwtVerifier v = new JwtVerifier(provider(""), keys, this::millis, () -> { }, () -> { });
        JwksSource.await(keys.refresh());
        assertEquals(Status.OK, status(v, RSA.token(GOOD)));
        answer[0] = null;
        JwksSource.await(keys.refresh());
        nanos.addAndGet(Duration.ofHours(24).plusMinutes(10).toNanos() - 1);
        assertEquals(Status.OK, status(v, RSA.token(GOOD)));
        assertEquals(24 * 3600 + 599, keys.ageNanos() / 1_000_000_000);
        nanos.incrementAndGet();
        assertEquals(Status.NO_KEYS, status(v, RSA.token(GOOD)));
        assertEquals(Status.NO_KEYS, status(v, RSA.token(claims(",\"n\":1"))));
        answer[0] = RSA.jwks();
        nanos.addAndGet(JwksSource.ON_DEMAND_INTERVAL.toNanos());
        assertEquals(Status.OK, status(v, RSA.token(GOOD)));
        assertEquals(0, keys.ageNanos());
    }

    @Test
    void aFetchEndsWithItsSource() throws Exception {
        CountDownLatch started = new CountDownLatch(1);
        java.util.concurrent.atomic.AtomicBoolean ended = new java.util.concurrent.atomic.AtomicBoolean();
        JwksSource keys = new JwksSource("corp", () -> {
            started.countDown();
            try {
                new CountDownLatch(1).await();
                throw new IllegalStateException();
            } catch (InterruptedException e) {
                throw new IOException(e);
            } finally {
                ended.set(true);
            }
        }, Duration.ofDays(1), Duration.ofDays(1), timer, nanos::get, () -> { }, () -> { });
        var fetch = keys.refresh();
        started.await();
        keys.close();
        assertTrue(ended.get(), "stopped, and waited for");
        assertTrue(fetch.isDone(), "nor does anyone wait for it");
    }

    @Test
    void onlyAGenuineTokenLearnsThatItsAudienceIsWrong() {
        JwtVerifier v = verifier();
        for (String aud : List.of("\"other\"", "[]", "[\"other\"]", "\"API\"", "\"api/\"", "null")) {
            String claims = claims("").replace("\"aud\":\"api\"", "\"aud\":" + aud);
            assertEquals(Status.AUDIENCE, status(v, RSA.token(claims)), aud);
            assertEquals(Status.AUDIENCE, status(v, RSA.token(claims)), "known by now");
            assertEquals(Status.NOT_GENUINE, status(v, ATTACKER.token(claims)), aud);
        }
        assertEquals(Status.OK, status(v, RSA.token(claims("").replace("\"api\"", "[\"x\",\"api\"]"))));
        assertEquals(Status.BAD_CLAIM, status(v, RSA.token(claims("").replace("\"api\"", "[1,\"api\"]"))));
        assertEquals(Status.OK, status(new JwtVerifier(JwtProvider.parse("corp=issuer:https://id.test audiences:* local_jwks:x"),
                new JwksSource("corp", JwtKeys.parse(RSA.jwks().getBytes(UTF_8))), this::millis, () -> { }, () -> { }),
                RSA.token(claims("").replace("\"aud\":\"api\",", ""))));
    }

    @Test
    void anotherIssuersTokenIsNotThisOnes() {
        JwtVerifier v = verifier();
        for (String iss : List.of("\"https://id.test/\"", "\"https://ID.test\"", "\"https://evil.test\"", "null", "[\"https://id.test\"]")) {
            assertEquals(Status.UNKNOWN_ISSUER, status(v, RSA.token(claims("").replace("\"https://id.test\"", iss))), iss);
        }
    }

    // ---- known ones ----------------------------------------------------------------------------------------

    @Test
    void aKnownTokenEndsWithItsTimeAndWithItsKey() {
        List<String> sets = new ArrayList<>(List.of(RSA.jwks(), jwks(EC.jwk("")), jwks(ATTACKER.jwk(""), EC.jwk(""))));
        JwksSource keys = new JwksSource("corp", () -> sets.removeFirst().getBytes(UTF_8), Duration.ofDays(1), Duration.ofDays(1), timer, nanos::get,
                () -> { }, () -> { });
        JwtVerifier v = new JwtVerifier(provider(""), keys, this::millis, hits::incrementAndGet, () -> { });
        JwksSource.await(keys.refresh());
        String token = RSA.token(GOOD);
        assertEquals(Status.OK, status(v, token));
        assertEquals(Status.OK, status(v, token));
        assertEquals(1, hits.get());
        seconds.set(NOW + 160);
        assertEquals(Status.EXPIRED, status(v, token));
        seconds.set(NOW);
        JwksSource.await(keys.refresh());
        assertEquals(Status.NOT_GENUINE, status(v, token), "its key is gone, and the one fetched for its kid is another");
        assertEquals(0, v.cached());
        assertEquals(2, hits.get());
    }

    @Test
    void theKnownTokensAreBounded() {
        JwtVerifier v = verifier("", jwks(EC.jwk("")));
        for (int i = 0; i < JwtVerifier.MAX_CACHED + 20; i++) assertEquals(Status.OK, status(v, EC.token(claims(",\"n\":" + i))));
        assertEquals(JwtVerifier.MAX_CACHED, v.cached());
        v.close();
        assertEquals(0, v.cached());
    }

    // ---- keys ----------------------------------------------------------------------------------------------

    @Test
    void aHostileKeySetIsRefusedWithoutItsText() {
        String weak = RSA.jwk("").replaceAll("\"n\":\"[^\"]*\"", "\"n\":\"" + base64url(filled(128)) + "\"");
        String huge = RSA.jwk("").replaceAll("\"n\":\"[^\"]*\"", "\"n\":\"" + base64url(filled(2048)) + "\"");
        String even = RSA.jwk("").replace("\"e\":\"AQAB\"", "\"e\":\"AQAA\"");
        String longExponent = RSA.jwk("").replace("\"e\":\"AQAB\"", "\"e\":\"" + base64url(filled(200)) + "\"");
        String offCurve = EC.jwk("").replaceAll("\"y\":\"[^\"]*\"", "\"y\":\"" + base64url(filled(32)) + "\"");
        String shortPoint = EC.jwk("").replaceAll("\"x\":\"[^\"]*\"", "\"x\":\"AQAB\"");
        String[] many = new String[JwtKeys.MAX_KEYS + 1];
        Arrays.fill(many, RSA.jwk(""));
        for (String set : List.of("", "[]", "{}", "{\"keys\":{}}", "{\"keys\":[]}", "{\"keys\":[1,null,\"s3cret\"]}", jwks(weak), jwks(huge), jwks(even),
                jwks(longExponent), jwks(offCurve), jwks(shortPoint), jwks(many), "<html>s3cret</html>",
                "{\"keys\":" + "[".repeat(100_000), "{\"keys\":[],\"keys\":[" + RSA.jwk("") + "]}", RSA.jwks() + " ".repeat(JwtKeys.MAX_BYTES))) {
            String message = assertThrows(IllegalArgumentException.class, () -> JwtKeys.parse(set.getBytes(UTF_8))).getMessage();
            assertFalse(message.contains("s3cret"), message);
            assertTrue(message.length() < 200, message);
        }
        // What is not understood is left out, and the rest is used.
        assertEquals(1, JwtKeys.parse(jwks(weak, offCurve, "{\"kty\":\"new\"}", RSA.jwk("")).getBytes(UTF_8)).size());
    }

    private static byte[] filled(int n) {
        byte[] b = new byte[n];
        Arrays.fill(b, (byte) 0xff);
        return b;
    }

    @Test
    void keysStayWhenAFetchFailsAndUnknownIdsCauseOneNowAndThen() throws Exception {
        AtomicInteger fetches = new AtomicInteger();
        AtomicInteger good = new AtomicInteger();
        AtomicInteger bad = new AtomicInteger();
        String[] answer = {null};
        CountDownLatch[] hold = {new CountDownLatch(0)};
        // (The test's clock stands still, and so does what goes by it: no retry comes by itself.)
        List<Long> waits = new java.util.concurrent.CopyOnWriteArrayList<>();
        ScheduledThreadPoolExecutor later = new ScheduledThreadPoolExecutor(1) {
            @Override
            public <V> java.util.concurrent.ScheduledFuture<V> schedule(java.util.concurrent.Callable<V> task, long delay, TimeUnit unit) {
                waits.add(unit.toMillis(delay));
                return super.schedule(task, 1, TimeUnit.DAYS);
            }
        };
        JwksSource keys = new JwksSource("corp", () -> {
            fetches.incrementAndGet();
            try {
                hold[0].await();
            } catch (InterruptedException e) {
                throw new IOException(e);
            }
            if (answer[0] == null) throw new IOException("down");
            return answer[0].getBytes(UTF_8);
        }, Duration.ofDays(1), Duration.ofDays(1), later, nanos::get, good::incrementAndGet, bad::incrementAndGet);
        JwtVerifier v = new JwtVerifier(provider(""), keys, this::millis, () -> { }, () -> { });
        assertEquals(Status.NO_KEYS, status(v, RSA.token(GOOD)));
        assertEquals(1, bad.get());
        assertEquals(Status.NO_KEYS, status(v, RSA.token(GOOD)));
        assertEquals(1, fetches.get(), "a token cannot cause another so soon");

        answer[0] = RSA.jwks();
        nanos.addAndGet(JwksSource.ON_DEMAND_INTERVAL.toNanos());
        assertEquals(Status.OK, status(v, RSA.token(GOOD)));
        JwtKeys before = keys.keys();
        for (String broken : new String[] {null, "{}", "{\"keys\":[{\"kty\":\"oct\",\"k\":\"AA\"}]}"}) {
            answer[0] = broken;
            JwksSource.await(keys.refresh());
            assertSame(before, keys.keys());
        }
        assertEquals(4, bad.get());

        // Many at once with a new key wait for one fetch.
        answer[0] = jwks(EC.jwk(""));
        nanos.addAndGet(JwksSource.ON_DEMAND_INTERVAL.toNanos());
        hold[0] = new CountDownLatch(1);
        int count = fetches.get();
        List<Thread> threads = new ArrayList<>();
        AtomicInteger ok = new AtomicInteger();
        for (int i = 0; i < 20; i++) {
            threads.add(Thread.ofVirtual().start(() -> {
                if (status(v, EC.token(GOOD)) == Status.OK) ok.incrementAndGet();
            }));
        }
        org.microproxy.TestSupport.eventually("a fetch", () -> fetches.get() == count + 1);
        hold[0].countDown();
        for (Thread t : threads) t.join();
        assertEquals(20, ok.get());
        assertEquals(count + 1, fetches.get());
        keys.close();
        JwksSource.await(keys.refresh());
        assertEquals(count + 1, fetches.get(), "none once closed");
        later.shutdownNow();
        // A failed one is tried again after a second, then two, then four; one that worked, as often as told.
        assertEquals(List.of(1000L, 86_400_000L, 1000L, 2000L, 4000L, 86_400_000L), waits);
    }

    /** A provider that a reload brings fetches as the reload says, and by itself only once it is in use; one that stays, on. */
    @Test
    void aNewProviderPlansNoFetchBeforeItIsInUse() {
        JwtAuthentication before = authentication(A);
        before.start();
        assertEquals(1, before.planned());
        JwtAuthentication next = new JwtAuthentication(Stream.of(A, B).map(JwtProvider::parse).toList(), false,
                p -> () -> (p.name().equals("b") ? EC : RSA).jwks().getBytes(UTF_8), new ProxyStats.JwtStats(stats, "y."), nanos::get,
                this::millis, before);
        assertEquals(List.of(), next.startBeside(before, ScopedState.Within.HERE));
        assertEquals(1, next.planned(), "the new one's next fetch would go by the settings in use");
        next.replace(before);
        assertEquals(2, next.planned());
        next.close();
    }

    /** Two providers with one file have the same keys, those of the digest, whoever replaces the file meanwhile. */
    @Test
    void oneFileIsReadOnceForAll(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        java.nio.file.Path file = java.nio.file.Files.writeString(dir.resolve("keys.json"), RSA.jwks());
        List<JwtProvider> two = Stream.of("a", "b").map(n -> JwtProvider.parse(n + "=issuer:https://" + n + ".test audiences:x local_jwks:\"" + file
                + "\"")).toList();
        java.util.concurrent.atomic.AtomicBoolean over = new java.util.concurrent.atomic.AtomicBoolean();
        Thread writer = Thread.ofPlatform().start(() -> {
            for (int i = 0; !over.get(); i++) {
                try {
                    java.nio.file.Path next = java.nio.file.Files.writeString(dir.resolve("next"), (i % 2 == 0 ? EC : RSA).jwks());
                    java.nio.file.Files.move(next, file, java.nio.file.StandardCopyOption.REPLACE_EXISTING, java.nio.file.StandardCopyOption.ATOMIC_MOVE);
                } catch (IOException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            }
        });
        try {
            for (int i = 0; i < 3000; i++) {
                JwtAuthentication jwt = new JwtAuthentication(two, false, p -> null, new ProxyStats.JwtStats(stats, "z."), nanos::get, this::millis);
                assertEquals(jwt.keys("a"), jwt.keys("b"));
                jwt.close();
            }
        } finally {
            over.set(true);
            writer.join();
        }
    }

    /** The first providers of a proxy that had none are no exception. */
    @Test
    void theFirstProvidersPlanTheirFetchesAsTheyAreInUse() {
        JwtAuthentication first = authentication(A);
        assertEquals(List.of(), first.startBeside(null, ScopedState.Within.HERE));
        assertEquals(0, first.planned());
        first.replace(null);
        assertEquals(1, first.planned());
        first.close();
    }

    // ---- requests -----------------------------------------------------------------------------------------

    private JwtAuthentication authentication(String... providers) {
        return new JwtAuthentication(Stream.of(providers).map(JwtProvider::parse).toList(), false,
                p -> () -> (p.name().equals("b") ? EC : RSA).jwks().getBytes(UTF_8),
                new ProxyStats.JwtStats(stats, "x."), nanos::get, this::millis);
    }

    private static final String A = "a=issuer:https://id.test audiences:api remote_jwks:https://a.test/ ";
    private static final String B = "b=issuer:https://b.test audiences:api remote_jwks:https://b.test/ ";

    private static HttpRequest request(String uri, String... headers) {
        HttpRequest r = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, uri);
        for (int i = 0; i < headers.length; i += 2) r.headers().add(headers[i], headers[i + 1]);
        return r;
    }

    private static JwtAuthentication.Outcome authorize(JwtAuthentication jwt, String rule, HttpRequest r, String client) {
        return jwt.authorize(JwtRule.parse(rule), jwt.arrived(r), r, false, new InetSocketAddress(client, 1));
    }

    @Test
    void forgedTokensAreCheckedForAWhileAndHurtNoOneElse() {
        try (JwtAuthentication jwt = authentication(A)) {
            jwt.start();
            HttpRequest known = request("/", "Authorization", "Bearer " + RSA.token(GOOD));
            assertEquals(Status.OK, authorize(jwt, "a", known, "192.0.2.1").status());
            HttpRequest forgery = request("/", "Authorization", "Bearer " + ATTACKER.token(GOOD));
            for (int i = 0; i < 2 * JwtAuthentication.FORGED_BURST; i++) {
                assertEquals(Status.NOT_GENUINE, authorize(jwt, "a", forgery, "192.0.2.1").status());
            }
            HttpRequest again = request("/", "Authorization", "Bearer " + RSA.token(GOOD));
            assertEquals(Status.OK, authorize(jwt, "a", again, "192.0.2.1").status(), "a known token costs nothing");
            // Others behind the same address: their new tokens are looked at too.
            HttpRequest other = request("/", "Authorization", "Bearer " + RSA.token(claims(",\"n\":2")));
            assertEquals(Status.OK, authorize(jwt, "a", other, "192.0.2.1").status());
        }
    }

    /** An address's allowance is taken before a check, so that no more than that wait for one at once; past it, they go one at a time. */
    @Test
    void anAddressPastItsAllowanceHasOneTokenCheckedAtATime() {
        try (JwtAuthentication jwt = authentication(A)) {
            jwt.checks.release(10 * JwtAuthentication.FORGED_BURST);
            InetSocketAddress client = new InetSocketAddress("192.0.2.1", 1);
            List<JwtVerifier.Gate> entered = new ArrayList<>();
            for (int i = 0; i < JwtAuthentication.FORGED_BURST; i++) entered.add(entered(jwt, "192.0.2.1"));
            JwtVerifier.Gate alone = entered(jwt, "192.0.2.1");
            assertFalse(jwt.gate(client).enter(), "one is being checked");
            assertEquals(1, org.microproxy.MetricsAssertions.value(stats, "x.rate_limited"));
            entered(jwt, "192.0.2.2");
            alone.leave(false);
            alone = entered(jwt, "192.0.2.1");
            // Genuine ones give their part of the allowance back, the others' comes back with time.
            entered.removeFirst().leave(true);
            entered(jwt, "192.0.2.1");
            assertFalse(jwt.gate(client).enter());
            for (JwtVerifier.Gate g : entered) g.leave(false);
            assertFalse(jwt.gate(client).enter());
            nanos.addAndGet(Duration.ofSeconds(1).toNanos());
            for (int i = 0; i < JwtAuthentication.FORGED_PER_SECOND; i++) entered(jwt, "192.0.2.1");
            assertFalse(jwt.gate(client).enter());
            // One client's IPv6 network is one client.
            for (int i = 0; i <= JwtAuthentication.FORGED_BURST; i++) entered(jwt, "2001:db8:0:1::" + i);
            assertFalse(jwt.gate(new InetSocketAddress("2001:db8:0:1::ffff", 1)).enter());
            entered(jwt, "2001:db8:0:2::1");
        }
    }

    private static JwtVerifier.Gate entered(JwtAuthentication jwt, String client) {
        JwtVerifier.Gate gate = jwt.gate(new InetSocketAddress(client, 1));
        assertTrue(gate.enter(), client);
        return gate;
    }

    @Test
    void onlySoManySignaturesAreCheckedAtOnce() {
        try (JwtAuthentication jwt = authentication(A)) {
            jwt.start();
            HttpRequest known = request("/", "Authorization", "Bearer " + RSA.token(GOOD));
            assertEquals(Status.OK, authorize(jwt, "a", known, "192.0.2.1").status());
            int turns = jwt.checks.drainPermits();
            assertEquals(Math.max(1, Runtime.getRuntime().availableProcessors() / 2), turns, "each was given back");
            HttpRequest other = request("/", "Authorization", "Bearer " + RSA.token(claims(",\"n\":1")));
            assertEquals(Status.TOO_MANY, authorize(jwt, "a", other, "192.0.2.1").status());
            HttpRequest again = request("/", "Authorization", "Bearer " + RSA.token(GOOD));
            assertEquals(Status.OK, authorize(jwt, "a", again, "192.0.2.1").status(), "a known token needs none");
            jwt.checks.release(turns);
            other = request("/", "Authorization", "Bearer " + RSA.token(claims(",\"n\":1")));
            assertEquals(Status.OK, authorize(jwt, "a", other, "192.0.2.1").status());
        }
    }

    @Test
    void twoTokensAreNotOne() {
        try (JwtAuthentication jwt = authentication(A + "from_headers:\"Authorization=Bearer \" from_cookies:t from_params:t", B)) {
            jwt.start();
            String token = RSA.token(GOOD);
            String[][] twice = {
                {"/", "Authorization", "Bearer " + token, "Authorization", "Bearer " + token},
                {"/", "Authorization", "Bearer " + token, "Authorization", "Basic x"},
                {"/", "Authorization", "Bearer " + token, "Cookie", "t=" + token},
                {"/", "Cookie", "t=" + token + "; t=x"},
                {"/", "Cookie", "t=" + token, "Cookie", "t=" + token},
                {"/?t=" + token + "&t=" + token},
                {"/?t=" + token, "Cookie", "t=" + token},
            };
            for (String[] r : twice) {
                HttpRequest request = request(r[0], Arrays.copyOfRange(r, 1, r.length));
                assertEquals(Status.SEVERAL, authorize(jwt, "a", request, "192.0.2.1").status(), String.join(" ", r).replace(token, "T"));
            }
            assertEquals(Status.OK, authorize(jwt, "a", request("/", "authorization", "bEARER " + token), "192.0.2.1").status());
            assertEquals(Status.MISSING, authorize(jwt, "a", request("/", "Authorization", "Basic x"), "192.0.2.1").status());
        }
    }

    @Test
    void aRuleTakesItsProvidersTokensOnly() {
        String b = EC.token(claims("").replace("id.test", "b.test"));
        try (JwtAuthentication jwt = authentication(A, B)) {
            jwt.start();
            HttpRequest ofB = request("/", "Authorization", "Bearer " + b);
            assertEquals(Status.UNKNOWN_ISSUER, authorize(jwt, "a", ofB, "192.0.2.1").status());
            // A's subject, claimed under B's key with A's name on it.
            assertEquals(Status.NO_KEY, authorize(jwt, "a,b", request("/", "Authorization", "Bearer " + EC.token(GOOD)), "192.0.2.1").status());
            assertEquals("b/ann", authorize(jwt, "a,b", ofB, "192.0.2.1").identity().id().orElseThrow());
            assertEquals("a/ann", authorize(jwt, "a,b", request("/", "Authorization", "Bearer " + RSA.token(GOOD)), "192.0.2.1")
                    .identity().id().orElseThrow());
            assertEquals(Status.OK, authorize(jwt, "a,allow_missing", request("/"), "192.0.2.1").status());
            assertEquals(Status.UNKNOWN_ISSUER, authorize(jwt, "a,allow_missing", request("/", "Authorization", "Bearer " + b),
                    "192.0.2.1").status(), "a wrong token is not a missing one");
            assertNull(authorize(jwt, "none", request("/", "Authorization", "Bearer " + b), "192.0.2.1").identity());
        }
    }

    /** Whichever provider's token counts, those of the rule's others stay here too. */
    @Test
    void everyTokenOfTheRulesProvidersIsTakenOut() {
        try (JwtAuthentication jwt = authentication(A + "from_headers:X-A", B + "from_cookies:b")) {
            jwt.start();
            HttpRequest r = request("/", "X-A", RSA.token(GOOD), "Cookie", "b=" + EC.token(claims("").replace("id.test", "b.test")) + "; c=d");
            assertEquals("a/ann", authorize(jwt, "a,b", r, "192.0.2.1").identity().id().orElseThrow());
            assertNull(r.headers().get("X-A"));
            assertEquals(List.of("c=d"), r.headers().getAll("Cookie"));
        }
    }

    /** Two providers look in one place: the one whose token it is says whether it goes on. */
    @Test
    void aForwardedTokenIsNotTakenOutForAnotherProvider() {
        try (JwtAuthentication jwt = authentication(A + "forward:true", B)) {
            jwt.start();
            String ofA = "Bearer " + RSA.token(GOOD);
            String ofB = "Bearer " + EC.token(claims("").replace("id.test", "b.test"));
            for (String rule : List.of("a,b", "b,a")) {
                HttpRequest r = request("/", "Authorization", ofA);
                assertEquals("a/ann", authorize(jwt, rule, r, "192.0.2.1").identity().id().orElseThrow());
                assertEquals(ofA, r.headers().get("Authorization"), rule);
                r = request("/", "Authorization", ofB);
                assertEquals("b/ann", authorize(jwt, rule, r, "192.0.2.1").identity().id().orElseThrow());
                assertNull(r.headers().get("Authorization"), rule);
            }
        }
    }

    /** A server behind the proxy takes a token it gets for a checked one: so no other goes on, whatever its provider forwards. */
    @Test
    void anUncheckedTokenOfTheRulesOtherProvidersGoesNowhere() {
        try (JwtAuthentication jwt = authentication(A + "forward:true", B + "from_headers:X-B from_cookies:b forward:true",
                "c=issuer:https://id.test audiences:api remote_jwks:https://c.test/ from_headers:X-C")) {
            jwt.start();
            String ofB = EC.token(claims("").replace("id.test", "b.test"));
            for (String unchecked : List.of(ATTACKER.token(GOOD), "x", RSA.token(GOOD))) {
                for (String rule : List.of("a,b", "b,a", "a,c", "c,a")) {
                    boolean c = rule.contains("c");
                    HttpRequest r = request("/", "Authorization", "Bearer " + unchecked, c ? "X-C" : "X-B", c ? RSA.token(GOOD) : ofB);
                    JwtAuthentication.Outcome outcome = authorize(jwt, rule, r, "192.0.2.1");
                    assertEquals(Status.OK, outcome.status(), rule);
                    String kept = outcome.identity().provider().equals("a") ? "Authorization" : c ? "none" : "X-B";
                    for (String name : List.of("Authorization", "X-B", "X-C")) {
                        assertEquals(name.equals(kept), r.headers().contains(name), rule + " let " + kept + " in: " + name);
                    }
                }
            }
        }
    }

    @Test
    void tokensInUrlsAreTakenOutHoweverTheyAreWritten() {
        try (JwtAuthentication jwt = authentication(A + "from_params:access_token")) {
            String[][] uris = {
                {"/a?access_token=T&x=1", "/a?x=1"}, {"/a?x=1&access_token=T", "/a?x=1"}, {"/a?access_token=T", "/a"},
                {"/a?x&access%5ftoken=T&&y=", "/a?x&&y="}, {"/a?%61ccess_token=T", "/a"}, {"/a?access_token", "/a"},
                {"http://h/a?access_token=T", "http://h/a"}, {"/a?access_tokens=T", "/a?access_tokens=T"},
                {"/a?x=access_token=T", "/a?x=access_token=T"}, {"/a", "/a"}, {"/a?", "/a?"},
                // (Some servers part parameters by a semicolon too.)
                {"/a?x=1;access_token=T", "/a?x=1"}, {"/a?access_token=T;x=1&y", "/a?x=1&y"}, {"/a?x;y=1", "/a?x;y=1"},
                {"/a?x;access_token=T&y;z", "/a?x&y;z"},
            };
            for (String[] u : uris) {
                HttpRequest r = request(u[0]);
                jwt.arrived(r);
                assertEquals(u[1], r.uri(), u[0]);
            }
        }
    }

    @Test
    void whatOnlyTheProviderWritesIsTakenFromTheClient() {
        try (JwtAuthentication jwt = authentication(A + "claim_to_headers:X-User=sub claim_to_headers:X-Roles=realm.roles"
                + " claim_to_headers:X-N=n claim_to_headers:X-Ok=ok forward_payload_header:X-Claims", B)) {
            jwt.start();
            String[] forgeries = {"X-User", "root", "x-user", "root", "X_User", "root", "X-Claims", "e30", "x_roles", "admin", "X-N", "0"};
            HttpRequest r = request("/", forgeries);
            assertEquals(Status.OK, authorize(jwt, "none", r, "192.0.2.1").status());
            assertTrue(r.headers().isEmpty(), "on a route without a rule too: " + r.headers().size());
            String payload = claims(",\"realm\":{\"roles\":[\"a\",\"b,c\"]},\"n\":12345678901234567890123,\"ok\":false");
            r = request("/", forgeries);
            r.headers().add("Authorization", "Bearer " + RSA.token(payload));
            assertEquals(Status.OK, authorize(jwt, "a", r, "192.0.2.1").status());
            assertEquals(List.of("ann"), r.headers().getAll("X-User"));
            assertEquals("[\"a\",\"b,c\"]", new String(Base64.getDecoder().decode(r.headers().get("X-Roles")), UTF_8));
            assertEquals("12345678901234567890123", r.headers().get("X-N"), "to the last digit");
            assertEquals("false", r.headers().get("X-Ok"));
            assertEquals(base64url(payload), r.headers().get("X-Claims"));
            assertNull(r.headers().get("X_User"));
            assertNull(r.headers().get("Authorization"), "the token stays here");
        }
    }

    @Test
    void aClaimThatIsNoWholeHeaderValueIsRefused() {
        try (JwtAuthentication jwt = authentication(A + "claim_to_headers:X-User=name")) {
            jwt.start();
            for (String name : List.of("root ", " root", "a\\r\\nX-Admin: 1", "a\\u0000", "", "a\\n", "a\\u007f", "root\\u2003")) {
                HttpRequest r = request("/", "Authorization", "Bearer " + RSA.token(claims(",\"name\":\"" + name + "\"")));
                assertEquals(Status.BAD_CLAIM, authorize(jwt, "a", r, "192.0.2.1").status(), name);
                assertNull(r.headers().get("X-User"));
            }
            HttpRequest r = request("/", "Authorization", "Bearer " + RSA.token(claims(",\"name\":\"Jos\u00e9 \u20ac\"")));
            assertEquals(Status.OK, authorize(jwt, "a", r, "192.0.2.1").status());
            assertArrayEquals("Jos\u00e9 \u20ac".getBytes(UTF_8), r.headers().get("X-User").getBytes(java.nio.charset.StandardCharsets.ISO_8859_1));
        }
    }

    // ---- names and texts of claims ----------------------------------------------------------------------------

    @Test
    void claimsHaveOneNameAndKeysOneClaim() {
        var identity = new org.microproxy.VerifiedIdentity("corp", "ann", StrictJson.object(
                "{\"a.b\":\"dotted\",\"a\":{\"b\":\"nested\"},\"https://x.test/r\":[\"p\"],\"s\":\"true\",\"t\":true,\"n\":null,\"~/\":1}".getBytes(UTF_8)));
        assertEquals("nested", identity.claimText("a.b").orElseThrow());
        assertEquals("dotted", identity.claimText("/a.b").orElseThrow());
        assertEquals("nested", identity.claimText("/a/b").orElseThrow());
        assertEquals("[\"p\"]", identity.claimText("/https:~1~1x.test~1r").orElseThrow());
        assertEquals("1", identity.claimText("/~0~1").orElseThrow());
        for (String none : List.of("n", "s.x", "x", "a.b.c")) assertTrue(identity.claim(none).isEmpty(), none);
        for (String wrong : List.of("", ".", "a.", "/", "//a", "/a/", "/~2", "/~")) {
            assertThrows(IllegalArgumentException.class, () -> identity.claim(wrong), wrong);
        }
        assertThrows(UnsupportedOperationException.class, () -> identity.claims().put("sub", "root"));
        var flow = new org.microproxy.FlowContext(1, () -> new InetSocketAddress("192.0.2.1", 1), () -> null,
                new org.microproxy.ClientDetails()) {
            @Override
            public java.util.Optional<org.microproxy.VerifiedIdentity> verifiedIdentity() {
                return java.util.Optional.of(identity);
            }
        };
        String text = IdentityText.Reference.parse("corp.s").key(flow).replace("corp.s", "");
        assertFalse(text.equals(IdentityText.Reference.parse("corp.t").key(flow).replace("corp.t", "")), "a text is no boolean");
        assertNull(IdentityText.Reference.parse("other.s").key(flow), "another provider's");
        assertNotNull(IdentityText.Reference.parse("corp./a.b").text(flow));
    }

    // ---- anything at all -----------------------------------------------------------------------------------------

    /** Whatever the bytes, a token is refused or read, and never as another than was signed. */
    @Test
    void anyTextIsATokenOrRefused() {
        JwtVerifier v = verifier();
        Random random = new Random(20261224);
        String token = RSA.token(GOOD);
        String chars = "ABab09-_.=+/%{}\"\\ \n\u00e9";
        for (int i = 0; i < 20_000; i++) {
            StringBuilder t = new StringBuilder(token);
            for (int n = 1 + random.nextInt(3); n > 0; n--) {
                int at = random.nextInt(t.length());
                switch (random.nextInt(3)) {
                    case 0 -> t.setCharAt(at, chars.charAt(random.nextInt(chars.length())));
                    case 1 -> t.insert(at, chars.charAt(random.nextInt(chars.length())));
                    default -> t.delete(at, Math.min(t.length(), at + 1 + random.nextInt(20)));
                }
            }
            if (t.toString().equals(token)) continue;
            Status status = status(v, t.toString());
            assertTrue(status != Status.OK, t.toString());
        }
        for (int i = 0; i < 20_000; i++) {
            StringBuilder json = new StringBuilder(claims(",\"a\":[1,2.5e3,{\"b\":\"\\u00e9\"}],\"c\":null"));
            for (int n = 1 + random.nextInt(4); n > 0; n--) {
                json.setCharAt(random.nextInt(json.length()), "{}[]\",:\\u0e-1 tn\n".charAt(random.nextInt(17)));
            }
            Object read;
            try {
                read = StrictJson.object(json.toString().getBytes(UTF_8));
            } catch (IllegalArgumentException e) {
                continue;
            }
            assertEquals(read, StrictJson.object(StrictJson.write(read).getBytes(UTF_8)), json.toString());
        }
    }
}
