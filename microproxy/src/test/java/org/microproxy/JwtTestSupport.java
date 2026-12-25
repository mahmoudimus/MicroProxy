package org.microproxy;

import static java.nio.charset.StandardCharsets.UTF_8;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;

/** Issuers of JSON Web Tokens for tests: their keys, and tokens signed with them, right or wrong. */
public final class JwtTestSupport {

    private JwtTestSupport() {}

    /** {@code bytes} as base64url without padding. */
    public static String base64url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /** {@code text} as base64url without padding. */
    public static String base64url(String text) {
        return base64url(text.getBytes(UTF_8));
    }

    /** The time, in seconds since 1970. */
    public static long now() {
        return System.currentTimeMillis() / 1000;
    }

    /** A token with claims that hold now for {@code iss}, {@code sub} and {@code aud}, and {@code more} (starting with a comma) after them. */
    public static String claims(String iss, String sub, String aud, String more) {
        return "{\"iss\":\"" + iss + "\",\"sub\":\"" + sub + "\",\"aud\":\"" + aud + "\",\"exp\":" + (now() + 3600) + more + "}";
    }

    /** A key that signs tokens. */
    public static final class Signer {
        /** Its id. */
        public final String kid;
        /** The algorithm it signs with. */
        public final String alg;
        private final KeyPair keys;

        /** A new key for {@code alg}: RS256, ES256, ES384 or ES512. */
        public Signer(String kid, String alg) {
            this.kid = kid;
            this.alg = alg;
            try {
                KeyPairGenerator g = KeyPairGenerator.getInstance(alg.startsWith("E") ? "EC" : "RSA");
                if (alg.startsWith("E")) {
                    g.initialize(new ECGenParameterSpec(switch (alg) {
                        case "ES256" -> "secp256r1";
                        case "ES384" -> "secp384r1";
                        default -> "secp521r1";
                    }));
                } else {
                    g.initialize(2048);
                }
                keys = g.generateKeyPair();
            } catch (GeneralSecurityException e) {
                throw new AssertionError(e);
            }
        }

        /** The public key's encoding: what an attacker knows. */
        public byte[] publicKey() {
            return keys.getPublic().getEncoded();
        }

        /** The public key as a JSON Web Key, with {@code more} (starting with a comma) in it. */
        public String jwk(String more) {
            String key;
            if (keys.getPublic() instanceof RSAPublicKey rsa) {
                key = "\"kty\":\"RSA\",\"n\":\"" + base64url(unsigned(rsa.getModulus(), 256)) + "\",\"e\":\"AQAB\"";
            } else {
                ECPublicKey ec = (ECPublicKey) keys.getPublic();
                int bytes = (ec.getParams().getCurve().getField().getFieldSize() + 7) / 8;
                key = "\"kty\":\"EC\",\"crv\":\"P-" + (bytes == 66 ? "521" : bytes * 8) + "\",\"x\":\""
                        + base64url(unsigned(ec.getW().getAffineX(), bytes)) + "\",\"y\":\""
                        + base64url(unsigned(ec.getW().getAffineY(), bytes)) + "\"";
            }
            return "{" + key + ",\"kid\":\"" + kid + "\"" + more + "}";
        }

        /** A key set with this key alone. */
        public String jwks() {
            return JwtTestSupport.jwks(jwk(""));
        }

        /** A token with {@code claims}. */
        public String token(String claims) {
            return token("{\"alg\":\"" + alg + "\",\"kid\":\"" + kid + "\"}", claims);
        }

        /** A token with {@code header} and {@code claims}, signed with {@link #alg} whatever the header says. */
        public String token(String header, String claims) {
            String signed = base64url(header) + "." + base64url(claims);
            return signed + "." + base64url(sign(signed, alg.startsWith("E") ? "SHA" + alg.substring(2)
                    + "withECDSAinP1363Format" : "SHA256withRSA"));
        }

        /** The signature of {@code signed} by the JDK's {@code algorithm}. */
        public byte[] sign(String signed, String algorithm) {
            try {
                Signature s = Signature.getInstance(algorithm);
                s.initSign(keys.getPrivate());
                s.update(signed.getBytes(UTF_8));
                return s.sign();
            } catch (GeneralSecurityException e) {
                throw new AssertionError(e);
            }
        }
    }

    /** A key set of {@code jwks}. */
    public static String jwks(String... jwks) {
        return "{\"keys\":[" + String.join(",", jwks) + "]}";
    }

    private static byte[] unsigned(BigInteger n, int length) {
        byte[] b = n.toByteArray();
        byte[] out = new byte[length];
        int from = Math.max(0, b.length - length);
        System.arraycopy(b, from, out, length - (b.length - from), b.length - from);
        return out;
    }
}
