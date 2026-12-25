package org.microproxy.impl;

import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECFieldFp;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.EdECPoint;
import java.security.spec.EdECPublicKeySpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.NamedParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * The public keys of a JSON Web Key Set (RFC 7517, RFC 7518 section 6, RFC 8037), and the
 * signatures they verify. Keys that are not for verifying, of a kind or size the proxy does not
 * use, or malformed, are left out: symmetric ones ({@code oct}) always, so that no public text can
 * be a secret.
 *
 * <p>Immutable.
 */
final class JwtKeys {

    /** The most keys of one set. */
    static final int MAX_KEYS = 64;
    /** The largest set, in bytes. */
    static final int MAX_BYTES = 256 * 1024;

    /** A curve of ECDSA. */
    private enum Curve {
        P256("P-256", "secp256r1", "ES256", 32),
        P384("P-384", "secp384r1", "ES384", 48),
        P521("P-521", "secp521r1", "ES512", 66);

        final String crv;
        final String alg;
        /** The bytes of a coordinate, and of each half of a signature. */
        final int bytes;
        final ECParameterSpec params;

        Curve(String crv, String name, String alg, int bytes) {
            this.crv = crv;
            this.alg = alg;
            this.bytes = bytes;
            try {
                AlgorithmParameters p = AlgorithmParameters.getInstance("EC");
                p.init(new ECGenParameterSpec(name));
                this.params = p.getParameterSpec(ECParameterSpec.class);
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException("no curve " + crv, e);
            }
        }

        /** Whether the point is on the curve (its group's order is prime: no more to check). */
        boolean has(BigInteger x, BigInteger y) {
            BigInteger p = ((ECFieldFp) params.getCurve().getField()).getP();
            if (x.compareTo(p) >= 0 || y.compareTo(p) >= 0) return false;
            BigInteger right = x.pow(3).add(params.getCurve().getA().multiply(x)).add(params.getCurve().getB());
            return y.pow(2).subtract(right).mod(p).signum() == 0;
        }
    }

    /**
     * One key.
     *
     * @param kid its id; null for none
     * @param alg the one algorithm it says it is for; null for none
     * @param algs the algorithms its kind can verify
     */
    record Key(String kid, String alg, List<String> algs, PublicKey key) {
        boolean fits(String kid, String alg) {
            return (kid == null || kid.equals(this.kid)) && (this.alg == null || this.alg.equals(alg)) && algs.contains(alg);
        }

        /** Whether {@code signature} is this key's of {@code signed}, by {@code alg}, one that {@link #fits}. */
        boolean verifies(String alg, byte[] signed, byte[] signature) {
            try {
                Signature s;
                switch (alg.substring(0, 2)) {
                    case "RS" -> s = Signature.getInstance("SHA" + alg.substring(2) + "withRSA");
                    case "PS" -> {
                        String hash = "SHA-" + alg.substring(2);
                        s = Signature.getInstance("RSASSA-PSS");
                        s.setParameter(new PSSParameterSpec(hash, "MGF1", new MGF1ParameterSpec(hash),
                                Integer.parseInt(alg.substring(2)) / 8, 1));
                    }
                    case "ES" -> s = Signature.getInstance("SHA" + alg.substring(2) + "withECDSAinP1363Format");
                    default -> s = Signature.getInstance("Ed25519");
                }
                if (!wellFormed(signature)) return false;
                s.initVerify(key);
                s.update(signed);
                return s.verify(signature);
            } catch (GeneralSecurityException | RuntimeException e) {
                // (A signature that is none: the provider says so by an exception.)
                return false;
            }
        }

        /** A signature's exact length, and for ECDSA two numbers that are not 0 nor past the order. */
        private boolean wellFormed(byte[] signature) {
            if (key instanceof RSAPublicKey rsa) return signature.length == (rsa.getModulus().bitLength() + 7) / 8;
            if (!(key instanceof ECPublicKey ec)) return signature.length == 64;
            BigInteger order = ec.getParams().getOrder();
            int half = (order.bitLength() + 7) / 8;
            if (signature.length != 2 * half) return false;
            BigInteger r = new BigInteger(1, signature, 0, half);
            BigInteger s = new BigInteger(1, signature, half, half);
            return r.signum() > 0 && s.signum() > 0 && r.compareTo(order) < 0 && s.compareTo(order) < 0;
        }
    }

    private final List<Key> keys;

    private JwtKeys(List<Key> keys) {
        this.keys = List.copyOf(keys);
    }

    /**
     * Reads a set.
     *
     * @throws IllegalArgumentException if it is none, or has no key the proxy can use; the message
     *     repeats nothing of it
     */
    static JwtKeys parse(byte[] json) {
        if (json.length > MAX_BYTES) throw new IllegalArgumentException("the key set is over " + MAX_BYTES + " bytes");
        Map<String, Object> set;
        try {
            set = StrictJson.object(json);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("the key set is no JSON object: " + e.getMessage());
        }
        if (!(set.get("keys") instanceof List<?> list)) throw new IllegalArgumentException("the key set has no \"keys\"");
        if (list.size() > MAX_KEYS) throw new IllegalArgumentException("the key set has over " + MAX_KEYS + " keys");
        List<Key> keys = new ArrayList<>();
        for (Object jwk : list) {
            Key key = jwk instanceof Map<?, ?> m ? key(m) : null;
            if (key != null) keys.add(key);
        }
        if (keys.isEmpty()) throw new IllegalArgumentException("the key set has no key that verifies tokens");
        return new JwtKeys(keys);
    }

    /** The key {@code jwk} is; null for one to leave out. */
    private static Key key(Map<?, ?> jwk) {
        for (String text : List.of("kid", "alg", "use")) {
            if (jwk.containsKey(text) && !(jwk.get(text) instanceof String)) return null;
        }
        if (jwk.containsKey("use") && !"sig".equals(jwk.get("use"))) return null;
        if (jwk.containsKey("key_ops") && !(jwk.get("key_ops") instanceof List<?> ops && ops.contains("verify"))) return null;
        // (A private key that someone published: whoever read it can sign.)
        if (jwk.containsKey("d")) return null;
        String kid = (String) jwk.get("kid");
        String alg = (String) jwk.get("alg");
        try {
            switch (jwk.get("kty") instanceof String kty ? kty : "") {
                case "RSA" -> {
                    BigInteger n = number(jwk.get("n"));
                    BigInteger e = number(jwk.get("e"));
                    // (RFC 7518 section 3.3 wants 2048 bits; a huge modulus or exponent would take long.)
                    if (n.bitLength() < 2048 || n.bitLength() > 8192 || !n.testBit(0)) return null;
                    if (e.bitLength() < 2 || e.bitLength() > 33 || !e.testBit(0)) return null;
                    return new Key(kid, alg, List.of("RS256", "RS384", "RS512", "PS256", "PS384", "PS512"),
                            KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(n, e)));
                }
                case "EC" -> {
                    for (Curve c : Curve.values()) {
                        if (!c.crv.equals(jwk.get("crv"))) continue;
                        byte[] x = bytes(jwk.get("x"));
                        byte[] y = bytes(jwk.get("y"));
                        if (x.length != c.bytes || y.length != c.bytes) return null;
                        ECPoint point = new ECPoint(new BigInteger(1, x), new BigInteger(1, y));
                        if (!c.has(point.getAffineX(), point.getAffineY())) return null;
                        return new Key(kid, alg, List.of(c.alg),
                                KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(point, c.params)));
                    }
                    return null;
                }
                case "OKP" -> {
                    byte[] x = bytes(jwk.get("x"));
                    if (!"Ed25519".equals(jwk.get("crv")) || x.length != 32) return null;
                    boolean odd = x[31] < 0;
                    byte[] y = new byte[32];
                    for (int i = 0; i < 32; i++) y[i] = x[31 - i];
                    y[0] &= 0x7f;
                    return new Key(kid, alg, List.of("EdDSA"), KeyFactory.getInstance("Ed25519").generatePublic(
                            new EdECPublicKeySpec(NamedParameterSpec.ED25519, new EdECPoint(odd, new BigInteger(1, y)))));
                }
                default -> {
                    return null;
                }
            }
        } catch (GeneralSecurityException | RuntimeException e) {
            return null;
        }
    }

    private static byte[] bytes(Object base64url) {
        return JwtToken.decode((String) base64url);
    }

    private static BigInteger number(Object base64url) {
        return new BigInteger(1, bytes(base64url));
    }

    int size() {
        return keys.size();
    }

    boolean contains(Key key) {
        return keys.contains(key);
    }

    /** The keys that may have signed a token with this header. */
    List<Key> fitting(String kid, String alg) {
        return keys.stream().filter(k -> k.fits(kid, alg)).toList();
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof JwtKeys other && keys.equals(other.keys);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(new Object[] {keys});
    }
}
