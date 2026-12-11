package org.microproxy.tls;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** New CAs and leaves are P-384 with ECDSA-SHA384; existing P-256 CAs keep loading and issuing. */
class P384DefaultsTest {

    private static int fieldBits(X509Certificate cert) {
        return ((ECPublicKey) cert.getPublicKey()).getParams().getCurve().getField().getFieldSize();
    }

    @Test
    void generatedCaAndLeafAreP384WithSha384() throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("P384 CA");
        assertEquals(384, fieldBits(ca.getCertificate()));
        assertEquals("SHA384withECDSA", ca.getCertificate().getSigAlgName());
        ca.getCertificate().verify(ca.getCertificate().getPublicKey());

        KeyPair leafKeys = CertificateAuthority.newEcKeyPair();
        X509Certificate leaf = ca.issue(leafKeys.getPublic(), List.of("example.com"));
        assertEquals(384, ((ECPublicKey) leafKeys.getPublic()).getParams().getCurve().getField().getFieldSize());
        assertEquals(384, fieldBits(leaf));
        assertEquals("SHA384withECDSA", leaf.getSigAlgName());
        leaf.verify(ca.getCertificate().getPublicKey());
    }

    @Test
    void existingP256CaStillLoadsAndIssues(@TempDir Path dir) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair keys = gen.generateKeyPair();
        Instant now = Instant.now();
        X509Certificate cert = new CertificateBuilder().subject("Legacy P256 CA", "MicroProxy")
                .publicKey(keys.getPublic())
                .validity(now.minus(Duration.ofDays(1)), now.plus(Duration.ofDays(30)))
                .certificateAuthority(true).sign(keys.getPrivate());
        assertEquals("SHA256withECDSA", cert.getSigAlgName());
        Path store = dir.resolve("legacy.p12");
        new CertificateAuthority(keys.getPrivate(), cert).save(store, "pw".toCharArray());

        CertificateAuthority loaded = CertificateAuthority.load(store, "pw".toCharArray());
        assertEquals(256, fieldBits(loaded.getCertificate()));
        KeyPair leafKeys = CertificateAuthority.newEcKeyPair();
        X509Certificate leaf = loaded.issue(leafKeys.getPublic(), List.of("legacy.test"));
        leaf.verify(loaded.getCertificate().getPublicKey());
        assertEquals("SHA256withECDSA", leaf.getSigAlgName());
        assertTrue(loaded.serverContext("legacy.test") != null);
    }
}
