package org.microproxy.tls;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.List;
import java.util.Random;
import javax.net.ssl.SSLContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** {@link CertificateFiles} by itself, looking at its files whenever it is asked. */
class CertificateFilesTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("files CA");

    @TempDir
    private Path dir;
    private long before;

    @BeforeEach
    void lookAlways() {
        before = CertificateFiles.checkNanos;
        CertificateFiles.checkNanos = 0;
    }

    @AfterEach
    void lookAsBefore() {
        CertificateFiles.checkNanos = before;
    }

    private static KeyPair key() throws Exception {
        return KeyPairGenerator.getInstance("EC").generateKeyPair();
    }

    private static String pem(String label, byte[] der) {
        return "-----BEGIN " + label + "-----\n" + Base64.getMimeEncoder().encodeToString(der) + "\n-----END " + label + "-----\n";
    }

    private Path write(String file, String text) throws IOException {
        // (By a rename: another file each time, however fast the clock of the file system.)
        Path next = Files.writeString(dir.resolve("next"), text);
        return Files.move(next, dir.resolve(file), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
    }

    private X509Certificate certificate(KeyPair key) throws Exception {
        X509Certificate c = CA.issue(key.getPublic(), List.of("a.test"));
        write("a.pem", pem("CERTIFICATE", c.getEncoded()));
        return c;
    }

    @Test
    void aFailureIsCountedOnceUntilTheFilesChangeAgain() throws Exception {
        KeyPair key = key();
        X509Certificate first = certificate(key);
        write("a.key", pem("PRIVATE KEY", key.getPrivate().getEncoded()));
        CertificateFiles files = CertificateFiles.builder().pem(dir.resolve("a.pem"), dir.resolve("a.key")).build();
        SSLContext context = files.getSslContext();
        assertNull(files.lastFailure());

        KeyPair next = key();
        X509Certificate second = certificate(next);
        for (int i = 0; i < 5; i++) {
            assertSame(context, files.getSslContext());
            assertEquals(1, files.failures(), "look " + i);
        }
        assertTrue(files.lastFailure().contains("does not match"), files.lastFailure());
        assertEquals(first, files.getKeyMaterial("a.test").chain().getFirst());

        write("a.key", pem("PRIVATE KEY", next.getPrivate().getEncoded()));
        assertEquals(second, files.getKeyMaterial("a.test").chain().getFirst());
        assertNull(files.lastFailure());
        assertEquals(1, files.changes());
        assertEquals(1, files.failures());
        assertFalse(files.reload(), "the same certificates");
        assertEquals(1, files.changes());
    }

    private CertificateFiles.Builder pem() {
        return CertificateFiles.builder().pem(dir.resolve("a.pem"), dir.resolve("a.key"));
    }

    /** Clients could not build a path from it: a chain that worked stays in its place. */
    @Test
    void aChainWhoseCertificatesDoNotIssueOneAnotherIsRefused() throws Exception {
        CertificateAuthority other = CertificateAuthority.generate("other CA");
        CertificateAuthority sameName = CertificateAuthority.generate("files CA");
        // The CA's key under another name: the signature is right, but nobody looks for the issuer there.
        X509Certificate renamed = new CertificateBuilder().subject("renamed CA", "MicroProxy")
                .publicKey(CA.getCertificate().getPublicKey()).certificateAuthority(true).sign(CA.getPrivateKey());
        KeyPair key = key();
        X509Certificate leaf = CA.issue(key.getPublic(), List.of("a.test"));
        String its = pem("CERTIFICATE", leaf.getEncoded());
        String issuer = pem("CERTIFICATE", CA.getCertificate().getEncoded());
        write("a.key", pem("PRIVATE KEY", key.getPrivate().getEncoded()));
        write("a.pem", its + issuer);
        CertificateFiles files = pem().build();
        for (String wrong : List.of(its + pem("CERTIFICATE", other.getCertificate().getEncoded()),
                its + pem("CERTIFICATE", renamed.getEncoded()),
                its + pem("CERTIFICATE", sameName.getCertificate().getEncoded()),
                its + issuer + pem("CERTIFICATE", other.getCertificate().getEncoded()))) {
            write("a.pem", wrong);
            IOException e = assertThrows(IOException.class, files::reload);
            assertTrue(e.getMessage().contains("not issued by"), e.getMessage());
            assertEquals(List.of(leaf, CA.getCertificate()), files.getKeyMaterial("a.test").chain());
        }
        write("a.pem", its + issuer + issuer);
        files.reload(); // (it issued itself)
        write("a.pem", its);
        files.reload(); // (without its issuer, as some CAs' roots are left out)
    }

    @Test
    void aFileWithSeveralPrivateKeysIsRefused() throws Exception {
        KeyPair key = key();
        certificate(key);
        String right = pem("PRIVATE KEY", key.getPrivate().getEncoded());
        for (String keys : List.of(right + pem("PRIVATE KEY", key().getPrivate().getEncoded()),
                pem("PRIVATE KEY", key().getPrivate().getEncoded()) + right)) {
            write("a.key", keys);
            IOException e = assertThrows(IOException.class, () -> pem().build());
            assertTrue(e.getMessage().contains("several private keys"), e.getMessage());
        }
    }

    /** What stopped the last try may be gone without a change of the file: it is tried again. */
    @Test
    void aFailedReloadIsTriedAgainWithoutAChangeOfTheFile() throws Exception {
        Path open = Files.createDirectory(dir.resolve("open"));
        KeyPair key = key();
        X509Certificate first = CA.issue(key.getPublic(), List.of("a.test"));
        Files.writeString(open.resolve("k"), pem("PRIVATE KEY", key.getPrivate().getEncoded()));
        Files.writeString(open.resolve("c"), pem("CERTIFICATE", first.getEncoded()));
        CertificateFiles files = CertificateFiles.builder().pem(open.resolve("c"), open.resolve("k")).build();
        assumePosix();
        Files.setPosixFilePermissions(open, PosixFilePermissions.fromString("rwxrwxrwx"));
        X509Certificate second = CA.issue(key.getPublic(), List.of("a.test"));
        Files.writeString(open.resolve("c"), pem("CERTIFICATE", second.getEncoded()));
        assertEquals(first, files.getKeyMaterial("a.test").chain().getFirst());
        Files.setPosixFilePermissions(open, PosixFilePermissions.fromString("rwx------"));
        assertEquals(second, files.getKeyMaterial("a.test").chain().getFirst());
        assertNull(files.lastFailure());
    }

    /** Files that are swapped while they are read are read again: never some of before with others of after. */
    @Test
    void filesOfTwoVersionsAreNeverUsedTogether() throws Exception {
        KeyPair key = key();
        X509Certificate[] a = {CA.issue(key.getPublic(), List.of("a.test")), CA.issue(key.getPublic(), List.of("a.test"))};
        X509Certificate[] b = {CA.issue(key.getPublic(), List.of("b.test")), CA.issue(key.getPublic(), List.of("b.test"))};
        write("key", pem("PRIVATE KEY", key.getPrivate().getEncoded()));
        CertificateFiles.Builder both = CertificateFiles.builder().pem(dir.resolve("a.pem"), dir.resolve("key"))
                .pem(dir.resolve("b.pem"), dir.resolve("key"));
        java.util.concurrent.atomic.AtomicInteger version = new java.util.concurrent.atomic.AtomicInteger();
        Runnable next = () -> {
            try {
                write("a.pem", pem("CERTIFICATE", a[version.get() % 2].getEncoded()));
                write("b.pem", pem("CERTIFICATE", b[version.getAndIncrement() % 2].getEncoded()));
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        };
        next.run();
        try {
            // Swapped once, after the first file was read: as it is built, and at a reload.
            java.util.concurrent.atomic.AtomicBoolean once = new java.util.concurrent.atomic.AtomicBoolean();
            CertificateFiles.whileReading = () -> { if (once.compareAndSet(false, true)) next.run(); };
            CertificateFiles files = both.build();
            assertEquals(2, version.get());
            assertEquals(List.of(a[1], b[1]), leaves(files));
            next.run();
            once.set(false);
            assertFalse(files.reload(), "what they held before is what they hold now");
            assertEquals(4, version.get());
            assertEquals(List.of(a[1], b[1]), leaves(files));
            // Swapped each time: none is used.
            CertificateFiles.whileReading = next;
            IOException e = assertThrows(IOException.class, files::reload);
            assertTrue(e.getMessage().contains("changed while"), e.getMessage());
            assertEquals(List.of(a[1], b[1]), leaves(files));
            assertThrows(IOException.class, both::build);
        } finally {
            CertificateFiles.whileReading = null;
        }
    }

    /** That files grow older while they are read is no change of theirs, though each try finds another that is no longer young. */
    @Test
    void filesThatOnlyGrowOlderHaveNotChanged() throws Exception {
        KeyPair key = key();
        write("key", pem("PRIVATE KEY", key.getPrivate().getEncoded()));
        CertificateFiles.Builder all = CertificateFiles.builder();
        long[] old = new long[3];
        long now = System.currentTimeMillis();
        for (int i = 0; i < old.length; i++) {
            Path file = write(i + ".pem", pem("CERTIFICATE", CA.issue(key.getPublic(), List.of(i + ".test")).getEncoded()));
            old[i] = now + 400 * (i + 1);
            Files.setLastModifiedTime(file, java.nio.file.attribute.FileTime.fromMillis(old[i] - CertificateFiles.YOUNG_MILLIS));
            all.pem(file, dir.resolve("key"));
        }
        java.util.concurrent.atomic.AtomicInteger reads = new java.util.concurrent.atomic.AtomicInteger();
        CertificateFiles.whileReading = () -> {
            int i = reads.getAndIncrement() / old.length; // (the how manieth try)
            while (i < old.length && System.currentTimeMillis() < old[i]) Thread.onSpinWait();
        };
        try {
            CertificateFiles files = all.build();
            assertEquals(old.length, reads.get(), "read once");
            assertEquals(old.length, leaves(files).size());
        } finally {
            CertificateFiles.whileReading = null;
        }
    }

    private static List<X509Certificate> leaves(CertificateFiles files) {
        return files.certificates().stream().map(c -> c.keyMaterial().chain().getFirst()).toList();
    }

    static void assumePosix() {
        org.junit.jupiter.api.Assumptions.assumeTrue(
                java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("posix"), "POSIX modes");
    }

    /** Which CA lets clients in does not wait for the listener's own certificate, nor the other way round. */
    @Test
    void theClientCaAndTheCertificatesChangeWithoutEachOther() throws Exception {
        KeyPair key = key();
        X509Certificate first = certificate(key);
        write("a.key", pem("PRIVATE KEY", key.getPrivate().getEncoded()));
        write("ca.pem", pem("CERTIFICATE", CA.getCertificate().getEncoded()));
        CertificateFiles files = pem().clientCa(dir.resolve("ca.pem")).build();
        X509Certificate other = CertificateAuthority.generate("other CA").getCertificate();

        write("a.pem", "broken");
        write("ca.pem", pem("CERTIFICATE", other.getEncoded()));
        assertEquals(List.of(other), files.clientCas());
        assertEquals(first, files.getKeyMaterial("a.test").chain().getFirst());
        assertTrue(files.lastFailure().contains("a.pem"), files.lastFailure());

        write("ca.pem", "");
        X509Certificate second = certificate(key);
        assertEquals(second, files.getKeyMaterial("a.test").chain().getFirst());
        assertEquals(List.of(other), files.clientCas(), "never none");
        assertTrue(files.lastFailure().contains("ca.pem") && !files.lastFailure().contains("a.key"), files.lastFailure());
    }

    /** Whom a public CA certifies the operator does not decide: a reload does not open the listener to them. */
    @Test
    void aPublicCaDoesNotComeWithAReload() throws Exception {
        X509Certificate everybodys = SslContexts.defaultTrustManager().getAcceptedIssuers()[0];
        KeyPair key = key();
        certificate(key);
        write("a.key", pem("PRIVATE KEY", key.getPrivate().getEncoded()));
        write("ca.pem", pem("CERTIFICATE", CA.getCertificate().getEncoded()));
        CertificateFiles files = pem().clientCa(dir.resolve("ca.pem")).build();
        assertFalse(files.clientCaIsPublic());
        write("ca.pem", pem("CERTIFICATE", CA.getCertificate().getEncoded()) + pem("CERTIFICATE", everybodys.getEncoded()));
        IOException e = assertThrows(IOException.class, files::reload);
        assertTrue(e.getMessage().contains("public"), e.getMessage());
        assertEquals(List.of(CA.getCertificate()), files.clientCas());
        assertTrue(pem().clientCa(dir.resolve("ca.pem")).build().clientCaIsPublic(), "at start it is for the caller to judge");
    }

    @Test
    void whatIsInUseCannotBeChangedFromOutside() throws Exception {
        KeyPair key = key();
        certificate(key);
        write("a.key", pem("PRIVATE KEY", key.getPrivate().getEncoded()));
        CertificateFiles files = pem().build();
        assertThrows(UnsupportedOperationException.class, () -> files.certificates().clear());
        assertThrows(UnsupportedOperationException.class, () -> files.certificates().getFirst().keyMaterial().chain().clear());
    }

    /** Written in place, as long as before and within one tick of the file system's clock. */
    @Test
    void aChangeThatTheClockOfTheFileSystemDoesNotShowIsSeen() throws Exception {
        KeyPair key = key();
        write("a.key", pem("PRIVATE KEY", key.getPrivate().getEncoded()));
        X509Certificate[] certificates = {CA.issue(key.getPublic(), List.of("a.test")), CA.issue(key.getPublic(), List.of("a.test"))};
        java.nio.file.attribute.FileTime tick = java.nio.file.attribute.FileTime.from(java.time.Instant.now());
        CertificateFiles files = null;
        for (X509Certificate c : certificates) {
            String text = pem("CERTIFICATE", c.getEncoded());
            Files.writeString(dir.resolve("a.pem"), text + "\n".repeat(2000 - text.length()));
            Files.setLastModifiedTime(dir.resolve("a.pem"), tick);
            if (files == null) files = pem().build();
            assertEquals(c, files.getKeyMaterial("a.test").chain().getFirst());
        }
    }

    /** Whatever the text of a provider's key has in it. */
    @Test
    void theTextOfACertificateHasNothingOfItsKey() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        KeyPair key = rsa.generateKeyPair();
        X509Certificate c = certificate(key);
        write("a.key", pem("PRIVATE KEY", key.getPrivate().getEncoded()));
        CertificateFiles files = pem().build();
        java.math.BigInteger exponent = ((java.security.interfaces.RSAPrivateKey) key.getPrivate()).getPrivateExponent();
        for (Object o : List.of(files, files.certificates(), files.getKeyMaterial("a.test"), CertificateFiles.builder())) {
            String text = o.toString().toLowerCase(java.util.Locale.ROOT);
            assertFalse(text.contains(exponent.toString()) || text.contains(exponent.toString(16)) || text.contains("private exponent"),
                    text);
        }
        assertTrue(files.getKeyMaterial("a.test").toString().contains(c.getSubjectX500Principal().getName()));
    }

    @Test
    void aKeyStoreWhoseKeyIsNotItsCertificatesIsRefused() throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        char[] password = "pw".toCharArray();
        store.setKeyEntry("a", key().getPrivate(), password,
                new X509Certificate[] {CA.issue(key().getPublic(), List.of("a.test"))});
        try (var out = Files.newOutputStream(dir.resolve("a.p12"))) {
            store.store(out, password);
        }
        IOException e = assertThrows(IOException.class,
                () -> CertificateFiles.builder().keyStore(dir.resolve("a.p12"), password).build());
        assertTrue(e.getMessage().contains("does not match"), e.getMessage());
    }

    /** Whatever is in the files: the certificates in use stay, or others that go together are used. */
    @Test
    void brokenFilesNeverLeaveTheListenerWithoutACertificate() throws Exception {
        long seed = System.nanoTime();
        Random random = new Random(seed);
        KeyPair key = key();
        X509Certificate good = certificate(key);
        String certificate = pem("CERTIFICATE", good.getEncoded());
        String privateKey = pem("PRIVATE KEY", key.getPrivate().getEncoded());
        write("a.key", privateKey);
        CertificateFiles files = CertificateFiles.builder().pem(dir.resolve("a.pem"), dir.resolve("a.key")).build();
        for (int i = 0; i < 400; i++) {
            boolean ofKey = random.nextBoolean();
            byte[] text = (ofKey ? privateKey : certificate).getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
            if (random.nextInt(3) == 0) text = java.util.Arrays.copyOf(text, random.nextInt(text.length));
            for (int n = random.nextInt(4); n > 0 && text.length > 0; n--) text[random.nextInt(text.length)] = (byte) random.nextInt(256);
            write(ofKey ? "a.key" : "a.pem", new String(text, java.nio.charset.StandardCharsets.ISO_8859_1));
            assertNotNull(files.getSslContext(), "seed " + seed);
            org.microproxy.KeyMaterial used = files.getKeyMaterial("a.test");
            assertTrue(org.microproxy.impl.TunnelSettings.keyMatchesCertificate(used.privateKey(), used.chain().getFirst()),
                    "seed " + seed + ", round " + i);
            write("a.key", privateKey);
            write("a.pem", certificate);
        }
        assertEquals(good, files.getKeyMaterial("a.test").chain().getFirst(), "seed " + seed);
    }
}
