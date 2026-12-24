package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.tls.CertificateAuthority;

/** The interception CA's files against somebody else with an account on the machine. */
class KeyFilesTest {
    private static final char[] PASSWORD = "microproxy".toCharArray();

    @TempDir
    Path dir;

    @BeforeEach
    void posix() throws IOException {
        assumeTrue(Files.getFileStore(dir).supportsFileAttributeView("posix"));
    }

    @Test
    void theKeyIsForItsOwnerOnlyAndTheCertificateForAll() throws IOException {
        Path key = dir.resolve("new/ca.p12");
        CertificateAuthority ca = CertificateAuthority.loadOrCreate(key, PASSWORD, "CA");
        ca.writeCertificatePem(dir.resolve("new/ca.pem"));
        assertEquals("rw-------", mode(key));
        // As the umask lets it
        assertTrue(mode(dir.resolve("new/ca.pem")).matches("rw-[r-]--[r-]--"), mode(dir.resolve("new/ca.pem")));
        assertEquals(ca.getCertificate(), CertificateAuthority.loadOrCreate(key, PASSWORD, "CA").getCertificate());
        try (Stream<Path> files = Files.list(key.getParent())) {
            assertEquals(2, files.count(), "no temporary file is left");
        }
    }

    @Test
    void savingOverAFileOthersCanReadMakesItPrivate() throws IOException {
        Path key = Files.writeString(dir.resolve("ca.p12"), "old");
        mode(key, "rw-rw-rw-");
        CertificateAuthority.generate("CA").save(key, PASSWORD);
        assertEquals("rw-------", mode(key));
    }

    @ParameterizedTest
    @ValueSource(strings = {"rw-r-----", "rw----r--", "rw--w----", "rw-----w-", "rw-r--r--", "rwxrwxrwx"})
    void aKeyOthersCanReadOrChangeIsRefused(String mode) throws IOException {
        assumeTrue(!mode.equals("rw-r-----") || !root(), "root's files may be readable by their group");
        Path key = dir.resolve("ca.p12");
        CertificateAuthority.loadOrCreate(key, PASSWORD, "CA");
        mode(key, mode);
        for (String message : new String[] {
            assertThrows(IOException.class, () -> CertificateAuthority.loadOrCreate(key, PASSWORD, "CA")).getMessage(),
            assertThrows(IOException.class, () -> CertificateAuthority.load(key, PASSWORD)).getMessage()
        }) {
            assertTrue(message.contains(key.toAbsolutePath().toString()) && message.contains("chmod 600")
                    && message.contains("replace the key"), message);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"rw-------", "r--------"})
    void aPrivateKeyFileIsTaken(String mode) throws IOException {
        Path key = dir.resolve("ca.p12");
        CertificateAuthority.loadOrCreate(key, PASSWORD, "CA");
        mode(key, mode);
        CertificateAuthority.loadOrCreate(key, PASSWORD, "CA");
    }

    /** Whoever could write to the directory first must not have their CA used, nor choose where its files go. */
    @Test
    void linksPlantedInTheDirectoryAreReplacedNotFollowed() throws IOException {
        Path mine = Files.writeString(dir.resolve("mine"), "mine");
        Path pem = Files.createSymbolicLink(dir.resolve("ca.pem"), mine);
        Path key = Files.createSymbolicLink(dir.resolve("ca.p12"), dir.resolve("theirs/key"));
        CertificateAuthority ca = CertificateAuthority.loadOrCreate(key, PASSWORD, "CA");
        ca.writeCertificatePem(pem);
        assertEquals("mine", Files.readString(mine));
        assertFalse(Files.isSymbolicLink(pem) || Files.isSymbolicLink(key));
        assertFalse(Files.exists(dir.resolve("theirs")));
        assertEquals(ca.getCertificatePem(), Files.readString(pem));
    }

    @Test
    void rootsFilesAreTakenAndOtherUsersAreNot() throws IOException {
        assumeTrue(!root());
        assertNull(KeyFiles.problem(Files.isRegularFile(Path.of("/etc/shadow")) ? Path.of("/etc/shadow") : dir.resolve("..")
                .resolve(dir.getFileName())), "a file of root's that others cannot read");
        assertTrue(KeyFiles.problem(Path.of("/etc/passwd")).contains("chmod 600"));
        // A file of a third user, where the system has one
        Path theirs = Stream.of("/var/spool/mail", "/var/lib/systemd/network", "/var/log/journal", "/run/dbus", "/run/systemd/resolve")
                .map(Path::of).filter(p -> {
                    try {
                        return !Files.getAttribute(p, "unix:uid").equals(0) && !Files.getOwner(p).equals(Files.getOwner(dir));
                    } catch (IOException e) {
                        return false;
                    }
                }).findFirst().orElse(null);
        assumeTrue(theirs != null);
        assertTrue(KeyFiles.problem(theirs).contains(" belongs to "), KeyFiles.problem(theirs));
    }

    /** A certificate that is right already is not written, so that both files can be on a read-only volume. */
    @Test
    void aCertificateFileThatIsRightIsLeftAlone() throws IOException {
        assumeTrue(!root(), "root writes into any folder");
        CertificateAuthority ca = CertificateAuthority.generate("CA");
        Path folder = Files.createDirectory(dir.resolve("mounted"));
        Path pem = folder.resolve("ca.pem");
        ca.writeCertificatePem(pem);
        mode(folder, "r-x------");
        try {
            ca.writeCertificatePem(pem);
            assertThrows(IOException.class, () -> CertificateAuthority.generate("CA").writeCertificatePem(pem));
        } finally {
            mode(folder, "rwx------");
        }
    }

    @Test
    void aCertificateFileOthersCanChangeIsReplacedOrNamed() throws IOException {
        assumeTrue(!root(), "root writes into any folder");
        CertificateAuthority ca = CertificateAuthority.generate("CA");
        Path folder = Files.createDirectory(dir.resolve("mounted"));
        Path pem = folder.resolve("ca.pem");
        for (String mode : new String[] {"rw-rw-r--", "rw-r--rw-"}) {
            ca.writeCertificatePem(pem);
            mode(pem, mode);
            ca.writeCertificatePem(pem);
            assertFalse(mode(pem).substring(3).contains("w"), mode(pem));
            mode(pem, mode);
            mode(folder, "r-x------");
            try {
                List<String> warnings = warnings(() -> ca.writeCertificatePem(pem));
                assertEquals(1, warnings.size(), warnings.toString());
                assertTrue(warnings.getFirst().startsWith(pem.toString()), warnings.toString());
            } finally {
                mode(folder, "rwx------");
            }
        }
    }

    @Test
    void aFolderWhereEveryUserCanWriteIsNamed() throws IOException {
        Path folder = Files.createDirectory(dir.resolve("open"));
        Path key = folder.resolve("ca.p12");
        CertificateAuthority.loadOrCreate(key, PASSWORD, "CA");
        assertEquals(List.of(), warnings(() -> CertificateAuthority.loadOrCreate(key, PASSWORD, "CA")));
        mode(folder, "rwxrwxrwx");
        List<String> warnings = warnings(() -> CertificateAuthority.loadOrCreate(key, PASSWORD, "CA"));
        assertEquals(1, warnings.size(), warnings.toString());
        assertTrue(warnings.getFirst().contains(folder.toString()), warnings.toString());
        // As /tmp is: others can write there, but not replace what is not theirs
        assertEquals(0, sticky(folder));
        assertEquals(List.of(), warnings(() -> CertificateAuthority.loadOrCreate(key, PASSWORD, "CA")));
    }

    /** By number: a container's user has no name, and files under /proc/self can be root's. */
    @Test
    void theUserIsTheEffectiveOneOfTheProcess() throws IOException {
        assertEquals(1001, KeyFiles.effectiveUid(List.of("Name:\tjava", "Umask:\t0022", "Uid:\t1000\t1001\t1002\t1003", "Gid:\t7\t8\t9\t10")));
        assertEquals(-2, KeyFiles.effectiveUid(List.of("Uid:\t4294967294\t4294967294\t4294967294\t4294967294")), "as unix:uid has it");
        for (List<String> status : List.of(List.<String>of(), List.of("Uid:"), List.of("Uid:\t1000"), List.of("Uid:\ta\tb\tc\td"),
                List.of("Name:\tUid:\t0\t0\t0\t0"))) {
            assertThrows(IOException.class, () -> KeyFiles.effectiveUid(status), status.toString());
        }
        Path status = Path.of("/proc/self/status");
        assumeTrue(Files.isReadable(status));
        assertEquals(Files.getAttribute(Files.createFile(dir.resolve("mine")), "unix:uid"),
                KeyFiles.effectiveUid(Files.readAllLines(status)));
    }

    private interface Action {
        void run() throws IOException;
    }

    private static List<String> warnings(Action action) throws IOException {
        List<String> messages = new CopyOnWriteArrayList<>();
        Handler handler = new Handler() {
            @Override
            public void publish(LogRecord record) {
                messages.add(record.getMessage());
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        Logger logger = Logger.getLogger(KeyFiles.class.getName());
        logger.addHandler(handler);
        try {
            action.run();
        } finally {
            logger.removeHandler(handler);
        }
        return messages;
    }

    private static int sticky(Path folder) throws IOException {
        try {
            return new ProcessBuilder("chmod", "1777", folder.toString()).start().waitFor();
        } catch (InterruptedException e) {
            throw new IOException(e);
        }
    }

    private boolean root() throws IOException {
        return Integer.valueOf(0).equals(Files.getAttribute(dir, "unix:uid"));
    }

    private static String mode(Path file) throws IOException {
        return PosixFilePermissions.toString(Files.getPosixFilePermissions(file));
    }

    private static void mode(Path file, String mode) throws IOException {
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString(mode));
    }
}
