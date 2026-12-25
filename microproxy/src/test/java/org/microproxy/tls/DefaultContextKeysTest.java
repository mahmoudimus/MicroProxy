package org.microproxy.tls;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLContext;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * Whether the JDK's default context is known to have a client certificate ({@link
 * SslContexts#alikeForEveryName}): asked in a JVM of its own, which makes that context once.
 */
class DefaultContextKeysTest {

    /** The key store's properties are set from the start, never, or until the class is loaded. */
    enum KeyStoreSet { ALWAYS, NEVER, UNTIL_LOADED }

    @TempDir
    Path dir;

    @ParameterizedTest
    @CsvSource({"ALWAYS, false", "NEVER, true", "UNTIL_LOADED, false"})
    void theDefaultContextIsNotAlikeWithAKeyStore(KeyStoreSet set, boolean alike) throws Exception {
        List<String> command = new ArrayList<>(List.of(
                Path.of(System.getProperty("java.home"), "bin", "java").toString(), "-cp", System.getProperty("java.class.path")));
        if (set != KeyStoreSet.NEVER) {
            Path keys = dir.resolve("client.p12");
            CertificateAuthority.generate("Default Context CA").save(keys, "secret".toCharArray());
            command.add("-Djavax.net.ssl.keyStore=" + keys);
            command.add("-Djavax.net.ssl.keyStorePassword=secret");
        }
        command.add(Asked.class.getName());
        command.add(set.name());
        Process p = new ProcessBuilder(command).redirectError(ProcessBuilder.Redirect.INHERIT).start();
        try {
            String said = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8).strip();
            assertEquals(true, p.waitFor(60, TimeUnit.SECONDS));
            assertEquals("alike=" + alike, said);
        } finally {
            p.destroyForcibly();
        }
    }

    /** What that JVM runs. */
    static final class Asked {
        public static void main(String[] args) throws Exception {
            SSLContext context = SSLContext.getDefault();
            if (args[0].equals("UNTIL_LOADED")) {
                SslContexts.trustAll();
                System.clearProperty("javax.net.ssl.keyStore");
            }
            System.out.println("alike=" + SslContexts.alikeForEveryName(context));
        }
    }
}
