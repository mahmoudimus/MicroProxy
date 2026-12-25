package org.microproxy.impl;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Properties;
import java.util.Set;
import java.util.logging.LogManager;

/**
 * The launcher as a native image, which is not supported yet: up to GraalVM 25.6.5.1 a thread there can lose a wake-up
 * while it waits for a monitor or a class (https://github.com/oracle/graal/issues/15051), so that a connection stalls
 * until a time limit ends it.
 *
 * <p>The JDK's TLS and security classes read their settings when the image is built, so that a property given at the start
 * changes nothing, and nothing says so: a revocation check that was asked for is not made. Such a property is refused here.
 */
public final class NativeImage {
    /** Where the JDK's TLS and security properties are. */
    private static final List<String> SECURITY = List.of("javax.net.ssl.", "jdk.tls.", "jdk.security.", "jdk.crypto.",
            "jdk.certpath.", "java.security.", "com.sun.net.ssl.", "com.sun.security.", "sun.security.", "ocsp.");
    /** Those that do work, as they are read for each trust or key store. */
    private static final Set<String> WORKING = Set.of("javax.net.ssl.trustStore", "javax.net.ssl.trustStorePassword",
            "javax.net.ssl.trustStoreType");

    private NativeImage() {}

    /** Whether this is a native image. */
    public static boolean running() {
        return "runtime".equals(System.getProperty("org.graalvm.nativeimage.imagecode"));
    }

    /**
     * Refuses what a native image would ignore, and does what it does not do by itself. Does nothing on a JVM.
     *
     * @throws IllegalStateException if a property was given that would have no effect
     * @throws IOException if the logging configuration cannot be read
     */
    public static void prepare() throws IOException {
        if (!running()) return;
        System.getLogger(NativeImage.class.getName()).log(System.Logger.Level.WARNING,
                "native images of the launcher are not supported yet: connections can stall in one. Run the jar with Java");
        requireNoIgnored(System.getProperties());
        String logging = System.getProperty("java.util.logging.config.file");
        if (logging != null) {
            try (InputStream in = Files.newInputStream(Path.of(logging))) {
                LogManager.getLogManager().readConfiguration(in);
            }
        }
    }

    static void requireNoIgnored(Properties given) {
        List<String> ignored = given.stringPropertyNames().stream()
                .filter(name -> !WORKING.contains(name) && SECURITY.stream().anyMatch(name::startsWith)).sorted().toList();
        if (!ignored.isEmpty()) {
            throw new IllegalStateException("this native image cannot follow -D" + String.join(", -D", ignored)
                    + ": its TLS settings are fixed when it is built. Run the jar with Java for others");
        }
    }
}
