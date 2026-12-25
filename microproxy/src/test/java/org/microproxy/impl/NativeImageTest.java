package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Properties;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class NativeImageTest {
    @ParameterizedTest
    @ValueSource(strings = {"java.security.properties", "com.sun.net.ssl.checkRevocation", "com.sun.security.enableCRLDP",
        "ocsp.enable", "jdk.tls.namedGroups", "jdk.tls.client.protocols", "javax.net.ssl.keyStore", "jdk.tls.disabledAlgorithms"})
    void aPropertyThatWouldBeIgnoredIsRefusedByNameAndNotByValue(String name) {
        Properties given = new Properties();
        given.setProperty(name, "a value");
        given.setProperty("java.version", "25");
        String message = assertThrows(IllegalStateException.class, () -> NativeImage.requireNoIgnored(given)).getMessage();
        assertTrue(message.contains("-D" + name + ":"), message);
        assertFalse(message.contains("a value"), message);
    }

    @Test
    void othersAreNot() {
        Properties given = new Properties();
        for (String name : new String[] {"javax.net.ssl.trustStore", "javax.net.ssl.trustStorePassword",
            "javax.net.ssl.trustStoreType", "java.util.logging.config.file", "user.name", "jdk.httpserver.maxConnections"}) {
            given.setProperty(name, "x");
        }
        NativeImage.requireNoIgnored(given);
    }

    @Test
    void aJvmIsNoNativeImage() {
        assertFalse(NativeImage.running());
        assertEquals(null, System.getProperty("org.graalvm.nativeimage.imagecode"));
    }
}
