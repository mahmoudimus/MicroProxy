package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Connections that wait for their peer must not keep the carriers of the virtual threads they run on, as a thread
 * that waits holding a monitor does before JDK 24: with as many of them as carriers, the proxy would answer nobody.
 */
class CarriersTest {

    @TempDir
    Path dir;

    /**
     * With a browser profile, whose TLS is the proxy's own: servers slow to answer a ClientHello, or to read; and
     * an agent with a new stream limit for relays slow to read.
     */
    @ParameterizedTest
    @ValueSource(strings = {"handshakes", "uploads", "limits"})
    void requestsAreAnsweredWhileAsManyConnectionsAsCarriersWaitForTheirPeer(String scenario) throws Exception {
        Path output = dir.resolve("output.txt");
        List<String> command = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-Djdk.virtualThreadScheduler.parallelism=2", "-Djdk.virtualThreadScheduler.maxPoolSize=2"));
        // Recorded as this JVM is, for scripts/ci/PinnedThreads.java.
        ManagementFactory.getRuntimeMXBean().getInputArguments().stream()
                .filter(a -> a.startsWith("-XX:StartFlightRecording") || a.startsWith("-XX:FlightRecorderOptions"))
                .forEach(command::add);
        command.addAll(List.of("-cp", System.getProperty("java.class.path"), CarrierScenario.class.getName(), scenario));
        Process jvm = new ProcessBuilder(command)
                .redirectErrorStream(true).redirectOutput(output.toFile()).start();
        try {
            assertTrue(jvm.waitFor(90, TimeUnit.SECONDS), () -> "did not end: " + read(output));
            assertEquals(0, jvm.exitValue(), () -> read(output));
            assertTrue(read(output).contains("answered"), () -> read(output));
        } finally {
            jvm.destroyForcibly();
        }
    }

    private static String read(Path file) {
        try {
            return Files.readString(file, StandardCharsets.UTF_8);
        } catch (java.io.IOException e) {
            return e.toString();
        }
    }
}
