package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.impl.GroupDir;
import org.microproxy.impl.GroupRulesProbe;

/** Telemetry that an environment variable turns on is not there with groups: nothing of it is made. */
class OtelGroupsTest {

    /** Takes the command line apart as the launcher does on Java 25, in a process with an environment of its own. */
    public static final class Main {
        private Main() {}

        public static void main(String[] args) throws Exception {
            try (GroupDir files = new GroupDir(Path.of(args[0]))) {
                for (String more : List.of("", "groups=" + files.dir.resolve("groups.properties") + "\ngroups_direction=outbound\n")) {
                    files.write("groups/red/group.properties", "destinations=a.test\n");
                    files.write("groups.properties", "directory=groups\ngroup.red.server_names=red.test\n");
                    Path config = files.write("config.properties", "port=0\n" + more);
                    Launcher.Parsed parsed = Launcher.parse(new String[] {"--config", config.toString()}, System.out);
                    System.out.println("does not go with groups: " + GroupRulesProbe.refused(parsed.bootstrap()));
                }
            }
            Runtime.getRuntime().halt(0);
        }
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    void theEnvironmentTurnsNothingOn(@TempDir Path temp) throws Exception {
        Path out = temp.resolve("out");
        ProcessBuilder b = new ProcessBuilder(List.of(ProcessHandle.current().info().command().orElseThrow(), "-Dmicroproxy.testHooks=true",
                "-cp", System.getProperty("java.class.path"), Main.class.getName(), temp.toString())).redirectErrorStream(true)
                .redirectOutput(out.toFile());
        b.environment().keySet().removeIf(k -> k.startsWith("OTEL_"));
        b.environment().put("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1");
        assertEquals(0, b.start().waitFor());
        String said = Files.readString(out, StandardCharsets.UTF_8);
        int first = said.indexOf("does not go with groups: [");
        assertTrue(first >= 0 && said.substring(first).contains("tracer"), said);
        assertTrue(said.endsWith("does not go with groups: []\n"), said);
        // (It says so when it is made.)
        assertEquals(said.indexOf("OpenTelemetry: "), said.lastIndexOf("OpenTelemetry: "), said);
    }
}
