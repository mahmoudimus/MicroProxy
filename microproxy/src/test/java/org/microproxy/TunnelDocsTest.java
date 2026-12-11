package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.tls.CertificateAuthority;

/**
 * Fails when the reverse-tunnel parts of the CLI and properties references, or of {@code --help},
 * promise what the relay and the agent do not do: the relay example in {@code cli.md} must start,
 * and the rules the references give for {@code --tunnel-port}, {@code --tunnel-backend} and {@code
 * --tunnel-to} must be the ones the code applies.
 */
class TunnelDocsTest {

    private static List<String> lines(String page) throws IOException {
        return Files.readAllLines(DocsDriftTest.docsDir().resolve(page), StandardCharsets.UTF_8);
    }

    private static String row(List<String> lines, String start) {
        List<String> found = lines.stream().filter(l -> l.startsWith(start)).toList();
        assertEquals(1, found.size(), "rows starting " + start + ": " + found);
        return found.get(0);
    }

    /** The {@code --help} entry of {@code flag}: its line and the indented lines that go on with it. */
    private static String helpEntry(String flag) throws IOException {
        StringBuilder entry = new StringBuilder();
        boolean in = false;
        for (String line : DocsDriftTest.launcherHelp().split("\n")) {
            if (line.matches(" {2}--[a-z0-9].*")) in = line.startsWith("  " + flag + " ");
            if (in) entry.append(line.strip()).append(' ');
        }
        assertFalse(entry.isEmpty(), flag + " in --help");
        return entry.toString();
    }

    /**
     * The arguments of the command in {@code cli.md}'s reverse-tunnels example that has {@code
     * marker}: the {@code bash} block's lines joined at their {@code \} continuations, then split at
     * blanks after {@code microproxy.jar}.
     */
    private static List<String> example(String marker) throws IOException {
        List<String> cli = lines("reference/cli.md");
        int section = cli.indexOf("## Reverse tunnels");
        assertTrue(section >= 0, "cli.md has a Reverse tunnels section");
        int start = -1;
        for (int i = section; i < cli.size(); i++) {
            if (cli.get(i).equals("```bash")) {
                start = i + 1;
                break;
            }
        }
        assertTrue(start > 0, "the section has a bash example");
        StringBuilder command = new StringBuilder();
        for (int i = start; !cli.get(i).equals("```"); i++) {
            String line = cli.get(i).strip();
            if (line.startsWith("#")) continue;
            if (line.endsWith("\\")) {
                command.append(line, 0, line.length() - 1).append(' ');
                continue;
            }
            command.append(line);
            if (command.toString().contains(marker)) {
                String c = command.toString();
                return new ArrayList<>(Arrays.asList(c.substring(c.indexOf("microproxy.jar") + "microproxy.jar".length())
                        .strip().split("\\s+")));
            }
            command.setLength(0);
        }
        throw new AssertionError("no command with " + marker + " in cli.md's reverse-tunnels example");
    }

    /** Replaces the value after {@code flag} in {@code args}, which must have it. */
    private static void replace(List<String> args, String flag, String value) {
        int i = args.indexOf(flag);
        assertTrue(i >= 0 && i + 1 < args.size(), flag + " with a value in " + args);
        args.set(i + 1, value);
    }

    @Test
    void theCliReferencesRelayExampleStarts(@TempDir Path dir) throws Exception {
        List<String> args = example("--mode relay");
        // Only what cannot run here changes: files are made here, ports are any free one, and the
        // listener stays on loopback (--server only widens the address it binds).
        CertificateAuthority ca = CertificateAuthority.generate("relay.example.com");
        Path store = dir.resolve("relay.p12");
        ca.save(store, "pw".toCharArray());
        replace(args, "--listener-keystore", store.toString());
        args.addAll(List.of("--listener-keystore-password", "pw"));
        Path tokens = Files.writeString(dir.resolve("tunnel-tokens"), "notebooks=t0ken\n");
        replace(args, "--tunnel-tokens", tokens.toString());
        replace(args, "--port", "0");
        if (args.contains("--tunnel-port")) replace(args, "--tunnel-port", "0");
        args.remove("--server");

        ByteArrayOutputStream console = new ByteArrayOutputStream();
        HttpProxyServer relay = Launcher.parse(args.toArray(String[]::new),
                new PrintStream(console, true, StandardCharsets.UTF_8)).bootstrap().start();
        try {
            assertEquals(ServerState.LIVE, relay.state(), String.valueOf(args));
        } finally {
            relay.abort();
        }
    }

    @Test
    void theAgentExampleParses(@TempDir Path dir) throws IOException {
        List<String> args = example("--mode agent:");
        replace(args, "--tunnel-token-file", Files.writeString(dir.resolve("token"), "t0ken\n").toString());
        assertNotNull(Launcher.parse(args.toArray(String[]::new),
                new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8)).bootstrap());
    }

    @Test
    void theReferencesSayARelayNeedsATunnelPort() throws IOException {
        // Agents connect on a tunnel port, or on the listener only when asked (sameListener):
        // start() refuses a relay with neither.
        String cli = row(lines("reference/cli.md"), "| `--tunnel-port ");
        assertTrue(cli.contains("required unless `--tunnel-same-listener`"), cli);
        assertFalse(cli.contains("default: the listener"), cli);
        String property = row(lines("reference/properties.md"), "| `tunnel_port` ");
        assertTrue(property.contains("required unless `tunnel_same_listener`"), property);
        assertFalse(property.endsWith("| the listener |"), property);
        String help = helpEntry("--tunnel-port");
        assertTrue(help.contains("required unless --tunnel-same-listener"), help);
        // Off unless given, as the code has it.
        String sameListener = row(lines("reference/properties.md"), "| `tunnel_same_listener` ");
        assertTrue(sameListener.endsWith("| `false` |"), sameListener);
        assertFalse(RelayOptions.builder().authenticator(TunnelTokens.parse("nb=t0ken", "test")).build().sameListener());
    }

    @Test
    void theReferencesGiveTheAgentsBackendRule() throws IOException {
        // MicroProxy-Backend, which carries the agent's backend, takes no '_'.
        String cli = row(lines("reference/cli.md"), "| `--tunnel-backend ");
        assertTrue(cli.contains("1 to 63 of a-z, 0-9 and `-`"), cli);
        assertFalse(cli.contains("`_`, starting"), cli);
    }

    @Test
    void theReferencesListH2cAmongTheAgentsTargets() throws IOException {
        String cli = row(lines("reference/cli.md"), "| `--tunnel-to ");
        assertTrue(cli.contains("scheme http, https or h2c"), cli);
        String property = row(lines("reference/properties.md"), "| `tunnel_to` ");
        assertTrue(property.contains("`http`, `https` or `h2c`"), property);
        String help = helpEntry("--tunnel-to");
        assertTrue(help.contains("scheme http, https or h2c"), help);
    }
}
