package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.impl.ConfigReloadProbe;
import org.microproxy.impl.ConfigReloader;
import org.microproxy.impl.GroupDir;
import org.microproxy.impl.GroupRulesProbe;
import org.microproxy.tls.CertificateAuthority;

/** Groups of the launcher's {@code --config} file, and the command line beside them. */
class LauncherGroupsTest {

    @TempDir
    Path temp;

    private GroupDir files;
    private Path config;
    private Path made;

    @BeforeEach
    void files() throws Exception {
        files = new GroupDir(temp);
        made = files.dir.resolve("made");
        CertificateAuthority.generate("listener").save(files.dir.resolve("listener.p12"), "ks-pa55".toCharArray());
        files.write("groups/red/group.properties", "destinations=a.test\n");
        files.write("groups.properties", "directory=groups\ngroup.red.server_names=red.test\n");
        config("");
    }

    @AfterEach
    void close() {
        files.close();
    }

    private void config(String more) throws Exception {
        config = files.write("config.properties", "port=0\nlistener_keystore=" + files.dir.resolve("listener.p12")
                + "\nlistener_keystore_password=ks-pa55\ngroups=" + files.dir.resolve("groups.properties") + "\ngroups_direction=outbound\n" + more);
    }

    /** What is said of the configuration file with these arguments. */
    private String refused(String... more) {
        List<String> args = new ArrayList<>(List.of("--config", config.toString()));
        args.addAll(List.of(more));
        RuntimeException e = assertThrows(RuntimeException.class, () -> {
            HttpProxyServer server = Launcher.start(args.toArray(String[]::new), new PrintStream(new ByteArrayOutputStream()));
            server.abort();
        }, args::toString);
        assertTrue(e instanceof IllegalArgumentException || e instanceof IllegalStateException, e.toString());
        assertFalse(e.getMessage().contains("pa55"), e.getMessage());
        assertFalse(Files.exists(made), e.getMessage());
        return e.getMessage();
    }

    /** Beyond loopback too: who has no login gets nowhere. */
    @Test
    void theProxyStarts() throws Exception {
        for (String more : List.of("", "--port 0 --server --name x --config-watch")) {
            List<String> args = new ArrayList<>(List.of("--config", config.toString()));
            if (!more.isEmpty()) args.addAll(List.of(more.split(" ")));
            Launcher.start(args.toArray(String[]::new), new PrintStream(new ByteArrayOutputStream())).abort();
        }
    }

    /** What is wrong with a login that a file has, and says nothing of whose it is. */
    @Test
    void aLoginWithDestinationsOfItsOwnIsRefused() throws Exception {
        files.write("red.logins", "ann:pw-a upstream=api.test\n");
        files.write("groups.properties", "directory=groups\ngroup.red.login_file=red.logins\n");
        String said = refused();
        assertTrue(said.contains("a login of the group red has upstream destinations of its own"), said);
        assertFalse(said.contains("ann") || said.contains("pw-a"), said);
    }

    @Test
    void anOlderJavaIsSaidBeforeAnythingElse() {
        GroupRulesProbe.java(21);
        assertTrue(refused("--metrics").startsWith("groups (withGroups, groups) need Java 25 or later"));
    }

    /** Every flag there is, those of the extensions on the class path too. */
    @Test
    void everyOtherFlagIsRefused() throws Exception {
        Set<String> others = new TreeSet<>(DocsDriftTest.acceptedFlags());
        Set<String> gone = new TreeSet<>(GroupRulesProbe.flags());
        gone.remove("-h");
        gone.removeAll(others);
        assertEquals(Set.of(), gone, "no longer a flag");
        others.removeAll(GroupRulesProbe.flags());
        others.add("--added-later");
        others.add("-x");
        assertTrue(others.size() > 200, others.toString());
        int named = 0;
        for (String flag : others) {
            String said = refused(flag);
            if (said.startsWith("groups do not go with " + flag + " on the command line: ")) named++;
            else assertTrue(said.startsWith("groups do not go with argument 3 on the command line: "), flag + ": " + said);
        }
        assertTrue(named > others.size() * 9 / 10, named + " of " + others.size());
    }

    /** Whether it is a flag or the value of one is for the parser to tell, which comes later. */
    @Test
    void aValueThatStartsWithAHyphenIsRefusedWithoutItsText() {
        assertTrue(refused("--name", "-pa55").startsWith("groups do not go with argument 4 on the command line: "));
        assertTrue(refused("--name", "--pa55").startsWith("groups do not go with argument 4 on the command line: "));
        assertTrue(refused("--admin-token=pa55").startsWith("groups do not go with argument 3 on the command line: "));
        assertTrue(refused("--name", "--metrics").startsWith("groups do not go with --metrics on the command line: "));
    }

    /** Nothing is read, made or opened for what is refused, with a wrong value or none, before the file's flag or after. */
    @Test
    void whatIsRefusedMakesNothing() throws Exception {
        String none = files.dir.resolve("none").toString();
        for (List<String> more : List.of(List.of("--proxy-auth-file", none), List.of("--admin-address", "https://user:pa55@a.test"),
                List.of("--max-concurrent-per-client", "pa55"), List.of("--admin-token-file", none), List.of("--access-log", made.toString()),
                List.of("--cache-dir", made.toString()), List.of("--mitm", "--mitm-ca", made.toString()), List.of("--warc-dir", made.toString()))) {
            List<String> with = new ArrayList<>(more);
            with.add("--help");
            String said = refused(with.toArray(String[]::new));
            assertTrue(said.startsWith("groups do not go with " + more.get(0) + " on the command line: "), said);
        }
        config("access_log=" + made + "\n");
        assertTrue(refused().startsWith("groups do not go with access_log: "));
    }

    /** What is allowed is parsed as without groups, and help helps. */
    @Test
    void helpIsThereWithGroupsToo() throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        assertEquals(null, Launcher.start(new String[] {"--config", config.toString(), "--help"}, new PrintStream(out, true, StandardCharsets.UTF_8)));
        assertTrue(out.toString(StandardCharsets.UTF_8).contains("--config-watch"));
    }

    @Test
    void theConfigurationFileIsTheOperatorsAlone() throws Exception {
        GroupDir.mode(config, "rw-rw-r--");
        assertEquals("the configuration file, which has groups: others than its owner can write " + config + ": chmod go-w it", refused());
    }

    /** What nothing but the environment asks for is not there with groups: an extension is not even asked. */
    @Test
    void noExtensionIsConfigured() throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Launcher.Parsed with = Launcher.parse(new String[] {"--config", config.toString()}, new PrintStream(out));
        assertEquals(Set.of(), GroupRulesProbe.refused(with.bootstrap()));
    }

    /** A proxy that runs without groups gets none by a reload, and goes on. */
    @Test
    void aReloadOfTheFileBringsNoGroups() throws Exception {
        files.write("config.properties", "port=0\n");
        HttpProxyServer server = Launcher.start(new String[] {"--config", config.toString()}, new PrintStream(new ByteArrayOutputStream()));
        try {
            long version = GroupRulesProbe.version(server);
            files.write("config.properties", "port=0\ngroups=" + files.dir.resolve("groups.properties") + "\ngroups_direction=inbound\nallow_trace=true\n");
            ConfigReloader.Result r = ConfigReloadProbe.of(server).request().get();
            assertEquals(ConfigReloader.Outcome.REFUSED, r.outcome());
            assertEquals(List.of("groups", "groups_direction"), r.restart());
            assertEquals(version, GroupRulesProbe.version(server));
            assertFalse(GroupRulesProbe.allowsTrace(server));
        } finally {
            server.abort();
        }
    }
}
