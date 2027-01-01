package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.Group;
import org.microproxy.GroupDirection;
import org.microproxy.GroupSettings;
import org.microproxy.Groups;
import org.microproxy.HttpProxyServer;
import org.microproxy.LauncherProbe;
import org.microproxy.Secret;
import org.microproxy.tls.CertificateAuthority;

/** A proxy with groups takes what their files say while it runs, and nothing else about them. (Nothing is served by group yet.) */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class GroupReloadTest {

    private static final Group RED = new Group("red");
    private static final Group BLUE = new Group("blue");

    @TempDir
    Path temp;

    private GroupDir files;
    private Path dir;
    private Path config;
    private HttpProxyServer server;

    @BeforeEach
    void start() throws Exception {
        files = new GroupDir(temp);
        GroupRules.startsForTests = true;
        dir = files.dir;
        CertificateAuthority.generate("listener").save(dir.resolve("listener.p12"), "ks-pa55".toCharArray());
        operators("");
        group("red", "destinations=a.test\n");
        group("blue", "destinations=b.test\n");
        config = dir.resolve("config.properties");
        config("");
    }

    @AfterEach
    void stop() {
        ConfigReloader.prepared = null;
        if (server != null) {
            server.abort();
            // (A reload that runs would call the next test's hooks.)
            while (ConfigReloadProbe.turns(server) > 0) Thread.onSpinWait();
        }
        files.close();
    }

    private void config(String more) throws Exception {
        files.write("config.properties", "port=0\nlistener_keystore=" + dir.resolve("listener.p12")
                + "\nlistener_keystore_password=ks-pa55\ngroups=" + dir.resolve("groups.properties") + "\ngroups_direction=outbound\n" + more);
    }

    private void serve(String... more) throws Exception {
        List<String> args = new java.util.ArrayList<>(List.of("--config", config.toString()));
        args.addAll(List.of(more));
        server = LauncherProbe.start(args.toArray(String[]::new), new PrintStream(new ByteArrayOutputStream()));
    }

    private void operators(String more) throws Exception {
        files.write("groups.properties", "directory=groups\ngroup.red.server_names=red.test\ngroup.blue.server_names=blue.test\n" + more);
    }

    private void group(String name, String text) throws Exception {
        files.write("groups/" + name + "/group.properties", text);
    }

    private Groups groups() {
        return ((DefaultHttpProxyServer) server).live().config.groups;
    }

    private String of(Group group) {
        GroupSettings g = groups().current(group).orElseThrow();
        return g.state() + " " + g.destinations().map(d -> d.upstreams().toString()).orElse("");
    }

    private ConfigReloader.Result reload() throws Exception {
        return ConfigReloadProbe.of(server).request().get(30, TimeUnit.SECONDS);
    }

    @Test
    void theFilesAreReadAgain() throws Exception {
        serve();
        Groups before = groups();
        assertEquals(ConfigReloader.Outcome.UNCHANGED, reload().outcome());
        assertSame(before, groups());

        group("red", "destinations=new.test\n");
        ConfigReloader.Result r = reload();
        assertEquals(ConfigReloader.Outcome.APPLIED, r.outcome(), String.valueOf(r.reason()));
        assertEquals(List.of("groups (what their files say)"), r.changed());
        assertEquals("ACTIVE [new.test]", of(RED));

        // (Broken: it keeps what it had, and the other gets its change.)
        group("red", "port=1\n");
        group("blue", "destinations=other.test\n");
        assertEquals(ConfigReloader.Outcome.APPLIED, reload().outcome());
        assertEquals("ACTIVE [new.test]", of(RED));
        assertEquals("ACTIVE [other.test]", of(BLUE));
        assertEquals(ConfigReloader.Outcome.UNCHANGED, reload().outcome());

        operators("group.red.state=sealed\n");
        assertEquals(ConfigReloader.Outcome.APPLIED, reload().outcome());
        assertEquals("SEALED [new.test]", of(RED));
    }

    @Test
    void aMistakeOfTheOperatorChangesNothing() throws Exception {
        serve();
        long version = ((DefaultHttpProxyServer) server).version();
        operators("group.red.state=s3cret\n");
        group("blue", "destinations=other.test\n");
        ConfigReloader.Result r = reload();
        assertEquals(ConfigReloader.Outcome.REFUSED, r.outcome());
        assertTrue(r.reason().contains(": group.red.state is active or sealed; "), r.reason());
        assertEquals("ACTIVE [b.test]", of(BLUE));
        assertEquals(version, ((DefaultHttpProxyServer) server).version());

        // (Nor does a key that has no effect on any setting pass by.)
        operators("");
        group("blue", "destinations=b.test\n");
        config("allow_trace=false\n");
        r = reload();
        assertTrue(r.reason().startsWith("groups do not go with allow_trace: only") && r.reloaded() == null, r.reason());
        assertEquals(version, ((DefaultHttpProxyServer) server).version());
    }

    /** A file that is cut off as it is written may give a server more addresses than its operator does: 10.0.0.0/16, or /8. */
    @Test
    void theWatcherTakesNoOperatorsFileWithoutAnEnd() throws Exception {
        serve();
        ConfigReloader reloader = ConfigReloadProbe.of(server);
        String cut = "directory=groups\ngroup.red.server_names=red.test\ngroup.red.servers=red-app.test:80 10.0.0.0/8";
        files.write("groups.properties", cut);
        ConfigReloader.Result r = reloader.request(false, null).get(30, TimeUnit.SECONDS);
        assertEquals(ConfigReloader.Outcome.REFUSED, r.outcome());
        assertTrue(r.reason().startsWith("the file of groups " + dir.resolve("groups.properties") + ": the last line of it has no end"), r.reason());
        assertEquals("ACTIVE [b.test]", of(BLUE));
        // (Whoever asks says that it is whole.)
        assertEquals(ConfigReloader.Outcome.APPLIED, reload().outcome());
        group("red", "destinations=new.test\n");
        assertEquals(ConfigReloader.Outcome.APPLIED, reloader.request(false, null).get(30, TimeUnit.SECONDS).outcome());
        assertEquals("ACTIVE [new.test]", of(RED));
        // (Cut off at the end of a line, it has lost some: that a group is sealed, for one.)
        operators("group.red.state=sealed\n");
        assertEquals(ConfigReloader.Outcome.APPLIED, reload().outcome());
        operators("");
        assertTrue(reloader.request(false, null).get(30, TimeUnit.SECONDS).reason().contains(": these keys are gone, and the file"
                + " may not be written to its end: group.red.state. "));
        assertEquals("SEALED [new.test]", of(RED));
        assertEquals(ConfigReloader.Outcome.APPLIED, reload().outcome());
        assertEquals("ACTIVE [new.test]", of(RED));
    }

    /** Another file is another proxy. */
    @Test
    void whichFileItIsStays() throws Exception {
        serve();
        Files.copy(dir.resolve("groups.properties"), dir.resolve("other.properties"));
        files.write("config.properties", Files.readString(config).replace("groups.properties", "other.properties"));
        ConfigReloader.Result r = reload();
        assertEquals(ConfigReloader.Outcome.REFUSED, r.outcome());
        assertEquals(List.of("groups"), r.restart());
    }

    @Test
    void theFilesAreWatched() throws Exception {
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(20)) {
            serve("--config-watch");
            group("red", "destinations=new.test\n");
            while (!of(RED).equals("ACTIVE [new.test]")) Thread.onSpinWait(); // (or the test's time limit)
            operators("group.red.state=sealed\n");
            while (!of(RED).equals("SEALED [new.test]")) Thread.onSpinWait();
        }
    }

    /** What changes after a file was read for the start, and before the watcher looks for the first time, is a change. */
    @Test
    void whatChangesDuringTheStartIsSeen() throws Exception {
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(20)) {
            serve();
            operators("group.red.state=sealed\n");
            ConfigReloadProbe.of(server).watch();
            while (!of(RED).equals("SEALED [a.test]")) Thread.onSpinWait(); // (or the test's time limit)
        }
    }

    /** The operator's word on a group waits for nothing else that is in the files. */
    @Test
    void aSealAppliesThoughTheConfigurationFileIsRefused() throws Exception {
        serve();
        for (String[] wrong : new String[][] {{"drain_time=7\n", "these need a restart: drain_time"}, {"allow_trace=false\n",
                "groups do not go with allow_trace"}, {"no_such_key=1\n", "there is no such key: no_such_key"},
                {"connect_timeout=x\n", "the value of connect_timeout is not valid"}}) {
            operators("");
            config("");
            reload();
            assertEquals("ACTIVE [a.test]", of(RED), wrong[0]);
            config(wrong[0]);
            operators("group.red.state=sealed\n");
            ConfigReloader.Result r = ConfigReloadProbe.of(server).request(true, null).get(30, TimeUnit.SECONDS);
            assertEquals(ConfigReloader.Outcome.REFUSED, r.outcome());
            assertTrue(r.reason().startsWith(wrong[1]) && r.reason().endsWith("; but what the files of the groups say is in use"), r.reason());
            assertEquals(wrong[0].startsWith("drain") ? List.of("drain_time") : List.of(), r.restart());
            assertEquals("SEALED [a.test]", of(RED), wrong[0]);
            // (Refused as before, with nothing new.)
            long version = ((DefaultHttpProxyServer) server).version();
            r = reload();
            assertTrue(r.reason().startsWith(wrong[1]) && r.reloaded() == null, r.reason());
            assertEquals(version, ((DefaultHttpProxyServer) server).version());
        }
    }

    /** Nor for the groups' files, which may take long: a group is sealed by the time these are read. */
    @Test
    void aSealAppliesBeforeTheGroupsFilesAreRead() throws Exception {
        serve();
        operators("group.red.state=sealed\n");
        group("red", "destinations=new.test\n");
        List<String> then = new java.util.ArrayList<>();
        GroupFiles.filesRead = () -> then.add(of(RED));
        ConfigReloader.Result r = reload();
        assertEquals(List.of("ACTIVE [a.test]", "SEALED [a.test]"), then);
        assertEquals(ConfigReloader.Outcome.APPLIED, r.outcome());
        assertEquals(List.of("groups (what their files say)"), r.changed());
        assertEquals("SEALED [new.test]", of(RED));
        // (A group that is new has nothing until its file is read.)
        then.clear();
        operators("group.green.server_names=green.test\n");
        group("green", "destinations=c.test\n");
        GroupFiles.filesRead = () -> then.add(groups().current(new Group("green")).map(g -> g.state().toString()).orElse("none"));
        reload();
        assertEquals(List.of("none", "SEALED"), then);
        assertEquals("ACTIVE [c.test]", of(new Group("green")));
    }

    /** What red has for {@code path}: a cluster's name, a status, or null for no route. */
    private String red(String path) {
        GroupSettings red = groups().current(RED).orElseThrow();
        return red.state() + " " + red.routes().map(all -> all.routes().stream().filter(r -> r.path().map(path::equals).orElse(true))
                .findFirst().map(r -> r.directResponse().map(d -> "" + d.status()).orElseGet(() -> r.clusters().get(0).cluster().name()))
                .orElse("nothing")).orElse("no routes");
    }

    private static final String MOVED = "reverse_cluster.stays=http://stays.test:80\nreverse_cluster.moves=http://%s.test:80\n"
            + "reverse_route.1=path:/moves -> moves\nreverse_route.2=any -> stays\n";

    private List<String> states(String... paths) {
        List<String> then = new java.util.ArrayList<>();
        GroupFiles.filesRead = () -> { for (String p : paths) then.add(red(p)); };
        return then;
    }

    /** A server that moves, in both files at once, does not seal the group in between: that would end its connections. */
    @Test
    void aGroupWhoseFileFollowsIsNotSealedInBetween() throws Exception {
        operators("group.red.servers=stays.test:80, old.test:80\n");
        group("red", MOVED.formatted("old"));
        serve();
        operators("group.red.servers=stays.test:80, new.test:80\ngroup.blue.servers=old.test:80\n");
        group("red", MOVED.formatted("new"));
        List<String> then = states("/moves", "/");
        assertEquals(ConfigReloader.Outcome.APPLIED, reload().outcome());
        // (As it was; then the operator's part: only what was taken away is refused, and goes to no other server; then all.)
        assertEquals(List.of("ACTIVE moves", "ACTIVE stays", "ACTIVE 503", "ACTIVE stays"), then);
        assertEquals("ACTIVE moves", red("/moves"));
        assertEquals("new.test", groups().current(RED).orElseThrow().routes().orElseThrow().routes().get(0).clusters().get(0)
                .cluster().endpoints().get(0).host());
    }

    /** The group's file may also be there first: it is not valid until the operator's is, and the group keeps what it had. */
    @Test
    void aGroupWhoseFileWasFirstIsNotSealedInBetween() throws Exception {
        operators("group.red.servers=stays.test:80, old.test:80\n");
        group("red", MOVED.formatted("old"));
        serve();
        group("red", MOVED.formatted("new"));
        reload();
        operators("group.red.servers=stays.test:80, new.test:80\n");
        List<String> then = states("/moves");
        reload();
        assertEquals(List.of("ACTIVE moves", "ACTIVE 503"), then);
        assertEquals("ACTIVE moves", red("/moves"));
    }

    /** What the operator takes away alone seals the group at once, and so it stays if its file follows with a mistake. */
    @Test
    void aGroupWhoseFileDoesNotFollowIsSealed() throws Exception {
        for (String file : new String[] {null, MOVED.formatted("old"), MOVED.formatted("old") + "port=1\n"}) {
            operators("group.red.servers=stays.test:80, old.test:80\n");
            group("red", MOVED.formatted("old"));
            if (server == null) serve();
            else reload();
            assertEquals("ACTIVE moves", red("/moves"));
            operators("group.red.servers=stays.test:80\n");
            if (file != null) {
                files.write("groups/red/other", file);
                // (Written anew, if with the same text.)
                Files.move(dir.resolve("groups/red/other"), dir.resolve("groups/red/group.properties"),
                        java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            }
            List<String> then = states("/moves");
            assertEquals(ConfigReloader.Outcome.APPLIED, reload().outcome());
            assertEquals(file == null ? "SEALED no routes" : "ACTIVE 503", then.get(1));
            assertEquals("SEALED no routes", red("/moves"));
            assertTrue(((GroupTable) groups()).problems().containsKey(RED));
            // (One that is sealed is not opened by a file that may be valid, until that is read.)
            operators("group.red.servers=stays.test:80, new.test:80\n");
            group("red", MOVED.formatted("new"));
            then = states("/moves");
            reload();
            assertEquals(List.of("SEALED no routes", "SEALED no routes"), then);
            assertEquals("ACTIVE moves", red("/moves"));
            GroupFiles.filesRead = null;
        }
    }

    /** The groups' files cannot be read to the end: what was taken away stays refused, and the next reload goes on from there. */
    @Test
    void aGroupWhoseFileIsNotReadGoesOnWithTheNextReload() throws Exception {
        operators("group.red.servers=stays.test:80, old.test:80\n");
        group("red", MOVED.formatted("old"));
        serve();
        operators("group.red.servers=stays.test:80, new.test:80\n");
        group("red", MOVED.formatted("new"));
        int[] reads = new int[1];
        GroupFiles.filesRead = () -> {
            if (++reads[0] == 1) return;
            try {
                Files.writeString(dir.resolve("groups/red/group.properties"), "# " + reads[0] + "\n", java.nio.file.StandardOpenOption.APPEND);
            } catch (java.io.IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        };
        ConfigReloader.Result r = reload();
        assertEquals(ConfigReloader.Outcome.REFUSED, r.outcome());
        assertTrue(r.reason().endsWith(" and what the groups' own files said before"), r.reason());
        assertEquals("ACTIVE 503", red("/moves"));
        assertEquals("ACTIVE stays", red("/"));
        GroupFiles.filesRead = null;
        assertEquals(ConfigReloader.Outcome.APPLIED, reload().outcome());
        assertEquals("ACTIVE moves", red("/moves"));
    }

    private static void until(java.util.concurrent.Callable<Boolean> there, String what) throws Exception {
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(15);
        while (!there.call()) {
            assertTrue(System.nanoTime() < end, what);
            Thread.onSpinWait();
        }
    }

    private void login(String file, String text) throws Exception {
        files.write(file, text);
    }

    /** A group whose file never stands still does not keep the operator's word from being taken. */
    @Test
    void theOperatorsFilesAreWatchedApart() throws Exception {
        operators("group.red.login_file=red.logins\n");
        login("red.logins", "ann:pw\nbob:pw\n");
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(20)) {
            serve();
            int[] n = new int[1];
            ConfigReloader.looked = () -> {
                try {
                    group("red", "destinations=a.test\n" + "#".repeat(++n[0]) + "\n");
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            };
            ConfigReloadProbe.of(server).watch();
            operators("group.red.login_file=red.logins\ngroup.red.state=sealed\n");
            login("red.logins", "bob:pw\n");
            until(() -> of(RED).startsWith("SEALED") && groups().byLogin("ann", "pw").isEmpty()
                    && ConfigReloadProbe.turns(server) == 0, "sealed");
            assertTrue(groups().byLogin("bob", "pw").isPresent());
            // (And so after a reload, which looked at all of them by itself.)
            operators("group.red.login_file=red.logins\ngroup.red.state=active\n");
            until(() -> of(RED).startsWith("ACTIVE"), "active");
        } finally {
            ConfigReloader.looked = null;
        }
    }

    /** A file that a refused attempt needed, and was not there, is watched. */
    @Test
    void aLoginFileThatComesLaterIsSeen() throws Exception {
        operators("group.red.login_file=old.logins\n");
        login("old.logins", "ann:pw\n");
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(20)) {
            serve();
            ConfigReloader reloader = ConfigReloadProbe.of(server);
            reloader.watch();
            operators("group.red.login_file=new.logins\n");
            until(() -> reloader.last() != null && reloader.last().outcome() == ConfigReloader.Outcome.REFUSED, "refused");
            assertTrue(reloader.last().reason().contains("group.red.login_file: there is no such file"), reloader.last().reason());
            assertTrue(groups().byLogin("ann", "pw").isPresent());
            login("new.logins", "bob:pw\n");
            until(() -> groups().byLogin("bob", "pw").isPresent(), "the new logins");
            assertTrue(groups().byLogin("ann", "pw").isEmpty());
        }
    }

    /** What the operator says while the groups' files are read, and go on changing, is taken. */
    @Test
    void theOperatorsPartComesFirstAgain() throws Exception {
        serve();
        group("red", "destinations=new.test\n");
        int[] reads = new int[1];
        GroupFiles.filesRead = () -> {
            try {
                if (++reads[0] == 1) return;
                if (reads[0] == 2) operators("group.red.state=sealed\n");
                group("red", "destinations=new.test\n" + "#".repeat(reads[0]) + "\n");
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        };
        ConfigReloader.Result r = reload();
        assertEquals("SEALED [a.test]", of(RED));
        assertEquals(ConfigReloader.Outcome.REFUSED, r.outcome());
        assertTrue(r.reason().endsWith("; but what the operator's file of groups and the files with logins say is in use, and what the"
                + " groups' own files said before"), r.reason());
    }

    /** A password may end in a backslash, which goes on to no next line. */
    @Test
    void theWatcherTakesALoginThatEndsInABackslash() throws Exception {
        operators("group.red.login_file=red.logins\n");
        login("red.logins", "ann:pw\n");
        serve();
        login("red.logins", "bob:end\\\n");
        ConfigReloader.Result r = ConfigReloadProbe.of(server).request(false, null).get(30, TimeUnit.SECONDS);
        assertEquals(ConfigReloader.Outcome.APPLIED, r.outcome(), String.valueOf(r.reason()));
        assertTrue(groups().byLogin("bob", "end\\").isPresent());
    }

    /** Somebody may count on a seal in that file. */
    @Test
    void aMistakeOfTheOperatorIsLoggedAsAnError() throws Exception {
        serve();
        List<java.util.logging.LogRecord> logged = new java.util.concurrent.CopyOnWriteArrayList<>();
        java.util.logging.Logger logger = java.util.logging.Logger.getLogger(ConfigReloader.class.getName());
        java.util.logging.Handler handler = new java.util.logging.Handler() {
            @Override
            public void publish(java.util.logging.LogRecord r) {
                logged.add(r);
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        logger.addHandler(handler);
        try {
            operators("group.red.state=sealed\ngroup.blue.state=s3cret\n");
            reload();
            assertEquals("ACTIVE [a.test]", of(RED));
            assertEquals(List.of(java.util.logging.Level.SEVERE), logged.stream().map(java.util.logging.LogRecord::getLevel).toList());
            assertTrue(logged.get(0).getMessage().endsWith(": group.blue.state is active or sealed; nothing that it says now is in use,"
                    + " nor is a group sealed by it"), logged.get(0).getMessage());
            // (Another mistake is none of that kind.)
            operators("");
            logged.clear();
            config("drain_time=7\n");
            reload();
            assertEquals(List.of(java.util.logging.Level.WARNING), logged.stream().map(java.util.logging.LogRecord::getLevel).toList());
        } finally {
            logger.removeHandler(handler);
        }
    }

    /**
     * One with the group active, that was read before a program sealed it, does not bring it back: neither the operator's
     * part (read first) nor the groups' own files (read second).
     */
    @Test
    void aReloadOfTheFilesNeverReplacesANewerOne() throws Exception {
        serve();
        Groups sealed = Groups.of(List.of(GroupSettings.builder(RED).state(GroupSettings.State.SEALED).build()), Map.of());
        for (String more : List.of("", "drain_time=7\n")) {
            for (int when = 1; when <= 2; when++) {
                String name = (more.isEmpty() ? "a" : "b") + when + ".test";
                if (when == 1) operators("group.green.server_names=" + name + "\n");
                group("red", "destinations=" + name + "\n");
                config(more);
                int overtakes = when;
                int[] reads = new int[1];
                GroupFiles.filesRead = () -> {
                    if (++reads[0] == overtakes) server.reload(b -> b.withGroups(sealed, GroupDirection.OUTBOUND));
                };
                reload();
                assertEquals(overtakes, reads[0], name);
                assertSame(sealed, groups(), name);
                GroupFiles.filesRead = null;
                Groups files = Groups.fromFiles(dir.resolve("groups.properties"));
                server.reload(b -> b.withGroups(files, GroupDirection.OUTBOUND));
            }
        }
    }

    @Test
    void aKeyWithoutEffectIsNamed() throws Exception {
        serve();
        config("connect_timeout=" + server.getConnectTimeout() + "\n");
        group("red", "destinations=new.test\n");
        ConfigReloader.Result r = reload();
        assertEquals(List.of("connect_timeout", "groups (what their files say)"), r.changed());
        assertEquals(List.of("connect_timeout"), r.withoutEffect());
        assertEquals("ACTIVE [new.test]", of(RED));
        // (The groups stay with a change of something else.)
        Groups before = groups();
        config("connect_timeout=1234\n");
        r = reload();
        assertEquals(List.of("connect_timeout"), r.changed());
        assertEquals(List.of(), r.withoutEffect());
        assertSame(before, groups());
    }

    @Test
    void aProgramReloadsThemToo() throws Exception {
        serve();
        Groups other = Groups.of(List.of(GroupSettings.builder(RED).state(GroupSettings.State.SEALED).build()), Map.of());
        server.reload(b -> b.withGroups(other, GroupDirection.OUTBOUND));
        assertSame(other, groups());
        assertEquals(Optional.empty(), groups().current(BLUE));
        assertTrue(LiveFields.needingRestart(new DefaultHttpProxyServerBootstrap(), ((DefaultHttpProxyServer) server).live().config)
                .contains("groups"), "a proxy without groups gets none");
    }

    private interface Act {
        void run() throws Exception;
    }

    private static Runnable unchecked(Act act) {
        return () -> {
            try {
                act.run();
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        };
    }

    private void link(String name, String to) throws Exception {
        Files.deleteIfExists(dir.resolve("next"));
        Files.createSymbolicLink(dir.resolve("next"), Path.of(to));
        Files.move(dir.resolve("next"), dir.resolve(name), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
    }

    /** What a reload takes is what its files are compared with, not what the watcher saw as it asked for the reload. */
    @Test
    void aLoginThatIsPutBackAfterAReloadTookTheOtherIsSeen() throws Exception {
        operators("group.red.login_file=red.logins\n");
        login("ann.logins", "ann:pw\n");
        login("bob.logins", "bob:pw\n");
        link("red.logins", "ann.logins");
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(20)) {
            serve();
            ConfigReloader reloader = ConfigReloadProbe.of(server);
            java.util.concurrent.atomic.AtomicInteger step = new java.util.concurrent.atomic.AtomicInteger();
            GroupFiles.fileRead = f -> {
                // (The operator's file, which comes before the logins.)
                if (step.compareAndSet(0, 1)) unchecked(() -> link("red.logins", "bob.logins")).run();
            };
            ConfigReloader.looked = unchecked(() -> {
                while (reloader.turns() > 0) Thread.onSpinWait();
                if (step.get() == 1 && groups().byLogin("bob", "pw").isPresent()) {
                    link("red.logins", "ann.logins");
                    step.set(2);
                }
            });
            group("red", "destinations=new.test\n");
            reloader.watch();
            until(() -> step.get() == 2 && groups().byLogin("ann", "pw").isPresent(), "ann again");
            assertTrue(groups().byLogin("bob", "pw").isEmpty());
        } finally {
            ConfigReloader.looked = null;
        }
    }

    /** Nor does a reload that gave up, as a file went on changing, forget that it needed that one. */
    @Test
    void aLoginFileThatChangedAtEachReadIsReadOnceItStandsStill() throws Exception {
        operators("group.red.login_file=old.logins\n");
        login("old.logins", "ann:pw\n");
        login("new.logins", "bob:pw\n");
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(20)) {
            serve();
            int[] reads = new int[1];
            GroupFiles.filesRead = unchecked(() -> {
                if (++reads[0] <= 3) login("new.logins", "bob:pw\n" + "#".repeat(reads[0]) + "\n");
            });
            operators("group.red.login_file=new.logins\n");
            ConfigReloadProbe.of(server).watch();
            until(() -> groups().byLogin("bob", "pw").isPresent(), "the new logins");
            assertTrue(groups().byLogin("ann", "pw").isEmpty());
        }
    }

    /** The folder with the groups' files may come after the file that names it. */
    @Test
    void aFolderThatComesLaterIsSeen() throws Exception {
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(20)) {
            serve();
            ConfigReloader reloader = ConfigReloadProbe.of(server);
            reloader.watch();
            files.write("groups.properties", "directory=later\ngroup.red.server_names=red.test\ngroup.blue.server_names=blue.test\n"
                    + "group.red.state=sealed\n");
            until(() -> reloader.last() != null && reloader.last().outcome() == ConfigReloader.Outcome.REFUSED, "refused");
            assertTrue(reloader.last().reason().contains("directory is not a folder"), reloader.last().reason());
            files.write("later/blue/group.properties", "destinations=later.test\n");
            files.write("later/red/group.properties", "destinations=later.test\n");
            until(() -> of(RED).startsWith("SEALED") && of(BLUE).equals("ACTIVE [later.test]"), "the folder");
        }
    }

    /** A reload that got no further than the operator's part is made again, though all files are as they were when it began. */
    @Test
    void aReloadThatDidNotFinishIsMadeAgain() throws Exception {
        operators("group.red.servers=stays.test:80, old.test:80\n");
        group("red", MOVED.formatted("old"));
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(20)) {
            serve();
            ConfigReloader reloader = ConfigReloadProbe.of(server);
            java.util.concurrent.atomic.AtomicInteger reads = new java.util.concurrent.atomic.AtomicInteger();
            java.util.concurrent.atomic.AtomicBoolean refused = new java.util.concurrent.atomic.AtomicBoolean();
            GroupFiles.filesRead = unchecked(() -> {
                int n = reads.incrementAndGet();
                // (The operator's part, and three tries at the groups'.)
                if (n >= 2 && n <= 4) GroupDir.mode(dir.resolve("groups/blue"), n % 2 == 0 ? "rwxrwxrwx" : "rwxr-xr-x");
            });
            ConfigReloader.looked = unchecked(() -> {
                while (reloader.turns() > 0) Thread.onSpinWait();
                if (reads.get() == 4 && refused.compareAndSet(false, red("/moves").equals("ACTIVE 503"))) {
                    GroupDir.mode(dir.resolve("groups/blue"), "rwxr-xr-x");
                }
            });
            operators("group.red.servers=stays.test:80, new.test:80\n");
            group("red", MOVED.formatted("new"));
            reloader.watch();
            until(() -> refused.get() && red("/moves").equals("ACTIVE moves"), "all of it");
        } finally {
            ConfigReloader.looked = null;
        }
    }

    /** What is refused for what it says is not tried again until it says something else. */
    @Test
    void aMistakeIsNotTriedAgain() throws Exception {
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(5)) {
            serve();
            ConfigReloader reloader = ConfigReloadProbe.of(server);
            java.util.concurrent.atomic.AtomicInteger looks = new java.util.concurrent.atomic.AtomicInteger();
            ConfigReloader.looked = looks::incrementAndGet;
            operators("group.red.state=seald\n");
            reloader.watch();
            until(() -> reloader.last() != null, "refused");
            ConfigReloader.Result first = reloader.last();
            int from = looks.get();
            until(() -> looks.get() > from + 50, "looks");
            assertSame(first, reloader.last());
            operators("group.red.state=sealed\n");
            until(() -> of(RED).startsWith("SEALED"), "sealed");
        } finally {
            ConfigReloader.looked = null;
        }
    }

    /** A name that is taken away takes its routes along, and no other's. */
    @Test
    void aNameThatIsTakenAwayLeavesTheOthersRoutes() throws Exception {
        String names = "directory=groups\ngroup.blue.server_names=blue.test\ngroup.red.servers=app.test:80\ngroup.red.server_names=";
        files.write("groups.properties", names + "old.test, keep.test\n");
        String keep = "reverse_cluster.a=http://app.test:80\nreverse_route.2=host:keep.test -> a\n";
        group("red", keep + "reverse_route.1=host:old.test -> a\n");
        serve();
        files.write("groups.properties", names + "keep.test\n");
        group("red", keep);
        List<String> then = new java.util.ArrayList<>();
        GroupFiles.filesRead = () -> then.add(groups().current(RED).orElseThrow().routes().map(all -> all.routes().stream()
                .map(r -> r.host().orElse("any") + " " + r.directResponse().map(d -> "" + d.status()).orElse("a")).toList().toString()).orElse("none"));
        reload();
        assertEquals(List.of("[old.test a, keep.test a]", "[old.test 503, keep.test a]"), then);
    }

    /** What the operator says during the last try counts too, and nobody is told that it is in use before it is. */
    @Test
    void aLoginThatIsTakenAwayAtTheLastTryIsGone() throws Exception {
        operators("group.red.login_file=red.logins\n");
        login("red.logins", "ann:pw\nbob:pw\n");
        serve();
        operators("group.red.login_file=red.logins\ngroup.blue.state=sealed\n");
        int[] reads = new int[1];
        GroupFiles.filesRead = unchecked(() -> {
            if (++reads[0] == 2 || reads[0] == 3) group("red", "destinations=new.test\n" + "#".repeat(reads[0]) + "\n");
            if (reads[0] == 4) login("red.logins", "bob:pw\n");
        });
        ConfigReloader.Result r = reload();
        assertEquals(ConfigReloader.Outcome.APPLIED, r.outcome(), String.valueOf(r.reason()));
        assertTrue(groups().byLogin("ann", "pw").isEmpty());
        assertTrue(groups().byLogin("bob", "pw").isPresent());
        assertEquals("SEALED [b.test]", of(BLUE));
    }

    /** A link that leads elsewhere for a moment does not have a file read that everybody can change. */
    @Test
    void noFileIsReadButTheOneThatWasJudged() throws Exception {
        operators("group.red.login_file=red.logins\n");
        login("good.logins", "ann:pw\n");
        login("bad.logins", "eve:pw\n");
        GroupDir.mode(dir.resolve("bad.logins"), "rw-rw-rw-");
        config("connect_timeout=1111\n");
        Files.move(config, dir.resolve("good.properties"));
        config("connect_timeout=999\n");
        Files.move(config, dir.resolve("bad.properties"));
        GroupDir.mode(dir.resolve("bad.properties"), "rw-rw-rw-");
        link("red.logins", "good.logins");
        link("config.properties", "good.properties");
        serve();
        for (int at = 1; at <= 30; at++) {
            for (String name : List.of("red.logins", "config.properties")) {
                String end = name.substring(name.indexOf('.'));
                for (boolean bad : new boolean[] {true, false}) {
                    // (From here on it leads to one, and from that look on to the other.)
                    link(name, (bad ? "bad" : "good") + end);
                    int[] looks = new int[1];
                    int when = at;
                    ConfigReloader.lookedAt = f -> {
                        if (++looks[0] == when) unchecked(() -> link(name, (bad ? "good" : "bad") + end)).run();
                    };
                    reload();
                    ConfigReloader.lookedAt = null;
                    assertTrue(groups().byLogin("eve", "pw").isEmpty(), name + " at " + at);
                    assertEquals(1111, server.getConnectTimeout(), name + " at " + at);
                    link(name, "good" + end);
                }
            }
        }
    }

    /** What a group has for the time until its file is read ends, though that is as wrong as it was before. */
    @Test
    void aGroupWhoseFileWasAndIsNotValidIsSealedIfWhatItHadDoesNotFit() throws Exception {
        operators("group.red.servers=stays.test:80, old.test:80\n");
        group("red", MOVED.formatted("old"));
        serve();
        Files.delete(dir.resolve("groups/red/group.properties"));
        reload();
        assertEquals("ACTIVE moves", red("/moves"));
        operators("group.red.servers=stays.test:80\n");
        List<String> then = states("/moves");
        reload();
        assertEquals(List.of("ACTIVE moves", "ACTIVE 503"), then);
        assertEquals("SEALED no routes", red("/moves"));
    }

    /** Nor is one read that a link leads to only for that time. */
    @Test
    void aLinkThatLeadsElsewhereAsItIsReadIsNotFollowed() throws Exception {
        operators("group.red.login_file=red.logins\n");
        login("good.logins", "ann:pw\n");
        login("bad.logins", "eve:pw\n");
        GroupDir.mode(dir.resolve("bad.logins"), "rw-rw-rw-");
        link("red.logins", "good.logins");
        serve();
        int[] reads = new int[1];
        int[] looks = new int[1];
        ConfigReloader.lookedAt = unchecked(() -> {
            // (The first look is at what is in use; it is read after the second.)
            if (++looks[0] == 2) link("red.logins", "bad.logins");
        }, "red.logins");
        GroupFiles.fileRead = unchecked(() -> {
            reads[0]++;
            link("red.logins", "good.logins");
        }, "red.logins");
        reload();
        assertTrue(reads[0] > 0);
        assertTrue(groups().byLogin("eve", "pw").isEmpty());
        assertTrue(groups().byLogin("ann", "pw").isPresent());
    }

    /** A read that fails once is no word of a file: it is read again, and until then a group has what it had, and holds up nobody. */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"config.properties", "groups.properties", "red.logins", "groups/red/group.properties"})
    void aReadThatFailsOnceIsMadeAgain(String name) throws Exception {
        operators("group.red.login_file=red.logins\n");
        login("red.logins", "ann:pw\n");
        List<String> then = new java.util.concurrent.CopyOnWriteArrayList<>();
        java.util.concurrent.atomic.AtomicBoolean once = new java.util.concurrent.atomic.AtomicBoolean(true);
        // (Which attempt it was: there may be one before it, as the other group's file is being written.)
        java.util.concurrent.atomic.AtomicLong failed = new java.util.concurrent.atomic.AtomicLong(Long.MAX_VALUE);
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(20)) {
            serve("--config-watch");
            reload();
            ConfigReloader.opened = f -> {
                if (f.equals(dir.resolve(name).toRealPath()) && once.getAndSet(false)) {
                    failed.set(ConfigReloadProbe.attempts(server));
                    throw new java.io.IOException("for a test");
                }
                if (!once.get()) then.add(of(RED) + of(BLUE));
            };
            group("blue", "destinations=new.test\n");
            until(() -> of(BLUE).equals("ACTIVE [new.test]"), "the other group's");
            // (Nothing has changed since it failed: it is made again by itself.)
            until(() -> ConfigReloadProbe.turns(server) == 0 && ConfigReloadProbe.attempts(server) > failed.get(), "another");
            assertEquals(java.util.Set.of(), ((GroupTable) groups()).problems().keySet());
            login("red.logins", "bob:pw\n");
            until(() -> groups().byLogin("bob", "pw").isPresent(), "the new login");
        } finally {
            ConfigReloader.opened = null;
        }
        assertTrue(then.stream().allMatch(s -> s.startsWith("ACTIVE [a.test]")), then.toString());
    }

    /** Nothing is kept of a group's logins that has a password: not after the start, a reload, or one that is refused. */
    @Test
    void noPasswordIsInTheMemoryOnceItIsRead() throws Exception {
        Path file = dir.resolve("red.logins");
        login("red.logins", "ann:pw\n");
        operators("group.red.login_file=red.logins\n");
        Secret first = new Secret();
        Secret second = new Secret();
        Secret third = new Secret();
        Secret held = new Secret();
        first.writeTo(file, "");
        serve();
        byte[] plain = held.plain();
        assertEquals(List.of(false, true), Secret.inMemory(temp, first, held), "after the start");
        java.util.Arrays.fill(plain, (byte) 0);
        second.writeTo(file, "");
        assertEquals(ConfigReloader.Outcome.APPLIED, reload().outcome());
        assertEquals(List.of(false, false), Secret.inMemory(temp, first, second), "after a reload");
        third.writeTo(file, "no login\n");
        assertEquals(ConfigReloader.Outcome.REFUSED, reload().outcome());
        assertEquals(List.of(false, false, false), Secret.inMemory(temp, first, second, third), "after a refusal");
    }

    /** One that the proxy may not read is not tried again until somebody allows it, and then it is. */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"groups/red/group.properties", "groups/red", "groups", "groups.properties",
        "red.logins"})
    void whatMayNotBeReadIsReadOnceItMay(String what) throws Exception {
        login("red.logins", "ann:pw\n");
        operators("group.red.login_file=red.logins\n");
        Path at = dir.resolve(what);
        String mode = Files.isDirectory(at) ? "rwx------" : "rw-------";
        java.util.concurrent.atomic.AtomicInteger idle = new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.atomic.AtomicLong attempts = new java.util.concurrent.atomic.AtomicLong();
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(5)) {
            serve("--config-watch");
            group("red", "destinations=new.test\n");
            login("red.logins", "bob:pw\n");
            Files.setPosixFilePermissions(at, java.util.Set.of());
            org.junit.jupiter.api.Assumptions.assumeFalse(Files.isReadable(at), "may read everything");
            try (AutoCloseable looked = ConfigReloadProbe.asItIsLookedAt(() -> {
                if (ConfigReloadProbe.attempts(server) > 0 && ConfigReloadProbe.turns(server) == 0 && idle.incrementAndGet() == 30) {
                    attempts.set(ConfigReloadProbe.attempts(server));
                }
            })) {
                until(() -> attempts.get() > 0, "many looks");
            } finally {
                Files.setPosixFilePermissions(at, java.nio.file.attribute.PosixFilePermissions.fromString(mode));
            }
            // (As many as there were changes, if it came between them.)
            assertTrue(attempts.get() <= 3, attempts + " attempts");
            until(() -> of(RED).equals("ACTIVE [new.test]") && groups().byLogin("bob", "pw").isPresent(), "taken");
            assertTrue(groups().byLogin("ann", "pw").isEmpty());
        }
    }

    /** A reload that is refused as the operator's file changed each time it read the groups' own says that it took a part. */
    @Test
    void whatAnOvertakenReloadTookIsSaid() throws Exception {
        serve();
        java.util.concurrent.atomic.AtomicInteger changes = new java.util.concurrent.atomic.AtomicInteger();
        ConfigReloader.Result r;
        try {
            GroupFiles.fileRead = f -> {
                if (!f.endsWith("blue/group.properties")) return;
                try {
                    operators("group.red.servers=new.test:" + (80 + changes.incrementAndGet()) + "\n");
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            };
            r = reload();
        } finally {
            GroupFiles.fileRead = null;
        }
        assertEquals(3, changes.get());
        assertEquals(ConfigReloader.Outcome.REFUSED, r.outcome());
        assertTrue(r.reason().contains("; but a part of what the files of groups said"), r.reason());
    }

    /** One that could not be read as the proxy started is read again, though nobody changes it. */
    @Test
    void aFileThatTheStartCouldNotReadIsReadAgain() throws Exception {
        Path red = dir.resolve("groups/red/group.properties").toRealPath();
        java.util.concurrent.atomic.AtomicBoolean failed = new java.util.concurrent.atomic.AtomicBoolean();
        ConfigReloader.opened = f -> {
            if (f.equals(red) && !failed.getAndSet(true)) throw new java.io.IOException("for a test");
        };
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(5)) {
            serve("--config-watch");
            assertTrue(failed.get());
            until(() -> of(RED).equals("ACTIVE [a.test]"), "read again");
        } finally {
            ConfigReloader.opened = null;
        }
    }

    /** One that cannot be read at all is tried again more and more seldom. */
    @Test
    void aFileThatCannotBeReadIsTriedMoreAndMoreSeldom() throws Exception {
        java.util.concurrent.atomic.AtomicInteger idle = new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.atomic.AtomicLong attempts = new java.util.concurrent.atomic.AtomicLong();
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(5)) {
            serve("--config-watch");
            Path red = dir.resolve("groups/red/group.properties").toRealPath();
            ConfigReloader.opened = f -> {
                if (f.equals(red)) throw new java.io.IOException("for a test");
            };
            try (AutoCloseable looked = ConfigReloadProbe.asItIsLookedAt(() -> {
                if (ConfigReloadProbe.attempts(server) > 0 && ConfigReloadProbe.turns(server) == 0 && idle.incrementAndGet() == 30) {
                    attempts.set(ConfigReloadProbe.attempts(server));
                }
            })) {
                group("blue", "destinations=new.test\n");
                until(() -> attempts.get() > 0, "many looks");
            }
            assertTrue(attempts.get() >= 3 && attempts.get() <= 7, attempts + " attempts");
            assertEquals("ACTIVE [new.test]", of(BLUE));
            assertEquals("ACTIVE [a.test]", of(RED));
            // (Another's change does not wait for it.)
            group("blue", "destinations=newer.test\n");
            until(() -> of(BLUE).equals("ACTIVE [newer.test]"), "the other group's");
        } finally {
            ConfigReloader.opened = null;
        }
    }

    /** A file that only an earlier try needed, as the files changed meanwhile, is watched no more. */
    @Test
    void whatOnlyAnEarlierTryReadIsNotWatched() throws Exception {
        operators("group.red.login_file=red.logins\n");
        login("red.logins", "ann:pw\n");
        login("other.logins", "bob:pw\n");
        int[] tries = new int[1];
        java.util.concurrent.atomic.AtomicInteger looks = new java.util.concurrent.atomic.AtomicInteger();
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(20)) {
            serve("--config-watch");
            GroupFiles.filesRead = unchecked(() -> {
                if (++tries[0] == 1) operators("group.red.login_file=red.logins\ngroup.blue.state=sealed\n");
            });
            operators("group.red.login_file=other.logins\n");
            until(() -> of(BLUE).equals("SEALED [b.test]") && ConfigReloadProbe.turns(server) == 0, "sealed");
            assertTrue(groups().byLogin("ann", "pw").isPresent());
            long attempts = ConfigReloadProbe.attempts(server);
            login("other.logins", "cid:pw\n");
            try (AutoCloseable looked = ConfigReloadProbe.asItIsLookedAt(looks::incrementAndGet)) {
                until(() -> looks.get() >= 10, "looks");
            }
            assertEquals(attempts, ConfigReloadProbe.attempts(server));
        }
    }

    private static java.util.function.Consumer<Path> unchecked(Act act, String name) {
        Runnable r = unchecked(act);
        return f -> {
            if (f.getFileName().toString().equals(name)) r.run();
        };
    }
}
