package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.Group;
import org.microproxy.GroupSettings;
import org.microproxy.Groups;

/** The operator's file of groups, and the groups' own files, whose writers are not trusted. */
class GroupFilesTest {

    private static final Group RED = new Group("red");
    private static final Group BLUE = new Group("blue");
    private static final String TWO = """
            directory=groups
            group.red.server_names=red.test, *.red.test
            group.red.servers=red-app.test:8080
            group.red.login_file=red.logins
            group.blue.server_names=blue.test
            group.blue.servers=blue-app.test:8080
            """;

    @TempDir
    Path temp;

    private GroupDir files;
    private Path dir;
    private final List<String> logged = new CopyOnWriteArrayList<>();
    private final Logger logger = Logger.getLogger(GroupFiles.class.getName());
    private final Handler handler = new Handler() {
        @Override
        public void publish(LogRecord r) {
            logged.add(r.getMessage());
        }

        @Override
        public void flush() {}

        @Override
        public void close() {}
    };

    @BeforeEach
    void files() throws IOException {
        logger.addHandler(handler);
        files = new GroupDir(temp);
        dir = files.dir;
        write("groups.properties", TWO);
        write("red.logins", "ann:pw-a\n");
        group("red", "reverse_cluster.app=http://red-app.test:8080\nreverse_route.1=any -> app\n");
        group("blue", "destinations=api.test, *.cdn.test\ndestination_ports=443, 8443\n");
    }

    @AfterEach
    void unhook() {
        files.close();
        logger.removeHandler(handler);
    }

    private Path write(String name, String text) throws IOException {
        return files.write(name, text);
    }

    private Path group(String name, String text) throws IOException {
        return write("groups/" + name + "/group.properties", text);
    }

    private GroupTable load() throws IOException {
        return GroupFiles.load(dir.resolve("groups.properties"), null, GroupFiles.Part.ALL, true, new java.util.HashMap<>());
    }

    private String refused() {
        String said = assertThrows(IllegalArgumentException.class, this::load).getMessage();
        // (Its path is said of a file that is there: until then it may be anything.)
        assertTrue(said.startsWith("the file of groups" + (Files.exists(dir.resolve("groups.properties"))
                ? " " + dir.resolve("groups.properties") : "") + ": "), said);
        assertFalse(said.contains("s3cret"), said);
        return said.substring(said.indexOf(": ") + 2);
    }

    private String refused(String operator) throws IOException {
        write("groups.properties", operator);
        return refused();
    }

    /** Has red's file seal red, and nothing else. */
    private String sealed() throws IOException {
        logged.clear();
        GroupTable groups = load();
        assertEquals(Set.of(RED), groups.problems().keySet());
        GroupSettings red = groups.current(RED).orElseThrow();
        assertEquals(GroupSettings.State.SEALED, red.state());
        assertEquals(Optional.empty(), red.routes());
        assertEquals(Optional.empty(), red.destinations());
        // (What is assigned to it stays its own: nobody else gets it.)
        assertEquals(RED, groups.byServerName("x.red.test").orElseThrow());
        assertEquals(Set.of("red-app.test:8080"), red.servers());
        assertEquals(GroupSettings.State.SEALED, groups.current(groups.byLogin("ann", "pw-a").orElseThrow().group()).orElseThrow().state());
        GroupSettings blue = groups.current(BLUE).orElseThrow();
        assertEquals(GroupSettings.State.ACTIVE, blue.state());
        assertTrue(blue.destinations().isPresent());
        String problem = groups.problems().get(RED);
        assertEquals(List.of("the group red is sealed, as its file is not valid: " + problem), logged);
        assertFalse(problem.contains("s3cret") || problem.contains("\n"), problem);
        return problem;
    }

    private String sealed(String file) throws IOException {
        group("red", file);
        return sealed();
    }

    @Test
    void readsTheOperatorsFileAndTheGroups() throws Exception {
        Groups groups = Groups.fromFiles(dir.resolve("groups.properties"));
        assertEquals(List.of(BLUE, RED), ((GroupTable) groups).all().stream().map(GroupSettings::group).toList());
        GroupSettings red = groups.current(groups.byServerName("API.red.test").orElseThrow()).orElseThrow();
        assertEquals(RED, red.group());
        assertEquals(GroupSettings.State.ACTIVE, red.state());
        assertEquals(1, red.routes().orElseThrow().routes().size());
        assertEquals(Optional.empty(), red.destinations());
        assertEquals(RED, groups.byLogin("ann", "pw-a").orElseThrow().group());
        GroupSettings blue = groups.current(groups.byServerName("blue.test").orElseThrow()).orElseThrow();
        assertEquals(List.of("api.test", "*.cdn.test"), blue.destinations().orElseThrow().upstreams());
        assertTrue(blue.destinations().orElseThrow().permitsPort(8443));
        assertFalse(blue.destinations().orElseThrow().permitsPort(80));
        assertEquals(List.of(), logged);
    }

    @Test
    void theOperatorSealsAGroup() throws Exception {
        write("groups.properties", TWO + "group.red.state=Sealed\n");
        GroupSettings red = load().current(RED).orElseThrow();
        assertEquals(GroupSettings.State.SEALED, red.state());
        assertTrue(red.routes().isPresent());
        assertEquals("group.red.state is active or sealed", refused(TWO + "group.red.state=s3cret\n"));
    }

    /** One mistake in the operator's file, and nothing is served: whose a name is may be what is wrong. */
    @Test
    void aMistakeInTheOperatorsFileStopsAll() throws Exception {
        Map<String, String> wrong = new LinkedHashMap<>();
        wrong.put("", "it has no group");
        wrong.put("directory=groups\n", "it has no group");
        wrong.put(TWO.replace("directory=groups\n", ""), "directory is missing");
        wrong.put(TWO.replace("directory=groups\n", "directory=s3cret\n"), "directory is not a folder");
        wrong.put(TWO.replace("directory=groups\n", "directory=\n"), "directory is empty");
        wrong.put(TWO.replace("directory=groups\n", "directory=s3cret\\u0000\n"), "directory is not a path");
        wrong.put(TWO + "directory=groups\n", "directory is given twice");
        wrong.put(TWO + "group.red.server_names=other.test\n", "group.red.server_names is given twice");
        wrong.put(TWO + "group.red.sever_names=s3cret\n", "there is no such key: group.red.sever_names (");
        wrong.put(TWO + "group.red=s3cret\n", "there is no such key: group.red (");
        wrong.put(TWO + "port=s3cret\n", "there is no such key: port (");
        wrong.put(TWO + "a\\nb\\u001b=s3cret\n", "there is no such key: (one with characters that no key has) (");
        wrong.put(TWO + "group.Red.state=active\n", "group.Red.state: a group's name is 1 to 64 lower-case");
        wrong.put(TWO + "group..state=active\n", "group..state: a group's name is");
        wrong.put(TWO + "group.a/../b.state=active\n", "there is no such key: (one with characters");
        wrong.put(TWO + "group.x.server_names=\n", "group.x.server_names is empty");
        wrong.put(TWO + "group.x.server_names=x.test,,y.test\n", "group.x.server_names: server name 2 is not a host name");
        wrong.put(TWO + "group.x.server_names=https://u:s3cret@x.test\n", "group.x.server_names: server name 1 is not a host name");
        wrong.put(TWO + "group.x.servers=u:s3cret@x.test:80\n", "group.x.servers: server 1 is not <host>:<port>");
        wrong.put(TWO + "group.x.server_names=Y.Red.test.\n", "the server name y.red.test is assigned to two groups: ");
        wrong.put(TWO + "group.x.server_names=*.test\n", "the server name ");
        wrong.put(TWO + "group.x.servers=RED-app.test:8080\n", "the server red-app.test:8080 is assigned to two groups: ");
        wrong.put(TWO + "group.x.state=\\uXs3cret\n", "it has a \\u that is not");
        for (Map.Entry<String, String> e : wrong.entrySet()) {
            String said = refused(e.getKey());
            assertTrue(said.startsWith(e.getValue()), said);
        }
    }

    @Test
    void theOperatorsFileIsReadWholeOrNotAtAll() throws Exception {
        Path file = dir.resolve("groups.properties");
        Files.write(file, (TWO + "#\u00e9").getBytes(StandardCharsets.ISO_8859_1));
        assertEquals("it is not UTF-8", refused());
        Files.writeString(file, TWO + "#" + "x".repeat(ConfigReloader.MAX_BYTES));
        assertTrue(refused().startsWith("it is larger than"));
        Files.writeString(file, TWO);
        Files.delete(file);
        assertEquals("there is no such file", refused());
    }

    @Test
    void loginsAreCheckedAndNotSaid() throws Exception {
        for (String bad : List.of("ann:pw-a\ns3cret\n", "ann:pw-a\nann:s3cret\n", "ann:pw-a\ns3cret:pw source=s3cret\n")) {
            write("red.logins", bad);
            assertEquals("group.red.login_file: line 2 is not valid, or its user is there twice", refused());
        }
        write("red.logins", "# none\n");
        assertEquals("group.red.login_file: it has no logins", refused());
        Files.delete(dir.resolve("red.logins"));
        assertTrue(refused().startsWith("group.red.login_file: there is no such file"));
        write("red.logins", "ann-s3cret:pw-a\n");
        write("blue.logins", "ann-s3cret:pw-b\n");
        assertTrue(refused(TWO + "group.blue.login_file=blue.logins\n").startsWith("a user is in two groups: "));
    }

    @Test
    void aGroupsFileCanSetLittle() throws Exception {
        for (String key : List.of("port", "address", "admin_port", "allow_internal", "proxy_auth_file", "listener_cert", "http_filters",
                "groups", "directory", "group.blue.server_names",
                "jwt_provider.x", "reverse_routes.1", "Destinations")) {
            assertTrue(sealed(key + "=s3cret\n").startsWith("a group's file cannot set " + key + " ("), key);
        }
        assertTrue(sealed("max_connections_per_client=1\n").startsWith("a group's file cannot set max_connections_per_clie... ("));
        assertTrue(sealed("x\\ny\\u0007=s3cret\n").startsWith("a group's file cannot set (one with characters that no key has) ("));
    }

    @Test
    void aBrokenFileSealsItsGroupOnly() throws Exception {
        String app = "reverse_cluster.app=http://red-app.test:8080\n";
        Map<String, String> wrong = new LinkedHashMap<>();
        wrong.put(app + "reverse_route.1=s3cret ->\n", "reverse_route.1 is not valid");
        wrong.put(app + "reverse_route.1=any -> app\nreverse_route.10=header:x=s3cret -> none\n", "reverse_route.10 is not valid");
        wrong.put(app + "reverse_route.x=any -> app\n", "reverse_route.x is not valid");
        wrong.put(app + "reverse_route.1=any -> app\nreverse_route.1=any -> app\n", "reverse_route.1 is given twice");
        wrong.put(app + "reverse_route.1=any -> app\nreverse_route.01=any -> app\n", "reverse_route.1 is not valid");
        wrong.put(app, "reverse_cluster.app is not valid");
        wrong.put("reverse_cluster.app=http://u:s3cret@red-app.test:8080\nreverse_route.1=any -> app\n", "reverse_cluster.app is not valid");
        wrong.put("reverse_cluster.app=http://blue-app.test:8080\nreverse_route.1=any -> app\n",
                "reverse_cluster.app has a server that is not assigned to the group red");
        wrong.put("reverse_cluster.app=http://127.0.0.1:8080\nreverse_route.1=any -> app\n",
                "reverse_cluster.app has a server that is not assigned to the group red");
        wrong.put(app + "reverse_route.1=host:blue.test -> app\n", "reverse_route.1 is for a host that is not assigned to the group red");
        wrong.put(app + "reverse_route.1=any -> app retry_on:5xx\n", "reverse_route.1 has an option that groups do not have");
        wrong.put(app + "reverse_route.2=any -> app\nreverse_route.010=host:blue.test -> app\n", "reverse_route.010 is for a host that is not");
        wrong.put("destinations=https://u:s3cret@a.test\n", "destination 1 is not");
        wrong.put("destinations=a.test\ndestination_ports=s3cret\n", "destination port 1 is not");
        wrong.put("destinations=a.test,,b.test\n", "destinations has an empty entry");
        wrong.put("destinations=\n", "destinations is empty");
        wrong.put("destination_ports=443\n", "destination_ports needs destinations");
        wrong.put("destinations=\\uXs3cret\n", "it has a \\u that is not");
        wrong.put("#" + "x".repeat(ConfigReloader.MAX_BYTES), "it is larger than");
        for (Map.Entry<String, String> e : wrong.entrySet()) {
            String said = sealed(e.getKey());
            assertTrue(said.startsWith(e.getValue()), said + " for " + e.getKey().substring(0, Math.min(200, e.getKey().length())));
        }
    }

    @Test
    void aGroupsFileIsInItsOwnFolder() throws Exception {
        Path file = dir.resolve("groups/red/group.properties");
        Path folder = file.getParent();
        String good = Files.readString(file);

        Files.delete(file);
        assertEquals("there is no such file", sealed());
        Files.createDirectory(file);
        assertEquals("it is no file", sealed());
        Files.delete(file);
        assertEquals(0, new ProcessBuilder("mkfifo", file.toString()).start().waitFor());
        assertEquals("it is no file", sealed());
        link("group.properties", "nowhere");
        assertEquals("there is no such file", sealed());
        Files.delete(file);
        Files.delete(folder);
        assertEquals("there is no such file", sealed());
        // (A link is the operator's, as all that is here.)
        write("away/group.properties", good);
        Files.createSymbolicLink(folder, dir.resolve("away"));
        assertEquals(Map.of(), load().problems());
    }

    /** Puts a link into red's folder, in place of what is there. */
    private Path link(String at, String to) throws IOException {
        Path link = dir.resolve("groups/red").resolve(at);
        Files.createDirectories(link.getParent());
        Files.deleteIfExists(link);
        return Files.createSymbolicLink(link, Path.of(to));
    }

    @Test
    void aGroupsFileHasLimits() throws Exception {
        String app = "reverse_cluster.app=http://red-app.test:8080\nreverse_route.1=any -> app\n";
        assertEquals("it is larger than 262144 bytes", sealed("#" + "x".repeat(GroupFiles.MAX_BYTES)));
        assertEquals("destinations has more than 8192 characters", sealed("destinations=" + "a".repeat(8_193) + "\n"));
        assertEquals("destinations has 1001 entries, and may have 1000", sealed("destinations=a" + ",a".repeat(1_000) + "\n"));
        assertEquals("destination_ports has 101 entries, and may have 100", sealed("destinations=a\ndestination_ports=1" + ",1".repeat(100) + "\n"));
        StringBuilder routes = new StringBuilder(app);
        for (int i = 2; i <= 501; i++) routes.append("reverse_route.").append(i).append("=any -> app\n");
        assertEquals("it has 501 of reverse_route.*, and may have 500", sealed(routes.toString()));
        StringBuilder clusters = new StringBuilder(app);
        for (int i = 1; i <= 100; i++) clusters.append("reverse_cluster.c").append(i).append("=http://red-app.test:8080\n");
        assertEquals("it has 101 of reverse_cluster.*, and may have 100", sealed(clusters.toString()));
    }

    /** An internal address is the operator's to allow, next to the server that may have it. */
    @Test
    void anAssignedServerHasItsAddresses() throws Exception {
        write("groups.properties", TWO.replace("red-app.test:8080", "red-app.test:8080 10.1.0.0/16  FD12::/16, 10.0.0.5:80"));
        GroupSettings red = load().current(RED).orElseThrow();
        assertEquals(Map.of("red-app.test:8080", List.of("10.1.0.0/16", "fd12:0:0:0:0:0:0:0/16"), "10.0.0.5:80", List.of()), red.serverRanges());
        assertTrue(red.routes().isPresent());
        assertTrue(refused(TWO.replace("red-app.test:8080", "red-app.test:8080 s3cret")).startsWith(
                "group.red.servers: server 1 is followed by something that is not a block of internal addresses"));
    }

    /** One that no route names would be dropped without a word, and what is wrong with it. */
    @Test
    void aClusterThatNoRouteNamesIsAMistake() throws Exception {
        String used = "reverse_cluster.app=http://red-app.test:8080\nreverse_route.1=any -> app\n";
        assertEquals("reverse_cluster.B is used by no route", sealed(used + "reverse_cluster.B=http://other.test:8080 balance:maglev\n"));
        assertEquals("reverse_cluster.app is not valid", sealed("reverse_cluster.app=http://red-app.test:8080\n"));
    }

    // ---- read again -----------------------------------------------------------------------------

    private GroupTable again(GroupTable before) throws IOException {
        logged.clear();
        return (GroupTable) Groups.fromFiles(dir.resolve("groups.properties"), before);
    }

    @Test
    void aFileThatBreaksKeepsWhatItSaid() throws Exception {
        GroupTable first = load();
        group("red", "reverse_cluster.app=http://red-app.test:8080\nreverse_route.7=s3cret ->\n");
        group("blue", "destinations=other.test\n");
        GroupTable second = again(first);
        assertEquals(first.current(RED).orElseThrow().routes(), second.current(RED).orElseThrow().routes());
        assertEquals(GroupSettings.State.ACTIVE, second.current(RED).orElseThrow().state());
        assertEquals(List.of("other.test"), second.current(BLUE).orElseThrow().destinations().orElseThrow().upstreams());
        assertEquals(List.of("the group red keeps the settings its file had before, as its file is not valid: reverse_route.7 is not valid"),
                logged);
        // (Still, however often it is read, and with whatever is wrong.)
        Files.delete(dir.resolve("groups/red/group.properties"));
        GroupTable third = again(second);
        assertEquals(first.current(RED).orElseThrow().routes(), third.current(RED).orElseThrow().routes());
        assertEquals(List.of("the group red keeps the settings its file had before, as its file is not valid: there is no such file"), logged);
        // (Until it is right.)
        group("red", "destinations=new.test\n");
        GroupTable fourth = again(third);
        assertEquals(Optional.empty(), fourth.current(RED).orElseThrow().routes());
        assertEquals(List.of("new.test"), fourth.current(RED).orElseThrow().destinations().orElseThrow().upstreams());
        assertEquals(List.of(), logged);
        assertEquals(Map.of(), fourth.problems());
        // (Its destinations are kept as its routes are.)
        group("red", "port=1\n");
        assertEquals(List.of("new.test"), again(fourth).current(RED).orElseThrow().destinations().orElseThrow().upstreams());
    }

    @Test
    void aLoginFileThatEverybodyReadsIsSaid() throws Exception {
        GroupDir.mode(dir.resolve("red.logins"), "rw-r--r--");
        logged.clear();
        GroupTable first = load();
        assertEquals(List.of("everybody on this machine can read " + dir.resolve("red.logins")
                + ", which has logins of a group: chmod o-r it"), logged);
        // (Once for what it says.)
        again(first);
        assertEquals(List.of(), logged);
    }

    /** Two groups with one file of logins have one reading of it, and so the same user twice. */
    @Test
    void aFileIsReadOnce() throws Exception {
        write("users.logins", "ann:p1\n");
        write("groups.properties", "directory=groups\ngroup.blue.login_file=users.logins\ngroup.red.login_file=users.logins\n");
        group("red", "destinations=a.test\n");
        GroupFiles.fileRead = file -> {
            if (!file.endsWith("users.logins")) return;
            GroupFiles.fileRead = null;
            try {
                write("users.logins", "bob:p2\n");
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        };
        assertEquals("a user is in two groups: blue and red", refused());
    }

    /** Who may write a folder on the way is a part of what is looked at again. */
    @Test
    void aFolderThatOpensAsItIsReadIsSeen() throws Exception {
        GroupTable first = load();
        group("blue", "destinations=new.test\n");
        GroupFiles.filesRead = () -> {
            try {
                GroupDir.mode(dir.resolve("groups/blue"), "rwxrwxr-x");
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        };
        assertEquals(first.current(BLUE).orElseThrow().destinations(), again(first).current(BLUE).orElseThrow().destinations());
    }

    @Test
    void aFileThatWasNeverRightHasNothingToKeep() throws Exception {
        group("red", "port=1\n");
        GroupTable first = load();
        assertEquals(GroupSettings.State.SEALED, again(first).current(RED).orElseThrow().state());
        assertEquals(1, logged.size());
        assertTrue(logged.get(0).startsWith("the group red is sealed, as its file is not valid: a group's file cannot set port ("), logged.get(0));
        group("red", "destinations=a.test\n");
        assertEquals(GroupSettings.State.ACTIVE, again(first).current(RED).orElseThrow().state());
    }

    /** The operator's file counts at once, whatever is wrong with the group's. */
    @Test
    void whatTheOperatorSaysIsNeverKept() throws Exception {
        write("red.logins", "ann:pw-a\neve:pw-e\n");
        GroupTable first = load();
        assertTrue(first.byLogin("eve", "pw-e").isPresent());
        group("red", "port=1\n");
        write("groups.properties", TWO + "group.red.state=sealed\n");
        assertEquals(GroupSettings.State.SEALED, again(first).current(RED).orElseThrow().state());

        write("red.logins", "ann:pw-a\n");
        write("groups.properties", TWO.replace("red.test, *.red.test", "red.test"));
        GroupTable less = again(first);
        assertEquals(GroupSettings.State.ACTIVE, less.current(RED).orElseThrow().state());
        assertTrue(less.current(RED).orElseThrow().routes().isPresent());
        assertEquals(Optional.empty(), less.byServerName("x.red.test"));
        assertEquals(Optional.empty(), less.byLogin("eve", "pw-e"));
        assertTrue(less.byLogin("ann", "pw-a").isPresent());

        write("groups.properties", "directory=groups\ngroup.blue.server_names=blue.test\n");
        GroupTable without = again(less);
        assertEquals(Optional.empty(), without.current(RED));
        // (Who comes back has nothing from before.)
        write("groups.properties", TWO);
        assertEquals(GroupSettings.State.SEALED, again(without).current(RED).orElseThrow().state());
    }

    /** Whether the group's own file is right or not: what it said before leads to a server, or is for a name, that is gone. */
    @Test
    void whatDoesNotGoWithTheOperatorsFileIsSealed() throws Exception {
        String named = "reverse_cluster.app=http://red-app.test:8080\nreverse_route.1=host:x.red.test -> app\n";
        for (String now : List.of(TWO.replace("servers=red-app.test:8080", "servers=red-new.test:8080"),
                TWO.replace("red.test, *.red.test", "red.test"))) {
            for (String file : List.of(named, "port=1\n")) {
                write("groups.properties", TWO);
                group("red", named);
                GroupTable first = load();
                group("red", file);
                write("groups.properties", now);
                GroupTable second = again(first);
                GroupSettings red = second.current(RED).orElseThrow();
                assertEquals(GroupSettings.State.SEALED, red.state());
                assertEquals(Optional.empty(), red.routes());
                assertEquals(GroupSettings.State.ACTIVE, second.current(BLUE).orElseThrow().state());
                assertEquals(1, logged.size());
                assertTrue(logged.get(0).startsWith("the group red is sealed, as its file is not valid: ")
                        && logged.get(0).endsWith("; and what it said before does not go with the operator's file"), logged.get(0));
                // (Given back, they go together again.)
                write("groups.properties", TWO);
                assertEquals(GroupSettings.State.ACTIVE, again(second).current(RED).orElseThrow().state());
            }
        }
    }

    @Test
    void aMistakeOfTheOperatorChangesNothing() throws Exception {
        GroupTable first = load();
        write("groups.properties", TWO + "group.x.state=other\n");
        assertThrows(IllegalArgumentException.class, () -> again(first));
        assertEquals(List.of(), logged);
        assertEquals("the groups before were not read from this file", assertThrows(IllegalArgumentException.class,
                () -> Groups.fromFiles(dir.resolve("groups.properties"), null)).getMessage());
    }

    /** Above and below a link alike: what a path is called does not count, but what it leads to. */
    @Test
    void whatOthersCanWriteIsRefused() throws Exception {
        write("away/one/group.properties", "destinations=a.test\n");
        Path folder = dir.resolve("groups/red");
        Files.delete(folder.resolve("group.properties"));
        link("group.properties", "../../away/one/group.properties");
        assertEquals(Map.of(), load().problems());
        for (String at : List.of("away/one/group.properties", "away/one", "away")) {
            String good = Files.isDirectory(dir.resolve(at)) ? "rwxr-xr-x" : "rw-r--r--";
            for (int who : new int[] {4, 7}) { // (the group's w, or the others')
                StringBuilder mode = new StringBuilder(good);
                mode.setCharAt(who, 'w');
                GroupDir.mode(dir.resolve(at), mode.toString());
                assertEquals("others than its owner can write " + dir.resolve(at) + ": chmod go-w it", sealed());
            }
            GroupDir.mode(dir.resolve(at), good);
        }
        // (The operator's files stop all.)
        GroupDir.mode(dir.resolve("red.logins"), "rw-rw-r--");
        assertEquals("group.red.login_file: others than its owner can write " + dir.resolve("red.logins") + ": chmod go-w it", refused());
        GroupDir.mode(dir.resolve("red.logins"), "rw-r--r--");
        GroupDir.mode(dir.resolve("groups.properties"), "rw-r--rw-");
        assertEquals("others than its owner can write " + dir.resolve("groups.properties") + ": chmod go-w it", refused());
    }

    /** Nothing above the test's folder is left out otherwise: where that is, in /tmp, everybody can write. */
    @Test
    void theWholePathIsJudged() throws Exception {
        Path open = Files.createDirectory(dir.resolve("open"));
        write("open/in/file", "x");
        GroupDir.mode(open, "rwxrwxrwx");
        Path real = dir.resolve("open/in/file");
        assertEquals("others than its owner can write " + open + ": chmod go-w it", KeyFiles.othersCanChange(real, new java.util.HashSet<>()));
        // (One that was refused is no more known to be good than what is in it.)
        Set<Path> judged = new java.util.HashSet<>();
        for (int i = 0; i < 2; i++) assertTrue(KeyFiles.othersCanChange(real, judged) != null);
        GroupDir.judgeAll();
        GroupDir.mode(open, "rwxr-xr-x");
        for (Path at = dir; at != null; at = at.getParent()) {
            if (!Files.getPosixFilePermissions(at).contains(java.nio.file.attribute.PosixFilePermission.OTHERS_WRITE)) continue;
            assertEquals("others than its owner can write " + at + ": chmod go-w it", KeyFiles.othersCanChange(real, judged));
            return;
        }
    }

    /** Somebody else's file is nobody's to trust, whatever its mode; root's is. */
    @Test
    void theOwnerCounts() throws Exception {
        GroupDir.judgeAll();
        assertEquals(null, KeyFiles.othersCanChange(Path.of("/"), new java.util.HashSet<>()));
        Path zip = dir.resolve("files.zip");
        try (var none = java.nio.file.FileSystems.newFileSystem(zip, Map.of("create", "true"))) {
            Path file = Files.writeString(none.getPath("/groups.properties"), TWO);
            assertTrue(assertThrows(IllegalArgumentException.class, () -> Groups.fromFiles(file)).getMessage()
                    .endsWith(": its file system does not say who owns a file and who may write it"));
        }
        Path others = null;
        for (String at : List.of("/run/systemd/resolve", "/var/cache/man", "/var/db/locationd", "/var/spool/cron/crontabs")) {
            Path p = Path.of(at);
            if (others == null && Files.exists(p) && !Files.getAttribute(p, "unix:uid").equals(0)) others = p.toRealPath();
        }
        org.junit.jupiter.api.Assumptions.assumeTrue(others != null, "no file of another user's");
        assertEquals(others + " belongs to another user than the one the proxy runs as, or root",
                KeyFiles.othersCanChange(others, new java.util.HashSet<>()));
    }

    /** What is above a link that goes up is above what it leads to. */
    @Test
    void aPathGoesUpFromWhereALinkLeads() throws Exception {
        write("away/deep/x", "");
        write("away/users", "bob:pw-b\n");
        write("users", "ann:pw-a\n");
        Files.createSymbolicLink(dir.resolve("link"), dir.resolve("away/deep"));
        write("groups.properties", TWO.replace("red.logins", "link/../users"));
        GroupTable groups = load();
        assertTrue(groups.byLogin("bob", "pw-b").isPresent());
        assertEquals(Optional.empty(), groups.byLogin("ann", "pw-a"));
    }

    /** As Kubernetes lays out a ConfigMap: the file, a link into ..data, a link to a folder with a date, which is switched. */
    @Test
    void aConfigMapIsReadAndSwitched() throws Exception {
        Path folder = dir.resolve("groups/red");
        Files.delete(folder.resolve("group.properties"));
        write("groups/red/..2026_12_31_01/group.properties", "destinations=one.test\n");
        link("..data", "..2026_12_31_01");
        link("group.properties", "..data/group.properties");
        GroupTable one = load();
        assertEquals(Map.of(), one.problems());
        assertEquals(List.of("one.test"), destinations(one, RED));

        write("groups/red/..2026_12_31_02/group.properties", "destinations=two.test\n");
        Files.createSymbolicLink(folder.resolve("..data_tmp"), Path.of("..2026_12_31_02"));
        once(() -> {
            Files.move(folder.resolve("..data_tmp"), folder.resolve("..data"), java.nio.file.StandardCopyOption.ATOMIC_MOVE);
            Files.delete(folder.resolve("..2026_12_31_01/group.properties"));
            Files.delete(folder.resolve("..2026_12_31_01"));
        });
        GroupTable two = again(one);
        assertEquals(Map.of(), two.problems());
        assertEquals(List.of("two.test"), destinations(two, RED));
    }

    private static List<String> destinations(Groups groups, Group group) {
        return groups.current(group).orElseThrow().destinations().orElseThrow().upstreams();
    }

    /** Has {@code act} done as all files have been read for the first time. */
    private static void once(org.junit.jupiter.api.function.ThrowingSupplier<?> act) {
        boolean[] done = new boolean[1];
        GroupFiles.filesRead = () -> {
            if (done[0]) return;
            done[0] = true;
            try {
                act.get();
            } catch (Throwable t) {
                throw new IllegalStateException(t);
            }
        };
    }

    private static void once(org.junit.jupiter.api.function.Executable act) {
        once(() -> {
            act.execute();
            return null;
        });
    }

    /** The logins of one moment never meet the assignments of another: those of a group that is sealed by then, say. */
    @Test
    void allFilesAreOfOneMoment() throws Exception {
        once(() -> {
            write("groups.properties", TWO + "group.red.state=sealed\n");
            write("red.logins", "eve:pw-e\n");
        });
        GroupTable groups = load();
        assertEquals(GroupSettings.State.SEALED, groups.current(groups.byLogin("eve", "pw-e").orElseThrow().group()).orElseThrow().state());
        assertEquals(Optional.empty(), groups.byLogin("ann", "pw-a"));
        // (Whichever of them it is, and a mistake that is gone by then is none.)
        group("blue", "port=1\n");
        once(() -> group("blue", "destinations=new.test\n"));
        assertEquals(List.of("new.test"), destinations(load(), BLUE));
        assertEquals(List.of(), logged);
        write("groups.properties", "group.red");
        once(() -> write("groups.properties", TWO));
        assertEquals(Map.of(), load().problems());
        // (For ever is too long.)
        int[] times = new int[1];
        GroupFiles.filesRead = () -> {
            try {
                write("red.logins", "ann:pw-" + ++times[0] + "\n");
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        };
        assertEquals("the files of groups change as they are read: try again once they are written",
                assertThrows(IllegalArgumentException.class, this::load).getMessage());
        assertEquals(3, times[0]);
    }

    /** What a group had goes on with the operator's file that it was for, and no other. */
    @Test
    void whatIsKeptIsFromTheSameFile() throws Exception {
        group("red", "destinations=first.test\n");
        GroupTable first = load();
        write("b/groups.properties", TWO);
        write("b/red.logins", "ann:pw-a\n");
        write("b/groups/red/group.properties", "port=1\n");
        write("b/groups/blue/group.properties", "destinations=b.test\n");
        for (Groups before : List.of(first, Groups.of(List.of(), Map.of()))) {
            assertEquals("the groups before were not read from this file", assertThrows(IllegalArgumentException.class,
                    () -> Groups.fromFiles(dir.resolve("b/groups.properties"), before)).getMessage());
        }
    }

    /** A file that may be cut off is refused unless it was so before; another that is, and has not changed, is no reason. */
    @Test
    void unfinishedFilesAreJudgedOneByOne() throws Exception {
        write("red.logins", "ann:pw-a");
        Path main = dir.resolve("groups.properties");
        GroupTable first = load();
        write("groups.properties", TWO + "group.red.state=sealed\n");
        GroupTable second = GroupFiles.load(main, first, GroupFiles.Part.ALL, false, new java.util.HashMap<>());
        assertEquals(GroupSettings.State.SEALED, second.current(RED).orElseThrow().state());
        write("red.logins", "ann:pw");
        assertTrue(assertThrows(IllegalArgumentException.class, () -> GroupFiles.load(main, second, GroupFiles.Part.ALL, false, new java.util.HashMap<>())).getMessage()
                .contains(": group.red.login_file: the last line of it has no end"));
        write("red.logins", "ann:pw-a");
        // (A group's own keeps what that group had.)
        logged.clear();
        group("blue", "destinations=api.test, cut.te");
        GroupTable third = GroupFiles.load(main, second, GroupFiles.Part.ALL, false, new java.util.HashMap<>());
        assertEquals(List.of("api.test", "*.cdn.test"), destinations(third, BLUE));
        assertTrue(logged.get(0).startsWith("the group blue keeps the settings its file had before, as its file is not valid: the last line"
                + " of it has no end"), logged.toString());
        assertEquals(List.of("api.test", "cut.te"), destinations(again(third), BLUE));
    }

    /** An expression that is nested too deep for the code that reads it is its group's trouble. */
    @Test
    void aDeepExpressionSealsItsGroupOnly() throws Exception {
        group("red", "reverse_cluster.app=http://red-app.test:8080\nreverse_route.1=regex:" + "(".repeat(4_000) + "a" + ")".repeat(4_000)
                + " -> app\n");
        Object[] got = new Object[1];
        Thread small = new Thread(null, () -> {
            try {
                got[0] = sealed();
            } catch (Throwable t) {
                got[0] = t;
            }
        }, "small", 256 * 1024);
        small.start();
        small.join();
        assertEquals("reverse_route.1 has a regular expression and more than 1000 characters", got[0]);
    }
}
