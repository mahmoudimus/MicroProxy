package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.Group;
import org.microproxy.GroupSettings;
import org.microproxy.Groups;
import org.microproxy.ReverseRoutes;
import org.microproxy.UpstreamCluster;

/** What a group's file can cost the others: no long time, and no long line in the log. */
class GroupFilesHostileTest {

    private static final Duration SOON = Duration.ofSeconds(10);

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
        files.write("groups.properties", "directory=groups\ngroup.red.server_names=red.test, *.red.test\n"
                + "group.red.servers=red-app.test:8080\ngroup.blue.server_names=blue.test\n");
        files.write("groups/blue/group.properties", "destinations=a.test\n");
    }

    @AfterEach
    void unhook() {
        files.close();
        logger.removeHandler(handler);
    }

    /** What the log says of red with this file; empty if it is valid. */
    private String said(String red) throws IOException {
        files.write("groups/red/group.properties", red);
        logged.clear();
        Groups groups = assertTimeoutPreemptively(SOON, () -> Groups.fromFiles(dir.resolve("groups.properties")));
        assertEquals(GroupSettings.State.ACTIVE, groups.current(new Group("blue")).orElseThrow().state());
        assertEquals(groups.current(new Group("red")).orElseThrow().state() == GroupSettings.State.SEALED ? 1 : 0, logged.size());
        return logged.isEmpty() ? "" : logged.get(0);
    }

    private static String times(int n, String sep, java.util.function.IntFunction<String> each) {
        return IntStream.range(0, n).mapToObj(each).collect(Collectors.joining(sep));
    }

    /** A mistake in a long route or cluster is found, and told, in a time that grows as the text does. */
    @Test
    void aLongTextWithAMistakeIsReadSoon() {
        for (String route : List.of("a".repeat(1_000_000), "any -> app " + "a".repeat(1_000_000) + ":x", "header".repeat(200_000))) {
            String said = assertTimeoutPreemptively(SOON,
                    () -> assertThrows(IllegalArgumentException.class, () -> ReverseRoutes.Route.parse(route, List.of())).getMessage());
            assertTrue(said.startsWith("the route \"" + route.substring(0, 400)), said.substring(0, 100));
        }
        assertTimeoutPreemptively(SOON, () -> assertThrows(IllegalArgumentException.class,
                () -> UpstreamCluster.parse("a=http://a.test:80" + " ".repeat(1_000_000) + "x")));
        assertEquals(3, UpstreamCluster.parse("a=http://a.test:80 , b.test:80  ,c.test:80 balance:random").endpoints().size());
        // (The value of a header that is added stays out of the message, however long the route is.)
        for (int n : new int[] {1, 460, 470, 480, 490, 500, 2_000}) {
            String said = assertThrows(IllegalArgumentException.class, () -> ReverseRoutes.Route.parse("path:/" + "a".repeat(n)
                    + " -> app request_headers_to_add:X=s3cret", List.of())).getMessage();
            assertFalse(said.contains("s3cret"), said);
        }
    }

    /** What is looked at a character at a time takes no stack for each: how much there is depends on what is compiled by then. */
    @Test
    void aLongPathNeedsNoDeepStack() throws Exception {
        String path = "/" + "a%20b/".repeat(20_000) + "c";
        List<UpstreamCluster> app = List.of(UpstreamCluster.parse("app=http://a.test:80"));
        Throwable[] thrown = new Throwable[1];
        Thread small = new Thread(null, () -> {
            try {
                ReverseRoutes.Route.parse("path:" + path + " -> app", app);
                ReverseRoutes.Route.parse("prefix:" + path + " -> app", app);
                ReverseRoutes.Route.parse("any -> path_redirect:" + path + "?" + path, List.of());
            } catch (Throwable t) {
                thrown[0] = t;
            }
        }, "small", 256 * 1024);
        small.start();
        small.join();
        if (thrown[0] != null) throw new AssertionError(thrown[0].getClass().getName(), thrown[0]);
    }

    @Test
    void noFileTakesLong() throws Exception {
        String app = "reverse_cluster.app=http://red-app.test:8080\nreverse_route.1=any -> app\n";
        for (String red : List.of("reverse_cluster.app=http://red-app.test:8080\nreverse_route.1=" + "a".repeat(160_000) + "\n",
                app + "reverse_cluster.b=http://a.test:80" + " ".repeat(240_000) + "x\n",
                "destinations=" + times(100_000, ",", i -> "" + i) + "\n",
                "destinations=" + times(20_000, ",", i -> "h" + i + ".test") + "\n",
                "destinations=a.test\ndestination_ports=" + times(30_000, ",", i -> "" + (i + 1)) + "\n",
                times(9_000, "\n", i -> "reverse_route." + i + "=any -> app") + "\nreverse_cluster.app=http://red-app.test:8080\n",
                times(7_000, "\n", i -> "reverse_cluster.c" + i + "=http://a.test:80") + "\nreverse_route.1=any -> c1\n")) {
            assertTrue(said(red).startsWith("the group red is sealed"), red.substring(0, 60));
        }
        // (As much as is taken of all at once: each route goes to as many clusters as its line has room for.)
        assertEquals("", said(times(100, "\n", i -> "reverse_cluster.c" + i + "=http://red-app.test:8080") + "\n"
                + times(400, "\n", i -> "reverse_route." + i + "=host:h" + i + ".red.test -> " + times(40, ",", k -> "c" + (i + k) % 100 + "*1")) + "\n"));
        // (An expression takes longer to compile than it is long; so it is short.)
        String one = "reverse_cluster.app=http://red-app.test:8080\nreverse_route.";
        for (String route : List.of("regex:/" + "a".repeat(8_000) + " -> app", "regex:/a -> app regex_rewrite:/" + "a".repeat(8_000) + " substitution:/b")) {
            String said = said(one + times(30, "\nreverse_route.", i -> i + "=" + route) + "\n");
            assertTrue(said.contains("reverse_route.0 has a regular expression and more than 1000 characters"), said);
        }
        for (String nasty : List.of("a", "(a+)+", "(?:a|b)*", "a{1,9}", "[a-z&&[^b]]", "((a?)*)?", "\\\\p{L}")) {
            assertEquals("", said(one + times(240, "\nreverse_route.", i -> i + "=regex:/" + nasty.repeat(900 / nasty.length()) + " -> app") + "\n"));
        }
        assertEquals("", said("destinations=" + times(900, ",", i -> "h" + i + ".t") + "\n"));
    }

    /** Whoever writes the file has no say in how long the log is, nor much in what it has. */
    @Test
    void noLineInTheLogIsLong() throws Exception {
        String keys = times(1_500, "\n", i -> "k" + i + "x".repeat(90));
        String said = said(keys + "\n");
        assertTrue(said.length() < 1_000, "characters: " + said.length());
        assertTrue(said.contains(" and 1495 more ("), said);
        for (String red : List.of("a".repeat(100) + "=1\n", "tok_abcDEF1234567890abcdefghijk\n", "reverse_route." + "9".repeat(5_000) + "=any -> a\n",
                "reverse_cluster." + "a".repeat(5_000) + "=http://a.test:80\n", "reverse_route.1=" + "a".repeat(8_000) + "\n",
                times(400, "\n", i -> "reverse_cluster." + "c".repeat(100) + i + "=x") + "\n", "a".repeat(5_000) + "=1\n" + "a".repeat(5_000) + "=1\n")) {
            String one = said(red);
            assertTrue(!one.isEmpty() && one.length() < 1_000, red.substring(0, 20) + " characters: " + one.length());
            assertFalse(one.contains("a".repeat(30)) || one.contains("1234567890abcdefghijk"), one);
        }
    }
}
