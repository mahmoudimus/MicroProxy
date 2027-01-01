package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;
import org.microproxy.extras.BasicCredentials;

/** Groups, what is assigned to them, and finding them. */
class GroupsTest {

    private static final Group RED = new Group("red");
    private static final Group BLUE = new Group("blue");

    private static GroupSettings.Builder red() {
        return GroupSettings.builder(RED);
    }

    private static GroupSettings.Builder blue() {
        return GroupSettings.builder(BLUE);
    }

    private static Groups of(GroupSettings.Builder... groups) {
        return Groups.of(java.util.Arrays.stream(groups).map(GroupSettings.Builder::build).toList(), Map.of());
    }

    private static String refused(org.junit.jupiter.api.function.Executable what) {
        return assertThrows(IllegalArgumentException.class, what).getMessage();
    }

    @Test
    void aNameHasOneSpellingAndNoMeaningInAPath() {
        for (String ok : List.of("a", "0", "red-1_b", "a".repeat(64))) assertEquals(ok, new Group(ok).toString());
        for (String no : List.of("", "Red", ".", "..", "a.b", "a/b", "a\\b", "-a", "_a", " a", "a\n", "é", "a:b", "a".repeat(65))) {
            String said = refused(() -> new Group(no));
            assertTrue(said.startsWith("a group's name is 1 to 64"), said);
        }
        assertEquals(new Group("red"), RED);
        assertFalse(RED.equals(BLUE));
    }

    @Test
    void aServerNameIsFoundInEverySpelling() {
        Groups groups = of(red().serverNames("API.Red.test.", "bücher.test"), blue().serverNames("blue.test"));
        for (String name : List.of("api.red.test", "API.RED.TEST", "api.red.test.", "xn--bcher-kva.test")) {
            assertEquals(Optional.of(RED), groups.byServerName(name), name);
        }
        assertEquals(Set.of("api.red.test", "xn--bcher-kva.test"), groups.current(RED).orElseThrow().serverNames());
        assertEquals(Optional.of(BLUE), groups.byServerName("blue.test"));
    }

    /** Two readings of one name, of which browsers take the other: neither finds, or becomes, the first. */
    @Test
    void aNameWithTwoReadingsIsNoName() {
        Groups groups = of(red().serverNames("fass.test").servers("fass.test:443"), blue().serverNames("xn--fa-hia.test"));
        for (String name : List.of("fa\u00df.test", "FA\u1e9e.test", "fa\u200css.test", "fa\u200dss.test")) {
            assertEquals(Optional.empty(), groups.byServerName(name), name);
            assertFalse(groups.current(RED).orElseThrow().hasServerName(name), name);
            assertFalse(groups.current(RED).orElseThrow().hasServer(name, 443), name);
            assertTrue(refused(() -> red().serverNames(name)).startsWith("server name 1 "));
            assertTrue(refused(() -> red().servers(name + ":443")).startsWith("server 1 "), name);
        }
        assertEquals(Optional.of(BLUE), groups.byServerName("xn--fa-hia.test"));
        // (TLS has A-labels. What comes as something else is not from there.)
        Groups other = of(red().serverNames("b\u00fccher.test"));
        assertEquals(Optional.empty(), other.byServerName("b\u00fccher.test"));
        assertEquals(Optional.empty(), other.byServerName("\uff42cher.test"));
        assertEquals(Optional.of(RED), other.byServerName("XN--bcher-kva.test"));
    }

    /** Java knows the characters of Unicode 3.2: of a later one it makes another A-label than browsers, which know its lower case. */
    @Test
    void aCharacterThatJavaDoesNotKnowIsInNoName() {
        for (String name : List.of("\u1c90.test", "a.\ua7ae.test", "*.\u1c90.test")) {
            assertTrue(refused(() -> red().serverNames(name)).startsWith("server name 1 has a character that is not one name for everybody"), name);
        }
        assertTrue(refused(() -> red().servers("\u1c90.test:80")).startsWith("server 1 is not <host>:<port>"));
        assertEquals(Set.of("xn--lod.test"), red().serverNames("\u10d0.test").build().serverNames());
    }

    /** What is assigned can be used: a server in a cluster, and a name in TLS. */
    @Test
    void whatIsAssignedHasTheGrammarOfItsUse() {
        for (String server : List.of("[db.test]:80", "db.test:+80", "db.test:0", "db.test:65536", "db.test:80*2", "a.test:80,b.test:80",
                "http://a.test:80")) {
            assertTrue(refused(() -> red().servers(server)).startsWith("server 1 is not <host>:<port>"), server);
        }
        for (String name : List.of("a_b.test", "-host.test", "host-.test", "*.a_b.test", "x.*.test", "*")) {
            assertTrue(refused(() -> red().serverNames(name)).startsWith("server name 1 is not a host name"), name);
        }
        GroupSettings g = red().servers("db_1.test:80", "[FD00::5]:8080", "10.0.0.5:8080").build();
        for (String s : g.servers()) assertEquals(1, UpstreamCluster.parse("a=http://" + s).endpoints().size(), s);
        assertEquals(Set.of("db_1.test:80", "[fd00::5]:8080", "10.0.0.5:8080"), g.servers());
    }

    @Test
    void anInternalAddressIsWrittenNextToItsServer() {
        GroupSettings g = red().servers("app.test:80 10.0.0.0/8 10.0.0.0/8 192.168.1.7", "b.test:80", "127.0.0.1:81", "localhost:82 127.0.0.0/8 ::1").build();
        assertEquals(Map.of("app.test:80", List.of("10.0.0.0/8", "192.168.1.7/32"), "b.test:80", List.of(), "127.0.0.1:81", List.of(),
                "localhost:82", List.of("127.0.0.0/8", "0:0:0:0:0:0:0:1/128")),
                g.serverRanges());
        assertEquals(g.serverRanges(), g.toBuilder().build().serverRanges());
        for (String no : List.of("0.0.0.0/0", "::/0", "169.254.0.0/16", "169.254.169.254", "fd00:ec2::254", "fe80::/10", "100.100.100.200/32", "s3cret",
                "10.0.0.0/33", "app.test", "balance:random", "::ffff:169.254.169.254",
                // (Public, or with a public address in it, or not written as what it is.)
                "::ffff:10.0.0.0/8", "::ffff:10.0.0.0/104", "::ffff:10.0.0.5", "8.8.8.8/32", "8.8.8.0/24", "0.0.0.0/1", "::/1", "0.0.0.0/8", "10.0.0.0/7", "172.16.0.0/11", "100.64.0.0/9", "fc00::/6",
                "fe00::/7", "10.0.0.1/1", "10.1.2.3/16", "fd12::1/16", "::1/127", "192.0.2.0/24", "224.0.0.0/4")) {
            String said = refused(() -> red().servers("a.test:80", "b.test:80 10.0.0.0/8 " + no));
            assertTrue(said.startsWith("server 2 is followed by something that is not a block"), no + ": " + said);
        }
        assertTrue(refused(() -> red().servers("10.0.0.5:80 10.0.0.0/8")).startsWith("server 1 is an address, which has no others"));
        for (String no : List.of("[64:ff9b::a9fe:a9fe]:80", "[::169.254.169.254]:80", "[2002:a9fe:a9fe::1]:80", "169.254.169.254:80", "[fd00:ec2::254]:80", "100.100.100.200:80", "[::ffff:169.254.169.254]:80")) {
            assertTrue(refused(() -> red().servers(no)).startsWith("server 1 is an address of an instance metadata service"), no);
        }
        for (String no : List.of("0.0.0.0:80", "[::]:80", "[::ffff:0.0.0.0]:80", "0.1.2.3:80")) {
            assertEquals("server 1 is no address of a server", refused(() -> red().servers(no)), no);
        }
    }

    /** Who answers for a name in DNS can lead it to any address written after it: so none of them is another group's. */
    @Test
    void anAddressIsWrittenForOneGroup() {
        String[][] both = {
            {"a.test:80 10.0.0.0/8", "b.test:80 10.0.0.0/8"}, {"a.test:80 10.0.0.0/8", "b.test:80 10.1.2.0/24"},
            {"a.test:80 10.1.2.3", "b.test:80 10.0.0.0/8"}, {"a.test:80 10.0.0.0/8", "10.9.9.9:80"}, {"10.0.0.5:80", "b.test:80 10.0.0.5"},
            {"a.test:80 192.168.0.0/16 fd00::/8", "b.test:80 10.0.0.0/8 fd12:3456::/32"}, {"a.test:80 10.0.0.5", "[::ffff:10.0.0.5]:80"},
            {"a.test:80 10.0.0.0/8", "[64:ff9b::a00:5]:80"}, {"[fd00::1]:80", "b.test:80 fd00::1/128"}, {"localhost:80 127.0.0.0/8", "127.0.0.1:80"},
            {"a.test:80 10.0.0.0/8 fd00::/8", "b.test:80 fd00::/16"}};
        for (String[] s : both) {
            String said = refused(() -> of(red().servers(s[0]), blue().servers(s[1])));
            assertTrue(said.contains("group.red.servers has ") && said.contains("group.blue.servers has ") && said.contains(" with an address in common"), said);
            assertEquals(said.contains("has " + s[0].split(" ")[0]), true, said);
            // (What one of them says does not bind the other.)
            refused(() -> of(red().servers(s[0] + " shared"), blue().servers(s[1])));
            refused(() -> of(red().servers(s[0]), blue().servers(s[1] + " shared")));
            refused(() -> of(red().servers(s[0]), blue().state(GroupSettings.State.SEALED).servers(s[1])));
            of(red().servers(s[0] + " shared"), blue().servers(s[1] + " SHARED"));
        }
        of(red().servers("a.test:80 10.0.0.0/9 fd00::/9", "x.test:81 10.0.0.0/8"), blue().servers("b.test:80 10.128.0.0/9 fd80::/9", "b.test:82 10.0.0.0/8"));
        of(red().servers("a.test:80 10.0.0.0/8", "b.test:80 10.1.0.0/16", "10.1.0.5:80"), blue().servers("c.test:443", "d.test:443"));
    }

    /** Whoever does not share is found behind those that do, however many there are and in whichever order. */
    @Test
    void oneThatDoesNotShareIsFoundAmongOthers() {
        for (int alone = 0; alone < 4; alone++) {
            for (int start = 0; start < 4; start++) {
                String[] blocks = {"10.0.0.0/8", "10.1.0.0/16", "10.1.0.0/16", "10.1.1.0/24"};
                GroupSettings.Builder[] groups = new GroupSettings.Builder[4];
                for (int i = 0; i < 4; i++) {
                    int n = (start + i) % 4;
                    groups[i] = GroupSettings.builder(new Group("g" + n)).servers("s" + n + ".test:80 " + blocks[n] + (n == alone ? "" : " shared"));
                }
                String said = refused(() -> of(groups));
                assertTrue(said.contains("group.g" + alone + ".servers"), said);
            }
        }
        // (One that is over when the next begins is not around it.)
        of(red().servers("a.test:80 10.0.0.0/8 shared", "a2.test:80 172.16.0.0/12"),
                blue().servers("b.test:80 10.1.0.0/16 shared", "b2.test:80 192.168.0.0/16"));
    }

    /** The same as comparing each two, and no slower than sorting them. */
    @Test
    void overlapsAreFoundAsByComparingAll() {
        java.util.Random random = new java.util.Random(7);
        int refused = 0;
        for (int round = 0; round < 3000; round++) {
            int n = 2 + random.nextInt(5);
            int[] from = new int[n];
            int[] bits = new int[n];
            boolean[] shared = new boolean[n];
            int[] group = new int[n];
            List<GroupSettings.Builder> builders = new java.util.ArrayList<>();
            for (int g = 0; g < 3; g++) builders.add(GroupSettings.builder(new Group("g" + g)));
            for (int i = 0; i < n; i++) {
                bits[i] = 27 + random.nextInt(6);
                from[i] = random.nextInt(32) >> (32 - bits[i]) << (32 - bits[i]);
                shared[i] = random.nextInt(4) > 0;
                group[i] = random.nextInt(3);
                builders.get(group[i]).servers("s" + i + ".test:80 10.0.0." + from[i] + "/" + bits[i] + (shared[i] ? " shared" : ""));
            }
            boolean overlap = false;
            for (int i = 0; i < n; i++) {
                for (int k = 0; k < i; k++) {
                    int wide = 32 - Math.min(bits[i], bits[k]);
                    overlap |= group[i] != group[k] && !(shared[i] && shared[k]) && from[i] >> wide == from[k] >> wide;
                }
            }
            boolean found = false;
            try {
                of(builders.toArray(GroupSettings.Builder[]::new));
            } catch (IllegalArgumentException e) {
                found = true;
            }
            assertEquals(overlap, found, "round " + round);
            if (found) refused++;
        }
        assertTrue(refused > 500 && refused < 2500, refused + " refused");
        List<GroupSettings> many = new java.util.ArrayList<>();
        for (int i = 0; i < 20_000; i++) {
            many.add(GroupSettings.builder(new Group("g" + i)).servers("s" + i + ".test:80 10.0.0.0/8 shared", "t" + i + ".test:81 10." + i / 256 + "." + i % 256 + ".0/24").build());
        }
        // (By pairs it would be 800 million, twice.)
        org.junit.jupiter.api.Assertions.assertTimeout(Duration.ofSeconds(10), () -> Groups.of(many, Map.of()));
    }

    @Test
    void whatIsSharedHasAnAddress() {
        GroupSettings g = red().servers("a.test:80 10.0.0.0/8 shared", "10.0.0.5:81 Shared", "c.test:80 10.0.0.0/8").build();
        assertEquals(Set.of("a.test:80", "10.0.0.5:81"), g.sharedServers());
        assertEquals(g.sharedServers(), g.toBuilder().build().sharedServers());
        assertEquals(List.of("10.0.0.0/8"), g.serverRanges().get("a.test:80"));
        assertEquals("server 2 is a name without internal addresses, which has nothing to share", refused(() -> red().servers("a.test:80", "b.test:80 shared")));
        assertTrue(refused(() -> red().servers("b.test:80 shared 10.0.0.0/8")).startsWith("server 1 is followed by something that is not a block"));
    }

    /** What is refused leaves nothing of itself behind. */
    @Test
    void aListIsTakenWholeOrNotAtAll() {
        GroupSettings.Builder b = red().serverNames("a.test").servers("a.test:80");
        refused(() -> b.servers("ok.test:80 10.0.0.0/8", "bad"));
        refused(() -> b.serverNames("ok.test", "https://bad"));
        assertEquals(Set.of("a.test"), b.build().serverNames());
        assertEquals(Map.of("a.test:80", List.of()), b.build().serverRanges());
    }

    @Test
    void aServerIsSomebodys() {
        Groups groups = of(red().servers("db.test:80 10.0.0.0/8", "[fd00::1]:81"), blue().state(GroupSettings.State.SEALED).servers("192.168.0.5:80"));
        assertEquals(Optional.of(RED), groups.ownerOf("DB.test.", 80));
        assertEquals(Optional.of(RED), groups.ownerOf("FD00:0::1", 81));
        assertEquals(Optional.of(BLUE), groups.ownerOf("192.168.0.5", 80));
        assertEquals(Optional.of(BLUE), groups.ownerOf("::ffff:192.168.0.5", 80));
        // (By address: whoever the operator wrote it for, as it is or within a block.)
        Groups two = of(red().servers("db.test:80 10.0.0.5 10.1.0.0/16 shared", "10.0.0.6:80", "[fd00::1]:81"),
                blue().state(GroupSettings.State.SEALED).servers("other.test:80 10.0.0.5/32 10.1.2.0/24 shared", "last.test:82 fd00::/16"));
        Groups.Owner red = new Groups.Owner(RED, false);
        Groups.Owner redToo = new Groups.Owner(RED, true);
        Groups.Owner blueToo = new Groups.Owner(BLUE, true);
        Map<String, Set<Groups.Owner>> owners = Map.of("10.0.0.5:80", Set.of(redToo, blueToo), "10.0.0.6:80", Set.of(red),
                "10.0.0.6:81", Set.of(), "10.1.0.0:80", Set.of(redToo), "10.1.2.9:80", Set.of(redToo, blueToo), "10.2.0.0:80", Set.of(),
                "fd00::1:81", Set.of(red), "fd00::9:82", Set.of(new Groups.Owner(BLUE, false)), "64:ff9b::a00:6:80", Set.of(red));
        for (var e : owners.entrySet()) {
            int colon = e.getKey().lastIndexOf(':');
            assertEquals(e.getValue(), two.ownersOf(DestinationPolicy.parseLiteral(e.getKey().substring(0, colon)),
                    Integer.parseInt(e.getKey().substring(colon + 1))), e.getKey());
        }
        // (A group that shares it in one place and not in another does not share it.)
        assertEquals(Set.of(red), of(red().servers("a.test:80 10.0.0.0/8 shared", "b.test:80 10.1.0.0/16")).ownersOf(DestinationPolicy.parseLiteral("10.1.0.1"), 80));
        for (String no : new String[] {"db.test", "other.test", "10.0.0.6", "", null}) assertEquals(Optional.empty(), groups.ownerOf(no, 81), no);
    }

    @Test
    void whatIsNoDestinationIsRefusedWithoutItsText() {
        for (String no : List.of("https://user:s3cret@a.test", "[::1]", "10.0.0.0/s3cret", "s3cret@a.test")) {
            RuntimeException e = assertThrows(IllegalArgumentException.class, () -> red().destinations(List.of("a.test", no), List.of()));
            for (Throwable t = e; t != null; t = t.getCause()) assertFalse(t.toString().contains("s3cret") || t.toString().contains("::1"), t.toString());
            assertTrue(e.getMessage().startsWith("destination 2 is not"), e.getMessage());
        }
        RuntimeException e = assertThrows(IllegalArgumentException.class, () -> red().destinations(List.of("a.test"), List.of("443", "s3cret")));
        for (Throwable t = e; t != null; t = t.getCause()) assertFalse(t.toString().contains("s3cret"), t.toString());
        assertTrue(e.getMessage().startsWith("destination port 2 is not"), e.getMessage());
    }

    @Test
    void aLoginSaysItsGroupOnly() {
        Groups groups = Groups.of(List.of(red().build()), Map.of(RED, BasicCredentials.builder().add("ann-s3cret", "pw").build()));
        assertEquals("Login[red]", groups.byLogin("ann-s3cret", "pw").orElseThrow().toString());
    }

    @Test
    void aNameThatIsNobodysHasNoGroup() {
        Groups groups = of(red().serverNames("a.test", "*.w.test"));
        for (String name : List.of("b.test", "x.a.test", "test", "w.test", "xw.test", ".w.test", "a..w.test", "*.w.test", "", ".",
                "a.test:443", "a%2etest", "[a.test]", "127.0.0.1", "::1", "a.test..", "a.test\0", " a.test", "u@a.test")) {
            assertEquals(Optional.empty(), groups.byServerName(name), name);
        }
        assertEquals(Optional.empty(), groups.byServerName(null));
        assertEquals(Optional.empty(), groups.current(BLUE));
    }

    @Test
    void aWildcardIsAllNamesUnderIt() {
        Groups groups = of(red().serverNames("*.W.test", "one.w.test"), blue().serverNames("w.test", "xw.test"));
        for (String name : List.of("a.w.test", "one.w.test", "a.b.w.test")) {
            assertEquals(Optional.of(RED), groups.byServerName(name), name);
            assertTrue(groups.current(RED).orElseThrow().hasServerName(name));
        }
        assertEquals(Optional.of(BLUE), groups.byServerName("w.test"));
        assertFalse(groups.current(RED).orElseThrow().hasServerName("w.test"));
        assertFalse(groups.current(RED).orElseThrow().hasServerName("xw.test"));
    }

    @Test
    void whatIsNoServerNameIsRefusedWithoutItsText() {
        for (String no : List.of("", "*", "*.", "a.*.test", "*a.test", "**.test", "*.*.test", "10.0.0.1", "0x7f.1", "[::1]", "::1",
                "https://s3cret.test", "u:s3cret@a.test", "a.test:443", "a%2etest", "a b.test", "a..test")) {
            String said = refused(() -> red().serverNames("ok.test", no));
            assertTrue(said.startsWith("server name 2 is not a host name"), no + ": " + said);
            assertFalse(said.contains("s3cret"), said);
        }
        // (Browsers and Java make two names of these.)
        for (String no : List.of("fa\u00df.test", "FA\u1e9e.test", "\u03b2\u03cc\u03bb\u03bf\u03c2.test", "a\u200db.test", "a\u200cb.test")) {
            assertTrue(refused(() -> red().serverNames(no)).contains("A-label"), no);
        }
        assertEquals("server name 2 is there twice", refused(() -> red().serverNames("a.test", "A.test.")));
    }

    @Test
    void noNameOrServerIsAssignedTwice() {
        for (List<String> both : List.of(List.of("a.test", "A.TEST."), List.of("*.a.test", "x.a.test"), List.of("*.a.test", "x.y.a.test"),
                List.of("*.a.test", "*.b.a.test"), List.of("*.a.test", "*.a.test"), List.of("b\u00fccher.test", "xn--bcher-kva.test"))) {
            for (int i = 0; i < 2; i++) {
                String one = both.get(i);
                String other = both.get(1 - i);
                String said = refused(() -> of(red().serverNames(one), blue().serverNames(other)));
                assertTrue(said.contains("is assigned to two groups") && said.contains("red") && said.contains("blue"), said);
            }
        }
        for (List<String> both : List.of(List.of("db.test:5432", "DB.test.:5432"), List.of("10.0.0.1:80", "[::ffff:10.0.0.1]:80"),
                List.of("[fd00::1]:80", "[FD00:0:0::1]:80"))) {
            String said = refused(() -> of(red().servers(both.get(0)), blue().servers(both.get(1))));
            assertTrue(said.contains("is assigned to two groups"), said);
        }
        // (Another port is another server.)
        assertEquals(Optional.of(BLUE), of(red().servers("db.test:1"), blue().servers("db.test:2")).ownerOf("db.test", 2));
        assertEquals("the group red is there twice", refused(() -> of(red(), red())));
    }

    @Test
    void whatIsNoServerIsRefusedWithoutItsText() {
        for (String no : List.of("", "a.test", "a.test:", "a.test:0", "a.test:65536", "a.test:-1", "a.test:x", "http://a.test:80",
                "u:s3cret@a.test:80", "a.test:80/s3cret", "*.a.test:80", "::1:80", "[::1]", "[fe80::1%eth0]:80", "010.0.0.1:80", "10.1:80",
                "a%2etest:80")) {
            String said = refused(() -> red().servers("ok.test:1", no));
            assertTrue(said.startsWith("server 2 is not <host>:<port>"), no + ": " + said);
            assertFalse(said.contains("s3cret"), said);
        }
        assertEquals("server 2 is there twice", refused(() -> red().servers("a.test:80", "A.test:80")));
        GroupSettings g = red().servers("A.test:80", "[::ffff:10.0.0.1]:81").build();
        assertEquals(Set.of("a.test:80", "10.0.0.1:81"), g.servers());
        assertTrue(g.hasServer("a.TEST.", 80));
        assertTrue(g.hasServer("::ffff:10.0.0.1", 81));
        assertFalse(g.hasServer("a.test", 81));
        assertFalse(g.hasServer("10.1", 81));
        assertFalse(g.hasServer(null, 80));
    }

    private static ReverseRoutes routes(String route, String... clusters) {
        List<UpstreamCluster> known = java.util.Arrays.stream(clusters).map(UpstreamCluster::parse).toList();
        return ReverseRoutes.of(List.of(ReverseRoutes.Route.parse(route, known)));
    }

    @Test
    void routesStayWithinTheGroup() {
        GroupSettings.Builder b = red().serverNames("a.test", "*.w.test").servers("s.test:80", "t.test:443");
        b.routes(routes("host:x.w.test prefix:/v2 -> api", "api=http://S.test:80")).build();
        b.routes(routes("any -> api", "api=https://t.test:443")).build();
        assertEquals("the cluster api has a server that is not assigned to the group red",
                refused(() -> b.routes(routes("any -> api", "api=http://s.test:80,other.test:80")).build()));
        assertEquals("the cluster api has a server that is not assigned to the group red",
                refused(() -> b.routes(routes("any -> api", "api=http://s.test:81")).build()));
        assertEquals("route 1 is for a host that is not assigned to the group red",
                refused(() -> b.routes(routes("host:b.test -> api", "api=http://s.test:80")).build()));
        assertEquals("route 1 is for a host that is not assigned to the group red",
                refused(() -> b.routes(routes("host:w.test -> api", "api=http://s.test:80")).build()));
    }

    /** Every option there is; one that is added is refused until it is copied where routes are checked. */
    @Test
    void routesHaveOnlyWhatIsKnownToBeSafe() {
        GroupSettings.Builder b = red().servers("s.test:80", "t.test:80");
        String api = "api=http://s.test:80";
        for (String ok : List.of("scheme:https path:/a header:x=1 header:y -> api", "regex:/a.* -> api*1, b*3",
                "prefix:/a -> api prefix_rewrite:/b", "any -> api host_rewrite_literal:s.test", "any -> api auto_host_rewrite:true",
                "any -> api request_headers_to_add:X=1 response_headers_to_remove:Y")) {
            b.routes(routes(ok, api, "b=http://t.test:80 balance:random")).build();
        }
        b.routes(routes("regex:/" + "a".repeat(999) + " -> api", api)).build();
        for (String no : List.of("regex:/" + "a".repeat(1_000) + " -> api", "any -> api regex_rewrite:" + "a".repeat(1_001) + " substitution:/")) {
            assertEquals("route 1 has a regular expression of more than 1000 characters", refused(() -> b.routes(routes(no, api)).build()));
        }
        Map<String, Consumer<ReverseRoutes.RouteBuilder>> no = Map.of(
                "retry", r -> r.retryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.parseRetryOn("5xx")).build()),
                "duration", r -> r.maxStreamDuration(Duration.ofSeconds(1)));
        UpstreamCluster cluster = UpstreamCluster.parse(api);
        no.forEach((name, option) -> {
            ReverseRoutes.RouteBuilder r = ReverseRoutes.route().to(cluster);
            option.accept(r);
            assertTrue(refused(() -> b.routes(ReverseRoutes.of(List.of(r.build()))).build())
                    .startsWith("route 1 has an option that groups do not have"), name);
        });
        // (A hash policy needs a cluster that hashes, which groups do not have.)
        for (String option : List.of("jwt:none", "retry_on:5xx", "max_stream_duration_ms:5")) {
            String said = refused(() -> b.routes(routes("any -> api " + option, api)).build());
            assertTrue(said.startsWith("route 1 has an option that groups do not have"), option + ": " + said);
        }
    }

    @Test
    void clustersHaveOnlyWhatIsKnownToBeSafe() {
        GroupSettings.Builder b = red().servers("s.test:80");
        for (UpstreamCluster no : List.of(UpstreamCluster.builder("api", "h2c").endpoint("s.test", 80).build(),
                UpstreamCluster.builder("api", "http").endpoint("s.test", 80).loadBalancing(UpstreamCluster.LoadBalancing.RING_HASH).build(),
                UpstreamCluster.builder("api", "http").endpoint("s.test", 80).loadBalancing(UpstreamCluster.LoadBalancing.MAGLEV).build())) {
            String said = refused(() -> b.routes(ReverseRoutes.of(List.of(ReverseRoutes.route().to(no).build()))).build());
            assertTrue(said.startsWith("the cluster api has a setting that groups do not have"), said);
        }
        for (String option : List.of("connect_timeout_ms:5", "health_check:type=http,path=/up", "discovery:strict_dns", "balance:maglev")) {
            String said = refused(() -> b.routes(routes("any -> api", "api=http://s.test:80 " + option)).build());
            assertTrue(said.startsWith("the cluster api has a setting that groups do not have"), option + ": " + said);
        }
    }

    @Test
    void destinationsAreNothingUnlessGiven() throws Exception {
        assertEquals(Optional.empty(), red().build().destinations());
        // (A list of nothing is not one of everything.)
        assertEquals(Optional.empty(), red().destinations(List.of(), List.of()).build().destinations());
        assertEquals(Optional.empty(), red().destinations(List.of(" "), List.of("80")).build().destinations());
        DestinationPolicy.Scope some = red().destinations(List.of("*.a.test", "203.0.113.0/24"), List.of()).build().destinations().orElseThrow();
        InetAddress in = InetAddress.getByName("203.0.113.7");
        InetAddress out = InetAddress.getByName("198.51.100.7");
        assertTrue(some.permits("x.a.test", out, 443));
        assertTrue(some.permits("b.test", in, 443));
        assertFalse(some.permits("x.a.test", out, 80));
        assertFalse(some.permits("b.test", out, 443));
    }

    @Test
    void aLoginHasItsGroupAndItsBinding() {
        CredentialBinding bound = CredentialBinding.builder().source("10.0.0.0/8").build();
        Groups groups = Groups.of(List.of(red().build(), blue().state(GroupSettings.State.SEALED).build()),
                Map.of(RED, BasicCredentials.builder().add("ann", "pw-a", bound).build(),
                        BLUE, BasicCredentials.builder().add("bob", "pw-b").build()));
        Groups.Login ann = groups.byLogin("ann", "pw-a").orElseThrow();
        assertEquals(RED, ann.group());
        assertEquals("ann", ann.user());
        assertEquals(bound, ann.binding());
        assertEquals(GroupSettings.State.SEALED, groups.current(groups.byLogin("bob", "pw-b").orElseThrow().group()).orElseThrow().state());
        for (String[] no : new String[][] {{"ann", "pw-b"}, {"bob", "pw-a"}, {"Ann", "pw-a"}, {"eve", "pw-a"}, {"nobody", ""}, {"", ""},
                {null, "pw-a"}, {"ann", null}}) {
            assertEquals(Optional.empty(), groups.byLogin(no[0], no[1]));
        }
    }

    @Test
    void aUserIsInOneGroupOnly() {
        BasicCredentials logins = BasicCredentials.builder().add("ann-s3cret", "pw").build();
        String said = refused(() -> Groups.of(List.of(red().build(), blue().build()), Map.of(RED, logins, BLUE, logins)));
        assertTrue(said.startsWith("a user is in two groups: "), said);
        assertFalse(said.contains("s3cret"), said);
        assertEquals("there are logins of a group that is not there: blue",
                refused(() -> Groups.of(List.of(red().build()), Map.of(BLUE, logins))));
    }

    @Test
    void noTextHasASecret() {
        GroupSettings g = red().servers("s.test:80")
                .routes(routes("any -> api request_headers_to_add:X=s3cret", "api=http://s.test:80")).build();
        Groups groups = Groups.of(List.of(g), Map.of(RED, BasicCredentials.builder().add("ann", "s3cret").build()));
        assertEquals("GroupSettings[red, ACTIVE]", g.toString());
        assertEquals("Groups[red]", groups.toString());
        assertFalse(groups.byLogin("ann", "s3cret").orElseThrow().toString().contains("s3cret"));
    }
}
