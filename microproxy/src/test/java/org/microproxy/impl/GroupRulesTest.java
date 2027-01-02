package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.lang.reflect.Proxy;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.AgentOptions;
import org.microproxy.CircuitBreakers;
import org.microproxy.DestinationPolicy;
import org.microproxy.Group;
import org.microproxy.GroupDirection;
import org.microproxy.GroupSettings;
import org.microproxy.Groups;
import org.microproxy.Http2Options;
import org.microproxy.Http3Options;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.OutlierDetection;
import org.microproxy.ProtocolPolicy;
import org.microproxy.RelayOptions;
import org.microproxy.RequestDecompression;
import org.microproxy.RetryBackoff;
import org.microproxy.RetryPolicy;
import org.microproxy.ReverseProxyMode;
import org.microproxy.ReverseRoutes;
import org.microproxy.UpstreamCluster;
import org.microproxy.cache.HttpCache;
import org.microproxy.extras.RequestMirror;
import org.microproxy.quic.QuicFraming;
import org.microproxy.stats.StatsRegistry;
import org.microproxy.tls.SelfSignedSslContextSource;

/** Which settings go with groups: those that somebody has decided about, and no other. */
class GroupRulesTest {

    private static final Groups GROUPS = Groups.of(List.of(GroupSettings.builder(new Group("red")).build()), Map.of());

    @TempDir
    Path dir;

    private GroupDir files;

    @BeforeEach
    void onJava25() throws Exception {
        files = new GroupDir(dir);
    }

    @AfterEach
    void onThisJava() {
        files.close();
    }

    private static DefaultHttpProxyServerBootstrap plain() {
        return (DefaultHttpProxyServerBootstrap) new DefaultHttpProxyServerBootstrap().withPort(0)
                .withSslContextSource(new SelfSignedSslContextSource()).withGroups(GROUPS, GroupDirection.INBOUND);
    }

    /** As {@link #plain}, where the clients name the servers. */
    private static HttpProxyServerBootstrap outbound() {
        return plain().withGroups(GROUPS, GroupDirection.OUTBOUND);
    }

    private static String refused(HttpProxyServerBootstrap b) {
        return assertThrows(IllegalStateException.class, () -> {
            HttpProxyServer server = b.start();
            server.abort();
        }).getMessage();
    }

    private static List<Field> settings() {
        List<Field> fields = new ArrayList<>();
        for (Field f : DefaultHttpProxyServerBootstrap.class.getDeclaredFields()) {
            if (Modifier.isStatic(f.getModifiers()) || f.isSynthetic() || f.getName().equals("securityWarningsTold")) continue;
            f.setAccessible(true);
            fields.add(f);
        }
        return fields;
    }

    /** A setting that is added is refused with groups. This fails then, until it is put into one of the two lists. */
    @Test
    void everySettingIsDecidedAbout() {
        Set<String> all = new TreeSet<>();
        settings().forEach(f -> all.add(f.getName()));
        Set<String> decided = new TreeSet<>(GroupRules.ALLOWED);
        decided.addAll(GroupRules.DEFAULT_ONLY);
        assertEquals(all, decided);
        assertEquals(all.size(), GroupRules.ALLOWED.size() + GroupRules.DEFAULT_ONLY.size(), "one is in both lists");
    }

    @Test
    void aSettingThatNobodyDecidedAboutIsRefusedAsItIs() {
        List<String> names = new ArrayList<>(LiveFields.names());
        names.add("addedLater");
        assertEquals(Set.of("addedLater"), GroupRules.refused(plain(), names));
    }

    /** Another value than the default, for whatever type a setting has. */
    private static Object another(Field f, Object value) {
        Class<?> type = f.getType();
        if (type == boolean.class) return !(boolean) value;
        if (type == Boolean.class) return value == null || !(Boolean) value;
        if (type == int.class) return (int) value + 1;
        if (type == long.class) return (long) value + 1;
        if (type == String.class) return "another";
        if (type == List.class) return List.of("another");
        if (type == Map.class) return Map.of("a", "b");
        if (type == Duration.class) return Duration.ofSeconds(1234);
        if (type == InetSocketAddress.class) return new InetSocketAddress(4321);
        if (type.isEnum()) {
            for (Object c : type.getEnumConstants()) if (c != value) return c;
            return null; // (there is one only)
        }
        if (type.isInterface()) {
            return Proxy.newProxyInstance(GroupRulesTest.class.getClassLoader(), new Class<?>[] {type}, (proxy, method, args) ->
                    switch (method.getName()) {
                        case "equals" -> proxy == args[0];
                        case "hashCode" -> 1;
                        case "toString" -> "another";
                        default -> null;
                    });
        }
        UpstreamCluster api = UpstreamCluster.parse("api=http://a.test:80");
        for (Object sample : List.of(HttpCache.builder().build(), RequestMirror.of("http://127.0.0.1:1"), StatsRegistry.create(),
                ReverseProxyMode.parse("http://127.0.0.1:1"), ReverseRoutes.of(List.of(ReverseRoutes.route().to(api).build())),
                RelayOptions.builder().tunnelPort(0).allowPlaintextForTests(true).authenticator(tunnel -> null).build(),
                RequestDecompression.create(), ProxyProtocol.TrustedSources.ANY, CircuitBreakers.defaults(), RetryPolicy.builder().build(),
                OutlierDetection.defaults(), org.microproxy.ChainedProxyHealthCheck.to("a.test:1"),
                RetryBackoff.fixed(Duration.ofSeconds(1)), Http2Options.builder().build(),
                Http3Options.builder().build(), new SocketMemory(1, 1, 1), QuicFraming.defaults().withMaxMessageSize(7),
                AgentOptions.builder().relay(java.net.URI.create("https://relay.test")).backend("b").token(() -> "t")
                        .target(ReverseProxyMode.parse("http://127.0.0.1:1")).build())) {
            if (type.isInstance(sample)) return sample;
        }
        throw new AssertionError("no other value of " + f);
    }

    @Test
    void whatIsNotAllowedIsRefusedByItsName() throws Exception {
        assertEquals(Set.of(), GroupRules.refused(plain()));
        int tried = 0;
        for (Field f : settings()) {
            if (!GroupRules.DEFAULT_ONLY.contains(f.getName())) continue;
            DefaultHttpProxyServerBootstrap b = plain();
            if (f.getName().equals("activityTrackers")) b.activityTrackers.add(new org.microproxy.ActivityTrackerAdapter());
            else f.set(b, another(f, f.get(b)));
            assertEquals(Set.of(f.getName()), GroupRules.refused(b), f.getName());
            tried++;
        }
        assertEquals(GroupRules.DEFAULT_ONLY.size(), tried);
    }

    @Test
    void anAllowedSettingIsLookedAtWhereItCanDoMore() {
        assertEquals(Set.of("destinationPolicy"),
                GroupRules.refused((DefaultHttpProxyServerBootstrap) plain().withDestinationPolicy(DestinationPolicy.permitAll())));
        SelfSignedSslContextSource own = new SelfSignedSslContextSource();
        assertEquals(Set.of("sslContextSource"),
                GroupRules.refused((DefaultHttpProxyServerBootstrap) plain().withSslContextSource(own::getSslContext)));
        Set<String> tried = new TreeSet<>();
        for (String name : ProtocolPolicy.configurationNames()) {
            for (String value : List.of("1", "true", "1000", "reject", "littleproxy", "name", "mitm", "origin", "client", "proxy", "replaceable",
                    "in_place", "eager", "lazy", "local_address", "server_address")) {
                DefaultHttpProxyServerBootstrap b = plain();
                try {
                    b.http1Policy.set(name, value);
                } catch (IllegalArgumentException e) {
                    continue; // (another kind of value)
                }
                if (b.http1Policy.build().equals(ProtocolPolicy.empty())) continue;
                boolean goes = GroupRules.KEYS.contains("policy.http1." + name);
                assertEquals(goes ? Set.of() : Set.of("http1Policy"), GroupRules.refused(b), name);
                tried.add(name);
            }
        }
        assertEquals(new TreeSet<>(ProtocolPolicy.configurationNames()), tried, "no value was another than the default");
        DefaultHttpProxyServerBootstrap chunked = plain();
        chunked.http1Policy.set("allow_chunked_length", "true");
        assertEquals(Set.of("http1Policy"), GroupRules.refused(chunked));
    }

    /** It limits the connections of all groups together, as the limit that is there without it does. */
    @Test
    void theMemoryLimitCanBeKeptToWithGroupsAndByAClone() {
        DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) plain().withFitMemoryLimit(true);
        assertEquals(Set.of(), GroupRules.refused(b));
        b.cloned = true;
        b.clonedFit = new SocketMemory(512L << 20, 6L << 20, 4L << 20).fit(128L << 20, SocketBuffers.UNSET);
        assertEquals(Set.of(), GroupRules.refused(b));
        assertTrue(GroupRules.known(b.clonedFit.buffers()));
    }

    /** These are held whole: what one of them can do is decided by whoever adds to it. */
    @Test
    void whoHasNoGroupIsHeldToALimit() {
        for (HttpProxyServerBootstrap b : List.of(plain().withTlsHandshakeTimeout(java.time.Duration.ZERO), plain().withGlobalDownstreamMaxConnections(0),
                plain().withMaxConnectionsPerClient(0))) {
            assertEquals(1, GroupRules.refused((DefaultHttpProxyServerBootstrap) b).size());
            assertTrue(refused(b).contains(GroupRules.refused((DefaultHttpProxyServerBootstrap) b).iterator().next()));
        }
        assertEquals(Set.of(), GroupRules.refused((DefaultHttpProxyServerBootstrap) plain().withTlsHandshakeTimeout(java.time.Duration.ofSeconds(3))
                .withGlobalDownstreamMaxConnections(1).withMaxConnectionsPerClient(1)));
    }

    @Test
    void whatAnAllowedSettingIsMadeOfIsKnown() {
        assertEquals("clientReceive clientSend given upstreamReceive upstreamSend", parts(SocketBuffers.class));
        assertEquals("cidrs connectIpLiterals connectPorts connectUdpPorts denyCidrs denyHosts hosts permitAll", parts(DestinationPolicy.class));
        assertEquals("actions connections customMonitors failReadiness heap heapMaxBytes heapMaxFraction maxActiveRequests refreshInterval"
                + " timerMinimums", parts(org.microproxy.OverloadManager.class));
        assertEquals("clientCa failure failures lastCheck lock read requireSniMatch sources state warned",
                parts(org.microproxy.tls.CertificateFiles.class));
    }

    private static String parts(Class<?> of) {
        Set<String> names = new TreeSet<>();
        for (Field f : of.getDeclaredFields()) if (!Modifier.isStatic(f.getModifiers()) && !f.isSynthetic()) names.add(f.getName());
        return String.join(" ", names);
    }

    @Test
    void bothDirectionsStart() {
        outbound().start().abort();
        outbound().withAddress(new InetSocketAddress("0.0.0.0", 0)).start().abort(); // (it is open to nobody)
        plain().start().abort();
        String said = refused(plain().withAllowTrace(true).withAdmin(new InetSocketAddress(0)).withAdminToken("s3cret"));
        assertTrue(said.contains("adminAddress, adminToken, allowTrace: only"), said);
        assertFalse(said.contains("s3cret"), said);
        for (HttpProxyServerBootstrap b : List.of(plain(), outbound())) {
            assertTrue(refused(b.withSslContextSource(null)).contains("need a TLS listener"));
        }
    }

    /** What is asked for on a thread that serves no group is refused, not judged as by a proxy without groups: whatever the policy allows. */
    @Test
    void nobodyReachesAnything() throws Exception {
        GroupRulesProbe.anySettings();
        InetSocketAddress open = new InetSocketAddress(java.net.InetAddress.getByName("8.8.8.8"), 443);
        for (DestinationPolicy policy : List.of(DestinationPolicy.denyInternal(), DestinationPolicy.permitAll())) {
            for (HttpProxyServerBootstrap b : List.of(plain(), outbound(), org.microproxy.MicroProxy.bootstrap().withPort(0))) {
                DefaultHttpProxyServer proxy = (DefaultHttpProxyServer) b.withDestinationPolicy(policy).start();
                try {
                    DestinationGuard asked = proxy.destinations;
                    List<org.junit.jupiter.api.function.Executable> all = List.of(() -> asked.checkDestination("a.test:443", false),
                            () -> asked.checkDestination("8.8.8.8:443", true), () -> asked.checkConnectTarget("a.test:443", false),
                            () -> asked.checkConnectTarget("a.test:443", true), () -> asked.checkConnect(open, "a.test"),
                            () -> asked.verifyConnect(open, null), () -> asked.verifyDatagrams(open, "a.test"));
                    for (org.junit.jupiter.api.function.Executable one : all) {
                        if (proxy.live().groups == null) org.junit.jupiter.api.Assertions.assertDoesNotThrow(one);
                        else assertEquals(DestinationPolicy.Reason.NO_ANSWER,
                                assertThrows(DestinationDeniedException.class, one).verdict().reason());
                    }
                } finally {
                    proxy.abort();
                }
            }
        }
    }

    /** What is about the groups' own servers does nothing where the clients name the servers: it is refused, as all that has no effect. */
    @Test
    void eachDirectionHasItsSettings() throws Exception {
        assertTrue(GroupRules.ALLOWED.containsAll(GroupRules.INBOUND_ONLY));
        assertEquals(Set.of(), GroupRules.refused((DefaultHttpProxyServerBootstrap) outbound()));
        for (Field f : settings()) {
            if (GroupRules.ALLOWED.contains(f.getName()) && !GroupRules.INBOUND_ONLY.contains(f.getName())) continue;
            DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) outbound();
            if (f.getName().equals("activityTrackers")) b.activityTrackers.add(new org.microproxy.ActivityTrackerAdapter());
            else f.set(b, another(f, f.get(b)));
            assertEquals(Set.of(f.getName()), GroupRules.refused(b), f.getName());
        }
        assertEquals(Set.of(), GroupRules.refused((DefaultHttpProxyServerBootstrap) plain().withKeepHostHeader(true)));
        assertTrue(refused(outbound().withKeepHostHeader(true)).contains("as they are: keepHostHeader: only"));
    }

    /** Whatever else is set, no client is taken for the only one. */
    @Test
    void groupsAreOtherUsers() {
        for (HttpProxyServerBootstrap b : List.of(plain(), outbound())) {
            assertTrue(DefaultHttpProxyServer.otherUsers((DefaultHttpProxyServerBootstrap) b.withAddress(new InetSocketAddress("127.0.0.1", 0))) != null);
        }
    }

    @Test
    void groupsNeedJava25() {
        GroupRules.javaForTests = 24;
        assertTrue(refused(plain()).startsWith("groups (withGroups, groups) need Java 25 or later to run, and this is Java 24"));
        GroupRules.javaForTests = 0;
        int java = Runtime.version().feature();
        if (java < 25) assertTrue(refused(outbound()).contains("need Java 25 or later to run, and this is Java " + java));
        else outbound().start().abort();
        // (Without groups any Java does.)
        GroupRules.javaForTests = 21;
        new DefaultHttpProxyServerBootstrap().withPort(0).start().abort();
    }

    @Test
    void aReloadAndACloneAreHeldToTheSame() {
        HttpProxyServer server = new DefaultHttpProxyServerBootstrap().withPort(0)
                .withSslContextSource(new SelfSignedSslContextSource()).start();
        try {
            // (Only a start could bring them.)
            assertThrows(DefaultHttpProxyServer.NeedsRestartException.class, () -> server.reload(b -> b.withGroups(GROUPS, GroupDirection.INBOUND)));
            String said = assertThrows(IllegalStateException.class,
                    () -> server.reload(b -> b.withGroups(GROUPS, GroupDirection.INBOUND).withAllowTrace(true))).getMessage();
            assertTrue(said.contains("as they are: allowTrace: only"), said);
            server.clone().withGroups(GROUPS, GroupDirection.OUTBOUND).start().abort();
            // (It goes on as it was.)
            server.reload(b -> b.withAllowTrace(true));
        } finally {
            server.abort();
        }
    }

    /** Nobody has judged the keys of such a file, and one without effect leaves nothing to see. */
    /** What is judged is what is read, and not what comes in its place. */
    @Test
    void aConfigurationFileIsReadAsItIsJudged() throws Exception {
        try (GroupDir files = new GroupDir(java.nio.file.Files.createTempDirectory("w"))) {
            files.write("groups.properties", "directory=groups\ngroup.red.server_names=red.test\n");
            files.write("groups/red/group.properties", "destinations=a.test\n");
            String good = "name=good\ngroups=" + files.dir.resolve("groups.properties") + "\ngroups_direction=outbound\n";
            java.nio.file.Path config = GroupDir.mode(files.write("proxy.properties", good + "allow_trace=true\n"), "rw-rw-r--");
            GroupRules.configurationRead = () -> {
                GroupRules.configurationRead = null;
                try {
                    files.write("next.properties", good);
                    java.nio.file.Files.move(files.dir.resolve("next.properties"), config, java.nio.file.StandardCopyOption.ATOMIC_MOVE);
                } catch (java.io.IOException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            };
            assertEquals("good", ((DefaultHttpProxyServerBootstrap) org.microproxy.MicroProxy.bootstrapFromFile(config)).name);
            // (And one that is opened for others as it is read is refused.)
            GroupRules.configurationRead = () -> {
                GroupRules.configurationRead = null;
                try {
                    GroupDir.mode(config, "rw-rw-r--");
                } catch (java.io.IOException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            };
            assertTrue(assertThrows(IllegalArgumentException.class, () -> org.microproxy.MicroProxy.bootstrapFromFile(config)).getMessage()
                    .contains("others than its owner can write"));
        }
    }

    @Test
    void settingsOfAFileWithoutGroupsTakeNone() throws Exception {
        Path config = files.write("proxy.properties", "port=0\n");
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        HttpProxyServerBootstrap b = org.microproxy.MicroProxy.bootstrapFromFile(config).withSslContextSource(tls);
        String said = assertThrows(IllegalStateException.class, () -> b.withGroups(GROUPS, GroupDirection.INBOUND)).getMessage();
        assertTrue(said.startsWith("these settings are from a file without groups"), said);
        HttpProxyServer server = b.start();
        try {
            assertEquals(said, assertThrows(IllegalStateException.class,
                    () -> server.clone().withGroups(GROUPS, GroupDirection.INBOUND)).getMessage());
            assertEquals(said, assertThrows(IllegalStateException.class,
                    () -> server.reload(c -> c.withGroups(GROUPS, GroupDirection.INBOUND))).getMessage());
        } finally {
            server.abort();
        }
        // (One that has them takes others.)
        files.write("proxy.properties", "port=0\ngroups=" + groupsFile() + "\ngroups_direction=outbound\n");
        org.microproxy.MicroProxy.bootstrapFromFile(config).withSslContextSource(tls).withGroups(GROUPS, GroupDirection.OUTBOUND).start().abort();
        // (And is the operator's alone.)
        GroupDir.mode(config, "rw-rw-r--");
        assertEquals("the configuration file, which has groups: others than its owner can write " + config.toRealPath() + ": chmod go-w it",
                assertThrows(IllegalArgumentException.class, () -> org.microproxy.MicroProxy.bootstrapFromFile(config)).getMessage());
    }

    /** Valid is what would start. */
    @Test
    void theOrdinaryChecksAreMadeToo() {
        assertThrows(RuntimeException.class, () -> plain().withPort(70000).start().abort());
        String http3 = refused(plain().withHttp3(true).withSslContextSource(new SelfSignedSslContextSource(false, false)));
        assertTrue(http3.startsWith("HTTP/3 needs the TLS listener's certificate and key"), http3);
        outbound().withHttp3(true).start().abort();
    }

    @Test
    void groupsAndTheirDirectionAreSetTogetherOrNotAtAll() {
        DefaultHttpProxyServerBootstrap b = new DefaultHttpProxyServerBootstrap();
        assertThrows(NullPointerException.class, () -> b.withGroups(GROUPS, null));
        assertTrue(b.groups == null && b.groupDirection == null);
    }

    /** One that says it is the default, and is not. */
    @Test
    void aTracerThatSaysItIsNoneIsRefused() {
        org.microproxy.FlowTracer liar = new org.microproxy.FlowTracer() {
            @Override
            public org.microproxy.FlowTrace startExchange(org.microproxy.FlowContext flow, org.microproxy.http.HttpRequest request) {
                return org.microproxy.FlowTrace.NONE;
            }

            @Override
            public boolean equals(Object o) {
                return o == org.microproxy.FlowTracer.NOOP || o == this;
            }

            @Override
            public int hashCode() {
                return 1;
            }
        };
        assertEquals(Set.of("tracer"), GroupRules.refused((DefaultHttpProxyServerBootstrap) plain().withTracer(liar)));
        assertEquals(Set.of(), GroupRules.refused((DefaultHttpProxyServerBootstrap) plain().withTracer(org.microproxy.FlowTracer.NOOP)));
    }

    /** What a setting has in it is held to the lists as the settings are. */
    @Test
    void theInsideOfASettingIsHeldToTheListsToo() {
        for (DestinationPolicy udp : List.of(DestinationPolicy.builder().allow("10.0.0.0/8").build(),
                DestinationPolicy.builder().allowHost("a.internal").build(), DestinationPolicy.builder().connectUdpAnyPort(true).build(),
                DestinationPolicy.builder().connectUdpPort(53).build())) {
            assertEquals(Set.of("destinationPolicy"),
                    GroupRules.refused((DefaultHttpProxyServerBootstrap) plain().withDestinationPolicy(udp)));
        }
        assertEquals(Set.of(), GroupRules.refused((DefaultHttpProxyServerBootstrap) plain().withDestinationPolicy(DestinationPolicy.builder()
                .deny("10.1.0.0/16").denyHost("c.test", "*.d.test").connectPort(443, 8443)
                .connectIpLiterals(true).build())));
        assertEquals(Set.of("overloadManager"), GroupRules.refused((DefaultHttpProxyServerBootstrap) plain().withOverloadManager(
                org.microproxy.OverloadManager.builder().monitor("own", () -> 0.5).build())));
        // (An action or a timer that is not on the list, as one that is added later.)
        org.microproxy.OverloadManager set = org.microproxy.OverloadManager.builder().connectionsMonitor()
                .action(org.microproxy.OverloadAction.REDUCE_TIMEOUTS, org.microproxy.OverloadManager.Trigger.scaled(0.8, 0.95))
                .timerMinimum(org.microproxy.OverloadManager.Timer.REQUEST_HEAD, Duration.ofSeconds(1)).build();
        assertTrue(GroupRules.right(set, GroupRules.OVERLOAD_ACTIONS, GroupRules.OVERLOAD_TIMERS));
        assertFalse(GroupRules.right(set, Set.of("disable_http_keepalive"), GroupRules.OVERLOAD_TIMERS));
        assertFalse(GroupRules.right(set, GroupRules.OVERLOAD_ACTIONS, Set.of("stream_idle")));
    }

    /** A setting that is allowed as a whole has only the parts that were looked at: what is not listed is refused as it runs. */
    @Test
    void aValueWithAPartThatNobodyLookedAtIsRefused() throws java.io.IOException {
        java.nio.file.Path store = dir.resolve("listener.p12");
        org.microproxy.tls.CertificateAuthority.generate("listener").save(store, "ks-pa55".toCharArray());
        Object files = org.microproxy.tls.CertificateFiles.builder().keyStore(store, "ks-pa55".toCharArray()).build();
        for (Object known : List.of(SocketBuffers.UNSET, DestinationPolicy.builder().build(), org.microproxy.OverloadManager.builder().build(), files)) {
            assertTrue(GroupRules.known(known), known.getClass() + " has " + GroupRules.parts(known.getClass()));
        }
        assertFalse(GroupRules.known(new SocketBuffers(0, 0, 0, 0) { }));
        assertFalse(GroupRules.known("another"));
    }

    /** One that is added fails this until it is decided about; until then it is refused. */
    @Test
    void everyOverloadActionAndTimerIsDecidedAbout() {
        assertEquals(new TreeSet<>(java.util.Arrays.stream(org.microproxy.OverloadAction.values()).map(a -> a.shortName()).toList()),
                new TreeSet<>(GroupRules.OVERLOAD_ACTIONS));
        assertEquals(new TreeSet<>(java.util.Arrays.stream(org.microproxy.OverloadManager.Timer.values()).map(t -> t.shortName()).toList()),
                new TreeSet<>(GroupRules.OVERLOAD_TIMERS));
    }

    // ---- keys -----------------------------------------------------------------------------------

    private Path groupsFile() throws Exception {
        files.write("groups/red/group.properties", "");
        return files.write("groups.properties", "directory=groups\ngroup.red.server_names=red.test\n");
    }

    private Properties withGroups() throws Exception {
        Properties p = new Properties();
        p.setProperty("groups", groupsFile().toString());
        p.setProperty("groups_direction", "outbound");
        return p;
    }

    @Test
    void everyOtherKeyIsRefused() throws Exception {
        Path scratch = Files.createDirectory(dir.resolve("scratch"));
        Set<String> all = BootstrapProbe.propertyKeys(scratch);
        assertTrue(all.size() > 100, all.toString());
        assertTrue(all.containsAll(GroupRules.KEYS), "a key that is no longer one: " + minus(GroupRules.KEYS, all));
        Set<String> others = minus(all, GroupRules.KEYS);
        others.add("added_later");
        assertTrue(others.size() > 100, others.toString());
        for (String key : others) {
            Properties p = withGroups();
            p.setProperty(key, dir.resolve("made").toString());
            String said = assertThrows(IllegalArgumentException.class, () -> DefaultHttpProxyServerBootstrap.fromProperties(p), key).getMessage();
            assertTrue(said.startsWith("groups do not go with " + key + ": only"), said);
            assertFalse(Files.exists(dir.resolve("made")), key);
        }
    }

    private static Set<String> minus(Set<String> a, Set<String> b) {
        Set<String> left = new TreeSet<>(a);
        left.removeAll(b);
        return left;
    }

    /** One that is allowed by its name and refused as a setting would be of no use. */
    @Test
    void everyAllowedKeyCanBeUsed() throws Exception {
        for (String key : GroupRules.KEYS) {
            if (key.startsWith("listener_") || key.startsWith("groups")) continue;
            Set<String> changed = new TreeSet<>();
            boolean inbound = key.equals("keep_host_header"); // (which says something of the groups' own servers)
            for (String value : List.of("true", "5", "8", "500", "127.0.0.1", "10.1.0.0/16", "reject", "gradual", "TLSv1.3", "0.9,0.95", "a.test:1",
                    "REJECT_REQUEST", "0.8", "50%", "1000000000", "immediate")) {
                DefaultHttpProxyServerBootstrap b;
                try {
                    Properties p = withGroups();
                    if (key.startsWith("overload.")) p.setProperty("overload.connections", "true"); // (which the others need)
                    if (key.endsWith("fail_readiness")) p.setProperty("overload.action.stop_accepting_requests", "0.95"); // (and this one)
                    if (inbound) p.setProperty("groups_direction", "inbound");
                    p.setProperty(key, value);
                    b = DefaultHttpProxyServerBootstrap.fromProperties(p);
                    p.remove(key);
                    DefaultHttpProxyServerBootstrap without = DefaultHttpProxyServerBootstrap.fromProperties(p);
                    for (String s : LiveFields.names()) if (!s.equals("groups") && !text(s, b).equals(text(s, without))) changed.add(s);
                } catch (IllegalArgumentException | IllegalStateException e) {
                    continue; // (another kind of value)
                }
                assertEquals(inbound ? GroupDirection.INBOUND : GroupDirection.OUTBOUND, b.groupDirection);
                assertEquals(Set.of(), GroupRules.refused(b), key + "=" + value);
            }
            assertEquals(SETS.getOrDefault(key, Set.of(camel(key))), changed, key);
        }
    }

    /** What a key sets that is not called as the setting is. */
    private static final Map<String, Set<String>> SETS = sets();

    private static Map<String, Set<String>> sets() {
        Map<String, Set<String>> m = new java.util.HashMap<>();
        for (String key : GroupRules.KEYS) {
            if (key.startsWith("overload.")) m.put(key, Set.of("overloadManager"));
            else if (key.startsWith("policy.http")) m.put(key, Set.of(key.substring(7, 12) + "Policy"));
            else if (key.startsWith("policy.")) {
                m.put(key, Set.of("allProtocolsPolicy"));
                m.put(key.substring(7), Set.of("allProtocolsPolicy"));
            } else if (key.startsWith("socket_")) m.put(key, Set.of("socketBuffers"));
            else if (key.startsWith("connect_") && !key.equals("connect_timeout")) m.put(key, Set.of("destinationPolicy"));
        }
        for (String key : List.of("deny_destination")) m.put(key, Set.of("destinationPolicy"));
        for (String key : List.of("strip_tracing_headers", "strip_request_headers")) m.put(key, Set.of("strippedRequestHeaders"));
        m.put("address", Set.of("requestedAddress", "listenerGiven", "port"));
        m.put("port", Set.of("port", "listenerGiven"));
        m.put("connect_timeout", Set.of("connectTimeoutMs"));
        m.put("nic", Set.of("localAddress"));
        m.put("max_header_size", Set.of("maxHeaderSize", "maxHeaderSizeSet"));
        return m;
    }

    private static String camel(String key) {
        StringBuilder b = new StringBuilder();
        for (String part : key.split("_")) b.append(b.isEmpty() ? part : Character.toUpperCase(part.charAt(0)) + part.substring(1));
        return b.toString();
    }

    private static String text(String setting, DefaultHttpProxyServerBootstrap of) {
        Object value = LiveFields.value(setting, of);
        if (value instanceof SocketBuffers s) return s.clientReceive() + " " + s.clientSend() + " " + s.upstreamReceive() + " " + s.upstreamSend();
        if (value instanceof DestinationPolicy p) return p.allowedCidrs() + " " + p.allowedHosts() + " " + p.deniedCidrs() + " " + p.deniedHosts()
                + " " + p.connectPorts() + " " + p.connectsToIpLiterals();
        if (value instanceof org.microproxy.OverloadManager o) return o + " " + o.heapMaxBytes() + " " + o.heapMaxFraction() + " "
                + o.maxActiveRequests() + " " + o.timerMinimums();
        if (GroupRules.DEFAULT_ONLY.contains(setting)) return GroupRules.refused(of, List.of(setting)).toString();
        return String.valueOf(value);
    }

    @Test
    void theTwoKeysGoTogether() throws Exception {
        for (Map.Entry<String, String> e : Map.of("groups", "groups_direction needs groups", "groups_direction",
                "groups needs groups_direction: inbound or outbound").entrySet()) {
            Properties p = withGroups();
            p.remove(e.getKey());
            assertEquals(e.getValue(), assertThrows(IllegalArgumentException.class, () -> DefaultHttpProxyServerBootstrap.fromProperties(p)).getMessage());
        }
        Properties p = withGroups();
        p.setProperty("groups_direction", "s3cret");
        assertEquals("groups_direction: the direction of groups is inbound or outbound",
                assertThrows(IllegalArgumentException.class, () -> DefaultHttpProxyServerBootstrap.fromProperties(p)).getMessage());
        assertTrue(ConfigReloader.known("groups") && ConfigReloader.known("groups_direction"));
        assertFalse(ConfigReloader.live("groups") || ConfigReloader.live("groups_direction"));
    }
}
