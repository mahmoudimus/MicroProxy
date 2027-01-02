package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.extras.BasicCredentials;
import org.microproxy.impl.ConfigReloadProbe;
import org.microproxy.impl.ConfigReloader;
import org.microproxy.impl.ReloadProbe;

/** The file of {@code --config}, read again while the proxy runs: what is taken, what is refused, and who may ask. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ConfigReloadTest {

    @TempDir
    Path dir;

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    private HttpProxyServer proxy;
    private Path config;
    private Path logins;

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closing.reversed()) c.close();
        // (A reload that runs would call the next test's hooks.)
        if (proxy != null && ConfigReloadProbe.of(proxy) != null) {
            TestSupport.eventually("no reload runs", () -> ConfigReloadProbe.turns(proxy) == 0);
        }
    }

    /** Written elsewhere and moved into place, as a careful editor does. */
    private static void write(Path file, String... lines) throws IOException {
        Path next = file.resolveSibling(file.getFileName() + ".next");
        Files.writeString(next, String.join("\n", lines) + "\n");
        Files.move(next, file, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
    }

    private void start(List<String> lines, String... flags) throws IOException {
        config = dir.resolve("proxy.properties");
        logins = dir.resolve("users.txt");
        write(logins, "alice:s3cret-a");
        write(config, lines.toArray(String[]::new));
        List<String> args = new ArrayList<>(List.of("--port", "0", "--config", config.toString()));
        args.addAll(List.of(flags));
        // (A watcher looks before the proxy is known here, and looks no more once what a test has it run failed.)
        Runnable looked = ConfigReloadProbe.looked(null);
        try {
            proxy = Launcher.start(args.toArray(String[]::new), new PrintStream(new ByteArrayOutputStream()));
        } finally {
            ConfigReloadProbe.looked(looked);
        }
        closing.add(proxy::abort);
    }

    private List<String> base(String... more) {
        List<String> lines = new ArrayList<>(List.of("admin_port=0", "admin_token=adm1n-t0ken-0123456789",
                "proxy_auth_file=" + dir.resolve("users.txt")));
        lines.addAll(List.of(more));
        return lines;
    }

    private void change(String... more) throws IOException {
        write(config, base(more).toArray(String[]::new));
    }

    private HttpResponse<String> admin(String method, String path, String... headers) throws Exception {
        try (HttpClient client = HttpClient.newHttpClient()) {
            HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + proxy.getAdminAddress().getPort() + path))
                    .method(method, HttpRequest.BodyPublishers.noBody());
            if (headers.length == 0) b.header("Authorization", "Bearer adm1n-t0ken-0123456789");
            else b.headers(headers);
            return client.send(b.build(), HttpResponse.BodyHandlers.ofString());
        }
    }

    private Map<?, ?> post(int status) throws Exception {
        HttpResponse<String> r = admin("POST", "/reload_config");
        assertEquals(status, r.statusCode(), r.body());
        assertFalse(r.body().contains("s3cret") || r.body().contains("t0ken"), r.body());
        return (Map<?, ?>) AdminTest.Json.parse(r.body());
    }

    private ConfigReloader.Result reload() throws Exception {
        return ConfigReloadProbe.of(proxy).request().get(30, TimeUnit.SECONDS);
    }

    private static BasicCredentials login(String user, String password) {
        return BasicCredentials.builder().add(user, password).build();
    }

    // ---- what is taken --------------------------------------------------------------------------

    @Test
    void whatChangedInTheFileIsTaken() throws Exception {
        start(base("connect_timeout=1000", "allow_trace=true"));
        change("connect_timeout=2000");
        Map<?, ?> r = post(200);
        assertEquals("applied", r.get("result"));
        assertEquals(List.of("allow_trace", "connect_timeout"), r.get("changed"));
        assertEquals(List.of(), r.get("without_effect"));
        assertEquals(2000, proxy.getConnectTimeout());
        assertFalse(ReloadProbe.allowsTrace(proxy), "a key that is gone has its default again");
        assertEquals("unchanged", post(200).get("result"));
        String dump = admin("GET", "/config_dump").body();
        assertTrue(dump.contains("last_reload") && !dump.contains("s3cret") && !dump.contains("t0ken"), dump);
    }

    /**
     * The login of an upstream proxy, from the file or the environment, is nowhere: not in what is printed, logged at any
     * level, answered to a client or shown by the admin listener, nor when a reload brings another or a wrong one.
     */
    @ParameterizedTest
    @CsvSource({"false, al:zq7pw@127.0.0.1:1", "false, http://al:zq7pw@127.0.0.1:1", "true, al:zq7pw@127.0.0.1:1", "true, http://al:zq7pw@127.0.0.1:1"})
    void theLoginOfAnUpstreamProxyIsNowhere(boolean environment, String url) throws Exception {
        List<String> seen = new java.util.concurrent.CopyOnWriteArrayList<>();
        java.util.logging.Logger log = java.util.logging.Logger.getLogger("org.microproxy");
        java.util.logging.Level level = log.getLevel();
        java.util.logging.Handler handler = new java.util.logging.Handler() {
            @Override
            public void publish(java.util.logging.LogRecord r) {
                java.io.StringWriter trace = new java.io.StringWriter();
                if (r.getThrown() != null) r.getThrown().printStackTrace(new java.io.PrintWriter(trace));
                seen.add(new java.util.logging.SimpleFormatter().formatMessage(r) + trace);
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        handler.setLevel(java.util.logging.Level.ALL);
        log.addHandler(handler);
        log.setLevel(java.util.logging.Level.ALL);
        try {
            String admin = "admin_token=adm1n-t0ken-0123456789";
            config = dir.resolve("proxy.properties");
            if (environment) {
                proxy = MicroProxy.bootstrap().withPort(0).withAdmin(new java.net.InetSocketAddress(TestSupport.LOOPBACK, 0))
                        .withAdminToken("adm1n-t0ken-0123456789")
                        .withChainProxyManager(UpstreamProxyManager.fromEnvironment(Map.of("http_proxy", url))).start();
            } else {
                write(config, "admin_port=0", admin, "upstream_proxy=" + url);
                ByteArrayOutputStream console = new ByteArrayOutputStream();
                proxy = Launcher.start(new String[] {"--port", "0", "--config", config.toString()}, new PrintStream(console));
                seen.add(console.toString());
            }
            closing.add(proxy::abort);
            try (java.net.Socket client = new java.net.Socket(TestSupport.LOOPBACK, proxy.getListenAddress().getPort())) {
                client.setSoTimeout(30_000);
                TestSupport.write(client.getOutputStream(), "GET http://h.test/ HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n");
                String answer = new String(client.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.ISO_8859_1);
                assertTrue(answer.startsWith("HTTP/1.1 502"), answer);
                seen.add(answer);
            }
            if (!environment) {
                for (String next : List.of("al:zq7pw2@127.0.0.1:1", "ftp://al:zq7pw@127.0.0.1:1", "al:zq7pw@127.0.0.1:x", "al:1/zq7pw@127.0.0.1",
                        "al:zq 7pw@127.0.0.1:1", "al:zq7pw@")) {
                    write(config, "admin_port=0", admin, "upstream_proxy=" + next);
                    HttpResponse<String> r = admin("POST", "/reload_config");
                    assertEquals(next.endsWith("2@127.0.0.1:1") ? 200 : 409, r.statusCode(), r.body());
                    seen.add(r.body());
                }
                List<String> spellings = ProxyLogins.spellings();
                for (int i = 0; i < spellings.size(); i += 97) {
                    // (A properties file has its own use for a backslash.)
                    write(config, "admin_port=0", admin, "upstream_proxy=" + spellings.get(i).replace("\\", "\\\\"));
                    seen.add(admin("POST", "/reload_config").body());
                    seen.add(admin("GET", "/config_dump").body());
                }
            }
            for (String page : List.of("/config_dump", "/server_info", "/clusters", "/stats", "/certs", "/listeners", "/")) {
                seen.add(admin("GET", page).body());
            }
        } finally {
            log.removeHandler(handler);
            log.setLevel(level);
        }
        String all = String.join("\n", seen);
        assertTrue(all.contains("127.0.0.1:1"), "the proxy is shown");
        assertEquals(List.of(), seen.stream().filter(ProxyLogins::has).toList());
        for (String secret : List.of("zq7pw", "zq 7pw", "YWw6enE3cH")) {
            assertEquals(List.of(), seen.stream().filter(s -> s.contains(secret)).toList());
        }
    }

    /** Each reload is counted once by how it ended, and the settings in use have a number. */
    @Test
    void theStatsCountReloads() throws Exception {
        start(base("metrics=true", "connect_timeout=1000"));
        assertEquals(List.of(0L, 0L, 0L, 1L), counted());
        change("metrics=true", "connect_timeout=2000");
        post(200);
        assertEquals(List.of(1L, 1L, 0L, 2L), counted());
        post(200);
        assertEquals(List.of(2L, 2L, 0L, 2L), counted(), "nothing has changed");
        change("metrics=true", "connect_timeout=no");
        post(409);
        assertEquals(List.of(3L, 2L, 1L, 2L), counted());
    }

    private List<Long> counted() throws Exception {
        String stats = admin("GET", "/stats").body();
        List<Long> found = new ArrayList<>();
        for (String name : List.of("attempt", "success", "failure", "version")) {
            java.util.regex.Matcher m = java.util.regex.Pattern.compile("(?m)^config_reload\\." + name + ": (\\d+)$").matcher(stats);
            assertTrue(m.find(), name + " in " + stats);
            found.add(Long.parseLong(m.group(1)));
        }
        return found;
    }

    /** What a file weakens is named to whoever asked for the reload. */
    @Test
    void whatIsWeakerIsNamed() throws Exception {
        start(base());
        change("allow_trace=true");
        assertEquals(List.of("allow_trace"), post(200).get("weaker"));
    }

    /** A file that the configuration names counts by its content. */
    @Test
    void theLoginsAreReadAgainThoughTheirKeyIsTheSame() throws Exception {
        start(base());
        write(logins, "# by somebody", "alice:s3cret-a");
        assertEquals("unchanged", post(200).get("result"), "the same logins");
        write(logins, "bob:s3cret-b");
        Map<?, ?> r;
        try (LogLines log = new LogLines("org.microproxy")) {
            r = post(200);
            assertTrue(log.await("version 2 is in use").contains("proxy_auth_file"));
            assertFalse(log.toString().contains("s3cret"), log.toString());
        }
        assertEquals("applied", r.get("result"));
        assertTrue(r.get("changed").toString().contains("proxy_auth_file"), r.toString());
        assertEquals(login("bob", "s3cret-b"), ReloadProbe.authenticator(proxy));
    }

    /** A login that another reload took away meanwhile does not come back with what was read before that. */
    @Test
    void whatWasReadBeforeAnotherReloadIsReadAgain() throws Exception {
        start(base());
        write(logins, "alice:s3cret-a", "bob:s3cret-b");
        AtomicInteger times = new AtomicInteger();
        try (AutoCloseable hook = ConfigReloadProbe.asItIsPrepared(() -> {
            if (times.getAndIncrement() > 0) return;
            try {
                write(logins, "alice:s3cret-a");
                BasicCredentials now = BasicCredentials.load(logins);
                proxy.reload(b -> b.withProxyAuthenticator(now));
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        })) {
            reload();
        }
        assertEquals(login("alice", "s3cret-a"), ReloadProbe.authenticator(proxy));
    }

    /** Others that reload all the time do not keep it busy for ever: it is refused, and can be asked for again. */
    @Test
    void aReloadThatOthersKeepOvertakingIsRefused() throws Exception {
        start(base("connect_timeout=1000"));
        change("connect_timeout=2000");
        AtomicInteger times = new AtomicInteger();
        try (AutoCloseable hook = ConfigReloadProbe.asItIsPrepared(() ->
                proxy.reload(b -> b.withIdleConnectionTimeout(100 + times.incrementAndGet())))) {
            ConfigReloader.Result r = reload();
            assertEquals(ConfigReloader.Outcome.REFUSED, r.outcome());
            assertTrue(r.toString().contains("other reloads"), r.toString());
        }
        assertEquals(3, times.get());
        assertEquals(1000, proxy.getConnectTimeout());
        assertEquals(ConfigReloader.Outcome.APPLIED, reload().outcome());
        assertEquals(2000, proxy.getConnectTimeout());
    }

    /** The flags of the start win as they did then, and the answer says which keys that makes useless. */
    @Test
    void aFlagWinsOverTheFile() throws Exception {
        start(base("connect_timeout=1000", "deny_destination=8.8.8.0/24"), "--connect-timeout", "7777", "--deny-destination", "9.9.9.0/24");
        assertEquals(7777, proxy.getConnectTimeout());
        change("connect_timeout=2000", "deny_destination=1.1.1.0/24");
        Map<?, ?> r = post(200);
        assertEquals(List.of("connect_timeout"), r.get("without_effect"));
        assertEquals(7777, proxy.getConnectTimeout());
        // (This one adds to the file's.)
        assertTrue(ReloadProbe.denies(proxy, "1.1.1.1") && ReloadProbe.denies(proxy, "9.9.9.1")
                && !ReloadProbe.denies(proxy, "8.8.8.1"));
    }

    /** What a script set at the start, over the file, stays the script's. */
    @Test
    void whatSomethingElseHasSetStays() throws Exception {
        start(base());
        Properties before = new Properties();
        before.setProperty("connect_timeout", "1000");
        HttpProxyServerBootstrap parsed = ConfigReloadProbe.parse(before);
        HttpProxyServerBootstrap started = ConfigReloadProbe.parse(before).withProxyAuthenticator(login("scripts", "s3cret-s"));
        HttpProxyServer scripted = started.withPort(0).start();
        closing.add(scripted::abort);
        ConfigReloader reloader = new ConfigReloader(config, before, parsed, started, ConfigReloadProbe::parse, List.of(), Map.of());
        reloader.serve(scripted);
        write(config, "connect_timeout=2000", "proxy_auth_file=" + logins);
        ConfigReloader.Result r = reloader.request().get(30, TimeUnit.SECONDS);
        assertEquals(ConfigReloader.Outcome.APPLIED, r.outcome(), r.toString());
        assertEquals(List.of("proxy_auth_file"), r.withoutEffect());
        assertEquals(login("scripts", "s3cret-s"), ReloadProbe.authenticator(scripted));
        assertEquals(2000, scripted.getConnectTimeout());
    }

    // ---- what is refused ------------------------------------------------------------------------

    @Test
    void aKeyThatNeedsARestartRefusesAll() throws Exception {
        start(base("connect_timeout=1000"));
        change("connect_timeout=2000", "max_total_connections=7", "listener_keystore_password=s3cret-k");
        Map<?, ?> r = post(409);
        assertEquals("refused", r.get("result"));
        assertEquals(List.of("listener_keystore_password", "max_total_connections"), r.get("needs_restart"));
        assertEquals(1000, proxy.getConnectTimeout());
        assertEquals(1, ReloadProbe.version(proxy));
        // The next is judged against what is in use, not against what was refused.
        change("connect_timeout=3000");
        assertEquals(List.of("connect_timeout"), post(200).get("changed"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"connect_timeout=soon", "retry_on=everything", "reverse_route.1=any -> nowhere", "allow_internal=300.1.1.1/8",
        "upstream_proxy=ftp://user:s3cret-u@proxy.test", "circuit_breakers=max_requests=-1", "policy.http1.what=1"})
    void anInvalidSettingRefusesAll(String line) throws Exception {
        start(base());
        change(line, "allow_trace=true");
        Map<?, ?> r;
        try (LogLines log = new LogLines("org.microproxy")) {
            r = post(409);
            log.await("nothing has changed");
            assertFalse(log.toString().contains("s3cret") || log.toString().contains("t0ken"), log.toString());
        }
        assertFalse(r.get("reason").toString().isBlank());
        assertFalse(ReloadProbe.allowsTrace(proxy));
    }

    /** A login that goes from the file of a proxy that others reach: refused, as the start would. */
    @Test
    void anOpenProxyIsRefused() throws Exception {
        start(base(), "--server");
        write(config, "admin_port=0", "admin_token=adm1n-t0ken-0123456789");
        assertTrue(post(409).get("reason").toString().contains("without a login"));
        assertEquals(login("alice", "s3cret-a"), ReloadProbe.authenticator(proxy));
    }

    // ---- the file itself ------------------------------------------------------------------------

    /** One that is being written: read again until it holds still, or given up; never taken by half. */
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void aFileThatIsBeingWrittenIsNotTakenByHalf(boolean finished) throws Exception {
        start(base());
        Files.writeString(config, "connect_timeout=2000\n");
        AtomicInteger reads = new AtomicInteger();
        try (AutoCloseable hook = ConfigReloadProbe.asItIsRead(() -> {
            int n = reads.incrementAndGet();
            if (finished && n > 1) return;
            try {
                Files.writeString(config, String.join("\n", base("connect_timeout=3000", "allow_trace=true", "# " + n)) + "\n");
                Files.setLastModifiedTime(config, java.nio.file.attribute.FileTime.fromMillis(1_000_000L * n));
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        })) {
            ConfigReloader.Result r = reload();
            assertEquals(finished ? ConfigReloader.Outcome.APPLIED : ConfigReloader.Outcome.REFUSED, r.outcome(), r.toString());
            assertEquals(finished ? 2 : 3, reads.get());
            if (finished) assertEquals(3000, proxy.getConnectTimeout());
            else assertTrue(r.reason().contains("changes as it is read"), r.reason());
        }
        assertEquals(login("alice", "s3cret-a"), ReloadProbe.authenticator(proxy));
    }

    @ParameterizedTest
    @ValueSource(strings = {"empty", "gone", "folder", "large", "binary", "twice"})
    void aFileThatIsNoneIsRefused(String how) throws Exception {
        start(base("allow_trace=true"));
        Files.delete(config);
        switch (how) {
            case "empty" -> Files.writeString(config, "# nothing yet\n");
            case "folder" -> Files.createDirectory(config);
            case "large" -> Files.writeString(config, String.join("\n", base()) + "\n#" + "x".repeat(1 << 20));
            case "binary" -> Files.write(config, new byte[] {'a', '=', (byte) 0xff, (byte) 0xfe});
            case "twice" -> Files.writeString(config, String.join("\n", base("reverse_route.1=to:a", "reverse_route.1=to:b")));
            default -> { }
        }
        ConfigReloader.Result r = reload();
        assertEquals(ConfigReloader.Outcome.REFUSED, r.outcome(), r.toString());
        assertTrue(ReloadProbe.allowsTrace(proxy));
        if (how.equals("folder")) Files.delete(config);
        change();
        assertEquals(ConfigReloader.Outcome.APPLIED, reload().outcome(), "good again");
    }

    /** Nothing in a file whose keys could all change: no instruction to take every login away. */
    @Test
    void anEmptyFileIsNotNoSettings() throws Exception {
        config = dir.resolve("proxy.properties");
        logins = dir.resolve("users.txt");
        write(logins, "alice:s3cret-a");
        write(config, "proxy_auth_file=" + logins);
        proxy = Launcher.start(new String[] {"--port", "0", "--config", config.toString()}, new PrintStream(new ByteArrayOutputStream()));
        closing.add(proxy::abort);
        write(config, "");
        ConfigReloader.Result r = reload();
        assertEquals(ConfigReloader.Outcome.REFUSED, r.outcome(), r.toString());
        assertEquals(login("alice", "s3cret-a"), ReloadProbe.authenticator(proxy));
    }

    @Test
    void aFileThatEverybodyMayWriteIsRefused() throws Exception {
        assumeTrue(Files.getFileStore(dir).supportsFileAttributeView("posix"));
        start(base());
        change("connect_timeout=2000");
        Files.setPosixFilePermissions(config, PosixFilePermissions.fromString("rw-rw-rw-"));
        ConfigReloader.Result r = reload();
        assertEquals(ConfigReloader.Outcome.REFUSED, r.outcome());
        assertTrue(r.reason().contains("chmod o-w"), r.reason());
        Files.setPosixFilePermissions(config, PosixFilePermissions.fromString("rw-------"));
        Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwxrwxrwx"));
        assertTrue(reload().reason().contains("replace"), "the folder counts too");
        Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"));
        assertEquals(ConfigReloader.Outcome.APPLIED, reload().outcome());
    }

    /** So is a file with logins: whoever can write it lets himself in. */
    @ParameterizedTest
    @ValueSource(strings = {"the file", "its folder"})
    void aFileWithLoginsThatEverybodyMayWriteIsRefused(String what) throws Exception {
        assumeTrue(Files.getFileStore(dir).supportsFileAttributeView("posix"));
        Path folder = Files.createDirectory(dir.resolve("logins"));
        Path elsewhere = folder.resolve("users");
        write(elsewhere, "alice:s3cret-a");
        start(List.of("admin_port=0", "admin_token=adm1n-t0ken-0123456789", "proxy_auth_file=" + elsewhere));
        write(elsewhere, "alice:s3cret-a", "mallory:in");
        Path open = what.equals("the file") ? elsewhere : folder;
        java.util.Set<java.nio.file.attribute.PosixFilePermission> before = Files.getPosixFilePermissions(open);
        Files.setPosixFilePermissions(open, PosixFilePermissions.fromString("rwxrwxrwx"));
        String reason = post(409).get("reason").toString();
        assertTrue(reason.contains("chmod o-w") && !reason.contains(elsewhere.toString()), reason);
        assertEquals(login("alice", "s3cret-a"), ReloadProbe.authenticator(proxy));
        Files.setPosixFilePermissions(open, before);
        post(200);
    }

    /** What the start read a password from may be gone since: a reload has no use for it. */
    @Test
    void theFilesOfOtherSecretsAreNotReadAgain() throws Exception {
        Path password = Files.writeString(dir.resolve("password"), "changeit\n");
        Path token = Files.writeString(dir.resolve("token"), "adm1n-t0ken-0123456789\n");
        config = dir.resolve("proxy.properties");
        write(config, "connect_timeout=1000");
        proxy = Launcher.start(new String[] {"--port", "0", "--config", config.toString(), "--mitm", "--mitm-ca", dir.resolve("ca.p12").toString(),
            "--mitm-ca-password-file", password.toString(), "--admin-port", "0", "--admin-token-file", token.toString()},
                new PrintStream(new ByteArrayOutputStream()));
        closing.add(proxy::abort);
        Files.delete(password);
        Files.delete(token);
        write(config, "connect_timeout=2000");
        assertEquals("applied", post(200).get("result"));
        assertEquals(2000, proxy.getConnectTimeout());
    }

    /** A link that is moved to another file as the one it led to is read: the other is what counts. */
    @Test
    void aLinkThatMovesIsFollowedToWhereItLeadsNow() throws Exception {
        start(base());
        Path a = dir.resolve("a.properties");
        Path b = dir.resolve("b.properties");
        write(a, base("connect_timeout=2000").toArray(String[]::new));
        write(b, base("connect_timeout=3000").toArray(String[]::new));
        Files.delete(config);
        try {
            Files.createSymbolicLink(config, a);
        } catch (UnsupportedOperationException | IOException e) {
            assumeTrue(false, "no links here: " + e);
        }
        AtomicInteger reads = new AtomicInteger();
        try (AutoCloseable hook = ConfigReloadProbe.asItIsRead(() -> {
            if (reads.incrementAndGet() > 1) return;
            try {
                Files.delete(config);
                Files.createSymbolicLink(config, b);
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        })) {
            assertEquals(ConfigReloader.Outcome.APPLIED, reload().outcome());
        }
        assertEquals(3000, proxy.getConnectTimeout());
    }

    // ---- who asks, and how often ----------------------------------------------------------------

    /** Many at once: one runs, one waits, and all that come meanwhile are that one. The last state of the file is taken. */
    @Test
    void aFloodIsTwoReloads() throws Exception {
        start(base());
        CountDownLatch reading = new CountDownLatch(1);
        CountDownLatch goOn = new CountDownLatch(1);
        AtomicInteger reads = new AtomicInteger();
        try (AutoCloseable hook = ConfigReloadProbe.asItIsRead(() -> {
            reads.incrementAndGet();
            reading.countDown();
            try {
                TestSupport.await(goOn, 20, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        })) {
            CompletableFuture<ConfigReloader.Result> first = ConfigReloadProbe.of(proxy).request();
            assertTrue(reading.await(20, TimeUnit.SECONDS));
            List<CompletableFuture<ConfigReloader.Result>> all = new ArrayList<>();
            for (int i = 0; i < 1000; i++) all.add(ConfigReloadProbe.of(proxy).request());
            assertEquals(2, ConfigReloadProbe.turns(proxy));
            assertEquals(1, all.stream().distinct().count());
            change("connect_timeout=5000");
            goOn.countDown();
            // (The first takes the change, as the file changed under it; the second finds nothing more.)
            assertEquals(ConfigReloader.Outcome.APPLIED, first.get(30, TimeUnit.SECONDS).outcome());
            assertEquals(ConfigReloader.Outcome.UNCHANGED, all.getLast().get(30, TimeUnit.SECONDS).outcome());
        }
        assertEquals(5000, proxy.getConnectTimeout());
        // (The first reads twice, as the file changed under it.)
        assertTrue(reads.get() <= 3, "" + reads);
        TestSupport.eventually("no turn left", () -> ConfigReloadProbe.turns(proxy) == 0);
    }

    /** The proxy stops as one runs and one waits: the first may end, the second does not begin, and nobody hangs. */
    @Test
    void aStopEndsTheReloads() throws Exception {
        start(base());
        CountDownLatch reading = new CountDownLatch(1);
        CountDownLatch goOn = new CountDownLatch(1);
        AtomicInteger reads = new AtomicInteger();
        try (AutoCloseable hook = ConfigReloadProbe.asItIsRead(() -> {
            reads.incrementAndGet();
            reading.countDown();
            try {
                TestSupport.await(goOn, 20, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        })) {
            change("connect_timeout=5000");
            CompletableFuture<ConfigReloader.Result> runs = ConfigReloadProbe.of(proxy).request();
            assertTrue(reading.await(20, TimeUnit.SECONDS));
            CompletableFuture<ConfigReloader.Result> waits = ConfigReloadProbe.of(proxy).request();
            proxy.abort();
            assertEquals(ConfigReloader.Outcome.REFUSED, waits.get(20, TimeUnit.SECONDS).outcome());
            goOn.countDown();
            ConfigReloader.Result r = runs.get(20, TimeUnit.SECONDS);
            assertEquals(ConfigReloader.Outcome.REFUSED, r.outcome(), r.toString());
            assertTrue(r.reason().contains("stopping"), r.reason());
        }
        assertEquals(1, reads.get());
        assertTrue(reload().reason().contains("stopping"));
    }

    /** The admin's terms: a token, no web page, no GET; and without a file there is nothing to read. */
    @Test
    void theAdminAsksOnItsTerms() throws Exception {
        start(base("connect_timeout=1000"));
        change("connect_timeout=2000");
        assertEquals(401, admin("POST", "/reload_config", "X-None", "1").statusCode());
        assertEquals(405, admin("GET", "/reload_config").statusCode());
        assertEquals(403, admin("POST", "/reload_config", "Authorization", "Bearer adm1n-t0ken-0123456789",
                "Origin", "https://evil.test").statusCode());
        assertEquals(1000, proxy.getConnectTimeout());
        assertEquals("applied", post(200).get("result"));
        proxy.abort();
        proxy = Launcher.start(new String[] {"--port", "0", "--admin-address", "127.0.0.1:0"}, new PrintStream(new ByteArrayOutputStream()));
        closing.add(proxy::abort);
        HttpResponse<String> none = admin("POST", "/reload_config");
        assertEquals(400, none.statusCode());
        assertTrue(none.body().contains("--config"), none.body());
    }

    @Test
    void aHangupReloads() throws Exception {
        assumeTrue(!System.getProperty("os.name").toLowerCase(java.util.Locale.ROOT).contains("windows"));
        // (A JVM that was started with it ignored, as by nohup, never gets it.)
        java.nio.file.Path status = java.nio.file.Path.of("/proc/self/status");
        if (java.nio.file.Files.exists(status)) {
            assumeTrue(java.nio.file.Files.readAllLines(status).stream().filter(l -> l.startsWith("SigIgn:"))
                    .allMatch(l -> (Long.parseUnsignedLong(l.substring(7).strip(), 16) & 1) == 0), "SIGHUP is ignored");
        }
        start(base("connect_timeout=1000"));
        sun.misc.Signal hangup = new sun.misc.Signal("HUP");
        sun.misc.SignalHandler before = sun.misc.Signal.handle(hangup, s -> { });
        try {
            Launcher.reloadOnHangup(ConfigReloadProbe.of(proxy));
            change("connect_timeout=2000");
            sun.misc.Signal.raise(hangup);
            TestSupport.eventually("reloaded", () -> proxy.getConnectTimeout() == 2000);
        } finally {
            sun.misc.Signal.handle(hangup, before);
        }
    }

    /** Watched, if asked for: once it holds still, whichever of its files changes; what was refused is not tried again. */
    @Test
    void aWatchedFileIsReadOnceItHoldsStill() throws Exception {
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(100)) {
            start(base("connect_timeout=1000"), "--config-watch");
            change("connect_timeout=2000");
            TestSupport.eventually("taken", () -> proxy.getConnectTimeout() == 2000);
            write(logins, "bob:s3cret-b");
            TestSupport.eventually("the logins too", () -> login("bob", "s3cret-b").equals(ReloadProbe.authenticator(proxy)));
            long version = ReloadProbe.version(proxy);
            change("max_total_connections=3");
            TestSupport.eventually("refused", () -> ConfigReloadProbe.of(proxy).last().outcome() == ConfigReloader.Outcome.REFUSED);
            java.time.Instant at = ConfigReloadProbe.of(proxy).last().at();
            Thread.sleep(700);
            assertEquals(at, ConfigReloadProbe.of(proxy).last().at(), "tried again");
            assertEquals(version, ReloadProbe.version(proxy));
        }
    }

    /** A file that is another at each look is being written: not touched until two looks agree. */
    @Test
    void aWatchedFileThatGoesOnChangingIsLeftAlone() throws Exception {
        AtomicInteger looks = new AtomicInteger();
        List<Boolean> reloaded = new CopyOnWriteArrayList<>();
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(50);
                AutoCloseable hook = ConfigReloadProbe.asItIsLookedAt(() -> {
                    int n = looks.incrementAndGet();
                    if (n > 10) return;
                    reloaded.add(ConfigReloadProbe.of(proxy).last() != null || ConfigReloadProbe.turns(proxy) > 0);
                    try {
                        change("connect_timeout=" + (1000 + n), "#" + "x".repeat(n));
                    } catch (IOException e) {
                        throw new java.io.UncheckedIOException(e);
                    }
                })) {
            start(base("connect_timeout=1000"), "--config-watch");
            TestSupport.eventually("the last of them", () -> proxy.getConnectTimeout() == 1010);
        }
        assertEquals(java.util.Collections.nCopies(10, false), reloaded);
        assertEquals(2, ReloadProbe.version(proxy));
    }

    /**
     * Written in place, line by line, with a pause longer than the watcher's: a beginning of the file is as valid as the
     * whole, and lacks a rule or a limit. Nobody said that it is ready, so it waits for the rest.
     */
    @Test
    void theBeginningOfAFileIsNotTaken() throws Exception {
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(50)) {
            start(base("connect_timeout=1000", "deny_destination=127.0.0.2/32"), "--config-watch");
            String all = String.join("\n", base("connect_timeout=2000", "deny_destination=127.0.0.2/32")) + "\n";
            refusedByTheWatcher(() -> Files.writeString(config, all.strip()));
            assertTrue(ConfigReloadProbe.of(proxy).last().reason().contains("no newline"), ConfigReloadProbe.of(proxy).last().reason());
            for (String cut : List.of("deny_destination", "=127.0.0.2/32", "0.2/32", "/32", "2\n")) {
                refusedByTheWatcher(() -> Files.writeString(config, all.substring(0, all.indexOf(cut, all.indexOf("connect_timeout")))));
                assertEquals(1000, proxy.getConnectTimeout(), "cut before " + cut);
            }
            // (One that goes on in the next line, which is not there yet.)
            refusedByTheWatcher(() -> Files.writeString(config, all.replace("127.0.0.2/32\n", "127.0.0.3/32,\\\n")));
            assertTrue(ReloadProbe.denies(proxy, "127.0.0.2"));
            Files.writeString(config, all);
            TestSupport.eventually("the whole", () -> proxy.getConnectTimeout() == 2000);
        }
    }

    /** A line of the logins that is cut off may have lost what binds the login. */
    @Test
    void aCutLineOfTheLoginsIsNotTaken() throws Exception {
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(50)) {
            start(base(), "--config-watch");
            write(logins, "alice:s3cret-a source=10.0.0.1");
            TestSupport.eventually("bound", () -> ReloadProbe.version(proxy) == 2);
            refusedByTheWatcher(() -> Files.writeString(logins, "alice:s3cret-a"));
            assertEquals(2, ReloadProbe.version(proxy));
        }
    }

    private interface Change {
        void make() throws IOException;
    }

    private void refusedByTheWatcher(Change change) throws IOException {
        // (The settings of a reload are in use a moment before it is over, and its result is there.)
        TestSupport.eventually("the one before is over", () -> ConfigReloadProbe.turns(proxy) == 0);
        ConfigReloader.Result before = ConfigReloadProbe.of(proxy).last();
        long version = ReloadProbe.version(proxy);
        change.make();
        TestSupport.eventually("tried", () -> ConfigReloadProbe.of(proxy).last() != before);
        ConfigReloader.Result r = ConfigReloadProbe.of(proxy).last();
        assertEquals(ConfigReloader.Outcome.REFUSED, r.outcome(), r.toString());
        assertEquals(version, ReloadProbe.version(proxy));
        assertTrue(r.reason().contains("kill -HUP"), r.reason());
    }

    /**
     * A login taken out of the file by an editor that drops the last newline: refused, so the user is still let in. That is not
     * said once and forgotten: a gauge says it, the admin does, with why, and the log does again and again until it is over.
     */
    @Test
    void whatWasNotTakenIsSaidUntilItIs() throws Exception {
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(50); AutoCloseable again = ConfigReloadProbe.remindsEvery(200);
                LogLines log = new LogLines("org.microproxy.impl.ConfigReloader")) {
            start(base("metrics=true"), "--config-watch");
            assertEquals(0, pending());
            refusedByTheWatcher(() -> Files.writeString(logins, "bob:s3cret-b"));
            assertEquals(1, pending());
            String dump = admin("GET", "/config_dump").body();
            assertTrue(dump.contains("\"reload_pending\": true") && dump.contains("no newline"), dump);
            TestSupport.eventually("said again", () -> log.toString().lines().filter(l -> l.contains("is still not in use")).count() >= 2);
            assertEquals(login("alice", "s3cret-a"), ReloadProbe.authenticator(proxy));
            write(logins, "bob:s3cret-b");
            TestSupport.eventually("taken", () -> login("bob", "s3cret-b").equals(ReloadProbe.authenticator(proxy)));
            TestSupport.eventually("over", () -> pending() == 0);
            assertTrue(admin("GET", "/config_dump").body().contains("\"reload_pending\": false"));
        }
    }

    private long pending() {
        try {
            java.util.regex.Matcher m = java.util.regex.Pattern.compile("(?m)^config_reload\\.pending: (\\d+)$")
                    .matcher(admin("GET", "/stats").body());
            return m.find() ? Long.parseLong(m.group(1)) : -1;
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    /** What a reload that was taken could not do stays to be seen, by a number and by name, until one that is asked for does it. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void whatWasNotDoneIsSaidUntilItIs(boolean error) throws Exception {
        config = dir.resolve("proxy.properties");
        logins = dir.resolve("users.txt");
        write(logins, "alice:s3cret-a");
        write(config, "connect_timeout=1000");
        Properties before = new Properties();
        before.setProperty("connect_timeout", "1000");
        AtomicInteger told = new AtomicInteger();
        HttpProxyServerBootstrap started = ConfigReloadProbe.parse(before).withMetrics(true)
                .withAdmin(new java.net.InetSocketAddress("127.0.0.1", 0)).withFiltersSource(new HttpFiltersSourceAdapter() {
                    @Override
                    public void reloaded(java.util.function.Predicate<String> sameLogin) {
                        if (told.incrementAndGet() > 1) return;
                        // (An error ends the reload where it is, with the settings in use.)
                        if (error) throw new AssertionError("not now");
                        throw new IllegalStateException("not now");
                    }
                });
        proxy = started.withPort(0).start();
        closing.add(proxy::abort);
        ConfigReloader reloader = new ConfigReloader(config, before, ConfigReloadProbe.parse(before), started, ConfigReloadProbe::parse,
                List.of(), Map.of());
        reloader.serve(proxy);
        write(config, "connect_timeout=1000", "deny_destination=127.0.0.2/32");
        assertEquals(error ? ConfigReloader.Outcome.REFUSED : ConfigReloader.Outcome.APPLIED, reload().outcome());
        assertTrue(ReloadProbe.denies(proxy, "127.0.0.2"), "in use");
        assertEquals(1, MetricsAssertions.value(proxy.getStats(), "config_reload.incomplete"));
        assertEquals(error ? 1 : 0, MetricsAssertions.value(proxy.getStats(), "config_reload.pending"));
        String dump = admin("GET", "/config_dump").body();
        assertTrue(dump.contains("\"reload_incomplete\"") && dump.contains(error ? "the rest of the reload" : "keeps for users"), dump);
        // (Nothing has changed: whoever asks has it tried again.)
        assertEquals(ConfigReloader.Outcome.APPLIED, reload().outcome());
        assertEquals(0, MetricsAssertions.value(proxy.getStats(), "config_reload.incomplete"));
        assertFalse(admin("GET", "/config_dump").body().contains("reload_incomplete"));
        assertEquals(2, told.get());
        assertEquals(ConfigReloader.Outcome.UNCHANGED, reload().outcome());
    }

    /** A protection goes only as somebody asks for it, not as a file changed. */
    @Test
    void theWatcherTakesNoProtectionAway() throws Exception {
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(50)) {
            start(base("connect_timeout=1000", "allow_trace=false"), "--config-watch");
            refusedByTheWatcher(() -> change("connect_timeout=2000", "allow_trace=true"));
            assertTrue(ConfigReloadProbe.of(proxy).last().reason().contains("allow_trace"));
            assertEquals(1000, proxy.getConnectTimeout());
            refusedByTheWatcher(() -> change("connect_timeout=2000"));
            assertTrue(ConfigReloadProbe.of(proxy).last().reason().contains("allow_trace"), "a key that is gone");
            change("connect_timeout=2000", "allow_trace=true");
            assertEquals(List.of("allow_trace"), post(200).get("weaker"));
            assertTrue(ReloadProbe.allowsTrace(proxy));
            assertEquals(2000, proxy.getConnectTimeout());
        }
    }

    /** Changed after the start has read it and before the watcher looks for the first time: that is a change. */
    @Test
    void aChangeDuringTheStartIsSeen() throws Exception {
        config = dir.resolve("proxy.properties");
        write(config, "connect_timeout=1000");
        AtomicInteger said = new AtomicInteger();
        PrintStream console = new PrintStream(new ByteArrayOutputStream()) {
            @Override
            public void println(String line) {
                // (The first thing said comes after the file was read.)
                if (said.getAndIncrement() > 0) return;
                try {
                    ConfigReloadTest.write(config, "connect_timeout=2000");
                } catch (IOException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            }
        };
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(50)) {
            proxy = Launcher.start(new String[] {"--port", "0", "--config", config.toString(), "--config-watch", "--mitm", "--mitm-ca",
                dir.resolve("ca.p12").toString()}, console);
            closing.add(proxy::abort);
            TestSupport.eventually("taken", () -> proxy.getConnectTimeout() == 2000);
        }
    }

    @Test
    void nothingIsWatchedUnlessAskedFor() throws Exception {
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(50)) {
            start(base("connect_timeout=1000"));
            change("connect_timeout=2000");
            Thread.sleep(500);
            assertEquals(1000, proxy.getConnectTimeout());
        }
    }

    // ---- the keys -------------------------------------------------------------------------------

    /** For each key that can change, two values that differ; what comes with it to make it valid follows. */
    static Stream<Arguments> keys() {
        String routes = "reverse_route.1=any -> web";
        String cluster = "reverse_cluster.web=http://a.test:80";
        return Stream.of(key("idle_connection_timeout", "5", "6"), key("connect_timeout", "5", "6"),
                key("request_head_timeout", "5", "6"), key("max_requests_per_connection", "5", "6"),
                key("max_connection_duration", "5", "6"), key("drain_timeout", "5", "6"), key("request_timeout", "5", "6"),
                key("stream_idle_timeout", "5", "6"), key("max_stream_duration", "5", "6"), key("max_headers_count", "5", "6"),
                key("max_request_headers_kb", "5", "6"), key("headers_with_underscores_action", "allow", "drop_header"),
                key("tls_retry_without_sni", "true", "false"), key("policy.http1.max_headers_count", "5", "6"),
                key("max_initial_line_length", "5000", "6000"), key("max_header_size", "5000", "6000"),
                key("max_chunk_size", "5000", "6000"), key("protected_headers", "x-a", "x-b"), key("allow_trace", "true", "false"),
                key("trusted_proxies", "10.0.0.0/8", "10.1.0.0/16"), key("trusted_proxy_header", "forwarded", "x-forwarded-for"),
                key("reload_max_login_checks", "5", "6"), key("reload_login_timeout", "5", "6"),
                key("allow_chunked_length", "true", "false"), key("throttle_read_bytes_per_second", "5", "6"),
                key("throttle_write_bytes_per_second", "5", "6"), key("circuit_breakers", "max_requests=5", "max_requests=6"),
                key("circuit_breakers.a.test_80", "max_requests=5", "max_requests=6"),
                key("circuit_breakers_proxy.a.test_80", "max_requests=5", "max_requests=6"),
                key("circuit_breakers_cluster.web", "max_requests=5", "max_requests=6", routes, cluster),
                key("retry_on", "5xx", "reset"), key("num_retries", "5", "6", "retry_on=5xx"),
                key("per_try_timeout", "5", "6", "retry_on=5xx"),
                key("retriable_status_codes", "500", "501", "retry_on=retriable-status-codes"),
                key("retry_backoff", "50,100", "60,100", "retry_on=5xx"), key("retry_non_idempotent", "true", "false", "retry_on=5xx"),
                key("retry_max_replay_bytes", "5", "6", "retry_on=5xx"), key("retry_budget", "20", "30", "retry_on=5xx"),
                key("upstream_proxy", "http://u:p@a.test:1", "http://u:q@a.test:1"),
                key("upstream_https_proxy", "http://a.test:1", "http://b.test:1"),
                key("no_proxy", "a.test", "10.0.0.0/8", "upstream_proxy=http://a.test:1"),
                key("upstream_fallback_to_direct", "true", "false", "upstream_proxy=http://a.test:1"),
                key("strip_tracing_headers", "true", "false"), key("strip_request_headers", "x-a", "x-b"),
                key("normalize_path", "true", "false"), key("merge_slashes", "true", "false"),
                key("path_with_escaped_slashes_action", "reject_request", "unescape_and_forward"),
                key("allow_internal", "10.0.0.0/8", "10.1.0.0/16"), key("allow_all_destinations", "true", "false"),
                key("deny_destination", "10.0.0.0/8", "10.1.0.0/16"), key("connect_port", "443", "444"),
                key("connect_any_port", "true", "false"), key("connect_udp_port", "443", "444"),
                key("connect_udp_any_port", "true", "false"), key("connect_ip_literals", "true", "false"),
                key("jwt_bypass_cors_preflight", "true", "false"), key("forwarded_headers", "keep", "none"),
                key("forwarded_host", "true", "false"),
                key("jwt_provider.id", "issuer:https://id.test audiences:a local_jwks:/none", "issuer:https://id.test audiences:b local_jwks:/none",
                        "reverse_route.1=any -> web jwt:id", cluster),
                key("reverse_cluster.web", "http://a.test:80", "http://b.test:80", routes),
                key("reverse_route.1", "any -> web", "prefix:/a -> web", cluster));
    }

    private static Arguments key(String key, String one, String other, String... with) {
        return Arguments.of(key, one, other, with);
    }

    private static HttpProxyServerBootstrap parsed(String key, String value, String[] with) {
        Properties p = new Properties();
        for (String w : with) p.setProperty(w.substring(0, w.indexOf('=')), w.substring(w.indexOf('=') + 1));
        p.setProperty(key, value);
        return ConfigReloadProbe.parse(p);
    }

    /** Each says that it can change, does change a setting that can, and is equal to itself parsed again. */
    @ParameterizedTest(name = "{0}")
    @MethodSource("keys")
    void eachLiveKeyChangesALiveSetting(String key, String one, String other, String[] with) {
        assertTrue(ConfigReloadProbe.live(key));
        assertFalse(ConfigReloadProbe.differing(parsed(key, one, with), parsed(key, other, with)).isEmpty(), "no effect");
        assertEquals(java.util.Set.of(), ConfigReloadProbe.differing(parsed(key, one, with), parsed(key, one, with)));
    }

    /** What is wrong with a value is said by its key alone: not in the answer, not in the log, nor in what the admin shows of it. */
    @Test
    void noRefusalHasAValue() throws Exception {
        start(base());
        java.util.Set<String> refused = new java.util.TreeSet<>();
        for (Arguments a : keys().toList()) {
            String key = (String) a.get()[0];
            List<String> lines = new ArrayList<>(List.of((String[]) a.get()[3]));
            lines.add(key + "=zq9mark:zq9mark");
            change(lines.toArray(String[]::new));
            try (LogLines log = new LogLines("org.microproxy")) {
                HttpResponse<String> r = admin("POST", "/reload_config");
                assertFalse(r.body().contains("zq9mark"), key + ": " + r.body());
                if (r.statusCode() != 409) {
                    // (It takes any value.)
                    change();
                    post(200);
                    continue;
                }
                assertFalse(log.toString().contains("zq9mark"), key + ": " + log);
                assertFalse(admin("GET", "/config_dump").body().contains("zq9mark"), key);
                assertTrue(r.body().contains(key), key + ": " + r.body());
                refused.add(key);
            }
        }
        assertTrue(refused.size() > 30, "too few refused: " + refused);
        change();
        write(logins, "alice:s3cret-a", "zq9mark");
        String body = admin("POST", "/reload_config").body();
        assertTrue(body.contains("line 2") && !body.contains("zq9mark"), body);
    }

    /** A key that is misspelt needs no restart: it is none. */
    @Test
    void aKeyThatIsNoneIsCalledThat() throws Exception {
        start(base());
        change("conect_timeout=2000");
        Map<?, ?> r = post(409);
        assertTrue(r.get("reason").toString().contains("no such key: conect_timeout"), r.toString());
        assertEquals(List.of(), r.get("needs_restart"));
    }

    /** Every key that a start reads is known here, and none that it does not. */
    @Test
    void theKeysAreThoseOfTheStart() {
        java.util.Set<String> all = org.microproxy.impl.BootstrapProbe.propertyKeys(dir);
        assertEquals(List.of(), all.stream().filter(k -> !ConfigReloadProbe.known(k)).toList());
        assertEquals(List.of(), ConfigReloadProbe.restartKeys().stream().filter(k -> k.endsWith("_") || k.endsWith(".")
                ? all.stream().noneMatch(a -> a.startsWith(k)) && !k.equals("tunnel_") : !all.contains(k)).sorted().toList());
        assertFalse(ConfigReloadProbe.known("conect_timeout"));
    }

    /** No key is on the list and nowhere tried: but the two that depend on a file and on the environment. */
    @Test
    void everyLiveKeyIsTried() {
        List<String> tried = keys().map(a -> (String) a.get()[0]).toList();
        List<String> missing = ConfigReloadProbe.liveKeys().stream().filter(k -> k.endsWith(".")
                ? tried.stream().noneMatch(t -> t.startsWith(k)) : !tried.contains(k)).sorted().toList();
        assertEquals(List.of("proxy_auth_file", "use_env_proxy"), missing);
    }

    /** A link that leads to another file for a moment does not have one read that every user can change. */
    @Test
    void noFileIsReadButTheOneThatWasJudged() throws Exception {
        start(base("connect_timeout=1111"));
        Path good = Files.move(config, dir.resolve("good.properties"));
        Path bad = dir.resolve("bad.properties");
        write(bad, base("connect_timeout=999").toArray(String[]::new));
        Files.setPosixFilePermissions(bad, java.nio.file.attribute.PosixFilePermissions.fromString("rw-rw-rw-"));
        for (int at = 1; at <= 12; at++) {
            for (boolean first : new boolean[] {true, false}) {
                link(first ? bad : good);
                int[] looks = new int[1];
                int when = at;
                try (AutoCloseable switched = ConfigReloadProbe.asAFileIsLookedAt(() -> {
                    if (++looks[0] == when) link(first ? good : bad);
                })) {
                    reload();
                }
                assertEquals(1111, proxy.getConnectTimeout(), "at " + at);
            }
        }
    }

    private void link(Path to) {
        link(config, to);
    }

    private void link(Path link, Path to) {
        try {
            Path next = dir.resolve("next");
            Files.deleteIfExists(next);
            Files.createSymbolicLink(next, to);
            Files.move(next, link, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    /**
     * A file that is put back after somebody had the other one taken is another than the one in use, though it is the one
     * that the watcher saw last.
     */
    @Test
    void whatIsPutBackAfterAReloadTookTheOtherIsSeen() throws Exception {
        Path other = dir.resolve("other.txt");
        write(other, "bob:s3cret-b");
        int[] step = new int[1];
        CountDownLatch back = new CountDownLatch(1);
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(20); AutoCloseable hook = ConfigReloadProbe.asItIsLookedAt(() -> {
            // (Both links are changed between two looks.)
            if (step[0]++ != 2) return;
            link(logins, other);
            try {
                assertEquals(ConfigReloader.Outcome.APPLIED, reload().outcome());
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
            link(logins, dir.resolve("users.1"));
            back.countDown();
        })) {
            config = dir.resolve("proxy.properties");
            logins = dir.resolve("users.txt");
            write(dir.resolve("users.1"), "alice:s3cret-a");
            link(logins, dir.resolve("users.1"));
            write(config, base().toArray(String[]::new));
            proxy = Launcher.start(new String[] {"--port", "0", "--config", config.toString(), "--config-watch"},
                    new PrintStream(new ByteArrayOutputStream()));
            closing.add(proxy::abort);
            assertTrue(back.await(20, TimeUnit.SECONDS));
            TestSupport.eventually("alice again", () -> login("alice", "s3cret-a").equals(ReloadProbe.authenticator(proxy)));
        }
    }

    /** The file with the logins may come after the configuration that names it. */
    @Test
    void aFileWithLoginsThatComesLaterIsSeen() throws Exception {
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(20)) {
            start(base(), "--config-watch");
            Path later = dir.resolve("later.txt");
            write(config, "admin_port=0", "admin_token=adm1n-t0ken-0123456789", "proxy_auth_file=" + later);
            TestSupport.eventually("refused", () -> ConfigReloadProbe.of(proxy).last() != null);
            assertTrue(ConfigReloadProbe.of(proxy).last().reason().contains("is gone, or cannot be read"),
                    ConfigReloadProbe.of(proxy).last().reason());
            write(later, "bob:s3cret-b");
            TestSupport.eventually("taken", () -> login("bob", "s3cret-b").equals(ReloadProbe.authenticator(proxy)));
        }
    }

    /** A reload that gave up, as the file was another at each read, is made again though it is now as it was at first. */
    @Test
    void aReloadThatGaveUpIsMadeAgain() throws Exception {
        // (Seldom enough that no look falls between two reads, as they are 100 ms apart.)
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(600)) {
            start(base("connect_timeout=1000"), "--config-watch");
            Path one = dir.resolve("one.properties");
            Path two = dir.resolve("two.properties");
            write(one, base("connect_timeout=2000").toArray(String[]::new));
            write(two, base("connect_timeout=3000").toArray(String[]::new));
            AtomicInteger reads = new AtomicInteger();
            // (It is two at the end of the third read, and one again before the watcher looks.)
            try (AutoCloseable hook = ConfigReloadProbe.asItIsRead(() -> {
                int n = reads.incrementAndGet();
                if (n <= 3) link(n % 2 == 1 ? two : one);
            }); AutoCloseable looked = ConfigReloadProbe.asAFileIsLookedAt(() -> {
                if (Thread.currentThread().getName().equals("microproxy-reload") && reads.compareAndSet(3, 4)) link(one);
            })) {
                link(one);
                TestSupport.eventually("made again", () -> proxy.getConnectTimeout() == 2000);
            }
        }
    }

    /** So is one that other reloads overtook each time. */
    @Test
    void aReloadThatOthersOvertookIsMadeAgain() throws Exception {
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(20)) {
            start(base("connect_timeout=1000"), "--config-watch");
            AtomicInteger overtaken = new AtomicInteger();
            List<Integer> then = new CopyOnWriteArrayList<>();
            try (AutoCloseable hook = ConfigReloadProbe.asItIsPrepared(() -> {
                int n = overtaken.incrementAndGet();
                if (n <= 3) proxy.reload(b -> b.withIdleConnectionTimeout(100 + n));
                if (n == 4) then.add(proxy.getConnectTimeout());
            })) {
                change("connect_timeout=2000");
                TestSupport.eventually("made again", () -> proxy.getConnectTimeout() == 2000);
                assertEquals(List.of(1000), then);
            }
        }
    }

    /** So is one that gave up as the logins changed each time, and not at every look: after one, two, four and so on. */
    @Test
    void aReloadThatNeverEndsIsMadeAgainMoreAndMoreSeldom() throws Exception {
        Path one = dir.resolve("one.txt");
        Path two = dir.resolve("two.txt");
        write(one, "bob:s3cret-b");
        write(two, "cid:s3cret-c");
        AtomicInteger reads = new AtomicInteger();
        AtomicInteger idle = new AtomicInteger();
        AtomicInteger then = new AtomicInteger(); // (the reads by the thirtieth of these)
        java.util.concurrent.atomic.AtomicBoolean goesOn = new java.util.concurrent.atomic.AtomicBoolean(true);
        java.util.concurrent.atomic.AtomicBoolean other = new java.util.concurrent.atomic.AtomicBoolean();
        // (It is two as it is compared, and one again after that: whoever looks between two reloads sees no change.)
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(1);
                AutoCloseable read = ConfigReloadProbe.asLoginsAreRead(() -> {
                    reads.incrementAndGet();
                    if (!goesOn.get()) return;
                    link(logins, two);
                    other.set(true);
                }); AutoCloseable back = ConfigReloadProbe.asAFileIsLookedAt(() -> {
                    if (Thread.currentThread().getName().equals("microproxy-reload") && other.compareAndSet(true, false)) link(logins, one);
                }); AutoCloseable looked = ConfigReloadProbe.asItIsLookedAt(() -> {
                    if (reads.get() >= 3 && ConfigReloadProbe.turns(proxy) == 0 && idle.incrementAndGet() == 30) then.set(reads.get());
                })) {
            start(base(), "--config-watch");
            link(logins, one);
            TestSupport.eventually("many looks", () -> then.get() > 0);
            // (Each reads them three times.)
            int attempts = then.get() / 3;
            assertTrue(attempts >= 3 && attempts <= 7, attempts + " attempts");
            goesOn.set(false);
            TestSupport.eventually("taken", () -> login("bob", "s3cret-b").equals(ReloadProbe.authenticator(proxy)));
        }
    }

    /** A file is read where the link led as it was judged, though it leads elsewhere for just that time. */
    @Test
    void aLinkThatLeadsElsewhereAsItIsReadIsNotFollowed() throws Exception {
        start(base("connect_timeout=1111"));
        Path good = Files.move(config, dir.resolve("good.properties"));
        Path other = dir.resolve("other.properties");
        write(other, base("connect_timeout=9999").toArray(String[]::new));
        link(good);
        AtomicInteger reads = new AtomicInteger();
        AtomicInteger looks = new AtomicInteger();
        // (The first look is at what is in use; it is read after the second.)
        try (AutoCloseable looked = ConfigReloadProbe.asAReloadLooksAt(f -> {
            if (f.equals("proxy.properties") && looks.incrementAndGet() == 2) link(other);
        }); AutoCloseable read = ConfigReloadProbe.asItIsRead(() -> {
            reads.incrementAndGet();
            link(good);
        })) {
            reload();
        }
        assertTrue(reads.get() > 0 && proxy.getConnectTimeout() == 1111, reads + " " + proxy.getConnectTimeout());
    }

    /** Logins that change as they are read are read again. */
    @Test
    void loginsThatChangeAsTheyAreReadAreReadAgain() throws Exception {
        start(base());
        write(logins, "bob:s3cret-b");
        AtomicInteger reads = new AtomicInteger();
        try (AutoCloseable read = ConfigReloadProbe.asLoginsAreRead(() -> {
            try {
                if (reads.incrementAndGet() == 1) write(logins, "cid:s3cret-c");
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        })) {
            assertEquals(ConfigReloader.Outcome.APPLIED, reload().outcome());
        }
        assertEquals(login("cid", "s3cret-c"), ReloadProbe.authenticator(proxy));
    }

    /** What is taken is what the file had as it was looked at, though its link leads elsewhere for as long as it is read. */
    @Test
    void theLoginsTakenAreThoseThatWereLookedAt() throws Exception {
        Path one = dir.resolve("one.txt");
        Path two = dir.resolve("two.txt");
        write(one, "bob:s3cret-b");
        write(two, "cid:s3cret-c");
        start(base());
        link(logins, one);
        java.util.concurrent.atomic.AtomicBoolean next = new java.util.concurrent.atomic.AtomicBoolean();
        // (The configuration is read before it, so the look after that is the one that counts.)
        try (AutoCloseable configuration = ConfigReloadProbe.asItIsRead(() -> next.set(true)); AutoCloseable looked = ConfigReloadProbe.asAReloadLooksAt(f -> {
            if (f.equals("users.txt") && next.getAndSet(false)) link(logins, two);
        }); AutoCloseable read = ConfigReloadProbe.asLoginsAreRead(() -> link(logins, one))) {
            assertEquals(ConfigReloader.Outcome.APPLIED, reload().outcome());
            assertEquals(login("bob", "s3cret-b"), ReloadProbe.authenticator(proxy));
        }
    }

    /** Who can write a file is asked of the one that is read, though its link leads to another from any look on, until it is read. */
    @ParameterizedTest
    @ValueSource(strings = {"proxy.properties", "users.txt"})
    void theFileThatIsReadIsTheOneWhoseModeIsJudged(String name) throws Exception {
        start(base("connect_timeout=1111"));
        Path link = dir.resolve(name);
        Path good = Files.move(link, dir.resolve("good"));
        Path bad = dir.resolve("bad");
        write(bad, name.equals("users.txt") ? List.of("bob:s3cret-b").toArray(String[]::new) : base("connect_timeout=9999").toArray(String[]::new));
        Files.setPosixFilePermissions(bad, java.nio.file.attribute.PosixFilePermissions.fromString("rw-rw-rw-"));
        for (int at = 1; at <= 6; at++) {
            link(link, bad);
            int when = at;
            AtomicInteger looks = new AtomicInteger();
            try (AutoCloseable looked = ConfigReloadProbe.asAReloadLooksAt(f -> {
                if (f.equals(name) && looks.incrementAndGet() == when) link(link, good);
            }); AutoCloseable read = ConfigReloadProbe.asItIsRead(() -> {
                if (name.equals("proxy.properties")) link(link, bad);
            }); AutoCloseable logins = ConfigReloadProbe.asLoginsAreRead(() -> {
                if (name.equals("users.txt")) link(link, bad);
            })) {
                reload();
            }
            assertEquals(1111, proxy.getConnectTimeout(), "at look " + at);
            assertEquals(login("alice", "s3cret-a"), ReloadProbe.authenticator(proxy), "at look " + at);
        }
    }

    /** A read that fails once is no word of the files: the reload is made again, and the files in use stay watched. */
    @ParameterizedTest
    @ValueSource(strings = {"proxy.properties", "users.txt"})
    void aReadThatFailsOnceIsMadeAgain(String name) throws Exception {
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(20)) {
            start(base("connect_timeout=1000"), "--config-watch");
            try (AutoCloseable fails = ConfigReloadProbe.failsToRead(name)) {
                change("connect_timeout=2000");
                TestSupport.eventually("taken", () -> proxy.getConnectTimeout() == 2000);
            }
            write(logins, "bob:s3cret-b");
            TestSupport.eventually("taken", () -> login("bob", "s3cret-b").equals(ReloadProbe.authenticator(proxy)));
        }
    }

    /** The pause holds, though an attempt that gives up read something else each time than the watcher sees. */
    @Test
    void thePauseHoldsWhateverTheAttemptRead() throws Exception {
        Path one = dir.resolve("one.txt");
        Path two = dir.resolve("two.txt");
        write(one, "bob:s3cret-b");
        write(two, "cid:s3cret-c");
        AtomicInteger reads = new AtomicInteger();
        AtomicInteger idle = new AtomicInteger();
        AtomicInteger then = new AtomicInteger(); // (the reads by the thirtieth of these)
        java.util.concurrent.atomic.AtomicBoolean justRead = new java.util.concurrent.atomic.AtomicBoolean();
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(1);
                AutoCloseable looks = ConfigReloadProbe.asAReloadLooksAt(f -> {
                    // (Two as it is looked at before it is read, and one after that, in each of three reads.)
                    if (f.equals("proxy.properties") || justRead.getAndSet(false) && reads.get() % 3 != 0) link(logins, two);
                }); AutoCloseable read = ConfigReloadProbe.asLoginsAreRead(() -> {
                    reads.incrementAndGet();
                    link(logins, one);
                    justRead.set(true);
                }); AutoCloseable looked = ConfigReloadProbe.asItIsLookedAt(() -> {
                    if (reads.get() >= 3 && ConfigReloadProbe.turns(proxy) == 0 && idle.incrementAndGet() == 30) then.set(reads.get());
                })) {
            start(base(), "--config-watch");
            link(logins, one);
            TestSupport.eventually("many looks", () -> then.get() > 0);
            int attempts = then.get() / 3;
            assertTrue(attempts >= 3 && attempts <= 7, attempts + " attempts");
        }
    }

    /** What did not finish is not made again while the file goes on changing, and at once, not after the pause, once it stands still. */
    @ParameterizedTest
    @ValueSource(ints = {5, 40}) // (looks that it changes for: fewer than that pause has, and more)
    void aChangeThatStandsStillDoesNotWaitForAnOldPause(int changing) throws Exception {
        AtomicInteger looks = new AtomicInteger();
        AtomicInteger from = new AtomicInteger(Integer.MAX_VALUE);
        AtomicInteger until = new AtomicInteger(Integer.MAX_VALUE);
        java.util.concurrent.atomic.AtomicBoolean overtakes = new java.util.concurrent.atomic.AtomicBoolean(true);
        long[] attempts = new long[3];
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(5);
                AutoCloseable prepared = ConfigReloadProbe.asItIsPrepared(() -> {
                    if (overtakes.get()) proxy.reload(b -> { });
                }); AutoCloseable looked = ConfigReloadProbe.asItIsLookedAt(() -> {
                    int n = looks.incrementAndGet();
                    if (ConfigReloadProbe.turns(proxy) > 0) return;
                    long now = ConfigReloadProbe.attempts(proxy);
                    // (Six attempts: the next would come after 32 looks.)
                    if (now >= 6 && from.compareAndSet(Integer.MAX_VALUE, n)) attempts[0] = now;
                    if (n >= from.get() && n < from.get() + changing) {
                        try {
                            write(config, base("connect_timeout=" + (3000 + n)).toArray(String[]::new));
                        } catch (IOException e) {
                            throw new java.io.UncheckedIOException(e);
                        }
                    } else if (n >= from.get() && until.compareAndSet(Integer.MAX_VALUE, n)) {
                        attempts[1] = now;
                        overtakes.set(false);
                    }
                    // (At the first look from there on at which no reload runs.)
                    if (until.get() < Integer.MAX_VALUE && n >= until.get() + 4 && attempts[2] == 0) attempts[2] = now;
                })) {
            start(base("connect_timeout=1000"), "--config-watch");
            change("connect_timeout=2000");
            TestSupport.eventually("taken", () -> attempts[2] != 0);
            assertEquals(attempts[0], attempts[1], "while it changed");
            assertEquals(attempts[1] + 1, attempts[2], "once it stood still");
            assertTrue(proxy.getConnectTimeout() > 3000);
        }
    }

    /** What the watcher asks for is for what it compared the files with: a reload that somebody else had meanwhile counts. */
    @Test
    void theWatcherAsksForNothingThatSomebodyElseHadMeanwhile() throws Exception {
        AtomicInteger looks = new AtomicInteger(-1);
        AtomicInteger later = new AtomicInteger();
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(5)) {
            start(base("connect_timeout=1000"), "--config-watch");
            try (AutoCloseable looked = ConfigReloadProbe.asAWatcherLooksAt(f -> {
                // (At its second look since the change.)
                if (f.equals("proxy.properties") && looks.get() >= 0 && looks.incrementAndGet() == 2) {
                    try {
                        reload();
                    } catch (Exception e) {
                        throw new IllegalStateException(e);
                    }
                }
            }); AutoCloseable idle = ConfigReloadProbe.asItIsLookedAt(() -> {
                if (looks.get() > 2) later.incrementAndGet();
                else if (looks.compareAndSet(-1, 0)) {
                    // (Only somebody who asks for it has a file taken that has no end.)
                    unended("connect_timeout=2000");
                }
            })) {
                TestSupport.eventually("many looks", () -> later.get() >= 20 && ConfigReloadProbe.turns(proxy) == 0);
            }
            assertEquals(2000, proxy.getConnectTimeout());
            assertEquals(ConfigReloader.Outcome.APPLIED, ConfigReloadProbe.of(proxy).last().outcome());
        }
    }

    private void unended(String line) {
        try {
            Files.writeString(config, String.join("\n", base(line)));
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    /** A file that only a pass which was overtaken needed is watched no more. */
    @Test
    void whatOnlyAnOvertakenPassReadIsNotWatched() throws Exception {
        Path other = dir.resolve("other.txt");
        write(other, "bob:s3cret-b");
        AtomicInteger passes = new AtomicInteger();
        AtomicInteger looks = new AtomicInteger();
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(5)) {
            start(base(), "--config-watch");
            try (AutoCloseable prepared = ConfigReloadProbe.asItIsPrepared(() -> {
                if (passes.getAndIncrement() > 0) return;
                proxy.reload(b -> { });
                try {
                    write(config, base("connect_timeout=2000").toArray(String[]::new));
                } catch (IOException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            })) {
                write(config, base().stream().map(l -> l.startsWith("proxy_auth_file=") ? "proxy_auth_file=" + other : l).toArray(String[]::new));
                TestSupport.eventually("taken", () -> proxy.getConnectTimeout() == 2000 && ConfigReloadProbe.turns(proxy) == 0);
            }
            assertEquals(login("alice", "s3cret-a"), ReloadProbe.authenticator(proxy));
            long attempts = ConfigReloadProbe.attempts(proxy);
            write(other, "cid:s3cret-c");
            try (AutoCloseable looked = ConfigReloadProbe.asItIsLookedAt(looks::incrementAndGet)) {
                TestSupport.eventually("looks", () -> looks.get() >= 10);
            }
            assertEquals(attempts, ConfigReloadProbe.attempts(proxy));
        }
    }

    /** Names that are not found, and keys that do not come, may be there another time: the reload is made again. */
    @ParameterizedTest
    @ValueSource(strings = {"names", "keys"})
    void whatIsNotThereYetIsAskedForAgain(String what) throws Exception {
        java.util.concurrent.atomic.AtomicBoolean there = new java.util.concurrent.atomic.AtomicBoolean();
        org.microproxy.tls.CertificateAuthority authority = org.microproxy.tls.CertificateAuthority.generate("Keys CA");
        var https = TestSupport.httpsOrigin(authority.serverContext("localhost"),
                x -> TestSupport.fixed(there.get() ? 200 : 503, new JwtTestSupport.Signer("old", "ES256").jwks()).handle(x));
        closing.add(() -> https.stop(0));
        Path ca = Files.writeString(dir.resolve("keys-ca.pem"), "-----BEGIN CERTIFICATE-----\n"
                + java.util.Base64.getMimeEncoder().encodeToString(authority.getCertificate().getEncoded()) + "\n-----END CERTIFICATE-----\n");
        config = dir.resolve("proxy.properties");
        String route = "reverse_route.1=any -> web";
        String cluster = "reverse_cluster.web=http://127.0.0.1:1";
        write(config, "connect_timeout=1000", route, cluster);
        Properties before = new Properties();
        before.load(Files.newBufferedReader(config));
        HttpProxyServerBootstrap started = ConfigReloadProbe.parse(before).withServerResolver((host, port) -> {
            if (!there.get()) throw new java.net.UnknownHostException(host);
            return new java.net.InetSocketAddress(java.net.InetAddress.getLoopbackAddress(), port);
        });
        proxy = started.withPort(0).start();
        closing.add(proxy::abort);
        ConfigReloader reloader = new ConfigReloader(config, before, ConfigReloadProbe.parse(before), started, ConfigReloadProbe::parse,
                List.of(), Map.of());
        reloader.serve(proxy);
        write(config, "connect_timeout=2000", what.equals("names") ? route : route + " jwt:id",
                what.equals("names") ? "reverse_cluster.web=http://a.test:80 discovery:strict_dns" : cluster,
                what.equals("names") ? "" : "jwt_provider.id=issuer:https://id.test audiences:a remote_jwks:https://localhost:" + https.getAddress().getPort()
                        + "/jwks remote_jwks_ca_file:\"" + ca + "\"");
        ConfigReloader.Result r = reloader.request().get(30, TimeUnit.SECONDS);
        assertEquals(ConfigReloader.Outcome.REFUSED, r.outcome());
        assertTrue(r.reason().contains(what.equals("names") ? "were not found" : "could not be fetched"), r.reason());
        there.set(true);
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(20)) {
            reloader.watch();
            TestSupport.eventually("taken", () -> proxy.getConnectTimeout() == 2000);
        }
    }

    /** The keys of a file are what it says: a refusal for them is not repeated until it changes. */
    @Test
    void aFileWithoutKeysIsLeftAloneUntilItChanges() throws Exception {
        Path keys = dir.resolve("keys.json");
        write(keys, "{}");
        AtomicInteger looks = new AtomicInteger();
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(5)) {
            String route = "reverse_route.1=any -> web";
            String cluster = "reverse_cluster.web=http://127.0.0.1:1";
            start(base("connect_timeout=1000", route, cluster), "--config-watch");
            change("connect_timeout=2000", route + " jwt:id", cluster, "jwt_provider.id=issuer:https://id.test audiences:a local_jwks:\"" + keys + "\"");
            TestSupport.eventually("refused", () -> ConfigReloadProbe.of(proxy).last() != null && ConfigReloadProbe.turns(proxy) == 0);
            assertEquals(ConfigReloader.Outcome.REFUSED, ConfigReloadProbe.of(proxy).last().outcome());
            try (AutoCloseable looked = ConfigReloadProbe.asItIsLookedAt(looks::incrementAndGet)) {
                TestSupport.eventually("looks", () -> looks.get() >= 10);
            }
            assertEquals(1, ConfigReloadProbe.attempts(proxy));
            write(keys, new JwtTestSupport.Signer("old", "ES256").jwks());
            TestSupport.eventually("taken", () -> proxy.getConnectTimeout() == 2000);
        }
    }

    /** A reload that is refused before it gets to the file with the logins goes on watching it, as it is in use. */
    @ParameterizedTest
    // (There is none, one needs a restart, and one is not valid. Nor is connect_timeout there, which is asked about.)
    @ValueSource(strings = {"no_such_key=1", "drain_time=7", "connect_timeout=x", "allow_trace=true"})
    void whatIsInUseStaysWatchedThoughAReloadDidNotGetToIt(String line) throws Exception {
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(5)) {
            start(base("connect_timeout=1000"), "--config-watch");
            change(line);
            TestSupport.eventually("refused", () -> ConfigReloadProbe.of(proxy).last() != null && ConfigReloadProbe.turns(proxy) == 0);
            long attempts = ConfigReloadProbe.attempts(proxy);
            write(logins, "bob:s3cret-b");
            TestSupport.eventually("another", () -> ConfigReloadProbe.attempts(proxy) > attempts && ConfigReloadProbe.turns(proxy) == 0);
            // (One: it does not get to that file either, and would be made again at each look.)
            AtomicInteger looks = new AtomicInteger();
            try (AutoCloseable looked = ConfigReloadProbe.asItIsLookedAt(looks::incrementAndGet)) {
                TestSupport.eventually("looks", () -> looks.get() >= 10);
            }
            assertEquals(attempts + 1, ConfigReloadProbe.attempts(proxy));
        }
    }

    /** What is noted is what was read: logins that change right after a reload has compared them are another change. */
    @Test
    void loginsThatChangeOnceTheyWereComparedAreSeen() throws Exception {
        java.util.concurrent.atomic.AtomicBoolean read = new java.util.concurrent.atomic.AtomicBoolean();
        java.util.concurrent.atomic.AtomicBoolean once = new java.util.concurrent.atomic.AtomicBoolean(true);
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(20);
                AutoCloseable logins = ConfigReloadProbe.asLoginsAreRead(() -> read.set(true));
                AutoCloseable looked = ConfigReloadProbe.asAReloadLooksAt(f -> {
                    if (!f.equals("users.txt") || !read.get() || !once.getAndSet(false)) return;
                    try {
                        write(this.logins, "bob:s3cret-b");
                    } catch (IOException e) {
                        throw new java.io.UncheckedIOException(e);
                    }
                })) {
            start(base("connect_timeout=1000"), "--config-watch");
            change("connect_timeout=2000");
            TestSupport.eventually("taken", () -> login("bob", "s3cret-b").equals(ReloadProbe.authenticator(proxy)));
        }
    }

    /** The proxy reads keys by itself: if it got others than were judged, for that moment only, they are read again. */
    @Test
    void keysThatWereThereForAMomentDoNotStay() throws Exception {
        Path one = dir.resolve("one.json");
        Path two = dir.resolve("two.json");
        write(one, new JwtTestSupport.Signer("one", "ES256").jwks());
        write(two, new JwtTestSupport.Signer("two", "ES256").jwks());
        Path keys = dir.resolve("the.keys");
        link(keys, one);
        String cluster = "reverse_cluster.web=http://127.0.0.1:1";
        java.util.concurrent.atomic.AtomicBoolean once = new java.util.concurrent.atomic.AtomicBoolean(true);
        java.util.concurrent.atomic.AtomicBoolean other = new java.util.concurrent.atomic.AtomicBoolean();
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(20)) {
            start(base("connect_timeout=1000", "reverse_route.1=any -> web", cluster), "--config-watch");
            try (AutoCloseable prepared = ConfigReloadProbe.asItIsPrepared(() -> {
                if (once.getAndSet(false)) link(keys, two);
            }); AutoCloseable looked = ConfigReloadProbe.asAWatcherLooksAt(f -> {
                // (Before it gets to the keys: it goes by the names.)
                if (!f.equals("proxy.properties") || once.get() || other.getAndSet(true)) return;
                assertTrue(ConfigReloadProbe.usesKeysOf(proxy, two));
                link(keys, one);
            })) {
                change("connect_timeout=2000", "reverse_route.1=any -> web jwt:id", cluster,
                        "jwt_provider.id=issuer:https://id.test audiences:a local_jwks:\"" + keys + "\"");
                TestSupport.eventually("the first", () -> other.get() && ConfigReloadProbe.usesKeysOf(proxy, one));
            }
        }
    }

    /** Throws an error as often as it is told to. */
    private static final class Fault {
        final AtomicInteger left = new AtomicInteger();
        final AtomicInteger thrown = new AtomicInteger();

        void run() {
            if (left.getAndUpdate(n -> Math.max(0, n - 1)) > 0) {
                thrown.incrementAndGet();
                throw new InternalError("for a test");
            }
        }
    }

    /** Has {@code act} run as a line with {@code text} is logged. */
    private static AutoCloseable asItLogs(String text, Runnable act) {
        java.util.logging.Logger logger = java.util.logging.Logger.getLogger("org.microproxy.impl.ConfigReloader");
        java.util.logging.Handler handler = new java.util.logging.Handler() {
            @Override
            public void publish(java.util.logging.LogRecord record) {
                if (record.getMessage().contains(text)) act.run();
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        logger.addHandler(handler);
        return () -> logger.removeHandler(handler);
    }

    private static long count(LogLines log, String text) {
        return log.toString().lines().filter(l -> l.contains(text)).count();
    }

    private void takes(int timeout) throws Exception {
        change("connect_timeout=" + timeout);
        TestSupport.eventually("taken", () -> proxy.getConnectTimeout() == timeout && ConfigReloadProbe.turns(proxy) == 0);
    }

    /** Whatever a look throws, the next ones are made, and it is logged once until one succeeds. */
    @Test
    void aLookThatFailsDoesNotEndTheWatch() throws Exception {
        Fault look = new Fault();
        Fault line = new Fault();
        String failed = "looking for changes";
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(5); LogLines log = new LogLines("org.microproxy.impl.ConfigReloader");
                AutoCloseable logs = asItLogs(failed, line::run)) {
            start(base("connect_timeout=1000"), "--config-watch");
            try (AutoCloseable looks = ConfigReloadProbe.asAWatcherLooksAt(f -> look.run())) {
                look.left.set(5);
                takes(2000);
                assertEquals(5, look.thrown.get());
                assertEquals(1, count(log, failed), log.toString());
                // (Nor if that line cannot be logged, which is not tried at each look.)
                line.left.set(Integer.MAX_VALUE);
                look.left.set(5);
                takes(3000);
                assertEquals(10, look.thrown.get());
                assertEquals(1, line.thrown.get());
            }
        }
    }

    /** That a file is not in use is said again though no look succeeds, and a file is taken though that cannot be said. */
    @Test
    void aReminderAndALookDoNotKeepEachOtherFromRunning() throws Exception {
        Fault look = new Fault();
        Fault line = new Fault();
        String again = "is still not in use";
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(5); AutoCloseable reminds = ConfigReloadProbe.remindsEvery(50);
                LogLines log = new LogLines("org.microproxy.impl.ConfigReloader"); AutoCloseable logs = asItLogs(again, line::run)) {
            start(base("connect_timeout=1000"), "--config-watch");
            refusedByTheWatcher(() -> Files.writeString(logins, "bob:s3cret-b"));
            try (AutoCloseable looks = ConfigReloadProbe.asAWatcherLooksAt(f -> look.run())) {
                look.left.set(Integer.MAX_VALUE);
                TestSupport.eventually("no look", () -> look.thrown.get() > 0);
                long before = count(log, again);
                TestSupport.eventually("said again", () -> count(log, again) >= before + 2);
                look.left.set(0);
            }
            line.left.set(Integer.MAX_VALUE);
            TestSupport.eventually("not said", () -> line.thrown.get() > 0);
            write(logins, "bob:s3cret-b");
            TestSupport.eventually("taken", () -> login("bob", "s3cret-b").equals(ReloadProbe.authenticator(proxy)));
        }
    }

    /** An attempt that ends with an error is made again by itself, and is none that runs. */
    @Test
    void anAttemptThatFailsIsMadeAgain() throws Exception {
        Fault fault = new Fault();
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(5); LogLines log = new LogLines("org.microproxy.impl.ConfigReloader");
                AutoCloseable prepared = ConfigReloadProbe.asItIsPrepared(fault::run)) {
            start(base("connect_timeout=1000"), "--config-watch");
            fault.left.set(1);
            takes(2000);
            assertEquals(1, fault.thrown.get());
            assertEquals(1, count(log, "could not begin: java.lang.InternalError"), log.toString());
        }
    }

    /** What is in use is not said to be refused because the line about it could not be made or logged. */
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void aLogThatFailsDoesNotChangeTheResult(boolean made) throws Exception {
        Fault line = new Fault();
        try (LogLines log = new LogLines("org.microproxy.impl.ConfigReloader");
                AutoCloseable logs = made ? asItLogs("was read again", line::run) : ConfigReloadProbe.asItIsTold(line::run)) {
            start(base("connect_timeout=1000", "metrics=true"));
            change("connect_timeout=2000", "metrics=true");
            line.left.set(1);
            assertEquals(ConfigReloader.Outcome.APPLIED, reload().outcome());
            assertEquals(1, line.thrown.get());
            assertEquals(2000, proxy.getConnectTimeout());
            String stats = admin("GET", "/stats").body();
            assertTrue(stats.contains("config_reload.success: 1\n") && stats.contains("config_reload.failure: 0\n"), stats);
        }
    }

    /** No thread can be made for what the watcher found: it asks again at the next look, not after the pause of one that was made. */
    @Test
    void aReloadThatCannotBeginIsAskedForAtTheNextLook() throws Exception {
        AtomicInteger looks = new AtomicInteger();
        AtomicInteger starts = new AtomicInteger();
        int[] at = new int[3];
        java.util.concurrent.atomic.AtomicBoolean overtakes = new java.util.concurrent.atomic.AtomicBoolean(true);
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(5);
                AutoCloseable prepared = ConfigReloadProbe.asItIsPrepared(() -> {
                    if (overtakes.get()) proxy.reload(b -> { });
                });
                AutoCloseable begins = ConfigReloadProbe.asAReloadBegins(() -> {
                    int n = starts.incrementAndGet();
                    // (After five attempts that did not finish the next one waits for 16 looks, and the one after it for 32.)
                    if (n == 6 || n == 7) at[n - 6] = looks.get();
                    if (n == 6) {
                        overtakes.set(false);
                        throw new InternalError("for a test");
                    }
                })) {
            start(base("connect_timeout=1000"), "--config-watch");
            try (AutoCloseable looked = ConfigReloadProbe.asItIsLookedAt(looks::incrementAndGet)) {
                takes(2000);
            }
            assertEquals(7, starts.get());
            assertEquals(1, at[1] - at[0]);
        }
    }

    /** Whoever asks for a reload that cannot begin is told, also if it waited for another, and the next one runs. */
    @Test
    void whoAsksIsToldThatNoReloadCanBegin() throws Exception {
        Fault fault = new Fault();
        CountDownLatch runs = new CountDownLatch(1);
        CountDownLatch asked = new CountDownLatch(1);
        try (AutoCloseable begins = ConfigReloadProbe.asAReloadBegins(fault::run)) {
            start(base("connect_timeout=1000"));
            change("connect_timeout=2000");
            fault.left.set(1);
            ConfigReloader.Result r = reload();
            assertEquals(ConfigReloader.Outcome.REFUSED, r.outcome());
            assertEquals("it failed: java.lang.InternalError", r.reason());
            assertEquals(0, ConfigReloadProbe.turns(proxy));
            assertEquals(r, ConfigReloadProbe.of(proxy).last());
            assertTrue(ConfigReloadProbe.pending(proxy));
            assertEquals(1, ConfigReloadProbe.attempts(proxy));
            try (AutoCloseable prepared = ConfigReloadProbe.asItIsPrepared(() -> {
                runs.countDown();
                TestSupport.eventually("asked", () -> asked.getCount() == 0);
            })) {
                var first = ConfigReloadProbe.of(proxy).request();
                TestSupport.await(runs, 30, TimeUnit.SECONDS);
                var second = ConfigReloadProbe.of(proxy).request();
                fault.left.set(1);
                asked.countDown();
                assertEquals(ConfigReloader.Outcome.APPLIED, first.get(30, TimeUnit.SECONDS).outcome());
                assertEquals(ConfigReloader.Outcome.REFUSED, second.get(30, TimeUnit.SECONDS).outcome());
                assertEquals(second.get(), ConfigReloadProbe.of(proxy).last());
                assertTrue(ConfigReloadProbe.pending(proxy));
                assertEquals(3, ConfigReloadProbe.attempts(proxy));
            }
            assertEquals(0, ConfigReloadProbe.turns(proxy));
            change("connect_timeout=3000");
            assertEquals(ConfigReloader.Outcome.APPLIED, reload().outcome());
        }
    }

    /** A log whose lock somebody has who closes the proxy: neither waits for the other. */
    @Test
    void aReloadThatCannotBeginIsLoggedWithoutALock() throws Exception {
        Fault fault = new Fault();
        Object lock = new Object();
        CountDownLatch held = new CountDownLatch(1);
        CountDownLatch logs = new CountDownLatch(1);
        try (AutoCloseable begins = ConfigReloadProbe.asAReloadBegins(fault::run); AutoCloseable log = asItLogs("could not begin", () -> {
            logs.countDown();
            synchronized (lock) {
                // (As a handler does that writes.)
            }
        })) {
            start(base("connect_timeout=1000"));
            ConfigReloader reloader = ConfigReloadProbe.of(proxy);
            fault.left.set(1);
            var closes = apart(() -> {
                synchronized (lock) {
                    held.countDown();
                    TestSupport.eventually("logged", () -> logs.getCount() == 0);
                    reloader.close();
                }
                return true;
            });
            TestSupport.await(held, 30, TimeUnit.SECONDS);
            var asks = apart(() -> reloader.request().get());
            assertTrue(closes.get(10, TimeUnit.SECONDS));
            assertEquals(ConfigReloader.Outcome.REFUSED, asks.get(10, TimeUnit.SECONDS).outcome());
        }
    }

    /** What follows on a reload needs a lock that somebody has who waits for the next one, which cannot begin. */
    @Test
    void whatFollowsOnAReloadDoesNotHoldUpTheNextAnswer() throws Exception {
        Fault fault = new Fault();
        Object lock = new Object();
        CountDownLatch runs = new CountDownLatch(1);
        CountDownLatch asked = new CountDownLatch(1);
        try (AutoCloseable begins = ConfigReloadProbe.asAReloadBegins(fault::run);
                AutoCloseable prepared = ConfigReloadProbe.asItIsPrepared(() -> {
                    runs.countDown();
                    TestSupport.eventually("asked", () -> asked.getCount() == 0);
                })) {
            start(base("connect_timeout=1000"));
            change("connect_timeout=2000");
            var first = ConfigReloadProbe.of(proxy).request();
            TestSupport.await(runs, 30, TimeUnit.SECONDS);
            var second = ConfigReloadProbe.of(proxy).request();
            var followed = first.thenRun(() -> {
                synchronized (lock) {
                    // (As whoever notes the result.)
                }
            });
            fault.left.set(1);
            var waits = apart(() -> {
                synchronized (lock) {
                    asked.countDown();
                    return second.get(10, TimeUnit.SECONDS).outcome();
                }
            });
            assertEquals(ConfigReloader.Outcome.REFUSED, waits.get(30, TimeUnit.SECONDS));
            followed.get(30, TimeUnit.SECONDS);
        }
    }

    /** Runs {@code act} on a thread of its own. */
    private static <T> java.util.concurrent.Future<T> apart(java.util.concurrent.Callable<T> act) {
        var task = new java.util.concurrent.FutureTask<>(act);
        Thread.ofPlatform().daemon().start(task);
        return task;
    }

    /** However often it gave up, a reload is made again within a minute or so: after 64 looks. */
    @Test
    void thePauseHasAnEnd() throws Exception {
        List<Integer> pauses = new java.util.concurrent.CopyOnWriteArrayList<>();
        int[] looks = new int[1];
        long[] attempts = new long[1];
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(1);
                AutoCloseable prepared = ConfigReloadProbe.asItIsPrepared(() -> proxy.reload(b -> { }));
                AutoCloseable looked = ConfigReloadProbe.asItIsLookedAt(() -> {
                    if (ConfigReloadProbe.turns(proxy) > 0) return;
                    long now = ConfigReloadProbe.attempts(proxy);
                    if (now != attempts[0]) {
                        attempts[0] = now;
                        pauses.add(looks[0]);
                        looks[0] = 0;
                    }
                    looks[0]++;
                })) {
            start(base("connect_timeout=1000"), "--config-watch");
            change("connect_timeout=2000");
            TestSupport.eventually("ten attempts", () -> pauses.size() >= 10);
        }
        assertTrue(pauses.subList(1, 10).stream().allMatch(n -> n <= 66) && pauses.get(9) >= 64, pauses.toString());
    }

    /** A reload refused for a folder that everybody can change is made again once that folder is corrected, which touches no file. */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource({"links, true, 0755", "links, false, 0755", "real, true, 0755", "real, false, 0755",
        "real, true, 1777", "configuration, true, 0755", "configuration, false, 0755", "configuration, false, 1777"})
    void aFolderThatIsCorrectedIsSeen(String folder, boolean asked, String mode) throws Exception {
        for (String f : List.of("links", "real", "configuration")) Files.createDirectory(dir.resolve(f));
        Path real = dir.resolve("real/users.txt");
        logins = dir.resolve("links/users.txt");
        config = dir.resolve("configuration/proxy.properties");
        write(real, "alice:s3cret-a");
        Files.createSymbolicLink(logins, real);
        write(config, "connect_timeout=1000", "proxy_auth_file=" + logins);
        Path at = dir.resolve(folder);
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(20)) {
            proxy = Launcher.start(new String[] {"--port", "0", "--config", config.toString()}, new PrintStream(new ByteArrayOutputStream()));
            closing.add(proxy::abort);
            if (!asked) ConfigReloadProbe.of(proxy).watch();
            Files.setAttribute(at, "unix:mode", 0777);
            write(real, "bob:s3cret-b");
            if (asked) reload();
            TestSupport.eventually("refused", () -> ConfigReloadProbe.of(proxy).last() != null && ConfigReloadProbe.turns(proxy) == 0
                    && ConfigReloadProbe.of(proxy).last().outcome() == ConfigReloader.Outcome.REFUSED);
            assertEquals(login("alice", "s3cret-a"), ReloadProbe.authenticator(proxy));
            if (asked) ConfigReloadProbe.of(proxy).watch();
            Files.setAttribute(at, "unix:mode", Integer.parseInt(mode, 8));
            TestSupport.eventually("taken", () -> login("bob", "s3cret-b").equals(ReloadProbe.authenticator(proxy)));
        }
    }

    /** The start reads what it has looked at or nothing: where a link to a folder leads by then, nobody has looked. */
    @ParameterizedTest
    @ValueSource(strings = {"users.txt", "proxy.properties"})
    void aStartThatCannotLookAtAFileFails(String name) throws Exception {
        Path now = dir.resolve("now");
        logins = now.resolve("users.txt");
        config = now.resolve("proxy.properties");
        for (String f : List.of("a", "b")) {
            Files.createDirectory(dir.resolve(f));
            write(dir.resolve(f).resolve("users.txt"), f + ":s3cret-" + f);
            write(dir.resolve(f).resolve("proxy.properties"), "connect_timeout=1000", "proxy_auth_file=" + logins);
        }
        Files.createSymbolicLink(now, dir.resolve("a"));
        AtomicInteger replaced = new AtomicInteger();
        try (AutoCloseable found = ConfigReloadProbe.asItIsFound(name, f -> {
            Files.delete(now);
            Files.createSymbolicLink(now, dir.resolve("b"));
            Files.delete(dir.resolve("a").resolve(f));
            replaced.incrementAndGet();
        })) {
            Exception e = assertThrows(Exception.class, () -> {
                proxy = Launcher.start(new String[] {"--port", "0", "--config", config.toString()}, new PrintStream(new ByteArrayOutputStream()));
                closing.add(proxy::abort);
            });
            assertTrue(e.toString().contains(name), e.toString());
        }
        assertEquals(1, replaced.get());
    }

    /** A pipe has nothing to look at, and is read as it is; but not what somebody puts in its place meanwhile. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void loginsComeFromAPipe(boolean replaced) throws Exception {
        logins = dir.resolve("users.txt");
        config = dir.resolve("proxy.properties");
        write(config, "connect_timeout=1000", "proxy_auth_file=" + logins);
        assertEquals(0, new ProcessBuilder("mkfifo", logins.toString()).inheritIO().start().waitFor());
        java.util.concurrent.CompletableFuture<Void> written = java.util.concurrent.CompletableFuture.runAsync(() -> {
            // (Opened once the proxy has opened it.)
            try (java.io.OutputStream out = Files.newOutputStream(logins, java.nio.file.StandardOpenOption.WRITE)) {
                if (replaced) {
                    Files.delete(logins);
                    write(logins, "bob:s3cret-b");
                }
                out.write("alice:s3cret-a\n".getBytes(StandardCharsets.UTF_8));
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        });
        org.junit.jupiter.api.function.Executable start = () -> {
            proxy = Launcher.start(new String[] {"--port", "0", "--config", config.toString()}, new PrintStream(new ByteArrayOutputStream()));
            closing.add(proxy::abort);
        };
        if (replaced) {
            assertTrue(assertThrows(IllegalArgumentException.class, start).getMessage().contains("was replaced as it was read"));
        } else {
            org.junit.jupiter.api.Assertions.assertDoesNotThrow(start);
            assertEquals(login("alice", "s3cret-a"), ReloadProbe.authenticator(proxy));
        }
        written.get(20, java.util.concurrent.TimeUnit.SECONDS);
    }

    /** A shell keeps a long here-document in a file that it has deleted already, a short one perhaps in a pipe ({@code --config} takes none). */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void theFilesAreHereDocuments(boolean shortLogins) throws Exception {
        assumeTrue(Files.isExecutable(Path.of("/bin/bash")) && Files.exists(Path.of("/dev/fd")), "has no bash");
        String more = "# sixty characters, so that it is too much for a pipe .......\n".repeat(3000);
        Path script = dir.resolve("start.sh");
        Files.writeString(script, "exec 4<<'LOGINS' <<'CONFIG'\nalice:s3cret-a\n" + (shortLogins ? "" : more) + "LOGINS\n"
                + "proxy_auth_file=/dev/fd/4\nport=0\n" + more + "CONFIG\n"
                + (System.getProperty("os.name").equals("Linux") ? "stat -L -c 'links %h' /dev/stdin /dev/fd/4\n" : "")
                + "exec \"$@\" --config /dev/stdin\n");
        Process p = new ProcessBuilder("/bin/bash", script.toString(), Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-cp", System.getProperty("java.class.path"), "org.microproxy.Launcher").redirectErrorStream(true).start();
        closing.add(p::destroyForcibly);
        StringBuilder said = new StringBuilder();
        int port = 0;
        try (java.io.BufferedReader out = p.inputReader()) {
            for (String line; port == 0 && (line = out.readLine()) != null; ) {
                said.append(line).append('\n');
                if (line.startsWith("MicroProxy listening on ")) port = Integer.parseInt(line.substring(line.lastIndexOf(':') + 1));
            }
            assertTrue(port != 0, said.toString());
            if (System.getProperty("os.name").equals("Linux")) {
                assertTrue(said.toString().startsWith(shortLogins ? "links 0\n" : "links 0\nlinks 0\n"), said.toString());
            }
            java.net.InetSocketAddress at = new java.net.InetSocketAddress(java.net.InetAddress.getLoopbackAddress(), port);
            String none = "OPTIONS * HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n";
            assertTrue(TestSupport.rawExchange(at, none + "\r\n").startsWith("HTTP/1.1 407"));
            String alice = java.util.Base64.getEncoder().encodeToString("alice:s3cret-a".getBytes(StandardCharsets.UTF_8));
            String answer = TestSupport.rawExchange(at, none + "Proxy-Authorization: Basic " + alice + "\r\n\r\n");
            assertTrue(answer.startsWith("HTTP/1.1 ") && !answer.startsWith("HTTP/1.1 407"), answer);
        }
    }

    /** Of a file with logins nothing is kept that has a password: not after the start, a reload, or one that is refused. */
    @Test
    void noPasswordIsInTheMemoryOnceItIsRead() throws Exception {
        Secret first = new Secret();
        Secret second = new Secret();
        Secret third = new Secret();
        Secret held = new Secret();
        start(base("connect_timeout=1000"));
        proxy.abort();
        first.writeTo(logins, "");
        proxy = Launcher.start(new String[] {"--port", "0", "--config", config.toString()}, new PrintStream(new ByteArrayOutputStream()));
        closing.add(proxy::abort);
        byte[] plain = held.plain();
        assertEquals(List.of(false, true), Secret.inMemory(dir, first, held), "after the start");
        java.util.Arrays.fill(plain, (byte) 0);
        second.writeTo(logins, "");
        assertEquals(ConfigReloader.Outcome.APPLIED, reload().outcome());
        assertEquals(List.of(false, false, false), Secret.inMemory(dir, first, second, held), "after a reload");
        third.writeTo(logins, "no login\n");
        assertEquals(ConfigReloader.Outcome.REFUSED, reload().outcome());
        assertEquals(List.of(false, false, false), Secret.inMemory(dir, first, second, third), "after a refusal");
        third.writeTo(logins, "");
        change("connect_timeout=x");
        assertEquals(ConfigReloader.Outcome.REFUSED, reload().outcome());
        assertEquals(List.of(false, false, false), Secret.inMemory(dir, first, second, third), "after another");
    }

    /** At the start the file with the logins is read where it was looked at, or not at all: it is not looked for again. */
    @Test
    void loginsThatCannotBeReadStopTheStart() throws Exception {
        try (AutoCloseable fails = ConfigReloadProbe.failsToRead("users.txt")) {
            Exception e = org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class, () -> start(base()));
            assertTrue(e.getMessage().startsWith("cannot read " + logins) && e.getMessage().contains("for a test"), e.getMessage());
        }
    }

    /** Nor does a flag's. */
    @Test
    void aFlagsLoginsThatCannotBeReadStopTheStart() throws Exception {
        try (AutoCloseable fails = ConfigReloadProbe.failsToRead("flags.txt")) {
            Path flags = dir.resolve("flags.txt");
            write(flags, "alice:s3cret-a");
            Exception e = org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                    () -> start(base(), "--proxy-auth-file", flags.toString()));
            assertTrue(e.getMessage().startsWith("cannot read " + flags), e.getMessage());
        }
    }

    /** A file that an attempt got to for the first time has the pause begin again too, as it changes. */
    @Test
    void aNewFileThatChangesDoesNotWaitForAnOldPause() throws Exception {
        Path other = dir.resolve("other.txt");
        write(other, "bob:s3cret-b");
        AtomicInteger reads = new AtomicInteger();
        AtomicInteger looks = new AtomicInteger();
        AtomicInteger changed = new AtomicInteger();
        AtomicInteger taken = new AtomicInteger();
        java.util.concurrent.atomic.AtomicBoolean fails = new java.util.concurrent.atomic.AtomicBoolean();
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(5)) {
            start(base(), "--config-watch");
            try (AutoCloseable read = ConfigReloadProbe.asAReloadReads(name -> {
                // (Seven times: the next attempts would come after 64 looks.)
                if (name.equals("proxy.properties") && reads.incrementAndGet() <= 7) throw new IOException("for a test");
                if (name.equals("other.txt") && !fails.getAndSet(true)) throw new IOException("for a test");
            }); AutoCloseable looked = ConfigReloadProbe.asItIsLookedAt(() -> {
                int n = looks.incrementAndGet();
                if (ConfigReloadProbe.turns(proxy) > 0) return;
                if (fails.get() && changed.compareAndSet(0, n)) {
                    try {
                        write(other, "cid:s3cret-c");
                    } catch (IOException e) {
                        throw new java.io.UncheckedIOException(e);
                    }
                }
                if (login("cid", "s3cret-c").equals(ReloadProbe.authenticator(proxy))) taken.compareAndSet(0, n);
            })) {
                write(config, base().stream().map(l -> l.startsWith("proxy_auth_file=") ? "proxy_auth_file=" + other : l).toArray(String[]::new));
                TestSupport.eventually("taken", () -> taken.get() > 0);
            }
            // (Fewer than the pause has, however long a reload takes: many looks may pass by one that runs.)
            assertEquals(9, ConfigReloadProbe.attempts(proxy));
            assertTrue(taken.get() - changed.get() < 40, taken.get() - changed.get() + " looks");
        }
    }

    /** A file that the proxy may not read is not tried again, which would gain nothing, until somebody allows it. */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource({"real/users.txt, 0600", "real, 0755", "links, 0755", "configuration/proxy.properties, 0644",
        "configuration, 0755"})
    void whatMayNotBeReadIsReadOnceItMay(String what, String mode) throws Exception {
        for (String f : List.of("links", "real", "configuration")) Files.createDirectory(dir.resolve(f));
        Path real = dir.resolve("real/users.txt");
        logins = dir.resolve("links/users.txt");
        config = dir.resolve("configuration/proxy.properties");
        write(real, "alice:s3cret-a");
        Files.createSymbolicLink(logins, real);
        write(config, "connect_timeout=1000", "proxy_auth_file=" + logins);
        Path at = dir.resolve(what);
        AtomicInteger idle = new AtomicInteger();
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(5)) {
            proxy = Launcher.start(new String[] {"--port", "0", "--config", config.toString(), "--config-watch"},
                    new PrintStream(new ByteArrayOutputStream()));
            closing.add(proxy::abort);
            java.util.concurrent.atomic.AtomicLong attempts = new java.util.concurrent.atomic.AtomicLong();
            write(real, "bob:s3cret-b");
            Files.setAttribute(at, "unix:mode", 0);
            org.junit.jupiter.api.Assumptions.assumeFalse(Files.isReadable(at), "may read everything");
            try (AutoCloseable looked = ConfigReloadProbe.asItIsLookedAt(() -> {
                if (ConfigReloadProbe.attempts(proxy) > 0 && ConfigReloadProbe.turns(proxy) == 0 && idle.incrementAndGet() == 30) {
                    attempts.set(ConfigReloadProbe.attempts(proxy));
                }
            })) {
                TestSupport.eventually("many looks", () -> attempts.get() > 0);
            } finally {
                Files.setAttribute(at, "unix:mode", Integer.parseInt(mode, 8));
            }
            // (One more if it came between the two changes.)
            assertTrue(attempts.get() <= 2, attempts + " attempts");
            TestSupport.eventually("taken", () -> login("bob", "s3cret-b").equals(ReloadProbe.authenticator(proxy)));
        }
    }

    /** If it may not be read for a moment only, that is not seen: it is tried again. */
    @ParameterizedTest
    @ValueSource(strings = {"real", "configuration"})
    void whatMayNotBeReadForAMomentIsReadAgain(String folder) throws Exception {
        for (String f : List.of("real", "configuration")) Files.createDirectory(dir.resolve(f));
        logins = dir.resolve("real/users.txt");
        config = dir.resolve("configuration/proxy.properties");
        write(logins, "alice:s3cret-a");
        write(config, "connect_timeout=1000", "proxy_auth_file=" + logins);
        Path at = dir.resolve(folder);
        AtomicInteger denied = new AtomicInteger();
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(5)) {
            proxy = Launcher.start(new String[] {"--port", "0", "--config", config.toString(), "--config-watch"},
                    new PrintStream(new ByteArrayOutputStream()));
            closing.add(proxy::abort);
            try (AutoCloseable read = ConfigReloadProbe.asAReloadReads(name -> {
                if (name.equals(folder.equals("real") ? "users.txt" : "proxy.properties") && denied.getAndIncrement() == 0) {
                    throw new java.nio.file.AccessDeniedException(name);
                }
            })) {
                write(logins, "bob:s3cret-b");
                TestSupport.eventually("taken", () -> login("bob", "s3cret-b").equals(ReloadProbe.authenticator(proxy)));
            }
            assertEquals(2, ConfigReloadProbe.attempts(proxy));
        }
    }
}
