package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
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
        proxy = Launcher.start(args.toArray(String[]::new), new PrintStream(new ByteArrayOutputStream()));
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
}
