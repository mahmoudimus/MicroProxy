package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.HttpProxyServer;
import org.microproxy.LauncherProbe;

/**
 * However files, links and permissions change while the watcher looks at them and reloads read them: once all stand still,
 * the settings in use are those of a proxy that starts with these files, or the last valid ones if they are not valid, and the
 * watcher rests. The changes are random, by seeds that a failure names; {@code -Dmodel.seed=<n>} runs that one alone,
 * {@code -Dmodel.seeds=<n>} so many.
 */
abstract class ReloadModel {

    private static final List<String> USERS = List.of("ann", "bob", "cid");
    /** Longer than the watcher's longest pause. */
    private static final int REST = 140;

    @TempDir
    Path temp;

    // One run's.
    Path dir;
    HttpProxyServer server;
    Random random;
    final StringBuilder log = new StringBuilder();
    private int left;
    /** The kinds of changes there are: with a few only, one is often the other's undoing. */
    private List<Integer> kinds;
    /** What ends a change that is there for a moment only, at the next place where there may be one; null for none. */
    private Undo undo;
    /** A link that leads elsewhere for a moment, once a reload has looked at it: its name, and where to; null for none. */
    private String[] moment;
    /** How many looks at it come before that: a reload looks at what is in use first. */
    private int before;
    /** A link that somebody has lead elsewhere, asks for a reload, and has lead back; null for none. */
    private String asked;
    /** What the folder of each run is called, before its seed. */
    private String folder = "s";
    /** Whether the next read of a file fails. */
    private boolean fails;
    /** Which read of the start fails, from 0; less for none. */
    private int failsAt = -1;
    /** The settings in use as the last reload that took any ended. */
    String taken;
    /** One in how many looks, reads and so on has a change. */
    private int often;

    /** Writes the files that the proxy starts with, one of them {@code config.properties}. */
    abstract void begin() throws Exception;

    /** How many kinds of changes there are. */
    abstract int kinds();

    abstract void change(int kind) throws IOException;

    /** What the settings in use are, as far as the changes reach them. */
    abstract String inUse();

    /** What they are to be by the files as they are now; null if the files are not valid. */
    abstract String valid();

    private interface Undo {
        void run() throws IOException;
    }

    /** What is another than it should be, once all is still; null for nothing. */
    String wrong() {
        ConfigReloader.Result last = ConfigReloadProbe.of(server).last();
        boolean refused = last != null && last.outcome() == ConfigReloader.Outcome.REFUSED;
        String should = valid();
        if (should == null && !refused) return "the files are not valid, and not refused";
        if (should == null) should = taken;
        return should.equals(inUse()) ? refused && valid() != null ? "refused, though in use" : null
                : "in use: " + inUse() + "; not " + should;
    }

    private void note() {
        ConfigReloader.Result last = ConfigReloadProbe.of(server).last();
        if (last == null || last.outcome() != ConfigReloader.Outcome.REFUSED || last.reloaded() != null) taken = inUse();
    }

    /** Has more places call {@link #maybe}. */
    void hooks() {}

    /** Has them call nothing more. */
    void noHooks() {}

    /** A link that a start reads through, which {@link #linkForAMoment} can lead elsewhere. */
    abstract String link();

    /** How many files a start reads. */
    int reads() {
        return 2;
    }

    /** What {@link #begin} opened ends. */
    void end() {}

    @AfterEach
    void stop() throws InterruptedException {
        still();
        ConfigReloader.lookMillis = 1000;
        if (server != null) stopped();
        end();
    }

    private void still() {
        ConfigReloader.looked = null;
        ConfigReloader.fileRead = null;
        ConfigReloader.loginsRead = null;
        ConfigReloader.lookedAt = null;
        ConfigReloader.opened = null;
        noHooks();
    }

    private void stopped() throws InterruptedException {
        ConfigReloader reloader = ConfigReloadProbe.of(server);
        server.abort();
        // (A reload that runs would call the next one's hooks.)
        while (reloader.turns() > 0) Thread.onSpinWait();
        // (So would a watcher in the middle of a look.)
        for (Thread t : Thread.getAllStackTraces().keySet()) if (t.getName().equals("microproxy-config-watch")) t.join();
        server = null;
    }

    @Test
    void theSettingsAreThoseOfTheFiles() throws Exception {
        Long one = Long.getLong("model.seed");
        run(one != null ? one : 1, one != null ? one : Integer.getInteger("model.seeds", 60));
    }

    /** The changes of a seed are the same each time, or naming it would help nobody. */
    @Test
    void aSeedIsOneSequence() throws Exception {
        int lines = 0;
        for (int seed = 1; seed <= 10; seed++) {
            String[] logs = new String[2];
            for (int i = 0; i < 2; i++) {
                // (Nor does it matter what the folder is called.)
                folder = List.of("s", "another-").get(i);
                run(seed, seed);
                logs[i] = log.toString();
            }
            assertEquals(logs[0], logs[1], "seed " + seed);
            lines += logs[0].lines().count();
        }
        assertTrue(lines > 20, lines + " lines");
    }

    private void run(long from, long to) throws Exception {
        List<Long> failed = new java.util.ArrayList<>();
        AssertionError first = null;
        for (long seed = from; seed <= to; seed++) {
            random = new Random(seed);
            left = 1 + random.nextInt(12);
            often = 1 + random.nextInt(8);
            List<Integer> all = new java.util.ArrayList<>(java.util.stream.IntStream.range(0, kinds()).boxed().toList());
            java.util.Collections.shuffle(all, random);
            kinds = all.subList(0, 1 + random.nextInt(4));
            log.setLength(0);
            undo = null;
            moment = null;
            asked = null;
            fails = false;
            dir = Files.createDirectory(temp.toRealPath().resolve(folder + seed));
            ConfigReloader.lookMillis = 1;
            begin();
            // (Each step of the watcher, and the reload it asked for, by itself: a seed is one sequence.)
            ConfigReloader.lookedAt = f -> maybe(4, "looked at " + f.getFileName());
            ConfigReloader.opened = f -> {
                if (!failed()) return;
                throw new IOException("for a test");
            };
            server = started();
            ConfigReloader reloader = ConfigReloadProbe.of(server);
            CompletableFuture<Void> rests = new CompletableFuture<>();
            int[] resting = new int[1];
            ConfigReloader.Result[] last = new ConfigReloader.Result[1];
            ConfigReloader.loginsRead = () -> maybe(1, "read the logins");
            ConfigReloader.fileRead = () -> maybe(1, "read the configuration");
            hooks();
            note();
            ConfigReloader.looked = () -> {
                while (reloader.turns() > 0) Thread.onSpinWait();
                synchronized (this) {
                    note();
                    if (left > 0 || undo != null || asked != null) resting[0] = 0;
                    else if (reloader.last() != last[0]) resting[0] = 0;
                    else if (++resting[0] > REST) rests.complete(null);
                    last[0] = reloader.last();
                }
                maybe(1, "between looks");
                ask(reloader);
            };
            reloader.watch();
            String wrong = null;
            try {
                rests.get(20, TimeUnit.SECONDS);
            } catch (java.util.concurrent.TimeoutException e) {
                wrong = "the watcher does not rest";
            }
            still();
            if (wrong == null) wrong = wrong();
            if (wrong != null) {
                failed.add(seed);
                if (first == null) first = new AssertionError("seed " + seed + ": " + wrong + "\n" + log + reloader.last());
            }
            stopped();
            end();
        }
        if (first != null) throw new AssertionError("seeds " + failed + "; " + first.getMessage());
    }

    /** A proxy that starts with the files, while a link leads elsewhere for a moment or a read fails, or not. */
    private HttpProxyServer started() throws Exception {
        String[] args = {"--config", dir.resolve("config.properties").toString()};
        int after = left;
        left = 0; // (Other changes could make the files not valid.)
        try {
            if (random.nextInt(3) == 0) {
                linkForAMoment(link());
                before = 0;
            }
            failsAt = random.nextInt(3) == 0 ? random.nextInt(reads()) : -1;
            log.append(failsAt < 0 ? "" : " read " + failsAt + " fails").append("; the start\n");
            int from = log.length();
            try {
                return LauncherProbe.start(args, new PrintStream(new ByteArrayOutputStream()));
            } catch (IOException | IllegalArgumentException e) {
                if (log.indexOf("(the read fails)", from) < 0) throw e;
            }
            log.append("another start\n");
            return LauncherProbe.start(args, new PrintStream(new ByteArrayOutputStream()));
        } finally {
            failsAt = -1;
            left = after;
        }
    }

    /** Makes a change, or not. */
    final synchronized void maybe(int rarely, String when) {
        try {
            if (undo != null) {
                Undo now = undo;
                undo = null;
                log.append(when).append(": back: ");
                now.run();
                log.append('\n');
                return;
            }
            if (moment != null && when.equals("looked at " + moment[0]) && before-- == 0) {
                String name = moment[0];
                String was = Files.readSymbolicLink(dir.resolve(name)).toString();
                log.append(when).append(": ");
                link(name, moment[1]);
                log.append(" for a moment\n");
                moment = null;
                undo = () -> link(name, was);
                return;
            }
            if (left <= 0 || random.nextInt(rarely * often) != 0) return;
            left--;
            log.append(when).append(": ");
            change(kinds.get(random.nextInt(kinds.size())));
        } catch (java.nio.file.AccessDeniedException e) {
            log.append(" (not allowed)");
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        log.append('\n');
    }

    private static String other(String file) {
        int name = file.lastIndexOf('/') + 1;
        return file.substring(0, name) + (file.startsWith("a.", name) ? "b" : "a") + file.substring(name + 1);
    }

    /** (Not synchronized: the reload makes changes too.) */
    private void ask(ConfigReloader reloader) {
        String name = asked;
        if (name == null) return;
        asked = null;
        try {
            String was = Files.readSymbolicLink(dir.resolve(name)).toString();
            link(name, other(was));
            log.append(", and a reload is asked for\n");
            reloader.request().join();
            while (reloader.turns() > 0) Thread.onSpinWait();
            note();
            log.append("after that ");
            link(name, was);
            log.append('\n');
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private synchronized boolean failed() {
        boolean now = fails || failsAt >= 0 && failsAt-- == 0;
        fails = false;
        if (now) log.append("(the read fails)\n");
        return now;
    }

    // ---- changes ---------------------------------------------------------------------------------

    /** The next read of a file fails. */
    final void failOnce() {
        fails = true;
        log.append("a read fails");
    }

    /** Has somebody lead a link elsewhere, ask for a reload, and lead it back, before the watcher looks again. */
    final void askForAMoment(String name) {
        log.append("somebody is to have another ").append(name).append(" taken");
        asked = name;
        maybeTheLast();
    }

    /** Another change would have the files read again, and hide what came of this one. */
    private void maybeTheLast() {
        if (random.nextBoolean()) left = 0;
    }

    /** Has a link lead elsewhere from when a reload has looked at it until the next place where something may change. */
    final void linkForAMoment(String name) throws IOException {
        String to = other(Files.readSymbolicLink(dir.resolve(name)).toString());
        log.append(", and ").append(name).append(" is to lead to ").append(to).append(" for a moment");
        moment = new String[] {name, to};
        before = random.nextInt(2);
        maybeTheLast();
    }

    static boolean everybodyWrites(Path file) throws IOException {
        return Files.getPosixFilePermissions(file.toRealPath()).contains(java.nio.file.attribute.PosixFilePermission.OTHERS_WRITE);
    }

    /** Whether everybody can put another in its place, or in that of the one it leads to. */
    static boolean everybodyReplaces(Path file) throws IOException {
        for (Path folder : List.of(file.getParent(), file.toRealPath().getParent())) {
            int mode = (int) Files.getAttribute(folder, "unix:mode");
            if ((mode & 0002) != 0 && (mode & 01000) == 0) return true;
        }
        return false;
    }

    /** Has nobody read it, or its user again. */
    final void nobodys(String name) throws IOException {
        Path p = dir.resolve(name);
        if (!Files.exists(p)) return;
        boolean none = ((int) Files.getAttribute(p, "unix:mode") & 0777) == 0;
        String mode = !none ? "---------" : Files.isDirectory(p) ? "rwxr-xr-x" : name.endsWith(".logins") ? "rw-------" : "rw-r--r--";
        log.append("chmod ").append(mode).append(' ').append(name);
        mode(p, mode);
    }

    /** Has everybody put others into a folder, or only their own, or nobody again. */
    final void everybodysFolder(String name) throws IOException {
        int mode = List.of(0777, 01777, 0755).get(random.nextInt(3));
        log.append("chmod ").append(Integer.toOctalString(mode)).append(' ').append(name);
        Files.setAttribute(dir.resolve(name), "unix:mode", mode);
    }

    static void mode(Path file, String mode) throws IOException {
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString(mode));
    }

    /** Writes a file in place, or puts another in its place. */
    final void write(String name, String text) throws IOException {
        log.append(name).append(" = ").append(text.replace("\n", " | ").replace(dir.toString(), ""));
        Path file = dir.resolve(name);
        if (!Files.isDirectory(file.getParent())) {
            log.append(" (its folder is gone)");
            return;
        }
        if (random.nextBoolean()) {
            Files.writeString(file, text);
        } else {
            Path next = dir.resolve(name + ".next");
            Files.writeString(next, text);
            mode(next, name.endsWith(".logins") ? "rw-------" : "rw-r--r--");
            Files.move(next, file, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    final void link(String name, String to) throws IOException {
        log.append(name).append(" -> ").append(to);
        Path next = dir.resolve(name + ".next");
        Files.deleteIfExists(next);
        Files.createSymbolicLink(next, Path.of(to));
        Files.move(next, dir.resolve(name), StandardCopyOption.REPLACE_EXISTING);
    }

    /** Has everybody change it, or nobody again. */
    final void everybodys(String name) throws IOException {
        Path p = dir.resolve(name);
        if (!Files.exists(p)) return;
        boolean all = Files.getPosixFilePermissions(p).contains(java.nio.file.attribute.PosixFilePermission.OTHERS_WRITE);
        boolean folder = Files.isDirectory(p);
        String mode = all ? folder ? "rwxr-xr-x" : "rw-r--r--" : folder ? "rwxrwxrwx" : "rw-rw-rw-";
        log.append("chmod ").append(mode).append(' ').append(name);
        mode(p, mode);
    }

    /** Takes it away, or brings it back. */
    final void away(String name) throws IOException {
        Path p = dir.resolve(name);
        Path kept = dir.resolve(name + ".away");
        log.append(Files.exists(p) ? "away: " : "back: ").append(name);
        if (Files.exists(p)) {
            if (!Files.exists(kept)) Files.move(p, kept);
        } else if (Files.exists(kept)) {
            Files.move(kept, p);
        }
    }

    final String logins(String file) {
        // (Which of them have a login; the password says where it is from.)
        int who = 1 + random.nextInt(7);
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < USERS.size(); i++) if ((who >> i & 1) != 0) b.append(USERS.get(i)).append(":pw-").append(file).append('\n');
        return b.toString();
    }

    static String who(java.util.function.BiFunction<String, String, String> login) {
        return USERS.stream().flatMap(u -> java.util.stream.Stream.of("a", "b").map(f -> u + "/" + f + "=" + login.apply(u, "pw-" + f)))
                .collect(Collectors.joining(" "));
    }
}
