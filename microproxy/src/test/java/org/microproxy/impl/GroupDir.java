package org.microproxy.impl;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

/**
 * A folder with files of groups, for tests: those of its user, whom nobody else can write, whatever the umask; what it is in
 * is not judged. Java counts as 25 meanwhile.
 */
public final class GroupDir implements AutoCloseable {

    public final Path dir;

    public GroupDir(Path temp) throws IOException {
        dir = temp.toRealPath();
        KeyFiles.goodForTests = dir;
        GroupRules.javaForTests = 25;
    }

    public Path write(String name, String text) throws IOException {
        Path file = dir.resolve(name);
        Files.createDirectories(file.getParent());
        for (Path p = file.getParent(); !p.equals(dir); p = p.getParent()) mode(p, "rwxr-xr-x");
        Files.writeString(file, text);
        return mode(file, name.endsWith(".logins") ? "rw-------" : "rw-r--r--");
    }

    /** As {@link #write}, in one step: whoever looks at the file meanwhile sees the old one or the new one, and none that is empty. */
    public Path replace(String name, String text) throws IOException {
        Path next = write(name + ".next", text);
        mode(next, name.endsWith(".logins") ? "rw-------" : "rw-r--r--");
        return Files.move(next, dir.resolve(name), java.nio.file.StandardCopyOption.ATOMIC_MOVE);
    }

    public static Path mode(Path file, String mode) throws IOException {
        return Files.setPosixFilePermissions(file, PosixFilePermissions.fromString(mode));
    }

    /** Has all files on the real path judged, as without a test. */
    public static void judgeAll() {
        KeyFiles.goodForTests = null;
    }

    @Override
    public void close() {
        KeyFiles.goodForTests = null;
        GroupRules.javaForTests = 0;
        GroupRules.anySettingsForTests = false;
        GroupAnswers.withinForTests = 0;
        GroupConnections.everyNanos = 2_000_000_000L;
        GroupConnections.silenceNanos = 10_000_000_000L;
        GroupFiles.filesRead = null;
        GroupFiles.fileRead = null;
        GroupFiles.pauseNanos = 100_000_000;
        ConfigReloader.lookedAt = null;
        GroupRules.configurationRead = null;
    }
}
