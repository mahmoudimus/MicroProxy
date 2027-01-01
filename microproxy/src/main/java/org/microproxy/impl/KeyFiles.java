package org.microproxy.impl;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;

/**
 * Files with private keys: written so that only their owner can read them, from the first byte on, and judged before
 * their key is used. A key store's password does not replace this: the interception CA's default one is public.
 */
public final class KeyFiles {
    private static final System.Logger LOG = System.getLogger(KeyFiles.class.getName());

    private KeyFiles() {}

    /** Writes {@code content} to {@code file}, for the owner only, replacing what is there whole or not at all. */
    public static void writeSecret(Path file, byte[] content) throws IOException {
        replace(file, content, "rw-------");
    }

    /**
     * The same for what others may read but not change, such as a certificate to trust. A file that has the content and
     * is out of other users' hands stays, so that it can be on a read-only volume.
     */
    public static void writePublic(Path file, byte[] content) throws IOException {
        boolean right = Files.isRegularFile(file) && Arrays.equals(Files.readAllBytes(file), content) && ours(file);
        if (right && !writableByOthers(file)) return;
        try {
            replace(file, content, "rw-r--r--");
        } catch (IOException e) {
            if (!right) throw e;
            LOG.log(System.Logger.Level.WARNING, file.toAbsolutePath() + " is right, but others may be able to change it, and"
                    + " its mode cannot be corrected: " + e);
        }
    }

    private static void replace(Path file, byte[] content, String mode) throws IOException {
        Path parent = file.toAbsolutePath().getParent();
        Files.createDirectories(parent);
        boolean posix = Files.getFileAttributeView(parent, PosixFileAttributeView.class) != null;
        // Created with its mode: a chmod afterwards would leave a moment to open it. A new name, which nobody can have
        // put there, and a rename, which follows no link and changes no file of somebody else's.
        Path temp = Files.createTempFile(parent, "." + file.getFileName(), ".tmp",
                posix ? new FileAttribute<?>[] {PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(mode))}
                        : new FileAttribute<?>[0]);
        try {
            Files.write(temp, content);
            try {
                Files.move(temp, file, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    /**
     * What is wrong with who can read or change a file with a private key, with what to do about it, or null. It must
     * belong to the user the proxy runs as, or to root, and only they may have access; a file of root's may be readable
     * by its group, as the secrets are that Kubernetes mounts for a pod's {@code fsGroup}. ACLs are not judged.
     */
    public static String problem(Path file) throws IOException {
        PosixFileAttributeView view = Files.getFileAttributeView(file, PosixFileAttributeView.class);
        if (view == null) return null; // see warnIfExposed
        PosixFileAttributes attributes = view.readAttributes();
        if (!ours(file, attributes.owner())) {
            return file.toAbsolutePath() + " belongs to " + attributes.owner().getName() + ", not to the user the proxy runs"
                    + " as, and its owner may know or change the key: use a file of your own (in a container, run as the"
                    + " file's owner or use a named volume)";
        }
        boolean roots = isRoots(file);
        Set<PosixFilePermission> mode = attributes.permissions();
        boolean exposed = mode.contains(PosixFilePermission.OTHERS_READ) || mode.contains(PosixFilePermission.OTHERS_WRITE)
                || mode.contains(PosixFilePermission.GROUP_WRITE) || mode.contains(PosixFilePermission.GROUP_READ) && !roots;
        if (!exposed) return null;
        return file.toAbsolutePath() + " has a private key and its mode is " + PosixFilePermissions.toString(mode)
                + ", so other users of this machine can get at it: chmod 600 it, and replace the key if the machine is"
                + " shared" + (roots ? "; a Kubernetes secret needs defaultMode: 0440 and the pod's fsGroup" : "");
    }

    /**
     * Logs a warning when other users can replace the files of a key's folder. They could then swap the key's file after
     * it was judged and before it is read. The sticky bit, as in {@code /tmp}, keeps them from that.
     */
    public static void warnIfFolderOpen(Path file) {
        Path folder = file.toAbsolutePath().getParent();
        try {
            if (openToAll(folder)) {
                LOG.log(System.Logger.Level.WARNING, "every user of this machine can replace the files in " + folder
                        + ", which has a private key: chmod o-w it, or keep the key elsewhere");
            }
        } catch (IOException | UnsupportedOperationException | IllegalArgumentException e) {
            LOG.log(System.Logger.Level.WARNING, "cannot tell who can change the files in " + folder + ": " + e.getMessage());
        }
    }

    /** Whether every user can replace the files of a folder. */
    private static boolean openToAll(Path folder) throws IOException {
        if (Files.getFileAttributeView(folder, PosixFileAttributeView.class) == null) return false;
        boolean sticky = Files.getAttribute(folder, "unix:mode") instanceof Integer mode && (mode & 01000) != 0;
        return Files.getPosixFilePermissions(folder).contains(PosixFilePermission.OTHERS_WRITE) && !sticky;
    }

    /**
     * Whether every user of this machine can change a file, or put another in its place, with what to do about it; or
     * null. For files that are read again while the proxy runs: who changes one changes the proxy, without a restart. The
     * file a link leads to is judged, and both folders.
     */
    public static String changeableByAll(Path file) throws IOException {
        return changeableByAll(file, file.toRealPath());
    }

    /** {@link #changeableByAll(Path)}, where {@code real} is the file that {@code file} led to: that is judged, wherever it leads now. */
    static String changeableByAll(Path file, Path real) throws IOException {
        if (Files.getFileAttributeView(real, PosixFileAttributeView.class) == null) return null;
        if (Files.getPosixFilePermissions(real, LinkOption.NOFOLLOW_LINKS).contains(PosixFilePermission.OTHERS_WRITE)) {
            return "every user of this machine can change " + file.toAbsolutePath() + ": chmod o-w it";
        }
        for (Path at : List.of(file.toAbsolutePath(), real)) {
            Path folder = at.getParent();
            if (folder != null && openToAll(folder)) {
                return "every user of this machine can replace " + file.toAbsolutePath() + ": chmod o-w " + folder;
            }
        }
        return null;
    }

    /**
     * Logs a warning about a file that decides whom the proxy lets in, when others than the user it runs as and root can
     * change it.
     */
    public static void warnIfOthersDecide(Path file) {
        try {
            if (ours(file) && !writableByOthers(file)) return;
            LOG.log(System.Logger.Level.WARNING, "others than the user the proxy runs as can change " + file.toAbsolutePath()
                    + ", and with it who is let in: use a file of that user's or of root's, and chmod go-w it");
        } catch (IOException e) {
            LOG.log(System.Logger.Level.WARNING, "cannot tell who can change " + file.toAbsolutePath() + ": " + e.getMessage());
        }
    }

    /** A folder that {@link #othersCanChange} does not judge, nor those it is in, with {@link Tls#TEST_HOOKS}. */
    static volatile Path goodForTests;

    /**
     * What lets others than the user the proxy runs as and root change a file, or put another in its place; null for
     * nothing. As ssh has it, the file and every folder on its real path belong to one of the two, and nobody else may
     * write them. A mode counts for nothing on a file system that is mounted read-only, as Kubernetes mounts a ConfigMap,
     * in a folder that all may write.
     *
     * @param real the file, by its {@linkplain Path#toRealPath real path}
     * @param judged files and folders that are known to be good; takes those that are found so
     */
    static String othersCanChange(Path real, Set<Path> judged) throws IOException {
        List<Path> good = new ArrayList<>();
        for (Path at = real; at != null && !judged.contains(at); at = at.getParent()) {
            if (Tls.TEST_HOOKS && at.equals(goodForTests)) break;
            if (Files.getFileAttributeView(at, PosixFileAttributeView.class) == null) {
                return "its file system does not say who owns a file and who may write it";
            }
            if (!ours(at)) return at + " belongs to another user than the one the proxy runs as, or root";
            if (writableByOthers(at) && !readOnly(at)) return "others than its owner can write " + at + ": chmod go-w it";
            good.add(at);
        }
        judged.addAll(good);
        return null;
    }

    /** Whether every user of this machine can read {@code file}, if its file system says so. */
    static boolean everybodyReads(Path file) throws IOException {
        return Files.getFileAttributeView(file, PosixFileAttributeView.class) != null
                && Files.getPosixFilePermissions(file).contains(PosixFilePermission.OTHERS_READ);
    }

    private static boolean readOnly(Path path) throws IOException {
        return Files.getFileStore(path).isReadOnly() && !Files.isWritable(path);
    }

    /** Logs a warning about a private key's file that others can read or change, or whose access cannot be judged. */
    public static void warnIfExposed(Path file) {
        try {
            String problem = problem(file);
            if (problem == null && Files.getFileAttributeView(file, PosixFileAttributeView.class) == null) {
                problem = file.toAbsolutePath() + " has a private key: make sure that only your user can read it, which"
                        + " cannot be checked on this file system";
            }
            if (problem != null) LOG.log(System.Logger.Level.WARNING, problem);
        } catch (IOException e) {
            LOG.log(System.Logger.Level.WARNING, "cannot tell who can read " + file.toAbsolutePath() + ": " + e.getMessage());
        }
    }

    /** Whether a file, and the link that leads to it, belong to the user the proxy runs as or to root. */
    private static boolean ours(Path file) throws IOException {
        if (Files.getFileAttributeView(file, PosixFileAttributeView.class) == null) return true;
        return ours(file, Files.getOwner(file))
                && ours(file, Files.getOwner(file, LinkOption.NOFOLLOW_LINKS), LinkOption.NOFOLLOW_LINKS);
    }

    private static boolean ours(Path file, UserPrincipal owner, LinkOption... options) throws IOException {
        if (isRoots(file, options)) return true;
        Path status = Path.of("/proc/self/status");
        if (Files.isReadable(status)) {
            // By number, as a container's user often has no name
            return Integer.valueOf(effectiveUid(Files.readAllLines(status, StandardCharsets.ISO_8859_1))).equals(uid(file, options));
        }
        try {
            return owner.equals(file.getFileSystem().getUserPrincipalLookupService()
                    .lookupPrincipalByName(System.getProperty("user.name")));
        } catch (FileSystemException | UnsupportedOperationException e) {
            throw new IOException("cannot tell which user the proxy runs as", e);
        }
    }

    /**
     * The effective user in the lines of Linux's {@code /proc/self/status}: the second number of {@code Uid:}. (Not a
     * file's owner under {@code /proc/self}: that is root for a process that must not be dumped, as one whose java command
     * has a capability.)
     */
    static int effectiveUid(List<String> status) throws IOException {
        for (String line : status) {
            if (!line.startsWith("Uid:")) continue;
            String[] ids = line.substring(4).strip().split("\\s+");
            try {
                if (ids.length == 4) return Integer.parseUnsignedInt(ids[1]);
            } catch (NumberFormatException e) {
                break;
            }
        }
        throw new IOException("cannot tell which user the proxy runs as from /proc/self/status");
    }

    private static boolean writableByOthers(Path file) throws IOException {
        if (Files.getFileAttributeView(file, PosixFileAttributeView.class) == null) return false;
        Set<PosixFilePermission> mode = Files.getPosixFilePermissions(file);
        return mode.contains(PosixFilePermission.GROUP_WRITE) || mode.contains(PosixFilePermission.OTHERS_WRITE);
    }

    private static boolean isRoots(Path file, LinkOption... options) throws IOException {
        return Integer.valueOf(0).equals(uid(file, options));
    }

    private static Object uid(Path file, LinkOption... options) throws IOException {
        try {
            return Files.getAttribute(file, "unix:uid", options);
        } catch (UnsupportedOperationException | IllegalArgumentException e) {
            return null;
        }
    }
}
