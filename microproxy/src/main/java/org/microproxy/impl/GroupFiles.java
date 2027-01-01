package org.microproxy.impl;

import java.io.IOException;
import java.io.InputStream;
import java.io.StringReader;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.microproxy.Group;
import org.microproxy.GroupSettings;
import org.microproxy.Groups;
import org.microproxy.extras.BasicCredentials;

/**
 * Reads groups from files: the operator's, which assigns names, servers and logins, and one for each group,
 * {@code <directory>/<group>/group.properties}, which says where its requests go. What a group's file says is not trusted:
 * it has few keys, and limits. Who can write any of them is trusted, and is the operator only ({@link KeyFiles#othersCanChange}).
 *
 * <p>Errors have keys, and the numbers of lines. They have no login, password or other secret, nor what another exception
 * says: that may have one. A server name or a server that two groups have is said, as nobody finds it otherwise.
 *
 * <p>Public for {@link Groups}; not an API.
 */
public final class GroupFiles {

    private static final System.Logger LOG = System.getLogger(GroupFiles.class.getName());

    static final String GROUP_FILE = "group.properties";
    private static final String ROUTE_KEY = "reverse_route.";
    private static final String CLUSTER_KEY = "reverse_cluster.";
    private static final Pattern GROUP_KEY = Pattern.compile("group\\.([^.]*)\\.(server_names|servers|login_file|state)");
    private static final Pattern LINE = Pattern.compile(" line (\\d{1,9}): ");

    private GroupFiles() {}

    /** What is wrong with a file, in words that have no value of it. */
    static final class Invalid extends IllegalArgumentException {
        private static final long serialVersionUID = 1;

        Invalid(String message) {
            super(message);
        }
    }

    /** The files went on changing as they were read: nothing is known of what they say. */
    static final class Changing extends IllegalArgumentException {
        private static final long serialVersionUID = 1;

        Changing() {
            super("the files of groups change as they are read: try again once they are written");
        }
    }

    /** What is read. */
    enum Part {
        /** All of it. */
        ALL,
        /**
         * The operator's file and the logins only, which takes no time that a group has a say in. Each group has what its
         * own file said before, as far as that goes with the operator's.
         */
        OPERATORS,
        /** The groups' own files. {@link ConfigReloader.Overtaken} if the others no longer say what they did before. */
        GROUPS
    }

    /** A second value for a key: {@link Properties} would keep the last, and drop the other without a word. */
    private static final class OnceEach extends Properties {
        private static final long serialVersionUID = 1;

        @Override
        public synchronized Object put(Object key, Object value) {
            if (containsKey(key)) throw new Invalid(named(key.toString()) + " is given twice");
            return super.put(key, value);
        }
    }

    /** How many times files that change as they are read are read again. */
    private static final int READS = 3;

    /** Set by tests: how long files that change as they are read are left alone. */
    static volatile long pauseNanos = 100_000_000;

    /** Run once all files are read, before they are looked at again, with {@link Tls#TEST_HOOKS}. */
    static volatile Runnable filesRead;

    /** Run once a file is read, with {@link Tls#TEST_HOOKS}. */
    static volatile java.util.function.Consumer<Path> fileRead;

    /**
     * Reads all of them, as somebody asks for it.
     *
     * @param file the operator's file
     * @param before the groups as this file had them last; null at the start
     * @return the groups
     * @throws IllegalArgumentException if the operator's file, or one with logins, cannot be read or is not valid
     */
    public static GroupTable load(Path file, GroupTable before) {
        return load(file, before, Part.ALL, true, new HashMap<>());
    }

    /**
     * Reads the operator's file, and those that it names, as they are at one moment.
     *
     * @param file the operator's file
     * @param before the groups as this file had them last; null at the start
     * @param part what is read
     * @param asked whether somebody says that the files are ready; else they only changed, and one that may be cut off is
     *     not taken
     * @param seen takes what each file and folder that was needed was like, a missing one too, however this ends
     * @return the groups; {@code before} if no file says anything else
     * @throws IllegalArgumentException if it, or a file with logins, cannot be read or is not valid
     */
    static GroupTable load(Path file, GroupTable before, Part part, boolean asked, Map<Path, ConfigReloader.Seen> seen) {
        Path main = file.toAbsolutePath();
        if (before != null && (before.files() == null || !before.files().main().equals(main))) {
            throw new IllegalArgumentException("the groups before were not read from this file");
        }
        Map<Path, ConfigReloader.Seen> others = Map.copyOf(seen);
        for (int i = 0; i < READS; i++) {
            // (Not what only an earlier try got to.)
            seen.clear();
            seen.putAll(others);
            Reading reading = new Reading(main, before, asked);
            GroupTable table = null;
            IllegalArgumentException wrong = null;
            try {
                reading.operators();
                if (part == Part.GROUPS && !reading.same()) throw new ConfigReloader.Overtaken();
                table = part == Part.OPERATORS ? reading.first() : reading.all(part);
            } catch (IllegalArgumentException e) {
                if (part == Part.GROUPS) throw new ConfigReloader.Overtaken(); // (it is the operator's: a group's is no exception)
                wrong = e; // (our own words)
            } finally {
                reading.looks.forEach((f, look) -> seen.put(f, new ConfigReloader.Seen(reading.unread.contains(f) ? ConfigReloader.UNREAD : look,
                        reading.own.contains(f) ? f : ConfigReloader.OPERATORS)));
            }
            Runnable hook = filesRead;
            if (Tls.TEST_HOOKS && hook != null) hook.run();
            if (!asBefore(reading.looks)) {
                // (What the operator says comes first, also at the last try.)
                if (part == Part.GROUPS && !asBefore(reading.operatorsLooks)) throw new ConfigReloader.Overtaken();
                java.util.concurrent.locks.LockSupport.parkNanos(pauseNanos);
                continue;
            }
            // (Not a path that is none: whoever took a URL for one would read its password here.)
            if (wrong != null) throw new Invalid("the file of groups" + (Files.exists(main) ? " " + main : "") + ": " + wrong.getMessage());
            for (String line : reading.said) LOG.log(System.Logger.Level.WARNING, line);
            return table;
        }
        throw new Changing();
    }

    /** Whether {@code files} are what they were, and so is who can change them. */
    private static boolean asBefore(Map<Path, Object> files) {
        Set<Path> judged = new HashSet<>();
        return files.entrySet().stream().allMatch(e -> e.getValue().equals(ConfigReloader.guarded(e.getKey(), judged)));
    }

    /** How often, as the groups' files are read, somebody looks whether the operator's have changed. */
    private static final long LOOK_NANOS = 100_000_000;

    /** One try at reading them all. */
    private static final class Reading {
        private final Path main;
        private final GroupTable before;
        private final boolean asked;
        /** What each file was like before it was read, and the folder with the groups' own. */
        private final Map<Path, Object> looks = new LinkedHashMap<>();
        /** Those of them that are a group's own. */
        private final Set<Path> own = new HashSet<>();
        /** A digest of what each says, or what is wrong with it. */
        private final Map<Path, String> digests = new HashMap<>();
        /** Those that could not be read, and may be another time. */
        private final Set<Path> unread = new HashSet<>();
        private final Set<Path> judged = new HashSet<>();
        private final List<String> said = new ArrayList<>();
        /** What each login file says: one that two groups have is read once. */
        private final Map<Path, BasicCredentials> users = new HashMap<>();
        private final Map<Group, GroupSettings> operators = new LinkedHashMap<>();
        private final Map<Group, BasicCredentials> logins = new LinkedHashMap<>();
        private Path directory;
        private Set<String> keys;
        /** What the operator's file and those with logins were like. */
        private Map<Path, Object> operatorsLooks;

        Reading(Path main, GroupTable before, boolean asked) {
            this.main = main;
            this.before = before;
            this.asked = asked;
        }

        /** @param properties whether a backslash at the end of a line has it go on */
        private String read(Path file, int max, boolean properties) {
            Object look = ConfigReloader.guarded(file, judged);
            looks.put(file, look);
            try {
                if (!Files.exists(file)) throw new Invalid("there is no such file");
                if (!Files.isRegularFile(file)) throw new Invalid("it is no file");
                String problem = ConfigReloader.problem(look);
                if (problem != null) throw new Invalid(problem);
                byte[] content;
                try (InputStream in = ConfigReloader.open(look)) {
                    content = in.readNBytes(max + 1);
                }
                if (content.length > max) throw new Invalid("it is larger than " + max + " bytes");
                String text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(content)).toString();
                digests.put(file, digest(content));
                java.util.function.Consumer<Path> hook = fileRead;
                if (Tls.TEST_HOOKS && hook != null) hook.accept(file);
                if (!asked && ConfigReloader.cut(text, properties) && (before == null || !digests.get(file).equals(before.files().digests().get(file)))) {
                    throw new Invalid(ConfigReloader.cutOff("it"));
                }
                return text;
            } catch (CharacterCodingException e) {
                throw new Invalid("it is not UTF-8");
            } catch (IOException e) {
                if (!ConfigReloader.denied(look, e)) unread.add(file);
                throw new Invalid("it cannot be read");
            }
        }

        /** Reads the operator's file and those with logins. */
        void operators() {
            Properties p = properties(read(main, ConfigReloader.MAX_BYTES, true));
            Map<Group, Map<String, String>> assigned = new TreeMap<>(java.util.Comparator.comparing(Group::name));
            Set<String> unknown = new TreeSet<>();
            for (String key : new TreeSet<>(p.stringPropertyNames())) {
                Matcher m = GROUP_KEY.matcher(key);
                if (m.matches()) {
                    Group group;
                    try {
                        group = new Group(m.group(1));
                    } catch (IllegalArgumentException e) {
                        throw new Invalid(GroupNames.shown(key) + ": " + e.getMessage());
                    }
                    assigned.computeIfAbsent(group, g -> new HashMap<>()).put(m.group(2), given(p, key));
                } else if (!key.equals("directory")) {
                    unknown.add(key);
                }
            }
            if (!unknown.isEmpty()) {
                throw new Invalid("there is no such key: " + GroupNames.shown(unknown) + " (there are directory, and server_names,"
                        + " servers, login_file and state of group.<name>.)");
            }
            if (assigned.isEmpty()) throw new Invalid("it has no group (group.<name>.server_names, for one)");
            if (!p.containsKey("directory")) throw new Invalid("directory is missing: the folder with the groups' own files");
            directory = path(given(p, "directory"), "directory");
            looks.put(directory, ConfigReloader.guarded(directory, judged));
            if (!ConfigReloader.isFolder(looks.get(directory))) throw new Invalid("directory is not a folder that can be read");
            if (!asked && before != null) {
                Set<String> gone = new TreeSet<>(before.files().keys());
                gone.removeAll(p.stringPropertyNames());
                if (!gone.isEmpty()) throw new Invalid(ConfigReloader.gone(gone));
            }

            assigned.forEach((group, its) -> {
                String prefix = "group." + group + ".";
                if (its.containsKey("login_file")) logins.put(group, logins(its.get("login_file"), prefix + "login_file"));
                operators.put(group, assigned(group, its, prefix));
            });

            keys = p.stringPropertyNames();
            operatorsLooks = new LinkedHashMap<>(looks);
        }

        /**
         * What the operator says now, for the time until the groups' files are read: each has what its own said before. If
         * that does not go with the operator's the group is sealed; but if its own file is another by now, and may go with
         * it, only the requests that do not are refused ({@link GroupNames#narrowed}).
         */
        GroupTable first() {
            if (same()) return before;
            List<GroupSettings> groups = new ArrayList<>();
            Map<Group, String> problems = new LinkedHashMap<>();
            Map<Group, GroupSettings> valid = new LinkedHashMap<>();
            Map<Path, Object> others = new HashMap<>();
            operators.forEach((group, its) -> {
                Path file = file(group);
                Object look = before.files().looks().get(file);
                boolean another = before.problems().containsKey(group) || !ConfigReloader.guarded(file, judged).equals(look);
                GroupSettings last = before.valid(group);
                GroupSettings kept = kept(last, its);
                if (before.problems().containsKey(group)) problems.put(group, before.problems().get(group));
                if (last != null) valid.put(group, last);
                if (kept != null) {
                    groups.add(kept);
                } else {
                    // (One that is sealed stays so until its file is read.)
                    boolean active = before.current(group).filter(g -> g.state() == GroupSettings.State.ACTIVE).isPresent();
                    groups.add(last == null || !another || !active ? sealed(its)
                            : its.toBuilder().destinations(last.destinations().orElse(null))
                                    .routes(last.routes().map(r -> GroupNames.narrowed(its, r)).orElse(null)).build());
                }
                // (Else what its file says counts as not known: it is read, and what it is for now ends, also if that says, or
                // has wrong, what it did before.)
                digests.put(file, kept == null ? "" : before.files().digests().getOrDefault(file, ""));
                if (look != null) others.put(file, look);
            });
            return table(groups, problems, valid, others);
        }

        private Path file(Group group) {
            return directory.resolve(group.name()).resolve(GROUP_FILE);
        }

        private GroupTable table(List<GroupSettings> groups, Map<Group, String> problems, Map<Group, GroupSettings> valid,
                Map<Path, Object> others) {
            Map<Path, Object> all = new HashMap<>(others);
            all.putAll(looks);
            for (Path f : unread) all.put(f, ConfigReloader.UNREAD);
            return GroupTable.of(groups, logins, problems, valid,
                    new GroupTable.Files(main, Map.copyOf(digests), Map.copyOf(all), keys, operatorsLooks.keySet()));
        }

        /** What all files say. */
        GroupTable all(Part part) {
            List<GroupSettings> groups = new ArrayList<>();
            Map<Group, String> problems = new LinkedHashMap<>();
            Map<Group, GroupSettings> valid = new LinkedHashMap<>();
            long[] looked = {System.nanoTime()};
            operators.forEach((group, its) -> {
                if (part == Part.GROUPS && System.nanoTime() - looked[0] > LOOK_NANOS) {
                    if (!asBefore(operatorsLooks)) throw new ConfigReloader.Overtaken();
                    looked[0] = System.nanoTime();
                }
                Path file = file(group);
                own.add(file);
                GroupSettings last = before == null ? null : before.valid(group);
                String problem;
                try {
                    String text = read(file, MAX_BYTES, true);
                    // (What was read before is not taken apart again: that may take long.)
                    GroupSettings whole = last != null && digests.get(file).equals(before.files().digests().get(file)) ? kept(last, its)
                            : null;
                    if (whole == null) whole = withItsFile(its, text);
                    groups.add(whole);
                    valid.put(group, whole);
                    return;
                } catch (Invalid e) {
                    problem = e.getMessage();
                } catch (RuntimeException | StackOverflowError e) {
                    // (An expression that is nested too deep, for one.)
                    problem = "it cannot be read as routes and destinations";
                }
                problems.put(group, problem);
                digests.merge(file, problem, String::concat);
                if (last != null) valid.put(group, last);
                GroupSettings kept = kept(last, its);
                groups.add(kept != null ? kept : sealed(its));
                said.add("the group " + group + (kept != null ? " keeps the settings its file had before" : " is sealed")
                        + ", as its file is not valid: " + problem
                        + (kept != null || last == null ? "" : "; and what it said before does not go with the operator's file"));
            });
            if (same() && before.files().digests().size() == digests.size()) return before;
            return table(groups, problems, valid, Map.of());
        }

        /** Whether all that was read says what it did before. */
        private boolean same() {
            return before != null && before.files().digests().entrySet().containsAll(digests.entrySet());
        }

        /** A path of the operator's file: from that file's folder, not from where the proxy was started. */
        private Path path(String text, String key) {
            try {
                return main.resolveSibling(text);
            } catch (InvalidPathException e) {
                throw new Invalid(key + " is not a path");
            }
        }

        private BasicCredentials logins(String file, String key) {
            Path path = path(file, key);
            if (users.containsKey(path)) return users.get(path);
            try {
                BasicCredentials its = BasicCredentials.parse("", read(path, ConfigReloader.MAX_BYTES, false).lines().toList());
                if (KeyFiles.everybodyReads(path) && (before == null || !digests.get(path).equals(before.files().digests().get(path)))) {
                    said.add("everybody on this machine can read " + path + ", which has logins of a group: chmod o-r it");
                }
                users.put(path, its);
                return its;
            } catch (IOException e) {
                throw new Invalid(key + ": it cannot be read");
            } catch (Invalid e) {
                throw new Invalid(key + ": " + e.getMessage());
            } catch (IllegalArgumentException e) {
                // (What it says of the line may have the user, or a password.)
                Matcher m = LINE.matcher(String.valueOf(e.getMessage()));
                throw new Invalid(key + ": " + (m.lookingAt() ? "line " + m.group(1) + " is not valid, or its user is there twice"
                        : "it has no logins"));
            }
        }
    }

    private static String digest(byte[] content) {
        try {
            return java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(content));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** What a group's file said before, with what the operator's says now; null if there is none or the two do not go together. */
    private static GroupSettings kept(GroupSettings last, GroupSettings operators) {
        if (last == null) return null;
        if (last.serverNames().equals(operators.serverNames()) && last.serverRanges().equals(operators.serverRanges())
                && last.sharedServers().equals(operators.sharedServers())) {
            return last.toBuilder().state(operators.state()).build();
        }
        try {
            return operators.toBuilder().routes(last.routes().orElse(null)).destinations(last.destinations().orElse(null)).build();
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static GroupSettings sealed(GroupSettings operators) {
        return operators.toBuilder().state(GroupSettings.State.SEALED).build();
    }

    /** What the operator's file says of a group. */
    private static GroupSettings assigned(Group group, Map<String, String> its, String prefix) {
        GroupSettings.Builder b = GroupSettings.builder(group);
        if (its.containsKey("server_names")) each(prefix + "server_names", its.get("server_names"), b::serverNames);
        if (its.containsKey("servers")) each(prefix + "servers", its.get("servers"), b::servers);
        if (its.containsKey("state")) {
            b.state(switch (its.get("state").strip().toLowerCase(Locale.ROOT)) {
                case "active" -> GroupSettings.State.ACTIVE;
                case "sealed" -> GroupSettings.State.SEALED;
                default -> throw new Invalid(prefix + "state is active or sealed");
            });
        }
        return b.build();
    }

    private static void each(String key, String list, java.util.function.Consumer<String[]> take) {
        try {
            take.accept(list.split(",", -1));
        } catch (IllegalArgumentException e) {
            throw new Invalid(key + ": " + e.getMessage()); // (our own words: which entry it is)
        }
    }

    private static String given(Properties p, String key) {
        String value = p.getProperty(key).strip();
        if (value.isEmpty()) throw new Invalid(key + " is empty: leave it out if there is none");
        return value;
    }

    // ---- a group's own file ---------------------------------------------------------------------

    /** The most of it that is taken. Each target of a route is looked for among all clusters, so there are fewer of these. */
    static final int MAX_BYTES = 256 * 1024;
    static final int MAX_VALUE = 8 * 1024;
    static final int MAX_ROUTES = 500;
    static final int MAX_CLUSTERS = 100;
    static final int MAX_DESTINATIONS = 1_000;
    static final int MAX_PORTS = 100;

    /**
     * The settings of a group with what its file says.
     *
     * @param bare what the operator's file says of the group
     * @param text the file
     * @throws Invalid if it is not valid
     */
    private static GroupSettings withItsFile(GroupSettings bare, String text) {
        GroupSettings.Builder b = bare.toBuilder();
        Properties p = properties(text);
        Set<String> not = new TreeSet<>();
        for (String key : p.stringPropertyNames()) {
            if (!key.startsWith(CLUSTER_KEY) && !key.startsWith(ROUTE_KEY) && !key.equals("destinations")
                    && !key.equals("destination_ports")) {
                not.add(key);
            }
        }
        if (!not.isEmpty()) {
            throw new Invalid("a group's file cannot set " + GroupNames.few(not) + " (it can set reverse_cluster.<name>,"
                    + " reverse_route.<n>, destinations and destination_ports)");
        }
        for (String key : new TreeSet<>(p.stringPropertyNames())) {
            if (p.getProperty(key).length() > MAX_VALUE) {
                throw new Invalid(named(key) + " has more than " + MAX_VALUE + " characters");
            }
        }
        // (Before any is compiled. The word may be in a path too: such a route has to be as short.)
        for (String key : new TreeSet<>(p.stringPropertyNames())) {
            String value = p.getProperty(key);
            if (key.startsWith(ROUTE_KEY) && value.contains("regex") && value.length() > GroupNames.MAX_REGEX) {
                throw new Invalid(named(key) + " has a regular expression and more than " + GroupNames.MAX_REGEX + " characters");
            }
        }
        atMost(p, ROUTE_KEY, MAX_ROUTES);
        atMost(p, CLUSTER_KEY, MAX_CLUSTERS);
        org.microproxy.ReverseRoutes routes = routes(p);
        if (routes != null) {
            List<String> keys = p.stringPropertyNames().stream().filter(k -> k.startsWith(ROUTE_KEY))
                    .sorted(java.util.Comparator.comparingInt(k -> Integer.parseInt(k.substring(ROUTE_KEY.length())))).toList();
            try {
                GroupNames.checkRoutes(bare, routes, name -> CLUSTER_KEY + name, keys::get);
            } catch (IllegalArgumentException e) {
                throw new Invalid(e.getMessage()); // (our own words: the key, and what is wrong with it)
            }
        }
        b.routes(routes);
        if (p.containsKey("destination_ports") && !p.containsKey("destinations")) {
            throw new Invalid("destination_ports needs destinations");
        }
        if (p.containsKey("destinations")) {
            List<String> hosts = entries("destinations", given(p, "destinations"), MAX_DESTINATIONS);
            List<String> ports = !p.containsKey("destination_ports") ? List.of()
                    : entries("destination_ports", given(p, "destination_ports"), MAX_PORTS);
            try {
                b.destinations(hosts, ports);
            } catch (IllegalArgumentException e) {
                throw new Invalid(e.getMessage()); // (our own words: which entry it is)
            }
        }
        return b.build();
    }

    /** A key for an error: whole if it is of a kind that there is. */
    private static String named(String key) {
        boolean known = key.startsWith(CLUSTER_KEY) || key.startsWith(ROUTE_KEY) || key.startsWith("group.");
        return known ? GroupNames.shown(key) : GroupNames.few(Set.of(key));
    }

    private static void atMost(Properties p, String prefix, int max) {
        long n = p.stringPropertyNames().stream().filter(k -> k.startsWith(prefix)).count();
        if (n > max) throw new Invalid("it has " + n + " of " + prefix + "*, and may have " + max);
    }

    private static List<String> entries(String key, String list, int max) {
        List<String> entries = List.of(list.split(",", -1));
        if (entries.size() > max) throw new Invalid(key + " has " + entries.size() + " entries, and may have " + max);
        if (entries.stream().anyMatch(String::isBlank)) throw new Invalid(key + " has an empty entry");
        return entries;
    }

    private static org.microproxy.ReverseRoutes routes(Properties p) {
        Properties of = new Properties();
        for (String key : p.stringPropertyNames()) if (key.startsWith("reverse_")) of.setProperty(key, p.getProperty(key));
        if (of.isEmpty()) return null;
        DefaultHttpProxyServerBootstrap b = new DefaultHttpProxyServerBootstrap();
        try {
            new RouteSettings().read(of).apply(b, warning -> { });
        } catch (IllegalArgumentException e) {
            String said = String.valueOf(e.getMessage());
            // (The longest: reverse_route.1 is also how reverse_route.10 begins.)
            String key = of.stringPropertyNames().stream().filter(said::startsWith).max(java.util.Comparator.comparing(String::length))
                    .orElse(null);
            throw new Invalid(key == null ? "its routes are not valid" : named(key) + " is not valid");
        }
        // (Dropped otherwise, with a warning, and with what is wrong with it.)
        Set<String> used = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
        b.reverseRoutes.clusters().forEach(c -> used.add(c.name()));
        for (String key : new TreeSet<>(of.stringPropertyNames())) {
            if (key.startsWith(CLUSTER_KEY) && !used.contains(key.substring(CLUSTER_KEY.length()))) {
                throw new Invalid(named(key) + " is used by no route");
            }
        }
        return b.reverseRoutes;
    }

    // ---- reading --------------------------------------------------------------------------------

    private static Properties properties(String text) {
        Properties p = new OnceEach();
        try {
            p.load(new StringReader(text));
        } catch (Invalid e) {
            throw e;
        } catch (IOException | IllegalArgumentException e) {
            throw new Invalid("it has a \\u that is not followed by four hexadecimal digits");
        }
        return p;
    }
}
