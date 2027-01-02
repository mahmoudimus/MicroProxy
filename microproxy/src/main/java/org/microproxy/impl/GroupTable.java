package org.microproxy.impl;

import java.nio.file.Path;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.microproxy.DestinationPolicy;
import org.microproxy.Group;
import org.microproxy.GroupSettings;
import org.microproxy.Groups;
import org.microproxy.extras.BasicCredentials;

/**
 * Groups that are all in memory, and do not change. Public for {@link Groups}; not an API.
 */
public final class GroupTable implements Groups {

    /** Whose password a user is checked against who is not there, so that it takes as long as for one who is. */
    private static final BasicCredentials NOBODY = BasicCredentials.builder().add("nobody", UUID.randomUUID().toString()).build();

    /** A user's group, and all logins of that group. */
    private record User(Group group, BasicCredentials logins) {}

    private final Map<Group, GroupSettings> groups;
    private final Names names;
    private final Map<String, User> users = new HashMap<>();
    private final GroupPlaces places;
    private final Map<Group, String> problems;
    private final Map<Group, GroupSettings> valid;
    private final Files files;

    /**
     * Where groups were read from.
     *
     * @param main the operator's file
     * @param digests of what it, those with logins and the groups' own say, and what is wrong with one that is not valid:
     *     equal if nothing has changed
     * @param looks what {@link ConfigReloader#guarded} said of each before it was read, or {@link ConfigReloader#UNREAD}
     * @param keys those of the operator's
     * @param operators which of them are the operator's file, those with logins and the folder of the groups
     */
    record Files(Path main, Map<Path, String> digests, Map<Path, Object> looks, Set<String> keys, Set<Path> operators) {

        /** What stands still together with {@code file} ({@link ConfigReloader.Seen#with}): a group's own is for itself. */
        Object standsWith(Path file) {
            return operators.contains(file) ? ConfigReloader.OPERATORS : file;
        }
    }

    private GroupTable(List<GroupSettings> all, Map<Group, BasicCredentials> logins, Map<Group, String> problems,
            Map<Group, GroupSettings> valid, Files files) {
        this.names = check(all);
        Map<Group, GroupSettings> byGroup = new LinkedHashMap<>();
        for (GroupSettings g : all) byGroup.put(g.group(), g);
        this.groups = java.util.Collections.unmodifiableMap(byGroup);
        this.problems = Map.copyOf(problems);
        this.valid = Map.copyOf(valid);
        this.files = files;
        this.places = new GroupPlaces(all);
        for (Map.Entry<Group, BasicCredentials> e : logins.entrySet()) {
            Group group = e.getKey();
            if (!groups.containsKey(group)) throw new IllegalArgumentException("there are logins of a group that is not there: " + group);
            for (String user : e.getValue().credentials().keySet()) {
                User other = users.putIfAbsent(user, new User(group, e.getValue()));
                if (other != null) {
                    // (Not its name: it is one that somebody logs in with.)
                    throw new IllegalArgumentException("a user is in two groups: " + other.group() + " and " + group);
                }
            }
        }
    }

    /**
     * Makes them.
     *
     * @param groups the groups
     * @param logins the logins of those that have any
     * @return them
     * @throws IllegalArgumentException if anything is there twice, or in two groups, or two have an address that is not
     *     shared
     */
    public static GroupTable of(List<GroupSettings> groups, Map<Group, BasicCredentials> logins) {
        return new GroupTable(groups, logins, Map.of(), Map.of(), null);
    }

    /**
     * Those of files.
     *
     * @param problems what is wrong with the file of each group whose file is not valid
     * @param valid the settings of each group when its file last was
     */
    static GroupTable of(List<GroupSettings> groups, Map<Group, BasicCredentials> logins, Map<Group, String> problems,
            Map<Group, GroupSettings> valid, Files files) {
        return new GroupTable(groups, logins, problems, valid, files);
    }

    /** Whose names and servers they are. */
    record Names(Map<String, GroupSettings> exact, Map<String, GroupSettings> under, Map<String, GroupSettings> servers) {

        /** Whose {@code name} is by a {@code *.} above it; null for nobody's. */
        GroupSettings above(String name) {
            for (int dot = name.indexOf('.'); dot >= 0; dot = name.indexOf('.', dot + 1)) {
                GroupSettings g = under.get(name.substring(dot + 1));
                if (g != null) return g;
            }
            return null;
        }
    }

    /**
     * Refuses groups of which two have the same name, server name or server, or server names of which one has the
     * other under it.
     *
     * @throws IllegalArgumentException if there are such
     */
    static Names check(List<GroupSettings> groups) {
        Map<Group, GroupSettings> seen = new HashMap<>();
        Names names = new Names(new HashMap<>(), new HashMap<>(), new HashMap<>());
        for (GroupSettings g : groups) {
            Objects.requireNonNull(g, "group");
            if (seen.put(g.group(), g) != null) throw new IllegalArgumentException("the group " + g.group() + " is there twice");
            for (String name : g.serverNames()) {
                boolean under = name.startsWith("*.");
                GroupSettings other = (under ? names.under() : names.exact()).put(under ? name.substring(2) : name, g);
                if (other != null) throw two("server name", name, other, g);
            }
            for (String server : g.servers()) {
                GroupSettings other = names.servers().put(server, g);
                if (other != null) throw two("server", server, other, g);
            }
        }
        for (GroupSettings g : groups) {
            for (String name : g.serverNames()) {
                GroupSettings other = names.above(name.startsWith("*.") ? name.substring(2) : name);
                if (other != null && other != g) throw two("server name", name, other, g);
            }
        }
        return names;
    }

    /** (The names are the operator's, and checked: they are names and ports, no more.) */
    private static IllegalArgumentException two(String what, String name, GroupSettings a, GroupSettings b) {
        return new IllegalArgumentException("the " + what + " " + name + " is assigned to two groups: " + a.group() + " and " + b.group());
    }

    /** {@return the group with a login that has destinations of its own; null if there is none} */
    Group withDestinationsOfLogins() {
        for (User u : users.values()) {
            if (u.logins().credentials().values().stream().anyMatch(b -> !b.upstream().isAny())) return u.group();
        }
        return null;
    }

    /** {@return what is wrong with the file of each group whose file is not valid: it is sealed, or has what it had before} */
    Map<Group, String> problems() {
        return problems;
    }

    /** {@return the files these are from; null for none} */
    Files files() {
        return files;
    }

    /** What {@code group} had when its file was last valid; null if it never was. */
    GroupSettings valid(Group group) {
        return valid.get(group);
    }

    @Override
    public Optional<Group> byServerName(String serverName) {
        String name = GroupNames.asked(serverName);
        if (name == null) return Optional.empty();
        GroupSettings exact = names.exact().get(name);
        return Optional.ofNullable(exact != null ? exact : names.above(name)).map(GroupSettings::group);
    }

    @Override
    public Optional<Login> byLogin(String user, String password) {
        if (user == null || password == null) return Optional.empty();
        User known = users.get(user);
        boolean right = (known == null ? NOBODY : known.logins()).authenticate(user, password);
        if (known == null || !right) return Optional.empty();
        return Optional.of(Login.of(known.group(), user).withBinding(known.logins().credentials().get(user)));
    }

    @Override
    public Optional<GroupSettings> current(Group group) {
        return Optional.ofNullable(groups.get(group));
    }

    @Override
    public Optional<Group> ownerOf(String host, int port) {
        return Optional.ofNullable(names.servers().get(GroupNames.serverOrNull(host, port))).map(GroupSettings::group);
    }

    @Override
    public Set<Owner> ownersOf(java.net.InetAddress address, int port) {
        return places.owners(address, port);
    }

    /** {@return all of them, sealed ones too} */
    Collection<GroupSettings> all() {
        return groups.values();
    }

    @Override
    public String toString() {
        return "Groups" + groups.keySet();
    }
}
