package org.microproxy;

import java.nio.file.Path;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import org.microproxy.extras.BasicCredentials;
import org.microproxy.impl.GroupFiles;
import org.microproxy.impl.GroupTable;

/**
 * Finds the {@linkplain Group groups} of a proxy ({@link HttpProxyServerBootstrap#withGroups}): whose a server name or a
 * login is, and what each group has. {@link #fromFiles} reads them from files, {@link #of} takes them as they are.
 * Implement this to keep them elsewhere, in a database say.
 *
 * <p><b>This is new</b> and may still change in a later release.
 *
 * <p>An implementation says who may see what. The proxy takes an answer only if it is for what was asked: that group, that
 * server name, that user. It keeps none, and checks nothing else, so the implementation answers for the rest:
 *
 * <ul>
 *   <li>There is no group for whom it does not know: it answers empty, never with a default.
 *   <li>No server name, server or login belongs to two groups, in all answers together. A group that changes does so in one
 *       step for all methods.
 *   <li>{@link #byServerName} and {@link #byLogin} say only which group it is. What that has, and whether it is sealed, is
 *       what {@link #current} says for each request, all in one answer.
 *   <li>It takes as long to refuse a user it does not know as to refuse a wrong password.
 *   <li>It is asked from many threads at once and several times for each request, and answers from memory: a client waits for
 *       it. An exception is a refusal, and so is no answer within a second. Then the thread that asks is interrupted.
 * </ul>
 */
public interface Groups {

    /** Who logged in. Made by {@link #of}, and what more there may be to say of a login later by a {@code with} method. */
    final class Login {
        private final Group group;
        private final String user;
        private final CredentialBinding binding;

        private Login(Group group, String user, CredentialBinding binding) {
            this.group = Objects.requireNonNull(group, "group");
            this.user = Objects.requireNonNull(user, "user");
            this.binding = Objects.requireNonNull(binding, "binding");
        }

        /**
         * A login without limits of its own.
         *
         * @param group the user's group
         * @param user the user's name
         * @return the login
         */
        public static Login of(Group group, String user) {
            return new Login(group, user, CredentialBinding.NONE);
        }

        /**
         * This login with limits.
         *
         * @param binding where it may be used from, and what it may reach
         * @return the login
         */
        public Login withBinding(CredentialBinding binding) {
            return new Login(group, user, binding);
        }

        /** {@return the user's group} */
        public Group group() {
            return group;
        }

        /** {@return the user's name} */
        public String user() {
            return user;
        }

        /** {@return where the login may be used from, and what it may reach; {@link CredentialBinding#NONE} for no limits of its own} */
        public CredentialBinding binding() {
            return binding;
        }

        /** {@return the group only: who logs in is not for a log} */
        @Override
        public String toString() {
            return "Login[" + group + "]";
        }
    }

    /**
     * A group that an address is written for.
     *
     * @param group the group
     * @param shared whether the operator says that the group shares the address with others, wherever it is written for it
     */
    record Owner(Group group, boolean shared) {
        /** Checks it. */
        public Owner {
            Objects.requireNonNull(group, "group");
        }
    }

    /**
     * The group a server name is assigned to, sealed or not.
     *
     * @param serverName the name a TLS client asks for, in any case, perhaps with a final dot; TLS has an international one
     *     as its A-label ({@code xn--...}), and one that is not ASCII is no name
     * @return the group; empty if the name is nobody's, or is no name
     */
    Optional<Group> byServerName(String serverName);

    /**
     * The group of a login, sealed or not. Asked for each request of a client that logs in, and again for what is in progress once
     * {@link #current} returns another object: return one if only a password changes, too. Logins of clients that have none yet are looked at a few at
     * a time, as many as half the processors, so a check that takes long keeps others waiting. While that many hang, no new client of
     * any group can log in.
     *
     * <p>A login has no upstream destinations of its own ({@link CredentialBinding#upstream}): what a group's users may reach is the
     * group's to say, {@link GroupSettings#destinations}. One that has is refused.
     *
     * @param user the user's name
     * @param password the password
     * @return the login; empty if there is no such user or the password is another
     */
    Optional<Login> byLogin(String user, String password);

    /**
     * What a group has now, and whether it is sealed: this alone says so. Asked for each request of a connection that is the
     * group's, before each connection to a server, and every 2 seconds while the group has connections: those of one that is
     * sealed end then. They end too if there was no answer for 10 seconds. Another object than the last time is taken as a change,
     * and what is open is judged again by it.
     *
     * @param group the group
     * @return its settings; empty if there is no such group any more, which is as good as sealed
     */
    Optional<GroupSettings> current(Group group);

    /**
     * Whose a server is, by what it is assigned as: it is refused to all other groups. It is not looked up in DNS: the answer
     * may be another than the one that the proxy connects with.
     *
     * @param host the host as somebody wrote it, a name or an address; an IPv6 address without brackets
     * @param port the port
     * @return the group it is assigned to, sealed or not; empty if it is nobody's
     */
    Optional<Group> ownerOf(String host, int port);

    /**
     * Whose an address is, by what the operator wrote: each group of which a server has this address, or one of the blocks after
     * its name holds it. Asked for the very address that the proxy connects to. If another group is among them, the connection is
     * refused, unless the group that it is for is too and both share it. Do not look names up for this, and do not add what
     * others looked up: whoever answers for a name in DNS would have a say in whose an address is. An IPv6 address that
     * stands for an IPv4 address ({@code ::ffff:10.0.0.5}, {@code 64:ff9b::a00:5}) is that one.
     *
     * @param address the address
     * @param port the port
     * @return the groups, sealed ones too; empty for none
     */
    Set<Owner> ownersOf(java.net.InetAddress address, int port);

    /**
     * These groups.
     *
     * @param groups the groups
     * @param logins the logins of those that have any
     * @return the groups, which do not change
     * @throws IllegalArgumentException if a group is there twice, or a server name, a server or a user belongs to two, or an
     *     address on the same port that not both share, or there are logins of a group that is not there
     */
    static Groups of(Collection<GroupSettings> groups, Map<Group, BasicCredentials> logins) {
        return GroupTable.of(List.copyOf(groups), logins);
    }

    /**
     * Reads the operator's file of groups, and the files of the groups that it names, as they are at one moment
     * (docs/guides/groups.md). A mistake in the operator's file is an error. One in a group's own file seals that group, and
     * is logged; the others are served.
     *
     * @param file the operator's file
     * @return the groups, as the files are now
     * @throws IllegalArgumentException if it, or one with logins, cannot be read, is not valid, or is not the operator's
     *     alone to write; the message has no login, password or other secret
     */
    static Groups fromFiles(Path file) {
        return GroupFiles.load(file, null);
    }

    /**
     * Reads the files again. A group whose own file is not valid now keeps what its file said when it last was, which is
     * logged, and the others get what theirs say. What the operator's file says counts at once in any case: a group
     * whose kept settings do not go with it is sealed.
     *
     * @param file the operator's file
     * @param before the groups that were read from it last, by this or by {@link #fromFiles(Path)}
     * @return the groups, as the files are now; {@code before} does not change
     * @throws IllegalArgumentException as from {@link #fromFiles(Path)}, or if {@code before} was not read from this file
     */
    static Groups fromFiles(Path file, Groups before) {
        if (before instanceof GroupTable table) return GroupFiles.load(file, table);
        throw new IllegalArgumentException("the groups before were not read from this file");
    }
}
