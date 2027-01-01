package org.microproxy.impl;

import java.util.Optional;
import org.microproxy.Group;
import org.microproxy.GroupSettings;
import org.microproxy.Groups;

/**
 * Asks {@link Groups}, which may be somebody's own, and takes only an answer to what was asked. Nothing is kept: who serves
 * a group asks here, each time anew. What is found by a name or a login is the group as {@link Groups#current} has it, and
 * sealed if either of the two answers says so.
 */
final class GroupAnswers {

    private GroupAnswers() {}

    /** Whose a TLS server name is; empty if it is nobody's. */
    static Optional<Group> byServerName(Groups groups, String serverName) {
        String name = GroupNames.asked(serverName);
        return name == null ? Optional.empty() : groups.byServerName(name);
    }

    /** The login of {@code user}; empty if there is none, or the password is another. */
    static Optional<Groups.Login> byLogin(Groups groups, String user, String password) {
        return groups.byLogin(user, password).map(login -> {
            if (!login.user().equals(user)) throw other("a login", "another user");
            return login;
        });
    }

    /** What a group has now, for one request; empty if there is no such group any more. */
    static Optional<GroupSettings> current(Groups groups, Group group) {
        return groups.current(group).map(g -> {
            if (!g.group().equals(group)) throw other("a group", "another group");
            return g;
        });
    }

    private static IllegalStateException other(String asked, String got) {
        return new IllegalStateException("the groups were asked for " + asked + " and answered with " + got + ": refused");
    }
}
