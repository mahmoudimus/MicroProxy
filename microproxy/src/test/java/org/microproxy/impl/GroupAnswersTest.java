package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.microproxy.CredentialBinding;
import org.microproxy.Group;
import org.microproxy.GroupSettings;
import org.microproxy.Groups;
import org.microproxy.extras.BasicCredentials;

/** What somebody's own {@link Groups} answers is taken for what was asked, or not at all. */
class GroupAnswersTest {

    private static final Group RED = new Group("red");
    private static final GroupSettings HAS = GroupSettings.builder(RED).serverNames("red.test").build();
    private static final GroupSettings BLUE = GroupSettings.builder(new Group("blue")).serverNames("blue.test").build();

    /** Answers the same whatever it is asked. */
    private static Groups saying(Group byName, Groups.Login login, GroupSettings now) {
        return new Groups() {
            @Override
            public Optional<Group> byServerName(String serverName) {
                return Optional.ofNullable(byName);
            }

            @Override
            public Optional<Login> byLogin(String user, String password) {
                return Optional.ofNullable(login);
            }

            @Override
            public Optional<GroupSettings> current(Group group) {
                return Optional.ofNullable(now);
            }

            @Override
            public Optional<Group> ownerOf(String host, int port) {
                return Optional.empty();
            }

            @Override
            public java.util.Set<Owner> ownersOf(java.net.InetAddress address, int port) {
                return java.util.Set.of();
            }
        };
    }

    private static void refused(String said, org.junit.jupiter.api.function.Executable ask) {
        assertEquals("the groups were asked for " + said + ": refused", assertThrows(IllegalStateException.class, ask).getMessage());
    }

    @Test
    void anAnswerIsForWhatWasAsked() {
        refused("a group and answered with another group", () -> GroupAnswers.current(saying(null, null, BLUE), RED));
        refused("a login and answered with another user", () -> GroupAnswers.byLogin(saying(null, Groups.Login.of(RED, "ann"), HAS), "tom", "pw"));
    }

    @Test
    void whatIsRightIsTaken() {
        CredentialBinding bound = CredentialBinding.builder().source("10.0.0.0/8").build();
        Groups groups = Groups.of(List.of(HAS), Map.of(RED, BasicCredentials.builder().add("ann", "pw", bound).build()));
        assertEquals(RED, GroupAnswers.byServerName(groups, "RED.test.").orElseThrow());
        assertEquals(bound, GroupAnswers.byLogin(groups, "ann", "pw").orElseThrow().binding());
        assertEquals(Optional.empty(), GroupAnswers.byLogin(groups, "ann", "other"));
        // (What is no name is not asked for.)
        for (String no : new String[] {null, "", "10.0.0.1", "r\u00e9d.test"}) {
            assertEquals(Optional.empty(), GroupAnswers.byServerName(saying(RED, null, HAS), no));
        }
        assertTrue(GroupAnswers.current(groups, new Group("blue")).isEmpty());
    }
}
