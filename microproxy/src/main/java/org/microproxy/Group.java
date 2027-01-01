package org.microproxy;

import java.util.Objects;
import java.util.regex.Pattern;

/**
 * One of the groups a proxy serves apart from each other ({@link HttpProxyServerBootstrap#withGroups}): whose a
 * connection and a request are. Only who it is: what it has is in its {@link GroupSettings}, which can change while
 * the group stays the same.
 *
 * <p>Whatever keeps something for a group takes this as an argument of its own. A group is never a part of a text, so
 * that no text can name another one.
 *
 * @param name its name: 1 to 64 lower-case letters, digits, {@code -} and {@code _}, the first a letter or a digit
 */
public record Group(String name) {

    /** (One spelling only, and nothing that means something in a path.) */
    private static final Pattern NAME = Pattern.compile("[a-z0-9][a-z0-9_-]{0,63}");

    /**
     * Checks the name.
     *
     * @param name the name
     * @throws IllegalArgumentException if it is not one
     */
    public Group {
        Objects.requireNonNull(name, "name");
        if (!NAME.matcher(name).matches()) {
            throw new IllegalArgumentException("a group's name is 1 to 64 lower-case letters, digits, '-' and '_', the first"
                    + " a letter or a digit");
        }
    }

    @Override
    public String toString() {
        return name;
    }
}
