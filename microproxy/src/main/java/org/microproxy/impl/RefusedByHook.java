package org.microproxy.impl;

/**
 * A hook that is called while a connection to a server is made threw: the request does not go to that server, by this
 * connection or another, nor by another way. It is not a failure to connect, after which those are tried, so what catches
 * those lets this one through.
 */
final class RefusedByHook extends RuntimeException {

    private static final long serialVersionUID = 1L;

    /** @param cause what the hook threw: a checked exception too, which code in another language need not declare */
    RefusedByHook(String hook, Throwable cause) {
        super(hook + " refused the server", cause);
    }
}
